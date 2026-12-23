//! hakobackend-db-hakocluster: `Database` driver over an in-process
//! hakocluster (single dataset, N engine instances).
//!
//! Point reads and queries fan out across lock domains (the measured
//! mixed-load isolation win); everything else routes to the designated
//! writer — including the full HakoDb logic (unique tx, watch bridge,
//! aggregates) reused verbatim via one HakoDb per member sharing the
//! cluster's Arcs (opening the same data dir twice would fork the WAL,
//! so members are built with `HakoDb::from_db`, never `open`).
//!
//! `data` is comma-separated Hako dirs (`"a.ub,b.ub"`); one dir is a
//! degenerate single (works everywhere, including non-unix). N > 1 needs
//! unix — socket_sync peering fails closed there, same rule as the engine.
//!
//! Exactness rule: counts/aggregates/metadata read from the writer (the
//! source of truth); point reads and queries may trail by the socket tail
//! interval (documented lag SLA, same as the cluster).

use hakobackend_core::{
    AppError, Capabilities, Change, Doc, HqlStmtInfo, HybridDoc, IndexInfo, IndexSpec, QueryOptions,
    TxOp, TxOut, VectorIndexSpec, VectorMetric, ScoredDoc,
};

/// Cluster-level knobs (#32): the `[cluster]` config table scalars,
/// mapped onto `hakocluster::ClusterConfig` at open. Every field is
/// optional — absent = cluster-config default. Unknown enum strings are
/// loud errors (never silently defaulted), matching the FFI validation.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ClusterKnobs {
    /// `always` | `interval` | `manual` | `oncommit`.
    pub durability_mode: Option<String>,
    /// Group-commit window (clamped 1..=30000 by the engine helper).
    pub group_commit_interval_ms: Option<u64>,
    /// `staggered` | `per_instance` | `manual_rotation`.
    pub stagger: Option<String>,
    /// Offset for the staggered policy (ms).
    pub stagger_offset_ms: Option<u64>,
    /// Per-instance intervals for the per_instance policy (len must
    /// equal the member count).
    pub per_instance_intervals: Option<Vec<u64>>,
    /// Lag guard threshold in versions; `0` disables the guard.
    /// NOTE: the guard only runs when something drives
    /// `refresh_health()` — the gateway ticks it every 30s for
    /// hakocluster databases and on every health read (#37).
    pub max_replica_lag_versions: Option<u64>,
    /// Socket dir override (default: `<first-dir>.sync` sibling).
    pub sock_dir: Option<String>,
}

impl ClusterKnobs {
    /// Build the cluster config: defaults overridden by every `Some`.
    /// `manual` durability requires the `manual_rotation` stagger (and
    /// vice versa) — the same validation the FFI path performs.
    pub fn to_cluster_config(
        &self,
        sock_dir: std::path::PathBuf,
        member_count: usize,
        member_engine: Option<&hakobackend_db_hako::EngineKnobs>,
    ) -> Result<hakocluster::ClusterConfig, AppError> {
        let mut cfg = hakocluster::ClusterConfig::default();
        cfg.sock_dir = sock_dir;
        if let Some(s) = &self.durability_mode {
            cfg.durability_mode = match s.trim().to_ascii_lowercase().as_str() {
                "always" => hakodb::config::DurabilityMode::Always,
                "interval" => hakodb::config::DurabilityMode::Interval,
                "manual" => hakodb::config::DurabilityMode::Manual,
                "oncommit" | "on_commit" => hakodb::config::DurabilityMode::OnCommit,
                other => {
                    return Err(AppError::BadRequest(format!(
                        "cluster.durability_mode '{other}' (always|interval|manual|oncommit)"
                    )))
                }
            };
        }
        if let Some(ms) = self.group_commit_interval_ms {
            cfg.group_commit_interval_ms = hakodb::config::clamp_group_commit_interval_ms(ms);
        }
        if let Some(s) = &self.stagger {
            cfg.stagger = match s.trim().to_ascii_lowercase().as_str() {
                "staggered" => hakocluster::StaggerPolicy::StaggeredStart {
                    offset_ms: self.stagger_offset_ms.unwrap_or(1),
                },
                "per_instance" => {
                    let iv = self.per_instance_intervals.clone().unwrap_or_default();
                    if iv.len() != member_count {
                        return Err(AppError::BadRequest(format!(
                            "cluster.per_instance_intervals has {} entries for {member_count} members",
                            iv.len()
                        )));
                    }
                    hakocluster::StaggerPolicy::PerInstance(iv)
                }
                "manual_rotation" => hakocluster::StaggerPolicy::ManualRotation,
                other => {
                    return Err(AppError::BadRequest(format!(
                        "cluster.stagger '{other}' (staggered|per_instance|manual_rotation)"
                    )))
                }
            };
        } else if self.stagger_offset_ms.is_some() {
            cfg.stagger = hakocluster::StaggerPolicy::StaggeredStart { offset_ms: self.stagger_offset_ms.unwrap() };
        }
        let manual = matches!(cfg.durability_mode, hakodb::config::DurabilityMode::Manual);
        let rotation = matches!(cfg.stagger, hakocluster::StaggerPolicy::ManualRotation);
        if manual != rotation {
            return Err(AppError::BadRequest(
                "cluster: manual durability requires manual_rotation stagger (and vice versa)".into(),
            ));
        }
        if manual {
            eprintln!(
                "[hakocluster] WARN: durability_mode=manual — the socket tailer reads the WAL file, \
                 so unflushed writes are invisible to replicas until flush; lag grows without a flush tick"
            );
        }
        if let Some(n) = self.max_replica_lag_versions {
            cfg.max_replica_lag_versions = if n == 0 { None } else { Some(n) };
        }
        if let Some(sd) = &self.sock_dir {
            cfg.sock_dir = std::path::PathBuf::from(sd);
        }
        if let Some(eng) = member_engine {
            cfg.member_config = Some(eng.to_hako_config()?);
        }
        Ok(cfg)
    }
}

pub struct ClusterDb {
    cluster: hakocluster::Cluster,
    members: Vec<hakobackend_db_hako::HakoDb>,
    /// Serialises promote (#37): the crate's promote flips writer +
    /// epoch atomics with no lock, so racing promotes could interleave.
    promote_lock: tokio::sync::Mutex<()>,
}

impl ClusterDb {
    pub fn open(dirs: &str) -> Result<Self, AppError> {
        Self::open_with_tailer(dirs, None, None)
    }

    /// Open with an optional N+1 sync tailer (unix-only, fail-closed
    /// elsewhere; mesh+cloud exclusive — enforced again at cluster
    /// open, this signature just forwards). The tailer bridges this
    /// box outward; serving reads/writes never route through it.
    pub fn open_with_tailer(
        dirs: &str,
        tailer_mesh: Option<hakocluster::TailerMesh>,
        tailer_cloud: Option<hakocluster::TailerCloud>,
    ) -> Result<Self, AppError> {
        Self::open_with_full(dirs, tailer_mesh, tailer_cloud, None, None)
    }

    /// Full open (#32): cluster knobs + member engine knobs (#33) ride
    /// `ClusterConfig` (`member_config` reaches every member engine;
    /// cluster-level durability/group-commit override per-member per
    /// the hakocluster contract). `None` knobs = defaults.
    pub fn open_with_full(
        dirs: &str,
        tailer_mesh: Option<hakocluster::TailerMesh>,
        tailer_cloud: Option<hakocluster::TailerCloud>,
        knobs: Option<&ClusterKnobs>,
        member_engine: Option<&hakobackend_db_hako::EngineKnobs>,
    ) -> Result<Self, AppError> {
        let paths: Vec<&str> = dirs
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if paths.is_empty() {
            return Err(AppError::Internal("cluster driver needs ≥1 data dir".into()));
        }
        // ponytail: socket dir is a SIBLING named "<first-dir>.sync" -
        // never inside a data dir (Hako lists child dirs as collections,
        // so it would surface as a phantom collection), and unique per
        // cluster (parallel tests + multi-tenant boxes share nothing).
        let sock_dir = std::path::PathBuf::from(
            format!("{}.sync", paths[0].trim_end_matches('/')),
        );
        let mut cfg = match knobs {
            Some(k) => k.to_cluster_config(sock_dir, paths.len(), member_engine)?,
            None => {
                let mut c = hakocluster::ClusterConfig::default();
                c.sock_dir = sock_dir;
                if let Some(eng) = member_engine {
                    c.member_config = Some(eng.to_hako_config()?);
                }
                c
            }
        };
        cfg.tailer_mesh = tailer_mesh;
        cfg.tailer_cloud = tailer_cloud;
        let cluster = hakocluster::Cluster::open_with_config(&paths, cfg)
            .map_err(AppError::Internal)?;
        let members = cluster
            .instances()
            .into_iter()
            .map(hakobackend_db_hako::HakoDb::from_db)
            .collect();
        Ok(Self { cluster, members, promote_lock: tokio::sync::Mutex::new(()) })
    }

    /// Designated writer (all mutations + exact reads route here).
    fn writer(&self) -> &hakobackend_db_hako::HakoDb {
        &self.members[self.cluster.writer_index()]
    }

    /// Member count.
    pub fn instance_count(&self) -> usize {
        self.members.len()
    }

    /// Reads served per instance (fan-out accounting for ops).
    pub fn read_counts(&self) -> Vec<u64> {
        self.cluster.read_counts()
    }

    /// Flush every member to disk (durability fan-out for Manual mode and
    /// deterministic tests — the socket tailer only sees flushed bytes).
    pub async fn flush(&self) -> Result<(), AppError> {
        for m in &self.members {
            m.flush().await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl hakobackend_core::Database for ClusterDb {
    fn capabilities(&self) -> Capabilities {
        // Soft delete stays off at the cluster surface: retention records
        // are per-replica (each member sweeps its own), so restore through
        // the writer alone would miss the others (issue #63).
        let mut caps = self.writer().capabilities();
        caps.supports_soft_delete = false;
        caps
    }

    async fn ensure_collection(&self, path: &str) -> Result<(), AppError> {
        self.writer().ensure_collection(path).await
    }

    async fn list_collections(&self) -> Result<Vec<String>, AppError> {
        self.writer().list_collections().await
    }

    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let index = self.cluster.read_index();
        let out = self.members[index].get(collection, id).await;
        if out.is_ok() {
            // Fan-out accounting lives here (member handles carry no
            // counters of their own).
            self.cluster.note_read(index);
        }
        out
    }

    async fn doc_version(&self, collection: &str, id: &str) -> Result<Option<u64>, AppError> {
        // Same sticky member as get (a version from another member could
        // disagree inside the lag window; reads and their ETags stay on
        // one member per request).
        let index = self.cluster.read_index();
        let out = self.members[index].doc_version(collection, id).await;
        if out.is_ok() {
            self.cluster.note_read(index);
        }
        out
    }

    async fn get_json(
        &self,
        collection: &str,
        id: &str,
    ) -> Result<Option<hakobackend_core::RawDoc>, AppError> {
        let index = self.cluster.read_index();
        let out = self.members[index].get_json(collection, id).await;
        if out.is_ok() {
            self.cluster.note_read(index);
        }
        out
    }

    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
        let index = self.cluster.read_index();
        let out = self.members[index].list(collection, q).await;
        if out.is_ok() {
            self.cluster.note_read(index);
        }
        out
    }

    async fn insert(&self, collection: &str, doc: Doc) -> Result<Doc, AppError> {
        self.writer().insert(collection, doc).await
    }

    async fn set(
        &self,
        collection: &str,
        id: &str,
        doc: Doc,
        merge: bool,
    ) -> Result<Doc, AppError> {
        self.writer().set(collection, id, doc, merge).await
    }

    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.writer().delete(collection, id).await
    }

    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        self.writer().count(collection, q).await
    }

    // Exact aggregates route to the writer like count (trait defaults
    // would list-reduce over a random member and lag behind writes).
    async fn sum(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.writer().sum(collection, field, q).await
    }

    async fn avg(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.writer().avg(collection, field, q).await
    }

    async fn min(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.writer().min(collection, field, q).await
    }

    async fn max(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.writer().max(collection, field, q).await
    }

    async fn count_distinct(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
    ) -> Result<f64, AppError> {
        self.writer().count_distinct(collection, field, q).await
    }

    async fn delete_force(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.writer().delete_force(collection, id).await
    }

    /// Archive move (#38): delegate to the writer (source of truth for
    /// writes; the engine relocate replicates like any writer write).
    /// Load/unload stay refused: lazy residency is a per-instance engine
    /// concern with no cluster-wide meaning (trait default).
    async fn relocate(
        &self,
        src: &str,
        dst: &str,
        ids: &[String],
    ) -> Result<(Vec<String>, Vec<String>), AppError> {
        self.writer().relocate(src, dst, ids).await
    }

    async fn subscribe(
        &self,
        collection: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        self.writer().subscribe(collection).await
    }

    async fn create_index(
        &self,
        collection: &str,
        spec: &IndexSpec,
    ) -> Result<IndexInfo, AppError> {
        // ponytail: DDL fans out to every member — socket_sync replicates
        // data ops, never index definitions, so writer-only DDL would leave
        // replicas planning full scans. First member's answer is returned
        // (identical shape everywhere).
        let mut out = None;
        for m in &self.members {
            let info = m.create_index(collection, spec).await?;
            if out.is_none() {
                out = Some(info);
            }
        }
        out.ok_or_else(|| AppError::Internal("no cluster members".into()))
    }

    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
        self.writer().list_indexes(collection).await
    }

    async fn create_vector_index(
        &self,
        collection: &str,
        spec: &VectorIndexSpec,
    ) -> Result<IndexInfo, AppError> {
        // Same DDL fan-out rule as create_index (definitions never replicate).
        let mut out = None;
        for m in &self.members {
            let info = m.create_vector_index(collection, spec).await?;
            if out.is_none() {
                out = Some(info);
            }
        }
        out.ok_or_else(|| AppError::Internal("no cluster members".into()))
    }

    async fn vector_search(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        metric: hakobackend_core::VectorMetric,
    ) -> Result<Vec<hakobackend_core::ScoredDoc>, AppError> {
        // Reads go to the writer (native when the writer is HakoDb).
        self.writer().vector_search(collection, field, query, k, metric).await
    }

    // #87: filtered lanes + hybrid delegate to the writer like the
    // unfiltered reads above (hybrid_search itself was missing here —
    // the trait default rejected it; delegating fixes both lanes).
    #[allow(clippy::too_many_arguments)]
    async fn vector_search_filtered(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        metric: VectorMetric,
        filters: &QueryOptions,
        max_distance: Option<f64>,
    ) -> Result<Vec<ScoredDoc>, AppError> {
        self.writer()
            .vector_search_filtered(collection, field, query, k, metric, filters, max_distance)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn hybrid_search(
        &self,
        collection: &str,
        text_field: &str,
        text_query: &str,
        vec_field: &str,
        query: &[f32],
        k: usize,
        rrf_k: usize,
    ) -> Result<Vec<HybridDoc>, AppError> {
        self.writer()
            .hybrid_search(collection, text_field, text_query, vec_field, query, k, rrf_k)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn hybrid_search_filtered(
        &self,
        collection: &str,
        text_field: &str,
        text_query: &str,
        vec_field: &str,
        query: &[f32],
        k: usize,
        rrf_k: usize,
        filters: &QueryOptions,
    ) -> Result<Vec<HybridDoc>, AppError> {
        self.writer()
            .hybrid_search_filtered(collection, text_field, text_query, vec_field, query, k, rrf_k, filters)
            .await
    }

    async fn vector_search_batch(
        &self,
        collection: &str,
        field: &str,
        queries: &[Vec<f32>],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<Vec<ScoredDoc>>, AppError> {
        self.writer().vector_search_batch(collection, field, queries, k, metric).await
    }

    async fn engine_explain(&self, collection: &str, q: &QueryOptions) -> Result<serde_json::Value, AppError> {
        self.writer().engine_explain(collection, q).await
    }

    async fn vector_index_ready(&self, collection: &str, field: &str) -> Result<bool, AppError> {
        self.writer().vector_index_ready(collection, field).await
    }

    // Schemas live on the writer (the gate applies where writes land).
    async fn set_schema(&self, collection: &str, schema: &hakobackend_core::CollectionSchema) -> Result<(), AppError> {
        self.writer().set_schema(collection, schema).await
    }
    async fn get_schema(&self, collection: &str) -> Result<Option<hakobackend_core::CollectionSchema>, AppError> {
        self.writer().get_schema(collection).await
    }
    async fn clear_schema(&self, collection: &str) -> Result<(), AppError> {
        self.writer().clear_schema(collection).await
    }
    async fn list_schemas(&self) -> Result<std::collections::HashMap<String, hakobackend_core::CollectionSchema>, AppError> {
        self.writer().list_schemas().await
    }

    async fn join(
        &self,
        collection: &str,
        q: &QueryOptions,
        spec: &hakobackend_core::JoinSpec,
    ) -> Result<Vec<hakobackend_core::JoinRow>, AppError> {
        // Writer is source of truth (its HakoDb override takes the
        // native engine join lanes).
        self.writer().join(collection, q, spec).await
    }

    async fn group_aggregation(
        &self,
        collection: &str,
        group_field: &str,
        ops: &[hakobackend_core::AggOp],
        q: &QueryOptions,
    ) -> Result<Vec<hakobackend_core::GroupAggRow>, AppError> {
        // Writer is source of truth for aggregates (exactness rule); its
        // HakoDb override takes the native COUNT lane when eligible.
        self.writer().group_aggregation(collection, group_field, ops, q).await
    }

    // Engine admin (#100): writer-exact reads + writer mutations (DDL
    // fan-out only where definitions must exist on every member —
    // backup/flush/compact are per-member storage ops; the writer is
    // the source of truth, so they route there like reads).
    async fn patch_where(
        &self,
        collection: &str,
        filters: &[hakobackend_core::Filter],
        patch: &serde_json::Value,
    ) -> Result<u64, AppError> {
        self.writer().patch_where(collection, filters, patch).await
    }
    async fn delete_where(
        &self,
        collection: &str,
        filters: &[hakobackend_core::Filter],
    ) -> Result<u64, AppError> {
        self.writer().delete_where(collection, filters).await
    }
    async fn engine_stats(&self) -> Result<serde_json::Value, AppError> {
        self.writer().engine_stats().await
    }
    async fn hql_classify(&self, script: &str) -> Result<Vec<HqlStmtInfo>, AppError> {
        self.writer().hql_classify(script).await
    }
    async fn hql_execute(&self, script: &str, params: serde_json::Value) -> Result<Vec<serde_json::Value>, AppError> {
        self.writer().hql_execute(script, params).await
    }
    async fn cluster_info(&self) -> Result<hakobackend_core::ClusterInfo, AppError> {
        Ok(hakobackend_core::ClusterInfo {
            members: self.cluster.instance_count(),
            writer_index: self.cluster.writer_index(),
            epoch: self.cluster.epoch(),
            read_counts: self.cluster.read_counts(),
            peer_count: self.cluster.peer_count(),
        })
    }
    async fn cluster_epoch(&self) -> Result<u64, AppError> {
        Ok(self.cluster.epoch())
    }
    async fn cluster_promote(&self, index: usize) -> Result<u64, AppError> {
        let _guard = self.promote_lock.lock().await;
        self.cluster
            .promote(index)
            .map_err(AppError::BadRequest)
    }
    async fn cluster_refresh_health(&self) -> Result<(), AppError> {
        self.cluster.refresh_health();
        Ok(())
    }
    async fn cluster_health(&self) -> Result<Vec<hakobackend_core::ReplicaHealthInfo>, AppError> {
        Ok(self
            .cluster
            .refresh_health()
            .into_iter()
            .map(|h| hakobackend_core::ReplicaHealthInfo {
                index: h.index,
                lag_versions: h.lag_versions,
                healthy: h.healthy,
            })
            .collect())
    }
    async fn collection_stats(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.writer().collection_stats(collection).await
    }
    async fn effective_config(&self) -> Result<serde_json::Value, AppError> {
        self.writer().effective_config().await
    }
    async fn indexes_ready(&self) -> Result<bool, AppError> {
        self.writer().indexes_ready().await
    }
    async fn drop_collection(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.writer().drop_collection(collection).await
    }
    async fn rename_collection(&self, from: &str, to: &str) -> Result<serde_json::Value, AppError> {
        self.writer().rename_collection(from, to).await
    }
    async fn reset_collection(&self, collection: &str) -> Result<u64, AppError> {
        self.writer().reset_collection(collection).await
    }
    async fn engine_flush(&self) -> Result<(), AppError> {
        // Every member, not just the writer (#234): the replicas buffer
        // their own writes, and the socket tailer only ships flushed
        // bytes — a flush that skips the replicas loses the replica's
        // buffer on the next boot and ships stale bytes to the peer.
        self.flush().await
    }
    async fn engine_compact(&self, collection: Option<&str>) -> Result<(), AppError> {
        self.writer().engine_compact(collection).await
    }
    async fn engine_vacuum(&self, collection: &str) -> Result<(), AppError> {
        self.writer().engine_vacuum(collection).await
    }
    async fn engine_backup(&self, dest: &str) -> Result<(), AppError> {
        self.writer().engine_backup(dest).await
    }

    async fn create_traverse_index(
        &self,
        collection: &str,
    ) -> Result<IndexInfo, AppError> {
        // Same DDL fan-out rule as create_index/vector (definitions never
        // replicate; every member tracks locally).
        let mut out = None;
        for m in &self.members {
            let info = m.create_traverse_index(collection).await?;
            if out.is_none() {
                out = Some(info);
            }
        }
        out.ok_or_else(|| AppError::Internal("no cluster members".into()))
    }

    async fn traverse_search(
        &self,
        collection: &str,
        doc_id: &str,
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        max_depth: usize,
        k: usize,
        opts: &hakobackend_core::TraverseOptions,
    ) -> Result<Vec<hakobackend_core::PathHit>, AppError> {
        // Reads go to the writer (native when the writer is HakoDb).
        self.writer().traverse_search(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts).await
    }

    async fn simple_paths(
        &self,
        collection: &str,
        doc_id: &str,
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        max_depth: usize,
        k: usize,
        opts: &hakobackend_core::TraverseOptions,
    ) -> Result<Vec<hakobackend_core::PathHit>, AppError> {
        self.writer().simple_paths(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts).await
    }

    async fn graph_analysis(
        &self,
        collection: &str,
        analysis: &str,
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        opts: &hakobackend_core::TraverseOptions,
    ) -> Result<serde_json::Value, AppError> {
        self.writer().graph_analysis(collection, analysis, direction, edge, via_edge, weight_field, opts).await
    }

    async fn graph_pagerank(
        &self,
        collection: &str,
        seeds: &[String],
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        damping: f64,
        top: usize,
    ) -> Result<Vec<hakobackend_core::PagerankRow>, AppError> {
        // Reads go to the writer (native when the writer is HakoDb);
        // was missing — the trait default rejected pagerank on clusters.
        self.writer().graph_pagerank(collection, seeds, direction, edge, via_edge, damping, top).await
    }

    async fn subgraph(
        &self,
        collection: &str,
        seed_id: &str,
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        max_depth: usize,
    ) -> Result<serde_json::Value, AppError> {
        self.writer().subgraph(collection, seed_id, direction, edge, via_edge, max_depth).await
    }

    async fn subgraph_projected(
        &self,
        collection: &str,
        seed_id: &str,
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        max_depth: usize,
        fields: Option<Vec<String>>,
    ) -> Result<serde_json::Value, AppError> {
        self.writer().subgraph_projected(collection, seed_id, direction, edge, via_edge, max_depth, fields).await
    }

    async fn create_edge_index(
        &self,
        collection: &str,
    ) -> Result<IndexInfo, AppError> {
        // Same DDL fan-out rule as create_traverse_index.
        let mut out = None;
        for m in &self.members {
            let info = m.create_edge_index(collection).await?;
            if out.is_none() {
                out = Some(info);
            }
        }
        out.ok_or_else(|| AppError::Internal("no cluster members".into()))
    }

    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        // Same DDL fan-out rule as create_index.
        for m in &self.members {
            m.drop_index(collection, name).await?;
        }
        Ok(())
    }

    async fn run_transaction(&self, ops: Vec<TxOp>) -> Result<Vec<TxOut>, AppError> {
        self.writer().run_transaction(ops).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hakobackend_core::Database;

    fn tmp(label: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("hakoclusterdrv-{label}-{nanos}-{}", std::process::id()))
            .to_string_lossy()
            .into_owned()
    }

    fn doc(id: &str) -> Doc {
        let mut data = std::collections::HashMap::new();
        data.insert("v".to_string(), serde_json::json!(id));
        Doc { id: id.to_string(), data }
    }

    #[test]
    fn cluster_knobs_mapping_and_validation() {
        let sd = std::path::PathBuf::from("/tmp/x.sync");
        // Defaults ride through untouched.
        let cfg = ClusterKnobs::default().to_cluster_config(sd.clone(), 2, None).unwrap();
        assert!(matches!(cfg.durability_mode, hakodb::config::DurabilityMode::Interval));
        // Full mapping incl. clamp + lag-disable + member config.
        let knobs = ClusterKnobs {
            durability_mode: Some("always".into()),
            group_commit_interval_ms: Some(999_999),
            stagger: Some("per_instance".into()),
            per_instance_intervals: Some(vec![5, 7]),
            max_replica_lag_versions: Some(0),
            ..Default::default()
        };
        let eng = hakobackend_db_hako::EngineKnobs { query_workers: Some(2), ..Default::default() };
        let cfg = knobs.to_cluster_config(sd.clone(), 2, Some(&eng)).unwrap();
        assert!(matches!(cfg.durability_mode, hakodb::config::DurabilityMode::Always));
        assert_eq!(cfg.group_commit_interval_ms, 30_000, "engine clamp applies");
        assert!(matches!(cfg.stagger, hakocluster::StaggerPolicy::PerInstance(ref v) if v == &vec![5, 7]));
        assert_eq!(cfg.max_replica_lag_versions, None, "0 disables the guard");
        assert_eq!(cfg.member_config.expect("member config").query_workers, 2);
        // Loud rejections: unknown enums, per-instance count mismatch,
        // manual<->rotation mismatch (both directions).
        let bad = ClusterKnobs { durability_mode: Some("turbo".into()), ..Default::default() };
        assert!(bad.to_cluster_config(sd.clone(), 2, None).is_err());
        let bad = ClusterKnobs { stagger: Some("per_instance".into()), per_instance_intervals: Some(vec![5]), ..Default::default() };
        assert!(bad.to_cluster_config(sd.clone(), 2, None).is_err());
        let bad = ClusterKnobs { durability_mode: Some("manual".into()), ..Default::default() };
        assert!(bad.to_cluster_config(sd.clone(), 2, None).is_err(), "manual needs manual_rotation");
        let bad = ClusterKnobs { stagger: Some("manual_rotation".into()), ..Default::default() };
        assert!(bad.to_cluster_config(sd.clone(), 2, None).is_err(), "manual_rotation needs manual");
        let ok = ClusterKnobs {
            durability_mode: Some("manual".into()),
            stagger: Some("manual_rotation".into()),
            ..Default::default()
        };
        assert!(ok.to_cluster_config(sd, 2, None).is_ok());
    }

    #[test]
    fn open_rejects_empty_dirs() {
        assert!(ClusterDb::open("").is_err());
        assert!(ClusterDb::open("  , ").is_err());
    }

    #[test]
    fn open_with_tailer_rejects_both_lanes() {
        // Fail-closed before anything opens (all platforms — the
        // validation runs ahead of the unix gate).
        let mesh = hakocluster::TailerMesh {
            name: "t".into(),
            room_key: "k".into(),
            port: 0,
        };
        let cloud = hakocluster::TailerCloud {
            client_id: "t".into(),
            auth_token: "a".into(),
            mode: hakocluster::TailerCloudMode::Client {
                room_name: "r".into(),
                room_key: "k".into(),
                server_url: "ws://127.0.0.1:9".into(),
            },
        };
        let dir = tmp("bothlanes");
        match ClusterDb::open_with_tailer(&dir, Some(mesh), Some(cloud)) {
            Ok(_) => panic!("mesh+cloud must not coexist"),
            Err(e) => assert!(e.to_string().contains("exclusive"), "unexpected: {e}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cluster admin surface (#37): info snapshot, serialised promote
    /// (epoch bumps, writer flips, out-of-range is a loud 400), driven
    /// health rows.
    #[cfg(unix)]
    #[tokio::test]
    async fn cluster_admin_info_promote_health() {
        use hakobackend_core::Database as _;
        let a = tmp("adm-a");
        let b = tmp("adm-b");
        let db = ClusterDb::open(&format!("{a},{b}")).unwrap();
        let info = db.cluster_info().await.unwrap();
        assert_eq!(info.members, 2);
        assert_eq!(info.writer_index, 0);
        let e0 = info.epoch;
        assert_eq!(info.read_counts.len(), 2);
        let e1 = db.cluster_promote(1).await.unwrap();
        assert_eq!(e1, e0 + 1);
        assert_eq!(db.cluster_epoch().await.unwrap(), e1);
        assert_eq!(db.cluster_info().await.unwrap().writer_index, 1);
        assert!(matches!(db.cluster_promote(9).await, Err(AppError::BadRequest(_))));
        let health = db.cluster_health().await.unwrap();
        assert_eq!(health.len(), 2);
        assert!(health.iter().any(|h| h.index == 1 && h.healthy));
        db.cluster_refresh_health().await.unwrap();
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
        let _ = std::fs::remove_dir_all(format!("{a}.sync"));
    }

    /// Relocate delegates to the writer (#38); lazy load/unload stay refused.
    #[tokio::test]
    async fn relocate_delegates_to_writer() {
        let dir = tmp("relocate38");
        let db = ClusterDb::open(&dir).unwrap();
        db.set("src", "a", doc("a"), false).await.unwrap();
        db.set("src", "b", doc("b"), false).await.unwrap();
        let (moved, missing) = db.relocate("src", "dst", &["a".into(), "zz".into()]).await.unwrap();
        assert_eq!(moved, vec!["a".to_string()]);
        assert_eq!(missing, vec!["zz".to_string()]);
        assert!(db.get("dst", "a").await.unwrap().is_some());
        assert!(db.get("src", "a").await.unwrap().is_none());
        assert!(db.get("src", "b").await.unwrap().is_some());
        // Lazy residency has no cluster-wide meaning: still refused.
        assert!(matches!(db.load_collection("src").await, Err(AppError::BadRequest(_))));
        assert!(matches!(db.unload_collection("src").await, Err(AppError::BadRequest(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn single_node_roundtrip() {
        let dir = tmp("solo");
        let db = ClusterDb::open(&dir).unwrap();
        assert_eq!(db.instance_count(), 1);
        db.insert("c", doc("k1")).await.unwrap();
        let got = db.get("c", "k1").await.unwrap().unwrap();
        assert_eq!(got.id, "k1");
        assert_eq!(db.count("c", &Default::default()).await.unwrap(), 1);
        assert_eq!(db.read_counts(), vec![1]);
        db.delete("c", "k1").await.unwrap();
        assert!(db.get("c", "k1").await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(format!("{dir}.sync"));
    }

    /// graph_pagerank delegates to the writer (was missing: the trait
    /// default rejected pagerank on clusters despite native support).
    #[tokio::test]
    async fn pagerank_delegates_to_writer() {
        let dir = tmp("pr");
        let db = ClusterDb::open(&dir).unwrap();
        db.insert("c", doc("a")).await.unwrap();
        let rows = db
            .graph_pagerank("c", &[], hakobackend_core::TraverseDirection::Outgoing, None, None, 0.85, 0)
            .await
            .unwrap();
        assert!(rows.iter().all(|r| r.node == "c/a"), "unexpected rows: {rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(format!("{dir}.sync"));
    }

    /// Fan-out serves reads across members (distribution, not just
    /// correctness — the whole point of the driver).
    #[cfg(unix)]
    #[tokio::test]
    async fn fanout_spreads_reads() {
        let a = tmp("f-a");
        let b = tmp("f-b");
        let db = ClusterDb::open(&format!("{a},{b}")).unwrap();
        assert_eq!(db.instance_count(), 2);
        db.insert("c", doc("k1")).await.unwrap();
        // Flush so the socket tailer sees the write, then poll until the
        // replica converged (fan-out reads may land anywhere).
        db.flush().await.unwrap();
        // Two consecutive hits cover both members under round-robin; a
        // member that returned the doc keeps it (versions only advance,
        // nothing deletes here), so from here every read hits.
        let t = std::time::Instant::now();
        loop {
            let a = db.get("c", "k1").await.unwrap().is_some();
            let b = db.get("c", "k1").await.unwrap().is_some();
            if a && b {
                break;
            }
            assert!(
                t.elapsed() < std::time::Duration::from_secs(15),
                "replica never converged"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        for _ in 0..30 {
            assert!(db.get("c", "k1").await.unwrap().is_some());
        }
        let counts = db.read_counts();
        // Spread proof needs both members serving, not an exact total
        // (the convergence gate above consumes a few reads itself).
        assert!(counts.iter().sum::<u64>() >= 30, "reads served: {counts:?}");
        assert!(counts.iter().all(|&c| c > 0), "reads spread: {counts:?}");
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
        let _ = std::fs::remove_dir_all(format!("{a}.sync"));
    }
}
