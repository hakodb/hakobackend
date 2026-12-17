//! TTL (`__ttl_at`) + decorator DB: uniform expiry on every driver.
//!
//! Convention (no engine support needed): a document carrying numeric
//! `__ttl_at` (microsecond epoch, same clock as `_time`) is dead past that
//! instant. [`TtlDb`] wraps any `Database` and filters the dead in `get` /
//! `list` / `count` / `subscribe`-time snapshots; [`sweep_once`] physically
//! deletes them (which emits normal watch `Remove` events downstream).
//!
//! Docs without the field are immortal — zero behavior change for them.

use std::sync::Arc;
use std::time::Duration;

use super::{agg_number, AppError, Capabilities, Change, CollectionSchema, Database, Doc, Filter, FilterOp, HybridDoc, IndexInfo, IndexSpec, JoinRow, JoinSpec, PagerankRow, PathHit, QueryOptions, RawDoc, RestoreRecord, ScoredDoc, TraverseDirection, TraverseOptions, VectorIndexSpec, VectorMetric};

/// Expiry field: microsecond epoch. Values that are not positive integers
/// are ignored (doc stays immortal) — fail-open on malformed stamps.
pub const TTL_FIELD: &str = "__ttl_at";

pub fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// True when the doc carries a past `__ttl_at`.
pub fn is_expired(doc: &Doc) -> bool {
    doc.data
        .get(TTL_FIELD)
        .and_then(|v| v.as_i64())
        .is_some_and(|t| t > 0 && t <= now_micros())
}

/// Byte scan for the quoted expiry key inside pre-serialized JSON. The key
/// is engine-emitted adjacent to its colon (`"__ttl_at":`), so a plain
/// window search is exact for real fields; a string *value* containing the
/// same text only triggers the safe fallback.
fn contains_ttl_key(json: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"\"__ttl_at\"";
    json.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

/// Aggregates ignore paging at the trait level too (the server clears it,
/// but direct callers may not — a limit must never shrink a total).
fn unpaged(q: &QueryOptions) -> QueryOptions {
    let mut q = q.clone();
    q.limit = None;
    q.offset = None;
    q
}

/// Expired-candidate subset: caller's filters AND positive-int `__ttl_at`
/// <= now. Candidates are ALWAYS re-verified in Rust via [`is_expired`]
/// (exact): malformed stamps that happen to match natively (floats,
/// numeric strings, bools) are immortal, so they stay in the total —
/// exactly as the convention demands.
fn expired_query(q: &QueryOptions) -> QueryOptions {
    let mut eq = unpaged(q);
    eq.filters.push(Filter { field: TTL_FIELD.into(), op: FilterOp::Gt, value: serde_json::json!(0) });
    eq.filters.push(Filter {
        field: TTL_FIELD.into(),
        op: FilterOp::Lte,
        value: serde_json::json!(now_micros()),
    });
    eq
}

/// Decorator: identical behavior to the inner driver except the dead are
/// filtered. All gateway paths go through `Arc<dyn Database>`, so wrapping
/// once at startup covers CRUD, batch, aggregates, groups, and realtime.
pub struct TtlDb<D: Database> {
    inner: D,
}

impl<D: Database> TtlDb<D> {
    pub fn new(inner: D) -> Self {
        Self { inner }
    }

    /// Exact expired-doc count for the subset: fetch the (sweep-kept-small)
    /// candidates, verify each in Rust via [`is_expired`]. Malformed stamps
    /// matching natively stay out of this number (they're immortal).
    async fn expired_count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        Ok(self
            .inner
            .list(collection, &expired_query(q))
            .await?
            .iter()
            .filter(|d| is_expired(d))
            .count() as u64)
    }

    /// Exact (expired numeric sum, expired count) for sum/avg correction.
    async fn expired_stats(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
    ) -> Result<(f64, u64), AppError> {
        let mut sum = 0.0;
        let mut n = 0u64;
        for d in self.inner.list(collection, &expired_query(q)).await? {
            if is_expired(&d) {
                n += 1;
                sum += d.data.get(field).and_then(agg_number).unwrap_or(0.0);
            }
        }
        Ok((sum, n))
    }
}

#[async_trait::async_trait]
impl<D: Database + Send + Sync> Database for TtlDb<D> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn ensure_collection(&self, path: &str) -> Result<(), AppError> {
        self.inner.ensure_collection(path).await
    }
    async fn list_collections(&self) -> Result<Vec<String>, AppError> {
        self.inner.list_collections().await
    }
    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        Ok(self.inner.get(collection, id).await?.filter(|d| !is_expired(d)))
    }
    /// Raw fast path with the TTL gate preserved: docs carrying the expiry
    /// field fall back to the filtered `get` (rare by design); the immortal
    /// common case streams through untouched. Substring match is exact on
    /// the quoted key (`"__ttl_at"`), so a false positive only costs a slow
    /// path, never a wrong body. `doc_version` stays None here: an expired
    /// doc never bumps its version, so a pre-fetch 304 could resurrect the
    /// dead — post-fetch ETags (from `RawDoc.version`) are still served.
    async fn get_json(&self, collection: &str, id: &str) -> Result<Option<RawDoc>, AppError> {
        let raw = self.inner.get_json(collection, id).await?;
        Ok(raw.filter(|r| !contains_ttl_key(&r.json_inner)))
    }
    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
        Ok(self
            .inner
            .list(collection, q)
            .await?
            .into_iter()
            .filter(|d| !is_expired(d))
            .collect())
    }
    async fn insert(&self, collection: &str, doc: Doc) -> Result<Doc, AppError> {
        self.inner.insert(collection, doc).await
    }
    async fn set(&self, collection: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError> {
        self.inner.set(collection, id, doc, merge).await
    }
    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        Ok(self.inner.delete(collection, id).await?.filter(|d| !is_expired(d)))
    }
    async fn delete_force(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        Ok(self
            .inner
            .delete_force(collection, id)
            .await?
            .filter(|d| !is_expired(d)))
    }
    async fn restore(&self, collection: &str, id: &str) -> Result<Doc, AppError> {
        self.inner.restore(collection, id).await
    }
    async fn restore_available(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        self.inner.restore_available(collection).await
    }
    async fn delete_queue(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        self.inner.delete_queue(collection).await
    }
    async fn sweep_now(&self) -> Result<u64, AppError> {
        self.inner.sweep_now().await
    }
    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        // COUNT(*) can't see the convention — unless the inner driver does
        // native aggregation, in which case total−expired (both native, no
        // doc fetch; exact — see expired_query). Otherwise count the
        // filtered list. Slower on huge collections — sweep keeps them small.
        if !self.inner.capabilities().supports_native_aggregation {
            return Ok(self.list(collection, q).await?.len() as u64);
        }
        let total = self.inner.count(collection, &unpaged(q)).await?;
        Ok(total.saturating_sub(self.expired_count(collection, q).await?))
    }
    /// Native sum minus the exact expired subset (see `expired_query` below).
    /// Legacy drivers take the trait default (list + reduce, unchanged).
    async fn sum(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        if !self.inner.capabilities().supports_native_aggregation {
            return Ok(self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(agg_number))
                .sum());
        }
        let total = self.inner.sum(collection, field, &unpaged(q)).await?;
        let (exp_sum, _) = self.expired_stats(collection, field, q).await?;
        Ok(total - exp_sum)
    }
    async fn avg(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        // Denominator must be the LIVE NUMERIC count: the old native
        // shortcut subtracted expired DOC count from total doc count,
        // skewing averages whenever non-numeric docs matched. Go through
        // the expiry-filtered list (exact by construction).
        let nums: Vec<f64> = self
            .list(collection, q)
            .await?
            .iter()
            .filter_map(|d| d.data.get(field).and_then(agg_number))
            .collect();
        Ok(if nums.is_empty() {
            0.0
        } else {
            nums.iter().sum::<f64>() / nums.len() as f64
        })
    }
    /// Join (#88): forward to the inner driver (native lanes on hako),
    /// then drop rows whose outer or inner doc is expired/dead — the
    /// joined rows are materialized results, so post-filtering point
    /// gets keep expiry exact (unlike aggregates, no scan needed).
    async fn join(
        &self,
        collection: &str,
        q: &QueryOptions,
        spec: &JoinSpec,
    ) -> Result<Vec<JoinRow>, AppError> {
        let rows = self.inner.join(collection, q, spec).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if self.get(collection, &r.outer.id).await?.is_some()
                && self.get(&spec.collection, &r.inner.id).await?.is_some()
            {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// Collection schemas (#156): plain forwarding (no expiry
    /// semantics); the inner driver's gate enforces on writes.
    async fn set_schema(&self, collection: &str, schema: &CollectionSchema) -> Result<(), AppError> {
        self.inner.set_schema(collection, schema).await
    }
    async fn get_schema(&self, collection: &str) -> Result<Option<CollectionSchema>, AppError> {
        self.inner.get_schema(collection).await
    }
    async fn clear_schema(&self, collection: &str) -> Result<(), AppError> {
        self.inner.clear_schema(collection).await
    }
    async fn list_schemas(&self) -> Result<std::collections::HashMap<String, CollectionSchema>, AppError> {
        self.inner.list_schemas().await
    }

    async fn subscribe(
        &self,
        collection: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        self.inner.subscribe(collection).await
    }
    async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError> {
        self.inner.create_index(collection, spec).await
    }
    // Vector/graph forwards: without these the trait defaults shadow the
    // inner driver's native implementations for every production-wired
    // handle (all drivers are wrapped in TtlDb at startup). Search hits
    // carry docs, so expired docs are filtered exactly like `get`/`list`;
    // pagerank rows and subgraph JSON carry no gateway doc payloads to
    // filter against here and pass through untouched.
    async fn create_traverse_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        self.inner.create_traverse_index(collection).await
    }
    async fn create_edge_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        self.inner.create_edge_index(collection).await
    }
    async fn traverse_search(
        &self,
        collection: &str,
        doc_id: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        max_depth: usize,
        k: usize,
        opts: &TraverseOptions,
    ) -> Result<Vec<PathHit>, AppError> {
        Ok(self
            .inner
            .traverse_search(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
    async fn create_vector_index(&self, collection: &str, spec: &VectorIndexSpec) -> Result<IndexInfo, AppError> {
        self.inner.create_vector_index(collection, spec).await
    }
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
        Ok(self
            .inner
            .hybrid_search(collection, text_field, text_query, vec_field, query, k, rrf_k)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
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
        Ok(self
            .inner
            .hybrid_search_filtered(collection, text_field, text_query, vec_field, query, k, rrf_k, filters)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
    async fn graph_pagerank(
        &self,
        collection: &str,
        seeds: &[String],
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        damping: f64,
        top: usize,
    ) -> Result<Vec<PagerankRow>, AppError> {
        self.inner
            .graph_pagerank(collection, seeds, direction, edge, via_edge, damping, top)
            .await
    }
    async fn subgraph(
        &self,
        collection: &str,
        seed_id: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        max_depth: usize,
    ) -> Result<serde_json::Value, AppError> {
        self.inner
            .subgraph(collection, seed_id, direction, edge, via_edge, max_depth)
            .await
    }
    async fn vector_search(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<ScoredDoc>, AppError> {
        Ok(self
            .inner
            .vector_search(collection, field, query, k, metric)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
    async fn simple_paths(
        &self,
        collection: &str,
        doc_id: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        max_depth: usize,
        k: usize,
        opts: &TraverseOptions,
    ) -> Result<Vec<PathHit>, AppError> {
        Ok(self
            .inner
            .simple_paths(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
    async fn graph_analysis(
        &self,
        collection: &str,
        analysis: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        opts: &TraverseOptions,
    ) -> Result<serde_json::Value, AppError> {
        self.inner.graph_analysis(collection, analysis, direction, edge, via_edge, weight_field, opts).await
    }
    async fn subgraph_projected(
        &self,
        collection: &str,
        seed_id: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        max_depth: usize,
        fields: Option<Vec<String>>,
    ) -> Result<serde_json::Value, AppError> {
        self.inner.subgraph_projected(collection, seed_id, direction, edge, via_edge, max_depth, fields).await
    }
    // #87 filtered lane (see PR #93): forwards native, expiry-filtered hits.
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
        Ok(self
            .inner
            .vector_search_filtered(collection, field, query, k, metric, filters, max_distance)
            .await?
            .into_iter()
            .filter(|h| !is_expired(&h.doc))
            .collect())
    }
    async fn vector_search_batch(
        &self,
        collection: &str,
        field: &str,
        queries: &[Vec<f32>],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<Vec<ScoredDoc>>, AppError> {
        Ok(self
            .inner
            .vector_search_batch(collection, field, queries, k, metric)
            .await?
            .into_iter()
            .map(|hits| hits.into_iter().filter(|h| !is_expired(&h.doc)).collect())
            .collect())
    }
    async fn engine_explain(&self, collection: &str, q: &QueryOptions) -> Result<serde_json::Value, AppError> {
        self.inner.engine_explain(collection, q).await
    }
    async fn vector_index_ready(&self, collection: &str, field: &str) -> Result<bool, AppError> {
        self.inner.vector_index_ready(collection, field).await
    }
    // Engine admin (#100): pure passthrough — these are engine-level
    // operations; TTL expiry is a read-view convention, not storage.
    async fn engine_stats(&self) -> Result<serde_json::Value, AppError> {
        self.inner.engine_stats().await
    }
    async fn hql_classify(&self, script: &str) -> Result<Vec<crate::HqlStmtInfo>, AppError> {
        self.inner.hql_classify(script).await
    }
    async fn hql_execute(&self, script: &str, params: serde_json::Value) -> Result<Vec<serde_json::Value>, AppError> {
        // Same expiry convention as list/get: a positive-int `__ttl_at`
        // in the past hides the row; malformed stamps stay immortal.
        let now = now_micros();
        Ok(self
            .inner
            .hql_execute(script, params)
            .await?
            .into_iter()
            .filter(|row| {
                row.get(crate::ttl::TTL_FIELD)
                    .and_then(|v| v.as_i64())
                    .is_none_or(|ts| ts <= 0 || ts > now)
            })
            .collect())
    }
    async fn collection_stats(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.inner.collection_stats(collection).await
    }
    async fn effective_config(&self) -> Result<serde_json::Value, AppError> {
        self.inner.effective_config().await
    }
    async fn indexes_ready(&self) -> Result<bool, AppError> {
        self.inner.indexes_ready().await
    }
    async fn drop_collection(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.inner.drop_collection(collection).await
    }
    async fn rename_collection(&self, from: &str, to: &str) -> Result<serde_json::Value, AppError> {
        self.inner.rename_collection(from, to).await
    }
    async fn reset_collection(&self, collection: &str) -> Result<u64, AppError> {
        self.inner.reset_collection(collection).await
    }
    async fn engine_flush(&self) -> Result<(), AppError> {
        self.inner.engine_flush().await
    }
    async fn engine_compact(&self, collection: Option<&str>) -> Result<(), AppError> {
        self.inner.engine_compact(collection).await
    }
    async fn engine_vacuum(&self, collection: &str) -> Result<(), AppError> {
        self.inner.engine_vacuum(collection).await
    }
    async fn engine_backup(&self, dest: &str) -> Result<(), AppError> {
        self.inner.engine_backup(dest).await
    }
    // Bulk mutation (#103): intentionally NOT forwarded — the trait
    // default (list + transaction) runs over this decorator's
    // expiry-filtered list, so expired matches are neither mutated nor
    // counted. Native lanes serve direct-driver callers.
    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
        self.inner.list_indexes(collection).await
    }
    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        self.inner.drop_index(collection, name).await
    }
    async fn run_transaction(&self, ops: Vec<super::TxOp>) -> Result<Vec<super::TxOut>, AppError> {
        self.inner.run_transaction(ops).await
    }
    async fn relocate(&self, src: &str, dst: &str, ids: &[String]) -> Result<(Vec<String>, Vec<String>), AppError> {
        self.inner.relocate(src, dst, ids).await
    }
    async fn load_collection(&self, collection: &str) -> Result<(), AppError> {
        self.inner.load_collection(collection).await
    }
    async fn unload_collection(&self, collection: &str) -> Result<(), AppError> {
        self.inner.unload_collection(collection).await
    }
    async fn unloaded_collections(&self) -> Result<Vec<String>, AppError> {
        self.inner.unloaded_collections().await
    }
    async fn sweep_expired(&self, per_collection_cap: usize) -> Result<(usize, usize), AppError> {
        // Past our own filter: the inner list still sees the dead.
        self.inner.sweep_expired(per_collection_cap).await
    }
}

/// One sweep pass over every collection (skips internals). Deletions flow
/// through normal paths, so watchers see `Remove` events. Kept as a free
/// function so tests and CLIs can drive it without a server.
pub async fn sweep_once(
    db: &Arc<dyn Database>,
    per_collection_cap: usize,
) -> (usize, usize) {
    db.sweep_expired(per_collection_cap).await.unwrap_or_default()
}

/// Background sweeper: full pass every `interval`. Runs until the process
/// ends; each pass is bounded work (see `sweep_once`).
pub fn spawn_sweeper(db: Arc<dyn Database>, interval: Duration, per_collection_cap: usize) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            let (visited, deleted) = sweep_once(&db, per_collection_cap).await;
            if deleted > 0 {
                eprintln!("[ttl] sweep: {visited} collections, {deleted} expired deleted");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use crate::Database as _;
    use crate::IndexKind;

    fn doc(id: &str, ttl: Option<i64>) -> Doc {
        let mut data = HashMap::new();
        if let Some(t) = ttl {
            data.insert(TTL_FIELD.into(), serde_json::json!(t));
        }
        Doc { id: id.into(), data }
    }

    struct Mem {
        docs: std::sync::Mutex<HashMap<String, Doc>>,
    }

    #[async_trait::async_trait]
    impl Database for Mem {
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                driver: "mem",
                supports_watch: false,
                supports_transactions: false,
                supports_composite: false,
                supports_fts: false,
                supports_drop_index: false,
                supports_unique: false,
                supports_named_index: false,
                supports_native_aggregation: false,
                supports_vector: false,
                supports_soft_delete: false,
            }
        }
        async fn ensure_collection(&self, _p: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn list_collections(&self) -> Result<Vec<String>, AppError> {
            Ok(vec!["c".into()])
        }
        async fn get(&self, _c: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.docs.lock().unwrap().get(id).cloned())
        }
        async fn list(&self, _c: &str, _q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
            Ok(self.docs.lock().unwrap().values().cloned().collect())
        }
        async fn insert(&self, _c: &str, doc: Doc) -> Result<Doc, AppError> {
            self.docs.lock().unwrap().insert(doc.id.clone(), doc.clone());
            Ok(doc)
        }
        async fn set(&self, _c: &str, _id: &str, doc: Doc, _m: bool) -> Result<Doc, AppError> {
            self.insert(_c, doc).await
        }
        async fn delete(&self, _c: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.docs.lock().unwrap().remove(id))
        }
        async fn count(&self, _c: &str, _q: &QueryOptions) -> Result<u64, AppError> {
            Ok(self.docs.lock().unwrap().len() as u64)
        }
        async fn subscribe(&self, _c: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
            Ok(tokio::sync::broadcast::channel(16).0.subscribe())
        }
        async fn create_index(&self, _c: &str, _s: &IndexSpec) -> Result<IndexInfo, AppError> {
            Err(AppError::BadRequest("no".into()))
        }
        async fn list_indexes(&self, _c: &str) -> Result<Vec<IndexInfo>, AppError> {
            Ok(vec![])
        }
        async fn drop_index(&self, _c: &str, _n: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn create_vector_index(&self, _c: &str, s: &VectorIndexSpec) -> Result<IndexInfo, AppError> {
            Ok(IndexInfo { name: format!("vector({})", s.field), kind: IndexKind::Vector, fields: vec![s.field.clone()], unique: false, sparse: false })
        }
        async fn vector_search(&self, _c: &str, _f: &str, _q: &[f32], _k: usize, _m: VectorMetric) -> Result<Vec<ScoredDoc>, AppError> {
            let past = now_micros() - 1_000_000;
            Ok(vec![
                ScoredDoc { id: "dead".into(), score: 0.1, doc: doc("dead", Some(past)) },
                ScoredDoc { id: "live".into(), score: 0.2, doc: doc("live", None) },
            ])
        }
        async fn hybrid_search_filtered(
            &self, _c: &str, _tf: &str, _tq: &str, _vf: &str, _q: &[f32], _k: usize, _rk: usize, _f: &QueryOptions,
        ) -> Result<Vec<HybridDoc>, AppError> {
            let past = now_micros() - 1_000_000;
            Ok(vec![
                HybridDoc { id: "dead".into(), score: 0.1, doc: doc("dead", Some(past)) },
                HybridDoc { id: "live".into(), score: 0.2, doc: doc("live", None) },
            ])
        }
        async fn vector_search_filtered(
            &self, _c: &str, _f: &str, _q: &[f32], _k: usize, _m: VectorMetric, _filters: &QueryOptions, _md: Option<f64>,
        ) -> Result<Vec<ScoredDoc>, AppError> {
            let past = now_micros() - 1_000_000;
            Ok(vec![
                ScoredDoc { id: "dead".into(), score: 0.1, doc: doc("dead", Some(past)) },
                ScoredDoc { id: "live".into(), score: 0.2, doc: doc("live", None) },
            ])
        }
        async fn vector_index_ready(&self, _c: &str, _f: &str) -> Result<bool, AppError> {
            Ok(false)
        }
        async fn create_traverse_index(&self, c: &str) -> Result<IndexInfo, AppError> {
            Ok(IndexInfo { name: format!("traverse({c})"), kind: IndexKind::Traverse, fields: vec![], unique: false, sparse: false })
        }
        async fn traverse_search(
            &self, _c: &str, _id: &str, _d: TraverseDirection, _e: Option<&str>,
            _v: Option<&str>, _w: Option<&str>, _depth: usize, _k: usize, _o: &TraverseOptions,
        ) -> Result<Vec<PathHit>, AppError> {
            let past = now_micros() - 1_000_000;
            Ok(vec![
                PathHit { collection: "c".into(), id: "dead".into(), depth: 1, cost: 1.0, doc: doc("dead", Some(past)), path: vec![], via: vec![] },
                PathHit { collection: "c".into(), id: "live".into(), depth: 1, cost: 1.0, doc: doc("live", None), path: vec![], via: vec![] },
            ])
        }
    }

    /// Regression (#82): the decorator (and the `Arc<D>` forwarder) must
    /// reach the inner driver's native vector/graph implementations —
    /// trait defaults must never shadow them in production wiring — and
    /// search hits still honor TTL expiry like `get`/`list`.
    #[tokio::test]
    async fn ttl_and_arc_forward_vector_graph() {
        let spec = VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None };
        let db = TtlDb::new(Mem { docs: std::sync::Mutex::new(HashMap::new()) });
        assert_eq!(db.create_vector_index("pts", &spec).await.unwrap().name, "vector(emb)");
        assert_eq!(db.create_traverse_index("pts").await.unwrap().name, "traverse(pts)");
        let hits = db.vector_search("pts", "emb", &[1.0, 0.0], 2, VectorMetric::Cosine).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "live");
        let hits = db
            .traverse_search("pts", "a", TraverseDirection::Outgoing, None, None, None, 10, 100, &TraverseOptions::default())
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "live");
        // Arc<D> forwarding reaches the same native impls.
        let arc_db: Arc<dyn Database> = Arc::new(TtlDb::new(Mem { docs: std::sync::Mutex::new(HashMap::new()) }));
        assert_eq!(arc_db.create_vector_index("pts", &spec).await.unwrap().name, "vector(emb)");
        // The Arc<D> forwarder itself: TtlDb over an Arc<Mem> handle
        // dispatches vector/graph calls through `Arc<Mem> as Database`.
        let shared = TtlDb::new(Arc::new(Mem { docs: std::sync::Mutex::new(HashMap::new()) }));
        assert_eq!(shared.create_traverse_index("pts").await.unwrap().name, "traverse(pts)");
        // Filtered hybrid (#87 lane): TtlDb forwards + expiry-filters
        // (trait default rejected); through Arc<D> it also delegates.
        let fh = db
            .hybrid_search_filtered("pts", "body", "q", "emb", &[1.0, 0.0], 2, 0, &QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(fh.len(), 1);
        assert_eq!(fh[0].id, "live");
        let fh2 = shared
            .hybrid_search_filtered("pts", "body", "q", "emb", &[1.0, 0.0], 2, 0, &QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(fh2.len(), 1);
        assert_eq!(fh2[0].id, "live");
        // Arc<D> vector_search_filtered delegates (not the exact-scan
        // trait default) and vector_index_ready delegates (not
        // default-true): Mem returns false, the default returns true.
        let vh = shared
            .vector_search_filtered("pts", "emb", &[1.0, 0.0], 2, VectorMetric::Cosine, &QueryOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(vh.len(), 1);
        assert_eq!(vh[0].id, "live");
        assert!(!shared.vector_index_ready("pts", "emb").await.unwrap());
    }

    #[tokio::test]
    async fn ttl_filters_and_sweeps() {
        let inner = Mem { docs: std::sync::Mutex::new(HashMap::new()) };
        let db = TtlDb::new(inner);
        let past = now_micros() - 1_000_000;
        let future = now_micros() + 3600_000_000;
        db.insert("c", doc("dead", Some(past))).await.unwrap();
        db.insert("c", doc("live", Some(future))).await.unwrap();
        db.insert("c", doc("plain", None)).await.unwrap();
        assert!(db.get("c", "dead").await.unwrap().is_none());
        assert!(db.get("c", "live").await.unwrap().is_some());
        assert_eq!(db.list("c", &QueryOptions::default()).await.unwrap().len(), 2);
        assert_eq!(db.count("c", &QueryOptions::default()).await.unwrap(), 2);
        let db_arc: Arc<dyn Database> = Arc::new(TtlDb::new(Mem {
            docs: std::sync::Mutex::new(
                [("dead".to_string(), doc("dead", Some(past)))]
                    .into_iter()
                    .collect(),
            ),
        }));
        let (visited, deleted) = sweep_once(&db_arc, 100).await;
        assert_eq!((visited, deleted), (1, 1));
    }

    #[test]
    fn ttl_key_scan_exact_and_safe() {
        // Real field → detected (slow fallback).
        assert!(contains_ttl_key(br#"{"a":1,"__ttl_at":123}"#));
        // Absent → fast path.
        assert!(!contains_ttl_key(br#"{"a":1,"_time":5}"#));
        // Looks-alike without quotes → not a field, fast path stays.
        assert!(!contains_ttl_key(br#"{"note":"see __ttl_at docs"}"#));
    }

    #[tokio::test]
    async fn raw_passthrough_keeps_ttl_gate() {
        struct Raw {
            version: u64,
            inner: Vec<u8>,
        }
        #[async_trait::async_trait]
        impl Database for Raw {
            fn capabilities(&self) -> Capabilities {
                Capabilities {
                    driver: "raw",
                    supports_watch: false,
                    supports_transactions: false,
                    supports_composite: false,
                    supports_fts: false,
                    supports_drop_index: false,
                    supports_unique: false,
                    supports_named_index: false,
                    supports_native_aggregation: false,
                    supports_vector: false,
                    supports_soft_delete: false,
                }
            }
            async fn ensure_collection(&self, _p: &str) -> Result<(), AppError> {
                Ok(())
            }
            async fn list_collections(&self) -> Result<Vec<String>, AppError> {
                Ok(vec![])
            }
            async fn get(&self, _c: &str, _i: &str) -> Result<Option<Doc>, AppError> {
                Ok(None)
            }
            async fn list(&self, _c: &str, _q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
                Ok(vec![])
            }
            async fn insert(&self, _c: &str, doc: Doc) -> Result<Doc, AppError> {
                Ok(doc)
            }
            async fn set(&self, _c: &str, _i: &str, doc: Doc, _m: bool) -> Result<Doc, AppError> {
                Ok(doc)
            }
            async fn delete(&self, _c: &str, _i: &str) -> Result<Option<Doc>, AppError> {
                Ok(None)
            }
            async fn count(&self, _c: &str, _q: &QueryOptions) -> Result<u64, AppError> {
                Ok(0)
            }
            async fn subscribe(&self, _c: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
                Ok(tokio::sync::broadcast::channel(16).0.subscribe())
            }
            async fn create_index(&self, _c: &str, _s: &IndexSpec) -> Result<IndexInfo, AppError> {
                Err(AppError::BadRequest("no".into()))
            }
            async fn list_indexes(&self, _c: &str) -> Result<Vec<IndexInfo>, AppError> {
                Ok(vec![])
            }
            async fn drop_index(&self, _c: &str, _n: &str) -> Result<(), AppError> {
                Ok(())
            }
            async fn doc_version(&self, _c: &str, _i: &str) -> Result<Option<u64>, AppError> {
                Ok(Some(self.version))
            }
            async fn get_json(&self, _c: &str, _i: &str) -> Result<Option<RawDoc>, AppError> {
                Ok(Some(RawDoc { version: Some(self.version), json_inner: self.inner.clone() }))
            }
        }
        // Immortal doc streams through with its version.
        let live = TtlDb::new(Raw { version: 7, inner: br#"{"_time":1,"a":2}"#.to_vec() });
        let got = live.get_json("c", "x").await.unwrap().unwrap();
        assert_eq!(got.version, Some(7));
        // TTL-carrying doc falls back (None → filtered get), even alive.
        let ttl = TtlDb::new(Raw {
            version: 9,
            inner: format!(r#"{{"_time":1,"{}":9999999999999999}}"#, TTL_FIELD).into_bytes(),
        });
        assert!(ttl.get_json("c", "x").await.unwrap().is_none());
        // And pre-fetch versions stay off through the wrapper (no stale 304).
        assert!(live.doc_version("c", "x").await.unwrap().is_none());
    }
}
