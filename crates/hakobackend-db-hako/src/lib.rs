//! hakobackend-db-hako: HakoDB adapter (the default hakobackend driver).
//!
//! HakoDB is used as a direct Rust dependency (`rlib`), not via FFI.
//! Its API is synchronous → every op is wrapped in `spawn_blocking`; `watch_collection`
//! is bridged to `tokio::sync::broadcast` so async Axum handlers can use it.

use std::sync::Arc;
use hakobackend_core::{AppError, Change, Database, Doc, QueryOptions};

pub struct HakoDb {
    inner: Arc<hakodb::Hako>,
    // ponytail: one broadcast per collection created lazily; most
    // collections are never watched, so don't allocate up front.
    channels: tokio::sync::Mutex<std::collections::HashMap<String, tokio::sync::broadcast::Sender<Change>>>,
    /// Unique-enforced fields per collection (from `create_index(unique)`).
    /// std mutex: read inside spawn_blocking threads where await is illegal.
    unique: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
    /// Sparse subset of `unique` (#157): fields declared sparse-unique.
    /// Enforcement already treats absent/null as unclaimed (SQL NULL
    /// parity); this registry persists/reports the declared flag.
    unique_sparse: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
    /// Vector-indexed (field, dim) per collection (from `create_vector_index`
    /// + engine defs at open). Write path encodes matching float arrays to
    /// Binary; the len==dim rule keeps Binary round-trips (dim*4 u8s) out.
    vector_fields: std::sync::Mutex<std::collections::HashMap<String, Vec<(String, u32)>>>,
    /// Socket_sync peering (hako driver only): held so serve/dial tasks
    /// outlive enablement. None = yesterday's standalone default.
    #[cfg(unix)]
    sync: std::sync::Mutex<Option<std::sync::Arc<hakodb::socket_sync::SocketSync>>>,
}

/// Schema registry + unique shadows live here (covered by the `__*` HTTP
/// deny like other internals).
const SCHEMA_COLLECTION: &str = "__schema";

/// Shadow collection holding one doc per unique value: id =
/// `{field}\u{1}{key}`, body = holder doc id. Checked + staged inside
/// the same serializable tx as the main write, so concurrent duplicates
/// cannot both commit. The separator must NOT be '\0': the engine's
/// composite tx version keys are `collection\0doc_id` (hakodb#596), and
/// a NUL inside the doc id made its commit-time parse misread the slot
/// (permanent conflict on any rewrite/delete, 0.25.8; engine fixed in
/// 0.26.0 #618). Pre-0.25.8 shadows used '\0' and are migrated at open
/// (#181) — see `load_unique_registry`.
fn uniq_collection(coll: &str) -> String {
    format!("__uniq_{coll}")
}

/// Current shadow doc id (see `uniq_collection` for the separator rule).
fn uniq_sid(field: &str, key: &str) -> String {
    format!("{field}\u{1}{key}")
}

/// Pre-0.25.8 shadow doc id ('\0' separator). No longer consulted by
/// the claim path (#181): migrated to the current format at open;
/// retained only so overwrite/delete unlink stragglers an older binary
/// may have written into a shared database during a rolling upgrade.
fn uniq_sid_legacy(field: &str, key: &str) -> String {
    format!("{field}\0{key}")
}

/// Engine retention entry → wire record (issue #63).
fn restore_record(e: hakodb::engine::softdel::SoftDelEntry) -> hakobackend_core::RestoreRecord {
    hakobackend_core::RestoreRecord {
        col: e.col,
        id: e.id,
        deleted_at: e.deleted_at,
        scheduled_at: e.scheduled_at,
        bytes: e.bytes as u64,
    }
}

/// Canonical key for a unique value. Missing/null exempt (SQL parity).
fn uniq_key(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(format!("b:{b}")),
        serde_json::Value::Number(n) => Some(format!("n:{n}")),
        serde_json::Value::String(s) => Some(format!("s:{s}")),
        other => Some(format!("j:{other}")),
    }
}

/// Operator-facing engine knobs (#33): the `[engine]` config table,
/// mapped 1:1 onto `HakoConfig` at open. Every field is optional —
/// absent = engine default. `page_size` / `doc_format_v6` are excluded
/// (on-disk format decisions, not runtime knobs). The encryption key is
/// deliberately NOT a field: it comes from `UB_HAKO_ENCRYPTION_KEY` env
/// only, so it never lands in config files or admin snapshots.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct EngineKnobs {
    /// `always` | `interval` | `manual` | `on_commit`.
    pub durability_mode: Option<String>,
    /// `legacy` | `strict_time`.
    pub commit_trigger_mode: Option<String>,
    pub group_commit_interval_ms: Option<u64>,
    pub group_commit_max_ops: Option<usize>,
    pub query_workers: Option<usize>,
    pub auto_compaction_threshold_bytes: Option<usize>,
    pub mmap_size: Option<usize>,
    pub page_cache_capacity: Option<usize>,
    pub max_inlined_memory_bytes: Option<usize>,
    pub wal_reserve_bytes: Option<u64>,
    pub use_compression: Option<bool>,
    pub compression_level: Option<i32>,
    pub value_blob_threshold_bytes: Option<usize>,
    pub background_maintenance: Option<bool>,
    pub columnar_sidecar: Option<bool>,
    pub enable_audit_log: Option<bool>,
    pub audit_log_path: Option<String>,
    /// Collections encrypted at rest (requires the env key).
    pub encrypted_cols: Option<Vec<String>>,
    pub replication_collections: Option<Vec<String>>,
    pub sync_excluded: Option<Vec<String>>,
    pub lazy_collections: Option<Vec<String>>,
    pub soft_delete_retention_secs: Option<u64>,
    pub soft_delete_sweep_interval_secs: Option<u64>,
    pub soft_delete_max_bytes: Option<u64>,
    pub soft_delete_max_count: Option<u64>,
}

impl EngineKnobs {
    /// Build the engine config: defaults overridden by every `Some`.
    /// Unknown enum strings are loud errors (boot fails, never silently
    /// defaults a durability contract).
    pub fn to_hako_config(&self) -> Result<hakodb::config::HakoConfig, AppError> {
        use hakodb::config::{CommitTriggerMode, DurabilityMode};
        let mut cfg = hakodb::config::HakoConfig::default();
        if let Some(s) = &self.durability_mode {
            cfg.durability_mode = match s.trim().to_ascii_lowercase().as_str() {
                "always" => DurabilityMode::Always,
                "interval" => DurabilityMode::Interval,
                "manual" => DurabilityMode::Manual,
                "on_commit" | "oncommit" => DurabilityMode::OnCommit,
                other => return Err(AppError::BadRequest(format!("engine.durability_mode '{other}' (always|interval|manual|on_commit)"))),
            };
        }
        if let Some(s) = &self.commit_trigger_mode {
            cfg.commit_trigger_mode = match s.trim().to_ascii_lowercase().as_str() {
                "legacy" => CommitTriggerMode::Legacy,
                "strict_time" | "stricttime" => CommitTriggerMode::StrictTime,
                other => return Err(AppError::BadRequest(format!("engine.commit_trigger_mode '{other}' (legacy|strict_time)"))),
            };
        }
        if let Some(v) = self.group_commit_interval_ms { cfg.group_commit_interval_ms = v; }
        if let Some(v) = self.group_commit_max_ops { cfg.group_commit_max_ops = v; }
        if let Some(v) = self.query_workers { cfg.query_workers = v; }
        if let Some(v) = self.auto_compaction_threshold_bytes { cfg.auto_compaction_threshold_bytes = v; }
        if let Some(v) = self.mmap_size { cfg.mmap_size = v; }
        if let Some(v) = self.page_cache_capacity { cfg.page_cache_capacity = v; }
        if let Some(v) = self.max_inlined_memory_bytes { cfg.max_inlined_memory_bytes = v; }
        if let Some(v) = self.wal_reserve_bytes { cfg.wal_reserve_bytes = v; }
        if let Some(v) = self.use_compression { cfg.use_compression = v; }
        if let Some(v) = self.compression_level { cfg.compression_level = v; }
        if let Some(v) = self.value_blob_threshold_bytes { cfg.value_blob_threshold_bytes = v; }
        if let Some(v) = self.background_maintenance { cfg.background_maintenance = v; }
        if let Some(v) = self.columnar_sidecar { cfg.columnar_sidecar = v; }
        if let Some(v) = self.enable_audit_log { cfg.enable_audit_log = v; }
        if let Some(v) = &self.audit_log_path { cfg.audit_log_path = Some(v.clone()); }
        if let Some(cols) = &self.encrypted_cols {
            cfg.encrypted_cols = Some(cols.iter().cloned().collect());
        }
        if let Some(v) = &self.replication_collections { cfg.replication_collections = Some(v.clone()); }
        if let Some(v) = &self.sync_excluded { cfg.sync_excluded = v.clone(); }
        if let Some(v) = &self.lazy_collections { cfg.lazy_collections = v.clone(); }
        if let Some(v) = self.soft_delete_retention_secs { cfg.soft_delete_retention_secs = v; }
        if let Some(v) = self.soft_delete_sweep_interval_secs { cfg.soft_delete_sweep_interval_secs = v; }
        if let Some(v) = self.soft_delete_max_bytes { cfg.soft_delete_max_bytes = v; }
        if let Some(v) = self.soft_delete_max_count { cfg.soft_delete_max_count = v; }
        // Encryption key: env only (UB_HAKO_ENCRYPTION_KEY), never config.
        if let Ok(key) = std::env::var("UB_HAKO_ENCRYPTION_KEY") {
            if !key.is_empty() {
                cfg.encryption_key = Some(key);
            }
        }
        Ok(cfg)
    }
}

impl HakoDb {
    pub fn open(path: &str) -> Result<Self, AppError> {
        Self::open_with(path, None)
    }

    /// Open with operator knobs (#33) — `None` = engine defaults.
    pub fn open_with(path: &str, knobs: Option<&EngineKnobs>) -> Result<Self, AppError> {
        let cfg = match knobs {
            Some(k) => k.to_hako_config()?,
            None => hakodb::config::HakoConfig::default(),
        };
        let db = hakodb::Hako::open(path, cfg).map_err(|e| AppError::Internal(e.to_string()))?;
        Ok(Self::from_db(Arc::new(db)))
    }

    /// Wrap an already-open engine (cluster members share their Arcs —
    /// opening the same data dir twice would fork the WAL).
    pub fn from_db(db: Arc<hakodb::Hako>) -> Self {
        let this = Self {
            inner: db,
            channels: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            unique: std::sync::Mutex::new(std::collections::HashMap::new()),
            unique_sparse: std::sync::Mutex::new(std::collections::HashMap::new()),
            vector_fields: std::sync::Mutex::new(std::collections::HashMap::new()),
            #[cfg(unix)]
            sync: std::sync::Mutex::new(None),
        };
        this.load_unique_registry();
        this.load_vector_registry();
        this
    }

    /// Vector defs survive restarts (engine snapshot) but the in-RAM map
    /// doesn't — rebuild it at open so writes keep encoding correctly.
    fn load_vector_registry(&self) {
        let list = self.inner.list_indexes(None);
        let mut map = self.vector_fields.lock().unwrap();
        for (coll, defs) in &list.vector {
            map.insert(
                coll.clone(),
                defs.iter().map(|d| (d.field.clone(), d.dim)).collect(),
            );
        }
    }

    fn vector_fields(&self, collection: &str) -> Vec<(String, u32)> {
        self.vector_fields.lock().unwrap().get(collection).cloned().unwrap_or_default()
    }

    /// Flush all shards to disk (WAL + segments). Sync engine call —
    /// run off the async worker like the other driver ops.
    pub async fn flush(&self) -> Result<(), AppError> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            inner.flush().map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    /// Socket_sync peering (hako driver only, unix only). Serve this
    /// instance and/or dial peers; dials retry in the background until
    /// peered, so boot order doesn't matter and peer restarts self-heal
    /// (snapshot on connect covers the gap via LWW). No serve + no peers
    /// = Ok no-op. Non-unix with any sync config = Err (fail closed).
    pub async fn enable_socket_sync(
        &self,
        serve: Option<String>,
        peers: Vec<String>,
    ) -> Result<(), AppError> {
        #[cfg(not(unix))]
        {
            let _ = serve;
            let _ = peers;
            if serve.is_some() || !peers.is_empty() {
                return Err(AppError::Internal("socket_sync is unix-only".into()));
            }
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.enable_socket_sync_unix(serve, peers).await
        }
    }

    /// Live socket peering count (0 when disabled or off-unix).
    pub fn sync_peer_count(&self) -> usize {
        #[cfg(unix)]
        {
            return self
                .sync
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.peer_count())
                .unwrap_or(0);
        }
        #[cfg(not(unix))]
        {
            return 0;
        }
    }

    #[cfg(unix)]
    async fn enable_socket_sync_unix(
        &self,
        serve: Option<String>,
        peers: Vec<String>,
    ) -> Result<(), AppError> {
        use hakodb::socket_sync::SocketSync;
        // Swap semantics: stop a previous peering before replacing (reload
        // calls enable again — no duplicate dial tasks).
        if let Some(old) = self.sync.lock().unwrap().take() {
            old.stop();
        }
        if serve.is_none() && peers.is_empty() {
            return Ok(());
        }
        let sync = std::sync::Arc::new(SocketSync::new(self.inner.clone(), vec![]));
        if let Some(path) = serve.as_deref() {
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| AppError::Internal(format!("sync_serve dir: {e}")))?;
                }
            }
            sync.serve(path)
                .map_err(|e| AppError::Internal(format!("sync_serve {path}: {e}")))?;
        }
        for peer in &peers {
            let sync_clone = sync.clone();
            let path = peer.clone();
            // ponytail: background retry, not boot-blocking. Snapshot on
            // connect backfills any gap; the loop also heals peer restarts
            // (peer_count 0 = dial again every 5s).
            tokio::spawn(async move {
                let mut logged = false;
                loop {
                    if sync_clone.peer_count() > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        continue;
                    }
                    match sync_clone.dial(&path).await {
                        Ok(_) => {
                            logged = false;
                            // ponytail: dial returns after spawning the
                            // handler, BEFORE the Hello registers the peer.
                            // Re-checking immediately would stack duplicate
                            // connections on slow peers — wait one steady
                            // tick first (a transient double is echo-safe,
                            // a tight loop is not).
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        }
                        Err(e) => {
                            // Log the first failure per outage only — a
                            // typo'd path still surfaces, without spam.
                            if !logged {
                                eprintln!("[ub] socket_sync dial {path} failed: {e} (retrying)");
                                logged = true;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        }
                    }
                }
            });
        }
        *self.sync.lock().unwrap() = Some(sync);
        Ok(())
    }

    /// Best-effort load of persisted unique declarations (fresh DB: none).
    fn load_unique_registry(&self) {
        let Ok(rows) = self.inner.query(hakodb::query::query::Query::new(SCHEMA_COLLECTION)) else {
            return;
        };
        let mut map = self.unique.lock().unwrap();
        let mut sparse_map = self.unique_sparse.lock().unwrap();
        for (id, doc) in rows {
            if let Some(suffix) = id.strip_prefix("uniq:") {
                if let Some(fields) = doc.get("fields") {
                    let list: Vec<String> = match fields {
                        hakodb::document::value::Value::Array(items) => items
                            .iter()
                            .filter_map(|v| match v {
                                hakodb::document::value::Value::String(s) => Some(s.to_string()),
                                _ => None,
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    if !list.is_empty() {
                        map.insert(suffix.to_string(), list);
                    }
                    if let Some(hakodb::document::value::Value::Array(items)) = doc.get("sparse_fields") {
                        let slist: Vec<String> = items
                            .iter()
                            .filter_map(|v| match v {
                                hakodb::document::value::Value::String(s) => Some(s.to_string()),
                                _ => None,
                            })
                            .collect();
                        if !slist.is_empty() {
                            sparse_map.insert(suffix.to_string(), slist);
                        }
                    }
                }
            }
        }
        let colls: Vec<String> = map.keys().cloned().collect();
        drop(map);
        drop(sparse_map);
        // #181: migrate pre-0.25.8 legacy shadow sids ('\0' separator)
        // to the current '\u{1}' form at open, before any write is
        // served. The engine parses composite tx keys on the first NUL
        // since 0.26.0 (#618), so legacy sids are safe to touch here —
        // and after this migration the claim path no longer consults
        // the legacy format at all (dual-read retired).
        for coll in colls {
            let scol = uniq_collection(&coll);
            let Ok(rows) = self.inner.query(hakodb::query::query::Query::new(&scol)) else {
                continue;
            };
            for (sid, doc) in rows {
                if !sid.contains('\0') {
                    continue;
                }
                let new_sid = sid.replacen('\0', "\u{1}", 1);
                let migrated = self.inner.get(&scol, &new_sid).ok().flatten().is_some()
                    || self.inner.put(&scol, &new_sid, &doc).is_ok();
                if migrated {
                    let _ = self.inner.delete_force(&scol, &sid);
                } else {
                    eprintln!("[ub] legacy unique shadow migration failed for {scol}/{sid:?} (keeping legacy doc)");
                }
            }
        }
    }

    fn unique_fields(&self, collection: &str) -> Vec<String> {
        self.unique.lock().unwrap().get(collection).cloned().unwrap_or_default()
    }

    fn unique_sparse_fields(&self, collection: &str) -> Vec<String> {
        self.unique_sparse.lock().unwrap().get(collection).cloned().unwrap_or_default()
    }


    /// TraverseSpec for the graph-analytics endpoints: hops capped by
    /// `max_depth` at the engine, no predicates/projections (same level
    /// of exposure as traverse_search). PageRank ignores depth/limit.
    fn graph_spec(
        direction: hakobackend_core::TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        weight_field: Option<&str>,
        max_depth: usize,
        limit: usize,
        opts: &hakobackend_core::TraverseOptions,
    ) -> Result<hakodb::index::traverse::TraverseSpec, AppError> {
        let dir = match direction {
            hakobackend_core::TraverseDirection::Outgoing => hakodb::index::traverse::TraverseDir::Outgoing,
            hakobackend_core::TraverseDirection::Incoming => hakodb::index::traverse::TraverseDir::Incoming,
            hakobackend_core::TraverseDirection::Both => hakodb::index::traverse::TraverseDir::Both,
        };
        let pred = |p: &Option<(String, serde_json::Value)>| {
            p.as_ref().map(|(f, v)| (f.clone(), json_to_value(v)))
        };
        Ok(hakodb::index::traverse::TraverseSpec {
            direction: dir,
            edge_field: edge.map(str::to_string),
            max_depth,
            limit,
            via_edge: via_edge.map(str::to_string),
            weight_field: weight_field.map(str::to_string),
            node_match: pred(&opts.node_match),
            edge_type: pred(&opts.edge_type),
            edge_match: pred(&opts.edge_match),
            include_path: opts.include_path,
            include_via: opts.include_via,
        })
    }

    fn to_path_hit(h: hakodb::engine::TraverseHit) -> hakobackend_core::PathHit {
        hakobackend_core::PathHit {
            collection: h.collection.clone(),
            id: h.id.clone(),
            depth: h.depth as u64,
            cost: h.cost,
            doc: Self::to_doc(h.id.clone(), h.doc),
            path: h.path.iter().map(|(c, i)| format!("{c}/{i}")).collect(),
            via: h.via.clone(),
        }
    }

    fn to_doc(id: String, hako: hakodb::document::hako_doc::HakoDoc) -> Doc {        // HakoDoc::to_json() -> serde_json::Value::Object; take its map directly.
        let data = match hako.to_json() {
            serde_json::Value::Object(m) => m.into_iter().collect(),
            other => {
                let mut data = std::collections::HashMap::new();
                data.insert("_value".to_string(), other);
                data
            }
        };
        Doc { id, data }
    }

    fn to_hako(doc: &Doc) -> hakodb::document::hako_doc::HakoDoc {
        Self::to_hako_vector(doc, &[])
    }

    /// Doc to engine doc, encoding float arrays on vector-indexed fields
    /// as Binary LE-f32 (the only shape the vector hook indexes).
    /// Only arrays of exactly the def dim convert — Binary round-trips
    /// (dim*4 u8s) and mistyped data stay untouched and simply don't index.
    fn to_hako_vector(doc: &Doc, vector_fields: &[(String, u32)]) -> hakodb::document::hako_doc::HakoDoc {
        let mut hako = hakodb::document::hako_doc::HakoDoc::default();
        for (k, v) in &doc.data {
            hako.insert(k, json_to_value(v));
        }
        for (field, dim) in vector_fields {
            let convert = match doc.data.get(field) {
                Some(serde_json::Value::Array(items)) if items.len() as u32 == *dim => items
                    .iter()
                    .map(|n| n.as_f64().map(|f| f as f32))
                    .collect::<Option<Vec<_>>>(),
                _ => None,
            };
            if let Some(vec) = convert {
                hako.insert(field, hakodb::document::value::Value::Binary(hakodb::index::vector::encode_f32s(&vec)));
            }
        }
        hako
    }

    /// Native Sum (`avg=false`) / Avg over translated filters. Key names
    /// follow the engine (`sum_{f}` / `avg_{f}`); empty sets come back 0.0
    /// from the engine's default keys — exactly the trait default.
    async fn aggregate_one(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
        avg: bool,
    ) -> Result<f64, AppError> {
        self.aggregate_op(collection, field, q, if avg { "avg" } else { "sum" }).await
    }

    /// Native single-metric aggregation (#86): sum/avg/min/max via the
    /// engine's `execute_aggregation`. Cursor shapes never reach here
    /// (callers fall back to list-reduce, contract counts cursors).
    async fn aggregate_op(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
        kind: &str,
    ) -> Result<f64, AppError> {
        // Complex filter present (#104): list-reduce (list() serves
        // those semantics), same values as native.
        if kind == "count_distinct" {
            let docs = self.list(collection, q).await?;
            return Ok(hakobackend_core::distinct_count(
                docs.iter().filter_map(|d| d.data.get(field)),
            ) as f64);
        }
        if q.has_complex() {
            let nums: Vec<f64> = self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                .collect();
            return Ok(match kind {
                "avg" => {
                    if nums.is_empty() {
                        0.0
                    } else {
                        nums.iter().sum::<f64>() / nums.len() as f64
                    }
                }
                "min" => {
                    if nums.is_empty() {
                        0.0
                    } else {
                        nums.iter().copied().fold(f64::INFINITY, f64::min)
                    }
                }
                "max" => {
                    if nums.is_empty() {
                        0.0
                    } else {
                        nums.iter().copied().fold(f64::NEG_INFINITY, f64::max)
                    }
                }
                _ => nums.iter().sum(),
            });
        }
        use hakodb::query::query::AggregateOp;
        let mut query = hakodb::query::query::Query::new(collection);
        query = apply_hints(query, q);
        for f in &q.filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        let (op, key) = match kind {
            "avg" => (AggregateOp::Avg(field.to_string()), format!("avg_{field}")),
            "min" => (AggregateOp::Min(field.to_string()), format!("min_{field}")),
            "max" => (AggregateOp::Max(field.to_string()), format!("max_{field}")),
            "count_distinct" => (
                AggregateOp::CountDistinct(field.to_string()),
                format!("count_distinct_{field}"),
            ),
            _ => (AggregateOp::Sum(field.to_string()), format!("sum_{field}")),
        };
        query = query.aggregate(op);
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.execute_aggregation(query)
                .map(|m| m.get(&key).copied().unwrap_or(0.0))
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }
}

/// Engine refusal markers (`relocate:` / `unload:` inside the Corrupt
/// payload — Display prefixes `corrupt data: `) are operator input
/// problems (400); anything else is a server fault (500).
fn engine_err(e: hakodb::error::HakoError) -> AppError {
    let m = e.to_string();
    if m.contains("relocate:") || m.contains("unload:") {
        AppError::BadRequest(m)
    } else {
        AppError::Internal(m)
    }
}

/// Engine write errors that are client data faults (#156): schema-gate
/// rejections must surface as 400, never 500.
fn is_schema_violation(m: &str) -> bool {
    m.contains("schema violation")
}

fn engine_kind(k: hakobackend_core::FieldKind) -> hakodb::schema::FieldKind {
    use hakobackend_core::FieldKind as K;
    use hakodb::schema::FieldKind as E;
    match k {
        K::String => E::String,
        K::Int => E::Int,
        K::Float => E::Float,
        K::Bool => E::Bool,
        K::Null => E::Null,
        K::Array => E::Array,
        K::Map => E::Map,
        K::Bytes => E::Bytes,
        K::Timestamp => E::Timestamp,
        K::Any => E::Any,
    }
}

fn core_kind(k: hakodb::schema::FieldKind) -> hakobackend_core::FieldKind {
    use hakobackend_core::FieldKind as K;
    use hakodb::schema::FieldKind as E;
    match k {
        E::String => K::String,
        E::Int => K::Int,
        E::Float => K::Float,
        E::Bool => K::Bool,
        E::Null => K::Null,
        E::Array => K::Array,
        E::Map => K::Map,
        E::Bytes => K::Bytes,
        E::Timestamp => K::Timestamp,
        E::Any => K::Any,
    }
}

fn engine_schema(s: &hakobackend_core::CollectionSchema) -> hakodb::schema::CollectionSchema {
    hakodb::schema::CollectionSchema {
        fields: s
            .fields
            .iter()
            .map(|r| hakodb::schema::FieldRule {
                name: r.name.clone(),
                kind: engine_kind(r.kind),
                required: r.required,
                default: r.default.as_ref().map(json_to_value),
            })
            .collect(),
    }
}

fn core_schema(s: &hakodb::schema::CollectionSchema) -> hakobackend_core::CollectionSchema {
    hakobackend_core::CollectionSchema {
        fields: s
            .fields
            .iter()
            .map(|r| hakobackend_core::FieldRule {
                name: r.name.clone(),
                kind: core_kind(r.kind),
                required: r.required,
                default: r.default.as_ref().map(|v| v.to_json()),
            })
            .collect(),
    }
}

fn json_to_value(v: &serde_json::Value) -> hakodb::document::value::Value {    use hakodb::document::value::Value as HV;
    match v {
        serde_json::Value::Null => HV::Null,
        serde_json::Value::Bool(b) => HV::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                HV::Int(i)
            } else if let Some(f) = n.as_f64() {
                HV::Float(f)
            } else {
                HV::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => HV::String(s.clone()),
        serde_json::Value::Array(a) => HV::Array(a.iter().map(json_to_value).collect()),
        serde_json::Value::Object(m) => {
            // Document references (issue #21 addendum 2): {"__ref__":"col/id"}
            // becomes a typed Reference so filters/reads see it as one,
            // exactly like the engine's Value::from_json. `__blob__` is
            // deliberately NOT honored here: client-supplied blob offsets
            // would point anywhere in the blob file (the engine only
            // mints them server-side during extraction).
            if let Some(path) = m.get("__ref__").and_then(|v| v.as_str()) {
                if let Some((col, id)) = path.split_once('/') {
                    if !col.is_empty() && !id.is_empty() {
                        return HV::Reference { collection: col.to_string(), doc_id: id.to_string() };
                    }
                }
            }
            let map = m
                .into_iter()
                .map(|(k, val)| (Arc::<str>::from(k.as_str()), json_to_value(&val)))
                .collect();
            HV::Map(map)
        }
    }
}

/// Planner index hints (#257): apply use/require index to an engine
/// query. Builder methods are by-value; absent hints are a no-op.
fn apply_hints(
    query: hakodb::query::query::Query,
    q: &hakobackend_core::QueryOptions,
) -> hakodb::query::query::Query {
    let mut query = query;
    if let Some(i) = &q.use_index {
        query = query.use_index(i);
    }
    if let Some(i) = &q.require_index {
        query = query.require_index(i);
    }
    query
}

fn map_filter(f: &hakobackend_core::Filter) -> Result<hakodb::query::filter::Filter, AppError> {
    use hakodb::query::filter::Operator as HO;
    let op = match f.op {
        hakobackend_core::FilterOp::Eq => HO::Eq,
        hakobackend_core::FilterOp::Ne => HO::Ne,
        hakobackend_core::FilterOp::Gt => HO::Gt,
        hakobackend_core::FilterOp::Lt => HO::Lt,
        hakobackend_core::FilterOp::Gte => HO::Gte,
        hakobackend_core::FilterOp::Lte => HO::Lte,
        hakobackend_core::FilterOp::ArrayContains => HO::ArrayContains,
        hakobackend_core::FilterOp::ArrayContainsAny => HO::ArrayContainsAny,
        hakobackend_core::FilterOp::In => HO::In,
        hakobackend_core::FilterOp::Match => HO::Match,
        hakobackend_core::FilterOp::MatchPrefix => HO::MatchPrefix,
        hakobackend_core::FilterOp::Contains => HO::Contains,
        hakobackend_core::FilterOp::StartsWith => HO::StartsWith,
        hakobackend_core::FilterOp::NotIn => HO::NotIn,
        hakobackend_core::FilterOp::ArrayAllEq => HO::ArrayAllEq,
        hakobackend_core::FilterOp::Between => HO::Between,
        // Presence + Like/EndsWith: native since hakodb 0.25.7 (#502/#507);
        // engine semantics match the contract (absent fails, present-null
        // is a value, Like anchored with %/_ and backslash escapes).
        hakobackend_core::FilterOp::IsNull => HO::IsNull,
        hakobackend_core::FilterOp::IsNotNull => HO::IsNotNull,
        hakobackend_core::FilterOp::Exists => HO::Exists,
        hakobackend_core::FilterOp::Like => HO::Like,
        hakobackend_core::FilterOp::EndsWith => HO::EndsWith,
        hakobackend_core::FilterOp::ArrayContainsAll => HO::ArrayContainsAll,
        hakobackend_core::FilterOp::ArrayAll => HO::ArrayAll,
    };
    if f.op == hakobackend_core::FilterOp::ArrayAll {
        // Operand rides as {"op": "<wire op>", "value": rhs}; the engine
        // reads {"op": "<canonical op name>", "value": rhs} (#612).
        // Convert recursively so nested array-all predicates translate.
        fn conv(v: &serde_json::Value) -> Result<hakodb::document::value::Value, AppError> {
            let obj = v.as_object().ok_or_else(|| {
                AppError::BadRequest("array-all needs {\"op\": \"<element-op>\", \"value\": <rhs>}".into())
            })?;
            let op_s = obj.get("op").and_then(|o| o.as_str()).ok_or_else(|| {
                AppError::BadRequest("array-all predicate needs an \"op\" string".into())
            })?;
            let elem = hakobackend_core::FilterOp::parse(op_s).ok_or_else(|| {
                AppError::BadRequest(format!("array-all element op \"{op_s}\" unknown"))
            })?;
            let rhs = obj.get("value").ok_or_else(|| {
                AppError::BadRequest("array-all predicate needs a \"value\"".into())
            })?;
            let engine_op = match elem {
                hakobackend_core::FilterOp::Eq => HO::Eq,
                hakobackend_core::FilterOp::Ne => HO::Ne,
                hakobackend_core::FilterOp::Gt => HO::Gt,
                hakobackend_core::FilterOp::Lt => HO::Lt,
                hakobackend_core::FilterOp::Gte => HO::Gte,
                hakobackend_core::FilterOp::Lte => HO::Lte,
                hakobackend_core::FilterOp::ArrayContains => HO::ArrayContains,
                hakobackend_core::FilterOp::ArrayContainsAny => HO::ArrayContainsAny,
                hakobackend_core::FilterOp::In => HO::In,
                hakobackend_core::FilterOp::Match => HO::Match,
                hakobackend_core::FilterOp::MatchPrefix => HO::MatchPrefix,
                hakobackend_core::FilterOp::Contains => HO::Contains,
                hakobackend_core::FilterOp::StartsWith => HO::StartsWith,
                hakobackend_core::FilterOp::NotIn => HO::NotIn,
                hakobackend_core::FilterOp::ArrayAllEq => HO::ArrayAllEq,
                hakobackend_core::FilterOp::Between => HO::Between,
                hakobackend_core::FilterOp::IsNull => HO::IsNull,
                hakobackend_core::FilterOp::IsNotNull => HO::IsNotNull,
                hakobackend_core::FilterOp::Exists => HO::Exists,
                hakobackend_core::FilterOp::Like => HO::Like,
                hakobackend_core::FilterOp::EndsWith => HO::EndsWith,
                hakobackend_core::FilterOp::ArrayContainsAll => HO::ArrayContainsAll,
                hakobackend_core::FilterOp::ArrayAll => HO::ArrayAll,
            };
            let rhs_v = if elem == hakobackend_core::FilterOp::ArrayAll {
                conv(rhs)?
            } else {
                json_to_value(rhs)
            };
            Ok(hakodb::query::filter::array_all_predicate(engine_op, rhs_v))
        }
        return Ok(hakodb::query::filter::Filter {
            field: f.field.clone(),
            op,
            value: conv(&f.value)?,
        });
    }
    Ok(hakodb::query::filter::Filter {
        field: f.field.clone(),
        op,
        value: json_to_value(&f.value),
    })
}

/// Cursor shapes keep driver-side evaluation everywhere: native aggregation
/// ignores cursor bounds while the contract counts/filters them.
fn has_cursor(q: &QueryOptions) -> bool {
    q.start_at.is_some()
        || q.start_after.is_some()
        || q.end_at.is_some()
        || q.end_before.is_some()
}

#[async_trait::async_trait]
impl Database for HakoDb {
    fn capabilities(&self) -> hakobackend_core::Capabilities {
        hakobackend_core::Capabilities {
            driver: "hako",
            supports_watch: true,
            supports_transactions: true,
            supports_composite: true,
            supports_fts: true,
            // Engine drop_* family (secondary/fts/vector/composite/
            // traverse/edge) — see drop_index.
            supports_drop_index: true,
            // Unique via shadow registry + serializable tx (see SCHEMA_COLLECTION).
            supports_unique: true,
            // HakoDB doesn't store custom names — always auto (documented).
            supports_named_index: false,
            // Native count/sum/avg (index/sweep, no doc fetch).
            supports_native_aggregation: true,
            // Native vector index + KNN.
            supports_vector: true,
            // Soft delete + restore + sweeper (core 0.20.0; issue #63).
            supports_soft_delete: true,
        }
    }

    async fn ensure_collection(&self, _path: &str) -> Result<(), AppError> {
        // HakoDB is schemaless: collections form on first write. No-op.
        Ok(())
    }

    async fn list_collections(&self) -> Result<Vec<String>, AppError> {
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.list_collections()
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        // ponytail: direct sync call, no spawn_blocking hop. Single-doc reads
        // are microsecond-scale and never fsync (proven ~1us engine-native);
        // the pool schedule+hop costs more than the op itself. The engine is
        // already shared across threads today (Arc + blocking pool), so this
        // changes which threads call it, not the concurrency shape. Bulk
        // paths (list/query/decode-all, ms-scale) stay on the blocking pool.
        // A dedicated single engine thread was rejected: reads would queue
        // behind fsync writes; a dedicated pool keeps the same hop + new
        // machinery for no gain.
        self.inner
            .get(collection, id)
            .map(|opt| opt.map(|h| Self::to_doc(id.to_string(), h)))
            .map_err(|e| AppError::Internal(e.to_string()))
    }

    async fn doc_version(&self, collection: &str, id: &str) -> Result<Option<u64>, AppError> {
        // Composite (collection, id) version key (hakodb#596, PR #597,
        // 0.25.8): the same id in another collection no longer shares a
        // version slot. Counter only — NO time fallback here: the view
        // probe costs ~60µs (measured), more than the decode it would
        // save. Cold-boot docs still get post-fetch ETags from get_json
        // (time is free there, the doc is already decoded); the
        // zero-decode pre-check activates after the first post-boot
        // write warms the map.
        Ok(self.inner.current_version_in(collection, id))
    }

    async fn get_json(
        &self,
        collection: &str,
        id: &str,
    ) -> Result<Option<hakobackend_core::RawDoc>, AppError> {
        // ponytail: same direct-call rule as get (JSON emit is µs-scale;
        // the hop costs more). get_json writes from the pinned view with
        // no owned decode/HashMap/DOM; blob-backed docs fall back inside
        // the engine so bytes still match get().
        // Version mirrors doc_version (counter, else logical time) so the
        // ETag is identical whether it came pre- or post-fetch.
        match self.inner.get_json(collection, id) {
            Ok(Some((time, json_inner))) => {
                let version = self.inner.current_version_in(collection, id).or_else(|| Some(time as u64));
                Ok(Some(hakobackend_core::RawDoc { version, json_inner }))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(AppError::Internal(e.to_string())),
        }
    }

    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
        // Direct translate to the native query model (requires hakodb
        // >= 0.8.24: the planner never pushes a scan limit under unsatisfied
        // ORDER BY, so limit+offset are safe to push for every non-cursor
        // shape). Cursor shapes keep driver-side post-processing (contract
        // cursor semantics are legacy direction-ignorant; native honors
        // direction): no limit pushdown there, then apply cursor+offset+limit
        // exactly as before.
        let cursor = has_cursor(q);
        // Driver-side shapes (#104/#135): empty elemMatch clauses
        // (fail-closed, never vacuous — the engine treats them as
        // vacuously true) and empty not-groups (engine refuses them at
        // decode; conformance belt excludes every row) run as native
        // query + conformance post-filter + sort_and_limit. Non-empty
        // not-groups translate natively below (three-valued fused lane).
        if q.not_groups.iter().any(|g| g.is_empty())
            || q.not_or_groups.iter().any(|g| g.is_empty())
            || q.elem_match.iter().any(|em| em.filters.is_empty())
        {
            let mut query = hakodb::query::query::Query::new(collection);
            query = apply_hints(query, q);
            for f in &q.filters {
                let hf = map_filter(f)?;
                query = query.where_filter(&hf.field, hf.op, hf.value);
            }
            let db = self.inner.clone();
            let docs: Vec<Doc> = tokio::task::spawn_blocking(move || {
                db.query(query)
                    .map(|rows| rows.into_iter().map(|(id, h)| Self::to_doc(id, h)).collect())
                    .map_err(|e| AppError::Internal(e.to_string()))
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
            let docs: Vec<Doc> = docs
                .into_iter()
                .filter(|d| hakobackend_core::conformance::doc_matches_options(d, q))
                .collect();
            return Ok(hakobackend_core::conformance::sort_and_limit(docs, q));
        }
        let mut query = hakodb::query::query::Query::new(collection);
        query = apply_hints(query, q);
        for f in &q.filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        // Or-groups + elemMatch translate natively (#104): engine or
        // semantics are flattened-any, exactly the contract's.
        for group in &q.or_groups {
            for f in group {
                let hf = map_filter(f)?;
                query = query.or_where(&hf.field, hf.op, hf.value);
            }
        }
        for group in &q.not_groups {
            let mut subs = Vec::with_capacity(group.len());
            for f in group {
                subs.push(map_filter(f)?);
            }
            query = query.where_not(subs);
        }
        for group in &q.not_or_groups {
            let mut subs = Vec::with_capacity(group.len());
            for f in group {
                subs.push(map_filter(f)?);
            }
            query = query.where_not_any(subs);
        }
        for em in &q.elem_match {
            if em.filters.is_empty() {
                return Err(AppError::BadRequest("elem_match needs at least one sub-filter".into()));
            }
            let mut subs = Vec::with_capacity(em.filters.len());
            for f in &em.filters {
                subs.push(map_filter(f)?);
            }
            query = query.elem_match(&em.field, subs);
        }
        for o in &q.order_by {
            query = query.order_by(&o.field, matches!(o.direction, hakobackend_core::Direction::Asc));
        }
        if !cursor {
            if let Some(n) = q.limit {
                query = query.limit(n);
            }
            if let Some(n) = q.offset {
                query = query.offset(n);
            }
        }
        let db = self.inner.clone();
        let docs: Vec<Doc> = tokio::task::spawn_blocking(move || {
            db.query(query)
                .map(|rows| rows.into_iter().map(|(id, h)| Self::to_doc(id, h)).collect())
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        if cursor {
            // Native already filters+sorts correctly; apply cursor+offset+limit via the contract.
            Ok(hakobackend_core::conformance::apply_offset_limit(
                hakobackend_core::conformance::apply_cursor(docs, q),
                q,
            ))
        } else {
            Ok(docs)
        }
    }

    async fn insert(&self, collection: &str, mut doc: Doc) -> Result<Doc, AppError> {
        if doc.id.is_empty() {
            doc.id = uuid_like();
        }
        // Contract: explicit id that already exists = AlreadyExists (matches
        // the SQL drivers' ON CONFLICT DO NOTHING).
        if self.get(collection, &doc.id).await?.is_some() {
            return Err(AppError::AlreadyExists);
        }
        self.set(collection, &doc.id.clone(), doc, false).await
    }

    async fn set(&self, collection: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError> {
        // Unique-enforced collections go through the serializable tx (shadow
        // checks); the plain path stays a single put.
        if !self.unique_fields(collection).is_empty() {
            let mut out = self
                .run_transaction(vec![hakobackend_core::TxOp {
                    collection: collection.to_string(),
                    id: id.to_string(),
                    kind: hakobackend_core::TxOpKind::Put { merge, must_exist: false },
                    doc: Some(doc),
                }])
                .await?;
            return out.pop().and_then(|o| o.doc).ok_or_else(|| AppError::Internal("tx without output".into()));
        }
        // Contract: merge=true = shallow top-level merge (read-merge-write).
        let data = if merge {
            let mut base = self
                .get(collection, id)
                .await?
                .map(|old| old.data)
                .unwrap_or_default();
            base.extend(doc.data);
            base
        } else {
            doc.data
        };
        let merged = Doc { id: id.to_string(), data };
        let db = self.inner.clone();
        let vector_fields = self.vector_fields(collection);
        let hako = Self::to_hako_vector(&merged, &vector_fields);
        let (c, i) = (collection.to_string(), id.to_string());
        tokio::task::spawn_blocking(move || {
            db.put(&c, &i, &hako).map_err(|e| {
                let m = e.to_string();
                if is_schema_violation(&m) {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(Doc { id: i, data: merged.data })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        // Unique shadows must be unlinked atomically with the doc.
        if !self.unique_fields(collection).is_empty() {
            let mut out = self
                .run_transaction(vec![hakobackend_core::TxOp {
                    collection: collection.to_string(),
                    id: id.to_string(),
                    kind: hakobackend_core::TxOpKind::Delete,
                    doc: None,
                }])
                .await?;
            return Ok(out.pop().and_then(|o| o.doc));
        }
        let prev = self.get(collection, id).await?;
        let db = self.inner.clone();
        let (c, i) = (collection.to_string(), id.to_string());
        tokio::task::spawn_blocking(move || {
            db.delete(&c, &i)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        Ok(prev)
    }

    async fn delete_force(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        // Route through the soft path first — it owns the atomic unique-
        // shadow unlink — then hard-delete the tombstone so nothing is
        // restoreable, and hard-remove the retention record the soft pass
        // wrote (force = no restoreable trace, not a stale-listed record).
        let prev = self.delete(collection, id).await?;
        let db = self.inner.clone();
        let (c, i) = (collection.to_string(), id.to_string());
        tokio::task::spawn_blocking(move || {
            db.delete_force(&c, &i)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            db.delete_force("__hako_softdel", &format!("{c}/{i}"))
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        Ok(prev)
    }

    async fn restore(&self, collection: &str, id: &str) -> Result<Doc, AppError> {
        // 404 up front when there is no record; anything the engine refuses
        // after the record existed = the cancel rule → 409.
        let db = self.inner.clone();
        let c = collection.to_string();
        let i = id.to_string();
        let present = tokio::task::spawn_blocking(move || {
            Ok(db
                .restore_available(Some(&c))
                .map_err(|e| AppError::Internal(e.to_string()))?
                .iter()
                .any(|e| e.id == i))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        if !present {
            return Err(AppError::NotFound);
        }
        let db = self.inner.clone();
        let (c, i) = (collection.to_string(), id.to_string());
        tokio::task::spawn_blocking(move || {
            db.restore(&c, &i).map_err(|e| AppError::Conflict(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        self.get(collection, id)
            .await?
            .ok_or_else(|| AppError::Internal("restore: doc missing after restore".into()))
    }

    async fn restore_available(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<hakobackend_core::RestoreRecord>, AppError> {
        let db = self.inner.clone();
        let col = collection.map(|c| c.to_string());
        tokio::task::spawn_blocking(move || {
            let rows = db
                .restore_available(col.as_deref())
                .map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(rows.into_iter().map(restore_record).collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn delete_queue(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<hakobackend_core::RestoreRecord>, AppError> {
        let db = self.inner.clone();
        let col = collection.map(|c| c.to_string());
        tokio::task::spawn_blocking(move || {
            let rows = db
                .delete_queue(col.as_deref())
                .map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(rows.into_iter().map(restore_record).collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn sweep_now(&self) -> Result<u64, AppError> {
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.sweep_now().map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    /// Engine refusal strings (`relocate: …`, `unload: …`) are operator
    /// input problems (400); anything else is a server fault (500).
    async fn relocate(&self, src: &str, dst: &str, ids: &[String]) -> Result<(Vec<String>, Vec<String>), AppError> {
        let db = self.inner.clone();
        let (s, d, i) = (src.to_string(), dst.to_string(), ids.to_vec());
        tokio::task::spawn_blocking(move || {
            db.relocate_docs(&s, &d, &i)
                .map(|r| (r.moved, r.missing))
                .map_err(engine_err)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn load_collection(&self, collection: &str) -> Result<(), AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || db.load_collection(&c).map_err(engine_err))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn unload_collection(&self, collection: &str) -> Result<(), AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || db.unload_collection(&c).map_err(engine_err))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn unloaded_collections(&self) -> Result<Vec<String>, AppError> {
        Ok(self.inner.unloaded_lazy_collections())
    }

    async fn sum(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        // ponytail: native aggregation (view-based sweep, no full decode)
        // instead of fetch-all + reduce. Same cursor rule as count: native
        // aggregation ignores cursor bounds, the contract counts them.
        // Semantics match the default exactly (numeric-only, missing skip).
        if has_cursor(q) {
            return Ok(self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                .sum());
        }
        self.aggregate_one(collection, field, q, false).await
    }

    /// COUNT(DISTINCT) (#257): native engine lane; cursor shapes fall
    /// back to list-reduce like the numeric ops.
    async fn count_distinct(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
    ) -> Result<f64, AppError> {
        if has_cursor(q) {
            let docs = self.list(collection, q).await?;
            return Ok(hakobackend_core::distinct_count(
                docs.iter().filter_map(|d| d.data.get(field)),
            ) as f64);
        }
        self.aggregate_op(collection, field, q, "count_distinct").await
    }

    async fn avg(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        if has_cursor(q) {
            let nums: Vec<f64> = self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                .collect();
            return Ok(if nums.is_empty() {
                0.0
            } else {
                nums.iter().sum::<f64>() / nums.len() as f64
            });
        }
        self.aggregate_one(collection, field, q, true).await
    }

    async fn min(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        if has_cursor(q) {
            let nums: Vec<f64> = self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                .collect();
            return Ok(if nums.is_empty() {
                0.0
            } else {
                nums.iter().copied().fold(f64::INFINITY, f64::min)
            });
        }
        self.aggregate_op(collection, field, q, "min").await
    }

    async fn max(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        if has_cursor(q) {
            let nums: Vec<f64> = self
                .list(collection, q)
                .await?
                .iter()
                .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                .collect();
            return Ok(if nums.is_empty() {
                0.0
            } else {
                nums.iter().copied().fold(f64::NEG_INFINITY, f64::max)
            });
        }
        self.aggregate_op(collection, field, q, "max").await
    }

    // Grouped aggregation (#97 stage-1 COUNT lane; #88 general lane on
    // engine 0.25.8): the engine's general hash grouping (#595, capped
    // at 1M groups #600) now serves every op (count/sum/avg/min/max)
    // with any filter shape, natively translated like `list`. Shapes
    // that stay on the exact gateway reduce: cursor bounds and
    // doc-level limit/offset (the contract applies them pre-grouping;
    // the engine applies them to groups), empty belt groups (empty
    // not/or group, empty elemMatch — conformance belt semantics), and
    // no ops. Absent group-field docs are excluded on both lanes
    // (unified-match); engine min/max report a missing key for a group
    // with no numeric values, mapped to the contract's 0.0.
    async fn group_aggregation(
        &self,
        collection: &str,
        group_field: &str,
        ops: &[hakobackend_core::AggOp],
        q: &QueryOptions,
    ) -> Result<Vec<hakobackend_core::GroupAggRow>, AppError> {
        use hakobackend_core::AggOp;
        let belt = q.not_groups.iter().any(|g| g.is_empty())
            || q.not_or_groups.iter().any(|g| g.is_empty())
            || q.elem_match.iter().any(|em| em.filters.is_empty());
        let native_ok = !ops.is_empty()
            && !belt
            && !has_cursor(q)
            && q.limit.is_none()
            && q.offset.is_none();
        if native_ok {
            // Same native translation as `list` (filters/or/not/elem).
            let mut query = hakodb::query::query::Query::new(collection);
            query = apply_hints(query, q);
            for f in &q.filters {
                let hf = map_filter(f)?;
                query = query.where_filter(&hf.field, hf.op, hf.value);
            }
            for group in &q.or_groups {
                for f in group {
                    let hf = map_filter(f)?;
                    query = query.or_where(&hf.field, hf.op, hf.value);
                }
            }
            for group in &q.not_groups {
                let mut subs = Vec::with_capacity(group.len());
                for f in group {
                    subs.push(map_filter(f)?);
                }
                query = query.where_not(subs);
            }
            for group in &q.not_or_groups {
                let mut subs = Vec::with_capacity(group.len());
                for f in group {
                    subs.push(map_filter(f)?);
                }
                query = query.where_not_any(subs);
            }
            for em in &q.elem_match {
                let mut subs = Vec::with_capacity(em.filters.len());
                for f in &em.filters {
                    subs.push(map_filter(f)?);
                }
                query = query.elem_match(&em.field, subs);
            }
            query = query.group_by(group_field);
            for op in ops {
                query = query.aggregate(match op {
                    AggOp::Count => hakodb::query::query::AggregateOp::Count,
                    AggOp::Sum(f) => hakodb::query::query::AggregateOp::Sum(f.clone()),
                    AggOp::Avg(f) => hakodb::query::query::AggregateOp::Avg(f.clone()),
                    AggOp::Min(f) => hakodb::query::query::AggregateOp::Min(f.clone()),
                    AggOp::Max(f) => hakodb::query::query::AggregateOp::Max(f.clone()),
                    AggOp::CountDistinct(f) => {
                        hakodb::query::query::AggregateOp::CountDistinct(f.clone())
                    }
                });
            }
            let db = self.inner.clone();
            let keys: Vec<String> = ops.iter().map(|o| o.key()).collect();
            let rows = tokio::task::spawn_blocking(move || db.execute_grouped_aggregation(query))
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            return match rows {
                Ok(rows) => Ok(rows
                    .into_iter()
                    .map(|r| {
                        let key = r.key.first().map(|(_, v)| v.to_json()).unwrap_or(serde_json::Value::Null);
                        let values = keys
                            .iter()
                            .map(|k| r.values.get(k).copied().unwrap_or(0.0))
                            .collect();
                        hakobackend_core::GroupAggRow { key, values }
                    })
                    .collect()),
                // The group cap (#600) is a client-narrowable condition:
                // surface it as 400 with the engine's own guidance,
                // never swallow it into the reduce.
                Err(e) => {
                    let m = e.to_string();
                    if m.contains("too many groups") {
                        Err(AppError::BadRequest(m))
                    } else {
                        Err(AppError::Internal(m))
                    }
                }
            };
        }
        let docs = self.list(collection, q).await?;
        Ok(hakobackend_core::conformance::group_reduce(&docs, group_field, ops))
    }

    // Join (#88): native engine lanes on hakodb >=0.25.8 — keyed
    // (by id, or by indexed inner field), hashed (unindexed inner
    // field, engine-capped build), reference (outer {"__ref__": ..}
    // values). Belt shapes (empty not/or groups, empty elemMatch) fall
    // back to the conformance gateway reduce over `list`, exactly like
    // `list` itself. Cursor shapes reject loudly (both lanes).
    async fn join(
        &self,
        collection: &str,
        q: &QueryOptions,
        spec: &hakobackend_core::JoinSpec,
    ) -> Result<Vec<hakobackend_core::JoinRow>, AppError> {
        use hakobackend_core::{JoinMode, JoinRow};
        if spec.on_outer.is_empty() || spec.collection.is_empty() {
            return Err(AppError::BadRequest("join needs on_outer and an inner collection".into()));
        }
        if spec.mode == JoinMode::Hash && spec.on_inner.as_deref().is_none_or(|s| s.is_empty()) {
            return Err(AppError::BadRequest("hash join needs on_inner".into()));
        }
        if has_cursor(q) {
            return Err(AppError::BadRequest("join does not support cursor options".into()));
        }
        let belt = q.not_groups.iter().any(|g| g.is_empty())
            || q.not_or_groups.iter().any(|g| g.is_empty())
            || q.elem_match.iter().any(|em| em.filters.is_empty());
        if belt {
            let inner_docs = self.list(&spec.collection, &QueryOptions::default()).await?;
            let mut outer_q = q.clone();
            outer_q.limit = None;
            outer_q.offset = None;
            let outer_docs = self.list(collection, &outer_q).await?;
            let rows = hakobackend_core::conformance::join_reduce(&outer_docs, &inner_docs, spec);
            let sliced: Vec<JoinRow> = rows.into_iter().skip(q.offset.unwrap_or(0)).collect();
            return Ok(match q.limit {
                Some(n) => sliced.into_iter().take(n).collect(),
                None => sliced,
            });
        }
        let mut query = hakodb::query::query::Query::new(collection);
        for f in &q.filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        for group in &q.or_groups {
            for f in group {
                let hf = map_filter(f)?;
                query = query.or_where(&hf.field, hf.op, hf.value);
            }
        }
        for group in &q.not_groups {
            let mut subs = Vec::with_capacity(group.len());
            for f in group {
                subs.push(map_filter(f)?);
            }
            query = query.where_not(subs);
        }
        for group in &q.not_or_groups {
            let mut subs = Vec::with_capacity(group.len());
            for f in group {
                subs.push(map_filter(f)?);
            }
            query = query.where_not_any(subs);
        }
        for em in &q.elem_match {
            let mut subs = Vec::with_capacity(em.filters.len());
            for f in &em.filters {
                subs.push(map_filter(f)?);
            }
            query = query.elem_match(&em.field, subs);
        }
        for o in &q.order_by {
            query = query.order_by(&o.field, matches!(o.direction, hakobackend_core::Direction::Asc));
        }
        if let Some(n) = q.limit {
            query = query.limit(n);
        }
        if let Some(n) = q.offset {
            query = query.offset(n);
        }
        let inner_col = spec.collection.clone();
        let on_inner = spec.on_inner.clone().unwrap_or_default();
        let fields: Vec<String> = spec.fields.clone();
        let on_outer = spec.on_outer.clone();
        let mode = spec.mode;
        let db = self.inner.clone();
        let rows = tokio::task::spawn_blocking(move || {
            let mut join = match mode {
                JoinMode::Reference => hakodb::query::join::Join::by_reference(&inner_col, &on_outer),
                JoinMode::Hash => hakodb::query::join::Join::by_field(&inner_col, &on_outer, &on_inner),
                JoinMode::Keyed if on_inner.is_empty() => hakodb::query::join::Join::by_id(&inner_col, &on_outer),
                JoinMode::Keyed => hakodb::query::join::Join::by_field(&inner_col, &on_outer, &on_inner),
            };
            if !fields.is_empty() {
                let refs: Vec<&str> = fields.iter().map(|s| s.as_str()).collect();
                join = join.with_fields(&refs);
            }
            match mode {
                JoinMode::Reference => db.join_references(query, join),
                JoinMode::Hash => db.join_hashed(query, join),
                JoinMode::Keyed => db.join(query, join),
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
        match rows {
            Ok(rows) => Ok(rows
                .into_iter()
                .map(|r| JoinRow {
                    outer: Self::to_doc(r.outer_id, r.outer),
                    inner: Self::to_doc(r.inner_id, r.inner),
                })
                .collect()),
            Err(e) => {
                let m = e.to_string();
                if m.contains("join:") {
                    Err(AppError::BadRequest(m))
                } else {
                    Err(AppError::Internal(m))
                }
            }
        }
    }

    // Collection schemas (#156): engine passthrough. set/clear persist
    // (schemas.json) inside the engine call; declaration errors are
    // client faults (400), everything else internal.
    async fn set_schema(
        &self,
        collection: &str,
        schema: &hakobackend_core::CollectionSchema,
    ) -> Result<(), AppError> {
        let es = engine_schema(schema);
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || db.set_schema(&c, es))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
            .map_err(|e| {
                let m = e.to_string();
                if m.contains("schema:") || m.contains("InvalidInput") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })
    }

    async fn get_schema(
        &self,
        collection: &str,
    ) -> Result<Option<hakobackend_core::CollectionSchema>, AppError> {
        Ok(self.inner.schema(collection).as_ref().map(core_schema))
    }

    async fn clear_schema(&self, collection: &str) -> Result<(), AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || db.clear_schema(&c))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
            .map_err(|e| AppError::Internal(e.to_string()))
    }

    async fn list_schemas(
        &self,
    ) -> Result<std::collections::HashMap<String, hakobackend_core::CollectionSchema>, AppError> {
        Ok(self
            .inner
            .list_schemas()
            .into_iter()
            .map(|(k, v)| (k, core_schema(&v)))
            .collect())
    }

    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        // ponytail: native aggregation instead of fetch-all + len (O(1)
        // unfiltered, O(index) eq-filtered, sweep otherwise — no per-doc
        // decode/convert/transfer). Cursor shapes keep the legacy path:
        // native aggregation ignores cursor bounds, the contract counts them.
        if has_cursor(q) || q.has_complex() {
            return Ok(self.list(collection, q).await?.len() as u64);
        }
        let mut query = hakodb::query::query::Query::new(collection);
        for f in &q.filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        query = query.aggregate(hakodb::query::query::AggregateOp::Count);
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.execute_aggregation(query)
                .map(|m| m.get("count").copied().unwrap_or(0.0) as u64)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    // --- Engine admin (#100): native engine calls via spawn_blocking.
    async fn engine_stats(&self) -> Result<serde_json::Value, AppError> {
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || serde_json::to_value(db.get_stats()).map_err(|e| AppError::Internal(e.to_string())))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn collection_stats(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || {
            let s = db.collection_stats(&c).map_err(|e| AppError::Internal(e.to_string()))?;
            serde_json::to_value(&s).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn effective_config(&self) -> Result<serde_json::Value, AppError> {
        // Engine reports the full resolved config incl.
        // value_blob_threshold_bytes since 0.25.7 (#585) — pure passthrough.
        Ok(self.inner.effective_config())
    }

    async fn indexes_ready(&self) -> Result<bool, AppError> {
        Ok(self.inner.is_indexes_ready())
    }

    async fn drop_collection(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || {
            let r = db.drop_collection(&c).map_err(|e| AppError::Internal(e.to_string()))?;
            serde_json::to_value(&r).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn rename_collection(&self, from: &str, to: &str) -> Result<serde_json::Value, AppError> {
        let db = self.inner.clone();
        let (f, t) = (from.to_string(), to.to_string());
        tokio::task::spawn_blocking(move || {
            let n = db.rename_collection(&f, &t).map_err(|e| AppError::Internal(e.to_string()))?;
            Ok::<_, AppError>(serde_json::json!({ "moved": n }))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn reset_collection(&self, collection: &str) -> Result<u64, AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || {
            db.reset_collection(&c)
                .map(|n| n as u64)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn engine_flush(&self) -> Result<(), AppError> {
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || db.flush().map_err(|e| AppError::Internal(e.to_string())))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn engine_compact(&self, collection: Option<&str>) -> Result<(), AppError> {
        let db = self.inner.clone();
        let c = collection.map(str::to_string);
        tokio::task::spawn_blocking(move || match &c {
            Some(coll) => db.compact_collection(coll),
            None => db.compact(),
        }
        .map_err(|e| AppError::Internal(e.to_string())))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn engine_vacuum(&self, collection: &str) -> Result<(), AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || db.vacuum(&c).map_err(|e| AppError::Internal(e.to_string())))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn engine_backup(&self, dest: &str) -> Result<(), AppError> {
        if dest.is_empty() || dest.contains('\0') {
            return Err(AppError::BadRequest("backup dest required".into()));
        }
        let db = self.inner.clone();
        let d = std::path::PathBuf::from(dest);
        tokio::task::spawn_blocking(move || db.backup(&d).map_err(|e| AppError::Internal(e.to_string())))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    }

    // Bulk mutation (#103): native engine lanes; emulated-op filters
    // fall back to the exact reduce (list+tx over this driver).
    async fn patch_where(
        &self,
        collection: &str,
        filters: &[hakobackend_core::Filter],
        patch: &serde_json::Value,
    ) -> Result<u64, AppError> {
        let obj = patch
            .as_object()
            .ok_or_else(|| AppError::BadRequest("patch must be a JSON object".into()))?;
        let updates: Vec<(String, hakodb::document::value::Value)> =
            obj.iter().map(|(k, v)| (k.clone(), json_to_value(v))).collect();
        let mut query = hakodb::query::query::Query::new(collection);
        for f in filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.patch_where(query, updates)
                .map(|n| n as u64)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn delete_where(
        &self,
        collection: &str,
        filters: &[hakobackend_core::Filter],
    ) -> Result<u64, AppError> {
        let mut query = hakodb::query::query::Query::new(collection);
        for f in filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.delete_where(query)
                .map(|n| n as u64)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn subscribe(
        &self,
        collection: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        use std::collections::hash_map::Entry;
        let mut channels = self.channels.lock().await;
        // Lazy both ways: prune bridges whose last receiver is gone (their
        // thread exits on its own within one idle tick — see spawn_bridge),
        // then share or spawn.
        channels.retain(|_, tx| tx.receiver_count() > 0);
        match channels.entry(collection.to_string()) {
            Entry::Occupied(e) => Ok(e.into_mut().subscribe()),
            Entry::Vacant(v) => {
                let (tx, _) = tokio::sync::broadcast::channel(256);
                let rx = tx.subscribe();
                // The bridge lives only while receivers exist (lazy teardown).
                spawn_bridge(self.inner.clone(), v.key().clone(), tx.clone());
                v.insert(tx);
                Ok(rx)
            }
        }
    }

    async fn hql_classify(&self, script: &str) -> Result<Vec<hakobackend_core::HqlStmtInfo>, AppError> {
        use hakobackend_core::{HqlStmtInfo, HqlStmtKind};
        use hakodb::hql::Stmt;
        let stmts = hakodb::hql::parse(script).map_err(|e| match e {
            hakodb::hql::HqlError::Runtime { message, .. } => {
                eprintln!("[ub] hql classify runtime error: {message}");
                AppError::Internal("hql runtime error".into())
            }
            other => AppError::BadRequest(other.to_string()),
        })?;
        fn joined(p: &hakodb::hql::CollectionPath) -> String {
            p.segments.join("/")
        }
        fn anchor_coll(p: &hakodb::hql::CollectionPath) -> String {
            if !p.quoted && p.segments.len() >= 2 {
                p.segments[..p.segments.len() - 1].join("/")
            } else {
                joined(p)
            }
        }
        fn literal_id(expr: &Option<hakodb::hql::Expr>) -> Option<String> {
            match expr {
                Some(hakodb::hql::Expr::Literal(hakodb::document::value::Value::String(text))) => {
                    Some(text.clone())
                }
                _ => None,
            }
        }
        fn classify_stmt(s: &Stmt, out: &mut Vec<HqlStmtInfo>) {
            match s {
                Stmt::Select(sel) => {
                    let point = !sel.collection.quoted && sel.collection.segments.len() == 2;
                    out.push(HqlStmtInfo {
                        kind: if point { HqlStmtKind::PointRead } else { HqlStmtKind::Select },
                        collection: if point { sel.collection.segments[0].clone() } else { joined(&sel.collection) },
                        doc_id: if point { Some(sel.collection.segments[1].clone()) } else { None },
                    });
                }
                Stmt::Join(j) => {
                    // A join reads TWO collections: the outer side (the
                    // scanned one) and the inner side (the looked-up one).
                    // Both are classified, so the gateway gates both — a
                    // join must never read a collection the caller may
                    // not read (#231).
                    //
                    // The FULL path is the collection here: a join side is
                    // a collection (the engine refuses `c/id` as a join
                    // side), so the path is never a point read and the
                    // whole nested path is the one the engine reads.
                    out.push(HqlStmtInfo { kind: HqlStmtKind::Join, collection: joined(&j.outer), doc_id: None });
                    out.push(HqlStmtInfo { kind: HqlStmtKind::Join, collection: joined(&j.inner), doc_id: None });
                }
                Stmt::Insert(ins) => {
                    // Multi-row form (0.26.8, #252): one info per row so
                    // the gateway gates every row on the Create slot.
                    for row in &ins.rows {
                        out.push(HqlStmtInfo {
                            kind: HqlStmtKind::Insert,
                            collection: joined(&ins.collection),
                            doc_id: literal_id(&row.doc_id),
                        });
                    }
                }
                Stmt::Update(u) => out.push(HqlStmtInfo { kind: HqlStmtKind::Update, collection: joined(&u.collection), doc_id: None }),
                Stmt::Delete(d) => out.push(HqlStmtInfo { kind: HqlStmtKind::Delete, collection: joined(&d.collection), doc_id: None }),
                Stmt::Upsert(u) => {
                    for row in &u.rows {
                        out.push(HqlStmtInfo {
                            kind: HqlStmtKind::Upsert,
                            collection: joined(&u.collection),
                            doc_id: literal_id(&row.doc_id),
                        });
                    }
                }
                Stmt::Batch(b) => {
                    // The write batch (0.26.8, #252): recurse so every
                    // inner statement is gated on its own slot.
                    for inner in &b.statements {
                        classify_stmt(inner, out);
                    }
                }
                Stmt::Traverse(tr) => {
                    out.push(HqlStmtInfo { kind: HqlStmtKind::Traverse, collection: anchor_coll(&tr.anchor), doc_id: None });
                    if let Some(via) = &tr.via {
                        out.push(HqlStmtInfo { kind: HqlStmtKind::Traverse, collection: via.clone(), doc_id: None });
                    }
                }
                Stmt::Match(m) => {
                    out.push(HqlStmtInfo { kind: HqlStmtKind::Match, collection: anchor_coll(&m.anchor), doc_id: None });
                    if let Some(via) = &m.via {
                        out.push(HqlStmtInfo { kind: HqlStmtKind::Match, collection: via.clone(), doc_id: None });
                    }
                }
                Stmt::Near(n) => out.push(HqlStmtInfo { kind: HqlStmtKind::Near, collection: n.collection.clone(), doc_id: None }),
                Stmt::Hybrid(h) => out.push(HqlStmtInfo { kind: HqlStmtKind::Hybrid, collection: h.collection.clone(), doc_id: None }),
                Stmt::Begin => out.push(HqlStmtInfo { kind: HqlStmtKind::Begin, collection: String::new(), doc_id: None }),
                Stmt::Commit => out.push(HqlStmtInfo { kind: HqlStmtKind::Commit, collection: String::new(), doc_id: None }),
                Stmt::Rollback => out.push(HqlStmtInfo { kind: HqlStmtKind::Rollback, collection: String::new(), doc_id: None }),
                // 0.26.11 (#754/#755): DDL/SHOW statements have no engine ACL —
                // the gateway gates them on the admin surface (kind carries the
                // intent; `collection` is informational for SHOW, the target for
                // SET/CLEAR/CREATE/DROP). `EXPLAIN` recurses so the inner
                // statement is gated exactly as if it were executed.
                Stmt::SetSchema(decl) => out.push(HqlStmtInfo { kind: HqlStmtKind::SchemaAdmin, collection: decl.collection.clone(), doc_id: None }),
                Stmt::ClearSchema(coll) => out.push(HqlStmtInfo { kind: HqlStmtKind::SchemaAdmin, collection: coll.clone(), doc_id: None }),
                Stmt::ShowSchema(coll) => out.push(HqlStmtInfo { kind: HqlStmtKind::SchemaAdmin, collection: coll.clone(), doc_id: None }),
                Stmt::CreateIndex(decl) => out.push(HqlStmtInfo { kind: HqlStmtKind::IndexAdmin, collection: decl.collection.clone(), doc_id: None }),
                Stmt::DropIndex(decl) => out.push(HqlStmtInfo { kind: HqlStmtKind::IndexAdmin, collection: decl.collection.clone(), doc_id: None }),
                Stmt::ShowIndexes(coll) => out.push(HqlStmtInfo { kind: HqlStmtKind::IndexAdmin, collection: coll.clone(), doc_id: None }),
                Stmt::Explain(inner) => classify_stmt(inner, out),
            }
        }
        let mut out: Vec<HqlStmtInfo> = Vec::new();
        for s in &stmts {
            classify_stmt(s, &mut out);
        }
        Ok(out)
    }

    async fn hql_execute(&self, script: &str, params: serde_json::Value) -> Result<Vec<serde_json::Value>, AppError> {
        // Unique guard (#203 security audit): engine-level HQL writes
        // bypass the adapter shadow claims that enforce simple unique
        // indexes, so mutations against unique-enforced collections are
        // refused here — REST writes carry the claim check. Reads and
        // mutations on other collections pass through.
        {
            use hakodb::hql::Stmt;
            let stmts = hakodb::hql::parse(script).map_err(|e| match e {
                hakodb::hql::HqlError::Runtime { message, .. } => {
                    eprintln!("[ub] hql runtime error: {message}");
                    AppError::Internal("hql runtime error".into())
                }
                other => AppError::BadRequest(other.to_string()),
            })?;
            fn flatten<'x>(s: &'x Stmt, out: &mut Vec<&'x Stmt>) {
                match s {
                    Stmt::Batch(b) => {
                        for inner in &b.statements {
                            flatten(inner, out);
                        }
                    }
                    _ => out.push(s),
                }
            }
            let mut flat: Vec<&Stmt> = Vec::new();
            for s in &stmts {
                flatten(s, &mut flat);
            }
            for s in flat {
                let (coll, is_mutation) = match s {
                    Stmt::Insert(ins) => (ins.collection.segments.join("/"), true),
                    Stmt::Update(u) => (u.collection.segments.join("/"), true),
                    Stmt::Delete(d) => (d.collection.segments.join("/"), true),
                    // An upsert writes too — it must not slip past the
                    // unique guard (#231).
                    Stmt::Upsert(u) => (u.collection.segments.join("/"), true),
                    _ => (String::new(), false),
                };
                if is_mutation && !self.unique_fields(&coll).is_empty() {
                    return Err(AppError::BadRequest(format!(
                        "hql mutations bypass unique enforcement on `{coll}`; use REST writes"
                    )));
                }
                // Doc-id charset (#208): REST valid_names rejects ids with
                // '/' or control chars; engine INSERT accepts any string
                // (empty = engine-generated, REST create parity). Literal
                // ids were already gated at classify; resolve param-bound
                // ids here against the JSON params (unbound/non-string
                // params fall through to the engine's own errors).
                let rows: &[hakodb::hql::WriteRow] = match s {
                    Stmt::Insert(ins) => &ins.rows,
                    Stmt::Upsert(u) => &u.rows,
                    _ => &[],
                };
                for row in rows {
                    if let Some(expr) = &row.doc_id {
                        use hakodb::document::value::Value as HV;
                        let resolved = match expr {
                            hakodb::hql::Expr::Literal(HV::String(text)) => Some(text.clone()),
                            hakodb::hql::Expr::Param(name) => match &params {
                                serde_json::Value::Object(map) => {
                                    map.get(name.as_str()).and_then(|v| v.as_str()).map(str::to_string)
                                }
                                serde_json::Value::Array(items) => name
                                    .parse::<usize>()
                                    .ok()
                                    .and_then(|n| n.checked_sub(1))
                                    .and_then(|idx| items.get(idx))
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string),
                                _ => None,
                            },
                            _ => None,
                        };
                        if let Some(id) = resolved {
                            if !id.is_empty() && !hakobackend_core::valid_doc_id(&id) {
                                return Err(AppError::BadRequest("invalid document id".into()));
                            }
                        }
                    }
                }
            }
        }
        let mut p = hakodb::hql::HqlParams::new();
        match &params {
            serde_json::Value::Null => {}
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    p = p.with(k, json_to_value(v));
                }
            }
            serde_json::Value::Array(items) => {
                p = hakodb::hql::HqlParams::positional(items.iter().map(json_to_value).collect());
            }
            _ => return Err(AppError::BadRequest("hql params must be an object or array".into())),
        }
        let script = script.to_string();
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            db.hql(&script, &p)
                .map(|rows| {
                    rows.iter()
                        .map(|r| {
                            let mut o = serde_json::Map::new();
                            if !r.id.is_empty() {
                                o.insert("id".to_string(), serde_json::json!(r.id));
                            }
                            for (k, v) in &r.fields {
                                o.insert(k.clone(), v.to_json());
                            }
                            serde_json::Value::Object(o)
                        })
                        .collect()
                })
                .map_err(|e| match e {
                    hakodb::hql::HqlError::Runtime { message, .. } => {
                        if is_schema_violation(&message) {
                            AppError::BadRequest(message)
                        } else {
                            eprintln!("[ub] hql runtime error: {message}");
                            AppError::Internal("hql runtime error".into())
                        }
                    }
                    other => AppError::BadRequest(other.to_string()),
                })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn create_index(&self, collection: &str, spec: &hakobackend_core::IndexSpec) -> Result<hakobackend_core::IndexInfo, AppError> {
        hakobackend_core::conformance::validate_spec(self.capabilities(), spec)?;
        // Unique on hako = engine index (lookup speed) + shadow registry
        // (enforcement). Single-field simple only; composite/FTS unique
        // stays a clear rejection like the SQL drivers' FTS rule.
        if spec.unique {
            if spec.kind != hakobackend_core::IndexKind::Simple || spec.fields.len() != 1 {
                return Err(AppError::BadRequest("hako unique needs exactly one simple field".into()));
            }
            let field = spec.fields[0].clone();
            // Backfill (#192): documents that predate the index have no
            // shadow claims, so enforcement was blind to their values
            // (create path accepted duplicates of pre-existing values).
            // Scan once: historical duplicates reject creation loudly
            // (engine unique-backfill parity); clean values get their
            // shadows written before enforcement registers.
            {
                let db = self.inner.clone();
                let c = collection.to_string();
                let f = field.clone();
                let scol = uniq_collection(collection);
                tokio::task::spawn_blocking(move || -> Result<(), AppError> {
                    let rows = db
                        .query(hakodb::query::query::Query::new(&c))
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
                    for (id, doc) in rows {
                        let doc = HakoDb::to_doc(id.clone(), doc);
                        let Some(key) = doc.data.get(&f).and_then(uniq_key) else {
                            continue;
                        };
                        let sid = uniq_sid(&f, &key);
                        if let Some(other) = seen.get(&sid) {
                            if *other != id {
                                return Err(AppError::BadRequest(format!(
                                    "unique index creation failed: duplicate value for field `{f}` (held by {other} and {id}); resolve historical duplicates first"
                                )));
                            }
                            continue;
                        }
                        seen.insert(sid.clone(), id.clone());
                        match db.get(&scol, &sid) {
                            Ok(Some(existing)) => {
                                let holder = existing
                                    .get("holder")
                                    .and_then(|v| match v {
                                        hakodb::document::value::Value::String(s) => Some(s.to_string()),
                                        _ => None,
                                    });
                                if holder.as_deref().is_some_and(|h| h != id.as_str()) {
                                    return Err(AppError::BadRequest(format!(
                                        "unique index creation failed: duplicate value for field `{f}` (held by {} and {id}); resolve historical duplicates first",
                                        holder.unwrap_or_default()
                                    )));
                                }
                            }
                            _ => {
                                let mut sdoc = hakodb::document::hako_doc::HakoDoc::default();
                                sdoc.insert(
                                    "holder",
                                    hakodb::document::value::Value::String(id.clone().into()),
                                );
                                db.put(&scol, &sid, &sdoc).map_err(|e| AppError::Internal(e.to_string()))?;
                            }
                        }
                    }
                    Ok(())
                })
                .await
                .map_err(|e| AppError::Internal(e.to_string()))??;
            }
            let db = self.inner.clone();
            let c = collection.to_string();
            let f2 = field.clone();
            tokio::task::spawn_blocking(move || {
                db.create_index(&c, &f2).map_err(|e| AppError::Internal(e.to_string()))
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
            let db = self.inner.clone();
            let c = collection.to_string();
            let f3 = field.clone();
            let sparse3 = spec.sparse;
            let merged = tokio::task::spawn_blocking(move || {
                // Merge with any existing registry entry: a second unique
                // field must not destroy the first one's enforcement.
                let mut fields: Vec<String> = Vec::new();
                if let Ok(Some(existing)) = db.get(SCHEMA_COLLECTION, &format!("uniq:{c}")) {
                    if let Some(hakodb::document::value::Value::Array(items)) = existing.get("fields") {
                        for it in items {
                            if let hakodb::document::value::Value::String(s) = it {
                                fields.push(s.to_string());
                            }
                        }
                    }
                }
                if !fields.iter().any(|f| f == &f3) {
                    fields.push(f3.clone());
                }
                let mut sparse_fields: Vec<String> = Vec::new();
                if let Ok(Some(existing)) = db.get(SCHEMA_COLLECTION, &format!("uniq:{c}")) {
                    if let Some(hakodb::document::value::Value::Array(items)) = existing.get("sparse_fields") {
                        for it in items {
                            if let hakodb::document::value::Value::String(s) = it {
                                sparse_fields.push(s.to_string());
                            }
                        }
                    }
                }
                if sparse3 && !sparse_fields.iter().any(|f| f == &f3) {
                    sparse_fields.push(f3.clone());
                }
                let mut doc = hakodb::document::hako_doc::HakoDoc::default();
                doc.insert(
                    "sparse_fields",
                    hakodb::document::value::Value::Array(
                        sparse_fields
                            .iter()
                            .map(|s| hakodb::document::value::Value::String(s.clone().into()))
                            .collect(),
                    ),
                );
                doc.insert(
                    "fields",
                    hakodb::document::value::Value::Array(
                        fields
                            .iter()
                            .map(|s| hakodb::document::value::Value::String(s.clone().into()))
                            .collect(),
                    ),
                );
                db.put(SCHEMA_COLLECTION, &format!("uniq:{c}"), &doc)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                Ok::<Vec<String>, AppError>(fields)
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
            self.unique.lock().unwrap().insert(collection.to_string(), merged);
            if spec.sparse {
                let mut smap = self.unique_sparse.lock().unwrap();
                let entry = smap.entry(collection.to_string()).or_default();
                if !entry.iter().any(|f| f == &field) {
                    entry.push(field.clone());
                }
            }
            let logical = spec.name.clone().unwrap_or(field.clone());
            return Ok(hakobackend_core::IndexInfo {
                name: logical,
                fields: vec![field],
                unique: true,
                sparse: spec.sparse,
                kind: hakobackend_core::IndexKind::Simple,
            });
        }
        let db = self.inner.clone();
        let (c, spec) = (collection.to_string(), spec.clone());
        tokio::task::spawn_blocking(move || {
            match spec.kind {
                hakobackend_core::IndexKind::Simple => {
                    let f = spec
                        .fields
                        .into_iter()
                        .next()
                        .ok_or_else(|| AppError::BadRequest("index spec needs at least one field".into()))?;
                    db.create_index(&c, &f).map_err(|e| AppError::Internal(e.to_string()))?;
                    // Auto name = field name (hako has no naming; documented).
                    Ok(hakobackend_core::IndexInfo { name: f.clone(), fields: vec![f], unique: false, sparse: false, kind: hakobackend_core::IndexKind::Simple })
                }
                hakobackend_core::IndexKind::Composite => {
                    let fields: Vec<(String, hakodb::index::composite::definition::SortDirection)> = spec
                        .fields
                        .iter()
                        .map(|f| (f.clone(), hakodb::index::composite::definition::SortDirection::Asc))
                        .collect();
                    let names = fields.iter().map(|(f, _)| f.clone()).collect::<Vec<_>>();
                    let _id = db.create_composite_index(&c, fields).map_err(|e| AppError::Internal(e.to_string()))?;
                    // Contract logical name (HakoDB names by id; the adapter normalizes).
                    let logical = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(&spec));
                    Ok(hakobackend_core::IndexInfo {
                        name: logical,
                        fields: names,
                        unique: false,
                        sparse: false,
                        kind: hakobackend_core::IndexKind::Composite,
                    })
                }
                hakobackend_core::IndexKind::FullText => {
                    let logical = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(&spec));
                    let f = spec
                        .fields
                        .into_iter()
                        .next()
                        .ok_or_else(|| AppError::BadRequest("index spec needs at least one field".into()))?;
                    db.create_fts_index(&c, &f).map_err(|e| AppError::Internal(e.to_string()))?;
                    Ok(hakobackend_core::IndexInfo {
                        name: logical,
                        fields: vec![f],
                        unique: false,
                        sparse: false,
                        kind: hakobackend_core::IndexKind::FullText,
                    })
                }
                hakobackend_core::IndexKind::Vector => {
                    Err(AppError::BadRequest("vector indexes need dim+metric: use POST /api/vector-index".into()))
                }
                hakobackend_core::IndexKind::Traverse => {
                    Err(AppError::BadRequest("traverse tracking needs no field: use POST /api/traverse-index".into()))
                }
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn create_traverse_index(&self, collection: &str) -> Result<hakobackend_core::IndexInfo, AppError> {
        if collection.is_empty() {
            return Err(AppError::BadRequest("traverse index needs a collection".into()));
        }
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || {
            db.create_traverse_index(&c).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        Ok(hakobackend_core::IndexInfo {
            name: format!("traverse({collection})"),
            fields: vec![],
            unique: false,
            sparse: false,
            kind: hakobackend_core::IndexKind::Traverse,
        })
    }

    async fn create_edge_index(&self, collection: &str) -> Result<hakobackend_core::IndexInfo, AppError> {
        if collection.is_empty() {
            return Err(AppError::BadRequest("edge index needs a collection".into()));
        }
        let db = self.inner.clone();
        let c = collection.to_string();
        tokio::task::spawn_blocking(move || {
            db.create_edge_index(&c).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        Ok(hakobackend_core::IndexInfo {
            name: format!("edge({collection})"),
            fields: vec!["_from".to_string(), "_to".to_string()],
            unique: false,
            sparse: false,
            kind: hakobackend_core::IndexKind::Traverse,
        })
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
        let spec = Self::graph_spec(direction, edge, via_edge, weight_field, max_depth, k, opts)?;
        let db = self.inner.clone();
        let (c, i) = (collection.to_string(), doc_id.to_string());
        tokio::task::spawn_blocking(move || {
            let rows = db.find_paths(&c, &i, &spec).map_err(|e| {
                let m = e.to_string();
                // Operator-input problems (untracked incoming, bad
                // depth/limit) are 400; anything else is a server fault.
                if m.contains("traverse") || m.contains("create_traverse_index") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows.into_iter().map(Self::to_path_hit).collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn create_vector_index(&self, collection: &str, spec: &hakobackend_core::VectorIndexSpec) -> Result<hakobackend_core::IndexInfo, AppError> {        // Engine range first (400, not 500): dim is operator input.
        if spec.dim == 0 || spec.dim > 4096 {
            return Err(AppError::BadRequest(format!("vector dim {} out of range 1..=4096", spec.dim)));
        }
        if spec.field.is_empty() {
            return Err(AppError::BadRequest("vector index needs a field".into()));
        }
        let metric = match spec.metric {
            hakobackend_core::VectorMetric::Cosine => hakodb::index::vector::Metric::Cosine,
            hakobackend_core::VectorMetric::L2 => hakodb::index::vector::Metric::L2,
            hakobackend_core::VectorMetric::InnerProduct => hakodb::index::vector::Metric::InnerProduct,
        };
        // HNSW knobs (#87): 0 is never meaningful — reject loudly (400)
        // instead of letting the engine silently clamp. Nonzero values
        // ride through; the engine clamps m/ef ranges internally.
        for (name, v) in [("m", spec.m), ("ef_construction", spec.ef_construction), ("ef_search", spec.ef_search)] {
            if v == Some(0) {
                return Err(AppError::BadRequest(format!("vector {name} must be >= 1")));
            }
        }
        let db = self.inner.clone();
        let (c, f) = (collection.to_string(), spec.field.clone());
        let (dim, m) = (spec.dim, metric);
        let params = hakodb::index::vector::HnswParams {
            m: spec.m.map(|v| v as usize),
            ef_construction: spec.ef_construction.map(|v| v as usize),
            ef_search: spec.ef_search.map(|v| v as usize),
            binary_stage1: spec.binary_stage1,
        };
        tokio::task::spawn_blocking(move || {
            db.create_vector_index_with_params(&c, &f, dim, m, params).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        // Writes must encode this field from here on (in-RAM map; engine
        // defs are the source of truth at open via load_vector_registry).
        // Entry merge, not overwrite: one collection holds many vector fields.
        {
            let mut map = self.vector_fields.lock().unwrap();
            let entry = map.entry(collection.to_string()).or_default();
            entry.retain(|(f, _)| f != &spec.field);
            entry.push((spec.field.clone(), spec.dim));
        }
        Ok(hakobackend_core::IndexInfo {
            name: format!("vector({})", spec.field),
            fields: vec![spec.field.clone()],
            unique: false,
            sparse: false,
            kind: hakobackend_core::IndexKind::Vector,
        })
    }

    async fn vector_search(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        _metric: hakobackend_core::VectorMetric,
    ) -> Result<Vec<hakobackend_core::ScoredDoc>, AppError> {
        // Native: the index's own metric scores (authoritative); the
        // caller's metric is a hint for the gateway path only.
        let db = self.inner.clone();
        let (c, f) = (collection.to_string(), field.to_string());
        let q = query.to_vec();
        tokio::task::spawn_blocking(move || {
            let metric = db.vector_metric(&c, &f).unwrap_or(hakodb::index::vector::Metric::Cosine);
            let rows = db.find_near(&c, &f, &q, k).map_err(|e| {
                let m = e.to_string();
                if m.contains("dim mismatch") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows
                .into_iter()
                .map(|(id, doc)| {
                    let score = match doc.get(&f) {
                        Some(hakodb::document::value::Value::Binary(b)) => {
                            hakodb::index::vector::decode_f32s(b)
                                .ok()
                                .filter(|v| v.len() == q.len())
                                .map(|v| hakodb::index::vector::distance(metric, &q, &v))
                                .unwrap_or(f64::INFINITY)
                        }
                        _ => f64::INFINITY,
                    };
                    hakobackend_core::ScoredDoc { id: id.clone(), score, doc: Self::to_doc(id, doc) }
                })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn vector_search_filtered(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        _metric: hakobackend_core::VectorMetric,
        filters: &QueryOptions,
        max_distance: Option<f64>,
    ) -> Result<Vec<hakobackend_core::ScoredDoc>, AppError> {
        // Complex admission (#104): over-fetch unfiltered native hits
        // (contract k cap), post-filter, truncate.
        if filters.has_complex() {
            let rows = self
                .vector_search(collection, field, query, hakobackend_core::MAX_VECTOR_K, _metric)
                .await?;
            let mut hits: Vec<_> = rows
                .into_iter()
                .filter(|h| {
                    hakobackend_core::conformance::doc_matches_options(&h.doc, filters)
                        && max_distance.is_none_or(|cap| h.score <= cap)
                })
                .collect();
            hits.truncate(k);
            return Ok(hits);
        }
        // Canonical engine lane (#87): admission filters ride the
        // filtered-ANN stack (applied before rank truncation) and rows
        // come back scored — exact distances, nearer first.
        let mut ef = Vec::with_capacity(filters.filters.len());
        for f in &filters.filters {
            ef.push(map_filter(f)?);
        }
        let db = self.inner.clone();
        let (c, f) = (collection.to_string(), field.to_string());
        let q = query.to_vec();
        tokio::task::spawn_blocking(move || {
            let rows = db.find_near_scored_filtered(&c, &f, &q, k, max_distance, &ef).map_err(|e| {
                let m = e.to_string();
                if m.contains("dim mismatch") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows
                .into_iter()
                .map(|(id, score, doc)| hakobackend_core::ScoredDoc { id: id.clone(), score, doc: Self::to_doc(id, doc) })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn vector_index_ready(&self, collection: &str, field: &str) -> Result<bool, AppError> {
        Ok(self.inner.vector_index_complete(collection, field))
    }

    async fn vector_search_batch(
        &self,
        collection: &str,
        field: &str,
        queries: &[Vec<f32>],
        k: usize,
        _metric: hakobackend_core::VectorMetric,
    ) -> Result<Vec<Vec<hakobackend_core::ScoredDoc>>, AppError> {
        let db = self.inner.clone();
        let (c, f) = (collection.to_string(), field.to_string());
        let qs: Vec<Vec<f32>> = queries.to_vec();
        tokio::task::spawn_blocking(move || {
            let metric = db.vector_metric(&c, &f).unwrap_or(hakodb::index::vector::Metric::Cosine);
            let refs: Vec<&[f32]> = qs.iter().map(|v| v.as_slice()).collect();
            let rows = db.find_near_batch(&c, &f, &refs, k).map_err(|e| {
                let m = e.to_string();
                if m.contains("dim mismatch") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows
                .into_iter()
                .zip(qs.iter())
                .map(|(hits, q)| {
                    hits.into_iter()
                        .map(|(id, doc)| {
                            let score = match doc.get(&f) {
                                Some(hakodb::document::value::Value::Binary(b)) => {
                                    hakodb::index::vector::decode_f32s(b)
                                        .ok()
                                        .filter(|v| v.len() == q.len())
                                        .map(|v| hakodb::index::vector::distance(metric, q, &v))
                                        .unwrap_or(f64::INFINITY)
                                }
                                _ => f64::INFINITY,
                            };
                            hakobackend_core::ScoredDoc { id: id.clone(), score, doc: Self::to_doc(id, doc) }
                        })
                        .collect::<Vec<_>>()
                })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn engine_explain(&self, collection: &str, q: &QueryOptions) -> Result<serde_json::Value, AppError> {
        if q.has_complex() {
            return Err(AppError::BadRequest("explain does not support complex shapes on the hako driver".into()));
        }
        let mut query = hakodb::query::query::Query::new(collection);
        for f in &q.filters {
            let hf = map_filter(f)?;
            query = query.where_filter(&hf.field, hf.op, hf.value);
        }
        for o in &q.order_by {
            query = query.order_by(&o.field, matches!(o.direction, hakobackend_core::Direction::Asc));
        }
        if let Some(n) = q.limit { query = query.limit(n); }
        if let Some(n) = q.offset { query = query.offset(n); }
        query.projection = q.fields.clone();
        let bound = |b: &Option<serde_json::Value>| -> Option<Vec<hakodb::document::value::Value>> {
            b.as_ref().map(|v| match v {
                serde_json::Value::Array(items) => items.iter().map(json_to_value).collect(),
                other => vec![json_to_value(other)],
            })
        };
        query.start_at = bound(&q.start_at);
        query.start_after = bound(&q.start_after);
        query.end_at = bound(&q.end_at);
        query.end_before = bound(&q.end_before);
        let db = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let report = db.explain_report(query).map_err(|e| AppError::Internal(e.to_string()))?;
            serde_json::to_value(&report).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
    ) -> Result<Vec<hakobackend_core::HybridDoc>, AppError> {
        // 0 rides the engine default, mirroring the FFI contract.
        let rrf_k = if rrf_k == 0 { 60 } else { rrf_k };
        let db = self.inner.clone();
        let (c, tf, tq, vf) = (
            collection.to_string(),
            text_field.to_string(),
            text_query.to_string(),
            vec_field.to_string(),
        );
        let q = query.to_vec();
        tokio::task::spawn_blocking(move || {
            let rows = db.hybrid_search(&c, &tf, &tq, &vf, &q, k, rrf_k).map_err(|e| {
                let m = e.to_string();
                if m.contains("must be") || m.contains("dim mismatch") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows
                .into_iter()
                .map(|(id, score, doc)| hakobackend_core::HybridDoc { id: id.clone(), score, doc: Self::to_doc(id, doc) })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
    ) -> Result<Vec<hakobackend_core::HybridDoc>, AppError> {
        // Complex admission (#104): same over-fetch + post-filter
        // shape as the vector lane.
        if filters.has_complex() {
            let rows = self
                .hybrid_search(collection, text_field, text_query, vec_field, query, hakobackend_core::MAX_VECTOR_K, rrf_k)
                .await?;
            let mut hits: Vec<_> = rows
                .into_iter()
                .filter(|h| hakobackend_core::conformance::doc_matches_options(&h.doc, filters))
                .collect();
            hits.truncate(k);
            return Ok(hits);
        }
        let rrf_k = if rrf_k == 0 { 60 } else { rrf_k };
        let mut ef = Vec::with_capacity(filters.filters.len());
        for f in &filters.filters {
            ef.push(map_filter(f)?);
        }
        let db = self.inner.clone();
        let (c, tf, tq, vf) = (
            collection.to_string(),
            text_field.to_string(),
            text_query.to_string(),
            vec_field.to_string(),
        );
        let q = query.to_vec();
        tokio::task::spawn_blocking(move || {
            let rows = db.hybrid_search_filtered(&c, &tf, &tq, &vf, &q, k, rrf_k, &ef).map_err(|e| {
                let m = e.to_string();
                if m.contains("must be") || m.contains("dim mismatch") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows
                .into_iter()
                .map(|(id, score, doc)| hakobackend_core::HybridDoc { id: id.clone(), score, doc: Self::to_doc(id, doc) })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
        let spec = Self::graph_spec(direction, edge, via_edge, None, hakobackend_core::MAX_TRAVERSE_DEPTH, hakobackend_core::MAX_TRAVERSE_K, &hakobackend_core::TraverseOptions::default())?;
        // "col/id" seeds, like the FFI's seeds_json entries.
        let seed_nodes: Vec<(String, String)> = seeds
            .iter()
            .filter_map(|s| s.split_once('/').map(|(c, id)| (c.to_string(), id.to_string())))
            .collect();
        // 0 rides the engine default, mirroring the FFI contract.
        let damping = if damping == 0.0 { 0.85 } else { damping };
        let db = self.inner.clone();
        let c = collection.to_string();
        let seeds_owned = seed_nodes.clone();
        tokio::task::spawn_blocking(move || {
            let rows = db.graph_pagerank(&c, &seeds_owned, &spec, damping, top).map_err(|e| AppError::Internal(e.to_string()))?;
            Ok::<_, AppError>(rows
                .into_iter()
                .map(|((col, id), score)| hakobackend_core::PagerankRow { node: format!("{col}/{id}"), score })
                .collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
        let spec = Self::graph_spec(direction, edge, via_edge, None, max_depth, hakobackend_core::MAX_TRAVERSE_K, &hakobackend_core::TraverseOptions::default())?;
        let db = self.inner.clone();
        let (c, s) = (collection.to_string(), seed_id.to_string());
        tokio::task::spawn_blocking(move || {
            let json = db.subgraph_json(&c, &s, &spec).map_err(|e| AppError::Internal(e.to_string()))?;
            serde_json::from_str(&json).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
        let spec = Self::graph_spec(direction, edge, via_edge, None, max_depth, hakobackend_core::MAX_TRAVERSE_K, &hakobackend_core::TraverseOptions::default())?;
        let db = self.inner.clone();
        let (c, s) = (collection.to_string(), seed_id.to_string());
        tokio::task::spawn_blocking(move || {
            let json = db
                .subgraph_json_projected(&c, &s, &spec, fields.as_deref())
                .map_err(|e| AppError::Internal(e.to_string()))?;
            serde_json::from_str(&json).map_err(|e| AppError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
        let spec = Self::graph_spec(direction, edge, via_edge, weight_field, max_depth, k, opts)?;
        let db = self.inner.clone();
        let (c, i) = (collection.to_string(), doc_id.to_string());
        tokio::task::spawn_blocking(move || {
            let rows = db.find_simple_paths(&c, &i, &spec).map_err(|e| {
                let m = e.to_string();
                if m.contains("traverse") || m.contains("create_traverse_index") {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok::<_, AppError>(rows.into_iter().map(Self::to_path_hit).collect())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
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
        let spec = Self::graph_spec(direction, edge, via_edge, weight_field, hakobackend_core::MAX_TRAVERSE_DEPTH, hakobackend_core::MAX_TRAVERSE_K, opts)?;
        let db = self.inner.clone();
        let (c, a) = (collection.to_string(), analysis.to_string());
        tokio::task::spawn_blocking(move || {
            let nodes = |rows: Vec<Vec<(String, String)>>| -> Vec<Vec<String>> {
                rows.into_iter()
                    .map(|comp| comp.into_iter().map(|(cc, id)| format!("{cc}/{id}")).collect())
                    .collect()
            };
            let out: serde_json::Value = match a.as_str() {
                "components" => serde_json::json!({ "components": nodes(db.graph_components(&c, &spec).map_err(|e| AppError::Internal(e.to_string()))?) }),
                "communities" => serde_json::json!({ "communities": nodes(db.graph_communities(&c, &spec).map_err(|e| AppError::Internal(e.to_string()))?) }),
                "cycle" => {
                    let cyc = db.graph_find_cycle(&c, &spec).map_err(|e| AppError::Internal(e.to_string()))?;
                    serde_json::json!({ "cycle": cyc.map(|path| path.into_iter().map(|(cc, id)| format!("{cc}/{id}")).collect::<Vec<_>>()) })
                }
                "topo_sort" | "topo" => {
                    let ord = db.graph_topo_sort(&c, &spec).map_err(|e| AppError::Internal(e.to_string()))?;
                    serde_json::json!({ "order": ord.map(|path| path.into_iter().map(|(cc, id)| format!("{cc}/{id}")).collect::<Vec<_>>()) })
                }
                "degree" => {
                    let rows = db.graph_degree_centrality(&c, &spec).map_err(|e| AppError::Internal(e.to_string()))?;
                    serde_json::json!({
                        "degree": rows.into_iter().map(|((cc, id), in_d, out_d)| {
                            serde_json::json!({ "node": format!("{cc}/{id}"), "in": in_d, "out": out_d })
                        }).collect::<Vec<_>>()
                    })
                }
                other => {
                    return Err(AppError::BadRequest(format!(
                        "unknown graph analysis '{other}' (components|cycle|topo_sort|degree|communities)"
                    )));
                }
            };
            Ok(out)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn list_indexes(&self, collection: &str) -> Result<Vec<hakobackend_core::IndexInfo>, AppError> {
        let db = self.inner.clone();
        let c = collection.to_string();
        let uniq = self.unique_fields(&c);
        let uniq_sparse = self.unique_sparse_fields(&c);
        tokio::task::spawn_blocking(move || {
            let list = db.list_indexes(Some(c.as_str()));
            let mut out = Vec::new();
            for fields in list.simple.values().chain(list.secondary.values()).flat_map(|v| v.iter()) {
                out.push(hakobackend_core::IndexInfo {
                    name: fields.clone(),
                    fields: vec![fields.clone()],
                    unique: uniq.iter().any(|f| f == fields),
                    sparse: uniq_sparse.iter().any(|f| f == fields),
                    kind: hakobackend_core::IndexKind::Simple,
                });
            }
            for fields in list.fts.values().flat_map(|v| v.iter()) {
                out.push(hakobackend_core::IndexInfo {
                    name: format!("fts({fields})"),
                    fields: vec![fields.clone()],
                    unique: false,
                    sparse: false,
                    kind: hakobackend_core::IndexKind::FullText,
                });
            }
            for comp in &list.composite {
                let fields: Vec<String> = comp.fields.iter().map(|f| f.field.clone()).collect();
                // Contract logical name reconstructed from fields (consistent with create).
                let logical = hakobackend_core::conformance::auto_index_name(&hakobackend_core::IndexSpec {
                    name: None,
                    fields: fields.clone(),
                    unique: false,
                    sparse: false,
                    kind: hakobackend_core::IndexKind::Composite,
                });
                out.push(hakobackend_core::IndexInfo {
                    name: logical,
                    fields,
                    unique: comp.unique,
                    sparse: comp.sparse,
                    kind: hakobackend_core::IndexKind::Composite,
                });
            }
            for defs in list.vector.values() {
                for d in defs {
                    out.push(hakobackend_core::IndexInfo {
                        name: format!("vector({})", d.field),
                        fields: vec![d.field.clone()],
                        unique: false,
                        sparse: false,
                        kind: hakobackend_core::IndexKind::Vector,
                    });
                }
            }
            for col in list.traverse {
                out.push(hakobackend_core::IndexInfo {
                    name: format!("traverse({col})"),
                    fields: vec![],
                    unique: false,
                    sparse: false,
                    kind: hakobackend_core::IndexKind::Traverse,
                });
            }
            Ok::<_, AppError>(out)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        use hakobackend_core::IndexKind;
        let db = self.inner.clone();
        let c = collection.to_string();
        // `edge(coll)` is the create-time logical name; list_indexes
        // surfaces edge collections only as traverse(coll), so resolve
        // the edge form before the list match.
        if name == format!("edge({collection})") {
            tokio::task::spawn_blocking(move || {
                db.drop_edge_index(&c).map_err(|e| AppError::Internal(e.to_string()))
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
            return Ok(());
        }
        // Resolve the adapter-visible name (or its single field) to a kind
        // via list_indexes — custom create-time names are logical-only on
        // this driver and never persisted, so canonical names are the
        // droppable surface (same rule as listing).
        let infos = self.list_indexes(collection).await?;
        let info = infos
            .iter()
            .find(|i| i.name == name || (i.fields.len() == 1 && i.fields[0] == name))
            .cloned()
            .ok_or_else(|| AppError::NotFound)?;
        let fields = info.fields.clone();
        let db = self.inner.clone();
        let c = collection.to_string();
        let drop_fields = fields.clone();
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            match info.kind {
                IndexKind::Simple => db.drop_index(&c, &drop_fields[0]).map_err(|e| AppError::Internal(e.to_string())),
                IndexKind::FullText => db.drop_fts_index(&c, &drop_fields[0]).map_err(|e| AppError::Internal(e.to_string())),
                IndexKind::Vector => db.drop_vector_index(&c, &drop_fields[0]).map_err(|e| AppError::Internal(e.to_string())),
                IndexKind::Composite => {
                    let id = db
                        .list_indexes(Some(c.as_str()))
                        .composite
                        .iter()
                        .find(|comp| comp.fields.iter().map(|f| f.field.as_str()).collect::<Vec<_>>() == drop_fields.iter().map(|f| f.as_str()).collect::<Vec<_>>())
                        .map(|comp| comp.id)
                        .ok_or_else(|| AppError::NotFound)?;
                    db.drop_composite_index(&c, id).map_err(|e| AppError::Internal(e.to_string()))
                }
                IndexKind::Traverse => db.drop_traverse_index(&c).map_err(|e| AppError::Internal(e.to_string())),
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        // Adapter-side registries must not outlive the engine index:
        // unique enforcement (shadow registry doc + in-RAM map) and the
        // vector write-path encoding map.
        if info.unique {
            let field = fields[0].clone();
            let sparse_remaining: Vec<String> = self
                .unique_sparse
                .lock()
                .unwrap()
                .get(collection)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|f| f != &field)
                .collect();
            if sparse_remaining.is_empty() {
                self.unique_sparse.lock().unwrap().remove(collection);
            } else {
                self.unique_sparse.lock().unwrap().insert(collection.to_string(), sparse_remaining.clone());
            }
            let remaining: Vec<String> = self
                .unique
                .lock()
                .unwrap()
                .get(collection)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|f| f != &field)
                .collect();
            if remaining.is_empty() {
                self.unique.lock().unwrap().remove(collection);
                let db2 = self.inner.clone();
                let reg_id = format!("uniq:{collection}");
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = db2.delete_force(SCHEMA_COLLECTION, &reg_id);
                })
                .await;
            } else {
                self.unique.lock().unwrap().insert(collection.to_string(), remaining.clone());
                let mut doc = hakodb::document::hako_doc::HakoDoc::default();
                doc.insert(
                    "sparse_fields",
                    hakodb::document::value::Value::Array(
                        sparse_remaining
                            .into_iter()
                            .map(|f| hakodb::document::value::Value::String(f.into()))
                            .collect(),
                    ),
                );
                doc.insert(
                    "fields",
                    hakodb::document::value::Value::Array(
                        remaining
                            .into_iter()
                            .map(|f| hakodb::document::value::Value::String(f.into()))
                            .collect(),
                    ),
                );
                let db2 = self.inner.clone();
                let reg_id = format!("uniq:{collection}");
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = db2.put(SCHEMA_COLLECTION, &reg_id, &doc);
                })
                .await;
            }
        }
        if info.kind == IndexKind::Vector {
            if let Some(entries) = self.vector_fields.lock().unwrap().get_mut(collection) {
                entries.retain(|(f, _)| f != &fields[0]);
            }
        }
        Ok(())
    }

    async fn run_transaction(&self, ops: Vec<hakobackend_core::TxOp>) -> Result<Vec<hakobackend_core::TxOut>, AppError> {
        use hakobackend_core::{TxOpKind, TxOut};
        let db = self.inner.clone();
        let uniq_map = self.unique.lock().unwrap().clone();
        let vector_map = self.vector_fields.lock().unwrap().clone();
        tokio::task::spawn_blocking(move || {
            let mut tx = db.begin_serializable_transaction();
            let mut out = Vec::with_capacity(ops.len());
            // Overlay of this batch's own writes: staged puts are invisible
            // to tx.get (it reads committed state), but later ops in the
            // same batch must observe earlier ones (legacy parity).
            let mut staged: std::collections::HashMap<(String, String), Option<Doc>> =
                std::collections::HashMap::new();
            let read = |tx: &mut hakodb::engine::SerializableTransaction,
                        db: &Arc<hakodb::Hako>,
                        staged: &std::collections::HashMap<(String, String), Option<Doc>>,
                        collection: &str,
                        id: &str| {
                if let Some(hit) = staged.get(&(collection.to_string(), id.to_string())) {
                    return Ok::<_, AppError>(hit.clone());
                }
                tx.get(db, collection, id)
                    .map_err(|e| AppError::Internal(e.to_string()))
                    .map(|h| h.map(|d| HakoDb::to_doc(id.to_string(), d)))
            };
            // Unique enforcement inside the same tx: shadow `__uniq_{coll}`
            // docs (`{field}\u{1}{key}` → holder id) are checked + staged
            // atomically with the main write, so concurrent duplicates
            // cannot both commit. Old keys are unlinked on overwrite/delete.
            let claim = |tx: &mut hakodb::engine::SerializableTransaction,
                             db: &Arc<hakodb::Hako>,
                             staged: &mut std::collections::HashMap<(String, String), Option<Doc>>,
                             collection: &str,
                             id: &str,
                             old: &Option<Doc>,
                             new: &Option<Doc>| {
                let fields = uniq_map.get(collection).cloned().unwrap_or_default();
                if fields.is_empty() {
                    return Ok::<_, AppError>(());
                }
                let keys_of = |d: &Doc| {
                    fields
                        .iter()
                        .filter_map(|f| d.data.get(f).and_then(uniq_key).map(|k| (f.clone(), k)))
                        .collect::<Vec<_>>()
                };
                let scol = uniq_collection(collection);
                if let Some(prev) = old {
                    for (f, k) in keys_of(prev) {
                        let keep = new.as_ref().is_some_and(|n| {
                            n.data.get(&f).and_then(uniq_key).as_deref() == Some(k.as_str())
                        });
                        if !keep {
                            // Unlink both sid formats (legacy shadows from
                            // pre-0.25.8 deployments included).
                            for sid in [uniq_sid(&f, &k), uniq_sid_legacy(&f, &k)] {
                                tx.delete(&scol, &sid);
                                staged.insert((scol.clone(), sid), None);
                            }
                        }
                    }
                }
                if let Some(next) = new {
                    for (f, k) in keys_of(next) {
                        let sid = uniq_sid(&f, &k);
                        let holder = read(tx, db, staged, &scol, &sid)?.and_then(|d| {
                            d.data.get("holder").and_then(|v| v.as_str()).map(str::to_string)
                        });
                        // #181/#192: legacy '\0' sids are migrated at
                        // open; consult one here via tx read (safe since
                        // engine #618 first-NUL parse) so any straggler a
                        // rolling-upgrade peer wrote still enforces, and
                        // migrate-on-touch deletes it below.
                        let legacy_sid = uniq_sid_legacy(&f, &k);
                        let legacy_holder = if holder.is_none() {
                            read(tx, db, staged, &scol, &legacy_sid)?.and_then(|d| {
                                d.data.get("holder").and_then(|v| v.as_str()).map(str::to_string)
                            })
                        } else {
                            None
                        };
                        if holder.as_deref().is_some_and(|h| h != id)
                            || legacy_holder.as_deref().is_some_and(|h| h != id)
                        {
                            return Err(AppError::AlreadyExists);
                        }
                        let mut sdata = std::collections::HashMap::new();
                        sdata.insert("holder".to_string(), serde_json::Value::String(id.to_string()));
                        let sdoc = Doc { id: sid.clone(), data: sdata };
                        tx.put(&scol, &sid, Self::to_hako(&sdoc));
                        staged.insert((scol.clone(), sid), Some(sdoc));
                        if legacy_holder.is_some() {
                            tx.delete(&scol, &legacy_sid);
                            staged.insert((scol.clone(), legacy_sid), None);
                        }
                    }
                }
                Ok(())
            };
            for op in ops {
                let key = (op.collection.clone(), op.id.clone());
                match op.kind {
                    TxOpKind::Read => {
                        let doc = read(&mut tx, &db, &staged, &op.collection, &op.id)?;
                        out.push(TxOut { existed: doc.is_some(), doc });
                    }
                    TxOpKind::Put { merge, must_exist } => {
                        let old = read(&mut tx, &db, &staged, &op.collection, &op.id)?;
                        if must_exist && old.is_none() {
                            return Err(AppError::NotFound);
                        }
                        let body = op.doc.map(|d| d.data).unwrap_or_default();
                        let existed = old.is_some();
                        let mut data = if merge {
                            old.as_ref().map(|d| d.data.clone()).unwrap_or_default()
                        } else {
                            Default::default()
                        };
                        data.extend(body);
                        let doc = Doc { id: op.id.clone(), data };
                        let vf: &[(String, u32)] = vector_map.get(&op.collection).map(|v| v.as_slice()).unwrap_or(&[]);
                        tx.put(&op.collection, &op.id, Self::to_hako_vector(&doc, vf));
                        staged.insert(key, Some(doc.clone()));
                        claim(&mut tx, &db, &mut staged, &op.collection, &op.id, &old, &Some(doc.clone()))?;
                        out.push(TxOut { existed, doc: Some(doc) });
                    }
                    TxOpKind::Delete => {
                        let old = read(&mut tx, &db, &staged, &op.collection, &op.id)?;
                        tx.delete(&op.collection, &op.id);
                        staged.insert(key, None);
                        claim(&mut tx, &db, &mut staged, &op.collection, &op.id, &old, &None)?;
                        out.push(TxOut { existed: old.is_some(), doc: old });
                    }
                }
            }
            tx.commit(&db).map_err(|e| {
                let m = e.to_string();
                if m.contains("transaction conflict") {
                    AppError::Conflict(m)
                } else if is_schema_violation(&m) {
                    AppError::BadRequest(m)
                } else {
                    AppError::Internal(m)
                }
            })?;
            Ok(out)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", nanos, std::process::id())
}

/// Fan-out HakoDB `watch_collection` into a broadcast channel: one OS thread
/// per watched collection, living only while receivers exist. Add/Change
/// classification is deliberately coarse (every Put crosses as `Change`):
/// the server re-derives the true transition from its own snapshot, so the
/// bridge skips both the O(n) seeding scan and the per-id `seen` set.
fn spawn_bridge(db: Arc<hakodb::Hako>, collection: String, tx: tokio::sync::broadcast::Sender<Change>) {
    std::thread::spawn(move || {
        let rx = db.watch_collection(&collection);
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(ev) => {
                    // No listeners left: skip the point-get; the idle branch
                    // below reaps this thread within one tick.
                    if tx.receiver_count() == 0 {
                        continue;
                    }
                    let id = ev.path.to_string();
                    match ev.kind {
                        hakodb::engine::ChangeKind::Put => {
                            if let Ok(Some(hako)) = db.get(&collection, &id) {
                                let doc = HakoDb::to_doc(id.clone(), hako);
                                let _ = tx.send(Change {
                                    collection: collection.clone(),
                                    id,
                                    kind: hakobackend_core::ChangeKind::Change,
                                    old: None,
                                    new: Some(doc),
                                });
                            }
                        }
                        hakodb::engine::ChangeKind::Delete => {
                            let _ = tx.send(Change {
                                collection: collection.clone(),
                                id,
                                kind: hakobackend_core::ChangeKind::Remove,
                                old: None,
                                new: None,
                            });
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if tx.receiver_count() == 0 {
                        return; // last receiver gone: entry pruned on next subscribe
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference markers (issue #21 addendum 2): {"__ref__":"col/id"}
    /// converts to a typed Reference (top-level and nested, write path
    /// and filter values alike); malformed markers and __blob__ stay
    /// plain maps (no client-minted blob offsets, ever).
    #[test]
    fn json_to_value_reference_markers() {
        use hakodb::document::value::Value as HV;
        assert!(matches!(
            json_to_value(&serde_json::json!({"__ref__": "users/u1"})),
            HV::Reference { collection, doc_id } if collection == "users" && doc_id == "u1"
        ));
        assert!(matches!(
            json_to_value(&serde_json::json!({"owner": {"__ref__": "users/u1"}})),
            HV::Map(_) // nested marker decodes (typedness asserted below end-to-end)
        ));
        match json_to_value(&serde_json::json!({"owner": {"__ref__": "users/u1"}})) {
            HV::Map(m) => assert!(matches!(
                &m[0].1,
                HV::Reference { collection, doc_id } if collection == "users" && doc_id == "u1"
            )),
            _ => panic!("nested marker must stay a map holding a typed ref"),
        }
        // Malformed: no slash / empty side → plain map (never a broken ref).
        assert!(matches!(
            json_to_value(&serde_json::json!({"__ref__": "noslash"})),
            HV::Map(_)
        ));
        assert!(matches!(
            json_to_value(&serde_json::json!({"__ref__": "/u1"})),
            HV::Map(_)
        ));
        // Blob markers stay maps (offsets are server-minted only).
        assert!(matches!(
            json_to_value(&serde_json::json!({"__blob__": {"len": 3, "offset": 8}})),
            HV::Map(_)
        ));
    }
    /// Lazy teardown: dropping the last receiver reaps the bridge thread
    /// (within one idle tick) and prunes the entry, so a later subscribe
    /// respawns cleanly and still delivers.
    #[tokio::test]
    async fn subscribe_teardown_and_respawn() {
        let dir = std::env::temp_dir().join(format!("hakobackend_sub_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();

        let rx1 = db.subscribe("events").await.unwrap();
        drop(rx1);
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;

        let mut rx2 = db.subscribe("events").await.unwrap();
        // Watch has no backlog: retry with fresh ids until a put lands
        // after the respawned bridge starts listening.
        let mut landed: Option<hakobackend_core::Change> = None;
        for i in 0..8 {
            let id = if i == 0 { "a".to_string() } else { format!("a{i}") };
            db.set(
                "events",
                &id,
                hakobackend_core::Doc { id: id.clone(), data: Default::default() },
                false,
            )
            .await
            .unwrap();
            if let Ok(got) =
                tokio::time::timeout(std::time::Duration::from_secs(1), rx2.recv()).await
            {
                landed = Some(got.unwrap());
                break;
            }
        }
        let change = landed.expect("respawned bridge delivers");
        assert_eq!(change.kind, hakobackend_core::ChangeKind::Change);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Native sum/avg: numeric-only, missing skipped, empty → 0.0, cursor
    /// shapes fall back to the contract path (same numbers).
    #[tokio::test]
    async fn native_sum_avg() {
        use hakobackend_core::{Filter, FilterOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_agg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let doc = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [("n".to_string(), v)].into_iter().collect(),
        };
        db.set("t", "a", doc("a", serde_json::json!(10)), false).await.unwrap();
        db.set("t", "b", doc("b", serde_json::json!(20)), false).await.unwrap();
        db.set("t", "c", doc("c", serde_json::json!("xx")), false).await.unwrap();
        db.set("t", "d", doc("d", serde_json::json!(30)), false).await.unwrap();
        let q0 = QueryOptions::default();
        assert_eq!(db.sum("t", "n", &q0).await.unwrap(), 60.0);
        assert_eq!(db.avg("t", "n", &q0).await.unwrap(), 20.0);
        assert_eq!(db.sum("t", "missing", &q0).await.unwrap(), 0.0);
        assert_eq!(db.avg("t", "missing", &q0).await.unwrap(), 0.0);
        // Filtered (non-eq sweep) + cursor fallback agree.
        let mut qf = QueryOptions::default();
        qf.filters.push(Filter { field: "n".into(), op: FilterOp::Gt, value: serde_json::json!(15) });
        assert_eq!(db.sum("t", "n", &qf).await.unwrap(), 50.0);
        assert_eq!(db.avg("t", "n", &qf).await.unwrap(), 25.0);
        // Filtered (non-eq sweep) + cursor fallback agree. Cursor on the
        // numeric field matches 10/20/30 AND "xx": cross-type ordering
        // decides by type weight (String > Number, hakodb#613), so "xx"
        // sorts after the bound and counts — sum/avg still skip it.
        let mut qc = QueryOptions::default();
        qc.order_by.push(hakobackend_core::OrderBy { field: "n".into(), direction: hakobackend_core::Direction::Asc });
        qc.start_after = Some(serde_json::json!(5));
        assert_eq!(db.sum("t", "n", &qc).await.unwrap(), 60.0);
        assert_eq!(db.avg("t", "n", &qc).await.unwrap(), 20.0);
        assert_eq!(db.count("t", &qc).await.unwrap(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Vector native path: JSON float arrays written via set() encode to
    /// Binary for indexed fields (write conversion), create + search go
    /// native, scores are exact, and dim mismatch is a loud BadRequest.
    /// A second vector field on the same collection coexists (entry merge).
    #[tokio::test]
    async fn native_vector_search() {
        use hakobackend_core::{VectorIndexSpec, VectorMetric};
        let dir = std::env::temp_dir().join(format!("hakobackend_vec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let doc = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [("emb".to_string(), v)].into_iter().collect(),
        };
        // Writes BEFORE the index exists land as plain arrays; the index
        // backfill picks up Binary-encoded docs, earlier array docs stay
        // unindexed (documented: create the index before writing, or
        // rewrite). Write after creating so conversion applies.
        db.create_vector_index("pts", &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None })
            .await
            .unwrap();
        db.set("pts", "a", doc("a", serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.set("pts", "b", doc("b", serde_json::json!([0.0, 1.0])), false).await.unwrap();
        db.set("pts", "c", doc("c", serde_json::json!([1.0, 1.0])), false).await.unwrap();
        db.set("pts", "junk", doc("junk", serde_json::json!("nope")), false).await.unwrap();
        // Settle background indexing (same rule as engine tests: Near
        // fail-closes before indexes_ready).
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        let hits = db.vector_search("pts", "emb", &[1.0, 0.5], 2, VectorMetric::Cosine).await.unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "c");
        assert_eq!(hits[1].id, "a");
        assert!((hits[0].score - 0.0513167).abs() < 1e-4, "{}", hits[0].score);
        // Dim mismatch is a loud 400, not silent truncation.
        let bad = db.vector_search("pts", "emb", &[1.0, 0.5, 0.0], 2, VectorMetric::Cosine).await;
        assert!(matches!(bad, Err(hakobackend_core::AppError::BadRequest(_))));
        // Second vector field coexists; listing shows both as kind vector.
        db.create_vector_index("pts", &VectorIndexSpec { field: "emb2".into(), dim: 2, metric: VectorMetric::L2, binary_stage1: false, m: None, ef_construction: None, ef_search: None })
            .await
            .unwrap();
        let listed = db.list_indexes("pts").await.unwrap();
        assert_eq!(listed.iter().filter(|i| i.kind == hakobackend_core::IndexKind::Vector).count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Filtered lanes (#87): admission filters run before truncation on
    /// the native engine (global nearest excluded by filter still yields
    /// a full-k admitted hit), distance cap applies, hybrid filtered
    /// admits only matching docs, readiness flips true after backfill.
    #[tokio::test]
    async fn vector_filtered_native_and_readiness() {
        use hakobackend_core::{Filter, FilterOp, IndexKind, IndexSpec, QueryOptions, VectorIndexSpec, VectorMetric};
        let dir = std::env::temp_dir().join(format!("hakobackend_vfilt87_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        db.create_vector_index(
            "pts",
            &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: Some(16), ef_construction: Some(48), ef_search: Some(64) },
        )
        .await
        .unwrap();
        // Zero HNSW knobs are loud 400s, never silent clamps.
        let bad = VectorIndexSpec { field: "emb2".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: Some(0), ef_construction: None, ef_search: None };
        assert!(matches!(db.create_vector_index("pts", &bad).await, Err(AppError::BadRequest(_))));
        let put = |id: &str, cat: &str, body: &str, emb: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [
                ("cat".to_string(), serde_json::json!(cat)),
                ("body".to_string(), serde_json::json!(body)),
                ("emb".to_string(), emb),
            ]
            .into_iter()
            .collect(),
        };
        db.set("pts", "a", put("a", "y", "alpha fox", serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.set("pts", "b", put("b", "x", "beta fox", serde_json::json!([0.9, 0.1])), false).await.unwrap();
        db.set("pts", "c", put("c", "x", "gamma wolf", serde_json::json!([0.0, 1.0])), false).await.unwrap();
        db.create_index("pts", &IndexSpec { name: None, fields: vec!["body".into()], unique: false, sparse: false, kind: IndexKind::FullText })
            .await
            .unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        assert!(db.vector_index_ready("pts", "emb").await.unwrap(), "ready after quiescent");
        let only_x = {
            let mut q = QueryOptions::default();
            q.filters.push(Filter { field: "cat".into(), op: FilterOp::Eq, value: serde_json::json!("x") });
            q
        };
        let hits = db
            .vector_search_filtered("pts", "emb", &[1.0, 0.0], 1, VectorMetric::Cosine, &only_x, None)
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "b", "global nearest a is cat=y — admission must precede truncation");
        let capped = db
            .vector_search_filtered("pts", "emb", &[1.0, 0.0], 10, VectorMetric::Cosine, &only_x, Some(0.001))
            .await
            .unwrap();
        assert!(capped.is_empty(), "cap 0.001 excludes b (dist ~0.006): {capped:?}");
        let hyb = db
            .hybrid_search_filtered("pts", "body", "fox", "emb", &[1.0, 0.0], 10, 60, &only_x)
            .await
            .unwrap();
        // Hybrid admission semantics: the filter gates BOTH legs, but a
        // doc matching only one leg still fuses in (c: vector leg only).
        // The load-bearing assertion is that the excluded doc (a, cat=y,
        // matches both legs unfiltered) never appears.
        assert!(hyb.iter().all(|h| h.doc.data.get("cat") == Some(&serde_json::json!("x"))), "admission violated: {:?}", hyb.iter().map(|h| &h.id).collect::<Vec<_>>());
        assert_eq!(hyb[0].id, "b");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pre-index contract (#87 decision, locked by test): docs written
    /// BEFORE the vector index exists land as plain JSON arrays and are
    /// NOT backfilled into the index (only Binary-encoded writes index).
    /// Create-index-first remains the documented order (HTTP_CONTRACT §3);
    /// the readiness endpoint exists so clients poll instead of guessing.
    #[tokio::test]
    async fn preindex_docs_stay_unindexed() {
        use hakobackend_core::{VectorIndexSpec, VectorMetric};
        let dir = std::env::temp_dir().join(format!("hakobackend_preidx87_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let doc = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [("emb".to_string(), v)].into_iter().collect(),
        };
        db.set("pts", "pre", doc("pre", serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.create_vector_index(
            "pts",
            &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None },
        )
        .await
        .unwrap();
        db.set("pts", "post", doc("post", serde_json::json!([0.9, 0.0])), false).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        let hits = db.vector_search("pts", "emb", &[1.0, 0.2], 10, VectorMetric::Cosine).await.unwrap();
        let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
        assert!(ids.contains(&"post"), "post-index doc indexed: {ids:?}");
        assert!(!ids.contains(&"pre"), "pre-index plain-array doc stays unindexed (create-first contract): {ids:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Vector-native path: JSON float arrays written via set() encode to
    /// Binary for indexed fields (write conversion), create + search go
    /// native, untracked incoming is a loud BadRequest, listing shows
    /// kind Traverse.
    #[tokio::test]
    async fn native_traverse_search() {
        use hakobackend_core::TraverseDirection;
        let dir = std::env::temp_dir().join(format!("hakobackend_trav_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        db.create_traverse_index("g").await.unwrap();
        let lnk = |t: &str| serde_json::json!({"link": {"__ref__": t}});
        let put = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [("link".to_string(), v["link"].clone())].into_iter().collect(),
        };
        db.set("g", "a", put("a", lnk("g/b")), false).await.unwrap();
        db.set("g", "b", put("b", lnk("g/c")), false).await.unwrap();
        let blank = hakobackend_core::Doc {
            id: "c".into(),
            data: [("v".to_string(), serde_json::json!(1))].into_iter().collect(),
        };
        db.set("g", "c", blank, false).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        let hits = db
            .traverse_search("g", "a", TraverseDirection::Outgoing, None, None, None, 10, 100, &hakobackend_core::TraverseOptions::default())
            .await
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "b");
        assert_eq!(hits[0].depth, 1);
        assert_eq!(hits[1].id, "c");
        assert_eq!(hits[1].depth, 2);
        assert_eq!(hits[1].collection, "g");
        // Untracked incoming is a loud 400.
        let bad = db.traverse_search("u", "x", TraverseDirection::Incoming, None, None, None, 5, 10, &hakobackend_core::TraverseOptions::default()).await;
        assert!(matches!(bad, Err(hakobackend_core::AppError::BadRequest(_))));
        // Weighted via edge docs: a -1-> b -1-> c plus a -10-> c.
        db.create_edge_index("rel").await.unwrap();
        let edge = |f: &str, t: &str, w: f64| hakobackend_core::Doc {
            id: format!("{f}{t}"),
            data: [
                ("_from".to_string(), serde_json::json!({"__ref__": format!("n/{f}")})),
                ("_to".to_string(), serde_json::json!({"__ref__": format!("n/{t}")})),
                ("w".to_string(), serde_json::json!(w)),
            ]
            .into_iter()
            .collect(),
        };
        for (f, t, w) in [("a", "b", 1.0), ("b", "c", 1.0), ("a", "c", 10.0)] {
            db.set("rel", &format!("{f}{t}"), edge(f, t, w), false).await.unwrap();
        }
        for id in ["a", "b", "c"] {
            let d = hakobackend_core::Doc { id: id.into(), data: Default::default() };
            db.set("n", id, d, false).await.unwrap();
        }
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        let hits = db
            .traverse_search("n", "a", TraverseDirection::Outgoing, None, Some("rel"), Some("w"), 10, 100, &hakobackend_core::TraverseOptions::default())
            .await
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "b");
        assert!((hits[0].cost - 1.0).abs() < 1e-9);
        assert_eq!(hits[1].id, "c");
        assert!((hits[1].cost - 2.0).abs() < 1e-9, "cheapest a-b-c, not direct");
        let listed = db.list_indexes("g").await.unwrap();
        assert_eq!(
            listed.iter().filter(|i| i.kind == hakobackend_core::IndexKind::Traverse).count(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Unique enforcement: duplicate values rejected, freed values reusable,
    /// composite/FTS unique stays a clear rejection.
    #[tokio::test]
    async fn unique_shadow_registry() {
        use hakobackend_core::{IndexKind, IndexSpec};
        let dir = std::env::temp_dir().join(format!("hakobackend_uniq_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let spec = IndexSpec { name: None, fields: vec!["email".into()], unique: true, sparse: false, kind: IndexKind::Simple };
        let info = db.create_index("users", &spec).await.unwrap();
        assert!(info.unique);

        let d = |id: &str, email: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("email".to_string(), serde_json::json!(email))].into_iter().collect(),
        };
        db.set("users", "u1", d("u1", "a@x.id"), false).await.unwrap();
        // Same value, other id → AlreadyExists (not silent overwrite).
        let dup = db.set("users", "u2", d("u2", "a@x.id"), false).await;
        assert!(matches!(dup, Err(AppError::AlreadyExists)));
        // Same id, same value → fine (idempotent rewrite).
        db.set("users", "u1", d("u1", "a@x.id"), false).await.unwrap();
        // Delete frees the value for reuse.
        db.delete("users", "u1").await.unwrap();
        db.set("users", "u2", d("u2", "a@x.id"), false).await.unwrap();
        // Missing values are exempt (SQL NULL parity).
        db.set("users", "u3", hakobackend_core::Doc { id: "u3".into(), data: Default::default() }, false)
            .await
            .unwrap();
        db.set("users", "u4", hakobackend_core::Doc { id: "u4".into(), data: Default::default() }, false)
            .await
            .unwrap();
        // Non-simple unique stays rejected.
        let bad = IndexSpec { name: None, fields: vec!["a".into(), "b".into()], unique: true, sparse: false, kind: IndexKind::Composite };
        assert!(db.create_index("users", &bad).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sparse unique (#157): absent/null values unclaimed (any number
    /// coexist), present duplicates rejected, flag persists in the
    /// registry doc and round-trips through list after reopen.
    #[tokio::test]
    async fn sparse_unique_registry() {
        use hakobackend_core::{IndexKind, IndexSpec};
        let dir = std::env::temp_dir().join(format!("hakobackend_sparse_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
            let spec = IndexSpec { name: None, fields: vec!["opt".into()], unique: true, sparse: true, kind: IndexKind::Simple };
            let info = db.create_index("items", &spec).await.unwrap();
            assert!(info.sparse && info.unique);
            // sparse without unique is a loud rejection, not a silent no-op.
            let bad = IndexSpec { name: None, fields: vec!["opt2".into()], unique: false, sparse: true, kind: IndexKind::Simple };
            assert!(db.create_index("items", &bad).await.is_err());
            let d = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
                id: id.into(),
                data: [("opt".to_string(), v)].into_iter().collect(),
            };
            db.set("items", "a", hakobackend_core::Doc { id: "a".into(), data: Default::default() }, false).await.unwrap();
            db.set("items", "b", hakobackend_core::Doc { id: "b".into(), data: Default::default() }, false).await.unwrap();
            db.set("items", "c", d("c", serde_json::Value::Null), false).await.unwrap();
            db.set("items", "d1", d("d1", serde_json::json!("x")), false).await.unwrap();
            assert!(matches!(db.set("items", "d2", d("d2", serde_json::json!("x")), false).await, Err(AppError::AlreadyExists)));
            let listed = db.list_indexes("items").await.unwrap();
            assert!(listed.iter().any(|i| i.sparse && i.fields == vec!["opt".to_string()]), "sparse flag listed: {listed:?}");
        }
        // Reopen: registry doc reloads the sparse flag.
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let listed = db.list_indexes("items").await.unwrap();
        assert!(listed.iter().any(|i| i.sparse && i.fields == vec!["opt".to_string()]), "sparse flag survives reopen: {listed:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.26.11 (#260): DDL/SHOW statements carry admin-only kinds and
    /// EXPLAIN recurses into its inner statement so gating never gets
    /// looser. Also proves the new expression grammar parses end to end.
    #[tokio::test]
    async fn hql_classify_ddl_explain_and_expressions() {
        use hakobackend_core::{Database as _, HqlStmtKind};
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlddl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let cases = [
            ("SET SCHEMA users FIELDS {name: string REQUIRED, age: int}", HqlStmtKind::SchemaAdmin, "users"),
            ("CLEAR SCHEMA users", HqlStmtKind::SchemaAdmin, "users"),
            ("SHOW SCHEMA users", HqlStmtKind::SchemaAdmin, "users"),
            ("CREATE INDEX users.email", HqlStmtKind::IndexAdmin, "users"),
            ("CREATE COMPOSITE INDEX users (cat ASC, age DESC)", HqlStmtKind::IndexAdmin, "users"),
            ("DROP FTS INDEX docs.title", HqlStmtKind::IndexAdmin, "docs"),
            ("SHOW INDEXES users", HqlStmtKind::IndexAdmin, "users"),
        ];
        for (script, kind, coll) in cases {
            let infos = db.hql_classify(script).await.unwrap_or_else(|e| panic!("{script}: {e:?}"));
            assert_eq!(infos.len(), 1, "{script}");
            assert_eq!(infos[0].kind, kind, "{script}");
            assert_eq!(infos[0].collection, coll, "{script}");
        }
        // EXPLAIN of a read classifies exactly as the read itself.
        let plain = db.hql_classify("SELECT name FROM users WHERE age > 20").await.unwrap();
        let explained = db.hql_classify("EXPLAIN SELECT name FROM users WHERE age > 20").await.unwrap();
        assert_eq!(plain.len(), 1);
        assert_eq!(explained.len(), plain.len());
        assert_eq!(explained[0].kind, plain[0].kind);
        assert_eq!(explained[0].collection, plain[0].collection);
        // An EXPLAIN over a JOIN keeps both collection gates.
        let join = db.hql_classify("EXPLAIN JOIN users orders ON userId = _id").await.unwrap();
        assert_eq!(join.len(), 2);
        assert!(join.iter().all(|i| i.kind == HqlStmtKind::Join));
        // New expression/aggregate grammar parses inside a SELECT (no new kind).
        for script in [
            "SELECT COUNT(DISTINCT email) AS n FROM users",
            "SELECT name FROM users USE INDEX email",
            "SELECT name FROM users REQUIRE INDEX cat,age",
            "SELECT COALESCE(nick, 'anon') AS label FROM users",
            "SELECT CASE WHEN age > 18 THEN 'adult' ELSE 'minor' END AS bucket FROM users",
        ] {
            let infos = db.hql_classify(script).await.unwrap_or_else(|e| panic!("{script}: {e:?}"));
            assert_eq!(infos[0].kind, HqlStmtKind::Select, "{script}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The 0.26.4 surface (#231): a JOIN reads TWO collections (both
    /// classified, so the gateway gates both) and an UPSERT is a mutation
    /// (the unique guard and the doc-id gate cover it).
    #[tokio::test]
    async fn hql_classify_join_and_upsert() {
        use hakobackend_core::{Database as _, HqlStmtKind};
        let dir = std::env::temp_dir().join(format!("hakobackend_hqljoin_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        // A join reads the outer side AND the inner side: both are
        // classified, so the gateway can gate both.
        let infos = db
            .hql_classify("JOIN users orders ON userId = _id WHERE age > 20")
            .await
            .unwrap();
        assert_eq!(infos.len(), 2, "a join classifies both sides");
        assert_eq!(infos[0].kind, HqlStmtKind::Join);
        assert_eq!(infos[0].collection, "users");
        assert_eq!(infos[1].kind, HqlStmtKind::Join);
        assert_eq!(infos[1].collection, "orders");
        // An upsert is a mutation with a literal id.
        let up = db
            .hql_classify("UPSERT INTO users ID 'u1' CONFLICT email VALUES {email: 'a@b', name: 'alice'}")
            .await
            .unwrap();
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].kind, HqlStmtKind::Upsert);
        assert_eq!(up[0].collection, "users");
        assert_eq!(up[0].doc_id.as_deref(), Some("u1"));
        // The unique guard covers the upsert too (it bypasses the
        // adapter's unique claims like every other engine-level write).
        db.create_index(
            "users",
            &hakobackend_core::IndexSpec {
                name: None,
                fields: vec!["email".to_string()],
                unique: true,
                sparse: false,
                kind: hakobackend_core::IndexKind::Simple,
            },
        )
        .await
        .unwrap();
        let err = db
            .hql_execute(
                "UPSERT INTO users ID 'u2' CONFLICT email VALUES {email: 'c@d', name: 'bob'}",
                serde_json::Value::Null,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("bypass unique enforcement"),
            "the unique guard must cover the upsert: {err}"
        );
        // The doc-id gate covers the upsert's id too (a collection
        // without a unique index, so the unique guard is not the one
        // that refuses it).
        let err = db
            .hql_execute(
                "UPSERT INTO people ID 'bad/id' CONFLICT email VALUES {email: 'e@f', name: 'eve'}",
                serde_json::Value::Null,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid document id"),
            "the doc-id gate must cover the upsert: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Engine 0.26.8 adoption (#252): multi-row INSERT/UPSERT classify
    /// one info per row, BATCH blocks flatten (every inner statement
    /// gated), and both pre-flight guards cover batch rows.
    #[tokio::test]
    async fn hql_multirow_and_batch_classify_and_guards() {
        use hakobackend_core::{Database as _, HqlStmtKind};
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlbatch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        // Multi-row INSERT: one classify info per row, literal ids ride along.
        let infos = db
            .hql_classify("INSERT INTO users VALUES {ID: 'u1', name: 'a'}, {ID: 'u2', name: 'b'}")
            .await
            .unwrap();
        assert_eq!(infos.len(), 2, "one info per row: {infos:?}");
        assert!(infos.iter().all(|i| i.kind == HqlStmtKind::Insert && i.collection == "users"));
        assert_eq!(infos[0].doc_id.as_deref(), Some("u1"));
        assert_eq!(infos[1].doc_id.as_deref(), Some("u2"));
        // BATCH block: flattened — inner statements classified on their
        // own slots, no Batch info of its own.
        let infos = db
            .hql_classify("BATCH; INSERT INTO users ID 'u3' VALUES {name: 'c'}; DELETE FROM people WHERE name = 'x'; END;")
            .await
            .unwrap();
        let kinds: Vec<HqlStmtKind> = infos.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, vec![HqlStmtKind::Insert, HqlStmtKind::Delete], "batch flattens: {infos:?}");
        assert_eq!(infos[0].doc_id.as_deref(), Some("u3"));
        // Multi-row execute smoke: both rows land.
        db.hql_execute(
            "INSERT INTO users VALUES {ID: 'u1', name: 'a'}, {ID: 'u2', name: 'b'}",
            serde_json::Value::Null,
        )
        .await
        .unwrap();
        assert!(db.get("users", "u1").await.unwrap().is_some());
        assert!(db.get("users", "u2").await.unwrap().is_some());
        // Unique guard covers mutations inside a BATCH block.
        db.create_index(
            "users",
            &hakobackend_core::IndexSpec {
                name: None,
                fields: vec!["email".to_string()],
                unique: true,
                sparse: false,
                kind: hakobackend_core::IndexKind::Simple,
            },
        )
        .await
        .unwrap();
        let err = db
            .hql_execute(
                "BATCH; INSERT INTO users ID 'u3' VALUES {email: 'x@y'}; END;",
                serde_json::Value::Null,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("bypass unique enforcement"),
            "the unique guard must cover batch rows: {err}"
        );
        // Doc-id gate covers every row of a multi-row insert (collection
        // without a unique index so the charset gate is the refusal).
        let err = db
            .hql_execute(
                "INSERT INTO people VALUES {ID: 'ok1', name: 'a'}, {ID: 'bad/id', name: 'b'}",
                serde_json::Value::Null,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid document id"),
            "the doc-id gate must cover multi-row ids: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL classify + execute (#203): AST kinds/collections, point read,
    /// mutations, and a BEGIN..ROLLBACK session that must not commit.
    #[tokio::test]
    async fn hql_classify_and_execute() {
        use hakobackend_core::{Database as _, HqlStmtKind};
        let dir = std::env::temp_dir().join(format!("hakobackend_hql_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let infos = db
            .hql_classify("SELECT name FROM users; INSERT INTO users ID 'u2' VALUES {name: 'Bob'}; BEGIN; DELETE FROM users WHERE name = 'Bob'; ROLLBACK;")
            .await
            .unwrap();
        let kinds: Vec<(HqlStmtKind, &str)> = infos.iter().map(|i| (i.kind, i.collection.as_str())).collect();
        assert_eq!(
            kinds,
            vec![
                (HqlStmtKind::Select, "users"),
                (HqlStmtKind::Insert, "users"),
                (HqlStmtKind::Begin, ""),
                (HqlStmtKind::Delete, "users"),
                (HqlStmtKind::Rollback, ""),
            ]
        );
        let pt = db.hql_classify("SELECT name FROM users/u1").await.unwrap();
        assert_eq!(pt[0].kind, HqlStmtKind::PointRead);
        assert_eq!(pt[0].collection, "users");
        // Literal ids ride along for the gateway name gate (#208);
        // param-bound ids resolve at execution instead.
        assert_eq!(pt[0].doc_id.as_deref(), Some("u1"));
        assert_eq!(infos[1].doc_id.as_deref(), Some("u2"));
        let prm = db
            .hql_classify("INSERT INTO users ID $id VALUES {name: 'Bob'}")
            .await
            .unwrap();
        assert_eq!(prm[0].doc_id, None);
        let rows = db
            .hql_execute("INSERT INTO users ID 'u1' VALUES {name: 'Alice', age: 30}", serde_json::Value::Null)
            .await
            .unwrap();
        assert_eq!(rows[0]["name"], "Alice");
        let rows = db
            .hql_execute("SELECT name FROM users WHERE age >= $min", serde_json::json!({"min": 18}))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        // Transaction rollback discards the buffered insert.
        db.hql_execute("BEGIN; INSERT INTO users ID 'u9' VALUES {name: 'Ghost'}; ROLLBACK;", serde_json::Value::Null)
            .await
            .unwrap();
        assert!(db.get("users", "u9").await.unwrap().is_none());
        // Unique-enforced collection: HQL mutations refused (REST owns
        // the shadow claim); reads still work.
        let uspec = hakobackend_core::IndexSpec {
            name: None,
            fields: vec!["nationalId".into()],
            unique: true,
            sparse: true,
            kind: hakobackend_core::IndexKind::Simple,
        };
        db.create_index("people", &uspec).await.unwrap();
        assert!(db
            .hql_execute("INSERT INTO people ID 'p1' VALUES {nationalId: '123'}", serde_json::Value::Null)
            .await
            .is_err());
        // Doc-id charset (#208): REST-forbidden ids (slash) reject for
        // literal and param-bound INSERT ids alike; nothing is written.
        assert!(db
            .hql_execute("INSERT INTO users ID 'a/b' VALUES {v: 1}", serde_json::Value::Null)
            .await
            .is_err());
        assert!(db
            .hql_execute("INSERT INTO users ID $id VALUES {v: 1}", serde_json::json!({"id": "a/b"}))
            .await
            .is_err());
        assert!(db
            .hql_execute("INSERT INTO users ID $1 VALUES {v: 1}", serde_json::json!(["a/b"]))
            .await
            .is_err());
        assert!(db.get("users", "a/b").await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Backfill (#192): documents that predate the index are claimed at
    /// creation (dup insert afterwards rejected); historical duplicates
    /// reject the creation itself.
    #[tokio::test]
    async fn unique_backfill_claims_predating_docs() {
        use hakobackend_core::{IndexKind, IndexSpec};
        let dir = std::env::temp_dir().join(format!("hakobackend_backfill_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let d = |id: &str, v: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("code".to_string(), serde_json::json!(v))].into_iter().collect(),
        };
        db.set("items", "b1", d("b1", "x"), false).await.unwrap();
        db.set("items", "b2", d("b2", "y"), false).await.unwrap();
        let spec = IndexSpec { name: None, fields: vec!["code".into()], unique: true, sparse: true, kind: IndexKind::Simple };
        db.create_index("items", &spec).await.unwrap();
        // Pre-existing value claimed by backfill.
        assert!(matches!(db.set("items", "b3", d("b3", "x"), false).await, Err(AppError::AlreadyExists)));
        // Historical duplicates reject creation.
        db.set("dup", "d1", d("d1", "x"), false).await.unwrap();
        db.set("dup", "d2", d("d2", "x"), false).await.unwrap();
        assert!(db.create_index("dup", &spec).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Legacy consult without reopen (#192 belt): a legacy-format shadow
    /// written after open (rolling-upgrade peer) still enforces via the
    /// tx-read consult and migrates on touch.
    #[tokio::test]
    async fn legacy_shadow_consult_without_reopen() {
        use hakobackend_core::{IndexKind, IndexSpec};
        let dir = std::env::temp_dir().join(format!("hakobackend_legconsult_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let spec = IndexSpec { name: None, fields: vec!["email".into()], unique: true, sparse: false, kind: IndexKind::Simple };
        db.create_index("users", &spec).await.unwrap();
        let d = |id: &str, email: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("email".to_string(), serde_json::json!(email))].into_iter().collect(),
        };
        // Seed ONLY a legacy-format shadow (no reopen, no migration).
        {
            let inner = db.inner.clone();
            let legacy = hakobackend_core::Doc {
                id: "email\0s:a@x.id".into(),
                data: [("holder".to_string(), serde_json::json!("u1"))].into_iter().collect(),
            };
            tokio::task::spawn_blocking(move || {
                inner.put("users", "u1", &HakoDb::to_hako(&d("u1", "a@x.id"))).unwrap();
                inner.put("__uniq_users", &legacy.id.clone(), &HakoDb::to_hako(&legacy)).unwrap();
            })
            .await
            .unwrap();
        }
        assert!(matches!(db.set("users", "u2", d("u2", "a@x.id"), false).await, Err(AppError::AlreadyExists)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Legacy shadow migration (#181): shadows persisted by
    /// pre-0.25.8 deployments used a '\0' doc-id separator. On open
    /// (engine 0.26.0 parses composite tx keys on the first NUL, #618)
    /// the adapter rewrites them to the current '\u{1}' sid format
    /// before serving writes; the claim path then consults the current
    /// format only (dual-read retired).
    #[tokio::test]
    async fn uniq_legacy_shadow_migration() {
        use hakobackend_core::{IndexKind, IndexSpec};
        let dir = std::env::temp_dir().join(format!("hakobackend_uniqleg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = |id: &str, email: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("email".to_string(), serde_json::json!(email))].into_iter().collect(),
        };
        // Seed pre-migration state directly in the engine: unique spec +
        // user u1 + legacy-format shadow ({field}\0{key} -> u1), the way
        // an older binary wrote it.
        {
            let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
            let spec = IndexSpec { name: None, fields: vec!["email".into()], unique: true, sparse: false, kind: IndexKind::Simple };
            db.create_index("users", &spec).await.unwrap();
            let inner = db.inner.clone();
            let user = d("u1", "a@x.id");
            let legacy = hakobackend_core::Doc {
                id: "email\0s:a@x.id".into(),
                data: [("holder".to_string(), serde_json::json!("u1"))].into_iter().collect(),
            };
            tokio::task::spawn_blocking(move || {
                inner.put("users", "u1", &HakoDb::to_hako(&user)).unwrap();
                inner.put("__uniq_users", &legacy.id.clone(), &HakoDb::to_hako(&legacy)).unwrap();
            })
            .await
            .unwrap();
        }
        // Reopen: boot migration rewrites the legacy sid.
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        {
            let inner = db.inner.clone();
            let rows = tokio::task::spawn_blocking(move || {
                inner.query(hakodb::query::query::Query::new("__uniq_users"))
            })
            .await
            .unwrap()
            .unwrap();
            assert!(rows.iter().all(|(sid, _)| !sid.contains('\0')), "no legacy sids remain: {rows:?}");
            assert!(rows.iter().any(|(sid, _)| sid.contains("\u{1}")), "current-format sid present: {rows:?}");
        }
        // Other holder -> AlreadyExists (migrated shadow enforced).
        assert!(matches!(db.set("users", "u2", d("u2", "a@x.id"), false).await, Err(AppError::AlreadyExists)));
        // Idempotent rewrite by the holder -> OK.
        db.set("users", "u1", d("u1", "a@x.id"), false).await.unwrap();
        // Still enforced after migration.
        assert!(matches!(db.set("users", "u2", d("u2", "a@x.id"), false).await, Err(AppError::AlreadyExists)));
        // Overwrite to a new value frees the old one.
        db.set("users", "u1", d("u1", "b@x.id"), false).await.unwrap();
        db.set("users", "u2", d("u2", "a@x.id"), false).await.unwrap();
        // Delete frees the new value.
        db.delete("users", "u1").await.unwrap();
        db.set("users", "u3", d("u3", "b@x.id"), false).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Native min/max (#86) agree with the reduced values; grouped
    /// aggregation rides the native lane (general lane test below).
    #[tokio::test]
    async fn native_minmax_and_group_default() {
        use hakobackend_core::{AggOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_minmax_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let d = |id: &str, cat: &str, age: i64| hakobackend_core::Doc {
            id: id.into(),
            data: [("cat".to_string(), serde_json::json!(cat)), ("age".to_string(), serde_json::json!(age))]
                .into_iter()
                .collect(),
        };
        for doc in [d("a", "x", 10), d("b", "x", 30), d("c", "y", 5)] {
            db.set("items", &doc.id.clone(), doc, false).await.unwrap();
        }
        let q = QueryOptions::default();
        assert_eq!(db.min("items", "age", &q).await.unwrap(), 5.0);
        assert_eq!(db.max("items", "age", &q).await.unwrap(), 30.0);
        assert_eq!(db.min("items", "absent", &q).await.unwrap(), 0.0);
        // COUNT(DISTINCT) (#257): native engine lane + grouped per-group.
        assert_eq!(db.count_distinct("items", "age", &q).await.unwrap(), 3.0);
        assert_eq!(db.count_distinct("items", "cat", &q).await.unwrap(), 2.0);
        assert_eq!(db.count_distinct("items", "absent", &q).await.unwrap(), 0.0);
        let rows = db
            .group_aggregation("items", "cat", &[AggOp::Count, AggOp::Max("age".into())], &q)
            .await
            .unwrap();
        let by = |k: &str| rows.iter().find(|r| r.key == serde_json::json!(k)).unwrap().values.clone();
        assert_eq!(by("x"), vec![2.0, 30.0]);
        assert_eq!(by("y"), vec![1.0, 5.0]);
        let rows = db
            .group_aggregation("items", "cat", &[AggOp::CountDistinct("age".into())], &q)
            .await
            .unwrap();
        let by_d = |k: &str| rows.iter().find(|r| r.key == serde_json::json!(k)).unwrap().values.clone();
        assert_eq!(by_d("x"), vec![2.0]);
        assert_eq!(by_d("y"), vec![1.0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// General grouped lane (#88, engine 0.25.8 #595): every op with
    /// filters rides `execute_grouped_aggregation` natively and agrees
    /// with the conformance reduce; absent group field excluded;
    /// min/max over a group with no numeric values read 0.0.
    #[tokio::test]
    async fn grouped_native_general_lane() {
        use hakobackend_core::{AggOp, Filter, FilterOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_grp88_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let d = |id: &str, cat: Option<&str>, age: Option<i64>| {
            let mut data = std::collections::HashMap::new();
            if let Some(c) = cat { data.insert("cat".to_string(), serde_json::json!(c)); }
            if let Some(a) = age { data.insert("age".to_string(), serde_json::json!(a)); }
            hakobackend_core::Doc { id: id.into(), data }
        };
        for doc in [
            d("a", Some("x"), Some(10)),
            d("b", Some("x"), Some(30)),
            d("c", Some("y"), Some(5)),
            d("e", Some("z"), None),
            d("f", None, Some(99)),
        ] {
            db.set("items", &doc.id.clone(), doc, false).await.unwrap();
        }
        let ops = vec![
            AggOp::Count,
            AggOp::Sum("age".into()),
            AggOp::Avg("age".into()),
            AggOp::Min("age".into()),
            AggOp::Max("age".into()),
        ];
        let q = QueryOptions::default();
        let rows = db.group_aggregation("items", "cat", &ops, &q).await.unwrap();
        let by = |k: &str| rows.iter().find(|r| r.key == serde_json::json!(k)).map(|r| r.values.clone());
        assert_eq!(by("x"), Some(vec![2.0, 40.0, 20.0, 10.0, 30.0]));
        assert_eq!(by("y"), Some(vec![1.0, 5.0, 5.0, 5.0, 5.0]));
        assert_eq!(by("z"), Some(vec![1.0, 0.0, 0.0, 0.0, 0.0]), "no numeric values -> 0.0s");
        assert_eq!(rows.len(), 3, "absent group field excluded: {rows:?}");
        // Cross-check against the conformance reduce on the same data.
        let docs = db.list("items", &q).await.unwrap();
        let reduced = hakobackend_core::conformance::group_reduce(&docs, "cat", &ops);
        assert_eq!(rows.len(), reduced.len());
        for r in &rows {
            let m = reduced.iter().find(|x| x.key == r.key).unwrap();
            assert_eq!(r.values, m.values, "key {:?}", r.key);
        }
        // Filtered grouped: age >= 10 keeps a, b only.
        let mut qf = QueryOptions::default();
        qf.filters = vec![Filter { field: "age".into(), op: FilterOp::Gte, value: serde_json::json!(10) }];
        let rows = db.group_aggregation("items", "cat", &ops, &qf).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, serde_json::json!("x"));
        assert_eq!(rows[0].values, vec![2.0, 40.0, 20.0, 10.0, 30.0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Native join lanes (#88, engine 0.25.8): keyed by id, keyed by
    /// indexed inner field, hashed by unindexed inner field, and
    /// reference joins — unmatched outer rows drop out on every lane.
    #[tokio::test]
    async fn join_native_lanes() {
        use hakobackend_core::{JoinMode, JoinSpec, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_join88_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let d = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
        };
        db.set("authors", "a1", d("a1", serde_json::json!({"name": "Ada", "code": "ada", "tag": "t1"})), false).await.unwrap();
        db.set("authors", "a2", d("a2", serde_json::json!({"name": "Bo", "code": "bo", "tag": "t2"})), false).await.unwrap();
        db.set("posts", "p1", d("p1", serde_json::json!({"author": "a1", "code": "bo", "tag": "t2", "ref": {"__ref__": "authors/a2"}})), false).await.unwrap();
        db.set("posts", "p2", d("p2", serde_json::json!({"author": "missing", "code": "bo", "tag": "tx"})), false).await.unwrap();
        db.create_index("authors", &hakobackend_core::IndexSpec { name: None, fields: vec!["code".into()], unique: false, sparse: false, kind: hakobackend_core::IndexKind::Simple }).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60))).await.unwrap();
        let q = QueryOptions::default();
        let pairs = |rows: &[hakobackend_core::JoinRow]| {
            let mut v: Vec<(String, String)> = rows.iter().map(|r| (r.outer.id.clone(), r.inner.id.clone())).collect();
            v.sort();
            v
        };
        let rows = db.join("posts", &q, &JoinSpec { collection: "authors".into(), on_outer: "author".into(), on_inner: None, mode: JoinMode::Keyed, fields: vec![] }).await.unwrap();
        assert_eq!(pairs(&rows), vec![("p1".to_string(), "a1".to_string())], "keyed by id");
        let rows = db.join("posts", &q, &JoinSpec { collection: "authors".into(), on_outer: "code".into(), on_inner: Some("code".into()), mode: JoinMode::Keyed, fields: vec![] }).await.unwrap();
        assert_eq!(pairs(&rows), vec![("p1".to_string(), "a2".to_string()), ("p2".to_string(), "a2".to_string())], "keyed by indexed field");
        let rows = db.join("posts", &q, &JoinSpec { collection: "authors".into(), on_outer: "tag".into(), on_inner: Some("tag".into()), mode: JoinMode::Hash, fields: vec!["name".into()] }).await.unwrap();
        assert_eq!(pairs(&rows), vec![("p1".to_string(), "a2".to_string())], "hashed by unindexed field");
        assert_eq!(rows[0].inner.data.get("name"), Some(&serde_json::json!("Bo")), "inner fields pruned");
        let rows = db.join("posts", &q, &JoinSpec { collection: "authors".into(), on_outer: "ref".into(), on_inner: None, mode: JoinMode::Reference, fields: vec![] }).await.unwrap();
        assert_eq!(pairs(&rows), vec![("p1".to_string(), "a2".to_string())], "reference join");
        // Keyed by an unindexed inner field is a loud client error.
        let bad = db.join("posts", &q, &JoinSpec { collection: "authors".into(), on_outer: "tag".into(), on_inner: Some("tag".into()), mode: JoinMode::Keyed, fields: vec![] }).await;
        assert!(matches!(bad, Err(AppError::BadRequest(_))), "unindexed keyed join must refuse: {bad:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Collection schema gate (#156): engine-native required/kind
    /// enforcement + persisted defaults through the adapter; violations
    /// surface as 400; clear frees writes; schema survives reopen.
    #[tokio::test]
    async fn schema_gate_roundtrip() {
        use hakobackend_core::{CollectionSchema, FieldKind, FieldRule};
        let dir = std::env::temp_dir().join(format!("hakobackend_schema_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
        };
        let schema = CollectionSchema {
            fields: vec![
                FieldRule { name: "nip".into(), kind: FieldKind::String, required: true, default: None },
                FieldRule { name: "age".into(), kind: FieldKind::Int, required: false, default: Some(serde_json::json!(0)) },
            ],
        };
        {
            let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
            db.set_schema("users", &schema).await.unwrap();
            let got = db.get_schema("users").await.unwrap().expect("schema stored");
            assert_eq!(got.fields.len(), 2);
            assert!(db.list_schemas().await.unwrap().contains_key("users"));
            // Missing required -> 400 (schema violation mapping).
            let bad = db.set("users", "u1", d("u1", serde_json::json!({"age": 5})), false).await;
            assert!(matches!(bad, Err(AppError::BadRequest(_))), "missing required must 400: {bad:?}");
            // Wrong kind -> 400.
            let bad = db.set("users", "u1", d("u1", serde_json::json!({"nip": 123})), false).await;
            assert!(matches!(bad, Err(AppError::BadRequest(_))), "kind mismatch must 400: {bad:?}");
            // Valid write: default fills age, undeclared fields stay free.
            db.set("users", "u1", d("u1", serde_json::json!({"nip": "77", "extra": true})), false).await.unwrap();
            let stored = db.get("users", "u1").await.unwrap().unwrap();
            assert_eq!(stored.data.get("age"), Some(&serde_json::json!(0)), "default persisted on the stored doc");
            assert_eq!(stored.data.get("extra"), Some(&serde_json::json!(true)));
            // Invalid declarations are client errors.
            let dup = CollectionSchema { fields: vec![
                FieldRule { name: "x".into(), kind: FieldKind::String, required: false, default: None },
                FieldRule { name: "x".into(), kind: FieldKind::Int, required: false, default: None },
            ] };
            assert!(matches!(db.set_schema("users", &dup).await, Err(AppError::BadRequest(_))));
            let dotted = CollectionSchema { fields: vec![
                FieldRule { name: "a.b".into(), kind: FieldKind::String, required: false, default: None },
            ] };
            assert!(matches!(db.set_schema("users", &dotted).await, Err(AppError::BadRequest(_))));
        }
        // Schema persists across reopen (schemas.json).
        {
            let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
            assert!(db.get_schema("users").await.unwrap().is_some(), "schema must survive reopen");
            db.clear_schema("users").await.unwrap();
            assert!(db.get_schema("users").await.unwrap().is_none());
            assert!(!db.list_schemas().await.unwrap().contains_key("users"));
            db.set("users", "u2", d("u2", serde_json::json!({"age": 5})), false).await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Word/text ops (#84) on the native engine: FTS-backed `match` /
    /// `match-prefix` (whole-word / word-prefix, case-insensitive) and
    /// case-sensitive `contains` — engine semantics, not approximations.
    #[tokio::test]
    async fn word_match_ops_native() {
        use hakobackend_core::{Filter, FilterOp, IndexKind, IndexSpec, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_match84_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        for (id, body) in [("d1", "The Quick Brown Fox"), ("d2", "quick red panda"), ("d3", "unrelated text")] {
            db.set(
                "posts",
                id,
                hakobackend_core::Doc {
                    id: id.into(),
                    data: [("body".to_string(), serde_json::json!(body))].into_iter().collect(),
                },
                false,
            )
            .await
            .unwrap();
        }
        db.create_index(
            "posts",
            &IndexSpec { name: None, fields: vec!["body".into()], unique: false, sparse: false, kind: IndexKind::FullText },
        )
        .await
        .unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60)))
            .await
            .unwrap();
        let hits = |op: FilterOp, v: &str| {
            let db = &db;
            let v = v.to_string();
            async move {
                let mut q = QueryOptions::default();
                q.filters.push(Filter { field: "body".into(), op, value: serde_json::json!(v) });
                let mut ids: Vec<String> = db.list("posts", &q).await.unwrap().iter().map(|d| d.id.clone()).collect();
                ids.sort();
                ids
            }
        };
        assert_eq!(hits(FilterOp::Match, "quick fox").await, vec!["d1"]);
        assert_eq!(hits(FilterOp::Match, "QUICK").await, vec!["d1", "d2"]);
        assert_eq!(hits(FilterOp::MatchPrefix, "qui bro").await, vec!["d1"]);
        assert_eq!(hits(FilterOp::Contains, "Quick").await, vec!["d1"]);
        assert_eq!(hits(FilterOp::Contains, "quick").await, vec!["d2"]);
        assert_eq!(hits(FilterOp::StartsWith, "The").await, vec!["d1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NOT groups native (#135): three-valued semantics on the engine
    /// lane (absent value-field inside NOT rejects; presence predicates
    /// decide), plus native IsNull/Like/EndsWith since 0.25.7.
    #[tokio::test]
    async fn not_groups_three_valued_native() {
        use hakobackend_core::{Filter, FilterOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_not135_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let put = |id: &str, name: &str, age: Option<serde_json::Value>| {
            let mut data = vec![("name".to_string(), serde_json::json!(name))];
            if let Some(a) = age {
                data.push(("age".to_string(), a));
            }
            hakobackend_core::Doc { id: id.into(), data: data.into_iter().collect() }
        };
        db.set("c", "a", put("a", "alpha", Some(serde_json::json!(30))), false).await.unwrap();
        db.set("c", "b", put("b", "beta", None), false).await.unwrap();
        db.set("c", "c", put("c", "gamma", Some(serde_json::json!(null))), false).await.unwrap();
        async fn sorted_ids(db: &HakoDb, q: &QueryOptions) -> Vec<String> {
            let mut v: Vec<String> = db.list("c", q).await.unwrap().into_iter().map(|d| d.id).collect();
            v.sort();
            v
        }
        let f = |field: &str, op: FilterOp, value: serde_json::Value| Filter { field: field.into(), op, value };
        let mut q = QueryOptions::default();
        q.not_groups = vec![vec![f("age", FilterOp::Gte, serde_json::json!(20))]];
        assert_eq!(sorted_ids(&db, &q).await, vec!["c"], "absent age (b) is UNKNOWN -> rejected; null age (c) passes");
        let mut q = QueryOptions::default();
        q.not_groups = vec![vec![f("age", FilterOp::Exists, serde_json::json!(null))]];
        assert_eq!(sorted_ids(&db, &q).await, vec!["b"], "NOT EXISTS passes only the absent-age doc");
        // OR-NOT (#139): group holds when ANY member holds (three-valued).
        let mut q = QueryOptions::default();
        q.not_or_groups = vec![vec![
            f("age", FilterOp::Gte, serde_json::json!(20)),
            f("name", FilterOp::Eq, serde_json::json!("beta")),
        ]];
        assert_eq!(sorted_ids(&db, &q).await, vec!["c"], "OR-NOT: a(age) out, b(name) out, c passes");
        let mut q = QueryOptions::default();
        q.filters = vec![f("age", FilterOp::IsNull, serde_json::json!(null))];
        assert_eq!(sorted_ids(&db, &q).await, vec!["c"], "native IsNull");
        let mut q = QueryOptions::default();
        q.filters = vec![f("name", FilterOp::Like, serde_json::json!("a%"))];
        assert_eq!(sorted_ids(&db, &q).await, vec!["a"], "native Like");
        let mut q = QueryOptions::default();
        q.filters = vec![f("name", FilterOp::EndsWith, serde_json::json!("ta"))];
        assert_eq!(sorted_ids(&db, &q).await, vec!["b"], "native EndsWith");
        let mut q = QueryOptions::default();
        q.not_groups = vec![vec![]];
        assert!(sorted_ids(&db, &q).await.is_empty(), "empty NOT group excludes every row (belt)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #136 regression (hakodb 0.25.8 composite keys): serializable
    /// tx read-set/version slots are (collection, id)-composite in the
    /// engine (hakodb#596, PR #597). Deterministic phantom shape from
    /// the consumer report: doc exists only in coll_a; a tx that reads
    /// it absent in coll_b and puts it there must commit, not conflict.
    /// The soft-delete resurrect shape rides along.
    #[tokio::test]
    async fn tx_same_id_two_collections_no_false_conflict() {
        use hakobackend_core::{Doc, TxOp, TxOpKind};
        let dir = std::env::temp_dir().join(format!("hakobackend_tx136_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let doc = |id: &str, v: i64| Doc {
            id: id.into(),
            data: [("v".to_string(), serde_json::json!(v))].into_iter().collect(),
        };
        let put = |c: &str, id: &str, v: i64| TxOp {
            collection: c.into(),
            id: id.into(),
            kind: TxOpKind::Put { merge: false, must_exist: false },
            doc: Some(doc(id, v)),
        };
        let read = |c: &str, id: &str| TxOp {
            collection: c.into(),
            id: id.into(),
            kind: TxOpKind::Read,
            doc: None,
        };
        db.set("coll_a", "shared1", doc("shared1", 1), false).await.unwrap();
        let out = db.run_transaction(vec![read("coll_b", "shared1"), put("coll_b", "shared1", 2)]).await.unwrap();
        assert!(out[0].doc.is_none(), "absent read in coll_b");
        assert!(db.get("coll_b", "shared1").await.unwrap().is_some());
        // Soft-delete resurrect inside a tx.
        db.set("coll_a", "dead", doc("dead", 5), false).await.unwrap();
        db.delete("coll_a", "dead").await.unwrap();
        db.run_transaction(vec![read("coll_a", "dead"), put("coll_a", "dead", 6)]).await.unwrap();
        assert!(db.get("coll_a", "dead").await.unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Drop roundtrip (#83): every creatable kind drops through the
    /// adapter-visible name and disappears from listing; dropping a
    /// unique index clears enforcement; unknown names are 404.
    #[tokio::test]
    async fn drop_index_roundtrip() {
        use hakobackend_core::{IndexKind, IndexSpec, VectorIndexSpec, VectorMetric};
        let dir = std::env::temp_dir().join(format!("hakobackend_drop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let spec = |fields: Vec<&str>, kind: IndexKind| IndexSpec {
            name: None,
            fields: fields.into_iter().map(Into::into).collect(),
            unique: false,
            sparse: false,
            kind,
        };
        db.create_index("c", &spec(vec!["title"], IndexKind::Simple)).await.unwrap();
        db.create_index("c", &spec(vec!["body"], IndexKind::FullText)).await.unwrap();
        db.create_index("c", &spec(vec!["a", "b"], IndexKind::Composite)).await.unwrap();
        db.create_vector_index("c", &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None })
            .await
            .unwrap();
        db.create_traverse_index("c").await.unwrap();
        db.create_edge_index("rel").await.unwrap();
        let names: Vec<String> = db.list_indexes("c").await.unwrap().iter().map(|i| i.name.clone()).collect();
        for want in ["title", "fts(body)", "composite(a+b)", "vector(emb)", "traverse(c)"] {
            assert!(names.iter().any(|n| n == want), "listed: {names:?}");
        }
        for gone in ["title", "fts(body)", "composite(a+b)", "vector(emb)", "traverse(c)"] {
            db.drop_index("c", gone).await.unwrap();
            assert!(
                db.list_indexes("c").await.unwrap().iter().all(|i| i.name != gone),
                "{gone} still listed after drop"
            );
        }
        db.drop_index("rel", "edge(rel)").await.unwrap();
        let rel_left = db.list_indexes("rel").await.unwrap();
        assert!(rel_left.iter().all(|i| i.name != "traverse(rel)"), "edge drop left traverse: {rel_left:?}");
        assert!(rel_left.iter().all(|i| i.fields.iter().all(|f| f != "_from" && f != "_to")), "edge drop left secondaries: {rel_left:?}");
        assert!(db.drop_index("c", "missing").await.is_err());
        // Unique drop clears enforcement (shadow registry + in-RAM map).
        let uspec = IndexSpec { name: None, fields: vec!["email".into()], unique: true, sparse: false, kind: IndexKind::Simple };
        db.create_index("users", &uspec).await.unwrap();
        let d = |id: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("email".to_string(), serde_json::json!("a@x.id"))].into_iter().collect(),
        };
        db.set("users", "u1", d("u1"), false).await.unwrap();
        assert!(matches!(db.set("users", "u2", d("u2"), false).await, Err(AppError::AlreadyExists)));
        db.drop_index("users", "email").await.unwrap();
        db.set("users", "u2", d("u2"), false).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// Absent-field semantics on hakodb 0.25.6 (#85): every value op
    /// fails closed on a missing field (incl. Ne/NotIn); a present null
    /// is a value and compares normally. Locks the contract the
    /// conformance reference and SQL drivers now mirror.
    #[tokio::test]
    async fn presence_semantics_absent_field() {
        use hakobackend_core::{Filter, FilterOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_probe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let put = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: if v.is_null() && id == "missing" { Default::default() } else { [("n".to_string(), v)].into_iter().collect() },
        };
        db.set("t", "one", put("one", serde_json::json!(1)), false).await.unwrap();
        db.set("t", "two", put("two", serde_json::json!(2)), false).await.unwrap();
        db.set("t", "missing", put("missing", serde_json::json!(null)), false).await.unwrap();
        db.set("t", "nullv", put("nullv", serde_json::json!(null)), false).await.unwrap();
        let ids = |op: FilterOp, v: serde_json::Value| {
            let db = &db;
            async move {
                let mut q = QueryOptions::default();
                q.filters.push(Filter { field: "n".into(), op, value: v });
                let mut out: Vec<String> = db.list("t", &q).await.unwrap().iter().map(|d| d.id.clone()).collect();
                out.sort();
                out
            }
        };
        assert_eq!(ids(FilterOp::Ne, serde_json::json!(1)).await, vec!["nullv", "two"]);
        assert_eq!(ids(FilterOp::NotIn, serde_json::json!([1])).await, vec!["nullv", "two"]);
        assert_eq!(ids(FilterOp::NotIn, serde_json::json!(5)).await, vec!["nullv", "one", "two"]);
        assert_eq!(ids(FilterOp::NotIn, serde_json::json!([])).await, vec!["nullv", "one", "two"]);
        assert_eq!(ids(FilterOp::Ne, serde_json::json!(null)).await, vec!["one", "two"]);
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// Grouped native lane (#97, generalized #88): grouped requests ride
    /// the engine's general grouped path (absent group field excluded,
    /// present-null grouped); belt/cursor/limit shapes fall back to the
    /// exact reduce. Both lanes must agree with group_reduce semantics
    /// (the general-lane test below cross-checks directly).
    #[tokio::test]
    async fn group_native_count_and_fallbacks() {
        use hakobackend_core::{AggOp, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_grp97_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let put = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
        };
        db.set("t", "a", put("a", serde_json::json!({"cat": "x", "n": 10})), false).await.unwrap();
        db.set("t", "b", put("b", serde_json::json!({"cat": "y", "n": 20})), false).await.unwrap();
        db.set("t", "c", put("c", serde_json::json!({"cat": null, "n": 7})), false).await.unwrap();
        db.set("t", "d", put("d", serde_json::json!({"n": 99})), false).await.unwrap();
        db.create_index("t", &hakobackend_core::IndexSpec { name: None, fields: vec!["cat".into()], unique: false, sparse: false, kind: hakobackend_core::IndexKind::Simple })
            .await
            .unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60))).await.unwrap();
        let q = QueryOptions::default();
        let by_key = |rows: &[hakobackend_core::GroupAggRow], k: serde_json::Value| {
            rows.iter().find(|r| r.key == k).map(|r| r.values.clone())
        };
        // COUNT-only → native grouped lane (absent d excluded, null grouped).
        let rows = db.group_aggregation("t", "cat", &[AggOp::Count], &q).await.unwrap();
        assert_eq!(rows.len(), 3, "rows: {rows:?}");
        assert_eq!(by_key(&rows, serde_json::json!("x")), Some(vec![1.0]));
        assert_eq!(by_key(&rows, serde_json::json!("y")), Some(vec![1.0]));
        assert_eq!(by_key(&rows, serde_json::Value::Null), Some(vec![1.0]));
        // SUM → general native lane (0.25.8), same values as the reduce.
        let rows = db.group_aggregation("t", "cat", &[AggOp::Sum("n".into())], &q).await.unwrap();
        assert_eq!(by_key(&rows, serde_json::json!("x")), Some(vec![10.0]));
        assert_eq!(by_key(&rows, serde_json::Value::Null), Some(vec![7.0]));
        assert_eq!(rows.iter().map(|r| r.values[0]).sum::<f64>(), 37.0, "absent n=99 never counted");
        // Unindexed group field (count-only) → engine errors, reduce serves.
        let rows = db.group_aggregation("t", "n", &[AggOp::Count], &q).await.unwrap();
        assert_eq!(rows.iter().map(|r| r.values[0]).sum::<f64>(), 4.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Engine admin surface (#100): stats/config/readiness read paths and
    /// the collection lifecycle + maintenance natives roundtrip.
    #[tokio::test]
    async fn engine_admin_ops_roundtrip() {
        use hakobackend_core::{Database as _, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_engadm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let d = |id: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("n".to_string(), serde_json::json!(1))].into_iter().collect(),
        };
        db.set("t", "a", d("a"), false).await.unwrap();
        db.set("t", "b", d("b"), false).await.unwrap();
        let stats = db.engine_stats().await.unwrap();
        assert!(stats.as_object().is_some_and(|m| !m.is_empty()), "engine stats: {stats}");
        let cs = db.collection_stats("t").await.unwrap();
        assert_eq!(cs["doc_count"].as_u64().unwrap_or(0), 2, "collection stats: {cs}");
        let cfg = db.effective_config().await.unwrap();
        assert!(cfg.as_object().is_some_and(|m| !m.is_empty()), "effective config: {cfg}");
        assert!(db.indexes_ready().await.unwrap());
        db.engine_flush().await.unwrap();
        db.engine_compact(None).await.unwrap();
        db.engine_vacuum("t").await.unwrap();
        // Rename moves the docs; drop removes the collection.
        let moved = db.rename_collection("t", "t2").await.unwrap();
        assert_eq!(moved["moved"].as_u64().unwrap_or(0), 2);
        assert_eq!(db.list("t", &QueryOptions::default()).await.unwrap().len(), 0);
        assert_eq!(db.list("t2", &QueryOptions::default()).await.unwrap().len(), 2);
        // Reset purges tombstones (soft-delete one first).
        db.delete("t2", "a").await.unwrap();
        let purged = db.reset_collection("t2").await.unwrap();
        assert!(purged >= 1, "reset purged {purged}");
        let report = db.drop_collection("t2").await.unwrap();
        assert_eq!(report["collections_dropped"].as_array().map(|a| a.len()).unwrap_or(0), 1, "{report}");
        assert_eq!(db.list("t2", &QueryOptions::default()).await.unwrap().len(), 0);
        // Backup lands on disk at dest (must sit OUTSIDE the engine root:
        // backup copies the whole root tree, a nested dest recurses).
        let dest = std::env::temp_dir().join(format!("hakobackend_engadm_backup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        db.engine_backup(dest.to_string_lossy().as_ref()).await.unwrap();
        assert!(dest.exists(), "backup dest exists");
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Engine knobs (#33): mapping onto HakoConfig (enum strings parsed
    /// loudly, unknown = error), and open_with serves traffic.
    #[tokio::test]
    async fn engine_knobs_mapping_and_open() {
        use hakobackend_core::Database as _;
        let knobs = EngineKnobs {
            durability_mode: Some("always".into()),
            query_workers: Some(2),
            background_maintenance: Some(false),
            lazy_collections: Some(vec!["arch-*".into()]),
            value_blob_threshold_bytes: Some(1_048_576),
            group_commit_interval_ms: Some(7),
            ..Default::default()
        };
        let cfg = knobs.to_hako_config().unwrap();
        assert_eq!(cfg.value_blob_threshold_bytes, 1_048_576);
        assert_eq!(cfg.group_commit_interval_ms, 7);
        assert!(matches!(cfg.durability_mode, hakodb::config::DurabilityMode::Always));
        assert_eq!(cfg.query_workers, 2);
        assert!(!cfg.background_maintenance);
        assert_eq!(cfg.lazy_collections, vec!["arch-*".to_string()]);
        let bad = EngineKnobs { durability_mode: Some("turbo".into()), ..Default::default() };
        assert!(bad.to_hako_config().is_err());
        let dir = std::env::temp_dir().join(format!("hakobackend_knobs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open_with(dir.to_string_lossy().as_ref(), Some(&knobs)).unwrap();
        db.set("t", "a", hakobackend_core::Doc { id: "a".into(), data: Default::default() }, false).await.unwrap();
        assert!(db.get("t", "a").await.unwrap().is_some());
        // Effective config surfaces the resolved blob threshold (engine
        // omits it); the interval rides the engine report natively.
        let ec = db.effective_config().await.unwrap();
        assert_eq!(ec["value_blob_threshold_bytes"], serde_json::json!(1_048_576));
        assert_eq!(ec["group_commit_interval_ms"], serde_json::json!(7));
        let _ = std::fs::remove_dir_all(&dir);
        // Defaults: no [engine] table = engine default threshold (16 KiB).
        let dir2 = std::env::temp_dir().join(format!("hakobackend_knobsdef_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let db2 = HakoDb::open_with(dir2.to_string_lossy().as_ref(), None).unwrap();
        assert_eq!(
            db2.effective_config().await.unwrap()["value_blob_threshold_bytes"],
            serde_json::json!(hakodb::config::HakoConfig::default().value_blob_threshold_bytes)
        );
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// Graph predicates + analytics (#105): node_match prunes hits,
    /// include_path rides hits, simple_paths enumerates routes, and the
    /// analytics bundle (components/topo/cycle/degree) answers natively.
    #[tokio::test]
    async fn graph_predicates_analytics_and_simple_paths() {
        use hakobackend_core::{TraverseDirection, TraverseOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_graph105_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        db.create_traverse_index("g").await.unwrap();
        let put = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
        };
        db.set("g", "a", put("a", serde_json::json!({"link": {"__ref__": "g/b"}, "cat": "keep", "secret": "s1"})), false).await.unwrap();
        db.set("g", "b", put("b", serde_json::json!({"link": {"__ref__": "g/c"}, "cat": "skip", "secret": "s2"})), false).await.unwrap();
        db.set("g", "c", put("c", serde_json::json!({"cat": "keep", "secret": "s3"})), false).await.unwrap();
        db.set("g", "z", put("z", serde_json::json!({"cat": "keep"})), false).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60))).await.unwrap();
        // include_path rides the hit route.
        let opts = TraverseOptions { include_path: true, ..Default::default() };
        let hits = db.traverse_search("g", "a", TraverseDirection::Outgoing, None, None, None, 10, 100, &opts).await.unwrap();
        let c = hits.iter().find(|h| h.id == "c").expect("c reachable");
        assert_eq!(c.path, vec!["g/a".to_string(), "g/b".to_string(), "g/c".to_string()]);
        // node_match prune: b (cat=skip) never appears as a hit.
        let opts = TraverseOptions { node_match: Some(("cat".into(), serde_json::json!("keep"))), ..Default::default() };
        let hits = db.traverse_search("g", "a", TraverseDirection::Outgoing, None, None, None, 10, 100, &opts).await.unwrap();
        assert!(!hits.iter().any(|h| h.id == "b"), "node_match must exclude cat=skip: {:?}", hits.iter().map(|h| &h.id).collect::<Vec<_>>());
        // Simple paths: c reached with a full simple route.
        let hits = db.simple_paths("g", "a", TraverseDirection::Outgoing, None, None, None, 10, 100, &TraverseOptions { include_path: true, ..Default::default() }).await.unwrap();
        assert!(hits.iter().any(|h| h.id == "c" && h.path.len() >= 3), "simple path to c: {:?}", hits.iter().map(|h| (&h.id, &h.path)).collect::<Vec<_>>());
        // Analytics on the DAG.
        let comps = db.graph_analysis("g", "components", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        let arr = comps["components"].as_array().unwrap();
        assert!(arr.iter().any(|g| g.as_array().is_some_and(|nodes| nodes.len() == 3)), "one 3-node component: {comps}");
        assert_eq!(arr.len(), 2, "z is its own component: {comps}");
        let topo = db.graph_analysis("g", "topo_sort", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        let order = topo["order"].as_array().expect("DAG has topo order");
        let pos = |n: &str| order.iter().position(|v| v == &serde_json::json!(n)).unwrap();
        assert!(pos("g/a") < pos("g/b") && pos("g/b") < pos("g/c"), "topo order: {order:?}");
        let cyc = db.graph_analysis("g", "cycle", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        assert_eq!(cyc["cycle"], serde_json::Value::Null);
        let deg = db.graph_analysis("g", "degree", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        let a_row = deg["degree"].as_array().unwrap().iter().find(|r| r["node"] == serde_json::json!("g/a")).expect("degree row a");
        assert_eq!(a_row["out"], serde_json::json!(1));
        assert_eq!(a_row["in"], serde_json::json!(0));
        // Close the cycle c -> a: cycle reported, topo now null.
        db.set("g", "c", put("c", serde_json::json!({"link": {"__ref__": "g/a"}, "cat": "keep", "secret": "s3"})), false).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60))).await.unwrap();
        let cyc = db.graph_analysis("g", "cycle", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        assert!(cyc["cycle"].as_array().is_some_and(|p| !p.is_empty()), "cycle detected: {cyc}");
        let topo = db.graph_analysis("g", "topo_sort", TraverseDirection::Outgoing, None, None, None, &TraverseOptions::default()).await.unwrap();
        assert_eq!(topo["order"], serde_json::Value::Null);
        // Subgraph projection strips non-listed node fields.
        let sub = db
            .subgraph_projected("g", "a", TraverseDirection::Outgoing, None, None, 10, Some(vec!["cat".into()]))
            .await
            .unwrap();
        for node in sub["nodes"].as_array().unwrap() {
            let doc = node["doc"].as_object().unwrap();
            assert!(doc.keys().all(|k| k == "cat"), "projected doc keys: {doc:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Batch KNN + explain (#106): batch equals per-query singles;
    /// explain returns the engine plan report; emulated shapes reject.
    #[tokio::test]
    async fn vector_batch_and_explain() {
        use hakobackend_core::{Filter, FilterOp, QueryOptions, VectorIndexSpec, VectorMetric};
        let dir = std::env::temp_dir().join(format!("hakobackend_vbatch106_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        db.create_vector_index(
            "pts",
            &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None },
        )
        .await
        .unwrap();
        let put = |id: &str, n: i64, emb: serde_json::Value| hakobackend_core::Doc {
            id: id.into(),
            data: [("n".to_string(), serde_json::json!(n)), ("emb".to_string(), emb)].into_iter().collect(),
        };
        db.set("pts", "a", put("a", 1, serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.set("pts", "b", put("b", 2, serde_json::json!([0.0, 1.0])), false).await.unwrap();
        db.set("pts", "c", put("c", 3, serde_json::json!([1.0, 1.0])), false).await.unwrap();
        let inner = db.inner.clone();
        tokio::task::spawn_blocking(move || inner.await_quiescent(std::time::Duration::from_secs(60))).await.unwrap();
        let queries = vec![vec![1.0f32, 0.0], vec![0.0, 1.0]];
        let batch = db.vector_search_batch("pts", "emb", &queries, 1, VectorMetric::Cosine).await.unwrap();
        assert_eq!(batch.len(), 2);
        let single0 = db.vector_search("pts", "emb", &queries[0], 1, VectorMetric::Cosine).await.unwrap();
        let single1 = db.vector_search("pts", "emb", &queries[1], 1, VectorMetric::Cosine).await.unwrap();
        assert_eq!(batch[0].iter().map(|h| &h.id).collect::<Vec<_>>(), single0.iter().map(|h| &h.id).collect::<Vec<_>>());
        assert_eq!(batch[1].iter().map(|h| &h.id).collect::<Vec<_>>(), single1.iter().map(|h| &h.id).collect::<Vec<_>>());
        assert_eq!(batch[0][0].id, "a");
        assert_eq!(batch[1][0].id, "b");
        // Explain: shaped report over a filtered query.
        let mut q = QueryOptions::default();
        q.filters.push(Filter { field: "n".into(), op: FilterOp::Eq, value: serde_json::json!(1) });
        let report = db.engine_explain("pts", &q).await.unwrap();
        assert_eq!(report["collection"], serde_json::json!("pts"));
        assert!(report["scan"].as_str().is_some_and(|s| !s.is_empty()), "scan: {report}");
        assert_eq!(report["collection_rows"], serde_json::json!(3));
        // Presence shapes explain natively since hakodb 0.25.7 (IsNull is a
        // real engine operator now, #502 — previously emulated driver-side
        // and explain rejected it loudly instead of explaining a lie).
        let mut q2 = QueryOptions::default();
        q2.filters.push(Filter { field: "n".into(), op: FilterOp::IsNull, value: serde_json::json!(null) });
        let report2 = db.engine_explain("pts", &q2).await.unwrap();
        assert_eq!(report2["collection"], serde_json::json!("pts"));
        assert!(report2["scan"].as_str().is_some_and(|s| !s.is_empty()), "scan: {report2}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TtlDb over native aggregation stays EXACT: well-formed expired docs
    /// are subtracted; malformed stamps (float/string/bool/<=0) are immortal
    /// and remain in the totals — exactly the convention.
    #[tokio::test]
    async fn ttl_native_agg_exact() {
        use hakobackend_core::ttl::{now_micros, TtlDb, TTL_FIELD};
        use hakobackend_core::{Database, QueryOptions};
        let dir = std::env::temp_dir().join(format!("hakobackend_ttlagg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TtlDb::new(HakoDb::open(dir.to_string_lossy().as_ref()).unwrap());
        let now = now_micros();
        let doc = |id: &str, n: serde_json::Value, ttl: Option<serde_json::Value>| {
            let mut data = std::collections::HashMap::new();
            data.insert("n".to_string(), n);
            if let Some(t) = ttl {
                data.insert(TTL_FIELD.to_string(), t);
            }
            hakobackend_core::Doc { id: id.into(), data }
        };
        macro_rules! j {
            ($e:expr) => {
                serde_json::json!($e)
            };
        }
        db.set("t", "live1", doc("live1", j!(10), None), false).await.unwrap();
        db.set("t", "live2", doc("live2", j!(20), None), false).await.unwrap();
        // Non-numeric live doc: avg denominator must stay 8 (numeric live
        // count), not 9 (all live docs) — the pre-fix native shortcut divided by doc count.
        db.set(
            "t",
            "nonnum",
            hakobackend_core::Doc { id: "nonnum".into(), data: Default::default() },
            false,
        )
        .await
        .unwrap();
        db.set("t", "future", doc("future", j!(30), Some(j!(now + 3_600_000_000))), false).await.unwrap();
        db.set("t", "dead", doc("dead", j!(100), Some(j!(now - 1_000_000))), false).await.unwrap();
        db.set("t", "zero", doc("zero", j!(1000), Some(j!(0))), false).await.unwrap();
        db.set("t", "neg", doc("neg", j!(1000), Some(j!(-5))), false).await.unwrap();
        db.set("t", "float", doc("float", j!(1000), Some(j!(1.5))), false).await.unwrap();
        db.set("t", "str", doc("str", j!(1000), Some(j!("tomorrow"))), false).await.unwrap();
        db.set("t", "bool", doc("bool", j!(1000), Some(j!(true))), false).await.unwrap();
        let q0 = QueryOptions::default();
        // 10 docs, 1 truly expired → 9 live (8 numeric); n sums 10+20+30+1000*5 = 5060.
        assert_eq!(db.count("t", &q0).await.unwrap(), 9);
        assert_eq!(db.sum("t", "n", &q0).await.unwrap(), 5060.0);
        let avg = db.avg("t", "n", &q0).await.unwrap();
        assert!((avg - 5060.0 / 8.0).abs() < 1e-9, "avg {avg}");
        assert_eq!(db.sum("t", "missing", &q0).await.unwrap(), 0.0);
        assert_eq!(db.avg("t", "missing", &q0).await.unwrap(), 0.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Must pass before the driver may be registered (DRIVER_CONTRACT.md §4).
    /// Heavy (pulls in HakoDB) — run on full builds, not every edit.
    #[tokio::test]
    #[ignore = "requires a full HakoDB build; run on release builds"]
    async fn conformance_hako() {        let dir = std::env::temp_dir().join(format!("hakobackend_conform_{}", std::process::id()));
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        hakobackend_core::conformance::run_conformance_suite(&db).await;
        // supports_drop_index=true → the index suite asserts real drop behavior.
        hakobackend_core::conformance::run_index_suite(&db).await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// No-op contract: no serve path + no peers = Ok everywhere (yesterday's
    /// default; peering is strictly opt-in).
    #[tokio::test]
    async fn socket_sync_noop_without_config() {
        let dir = std::env::temp_dir().join(format!("hakobackend_snoop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        db.enable_socket_sync(None, vec![]).await.unwrap();
        assert_eq!(db.sync_peer_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Driver-level peering (unix-only): serve + dial over socket_sync,
    /// write on one side, read on the other. Mirrors the engine guarantee
    /// at the driver boundary (put/get, not internals).
    #[cfg(unix)]
    #[tokio::test]
    async fn socket_sync_peers_two_drivers() {
        let dir_a = std::env::temp_dir().join(format!("hakobackend_sA_{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("hakobackend_sB_{}", std::process::id()));
        let sockdir = std::env::temp_dir().join(format!("hakobackend_ss_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&sockdir);
        std::fs::create_dir_all(&sockdir).unwrap();
        let sa = sockdir.join("a.sock").to_string_lossy().into_owned();
        let sb = sockdir.join("b.sock").to_string_lossy().into_owned();

        let a = HakoDb::open(dir_a.to_string_lossy().as_ref()).unwrap();
        let b = HakoDb::open(dir_b.to_string_lossy().as_ref()).unwrap();
        // One dial direction only (b -> a): traffic is bidirectional per
        // connection, and b's retry loop self-heals boot order plus either
        // side restarting. Mutual dialing would just double the streams.
        a.enable_socket_sync(Some(sa.clone()), vec![]).await.unwrap();
        b.enable_socket_sync(Some(sb.clone()), vec![sa.clone()]).await.unwrap();

        a.set("c", "k1", hakobackend_core::Doc { id: "k1".into(), data: Default::default() }, false)
            .await
            .unwrap();
        a.flush().await.unwrap();
        // Snapshot/live tail converges (replica trails by <= tail interval).
        let mut found = None;
        for _ in 0..100 {
            if let Ok(Some(doc)) = b.get("c", "k1").await {
                found = Some(doc);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(found.is_some(), "replica converges");
        // One connection, counted on both sides (dialer + accepter).
        for _ in 0..100 {
            if a.sync_peer_count() + b.sync_peer_count() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(a.sync_peer_count() + b.sync_peer_count(), 2);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&sockdir);
    }

    /// Version + raw fast path: live counter after a write, cold (None)
    /// after a reopen, time ETag from the pinned view instead.
    /// get_json carries the same version the pre-check would see.
    #[tokio::test]
    async fn version_and_raw_json() {
        use hakobackend_core::Database as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_ver_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.to_string_lossy().into_owned();
        let db = HakoDb::open(&p).unwrap();
        let doc = hakobackend_core::Doc {
            id: "v1".into(),
            data: [("n".to_string(), serde_json::json!(1))].into_iter().collect(),
        };
        db.set("t", "v1", doc, false).await.unwrap();
        let v1 = db.doc_version("t", "v1").await.unwrap();
        assert!(v1.is_some(), "counter version after write");
        assert!(db.doc_version("t", "nope").await.unwrap().is_none());
        drop(db);
        // Reopen: hakodb 0.25.6 keeps a version available across reopen
        // (the 0.21 memory-only map returned None) — the exact value is
        // time-derived and may differ; the contract only needs monotonic
        // + stable within a session (equality ⇒ unchanged).
        let db2 = HakoDb::open(&p).unwrap();
        let reopened = db2.doc_version("t", "v1").await.unwrap();
        assert!(reopened.is_some(), "version available after reopen on 0.25.6");
        assert_eq!(db2.doc_version("t", "v1").await.unwrap(), reopened);
        let raw = db2.get_json("t", "v1").await.unwrap().unwrap();
        let v2 = raw.version;
        assert!(v2.is_some(), "time ETag post-fetch");
        // Framed fast-path body parses to exactly what the owned
        // get + serde path would emit (key order differs, JSON equal).
        let body = hakobackend_core::frame_doc_json("v1", &raw.json_inner);
        let framed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let owned = db2.get("t", "v1").await.unwrap().unwrap();
        let classic: serde_json::Value = serde_json::to_value(&owned).unwrap();
        assert_eq!(framed, classic);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Soft-delete admin surface (issue #63): record → restore roundtrip,
    /// consumed record, cancel rule (409), force leaves no trace, missing
    /// record = 404, sweep leaves fresh records alone.
    #[tokio::test]
    async fn soft_delete_restore_surface() {
        let dir =
            std::env::temp_dir().join(format!("hakobackend_hako_softdel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = HakoDb::open(dir.to_string_lossy().as_ref()).unwrap();
        let doc = |name: &str| Doc {
            id: String::new(),
            data: std::collections::HashMap::from([("name".to_string(), serde_json::json!(name))]),
        };
        db.set("users", "u1", doc("Alice"), false).await.unwrap();

        // Soft delete: record present, doc gone.
        assert!(db.delete("users", "u1").await.unwrap().is_some());
        let avail = db.restore_available(Some("users")).await.unwrap();
        assert_eq!(avail.len(), 1);
        assert_eq!((avail[0].col.as_str(), avail[0].id.as_str()), ("users", "u1"));
        assert!(avail[0].bytes > 0);
        assert!(db.get("users", "u1").await.unwrap().is_none());

        // Restore: doc back (fresh version), record consumed.
        db.restore("users", "u1").await.unwrap();
        assert_eq!(
            db.get("users", "u1").await.unwrap().unwrap().data["name"],
            serde_json::json!("Alice")
        );
        assert!(db.restore_available(Some("users")).await.unwrap().is_empty());

        // Cancel rule: soft-delete then re-put — the record exists but the
        // tombstone moved, so restore refuses (409) and keeps the record.
        db.delete("users", "u1").await.unwrap();
        db.set("users", "u1", doc("Alice2"), false).await.unwrap();
        let e = db.restore("users", "u1").await.unwrap_err();
        assert_eq!(e.status_code(), 409);
        assert_eq!(db.restore_available(Some("users")).await.unwrap().len(), 1);

        // Force: no record, no trace (the stale one above goes too).
        assert!(db.delete_force("users", "u1").await.unwrap().is_some());
        assert!(db.get("users", "u1").await.unwrap().is_none());
        assert!(db.restore_available(Some("users")).await.unwrap().is_empty());

        // Missing record → 404. A fresh record isn't due → sweep purges 0.
        db.set("users", "u2", doc("Bob"), false).await.unwrap();
        db.delete("users", "u2").await.unwrap();
        let e = db.restore("users", "ghost").await.unwrap_err();
        assert_eq!(e.status_code(), 404);
        assert_eq!(db.sweep_now().await.unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
