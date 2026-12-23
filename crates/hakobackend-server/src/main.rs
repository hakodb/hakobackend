//! hakobackend-server: universal HTTP gateway (Axum).
//! Wire protocol compatible with rethink-firestore/backend so legacy SDKs keep working.
//!
//! Plug-and-play database: driver selected in `hakobackend.toml` (`database.driver`).
//! Swap/plug-unplug DB = edit config + `POST /api/admin/reload` (no rebuild).
//! Add a new driver = a `hakobackend-db-*` crate impl'ing `hakobackend_core::Database` + 1 arm in `open_driver`.
//!
//! Endpoint flexibility: automatic wildcard (zero-config) + `policy.toml` that
//! **hot-reloads** (mtime checked on each request; file edits take effect immediately, no restart).

// One `json!` in config.rs covers the whole resolved config (~64 keys);
// the default 128 recursion budget is not enough for that many entries.
#![recursion_limit = "256"]

mod coalesce;
mod config;
mod bench;
mod realtime;
mod tokcache;
mod loginguard;
mod audit;
mod alias;
mod files;
mod enrich;
mod embed;
mod dbconf;

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response, sse},
    routing::{any, get, post},
};
use axum::extract::{ConnectInfo, Request, ws};
// Unix-listener plumbing only (no tokio UDS on Windows; the flag
// fail-closes there instead).
#[cfg(unix)]
use axum::extract::connect_info::Connected;
#[cfg(unix)]
use axum::serve::{IncomingStream, Listener};
use clap::Parser;
use config::{Args, DEFAULT_CONFIG_TEMPLATE, resolve, validate, validate_local_modes};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;
use hakobackend_auth_core::{AuthChain, AuthSpec, CustomAuth, open_chain};
use hakobackend_auth_github::GithubOAuth;
use hakobackend_auth_local::{ACCESS_COOKIE, DpopMode, DpopRequest, LocalAuth, REFRESH_COOKIE};
use hakobackend_core::{AggOp, AuthContext, AuthProvider, Change, ChangeKind, Database, Doc, Method, PathKind, QueryOptions, parse_collection_path};
use hakobackend_db_hako::HakoDb;
use hakobackend_db_hakocluster::ClusterDb;
use hakobackend_db_postgres::PgDb;
use hakobackend_db_sqlite::SqliteDb;
use hakobackend_db_mysql::MysqlDb;
use hakobackend_policy::{Identity, PolicyFile};
use hakobackend_ratelimit::{Limiter, Quota};
use sha2::{Digest, Sha256};
use tower_http::compression::predicate::Predicate;

// Profiling showed allocator churn (malloc/free/memmove) as the top
// user-space cost: jemalloc replaces the system allocator process-wide
// (one line, no API change) on Unix. MSVC builds keep the system
// allocator (jemalloc upstream is untested there).
#[cfg(not(windows))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
struct AppState {
    /// DB router: collection -> driver. Today 1 driver for all collections;
    /// this map is what enables per-collection overrides (`routes` in hakobackend.toml, phase 3).
    db: Arc<tokio::sync::RwLock<Arc<dyn Database>>>,
    /// Named database handles (issue #13): `default` mirrors `db`.
    /// Reload swaps the whole map; Hot snapshots it per SNAP_TTL.
    dbs: Arc<tokio::sync::RwLock<Arc<std::collections::HashMap<String, Arc<dyn Database>>>>>,
    policy: Arc<PolicyHot>,
    /// Verifier chain (empty = dev mode without auth; resolve always None).
    auth: Arc<tokio::sync::RwLock<Arc<AuthChain>>>,
    /// Concrete local provider for /api/auth/* endpoints (None when `local` is unused).
    local: Arc<tokio::sync::RwLock<Option<Arc<LocalAuth>>>>,
    /// Server-side embedder client (#130): rebuilt on reload like auth.
    embed: Arc<tokio::sync::RwLock<Option<embed::EmbedClient>>>,
    /// GitHub OAuth flow (None without client id). Endpoints return 400 when disabled.
    github: Arc<tokio::sync::RwLock<Option<Arc<GithubOAuth>>>>,
    /// Two-layer flood protection (hot-reload via /api/admin/reload).
    limits: Arc<LimitLayers>,
    /// TLS enabled (https scheme for DPoP htu + HSTS).
    tls: bool,
    /// Admin UIDs allowed to call /api/admin/* (single-user backend: UIDs,
    /// not roles — see tenant-removal notes). Arc: AppState clones per
    /// accepted connection (2.9% of bench profile); the list itself never
    /// changes at runtime, so don't copy it per connection.
    admin_uids: Arc<Vec<String>>,
    /// CLI flags for reload (file re-read, flags still win). Arc for the
    /// same per-connection clone reason as admin_uids.
    cli: Arc<Args>,
    /// PATCH coalescer (active only with --coalesce-writes).
    coalescer: Arc<coalesce::Coalescer>,
    /// Whether the coalescer accepts merges (snapshot of the flag at boot).
    coalesce_on: bool,
    /// Loopback service keys (hot-reload via /api/admin/reload for rotation).
    service: Arc<tokio::sync::RwLock<Arc<ServiceAuth>>>,
    /// Resolved-token cache (verify once, reuse to exp/idle; flushed on
    /// reload, revoked on logout; DPoP still enforced per request).
    tokcache: Arc<tokcache::TokenCache>,
    /// Server-side claim enrichment (issue #68): allowlisted user-doc
    /// fields ride verified contexts; short TTL, flushed on reload.
    enrich: Arc<enrich::EnrichCache>,
    /// Hot snapshot of the five per-request Arcs (see hot()).
    hot_cache: Arc<HotCache>,
    /// CORS strict allowlist (empty = legacy echo-any). Boot-time.
    cors_allowed: Arc<Vec<String>>,
    /// Session cookie flags (boot-time, fail-closed validation).
    cookies: Arc<CookieConf>,
    /// Max body bytes (boot-time). Scalars ride AppState by value —
    /// AppState clones per connection, Arcs only for heap data.
    body_limit: u64,
    hsts_max_age: u64,
    /// Gzip floor in bytes (tower takes u16; larger clamps — past 64 KB
    /// compression is off in practice anyway).
    compress_min_bytes: u16,
    ws_max_msg: usize,
    ws_max_subs: usize,
    /// CSRF Origin-vs-Host gate on (boot-time, config).
    csrf_check: bool,
    /// Per-account login lockout (brute-force backstop behind the IP
    /// limiter; rotating IPs don't help against this).
    login_guard: Arc<loginguard::LoginGuard>,
    /// Self-service registration open (closed = admin-created users only).
    local_register: bool,
    /// Maintenance mode: data-plane writes 503 (migrations/backups).
    /// Reads, health and session flows stay up. Atomic: reload swaps it.
    read_only: Arc<std::sync::atomic::AtomicBool>,
    /// HQL kill-switch (#211): false = POST /api/hql answers 404 for every
    /// caller regardless of policy. Atomic: reload swaps it.
    hql_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Batch/transaction op cap (larger payloads 400). Atomic: reload swaps it.
    max_batch_ops: Arc<std::sync::atomic::AtomicU64>,
    /// Readiness verdict cache (see ready()): LB probes poll constantly
    /// and the check walks storage; 1s TTL bounds failover delay.
    ready_cache: Arc<std::sync::Mutex<Option<(std::time::Instant, bool)>>>,
    /// Managed-file config (issue #11). Arc: heap data, not per-connection
    /// copies. Boot-time like body_limit (reload ignores it).
    files: Arc<files::FileConf>,
    /// Realtime guards (snapshot/event/poll/conn caps). RwLock: reload
    /// swaps it; already-running pollers keep their spawn-time interval.
    rt_caps: Arc<std::sync::RwLock<realtime::RtCaps>>,
    /// Firebase-style issuance: also return tokens in the JSON body.
    local_token_response: bool,
    /// Set session cookies (false = pure-token mode, no Set-Cookie).
    local_cookies: bool,
    /// Path alias table (compiled at boot/reload; empty = off).
    /// Interior mutability (no lock in the hot path): the table is an
    /// Arc-swap like the hot snapshot's contents, not a RwLock — readers
    /// clone the Arc (~20 ns), reload swaps it.
    aliases: Arc<std::sync::RwLock<Arc<alias::AliasTable>>>,
    /// Effective config the running state was built from (issue #34).
    /// `/api/admin/reload` diffs the newly resolved config against it to
    /// report which changed keys did not apply (secrets included, never
    /// served: the response only names keys).
    last_config: Arc<std::sync::Mutex<serde_json::Value>>,
    /// Bare route table (no layers) for alias redispatch (issue #5).
    /// Router::layer wraps endpoints post-match, so a rewrite middleware
    /// can never affect routing; the alias *route* therefore rewrites the
    /// URI and re-enters here. Gates already ran on the outer pass (once);
    /// handlers self-gate on the rewritten target. First install wins
    /// (rebuilds produce the identical table).
    bare: Arc<std::sync::OnceLock<Router>>,
}

/// Session cookie flags (config-file driven, boot-time). Defaults mirror
/// the old hardcoded `Secure; HttpOnly; SameSite=Strict; Path=/`.
#[derive(Debug, Clone)]
struct CookieConf {
    secure: bool,
    samesite: String,
    path: String,
    domain: Option<String>,
}

impl CookieConf {
    fn build(cfg: &config::UbConfig) -> Self {
        // Fail closed at boot (typos in security flags must never silently
        // weaken to a default).
        let samesite = cfg.cookie_samesite.clone();
        if !["Strict", "Lax", "None"].contains(&samesite.as_str()) {
            panic!("[ub] cookie_samesite must be Strict|Lax|None, got `{samesite}`");
        }
        if samesite == "None" && !cfg.cookie_secure {
            panic!("[ub] cookie_samesite=None requires cookie_secure=true (browsers reject None without Secure)");
        }
        Self {
            secure: cfg.cookie_secure,
            samesite,
            path: cfg.cookie_path.clone(),
            domain: cfg.cookie_domain.clone(),
        }
    }

    fn pair(&self, name: &str, value: &str, age: u64) -> String {
        let mut v = format!("{name}={value}; Path={}; Max-Age={age}; HttpOnly", self.path);
        if let Some(d) = &self.domain {
            v.push_str(&format!("; Domain={d}"));
        }
        if self.secure {
            v.push_str("; Secure");
        }
        v.push_str(&format!("; SameSite={}", self.samesite));
        v
    }
}

/// Loopback service-key state: sha256 hashes (keys never compared raw) +
/// scope slots copied from config. Empty hashes = feature off.
#[derive(Clone, Default)]
struct ServiceAuth {
    /// The global key set: the config file's `[service]` keys, or the
    /// default database's `__backend/service` doc (the doc wins over the
    /// file, #68/#229).
    hashes: Vec<[u8; 32]>,
    /// The scopes the global key set carries.
    scopes: Vec<String>,
    /// The per-database key sets (#229 slice 2), keyed by database name.
    /// A request consults the global set + the TARGET database's own set
    /// (the target db decides which sets are consulted).
    per_db: std::collections::HashMap<String, ServiceSet>,
}

/// One service-key set: the key hashes + the scope slots they carry.
#[derive(Clone, Debug, Default)]
struct ServiceSet {
    hashes: Vec<[u8; 32]>,
    scopes: Vec<String>,
}

/// Unix-domain socket marker: inserted as ConnectInfo by the uds listener
/// (axum has no SocketAddr there). Local by construction. Unix-only
/// (tokio:net::unix is cfg(unix); Windows has no AF_UNIX there).
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct UnixPeer;

#[cfg(unix)]
impl Connected<IncomingStream<'_, UdsListener>> for UnixPeer {
    fn connect_info(_: IncomingStream<'_, UdsListener>) -> Self {
        Self
    }
}

/// Unix listener newtype: axum's own `Listener for UnixListener` is
/// cfg(unix)-gated, which would fork the flag per OS. This delegates
/// straight through, so --sock behaves identically on Windows (where
/// AF_UNIX exists since 1809; only the chmod step stays cfg(unix)).
#[cfg(unix)]
struct UdsListener(tokio::net::UnixListener);

#[cfg(unix)]
impl Listener for UdsListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.0.accept().await {
                Ok(tup) => return tup,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset => {}
                    _ => {
                        eprintln!("[ub] uds accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                },
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// h2c glue: hyper speaks `Request<Incoming>`, the Router wants
/// `Request<axum Body>`. One map step (plus the ConnectInfo insert the
/// axum path gets from into_make_service_with_connect_info).
#[derive(Clone)]
struct H2Svc {
    inner: Router,
    peer: std::net::SocketAddr,
}

impl hyper::service::Service<Request<hyper::body::Incoming>> for H2Svc {
    type Response = axum::response::Response;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn call(&self, req: Request<hyper::body::Incoming>) -> Self::Future {
        let inner = self.inner.clone();
        let peer = self.peer;
        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(ConnectInfo(peer));
            let req = Request::from_parts(parts, axum::body::Body::new(body));
            tower::ServiceExt::oneshot(inner, req).await
        })
    }
}

/// Plain-TCP HTTP/2 (h2c, prior knowledge): accept loop + one h2
/// connection task per socket, drained on shutdown like the other
/// listeners. Same Router (same middleware, policy, auth) — only the
/// framing changes, so responses are byte-identical to h1.
async fn serve_h2c(
    listener: tokio::net::TcpListener,
    app: Router,
) -> Result<(), String> {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_signal() => break,
            res = listener.accept() => {
                let (stream, peer) = res.map_err(|e| format!("[ub] h2c accept: {e}"))?;
                let svc = H2Svc { inner: app.clone(), peer };
                conns.spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        }
    }
    while conns.join_next().await.is_some() {}
    Ok(())
}

/// Shared shutdown trigger (Ctrl+C / SIGTERM): one instance per server
/// so the TCP and unix listeners drain on the same signal independently.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler installs");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    eprintln!("[ub] shutdown: draining connections");
}

impl ServiceAuth {
    fn build(keys: &[String], allow: &[String]) -> Arc<Self> {
        Self::build_with_db(keys, allow, &[])
    }

    /// The global key set + the per-database sets (#229 slice 2).
    fn build_with_db(
        keys: &[String],
        allow: &[String],
        per_db: &[(String, ServiceSet)],
    ) -> Arc<Self> {
        Arc::new(Self {
            hashes: keys.iter().map(|k| hash_key(k)).collect(),
            scopes: allow.to_vec(),
            per_db: per_db
                .iter()
                .map(|(db, set)| (db.clone(), set.clone()))
                .collect(),
        })
    }

    /// The feature is off when no set carries a key (fail-closed: no key
    /// matches, every service caller stays anonymous).
    fn is_off(&self) -> bool {
        self.hashes.is_empty() && self.per_db.values().all(|s| s.hashes.is_empty())
    }
}

fn hash_key(k: &str) -> [u8; 32] {
    Sha256::digest(k.trim().as_bytes()).into()
}

/// Constant-time match (XOR fold — no early exit, no length oracle beyond
/// the fixed 32-byte digest). High-entropy keys make this belt-and-braces.
fn svc_key_match(hashes: &[[u8; 32]], token: &str) -> bool {
    let cand = hash_key(token);
    let mut hit = false;
    for h in hashes {
        let mut diff = 0u8;
        for (a, b) in h.iter().zip(cand.iter()) {
            diff |= a ^ b;
        }
        hit |= diff == 0;
    }
    hit
}

/// Loopback = socket peer (ConnectInfo), NEVER Host/X-Forwarded-For.
/// Behind nginx on the same host the peer is 127.0.0.1; a remote key
/// thief still fails this check.
fn loopback_peer(req: &Request) -> bool {
    // Unix-socket arrivals carry the marker instead of a TCP peer —
    // local by construction (stronger than loopback: filesystem, not IP).
    #[cfg(unix)]
    if req.extensions().get::<ConnectInfo<UnixPeer>>().is_some() {
        return true;
    }
    req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .is_some_and(|ConnectInfo(peer)| peer.ip().is_loopback())
}

/// Service identity for the policy arm (uid prefix + config-copied scope).
fn svc_context(scopes: &[String]) -> AuthContext {
    AuthContext {
        uid: "svc:loopback".into(),
        extra: [(hakobackend_core::SVC_SCOPE.into(), serde_json::json!(scopes))]
            .into_iter()
            .collect(),
    }
}

/// A **per-database** service key's identity (#229 slice 2): the uid names
/// the database, so the key can never pass the admin allowlist
/// (`admin_uids` stays file-only) and it never reaches a global-scope
/// admin route. The scope bound still applies (the scopes are db-pinned).
///
/// The global scope keeps the plain `svc:loopback` uid (unchanged): the
/// deployment's own key set stays the admin-capable one.
fn svc_db_context(db: &str, scopes: &[String]) -> AuthContext {
    AuthContext {
        uid: format!("svc:loopback@{db}"),
        extra: [(hakobackend_core::SVC_SCOPE.into(), serde_json::json!(scopes))]
            .into_iter()
            .collect(),
    }
}

impl AppState {
    /// Global policy (single-user backend: one policy file, no overlays).
    /// Cold path only now (snapshot refresh + tests) — hot paths use hot().
    pub async fn policy(&self) -> Arc<PolicyFile> {
        self.policy.get().await
    }

    /// Hot snapshot: policy + db + auth + service + local Arcs, refreshed
    /// at most once per SNAP_TTL. Replaces the per-request mtime stat +
    /// 3-5 contended tokio locks (~8µs, the old authz stage) with one
    /// uncontended mutex + Arc clones (~200 ns). File edits land within
    /// SNAP_TTL; /api/admin/reload invalidates immediately.
    pub async fn hot(&self) -> Hot {
        self.hot_cache.get(self).await
    }
}

/// One snapshot fetch: all hot Arcs, cloned out together.
#[derive(Clone)]
struct Hot {
    policy: Arc<PolicyFile>,
    db: Arc<dyn Database>,
    /// Named databases (issue #13): `default` is `db` (same Arc);
    /// extras from `[databases]`. Snapshot with the rest so reload
    /// swaps the whole map atomically.
    dbs: Arc<std::collections::HashMap<String, Arc<dyn Database>>>,
    auth: Arc<AuthChain>,
    service: Arc<ServiceAuth>,
    local: Option<Arc<LocalAuth>>,
    embed: Option<embed::EmbedClient>,
}

impl Hot {
    /// Handle lookup (issue #13): unknown = 404; non-default on a
    /// single-db deployment = 400 (teaches single-namespace instead
    /// of a confusing 404).
    fn db_for(&self, db: &str) -> Result<Arc<dyn Database>, Response> {
        if let Some(h) = self.dbs.get(db) {
            return Ok(h.clone());
        }
        if self.dbs.len() <= 1 {
            return Err(err(StatusCode::BAD_REQUEST, "single-database deployment (default only)"));
        }
        Err(err(StatusCode::NOT_FOUND, "unknown database"))
    }
}

/// `?db=` resolution (issue #13): absent = default; illegal = 400.
/// Uniform channel on every route, all verbs — bodies never carry db.
fn resolve_db_name(q: &HashMap<String, String>) -> Result<String, Response> {
    let db = q.get("db").map(|s| s.as_str()).unwrap_or("default");
    if !hakobackend_core::valid_db_name(db) {
        return Err(err(StatusCode::BAD_REQUEST, "invalid db name"));
    }
    Ok(db.to_string())
}

/// The database a request TARGETS (#229 slice 2): the `?db=` parameter, or
/// — for an alias request — the database the matched alias PINS (the
/// alias wins over the request's own `db=`, the same rule the dispatch
/// applies).
///
/// The service-key lookup consults the target db's key set, so it must see
/// the same database the handler will: an alias-pinned request must not
/// consult the default db's set.
fn request_target_db(s: &AppState, req: &Request) -> String {
    let q = req.uri().query();
    let path = req.uri().path();
    if !path.starts_with("/api/alias/") {
        return alias::request_db(q);
    }
    let sub = path.strip_prefix("/api/alias").unwrap_or(path);
    let table = s.aliases.read().unwrap().clone();
    let req_db = alias::request_db(q);
    let Some((_, target_q)) = table.rewrite(sub, &req_db) else {
        return req_db;
    };
    let merged = alias::merge_query(&target_q, q);
    alias::request_db(Some(&merged))
}

/// Policy namespace: default stays bare (existing policy files keep
/// working); named DBs dot-prefix. Dots are illegal in collection
/// segments (charset gate), so no subcollection collision. Driver
/// calls ALWAYS use the bare collection — dotted is policy-only.
fn dotted(db: &str, collection: &str) -> String {
    if db == "default" {
        collection.to_string()
    } else {
        format!("{db}.{collection}")
    }
}

/// Refresh cadence for the hot snapshot. Policy/file edits apply within
/// this window on hot paths (reload is still immediate via invalidate).
const SNAP_TTL: std::time::Duration = std::time::Duration::from_secs(1);

struct HotSnap {
    at: Option<std::time::Instant>,
    hot: Hot,
}

/// std RwLock, NOT tokio Mutex: the fast path takes a SHARED read guard
/// (readers proceed in parallel, ~20 ns, no executor involvement). A tokio
/// Mutex serializes all 20k+ acq/s through one exclusive queue and convoys
/// past 800µs under load (measured 0.2.24). Refresh takes the write guard
/// briefly with no await inside; the fresh fetch happens outside any guard
/// (double-checked publish below), so the 1/sec writer never stalls readers
/// past a microsecond.
struct HotCache {
    inner: std::sync::RwLock<HotSnap>,
}

impl HotCache {
    fn new(hot: Hot) -> Self {
        Self {
            inner: std::sync::RwLock::new(HotSnap { at: Some(std::time::Instant::now()), hot }),
        }
    }

    async fn get(&self, s: &AppState) -> Hot {
        {
            let g = self.inner.read().unwrap();
            if g.at.is_some_and(|t| t.elapsed() < SNAP_TTL) {
                return g.hot.clone();
            }
        }
        // Stale: fetch with no guard held (awaits), then publish only if
        // still stale (a concurrent refresh may have beaten us).
        let hot = Hot {
            policy: s.policy.get().await,
            db: s.db.read().await.clone(),
            dbs: s.dbs.read().await.clone(),
            auth: s.auth.read().await.clone(),
            service: s.service.read().await.clone(),
            local: s.local.read().await.clone(),
            embed: s.embed.read().await.clone(),
        };
        let mut g = self.inner.write().unwrap();
        if g.at.is_some_and(|t| t.elapsed() < SNAP_TTL) {
            return g.hot.clone();
        }
        g.at = Some(std::time::Instant::now());
        g.hot = hot.clone();
        hot
    }

    async fn invalidate(&self) {
        self.inner.write().unwrap().at = None;
    }
}

/// Two token buckets: loose global + strict auth. Cheap clone (Arc inside).
#[derive(Clone)]
struct LimitLayers {
    global: Arc<Limiter>,
    auth: Arc<Limiter>,
    trust_proxy: bool,
}

/// Sections that only the **global** policy source may declare (#219).
/// A per-db source carries `[collections.*]`, `[defaults]` and — since
/// #220 — `[hql]`; anything else belongs to the global source and is
/// refused loudly there instead of being dropped in silence.
const GLOBAL_ONLY_SECTIONS: &[&str] = &["identity", "performance", "db_defaults", "db_hql"];

/// The global policy source (#223): the default db's `__backend/policy`
/// doc (parsed by the caller) or the global policy file (parsed here, so
/// the mtime watch can re-read it).
#[derive(Clone)]
enum GlobalSource {
    /// The global policy file (`rules` in the config).
    File(String),
    /// The default db's `__backend/policy` doc (already parsed).
    Doc(PolicyFile),
}

/// One database's policy source (#223): its own `__backend/policy` doc
/// or its per-db policy file. The doc wins over the file (the lattice in
/// #229) — the overridden file is named in the log, never dropped in
/// silence (#219's lesson).
#[derive(Clone)]
enum PerDbSource {
    /// The db's per-db policy file (`[databases].<db>.policy_file`).
    File(String),
    /// The db's own `__backend/policy` doc (raw TOML).
    Doc(String),
}

/// The active policy sources (#223): the global source + one source per
/// database. Swapped as a whole at reload, so a merge never mixes
/// generations.
#[derive(Clone, Default)]
struct PolicySources {
    /// The global source; `None` = no global policy (the base is
    /// deny-defaults — only reachable when per-db sources exist).
    global: Option<GlobalSource>,
    /// The per-db sources, one per database that owns a policy.
    per_db: Vec<(String, PerDbSource)>,
}

impl PolicySources {
    /// No source at all = dev-open mode (the loud WARN path).
    fn is_empty(&self) -> bool {
        self.global.is_none() && self.per_db.is_empty()
    }

    /// The files that are actually in charge: a source overridden by a
    /// doc is not watched (it has no effect) and is named in the log.
    fn watched_files(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(GlobalSource::File(p)) = &self.global {
            out.push(p.clone());
        }
        for (_, src) in &self.per_db {
            if let PerDbSource::File(p) = src {
                out.push(p.clone());
            }
        }
        out
    }
}

/// Self-reloading policy when the file changes (checks mtime each request — 1 stat call).
struct PolicyHot {
    /// The active sources (the policy files + the in-database policy
    /// docs). `None` = dev-open mode (no policy source at all). Swapped
    /// as a whole at reload: a reader never sees half a generation.
    sources: std::sync::RwLock<Option<PolicySources>>,
    /// The merged policy + the mtimes of the watched files.
    cached: tokio::sync::RwLock<(Vec<(String, Option<SystemTime>)>, Arc<PolicyFile>)>,
}

impl PolicyHot {
    fn new(path: Option<String>) -> Self {
        Self::with_files(path, Vec::new())
    }

    /// Boot constructor (#172): global file + per-db files merged.
    /// Any configured file failing to load refuses boot fail-closed
    /// (the dev-open WARN path only applies when NO file is configured).
    fn with_files(global: Option<String>, per_db: Vec<(String, String)>) -> Self {
        let mut sources = PolicySources::default();
        if let Some(p) = global {
            sources.global = Some(GlobalSource::File(p));
        }
        for (db, p) in per_db {
            sources.per_db.push((db, PerDbSource::File(p)));
        }
        Self::from_sources(sources)
    }

    /// Boot constructor (#223): the file sources + the in-database policy
    /// docs. Any source failing to load refuses boot fail-closed (the
    /// dev-open WARN path only applies when NO source is configured).
    fn from_sources(sources: PolicySources) -> Self {
        if sources.is_empty() {
            // ponytail: no policy source = open dev mode + loud WARN.
            // No token = anonymous; policy rules decide (fail-closed
            // when a policy source exists).
            eprintln!("[ub] WARN: without policy file — all endpoints OPEN (dev mode). Set `policy_file` in hakobackend.toml for production.");
            return Self::open_dev();
        }
        let file = Self::merge_sources(&sources).unwrap_or_else(|e| {
            panic!("[ub] FATAL: policy source(s) failed to load: {e}; refusing to boot fail-open (fix the source or remove it for explicit dev-open mode)")
        });
        let m = Self::mtimes(&sources.watched_files());
        Self {
            sources: std::sync::RwLock::new(Some(sources)),
            cached: tokio::sync::RwLock::new((m, Arc::new(file))),
        }
    }

    /// Merge the active sources into one PolicyFile (#172/#219/#220/#223):
    /// the global policy is the base, each per-db source lands in that
    /// db's dotted namespace (its `[defaults]` under `db_defaults`, its
    /// `[hql]` under `db_hql`). With per-db sources but no global source
    /// the base is deny-defaults — never the dev-open public policy.
    ///
    /// A per-db source may carry only the per-db sections
    /// (`[collections.*]`, `[defaults]`, `[hql]` — #220). A global-only
    /// section in a per-db source refuses the merge loudly (#219):
    /// dropping it in silence would lose the operator's intent (and,
    /// for a permission, fail open).
    fn merge_sources(sources: &PolicySources) -> Result<PolicyFile, String> {
        let mut base = match &sources.global {
            None => PolicyFile::default(),
            Some(GlobalSource::File(p)) => PolicyFile::load(p)?,
            Some(GlobalSource::Doc(f)) => f.clone(),
        };
        for (db, src) in &sources.per_db {
            let (f, sections, label) = match src {
                PerDbSource::File(p) => {
                    let (f, sections) = PolicyFile::load_with_sections(p)?;
                    (f, sections, format!("policy file {p}"))
                }
                PerDbSource::Doc(t) => {
                    let sections = PolicyFile::present_sections(t)
                        .map_err(|e| format!("__backend/policy@{db}: {e}"))?;
                    let f = PolicyFile::load_str(t)
                        .map_err(|e| format!("__backend/policy@{db}: {e}"))?;
                    (f, sections, format!("__backend/policy@{db}"))
                }
            };
            for s in GLOBAL_ONLY_SECTIONS {
                if sections.iter().any(|x| x == s) {
                    return Err(format!(
                        "{label}: [{s}] is global-only — move it to the global policy (per-db sources carry [collections.*], [defaults] and [hql] only)"
                    ));
                }
            }
            // Collisions refuse to load (#170 wave-3 L1): a per-db source
            // silently overriding a global constraint (or vice versa)
            // would widen access at a security boundary. Boot fails
            // closed; hot-reload keeps the old policy.
            if base.db_defaults.insert(db.clone(), f.defaults.clone()).is_some() {
                return Err(format!("policy collision: db_defaults for `{db}` defined twice"));
            }
            for (name, pol) in f.collections {
                let key = format!("{db}.{name}");
                if base.collections.insert(key.clone(), pol).is_some() {
                    return Err(format!(
                        "policy collision: {key} defined in both the global and the per-db ({db}) policy source"
                    ));
                }
            }
            // Per-db HQL permission (#220): the db's own source may carry
            // `[hql] execute = ...`; the global `[hql]` stays the floor
            // for every db. One slot per db: the global policy's
            // `[db_hql."<db>"]` plus the per-db source's `[hql]` is a
            // collision and refuses to load (loudly, never a silent
            // override).
            if let Some(h) = &f.hql {
                if base.db_hql.insert(db.clone(), h.clone()).is_some() {
                    return Err(format!(
                        "policy collision: [hql] for `{db}` defined in both the global ([db_hql.\"{db}\"]) and the per-db ({db}) policy source"
                    ));
                }
            }
        }
        Ok(base)
    }

    /// Merge the file-only sources (the #172 shape): the global file +
    /// the per-db files. The file-only entry point for tests and for
    /// the file-based boot path.
    fn load_merged(specs: &[(Option<String>, String)]) -> Result<PolicyFile, String> {
        let mut sources = PolicySources::default();
        for (prefix, path) in specs {
            match prefix {
                None => sources.global = Some(GlobalSource::File(path.clone())),
                Some(db) => sources.per_db.push((db.clone(), PerDbSource::File(path.clone()))),
            }
        }
        Self::merge_sources(&sources)
    }

    fn mtimes(paths: &[String]) -> Vec<(String, Option<SystemTime>)> {
        paths.iter().map(|p| (p.clone(), mtime(p))).collect()
    }

    /// Dev-open mode (no source at all).
    fn open_dev() -> Self {
        Self {
            sources: std::sync::RwLock::new(None),
            cached: tokio::sync::RwLock::new((Vec::new(), Arc::new(PolicyFile::open()))),
        }
    }

    /// DB-sourced policy (`__backend/policy`): no file watch, reload-driven.
    fn from_policy(file: PolicyFile) -> Self {
        let sources = PolicySources {
            global: Some(GlobalSource::Doc(file)),
            per_db: Vec::new(),
        };
        Self::from_sources(sources)
    }

    /// Adopt a new source set at reload: swap the sources first, then
    /// the cached policy — a reader that catches the window re-merges the
    /// NEW sources instead of reverting to the old ones.
    ///
    /// No source at all = dev-open mode (the loud WARN path, the same
    /// discipline as boot without a policy source).
    async fn adopt(&self, sources: PolicySources, file: PolicyFile) {
        if sources.is_empty() {
            eprintln!("[ub] WARN: no policy source configured — all endpoints OPEN (dev mode)");
            *self.sources.write().unwrap() = None;
            *self.cached.write().await = (Vec::new(), Arc::new(PolicyFile::open()));
            return;
        }
        let m = Self::mtimes(&sources.watched_files());
        *self.sources.write().unwrap() = Some(sources);
        *self.cached.write().await = (m, Arc::new(file));
    }

    async fn get(&self) -> Arc<PolicyFile> {
        let Some(sources) = self.sources.read().unwrap().clone() else {
            return self.cached.read().await.1.clone();
        };
        let current = Self::mtimes(&sources.watched_files());
        // Reload only when some file's mtime changes (edits land immediately).
        if self.cached.read().await.0 != current {
            let mut w = self.cached.write().await;
            if w.0 != current {
                match Self::merge_sources(&sources) {
                    Ok(f) => {
                        for (path, _) in &current {
                            eprintln!("[ub] policy reload: {path}");
                            audit::policy_reload(path, true);
                        }
                        *w = (current, Arc::new(f));
                    }
                    Err(e) => {
                        eprintln!("[ub] policy reload FAILED ({e}); keeping old policy");
                        for (path, _) in &current {
                            audit::policy_reload(path, false);
                        }
                    }
                }
            }
            return w.1.clone();
        }
        self.cached.read().await.1.clone()
    }

    /// `[identity]` snapshot for provider construction (reload-safe: policy
    /// hot-reloads independently, providers rebuilt on /api/admin/reload).
    fn identity_snapshot(&self) -> Identity {
        self.cached.try_read().map(|g| g.1.identity.clone()).unwrap_or_default()
    }
}

/// Build the active policy sources (#223): the global source + one
/// source per database.
///
/// - **Global scope**: the default db's `__backend/policy` doc when it is
///   present and valid, else the global policy file (#68: a DB section
///   that is present AND valid wins over the file; the file stays the
///   bootstrap source).
/// - **Per-db scope**: the database's own `__backend/policy` doc when it
///   is present, else its per-db policy file.
///
/// The overridden file is never dropped in silence (#219's lesson): the
/// log names it, and the file stays the bootstrap / rollback source
/// (delete the doc + reload → the file takes over again).
fn build_policy_sources(
    global_file: Option<String>,
    global_doc: Option<PolicyFile>,
    per_db_files: &[(String, String)],
    per_db_docs: &[(String, String)],
) -> PolicySources {
    let mut sources = PolicySources::default();
    match global_doc {
        Some(f) => {
            sources.global = Some(GlobalSource::Doc(f));
            if let Some(p) = &global_file {
                eprintln!("[ub] WARN: the global policy file {p} is ignored — the default database owns the policy through __backend/policy (the file stays the bootstrap / rollback source)");
            }
        }
        None => {
            sources.global = global_file.map(GlobalSource::File);
        }
    }
    // Every database that has a source: the docs first, then the files.
    let mut names: Vec<String> = per_db_docs.iter().map(|(d, _)| d.clone()).collect();
    for (d, _) in per_db_files {
        if !names.contains(d) {
            names.push(d.clone());
        }
    }
    names.sort();
    for n in names {
        let doc = per_db_docs
            .iter()
            .find(|(d, _)| *d == n)
            .map(|(_, t)| t.clone());
        let file = per_db_files
            .iter()
            .find(|(d, _)| *d == n)
            .map(|(_, p)| p.clone());
        match (doc, file) {
            (Some(t), Some(p)) => {
                eprintln!("[ub] WARN: the per-db policy file {p} is ignored — the database `{n}` owns its policy through __backend/policy (the file stays the bootstrap / rollback source)");
                println!("[ub] policy source: __backend/policy@{n} (per-db policy DB-owned)");
                sources.per_db.push((n, PerDbSource::Doc(t)));
            }
            (Some(t), None) => {
                println!("[ub] policy source: __backend/policy@{n} (per-db policy DB-owned)");
                sources.per_db.push((n, PerDbSource::Doc(t)));
            }
            (None, Some(p)) => {
                println!("[ub] policy source: {p} (per-db policy file)");
                sources.per_db.push((n, PerDbSource::File(p)));
            }
            (None, None) => {}
        }
    }
    sources
}

/// The `aliases` + `service` sources of the configuration lattice (#229
/// slice 2): the global scope's source (the doc, else the file) + every
/// per-database scope's doc.
#[derive(Debug)]
struct ConfigSections {
    /// The merged alias table (every scope, compiled together).
    aliases: Vec<alias::Alias>,
    /// The global service key set + its scopes.
    service_keys: Vec<String>,
    service_allow: Vec<String>,
    /// The per-database service key sets.
    per_db_service: Vec<(String, ServiceSet)>,
}

/// Build the `aliases` + `service` sources of the lattice (#229 slice 2).
///
/// - **Global scope**: the default db's `__backend/<section>` doc when it
///   carries something, else the config file's value (#68: the doc wins
///   over the file; the file stays the bootstrap / rollback source).
/// - **Per-db scope**: the database's own `__backend/<section>` doc (there
///   is no file counterpart).
///
/// The alias scopes are compiled as **one** table (the duplicate guard sees
/// every scope, not just one) and the per-db scopes are matched **before**
/// the global one — the more specific scope wins. The service key sets are
/// merged: a key in two scopes is a collision and refuses the load (one
/// secret, two scope bindings).
fn build_config_sections(
    global: &dbconf::DbConfig,
    file_aliases: &[alias::Alias],
    file_service_keys: &[String],
    file_service_allow: &[String],
    per_db: &[(String, dbconf::PerDbSections)],
) -> Result<ConfigSections, String> {
    // --- aliases: one table, every scope ---
    let global_decls: Vec<crate::config::AliasDecl> = if !global.aliases.is_empty() {
        global.aliases.clone()
    } else {
        alias::decls_of(file_aliases)
    };
    let mut decls: Vec<crate::config::AliasDecl> = Vec::new();
    for (db, sections) in per_db {
        let Some(aliases) = &sections.aliases else { continue };
        dbconf::validate_per_db_aliases(aliases, db)?;
        for d in aliases {
            let mut d = d.clone();
            // The per-db scope's alias belongs to THAT database: the
            // declaration may name it, but never another one (checked
            // above). Absent = the owning database.
            d.db = Some(db.clone());
            decls.push(d);
        }
    }
    // The global scope last: the more specific scope wins the match.
    decls.extend(global_decls);
    let aliases = dbconf::compile_aliases(&decls)?;

    // --- service: the global key set + the per-db key sets ---
    let mut service_keys = file_service_keys.to_vec();
    let mut service_allow = file_service_allow.to_vec();
    if !global.service_keys.is_empty() {
        service_keys = global.service_keys.clone();
    }
    if !global.service_allow.is_empty() {
        service_allow = global.service_allow.clone();
    }
    // The key -> scope map: a key in two scopes is a collision (the same
    // secret with two scope bindings is never resolvable).
    let mut owner: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for k in &service_keys {
        owner.insert(k.trim().to_string(), "the global scope".to_string());
    }
    let mut per_db_service: Vec<(String, ServiceSet)> = Vec::new();
    for (db, sections) in per_db {
        let Some(svc) = &sections.service else { continue };
        dbconf::validate_per_db_service(svc, db)?;
        let keys = svc.keys.clone().unwrap_or_default();
        let allow = svc.allow.clone().unwrap_or_default();
        let label = format!("the `{db}` scope");
        for k in &keys {
            let k = k.trim().to_string();
            if let Some(prev) = owner.get(&k) {
                if prev != &label {
                    return Err(format!(
                        "service key collision: the key is in {prev} and in {label} (one secret, two scope bindings)"
                    ));
                }
                continue;
            }
            owner.insert(k, label.clone());
        }
        per_db_service.push((
            db.clone(),
            ServiceSet {
                hashes: keys.iter().map(|k| hash_key(k)).collect(),
                scopes: allow,
            },
        ));
    }
    Ok(ConfigSections {
        aliases,
        service_keys,
        service_allow,
        per_db_service,
    })
}

/// Name the `aliases` + `service` sources in charge (the lattice of #229):
/// a source the database overrides is named **loudly**, never dropped in
/// silence (#219's lesson). The file stays the bootstrap / rollback source
/// (delete the doc + reload → the file takes over again).
fn log_config_sources(global: &dbconf::DbConfig, per_db: &[(String, dbconf::PerDbSections)]) {
    if !global.aliases.is_empty() {
        println!("[ub] aliases source: __backend/aliases (global aliases DB-owned)");
        eprintln!("[ub] WARN: the config file's [[aliases]] is ignored — the default database owns the global aliases through __backend/aliases (the file stays the bootstrap / rollback source)");
    }
    if !global.service_keys.is_empty() {
        println!("[ub] service source: __backend/service (global service keys DB-owned)");
        eprintln!("[ub] WARN: the config file's [service] keys are ignored — the default database owns the global service keys through __backend/service (the file stays the bootstrap / rollback source)");
    }
    if !global.service_allow.is_empty() {
        eprintln!("[ub] WARN: the config file's [service] scopes are ignored — the default database owns the global service scopes through __backend/service (the file stays the bootstrap / rollback source)");
    }
    for (db, sections) in per_db {
        if sections.aliases.is_some() {
            println!("[ub] aliases source: __backend/aliases@{db} (per-db aliases DB-owned)");
        }
        if sections.service.is_some() {
            println!("[ub] service source: __backend/service@{db} (per-db service keys DB-owned)");
        }
    }
}

/// The service-key context for a token, if it matches a consulted set
/// (#229 slice 2): the **global** set + the **target database's** own set.
/// A key in another database's set is not consulted at all — the target
/// database decides which sets are consulted.
///
/// The global set mints the plain `svc:loopback` uid (unchanged); a
/// per-database set mints the db-scoped uid (never an admin credential).
fn svc_context_for(svc: &ServiceAuth, token: &str, db: &str) -> Option<AuthContext> {
    if svc_key_match(&svc.hashes, token) {
        return Some(svc_context(&svc.scopes));
    }
    let set = svc.per_db.get(db)?;
    if svc_key_match(&set.hashes, token) {
        return Some(svc_db_context(db, &set.scopes));
    }
    None
}

/// The per-db policy files from the resolved config (#172): one entry
/// per `[databases]` entry carrying a `policy_file`.
fn per_db_policy_files(cfg: &crate::config::UbConfig) -> Vec<(String, String)> {
    let mut names: Vec<&String> = cfg.databases.keys().collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|n| {
            cfg.databases[n]
                .policy_file()
                .map(|p| (n.clone(), p.to_string()))
        })
        .collect()
}

fn mtime(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The only place that knows the driver list. New driver = 1 new arm.
/// Unimplemented drivers return a clear message, not a panic.
///
/// `tailer` (cluster N+1 bridge) applies to the DEFAULT database only —
/// callers pass None for `[databases]` extras. One bridge per box.
async fn open_driver(
    driver: &str,
    path: &str,
    sync_serve: Option<String>,
    sync_peer: Vec<String>,
    ttl_sweep_secs: u64,
    tailer: Option<crate::config::ClusterTailer>,
    engine: Option<&hakobackend_db_hako::EngineKnobs>,
    cluster: Option<&hakobackend_db_hakocluster::ClusterKnobs>,
) -> Result<Arc<dyn Database>, String> {
    use hakobackend_core::ttl::TtlDb;
    // Every driver is wrapped once: TTL expiry filters uniformly, and the
    // sweeper below owns the wrapped handle (reload swaps it too).
    let db: Arc<dyn Database> = match driver {
        "hako" => {
            // ponytail: socket_sync lives ONLY in the hako arm (sync is
            // per hako driver — the hakocluster driver meshes itself).
            let hako = HakoDb::open_with(path, engine).map_err(|e| e.to_string())?;
            hako
                .enable_socket_sync(sync_serve, sync_peer)
                .await
                .map_err(|e| e.to_string())?;
            Arc::new(TtlDb::new(hako)) as Arc<dyn Database>
        }
        "hakocluster" => {
            // #33/#32: [engine] knobs reach members via
            // ClusterConfig.member_config; [cluster] knobs shape the
            // mesh itself (both threaded through open_with_full).
            // In-process cluster: comma-separated Hako dirs, mesh + fan-out
            // inside one backend process. Sync flags are refused here —
            // peering is the cluster's own business (its default sock dir),
            // not per-socket knobs on top.
            if sync_serve.is_some() || !sync_peer.is_empty() {
                return Err("sync_serve/sync_peer are hako-driver only; the hakocluster driver meshes itself".into());
            }
            // N+1 tailer (default database only — extras never bridge).
            // hakocluster re-validates (unix-only, exclusive lanes).
            let (mesh, cloud) = match tailer {
                None => (None, None),
                Some(crate::config::ClusterTailer::Mesh { name, room_key, port }) => (
                    Some(hakocluster::TailerMesh { name, room_key, port }),
                    None,
                ),
                Some(crate::config::ClusterTailer::Cloud {
                    mode,
                    client_id,
                    auth_token,
                    room_name,
                    room_key,
                    server_url,
                    bind_addr,
                }) => (
                    None,
                    Some(hakocluster::TailerCloud {
                        client_id,
                        auth_token,
                        mode: match mode.as_str() {
                            "server" => hakocluster::TailerCloudMode::Server {
                                room_name,
                                room_key,
                                bind_addr,
                            },
                            _ => hakocluster::TailerCloudMode::Client {
                                room_name,
                                room_key,
                                server_url,
                            },
                        },
                    }),
                ),
            };
            let cluster = hakobackend_db_hakocluster::ClusterDb::open_with_full(path, mesh, cloud, cluster, engine)
                .map_err(|e| e.to_string())?;
            Arc::new(TtlDb::new(cluster)) as Arc<dyn Database>
        }
        "postgres" | "sqlite" | "mysql" => {
            if sync_serve.is_some() || !sync_peer.is_empty() {
                return Err("sync_serve/sync_peer need driver `hako`".into());
            }
            match driver {
                "postgres" => PgDb::open(path).await.map(|db| Arc::new(TtlDb::new(db)) as Arc<dyn Database>).map_err(|e| e.to_string())?,
                "sqlite" => SqliteDb::open(path).await.map(|db| Arc::new(TtlDb::new(db)) as Arc<dyn Database>).map_err(|e| e.to_string())?,
                "mysql" => MysqlDb::open(path).await.map(|db| Arc::new(TtlDb::new(db)) as Arc<dyn Database>).map_err(|e| e.to_string())?,
                _ => unreachable!("outer match guards driver names"),
            }
        }
        other => {
            return Err(format!(
                "driver `{other}` not available yet. Available choices: {}.",
                crate::config::KNOWN_DRIVERS.join(", ")
            ))
        }
    };
    // One sweeper per open (reloads are rare; the old task idles on the
    // swapped-out handle and exits with the process). 0 = off (docs
    // without __ttl_at are immortal anyway).
    if ttl_sweep_secs > 0 {
        hakobackend_core::ttl::spawn_sweeper(
            db.clone(),
            std::time::Duration::from_secs(ttl_sweep_secs),
            100,
        );
    }
    Ok(db)
}

/// Open `default` (`data`) + every `[databases]` entry (issue #13/#164)
/// through the SAME driver. Each open spawns its own TTL sweeper
/// (inside open_driver) — expiry stays per-database, never shared.
/// The cluster tailer (if configured) attaches to `default` only.
/// Sync peering is single-database topology (#164): extras never
/// receive sync flags (boot validation refuses the combination).
async fn open_dbs(
    driver: &str,
    data: &str,
    extra: &std::collections::HashMap<String, crate::config::DbEntry>,
    sync_serve: Option<String>,
    sync_peer: Vec<String>,
    ttl_sweep_secs: u64,
    tailer: Option<crate::config::ClusterTailer>,
    engine: Option<&hakobackend_db_hako::EngineKnobs>,
    cluster: Option<&hakobackend_db_hakocluster::ClusterKnobs>,
) -> Result<std::collections::HashMap<String, Arc<dyn Database>>, String> {
    crate::config::validate_databases(extra, sync_serve.is_some() || !sync_peer.is_empty())?;
    let mut m = std::collections::HashMap::new();
    m.insert(
        "default".to_string(),
        open_driver(driver, data, sync_serve.clone(), sync_peer.clone(), ttl_sweep_secs, tailer, engine, cluster).await?,
    );
    let mut names: Vec<&String> = extra.keys().collect();
    names.sort();
    for n in names {
        m.insert(
            n.clone(),
            open_driver(driver, extra[n].data(), None, Vec::new(), ttl_sweep_secs, None, engine, cluster)
                .await
                .map_err(|e| format!("database `{n}`: {e}"))?,
        );
    }
    Ok(m)
}

/// Full HTTP surface: routes + every layer, exactly as served.
/// Extracted from main() (pure code motion) so tests can oneshot the
/// production stack byte-for-byte.
fn build_router(state: AppState, allowed_hosts: Vec<String>, compress_cfg: bool) -> Router {
    // Layered flood protection (before any expensive work):
    // /health open (LB probes), /api/auth/* strict, rest loose global.
    let global = LimitScope { limiter: state.limits.global.clone(), trust_proxy: state.limits.trust_proxy };
    let strict = LimitScope { limiter: state.limits.auth.clone(), trust_proxy: state.limits.trust_proxy };
    // Bare route table (no layers): alias redispatch lands here. Gates
    // already ran on the outer pass; handlers self-gate on the target.
    let api_routes = Router::new()
        .route("/api/collections", get(list_collections).post(create_collection))
        .route(
            "/api/collections/{*path}",
            get(get_or_list).post(create).put(put).patch(patch).delete(remove),
        )
        .route("/api/indexes", post(index_create).get(index_list).delete(index_drop))
        .route("/api/schema/{*path}", axum::routing::put(schema_set).get(schema_get).delete(schema_clear))
        .route("/api/schemas", get(schema_list))
        .route("/api/batch", post(batch))
        .route("/api/transaction", post(transaction))
        // Archive moves + lazy residency (issue #21): static paths win
        // over /api/collections/{*path}, so alias targets reaching the
        // bare table hit these exactly like direct calls.
        .route("/api/relocate", post(relocate))
        .route("/api/collections/load", post(collection_load))
        .route("/api/collections/unload", post(collection_unload))
        .route("/api/collections/unloaded", get(unloaded_list))
        // Managed files (issue #11): bytes on disk, metadata docs in the
        // addressed collection. In the bare table too, so /api/alias/*
        // targets reach them exactly like direct calls.
        .route("/api/files/{*path}", post(files::upload).get(files::download).delete(files::remove))
        .route("/api/collectionGroup/{name}", get(collection_group))
        .route("/api/aggregate/{*path}", post(aggregate))
        .route("/api/join/{*path}", post(join_handler))
        .route("/api/patch-where/{*path}", post(patch_where_handler))
        .route("/api/delete-where/{*path}", post(delete_where_handler))
        // Vector KNN (issue: uniform contract, native-or-exact serving).
        // Static paths (like relocate/load/unload) so alias targets reach
        // them exactly like direct calls.
        .route("/api/vector-index", post(vector_index_create).get(vector_index_status))
        .route("/api/vector-search/{*path}", post(vector_search))
        .route("/api/vector-search-batch/{*path}", post(vector_search_batch))
        .route("/api/explain/{*path}", post(explain_handler))
        .route("/api/hql", post(hql_handler))
        // Hybrid retrieval (#193): FTS + KNN fused with RRF; native-only.
        .route("/api/hybrid-search/{*path}", post(hybrid_search))
        // Server-side text embedding (#130): embed-srv-backed variants.
        .route("/api/vector-search-text/{*path}", post(vector_search_text))
        .route("/api/hybrid-search-text/{*path}", post(hybrid_search_text))
        // Graph BFS (issue #53): same static-path rule as vector.
        .route("/api/traverse-index", post(traverse_index_create))
        .route("/api/traverse-search/{*path}", post(traverse_search))
        .route("/api/simple-paths/{*path}", post(simple_paths))
        .route("/api/graph-analysis/{*path}", post(graph_analysis))
        .route("/api/edge-index", post(edge_index_create))
        // GraphRAG primitives (#196/#198): native-only, read-side.
        .route("/api/graph-pagerank/{*path}", post(graph_pagerank))
        .route("/api/subgraph/{*path}", post(subgraph))
        .route("/api/admin/reload", post(reload))
        .route("/api/admin/backend/{section}", get(admin_backend_get).put(admin_backend_put).delete(admin_backend_delete))
        .route("/api/admin/config", get(admin_config))
        .route("/api/admin/policy/eval", post(admin_policy_eval))
        .route("/api/admin/restore-available", get(restore_available_list))
        .route("/api/admin/restore", post(restore_doc))
        .route("/api/admin/delete-queue", get(delete_queue_list))
        .route("/api/admin/sweep", post(sweep_now_run))
        .route("/api/admin/engine/stats", get(admin_engine_stats))
        .route("/api/admin/cluster/info", get(admin_cluster_info))
        .route("/api/admin/cluster/health", get(admin_cluster_health))
        .route("/api/admin/cluster/promote", post(admin_cluster_promote))
        .route("/api/admin/audit", get(admin_audit_read))
        .route("/api/admin/users/{id}/attrs", axum::routing::patch(admin_user_attrs))
        .route("/api/admin/engine/effective-config", get(admin_effective_config))
        .route("/api/admin/engine/indexes-ready", get(admin_indexes_ready))
        .route("/api/admin/collection-stats", get(admin_collection_stats))
        .route("/api/admin/collection/drop", post(admin_collection_drop))
        .route("/api/admin/collection/rename", post(admin_collection_rename))
        .route("/api/admin/collection/reset", post(admin_collection_reset))
        .route("/api/admin/backup", post(admin_backup))
        .route("/api/admin/compact", post(admin_compact))
        .route("/api/admin/vacuum", post(admin_vacuum))
        .route("/api/admin/flush", post(admin_flush))
        .route("/ws", get(ws_handler))
        .route("/api/stream/{*path}", get(sse_handler));
    let api = api_routes
        .clone()
        // Path aliases (issue #5): owner-declared rewrites. The handler
        // rewrites the URI and re-enters routing via the bare table, so
        // downstream (auth/policy/limits) sees the TARGET exactly like a
        // direct call. any(): targets span every REST method; realtime
        // lanes are refused at load (see compile).
        .route("/api/alias/{*path}", any(alias_dispatch))
        .layer(middleware::from_fn_with_state(global, limit_mw));
    let auth_routes_only = Router::new()
        .route("/api/auth/register", post(auth_register))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/refresh", post(auth_refresh))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/link", post(auth_link))
        .route("/api/auth/unlink", post(auth_unlink))
        .route("/api/auth/links", get(auth_links_list))
        .route("/api/auth/verify-email/request", post(auth_verify_request))
        .route("/api/auth/verify-email/confirm", post(auth_verify_confirm))
        .route("/api/auth/password-reset/request", post(auth_reset_request))
        .route("/api/auth/password-reset/confirm", post(auth_reset_confirm))
        .route("/api/auth/github/login", get(github_login))
        .route("/api/auth/github/callback", get(github_callback));
    let auth_routes = auth_routes_only
        .clone()
        .layer(middleware::from_fn_with_state(strict.clone(), limit_mw));

    // ponytail: health/ready merge AFTER auth_mw — both are open by
    // policy and neither reads the auth context (health is static JSON,
    // ready takes State only). Skips hint parsing, cookie/token reads,
    // DPoP checks and 2-3 String allocs per probe. wstats stays under
    // auth (operational surface, unchanged behavior).
    let open = Router::new()
        .route("/api/health", get(health))
        .route("/api/ready", get(ready));
    // Bare table install (once per state): alias redispatch re-enters
    // routing here, past the already-run gates, straight at the handlers.
    let bare = Router::new()
        .route("/api/__wstats", get(wstats_dump))
        .merge(api_routes)
        .merge(auth_routes_only)
        .merge(open.clone())
        .with_state(state.clone());
    // First install wins; rebuilds (tests) produce the identical table.
    let _ = state.bare.set(bare);
    // ponytail: host gate wraps api + auth only (health/ready in `open`
    // stay ungated). host_mw is outermost (added last): off-domain
    // traffic dies before CORS/limit/auth do any work. Legit preflights
    // pass the gate, then cors_mw attaches headers / short-circuits 204.
    let hosts = Arc::new(allowed_hosts);
    let gated = Router::new()
        .merge(api)
        .merge(auth_routes)
        .layer(middleware::from_fn_with_state(state.cors_allowed.clone(), cors_mw))
        .layer(middleware::from_fn_with_state(hosts, host_mw));
    // Gzip is OFF by default (`compress`, flag/config): this is a realtime
    // backend (latency + CPU first) and compression cost 6.5x throughput
    // on 8 KB docs (measured 20.5k identity vs 3.2k gzip). Bandwidth is
    // the edge proxy's job when one fronts this. Opt-in only.
    let compress = compress_cfg;
    if compress {
        eprintln!("[ub] compress on: gzip responses above 1 KB");
    }
    // Gzip is OFF by default (`compress`, flag/config): this is a realtime
    // backend (latency + CPU first) and compression cost 6.5x throughput
    // on 8 KB docs (measured 20.5k identity vs 3.2k gzip). Bandwidth is
    // the edge proxy's job when one fronts this. Opt-in only.
    let compress = compress_cfg;
    if compress {
        eprintln!(
            "[ub] compress on: gzip responses above {} bytes",
            state.compress_min_bytes
        );
    }
    let body_limit = state.body_limit;
    maybe_compress(
        Router::new()
            .route("/api/__wstats", get(wstats_dump))
            .merge(gated)
            .layer(middleware::from_fn_with_state(state.clone(), auth_mw))
            .merge(open),
        compress,
        state.compress_min_bytes,
    )
    // Body cap (legacy 8 MB json-limit parity); larger payloads 413.
    .layer(axum::extract::DefaultBodyLimit::max(
        body_limit as usize,
    ))
    // Outermost: total-latency clock + sample flag (front_mw runs first).
    .layer(middleware::from_fn(front_mw))
    .with_state(state)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Worker count: HAKO_WORKERS wins, otherwise the tokio default
    // (logical CPUs — unchanged behavior). Deliberately no physical-core
    // detection: the measured optimum is box- and workload-specific
    // (external audit on 4C/8T: 6 beats both 4 and 8), so this only
    // exposes the knob and logs the effective choice at boot.
    let workers = std::env::var("HAKO_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(n) = workers {
        eprintln!("[ub] tokio workers: {n} (HAKO_WORKERS)");
        builder.worker_threads(n);
    }
    builder
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Args::parse();
    if cli.print_default_config {
        println!("{DEFAULT_CONFIG_TEMPLATE}");
        return Ok(());
    }
    let cfg = resolve(&cli);
    if cli.validate {
        return match validate(&cfg) {
            Ok(msg) => {
                println!("[ub] {msg}");
                Ok(())
            }
            Err(e) => Err(e.into()),
        };
    }
    // Fail closed before opening anything (useless/broken issuance shapes).
    validate_local_modes(&cfg).map_err(|e| format!("[ub] {e}"))?;
    let dbs_map = open_dbs(&cfg.driver, &cfg.data, &cfg.databases, cfg.sync_serve.clone(), cfg.sync_peer.clone(), cfg.ttl_sweep_secs, cfg.cluster_tailer.clone(), cfg.engine.as_ref(), cfg.cluster.as_ref()).await.expect("open database");
    let db: Arc<dyn Database> = dbs_map["default"].clone();
    println!("[ub] driver={} data={} config={} databases=[{}]", cfg.driver, cfg.data, if cfg.source.is_empty() { "(default+flag)" } else { &cfg.source }, {
        let mut n: Vec<&String> = dbs_map.keys().collect();
        n.sort();
        n.into_iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")
    });
    // Flags are read here: `cli` moves into AppState below.
    let wstats_flag = cli.wstats;
    let benchmark_flag = cli.benchmark;
    // Internal benchmark: fixed shapes against the ACTIVE driver+config,
    // auto-clean seeds, then exit (no serving, no auth/policy involved).
    if benchmark_flag || cfg.benchmark {
        return match bench::run(&db, bench::N).await {
            Ok(rows) => {
                bench::print_table(&cfg.driver, bench::N, &rows);
                Ok(())
            }
            Err(e) => Err(e.into()),
        };
    }
    // Env wins over flag/file for the public URL (consistent with other secrets);
    // filled from config only when env is empty. Once at startup/reload.
    if let Some(p) = &cfg.public_url {
        if std::env::var("UB_PUBLIC_URL").is_err() {
            std::env::set_var("UB_PUBLIC_URL", p);
        }
    }

    // __backend reserved collection (issue #68): DB sections win over the
    // file per section where present and valid; file stays bootstrap.
    let dbc = dbconf::load(&*db).await;
    let mut cfg = cfg;
    // A malformed GLOBAL section: named loudly, the file's value stays in
    // charge (the file is the bootstrap source). A malformed PER-DB
    // section refuses the boot below — skipping it would silently drop
    // that database's own configuration.
    for m in &dbc.malformed {
        eprintln!("[ub] WARN: {m}; using the file's value");
    }
    // The per-database scopes (#229 slice 2): every named database may
    // own its own `aliases` + `service` docs.
    let per_db_sections = dbconf::load_per_db_sections(&dbs_map)
        .await
        .unwrap_or_else(|e| panic!("[ub] FATAL: {e}; refusing to boot fail-open"));
    let sections = build_config_sections(
        &dbc,
        &cfg.aliases,
        &cfg.service_keys,
        &cfg.service_allow,
        &per_db_sections,
    )
    .unwrap_or_else(|e| panic!("[ub] FATAL: {e}; refusing to boot fail-open"));
    cfg.aliases = sections.aliases;
    cfg.service_keys = sections.service_keys;
    cfg.service_allow = sections.service_allow;
    log_config_sources(&dbc, &per_db_sections);

    // The global policy source (#223): the default db's `__backend/policy`
    // doc when it is present and valid, else the global policy file.
    let global_doc = match &dbc.policy_toml {
        Some(t) => match PolicyFile::load_str(t) {
            Ok(f) => {
                println!("[ub] policy source: __backend/policy (global policy DB-owned)");
                audit::policy_reload("__backend/policy", true);
                Some(f)
            }
            // Fail-closed boot: malformed DB policy = fall back to the file.
            Err(e) => {
                eprintln!("[ub] WARN: __backend/policy malformed ({e}); falling back to file policy");
                None
            }
        },
        None => None,
    };
    // Per-db policy docs (#223): every named database may own its own
    // `__backend/policy` doc. A malformed one refuses the boot loudly —
    // skipping it would silently widen that database to the global policy.
    let per_db_docs = dbconf::load_per_db_policies(&dbs_map)
        .await
        .unwrap_or_else(|e| panic!("[ub] FATAL: {e}; refusing to boot fail-open"));
    let policy = Arc::new(PolicyHot::from_sources(build_policy_sources(
        cfg.rules.clone(),
        global_doc,
        &per_db_policy_files(&cfg),
        &per_db_docs,
    )));
    bridge_local_env(&cfg);
    // Audit verbosity (unknown values warn + fall back to all — never
    // fail boot on a logging typo).
    match audit::parse_level(&cfg.audit_level) {
        Ok(level) => audit::set_level(level),
        Err(e) => eprintln!("[ub] WARN: {e}; using all"),
    }
    let (chain, local, github) = open_auth(cfg.auth.as_deref(), db.clone(), policy.identity_snapshot());
    auto_provision_all(&dbs_map, &policy.get().await, &cfg.indexes).await;

    let limits = Arc::new(LimitLayers {
        global: Arc::new(Limiter::new(Quota::per_minute(cfg.limit_global.0, cfg.limit_global.1))),
        auth: Arc::new(Limiter::new(Quota::per_minute(cfg.limit_auth.0, cfg.limit_auth.1))),
        trust_proxy: cfg.trust_proxy,
    });

    let tls = config::tls_pair(&cfg).map_err(|e| format!("[ub] {e}"))?.is_some();
    if tls {
        println!("[ub] TLS active (HSTS + https scheme)");
    }

    let db_handle: Arc<tokio::sync::RwLock<Arc<dyn Database>>> =
        Arc::new(tokio::sync::RwLock::new(db));
    let dbs_handle: Arc<tokio::sync::RwLock<Arc<std::collections::HashMap<String, Arc<dyn Database>>>>> =
        Arc::new(tokio::sync::RwLock::new(Arc::new(dbs_map)));
    let auth_handle = Arc::new(tokio::sync::RwLock::new(Arc::new(chain)));
    let local_handle: Arc<tokio::sync::RwLock<Option<Arc<LocalAuth>>>> =
        Arc::new(tokio::sync::RwLock::new(local));
    let service_handle = Arc::new(tokio::sync::RwLock::new(ServiceAuth::build_with_db(
        &cfg.service_keys,
        &cfg.service_allow,
        &sections.per_db_service,
    )));
    // Snapshot seeds from the same handles the state moves below.
    let embed_client = embed::build_embed(cfg.embed.as_ref())
        .await
        .unwrap_or_else(|e| panic!("[ub] embed: {e}"));
    let embed_handle = Arc::new(tokio::sync::RwLock::new(embed_client));
    let hot_cache = Arc::new(HotCache::new(Hot {
        policy: policy.get().await,
        db: db_handle.read().await.clone(),
        dbs: dbs_handle.read().await.clone(),
        auth: auth_handle.read().await.clone(),
        service: service_handle.read().await.clone(),
        local: local_handle.read().await.clone(),
        embed: embed_handle.read().await.clone(),
    }));
    let state = AppState {
        db: db_handle.clone(),
        dbs: dbs_handle.clone(),
        policy,
        auth: auth_handle,
        local: local_handle,
        embed: embed_handle,
        github: Arc::new(tokio::sync::RwLock::new(github)),
        limits: limits.clone(),
        tls,
        admin_uids: Arc::new(cfg.admin_uids.clone()),
        cli: Arc::new(cli),
        coalescer: Arc::new(coalesce::Coalescer::default()),
        coalesce_on: cfg.coalesce_writes,
        service: service_handle,
        tokcache: Arc::new(tokcache::TokenCache::new()),
        enrich: Arc::new(enrich::EnrichCache::new()),
        hot_cache,
        cors_allowed: Arc::new(cfg.cors_allowed_origins.clone()),
        cookies: Arc::new(CookieConf::build(&cfg)),
        body_limit: cfg.body_limit_mb.saturating_mul(1024 * 1024),
        hsts_max_age: cfg.hsts_max_age_secs,
        compress_min_bytes: cfg.compress_min_bytes.min(u16::MAX as u64) as u16,
        ws_max_msg: cfg.ws_max_msg_kb.saturating_mul(1024) as usize,
        ws_max_subs: cfg.ws_max_subs as usize,
        csrf_check: cfg.csrf_origin_check,
        login_guard: Arc::new(loginguard::LoginGuard::new(
            cfg.login_max_attempts,
            cfg.login_lockout_secs,
        )),
        local_register: cfg.local_register,
        read_only: Arc::new(std::sync::atomic::AtomicBool::new(cfg.read_only)),
        hql_enabled: Arc::new(std::sync::atomic::AtomicBool::new(cfg.hql_enabled)),
        max_batch_ops: Arc::new(std::sync::atomic::AtomicU64::new(cfg.max_batch_ops)),
        ready_cache: Arc::new(std::sync::Mutex::new(None)),
        files: Arc::new(files::FileConf::from_cfg(
            cfg.file_dir.clone(),
            cfg.file_max_mb,
            cfg.file_max_batch,
            cfg.file_mime_allow.clone(),
            cfg.file_sign_secret.clone(),
        )),
        rt_caps: Arc::new(std::sync::RwLock::new(realtime::RtCaps {
            snapshot_docs: cfg.realtime_snapshot_docs as usize,
            events_per_sec: cfg.realtime_events_per_sec,
            poll_secs: cfg.realtime_poll_secs,
            max_conn_docs: cfg.realtime_max_conn_docs as usize,
        })),
        local_token_response: cfg.local_token_response,
        local_cookies: cfg.local_cookies,
        aliases: Arc::new(std::sync::RwLock::new(Arc::new(alias::AliasTable::new(
            cfg.aliases.clone(),
        )))),
        last_config: Arc::new(std::sync::Mutex::new(config::config_snapshot(&cfg))),
        bare: Arc::new(std::sync::OnceLock::new()),
    };
    if cfg.coalesce_writes {
        state.coalescer.spawn_flusher(state.dbs.clone());
    }
    // Cluster health tick (#37): hakocluster's refresh_health is
    // explicit-call-only — without a driver the lag guard never ejects.
    // Tick every 30s over the hot snapshot (reload-safe), cluster
    // drivers only; the health route also drives it on demand.
    {
        let tick_state = state.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                iv.tick().await;
                let hot = tick_state.hot().await;
                for db in hot.dbs.values() {
                    if db.capabilities().driver == "hakocluster" {
                        let _ = db.cluster_refresh_health().await;
                    }
                }
            }
        });
    }
    // Managed files (issue #11): dir must exist before serving; the
    // sweeper follows reloads via the hot snapshot (no respawn needed).
    if let Some(dir) = &cfg.file_dir {
        std::fs::create_dir_all(dir).map_err(|e| format!("[ub] file_dir {dir} unwritable: {e}"))?;
        let sweep_secs = if cfg.ttl_sweep_secs > 0 { cfg.ttl_sweep_secs } else { 300 };
        files::spawn(state.clone(), std::time::Duration::from_secs(sweep_secs));
    }

    // main() continues: TLS/bind/serve below share this router.
    let hsts_max_age = state.hsts_max_age;
    // A handle for the shutdown's durability work (#234): the state moves
    // into the router below, but the exit still needs the database map and
    // the coalescer.
    let shutdown_state = state.clone();
    let mut app = build_router(state, cfg.allowed_hosts.clone(), cfg.compress);
    if tls && hsts_max_age > 0 {
        // HSTS only meaningful via TLS (no effect on plain http).
        let hsts = format!("max-age={hsts_max_age}; includeSubDomains");
        app = app.layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_str(&hsts)
                .unwrap_or_else(|_| header::HeaderValue::from_static("max-age=31536000; includeSubDomains")),
        ));
    }

    // Hostnames resolve here (IPs bind as-is): generic listen like any
    // other service — `host` accepts "0.0.0.0", "127.0.0.1",
    // "api.example.com", ...; DNS failure fails boot, loudly.
    // Multi-bind: comma-separated hosts (IPs or DNS names), one listener
    // per resolved address. Fail-closed before serving anything.
    let bind_ips = resolve_bind_ips(&cfg.host)
        .await
        .map_err(|e| format!("[ub] {e}"))?;
    let mut listeners = Vec::with_capacity(bind_ips.len());
    for ip in &bind_ips {
        // ponytail: SocketAddr::new, not string formatting — v6 needs
        // brackets ("[::1]:3999") and format! gets it wrong.
        let a = std::net::SocketAddr::new(*ip, cfg.port);
        // Pre-bind every address up front: a typo'd IP or occupied port
        // fails boot loudly instead of surfacing inside a spawned task.
        listeners.push(
            tokio::net::TcpListener::bind(a)
                .await
                .map_err(|e| format!("[ub] cannot bind {a}: {e}"))?,
        );
    }
    // Stage profiler: flag/config/env (any one wins), restart to toggle.
    if wstats_flag
        || cfg.wstats
        || std::env::var("UB_WSTATS").map(|v| v == "1").unwrap_or(false)
    {
        wstats::set_enabled(true);
        eprintln!("[ub] wstats on: GET /api/__wstats (1/16 sampling)");
    }
    // Optional unix-domain socket: same app, local-only, next to TCP.
    // Absent = TCP only (yesterday's behavior, byte for byte). Listener
    // shape is boot-time (hot-reload ignores it); the socket file from a
    // crash would bind AddrInUse, so clear it best-effort first.
    // Unix-only: tokio has no net::unix on Windows, so a Windows build
    // fails closed here instead of silently ignoring the flag.
    #[cfg(unix)]
    let uds_handle: Option<tokio::task::JoinHandle<()>> = if let Some(sock) = cfg.sock.clone() {
        let _ = std::fs::remove_file(&sock);
        let uds = tokio::net::UnixListener::bind(&sock)
            .map_err(|e| format!("[ub] cannot bind unix socket {sock}: {e}"))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o777))
                .map_err(|e| format!("[ub] cannot chmod unix socket {sock}: {e}"))?;
        }
        println!("[ub] listening (unix) on {sock}");
        let uds_svc = app.clone().into_make_service_with_connect_info::<UnixPeer>();
        Some(tokio::spawn(async move {
            if let Err(e) = axum::serve(UdsListener(uds), uds_svc)
                .with_graceful_shutdown(shutdown_signal())
                .await
            {
                eprintln!("[ub] unix socket serve error: {e}");
            }
        }))
    } else {
        None
    };
    #[cfg(not(unix))]
    let uds_handle: Option<tokio::task::JoinHandle<()>> = if cfg.sock.is_some() {
        return Err("[ub] sock listener is Unix-only (this Windows build ignores it — refusing to start half-configured)".into());
    } else {
        None
    };
    // Graceful drain on Ctrl+C / SIGTERM: in-flight requests finish, then
    // sockets close. Subscriptions abort with their tasks (client resubscribes).
    // SIGTERM matters: it is what systemd sends — without this arm the
    // process dies instantly and every buffered write dies with it (data
    // loss on every `systemctl restart`; see insiden-hako-wal-20260928).
    //
    // The drain is only half of it: the engine's write-behind buffer never
    // reaches the WAL on its own, and the engine's `Drop` does NOT persist
    // it (measured: the WAL stays empty after a graceful stop and the
    // document is gone after the next boot — issue #234). The exit is a
    // durability boundary: `shutdown_durability` flushes before the
    // process ends.
    let shutdown = async {
        shutdown_signal().await;
    };
    // ConnectInfo required so the rate-limit key = real peer IP.
    // (One boot-time clone: the h2c branch below needs the Router itself.)
    let svc = app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    // Plain-loopback companion handle (spawned in the TLS branch below,
    // joined with uds at the end).
    let mut plain_handle: Option<tokio::task::JoinHandle<()>> = None;
    if tls {
        if cfg.http2 {
            eprintln!("[ub] WARN: http2 flag ignored under TLS (ALPN already serves h2 there)");
        }
        // rustls 0.23 + two providers in the tree (aws-lc + ring) = ambiguous;
        // pin aws-lc explicitly once at startup (idempotent).
        let _ = rustls::crypto::CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider());
        let (cert, key) = config::tls_pair(&cfg).map_err(|e| format!("[ub] {e}"))?.unwrap();
        let rustls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .map_err(|e| format!("[ub] TLS failed to load: {e}"))?;
        for a in listeners
            .iter()
            .map(|l| l.local_addr().expect("bound listener has addr"))
        {
            println!("[ub] listening (TLS) on https://{a}");
        }
        // Plain-HTTP loopback companion (see plain_companion_for): same
        // app, loopback-only, same graceful drain. Spawned (not awaited)
        // so both listeners run together; joined with uds below.
        plain_handle =
            if let Some(paddr) = plain_companion_for(true, cfg.plain_loopback, &bind_ips, cfg.port) {
                let plistener = tokio::net::TcpListener::bind(paddr).await.map_err(|e| {
                    format!("[ub] cannot bind plain loopback {paddr}: {e}")
                })?;
                println!("[ub] listening (plain loopback) on http://{paddr}");
                let plain_svc =
                    app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
                Some(tokio::spawn(async move {
                    if let Err(e) = axum::serve(plistener, plain_svc)
                        .with_graceful_shutdown(shutdown_signal())
                        .await
                    {
                        eprintln!("[ub] plain loopback serve error: {e}");
                    }
                }))
            } else {
                None
            };
        let handle = axum_server::Handle::new();
        let drain = handle.clone();
        tokio::spawn(async move {
            shutdown.await;
            drain.graceful_shutdown(None);
        });
        // ponytail: spawn-all + join-all (no new deps). All listeners
        // share one shutdown handle; the first serve error returned after
        // join fails boot like the old single-listener `?` did.
        let mut tls_tasks = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let std_listener = listener
                .into_std()
                .map_err(|e| format!("[ub] listener into_std: {e}"))?;
            let h = handle.clone();
            let r = rustls.clone();
            let t = svc.clone();
            tls_tasks.push(tokio::spawn(async move {
                axum_server::from_tcp_rustls(std_listener, r)
                    .handle(h)
                    .serve(t)
                    .await
            }));
        }
        for t in tls_tasks {
            t.await
                .map_err(|e| format!("[ub] TLS listener panicked: {e}"))?
                .map_err(|e| format!("[ub] TLS serve error: {e}"))?;
        }
    } else {
        let http2 = cfg.http2;
        let mut plain_tasks = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let a = listener.local_addr().expect("bound listener has addr");
            if http2 {
                println!("[ub] listening (h2c) on http://{a}");
                let app_c = app.clone();
                plain_tasks.push(tokio::spawn(async move {
                    serve_h2c(listener, app_c).await.map_err(|e| e.to_string())
                }));
            } else {
                println!("[ub] listening on http://{a}");
                let svc_c = svc.clone();
                let shut = shutdown_signal();
                plain_tasks.push(tokio::spawn(async move {
                    axum::serve(listener, svc_c)
                        .with_graceful_shutdown(shut)
                        .await
                        .map_err(|e| e.to_string())
                }));
            }
        }
        // The exit is a durability boundary even when a listener dies
        // (#234): the process is about to end and systemd will restart
        // it, so what the engine still holds in memory must reach the
        // disk first. The error is reported after the flush.
        let mut serve_err: Option<String> = None;
        for t in plain_tasks {
            match t.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    serve_err = Some(format!("[ub] serve error: {e}"));
                    break;
                }
                Err(e) => {
                    serve_err = Some(format!("[ub] listener panicked: {e}"));
                    break;
                }
            }
        }
        if let Some(e) = serve_err {
            shutdown_durability(&shutdown_state).await;
            return Err(e.into());
        }
    }
    // Both listeners drain on the same signal; the unix task ends with its
    // own graceful drain, so await it instead of orphaning in-flight locals.
    if let Some(h) = uds_handle {
        let _ = h.await;
    }
    if let Some(h) = plain_handle {
        let _ = h.await;
    }
    // The exit is a durability boundary (#234): no new request can arrive
    // (the listeners drained), so this is the last chance to persist what
    // the engine still holds in memory.
    shutdown_durability(&shutdown_state).await;
    Ok(())
}

/// The exit boundary's durability work (#234): the engine's write-behind
/// buffer never reaches the WAL on its own, and the engine's `Drop` does
/// not persist it — a document written just before a graceful stop is gone
/// after the next boot (measured: the WAL stays 0 bytes across the stop).
///
/// Two steps, in order:
/// 1. the coalescer's pending PATCHes (in memory only) are drained into
///    the engine;
/// 2. every open database is flushed (WAL + segments).
///
/// Bounded: the flush must not eat the stop budget (systemd's default
/// `TimeoutStopSec` is 90 s). A stuck or failing flush is logged loudly —
/// the operator must know the last writes may be lost — and the exit
/// continues. A driver without flush support (SQL commits on its own) is
/// a no-op.
async fn shutdown_durability(s: &AppState) {
    let dbs = s.dbs.read().await.clone();
    let n = drain_coalescer(s, &dbs).await;
    if n > 0 {
        eprintln!("[ub] shutdown: drained {n} coalesced write(s) into the engine");
    }
    flush_databases(&dbs).await;
}

/// The outcome of one database's flush, as the lifecycle paths see it.
#[derive(Debug, PartialEq)]
enum FlushOutcome {
    /// The write-behind buffer reached the disk.
    Flushed,
    /// The driver has no write-behind buffer (SQL commits on its own):
    /// there is nothing to flush, and nothing to report.
    NotSupported,
    /// The flush failed: the last writes may be lost.
    Failed(String),
}

/// Classify one flush result.
///
/// The trait's default `engine_flush` answers `Unsupported` — that is a
/// driver without a write-behind buffer (the SQL drivers commit per
/// statement), **not** a failure. Reporting it as a failure would put
/// "the last writes may be lost" noise on every SQL deployment's
/// shutdown (#234's acceptance rule: no error, no warning noise).
fn classify_flush(result: Result<(), hakobackend_core::AppError>) -> FlushOutcome {
    match result {
        Ok(()) => FlushOutcome::Flushed,
        Err(hakobackend_core::AppError::Unsupported(_)) => FlushOutcome::NotSupported,
        Err(e) => FlushOutcome::Failed(e.to_string()),
    }
}

/// Flush every open database to disk (the WAL + the segments).
///
/// Bounded per database and in total: a flush that hangs must not keep the
/// process alive past the stop budget. Every outcome is logged — a silent
/// flush failure is indistinguishable from a clean exit, and the difference
/// is lost writes. A driver without a write-behind buffer is a no-op.
async fn flush_databases(dbs: &std::collections::HashMap<String, Arc<dyn Database>>) {
    /// Per-database budget: a single stuck database must not consume the
    /// whole stop budget.
    const PER_DB: std::time::Duration = std::time::Duration::from_secs(10);
    /// Total budget for the whole fleet of databases.
    const TOTAL: std::time::Duration = std::time::Duration::from_secs(30);
    let deadline = tokio::time::Instant::now() + TOTAL;
    for (name, db) in dbs.iter() {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            eprintln!(
                "[ub] shutdown: the flush budget is spent — database `{name}` was NOT flushed (the last writes may be lost)"
            );
            continue;
        }
        let budget = left.min(PER_DB);
        match tokio::time::timeout(budget, db.engine_flush()).await {
            Ok(result) => match classify_flush(result) {
                FlushOutcome::Flushed => eprintln!("[ub] shutdown: flushed `{name}`"),
                FlushOutcome::NotSupported => {
                    // No write-behind buffer (SQL commits on its own):
                    // nothing to flush, nothing to report.
                }
                FlushOutcome::Failed(e) => eprintln!(
                    "[ub] shutdown: the flush of `{name}` FAILED ({e}) — the last writes may be lost"
                ),
            },
            Err(_) => eprintln!(
                "[ub] shutdown: the flush of `{name}` timed out after {budget:?} — the last writes may be lost"
            ),
        }
    }
}

/// Drain the coalescer's pending PATCHes into the engine.
///
/// Shared by the reload and the shutdown: the pending writes live in memory
/// only, so both boundaries must drain them before the engine is flushed or
/// replaced. Keys are dotted (`db.collection`); an unknown prefix falls back
/// to the default database (the same rule as the live flusher).
async fn drain_coalescer(
    s: &AppState,
    dbs: &std::collections::HashMap<String, Arc<dyn Database>>,
) -> usize {
    s.coalescer
        .flush_all(|coll, id, body| {
            let dbs = dbs.clone();
            async move {
                let (dbname, stored) = match coll.split_once('.') {
                    Some((d, rest)) if dbs.contains_key(d) => (d.to_string(), rest.to_string()),
                    _ => ("default".to_string(), coll.clone()),
                };
                let dbh = match dbs.get(&dbname) {
                    Some(h) => h.clone(),
                    None => return Err(format!("drain: unknown database for {coll}")),
                };
                let out = dbh
                    .set(&stored, &id, Doc { id: id.clone(), data: body }, true)
                    .await;
                // Bus parity with the live flusher (full doc, below).
                if let Ok(doc) = dbh.get(&stored, &id).await {
                    if let Some(doc) = doc {
                        realtime::emit(
                            &coll,
                            Change {
                                collection: coll.clone(),
                                id: id.clone(),
                                kind: ChangeKind::Change,
                                old: None,
                                new: Some(doc),
                            },
                        );
                    }
                }
                out.map(|_| ()).map_err(|e| e.to_string())
            }
        })
        .await
}

/// Single rate-limit layer scope (limiter + proxy trust).
#[derive(Clone)]
struct LimitScope {
    limiter: Arc<Limiter>,
    trust_proxy: bool,
}

/// Key = peer IP, or first X-Forwarded-For when trust_proxy.
/// XFF trusted only behind a sanitizing proxy (spoofable when direct).
fn client_key(headers: &HeaderMap, peer: std::net::SocketAddr, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(first) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    peer.ip().to_string()
}

async fn limit_mw(
    State(s): State<LimitScope>,
    req: Request,
    next: Next,
) -> Response {
    let ws_t0 = std::time::Instant::now();
    // `0` rate = layer off: bypass before any key alloc, hash, or lock.
    // (A tiny-but-nonzero quota still enforces; off is explicit.)
    if s.limiter.is_off() {
        return next.run(req).await;
    }
    // Peer from extensions by hand (not the ConnectInfo extractor): unix
    // arrivals carry UnixPeer instead of a TCP peer, and the extractor
    // would 500-reject them. Unix = one shared local bucket (all of it is
    // loopback-equivalent by construction).
    let key = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ConnectInfo(p)| client_key(req.headers(), *p, s.trust_proxy))
        .unwrap_or_else(|| "unix".to_string());
    match s.limiter.check(&key) {
        Ok(()) => {
            if WSAMP.try_get().unwrap_or(false) {
                wstats::add(&wstats::F[2], ws_t0.elapsed().as_nanos() as u64);
            }
            next.run(req).await
        }
        Err(retry_secs) => {
            let mut h = HeaderMap::new();
            h.insert(header::RETRY_AFTER, retry_secs.to_string().parse().unwrap());
            (StatusCode::TOO_MANY_REQUESTS, h, "rate limit exceeded").into_response()
        }
    }
}

/// Ready-to-use auto-create (legacy autoCreateTablesFromRules pattern,
/// extended to indexes): collections from policy keys + `[[indexes]]` config.
/// Per-item failure = WARN, not fatal (manual endpoints stay available).
async fn auto_provision(db: &Arc<dyn Database>, collections: &[String], indexes: &[config::IndexDecl]) {
    for collection in collections {
        if let Err(e) = db.ensure_collection(collection).await {
            eprintln!("[ub] auto-create collection {collection} failed: {e}");
        }
    }
    for decl in indexes {
        let spec = match decl.validate() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ub] [[indexes]] skipped: {e}");
                continue;
            }
        };
        if let Err(e) = db.ensure_collection(&decl.collection).await {
            eprintln!("[ub] auto-create collection {} failed: {e}", decl.collection);
            continue;
        }
        match db.create_index(&decl.collection, &spec).await {
            Ok(info) => println!("[ub] index ready: {} → {}", decl.collection, info.name),
            Err(e) => eprintln!("[ub] index {} failed: {e}", decl.collection),
        }
    }
}

/// Split policy keys + index decls across databases (issue #13):
/// a `db.rest` first-dot prefix selects the db (dots are illegal in
/// collection segments, so the split is safe); bare names land on
/// default. Unknown-db prefixes WARN + skip (fail-closed: never
/// provision into a typo).
async fn auto_provision_all(
    dbs: &std::collections::HashMap<String, Arc<dyn Database>>,
    policy: &Arc<PolicyFile>,
    indexes: &[config::IndexDecl],
) {
    let split = |name: &str| match name.split_once('.') {
        Some((db, rest)) if dbs.contains_key(db) => (db.to_string(), rest.to_string()),
        Some((db, _)) => {
            eprintln!("[ub] WARN: unknown database `{db}` in `{name}` (skipped)");
            (String::new(), String::new())
        }
        None => ("default".to_string(), name.to_string()),
    };
    let mut cols: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for c in policy.collections.keys() {
        let (db, rest) = split(c);
        if db.is_empty() {
            continue;
        }
        cols.entry(db).or_default().push(rest);
    }
    // ponytail: index decls filtered per db inline (dbs × decls, boot
    // only) — no cloned vecs, no signature churn for one loop.
    let mut names: Vec<&String> = dbs.keys().collect();
    names.sort();
    for db in names {
        let handle = &dbs[db];
        let mine: Vec<String> = cols.get(db).cloned().unwrap_or_default();
        // Filter decls without cloning: temporary owned decls with the
        // prefix stripped (IndexDecl is small; boot/reload only).
        let mut scoped: Vec<config::IndexDecl> = Vec::new();
        for d in indexes {
            let (ddb, rest) = split(&d.collection);
            if ddb.is_empty() || ddb != *db {
                continue;
            }
            let mut one = d.clone();
            one.collection = rest;
            scoped.push(one);
        }
        auto_provision(handle, &mine, &scoped).await;
    }
}

/// Build the auth chain + local concrete provider. `local` needs a db handle + `[identity]`,
/// so it is built here (server), not in `open_builtin`. Fail fast on
/// invalid name/file/secret (fail-closed).
fn open_auth(
    value: Option<&str>,
    db: Arc<dyn Database>,
    identity: Identity,
) -> (AuthChain, Option<Arc<LocalAuth>>, Option<Arc<GithubOAuth>>) {
    open_auth_result(value, db, identity).unwrap_or_else(|e| panic!("[ub] auth: {e}"))
}

/// Config-file → env bridge for local-auth knobs (env wins when set;
/// same precedent as `UB_PUBLIC_URL`). Runs at boot AND reload so file
/// values apply without restart. Env set once wins forever after (even
/// if the file key is later removed) — documented, consistent.
fn bridge_local_env(cfg: &config::UbConfig) {
    let set = |k: &str, v: Option<String>| {
        if std::env::var(k).is_err() {
            if let Some(val) = v {
                std::env::set_var(k, val);
            }
        }
    };
    set("UB_LOCAL_PASSWORD_MIN", Some(cfg.local_password_min_length.to_string()));
    set("UB_LOCAL_ACCESS_TTL", Some(cfg.local_access_ttl_secs.to_string()));
    set("UB_LOCAL_REFRESH_TTL", Some(cfg.local_refresh_ttl_secs.to_string()));
    set("UB_LOCAL_ARGON2_M_KB", Some(cfg.local_argon2_m_kb.to_string()));
    set("UB_LOCAL_ARGON2_T_COST", Some(cfg.local_argon2_t_cost.to_string()));
    set("UB_LOCAL_ARGON2_P_COST", Some(cfg.local_argon2_p_cost.to_string()));
}

fn open_auth_result(
    value: Option<&str>,
    db: Arc<dyn Database>,
    identity: Identity,
) -> Result<(AuthChain, Option<Arc<LocalAuth>>, Option<Arc<GithubOAuth>>), String> {
    // Panic-free version for /api/admin/reload (error → 400, old config retained).
    let spec = AuthSpec::parse(value.unwrap_or("off"));
    let custom = match &spec {
        AuthSpec::File(path) => Some(CustomAuth::load(path)?),
        _ => None,
    };
    let names: &[String] = match &spec {
        AuthSpec::Off => &[],
        AuthSpec::Named(n) => n,
        AuthSpec::File(_) => &custom.as_ref().unwrap().providers,
    };
    let has_local_issuer = names.iter().any(|n| n == hakobackend_auth_local::NAME);
    // Issue #44: snapshot the warning input before `identity` moves below.
    let attrs_without_issuer: Vec<String> = if has_local_issuer { vec![] } else { identity.attrs.clone() };
    let local = has_local_issuer
        .then(|| LocalAuth::build(db.clone(), identity))
        .transpose()?;
    // Issue #44 (cont.): without the local issuer, allowlisted user-doc
    // attrs are NOT minted into tokens. External identities can still get
    // them via server-side enrichment (user doc keyed by namespaced uid,
    // pre-created by the operator) or via IdP custom claims — but with
    // neither in place, claim:/fields: rules on attrs silently deny.
    // Loud at boot AND reload (this fn serves both) instead of silent.
    if !attrs_without_issuer.is_empty() {
        eprintln!(
            "[ub] WARNING: [identity].attrs is set ({attrs_without_issuer:?}) but the auth chain has no local issuer — \
             attrs reach external identities only via pre-created user docs (enrichment) or IdP custom claims; \
             with neither, claim:/fields: rules on them will silently deny. Add the local provider, \
             pre-create user docs under namespaced uids, or mint roles as JWT custom claims."
        );
    }
    if let (Some(d), Some(l)) = (custom.as_ref().and_then(|c| c.dpop.as_deref()), &local) {
        // custom.toml `dpop` wins over env; typo = error (fail-closed).
        l.set_dpop_mode(hakobackend_auth_local::DpopMode::parse(d)?);
    }
    let chain = open_chain(
        &spec,
        custom.as_ref(),
        local.clone().map(|l| l as Arc<dyn AuthProvider>),
    )?;
    // OAuth independent of the chain: active when its env credentials are complete.
    let github = GithubOAuth::from_env(db)?;
    Ok((chain, local, github))
}

/// Pure DPoP decision (unit-tested): Off / non-local token = pass;
/// Require without proof = strip (anonymous → policy decides); proof present = must verify;
/// Accept without proof = bearer fallback.
#[derive(Debug, PartialEq, Eq)]
enum DpopAction {
    Keep,
    Strip,
    MustVerify,
}

fn dpop_action(mode: DpopMode, is_local_token: bool, has_proof: bool) -> DpopAction {
    match (mode, is_local_token, has_proof) {
        (DpopMode::Off, _, _) | (_, false, _) => DpopAction::Keep,
        (DpopMode::Require, true, false) => DpopAction::Strip,
        (_, true, true) => DpopAction::MustVerify,
        (DpopMode::Accept, true, false) => DpopAction::Keep,
    }
}

/// Resolve one token → AuthContext (used by middleware, WS, SSE).
/// The token cache sits in front: a hit skips the provider chain (crypto
/// + HTTPS) AND the Arc snapshots below. DPoP/CSRF enforcement stays
/// downstream, untouched by caching.
async fn resolve_token(s: &AppState, token: &str) -> Option<AuthContext> {
    let mut ctx = if let Some(hit) = s.tokcache.get(token) {
        hit
    } else {
        // One snapshot fetch serves policy + db + auth (a single mutex, not
        // three contended locks + a stat call).
        let hot = s.hot().await;
        let db_ref: &dyn Database = &*hot.db;
        let ctx = hot.auth.resolve(&hot.policy.identity, Some(db_ref), token).await;
        s.tokcache.put(token, ctx.clone());
        ctx
    };
    // Enrichment sits AFTER the token cache: the cached context is per-token,
    // the enriched fields are per-user (short TTL), so they must re-apply on
    // every request even on a cache hit (issue #68).
    if let Some(c) = ctx.as_mut() {
        let hot = s.hot().await;
        // Account linking (#169) sits with enrichment: per-user state
        // re-applied after the token cache on every request.
        apply_link_mapping(hot.db.as_ref(), c).await;
        enrich::apply(hot.db.as_ref(), &hot.policy.identity, c, &s.enrich).await;
    }
    ctx
}

/// DPoP enforcement shared by HTTP middleware, WS upgrade, and SSE open:
/// returns the context only when the token survives the mode check.
/// No token / DPoP failure = anonymous (policy rules decide, not this fn).
async fn enforce_dpop(
    s: &AppState,
    headers: &HeaderMap,
    method: &str,
    uri: &str,
    token: Option<String>,
    mut ctx: Option<AuthContext>,
) -> Option<AuthContext> {
    // Fast paths first (identical outcomes, no crypto): no token or no
    // local provider means nothing to enforce; DPoP Off keeps everything.
    let Some(tok) = token else { return ctx };
    let Some(local) = s.hot().await.local.clone() else { return ctx };
    if local.dpop_mode() == DpopMode::Off {
        return ctx;
    }
    let dpop_proof = headers.get("DPoP").and_then(|v| v.to_str().ok()).map(str::to_string);
    let is_local = ctx
        .as_ref()
        .and_then(|c| c.extra.get("provider"))
        .and_then(|v| v.as_str())
        == Some(hakobackend_auth_local::NAME);
    let ok = match dpop_action(local.dpop_mode(), is_local, dpop_proof.is_some()) {
        DpopAction::Keep => true,
        DpopAction::Strip => false,
        // The JWT decode (bound_jkt) runs ONLY here — the one arm that
        // needs the binding. Previously it ran on every authed request.
        DpopAction::MustVerify => {
            let binding = local.bound_jkt(&tok).ok().flatten();
            dpop_proof
                .as_deref()
                .is_some_and(|p| local.check_dpop(p, method, uri, &tok, binding.as_deref()).is_ok())
        }
    };
    if !ok {
        ctx = None;
    }
    ctx
}

/// Host allowlist gate (domain-designated backends): requests whose Host
/// is outside the list are refused with 421 before limiter/auth/policy.
/// Empty list = off (yesterday's default). Loopback (localhost, 127.0.0.1,
/// ::1) ALWAYS passes — infra-local traffic (probes, loopback svc, dev)
/// is never gated. Matching is case-insensitive and port-stripped,
/// zero-alloc on the hot path. Health/ready live on the ungated `open`
/// router as a second layer of probe safety.
fn strip_host_port(h: &str) -> &str {
    if let Some(rest) = h.strip_prefix('[') {
        // [v6] or [v6]:port.
        match rest.find(']') {
            Some(i) => &rest[..i],
            None => h,
        }
    } else {
        match h.rsplit_once(':') {
            // Single colon = host:port; multiple = bare IPv6, no port.
            Some((host, _)) if !host.contains(':') => host,
            _ => h,
        }
    }
}

fn host_allowed(allowed: &[String], host: Option<&str>) -> bool {
    if allowed.is_empty() {
        return true;
    }
    match host {
        Some(h) => {
            let bare = strip_host_port(h);
            // ponytail: loopback bypass first (exact, no alloc) — the
            // common local-probe shape never touches the list scan.
            bare == "localhost" || bare == "127.0.0.1" || bare == "::1"
                || allowed.iter().any(|a| a.eq_ignore_ascii_case(bare))
        }
        None => false,
    }
}

/// Host source that works on both transports: h1 carries a Host header,
/// h2 carries :authority (hyper does NOT synthesize a Host header for
/// h2 — headers alone would 421 every h2 request).
fn request_host(req: &Request) -> Option<&str> {
    req.headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
}

async fn host_mw(
    State(allowed): State<Arc<Vec<String>>>,
    req: Request,
    next: Next,
) -> Response {
    if host_allowed(&allowed, request_host(&req)) {
        next.run(req).await
    } else {
        // ponytail: cheapest correct refusal — empty 421 + close, no JSON
        // body to build, no keep-alive slot held for scanners. A true
        // silent drop would only buy retry storms (clients re-send what
        // they never got an answer to); this is the resource floor.
        (
            StatusCode::MISDIRECTED_REQUEST,
            [(header::CONNECTION, "close")],
            "",
        )
            .into_response()
    }
}

/// CORS parity with the nginx edge this replaces (map $http_origin):
/// echo any http(s) Origin + credentials. Pure + tested; the middleware
/// applies it to responses and short-circuits preflights with 204.
/// `allowed` empty = legacy echo-any (today's behavior); non-empty =
/// strict allowlist (exact match, unlisted origins get no CORS headers).
fn cors_headers(origin: Option<&str>, allowed: &[String]) -> Option<HeaderMap> {
    let o = origin?;
    if !(o.starts_with("http://") || o.starts_with("https://")) {
        return None;
    }
    if !allowed.is_empty() && !allowed.iter().any(|a| a == o) {
        return None;
    }
    let mut h = HeaderMap::new();
    // ponytail: typed insertions (no parse() fallibility); origin is
    // echoed verbatim like nginx did — validated prefix above is the
    // whole check, same as the nginx map.
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_str(o).ok()?,
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS, PATCH"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static("Authorization, Content-Type, Accept, Origin, X-Requested-With"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        header::HeaderValue::from_static("true"),
    );
    // Strictly better than the nginx edge (which omitted it): caches must
    // key on Origin or one site's CORS headers poison another's.
    h.insert(header::VARY, header::HeaderValue::from_static("Origin"));
    Some(h)
}

async fn cors_mw(
    State(allowed): State<Arc<Vec<String>>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = cors_headers(
        req.headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok()),
        &allowed,
    );
    if req.method() == axum::http::Method::OPTIONS {
        // Preflight short-circuit (nginx returned 204 the same way).
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(h) = headers {
            resp.headers_mut().extend(h);
        }
        return resp;
    }
    let mut resp = next.run(req).await;
    if let Some(h) = headers {
        resp.headers_mut().extend(h);
    }
    resp
}

/// Resolve the listen host like common services do: IP literals bind
/// as-is (no DNS touched); anything else resolves via DNS at startup and
/// binds the first address. Unknown names fail closed (refuse to boot
/// half-configured) instead of falling back to an unintended interface.
async fn resolve_bind_ip(host: &str) -> Result<std::net::IpAddr, String> {
    let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return Ok(std::net::IpAddr::from([127, 0, 0, 1]));
    }
    if let Ok(ip) = bare.parse() {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host(format!("{bare}:1"))
        .await
        .map_err(|e| format!("[ub] cannot resolve host `{host}`: {e}"))?;
    addrs
        .next()
        .map(|a| a.ip())
        .ok_or_else(|| format!("[ub] host `{host}` resolved to nothing"))
}

/// Split a listen-host value into entries: comma-separated, trimmed,
/// empties dropped ("somehost.com,10.10.8.8" -> ["somehost.com",
/// "10.10.8.8"]). Pure for testing; DNS happens in resolve_bind_ips.
fn split_hosts(host: &str) -> Vec<String> {
    host.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Resolve every listen entry (IP literals bind as-is, hostnames via DNS
/// at startup), deduped, order kept. Unknown names fail closed.
async fn resolve_bind_ips(host: &str) -> Result<Vec<std::net::IpAddr>, String> {
    let mut out = Vec::new();
    for h in split_hosts(host) {
        let ip = resolve_bind_ip(&h).await?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err("[ub] host resolved to nothing".into());
    }
    Ok(out)
}

/// Plain-HTTP loopback companion address: when TLS is on and NONE of the
/// bound addresses covers loopback, also serve plaintext on
/// 127.0.0.1:<same port> (testing, debugging, local microservices and
/// reverse proxies). A single companion max no matter how many binds.
/// None = no companion (TLS off serves plain already, some bind covers
/// loopback, or plain_loopback = false). Loopback-only by construction.
fn plain_companion_for(
    tls: bool,
    plain_loopback: bool,
    bind_ips: &[std::net::IpAddr],
    port: u16,
) -> Option<std::net::SocketAddr> {
    if !tls || !plain_loopback {
        return None;
    }
    if bind_ips.iter().any(|ip| ip.is_loopback() || ip.is_unspecified()) {
        return None;
    }
    format!("127.0.0.1:{port}").parse().ok()
}

/// Auth middleware: Bearer (API clients) else access cookie (browser BFF) →
/// chain resolve → DPoP enforcement (local tokens) → `Extension<Option<AuthContext>>`.
/// No token / DPoP failure = anonymous (policy rules decide, not middleware).
async fn auth_mw(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let ws_t0 = std::time::Instant::now();
    let from_cookie = read_cookie(req.headers(), ACCESS_COOKIE);
    let token = bearer(req.headers()).or_else(|| from_cookie.clone());
    // Service key BEFORE the chain: loopback + key match = server-minted
    // svc context (skips resolve/DPoP/CSRF — none apply to a static key).
    // Anything else falls through to the normal paths, unchanged.
    if let Some(t) = &token {
        let svc = s.hot().await.service.clone();
        if !svc.is_off() && loopback_peer(&req) {
            // The target database decides which sets are consulted (#229
            // slice 2): the global set always, plus that database's own
            // set. A key in another database's set is not even checked.
            let db = request_target_db(&s, &req);
            if let Some(ctx) = svc_context_for(&svc, t, &db) {
                req.extensions_mut().insert(Some(ctx));
                if WSAMP.try_get().unwrap_or(false) {
                    wstats::add(&wstats::F[1], ws_t0.elapsed().as_nanos() as u64);
                }
                return next.run(req).await;
            }
        }
    }
    // ponytail: anonymous fast path — no credentials means no resolution,
    // DPoP, or CSRF work. Policy decides public/deny downstream from the
    // None context (identical outcome); skips 2 String allocs + async hop
    // per public read/write. The token-bearing path below is untouched.
    if token.is_none() && from_cookie.is_none() {
        req.extensions_mut().insert(None::<AuthContext>);
        if WSAMP.try_get().unwrap_or(false) {
            wstats::add(&wstats::F[1], ws_t0.elapsed().as_nanos() as u64);
        }
        return next.run(req).await;
    }
    let method = req.method().to_string();
    let uri = base_uri(s.tls, req.headers(), req.uri().path());
    let ctx = match &token {
        Some(t) => resolve_token(&s, t).await,
        None => None,
    };
    let mut ctx = enforce_dpop(&s, req.headers(), &method, &uri, token, ctx).await;
    // CSRF: cookie-authenticated state-changing requests must prove origin.
    // Browsers always send Origin/Referer; its absence (curl) is allowed,
    // a mismatch is not — the context drops to anonymous (policy denies).
    // Host comparison strips ports on BOTH sides: portal on :443 talking
    // to API on :3000 (same host, ports differ) is legitimate same-site
    // traffic (field report: port-strict comparison killed all such writes).
    if s.csrf_check
        && from_cookie.is_some()
        && ctx.is_some()
        && matches!(req.method(), &axum::http::Method::POST | &axum::http::Method::PUT | &axum::http::Method::PATCH | &axum::http::Method::DELETE)
    {
        let origin_ok = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok());
        if !csrf_origin_ok(host, origin_ok, &s.cors_allowed) {
            ctx = None;
        }
    }
    req.extensions_mut().insert(ctx);
    if WSAMP.try_get().unwrap_or(false) {
        wstats::add(&wstats::F[1], ws_t0.elapsed().as_nanos() as u64);
    }
    next.run(req).await
}

/// Pure CSRF verdict (field report: same host, split ports): same host
/// passes with ports stripped on both sides (portal :443 -> API :3000);
/// an Origin exactly matching the CORS allowlist passes too (operator-
/// trusted web origin, issue #4); anything else fails; absent
/// Origin (curl/scripts) passes. Tested below; auth_mw only threads it.
fn csrf_origin_ok(host: Option<&str>, origin: Option<&str>, trusted: &[String]) -> bool {
    let Some(o) = origin else { return true };
    if trusted.iter().any(|t| t == o) {
        return true;
    }
    let o = o.trim_start_matches("https://").trim_start_matches("http://");
    let o_host = o.split('/').next().unwrap_or("");
    strip_port(o_host).eq_ignore_ascii_case(strip_port(host.unwrap_or("")))
}

/// Host without port for the Origin-vs-Host CSRF gate:
/// "a.com:3000" -> "a.com", "[::1]:3000" -> "[::1]". Bare hosts/IPs and
/// malformed multi-colon values pass through (fail-closed downstream:
/// they won't match a legitimate peer either).
fn strip_port(h: &str) -> &str {
    if let Some(rest) = h.strip_prefix('[') {
        // Bracketed v6: cut after "]" (Origin keeps brackets too).
        match rest.find(']') {
            Some(i) => &h[..i + 1],
            None => h,
        }
    } else if h.matches(':').count() == 1 {
        h.split(':').next().unwrap_or(h)
    } else {
        h
    }
}

/// `?token=` fallback is a URL-leak vector: honor it only over TLS or
/// loopback (dev), ignore it on plain LAN traffic.
fn query_token_allowed(tls: bool, headers: &HeaderMap) -> bool {
    if tls {
        return true;
    }
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| {
            let host = h.split(':').next().unwrap_or("");
            host == "localhost" || host == "127.0.0.1" || host == "[::1]"
        })
        .unwrap_or(false)
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
}
fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(header::COOKIE)?.to_str().ok()?.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Absolute origin scheme: https when TLS is on (DPoP htu must match the scheme exactly).
fn base_uri(tls: bool, headers: &HeaderMap, path: &str) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!(
        "{scheme}://{}{}",
        headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("unknown"),
        path
    )
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        static_json(r#"{"error":"Permission denied by policy"}"#),
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        static_json(r#"{"error":"authentication required"}"#),
    )
        .into_response()
}

/// Legacy wire shape: every failure is JSON `{error}` (writes add `code`).
fn err(status: StatusCode, msg: impl ToString) -> Response {
    (status, Json(serde_json::json!({ "error": msg.to_string() }))).into_response()
}

/// Maintenance gate (config `read_only`, issue #4): data-plane writes
/// 503 with Retry-After while migrations/backups run. Reads, health and
/// session flows never check this. Handlers call it first and return the
/// response when Some.
fn deny_if_read_only(s: &AppState) -> Option<Response> {
    if s.read_only.load(std::sync::atomic::Ordering::Relaxed) {
        let mut h = HeaderMap::new();
        h.insert(header::RETRY_AFTER, "60".parse().unwrap());
        Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                h,
                static_json(r#"{"error":"read-only mode: writes paused for maintenance"}"#),
            )
                .into_response(),
        )
    } else {
        None
    }
}

/// 500 without driver internals: DB errors carry table/DSN hints an
/// unauthenticated prober must never see (S3 audit). Validation messages
/// stay specific; only the opaque Internal variant is scrubbed here.
fn err_internal() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        static_json(r#"{"error":"internal error"}"#),
    )
        .into_response()
}

/// Driver errors on read paths: validation refusals (BadRequest) stay
/// specific 400s; everything else scrubs to the opaque 500 (S3 audit).
fn driver_or_internal(e: hakobackend_core::AppError) -> Response {
    match e {
        hakobackend_core::AppError::BadRequest(m) => err(StatusCode::BAD_REQUEST, m),
        _ => err_internal(),
    }
}

/// Constant JSON bodies, pre-serialized (see health): `serde_json` emits
/// these byte-identical (compact, sorted keys), so skip the Value build +
/// serialize per response. Only for bodies that NEVER vary — dynamic
/// payloads (docs, errors with details) keep the normal path.
fn static_json(body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], body)
}

/// Every write ack on the wire (`{"success":true}`).
fn ok_true() -> Response {
    static_json(r#"{"success":true}"#).into_response()
}

fn err_code(status: StatusCode, msg: impl ToString, code: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": msg.to_string(), "code": code })),
    )
        .into_response()
}

/// Admin = UID allowlist (single-user backend, no roles).
fn is_admin(auth: Option<&AuthContext>, admin_uids: &[String]) -> bool {
    auth.as_ref().is_some_and(|a| admin_uids.iter().any(|u| u == &a.uid))
}

/// Single-user backend: collection names pass through unchanged (no tenant prefix).
fn stored(logical: &str) -> String {
    logical.to_string()
}

// --- Soft-delete admin surface (issue #63): admin-gated, capability-gated.
// 501 when the mounted driver has no soft-delete surface — honest per
// DRIVER_CONTRACT.md (retention records are not emulatable). ---

fn soft_unsupported(dbh: &Arc<dyn Database>) -> Option<Response> {
    (!dbh.capabilities().supports_soft_delete).then(|| {
        err(
            StatusCode::NOT_IMPLEMENTED,
            format!(
                "driver {} does not support soft delete",
                dbh.capabilities().driver
            ),
        )
    })
}

async fn restore_available_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let hot = s.hot().await;
    let collection = q.get("collection").map(|c| c.as_str());
    let mut rows: Vec<hakobackend_core::RestoreRecord> = Vec::new();
    for dbh in hot.dbs.values() {
        if !dbh.capabilities().supports_soft_delete {
            continue; // hard drivers hold no retention records
        }
        match dbh.restore_available(collection).await {
            Ok(mut r) => rows.append(&mut r),
            Err(e) => return driver_err(e),
        }
    }
    Json(rows).into_response()
}

async fn delete_queue_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let hot = s.hot().await;
    let collection = q.get("collection").map(|c| c.as_str());
    let mut rows: Vec<hakobackend_core::RestoreRecord> = Vec::new();
    for dbh in hot.dbs.values() {
        if !dbh.capabilities().supports_soft_delete {
            continue;
        }
        match dbh.delete_queue(collection).await {
            Ok(mut r) => rows.append(&mut r),
            Err(e) => return driver_err(e),
        }
    }
    Json(rows).into_response()
}

async fn restore_doc(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = body.get("collection").and_then(|v| v.as_str());
    let id = body.get("id").and_then(|v| v.as_str());
    let (Some(collection), Some(id)) = (collection, id) else {
        return err(
            StatusCode::BAD_REQUEST,
            "body must be {\"collection\": string, \"id\": string}",
        );
    };
    let (collection, id) = (collection.to_string(), id.to_string());
    if let Some(r) = denied_internal(&collection) {
        return r;
    }
    if let Some(r) = valid_names(&collection, Some(&id)) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    if let Some(r) = soft_unsupported(&dbh) {
        return r;
    }
    match dbh.restore(&collection, &id).await {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn sweep_now_run(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let hot = s.hot().await;
    let mut purged = 0u64;
    for dbh in hot.dbs.values() {
        if !dbh.capabilities().supports_soft_delete {
            continue;
        }
        match dbh.sweep_now().await {
            Ok(n) => purged += n,
            Err(e) => return driver_err(e),
        }
    }
    (StatusCode::OK, Json(serde_json::json!({ "purged": purged }))).into_response()
}

/// Resolve the `?db=` driver for admin handlers (#100).
async fn admin_engine_db(s: &AppState, q: &HashMap<String, String>) -> Result<Arc<dyn Database>, Response> {
    let dbname = resolve_db_name(q)?;
    s.hot().await.db_for(&dbname)
}

/// Engine admin (#100): stats / config / readiness / lifecycle /
/// maintenance. All gated by `admin_uids` (no policy slots), `?db=`
/// selects the database like every other route.
#[derive(Debug, serde::Deserialize)]
struct PolicyEvalBody {
    collection: String,
    method: String,
    #[serde(default)]
    uid: Option<String>,
    #[serde(default)]
    claims: std::collections::HashMap<String, serde_json::Value>,
    /// Existing/new document under evaluation: `{"id": ..., ...fields}`.
    #[serde(default)]
    doc: Option<serde_json::Map<String, serde_json::Value>>,
    /// New-data payload for the fields gate (create/PUT data or PATCH
    /// merge result); falls back to `doc` fields when absent.
    #[serde(default)]
    data: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Policy evaluation (#35): why would this caller be allowed/denied?
/// Admin-gated (`admin_uids`, like every /api/admin/* route), read-only,
/// and driver-free — a pure function over the hot policy snapshot:
/// `allow` (ownership/claim/auth/public), `rule_is_fields` (schema-gate
/// deny condition), `strip_fields` (write strips), and `fields_allowed`
/// (`fields:` conditions over `data`, or `doc` when data is absent).
async fn admin_policy_eval(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<PolicyEvalBody>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    if body.collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "eval needs a collection");
    }
    let method = match body.method.to_ascii_lowercase().as_str() {
        "get" => Method::Get,
        "list" => Method::List,
        "create" => Method::Create,
        "update" => Method::Update,
        "delete" => Method::Delete,
        other => {
            return err(
                StatusCode::BAD_REQUEST,
                format!("unknown method `{other}` (get|list|create|update|delete)"),
            )
        }
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let pol = dotted(&dbname, &body.collection);
    let eval_auth = body.uid.as_ref().map(|uid| AuthContext {
        uid: uid.clone(),
        extra: body.claims.clone(),
    });
    let doc = body.doc.as_ref().map(|m| {
        let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let data = m
            .iter()
            .filter(|(k, _)| k.as_str() != "id")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<std::collections::HashMap<_, _>>();
        hakobackend_core::Doc { id, data }
    });
    let allowed = hot.policy.allow(eval_auth.as_ref(), &pol, method, doc.as_ref());
    let fields_allowed = match (&body.data, &doc) {
        (Some(data), _) => {
            let map: std::collections::HashMap<String, serde_json::Value> = data.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            Some(hot.policy.allow_fields(eval_auth.as_ref(), &pol, method, &map))
        }
        (None, Some(d)) => Some(hot.policy.allow_fields(eval_auth.as_ref(), &pol, method, &d.data)),
        (None, None) => None,
    };
    Json(serde_json::json!({
        "collection": body.collection,
        "policy": pol,
        "method": body.method.to_ascii_lowercase(),
        "allowed": allowed,
        "rule_is_fields": hot.policy.rule_is_fields(&pol, method),
        "strip_fields": hot.policy.strip_fields(&pol, method),
        "fields_allowed": fields_allowed,
    }))
    .into_response()
}

async fn admin_engine_stats(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.engine_stats().await {
        Ok(v) => Json(serde_json::json!({ "stats": v })).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Cluster admin (#37): topology/accounting, driven health, promote.
/// Admin-gated (`admin_uids`), `?db=` selects the database. Non-cluster
/// drivers answer 501 via the trait default. `epoch` is in-process
/// ordering only — not a fencing token (see core ClusterInfo).
async fn admin_cluster_info(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.cluster_info().await {
        Ok(info) => Json(info).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_cluster_health(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.cluster_health().await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => driver_err(e),
    }
}

#[derive(Debug, serde::Deserialize)]
struct ClusterPromoteBody {
    index: usize,
}

async fn admin_cluster_promote(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<ClusterPromoteBody>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.cluster_promote(body.index).await {
        Ok(epoch) => Json(serde_json::json!({ "epoch": epoch })).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Audit read surface (#159): newest-first window over the in-memory
/// ring (same admission as the journal stream). Admin-gated.
/// Filters: `ev` (exact event string), `actor` (login/uid/admin field
/// value), `limit` (default 100, max 1000; invalid = 400).
async fn admin_audit_read(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let limit = match q.get("limit") {
        None => 100,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n.clamp(1, 1000),
            Err(_) => return err(StatusCode::BAD_REQUEST, "limit must be a number"),
        },
    };
    let rows = audit::snapshot(
        q.get("ev").map(|s| s.as_str()),
        q.get("actor").map(|s| s.as_str()),
        limit,
    );
    Json(rows.iter().map(|e| e.to_json()).collect::<Vec<_>>()).into_response()
}

/// Privileged user-attribute update (#249; Phase 3 of #186): set/clear
/// allowlisted `[identity].attrs` fields on a local user doc so the
/// next login/refresh mints the claims — promotion without an offline
/// edit of the data directory. `admin_uids`-gated like every
/// `/api/admin/*` route; EVERY call (incl. rejections) lands in the
/// audit stream with field names only, never values. `{id}` is the
/// raw local user id or the `local:`-prefixed uid. Writes go through
/// the local issuer's own db handle (identity is single-issuer;
/// `?db=` does not select here). Empty string / null clears a claim.
async fn admin_user_attrs(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let actor = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_default();
    let raw = id.strip_prefix("local:").unwrap_or(id.as_str()).to_string();
    let target = format!("local:{raw}");
    macro_rules! fail {
        ($status:expr, $msg:expr, $detail:expr, $fields:expr) => {{
            audit::admin_user_attrs(&actor, &target, &ip, $fields, false, $detail);
            err($status, $msg)
        }};
    }
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return fail!(StatusCode::FORBIDDEN, "Permission denied by policy", "forbidden", &[]);
    }
    let local = match local_or_400(&s).await {
        Ok(l) => l,
        Err(r) => {
            audit::admin_user_attrs(&actor, &target, &ip, &[], false, "local-off");
            return r;
        }
    };
    if !hakobackend_core::valid_doc_id(&raw) {
        return fail!(StatusCode::BAD_REQUEST, "invalid user id", "bad-id", &[]);
    }
    let Some(obj) = body.as_object() else {
        return fail!(StatusCode::BAD_REQUEST, "body requires an attrs object", "bad-body", &[]);
    };
    if obj.is_empty() {
        return fail!(StatusCode::BAD_REQUEST, "no attrs to update", "empty", &[]);
    }
    let mut updates: Vec<(String, Option<String>)> = Vec::with_capacity(obj.len());
    let mut names: Vec<String> = Vec::with_capacity(obj.len());
    for (k, v) in obj {
        names.push(k.clone());
        match v {
            serde_json::Value::String(s) if !s.is_empty() => {
                updates.push((k.clone(), Some(s.clone())));
            }
            serde_json::Value::String(_) | serde_json::Value::Null => {
                updates.push((k.clone(), None));
            }
            _ => {
                return fail!(
                    StatusCode::BAD_REQUEST,
                    format!("attr {k} must be a string or null"),
                    "bad-value",
                    &names
                );
            }
        }
    }
    match local.admin_set_attrs(&raw, &updates).await {
        Ok(_) => {
            audit::admin_user_attrs(&actor, &target, &ip, &names, true, "applied");
            let mut attrs = serde_json::Map::new();
            for (k, v) in &updates {
                attrs.insert(k.clone(), serde_json::Value::String(v.clone().unwrap_or_default()));
            }
            Json(serde_json::json!({ "uid": target, "attrs": attrs })).into_response()
        }
        Err(e) => fail!(
            StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            e.to_string(),
            "rejected",
            &names
        ),
    }
}

async fn admin_effective_config(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.effective_config().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_indexes_ready(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.indexes_ready().await {
        Ok(ready) => Json(serde_json::json!({ "ready": ready })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_collection_stats(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = q.get("collection").cloned().unwrap_or_default();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "collection query param required");
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.collection_stats(&collection).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Shared collection-name extraction/validation for lifecycle bodies.
fn admin_collection_name(body: &serde_json::Value) -> Result<String, Response> {
    let collection = body.get("collection").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    if collection.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "body must include {\"collection\": string}"));
    }
    if let Some(r) = denied_internal(&collection) {
        return Err(r);
    }
    if let Some(r) = valid_names(&collection, None) {
        return Err(r);
    }
    Ok(collection)
}

async fn admin_collection_drop(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = match admin_collection_name(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.drop_collection(&collection).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_collection_rename(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = match admin_collection_name(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let new_name = body.get("new").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    if new_name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "body must include {\"new\": string}");
    }
    if let Some(r) = denied_internal(&new_name) {
        return r;
    }
    if let Some(r) = valid_names(&new_name, None) {
        return r;
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.rename_collection(&collection, &new_name).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_collection_reset(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = match admin_collection_name(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.reset_collection(&collection).await {
        Ok(n) => Json(serde_json::json!({ "purged": n })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_backup(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dest = body.get("dest").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    if dest.is_empty() || dest.contains('\0') {
        return err(StatusCode::BAD_REQUEST, "body must include {\"dest\": string}");
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.engine_backup(&dest).await {
        Ok(()) => Json(serde_json::json!({ "success": true, "dest": dest })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_compact(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = body.get("collection").and_then(|v| v.as_str()).map(str::to_string);
    if let Some(c) = &collection {
        if let Some(r) = denied_internal(c) {
            return r;
        }
        if let Some(r) = valid_names(c, None) {
            return r;
        }
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.engine_compact(collection.as_deref()).await {
        Ok(()) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_vacuum(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let collection = match admin_collection_name(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.engine_vacuum(&collection).await {
        Ok(()) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn admin_flush(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let dbh = match admin_engine_db(&s, &q).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match dbh.engine_flush().await {
        Ok(()) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Claim strips for CREATE data (no existing doc to preserve): drop the
/// writer's stripped fields from the stamped body. Update paths scope
/// strips to the incoming delta instead (#49) — see `write_doc`/`run_ops`.
/// Caller-aware (#243): an OR branch that admits the caller outright
/// (e.g. staff) does not strip; `resource` feeds `uid=self` branches.
fn strip_write(
    policy: &Arc<PolicyFile>,
    auth: Option<&AuthContext>,
    collection: &str,
    method: Method,
    resource: Option<&Doc>,
    mut data: HashMap<String, serde_json::Value>,
) -> HashMap<String, serde_json::Value> {
    for f in policy.strip_fields_for(auth, collection, method, resource) {
        data.remove(&f);
    }
    data
}

/// Internal collections (`__*`) are never addressable
/// over HTTP — fail-closed even under an open policy (S1 audit).
fn denied_internal(logical: &str) -> Option<Response> {
    if logical.split('/').next().is_some_and(|s| s.starts_with("__")) {
        // Explicit reservation (issue #11): the `__` prefix is the
        // server's namespace. User collections must not use it; names
        // created out-of-band 403 here by design, not by accident.
        Some(err(StatusCode::FORBIDDEN, "reserved __ prefix"))
    } else {
        None
    }
}

/// Name charset gate (table-flood + traversal): applied to the LOGICAL
/// path before tenant resolution. Legacy names with dots/spaces/unicode
/// are rejected — documented tightening, see HTTP_CONTRACT.
fn valid_names(collection: &str, id: Option<&str>) -> Option<Response> {
    if !hakobackend_core::valid_collection_path(collection) {
        return Some(err(StatusCode::BAD_REQUEST, "invalid collection name"));
    }
    if let Some(i) = id {
        if !hakobackend_core::valid_doc_id(i) {
            return Some(err(StatusCode::BAD_REQUEST, "invalid document id"));
        }
    }
    None
}

async fn health() -> impl IntoResponse {
    // ponytail: pre-serialized static bytes — this endpoint is the LB +
    // bench hot path; building + serializing a Value per request was pure
    // malloc/memmove with zero information. Bytes identical to before.
    (
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"db":"hakodb","status":"ok"}"#,
    )
}

/// Readiness (LBs/K8s + browser dashboards): the driver answers, not
/// just the socket. Hardcoded `Access-Control-Allow-Origin: *` (per
/// field monitoring report): the body is a public boolean (no auth,
/// no credentials, nothing to leak), and probes must not depend on the
/// CORS allowlist. health stays header-clean (hottest path, non-browser
/// probes only).
async fn ready(State(s): State<AppState>) -> impl IntoResponse {
    // ponytail: readiness probes poll constantly (every LB/K8s second)
    // and the check walks storage — an external audit measured 514% CPU
    // at 142k rps on readdir-per-probe. Cache the verdict 1s: failover
    // delay impact is bounded by the TTL, probes stay truthful within it.
    const READY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(1);
    let hit: Option<bool> = s
        .ready_cache
        .lock()
        .ok()
        .and_then(|g| match g.as_ref() {
            Some((t, ok)) if t.elapsed() < READY_CACHE_TTL => Some(*ok),
            _ => None,
        });
    let ok = match hit {
        Some(ok) => ok,
        None => {
            let ok = s.hot().await.db.list_collections().await.is_ok();
            if let Ok(mut g) = s.ready_cache.lock() {
                *g = Some((std::time::Instant::now(), ok));
            }
            ok
        }
    };
    let body = if ok {
        Json(serde_json::json!({ "ready": true })).into_response()
    } else {
        err(StatusCode::SERVICE_UNAVAILABLE, "not ready")
    };
    (
        [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        body,
    )
        .into_response()
}

/// Re-read config + driver + auth chain. "Hot-swap while running":
/// edit the file, POST here (admin role), done — CLI flags still win.
/// Effective-config read-back (issue #34): what the server would boot with
/// right now, resolved through the same precedence as boot, secrets redacted.
async fn admin_config(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
) -> impl IntoResponse {
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        return forbidden();
    }
    let cfg = resolve(&s.cli);
    let public = config::config_public(&config::config_snapshot(&cfg));
    let local_secret = std::env::var("UB_LOCAL_JWT_SECRET")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    Json(serde_json::json!({
        "config_path": cfg.source,
        "source": if cfg.source.is_empty() { "default+flags" } else { "file+flags" },
        "config": public,
        "secrets": {
            "service_keys": cfg.service_keys.len(),
            "file_sign_secret": if cfg.file_sign_secret.is_empty() { "[unset]" } else { "[set]" },
            "local_jwt_secret": if local_secret { "[set]" } else { "[unset]" }
        }
    }))
    .into_response()
}

/// `__backend` config sections (issue #68): the `__` prefix is reserved on
/// the data plane, so the docs are managed here — admin only, validated at
/// write time. Apply = `POST /api/admin/reload` (same discipline as every
/// other hot-reload surface).
const BACKEND_SECTIONS: [&str; 3] = ["policy", "aliases", "service"];

/// The database a `__backend` section request targets (#223/#229): absent
/// = the default database (the global scope — today's behaviour);
/// `?db=<name>` = that database's own scope.
///
/// Every section has a per-database scope since #229 slice 2: the
/// `policy` doc (#223), the `aliases` doc and the `service` doc.
async fn backend_section_db(
    s: &AppState,
    q: &HashMap<String, String>,
) -> Result<(String, Arc<dyn Database>), Response> {
    let dbname = resolve_db_name(q)?;
    let db = s.hot().await.db_for(&dbname)?;
    Ok((dbname, db))
}

/// Validate a per-db policy document (write time): a per-db source may
/// carry only the per-db sections — #219's rule, applied to documents.
fn validate_per_db_policy(toml: &str) -> Result<(), String> {
    let sections = PolicyFile::present_sections(toml)?;
    for s in GLOBAL_ONLY_SECTIONS {
        if sections.iter().any(|x| x == s) {
            return Err(format!(
                "[{s}] is global-only — a per-database policy carries [collections.*], [defaults] and [hql] only"
            ));
        }
    }
    Ok(())
}

/// Validate a `__backend` section document at write time (the same gate
/// the load applies, so a bad document is refused where it is written —
/// not discovered at reload, where it 400s and keeps the old world).
///
/// `dbname` + `per_db` carry the scope: the per-database scope has its
/// own rules (#219 for the policy, #229 for the aliases + the service).
fn validate_backend_section(
    section: &str,
    data: &std::collections::HashMap<String, serde_json::Value>,
    dbname: &str,
    per_db: bool,
) -> Result<(), String> {
    match section {
        "policy" => {
            let Some(t) = data.get("toml").and_then(serde_json::Value::as_str) else {
                return Err("policy doc needs a non-empty `toml` string".into());
            };
            if t.trim().is_empty() {
                return Err("policy doc needs a non-empty `toml` string".into());
            }
            PolicyFile::load_str(t)?;
            // A per-db policy doc may not carry a global-only section
            // (#219's rule): it would be dropped in silence at load.
            if per_db {
                validate_per_db_policy(t)?;
            }
            Ok(())
        }
        "aliases" => {
            let Some(v) = data.get("decl") else {
                return Err("aliases doc needs a `decl` array".into());
            };
            let a: Vec<crate::config::AliasDecl> =
                serde_json::from_value(v.clone()).map_err(|e| format!("malformed `decl`: {e}"))?;
            // A per-db aliases doc may not pin another database (#229).
            if per_db {
                dbconf::validate_per_db_aliases(&a, dbname)?;
            }
            dbconf::compile_aliases(&a).map(|_| ())
        }
        "service" => {
            let Some(v) = data.get("keys") else {
                return Err("service doc needs a `keys` array".into());
            };
            let keys: Vec<String> =
                serde_json::from_value(v.clone()).map_err(|e| format!("malformed `keys`: {e}"))?;
            if keys.is_empty() {
                return Err("`keys` cannot be empty (omit the doc to keep file keys)".into());
            }
            for k in &keys {
                if !crate::config::valid_svc_key(k) {
                    return Err("key rejected (need hex, >= 32 chars)".into());
                }
            }
            let allow: Vec<String> = match data.get("allow") {
                None => Vec::new(),
                Some(v) => {
                    serde_json::from_value(v.clone()).map_err(|e| format!("malformed `allow`: {e}"))?
                }
            };
            for s in &allow {
                if !crate::config::parse_svc_scope(s) {
                    return Err(format!("scope `{s}` malformed (want `collection:read|write`)"));
                }
            }
            // A per-db service doc's scopes must be db-pinned to that
            // database (#229): a bare scope would silently mean the
            // default database.
            if per_db {
                let s = dbconf::ServiceSection {
                    keys: Some(keys),
                    allow: Some(allow),
                };
                dbconf::validate_per_db_service(&s, dbname)?;
            }
            Ok(())
        }
        other => Err(format!("unknown section `{other}`")),
    }
}

async fn admin_backend_get(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    headers: HeaderMap,
    axum::extract::Path(section): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let admin = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_else(|| "-".into());
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    if !BACKEND_SECTIONS.contains(&section.as_str()) {
        return err(StatusCode::BAD_REQUEST, format!("unknown section (one of {BACKEND_SECTIONS:?})"));
    }
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        audit::backend_cfg(&admin, &ip, "read", &section, false, "forbidden");
        return forbidden();
    }
    let (dbname, db) = match backend_section_db(&s, &q).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match db.get(dbconf::COLL, &section).await {
        Ok(Some(doc)) => {
            // Sections carry server config (service keys included): reads
            // are audited too, same trust level as reading the config file.
            audit::backend_cfg(&admin, &ip, &format!("read:{dbname}"), &section, true, "served");
            Json(serde_json::Value::Object(doc.data.into_iter().collect())).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "section not set"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_backend_put(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    headers: HeaderMap,
    axum::extract::Path(section): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let admin = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_else(|| "-".into());
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    if !BACKEND_SECTIONS.contains(&section.as_str()) {
        return err(StatusCode::BAD_REQUEST, format!("unknown section (one of {BACKEND_SECTIONS:?})"));
    }
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        audit::backend_cfg(&admin, &ip, "write", &section, false, "forbidden");
        return forbidden();
    }
    let (dbname, db) = match backend_section_db(&s, &q).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Validate at write time: a bad section must be rejected here, not
    // discovered at reload (where it 400s and keeps the old world anyway).
    let mut data: std::collections::HashMap<String, serde_json::Value> = body
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    data.remove("id");
    let per_db = dbname != "default";
    let outcome = validate_backend_section(&section, &data, &dbname, per_db);
    if let Err(e) = outcome {
        audit::backend_cfg(&admin, &ip, &format!("write:{dbname}"), &section, false, "rejected");
        return err(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = db.ensure_collection(dbconf::COLL).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let doc = Doc { id: section.clone(), data };
    if let Err(e) = db.set(dbconf::COLL, &section, doc, false).await {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    audit::backend_cfg(&admin, &ip, &format!("write:{dbname}"), &section, true, "stored");
    Json(serde_json::json!({ "stored": section, "db": dbname, "apply": "POST /api/admin/reload" })).into_response()
}

/// Remove a section: the next reload drops it and the config file's value
/// for that section takes over again (the rollback path for DB config).
async fn admin_backend_delete(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    headers: HeaderMap,
    axum::extract::Path(section): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let admin = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_else(|| "-".into());
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    if !BACKEND_SECTIONS.contains(&section.as_str()) {
        return err(StatusCode::BAD_REQUEST, format!("unknown section (one of {BACKEND_SECTIONS:?})"));
    }
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        audit::backend_cfg(&admin, &ip, "delete", &section, false, "forbidden");
        return forbidden();
    }
    let (dbname, db) = match backend_section_db(&s, &q).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match db.delete(dbconf::COLL, &section).await {
        Ok(Some(_)) => {
            audit::backend_cfg(&admin, &ip, &format!("delete:{dbname}"), &section, true, "removed");
            Json(serde_json::json!({ "removed": section, "db": dbname, "apply": "POST /api/admin/reload" })).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "section not set"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Failure at any step = 400 and the old config is fully retained.
async fn reload(State(s): State<AppState>, Extension(auth): Extension<Option<AuthContext>>, headers: HeaderMap) -> impl IntoResponse {    let admin = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_else(|| "-".into());
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    if !is_admin(auth.as_ref(), &s.admin_uids) {
        audit::reload(&admin, &ip, false, "forbidden");
        return forbidden();
    }
    let cfg = resolve(&s.cli);
    if let Some(p) = &cfg.public_url {
        if std::env::var("UB_PUBLIC_URL").is_err() {
            std::env::set_var("UB_PUBLIC_URL", p);
        }
    }
    // The engine's writer is NOT swapped by a reload (#235). A reload used
    // to open a SECOND instance on the same data dir: two writers on one
    // dir (the storage engine forbids it), and the outgoing instance stays
    // alive behind the background tasks — when it is finally dropped, its
    // `Drop` rewrites the WAL from its own STALE state, so every write
    // that came after the reload was lost (measured: the write after the
    // reload was gone after the next boot).
    //
    // The running instances stay, and the reload applies the
    // CONFIGURATION to them (the policy, the aliases, the service keys,
    // the limits, the auth chain, the indexes). An engine-level
    // configuration change (the driver, the data dir, the database map,
    // the engine knobs) needs a restart — the reload reports it under
    // `requires_restart` (the config snapshot's own classification).
    //
    // The flush stays: the apply step persists the state (the same
    // discipline the shutdown path uses, #234).
    let dbs_map = s.dbs.read().await.clone();
    for (name, db) in dbs_map.iter() {
        match classify_flush(db.engine_flush().await) {
            FlushOutcome::Flushed => {}
            FlushOutcome::NotSupported => {
                // No write-behind buffer (SQL commits on its own).
            }
            FlushOutcome::Failed(e) => {
                eprintln!("[ub] reload: flush of database `{name}` failed ({e}) — continuing")
            }
        }
    }
    // The `[databases]` config is no longer opened here, but it is still
    // validated: a malformed entry must fail the reload (400, the old
    // world retained), not wait for the next boot.
    if let Err(e) = crate::config::validate_databases(
        &cfg.databases,
        cfg.sync_serve.is_some() || !cfg.sync_peer.is_empty(),
    ) {
        audit::reload(&admin, &ip, false, &e);
        return err(StatusCode::BAD_REQUEST, format!("[ub] {e}"));
    }
    let db: Arc<dyn Database> = dbs_map["default"].clone();
    // __backend sections (issue #68): a DB section present and valid wins
    // over the file; malformed = reload fails 400 before anything swaps.
    let dbc = dbconf::load(&*db).await;
    let mut cfg = cfg;
    // A malformed GLOBAL section refuses the reload (the old world is
    // retained): the file's value would otherwise take over in silence.
    if !dbc.malformed.is_empty() {
        let msg = dbc.malformed.join("; ");
        audit::reload(&admin, &ip, false, &msg);
        return err(StatusCode::BAD_REQUEST, format!("[ub] {msg}"));
    }
    let db_policy = match &dbc.policy_toml {
        Some(t) => match PolicyFile::load_str(t) {
            Ok(f) => Some(f),
            Err(e) => {
                audit::reload(&admin, &ip, false, &format!("__backend/policy: {e}"));
                return err(StatusCode::BAD_REQUEST, format!("[ub] __backend/policy: {e}"));
            }
        },
        None => None,
    };
    // Per-db policy docs (#223): every named database may own its own
    // `__backend/policy` doc. A malformed one fails the reload with 400 —
    // skipping it would silently widen that database to the global policy.
    let per_db_docs = match dbconf::load_per_db_policies(&dbs_map).await {
        Ok(v) => v,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, format!("[ub] {e}"));
        }
    };
    // The merged policy (the global source + every per-db source): a
    // malformed source or a collision fails the reload with 400 before
    // anything swaps — the old world is fully retained.
    let policy_sources = build_policy_sources(
        cfg.rules.clone(),
        db_policy,
        &per_db_policy_files(&cfg),
        &per_db_docs,
    );
    let merged_policy = match PolicyHot::merge_sources(&policy_sources) {
        Ok(f) => f,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, format!("[ub] {e}"));
        }
    };
    // The per-db scopes (#229 slice 2): the aliases + the service keys
    // every named database owns. A malformed one fails the reload with
    // 400 — skipping it would silently drop that database's own scope.
    let per_db_sections = match dbconf::load_per_db_sections(&dbs_map).await {
        Ok(v) => v,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, format!("[ub] {e}"));
        }
    };
    // The merged alias table + the service key sets (the lattice of #229):
    // a collision or a malformed source fails the reload with 400 before
    // anything swaps — the old world is fully retained.
    let sections = match build_config_sections(
        &dbc,
        &cfg.aliases,
        &cfg.service_keys,
        &cfg.service_allow,
        &per_db_sections,
    ) {
        Ok(s) => s,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, format!("[ub] {e}"));
        }
    };
    cfg.aliases = sections.aliases;
    cfg.service_keys = sections.service_keys;
    cfg.service_allow = sections.service_allow;
    log_config_sources(&dbc, &per_db_sections);
    // The identity comes from the global source (the default db's doc or
    // the global policy file) — a per-db source may not carry one.
    let identity = merged_policy.identity.clone();
    bridge_local_env(&cfg);
    match audit::parse_level(&cfg.audit_level) {
        Ok(level) => audit::set_level(level),
        Err(e) => eprintln!("[ub] WARN: {e}; using all"),
    }
    let (chain, local, github) = match open_auth_result(cfg.auth.as_deref(), db.clone(), identity) {
        Ok(v) => v,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, e);
        }
    };
    let embed = match embed::build_embed(cfg.embed.as_ref()).await {
        Ok(v) => v,
        Err(e) => {
            audit::reload(&admin, &ip, false, &e);
            return err(StatusCode::BAD_REQUEST, e);
        }
    };
    // The database handles do NOT change: the reload keeps the running
    // engine (#235 — the writer is not swapped). The auth chain, the local
    // provider, the embedder and the GitHub client are rebuilt (they follow
    // the configuration).
    *s.auth.write().await = Arc::new(chain);
    *s.local.write().await = local;
    *s.embed.write().await = embed;
    *s.github.write().await = github;
    // Chain/mapping may have changed: cached contexts reference the old
    // world (uid mapping, provider set). Flush; clients re-resolve once.
    s.tokcache.clear();
    // Enrichment may see a new `[identity]` allowlist: drop doc snapshots.
    s.enrich.clear();
    // Hot snapshot may hold pre-reload Arcs (policy/db/auth/service/local):
    // expire it so the next request refetches. ≤1s staleness otherwise.
    s.hot_cache.invalidate().await;
    // All failure points passed: adopt the new policy sources. The file
    // watch follows the ACTIVE sources (a scope owned by a doc has no
    // file to watch); a doc removed while DB-owned hands the scope back
    // to its file (the rollback path).
    let policy_label = match &policy_sources.global {
        Some(GlobalSource::Doc(_)) => "__backend/policy".to_string(),
        Some(GlobalSource::File(p)) => p.clone(),
        None => "file".to_string(),
    };
    s.policy.adopt(policy_sources, merged_policy).await;
    audit::policy_reload(&policy_label, true);
    // Loud trace of which config sections came from the DB this round.
    let mut from_db: Vec<String> = Vec::new();
    if dbc.policy_toml.is_some() {
        from_db.push("policy".to_string());
    }
    for (db, _) in &per_db_docs {
        from_db.push(format!("policy@{db}"));
    }
    if !dbc.aliases.is_empty() {
        from_db.push("aliases".to_string());
    }
    if !dbc.service_keys.is_empty() {
        from_db.push("service".to_string());
    }
    for (db, sections) in &per_db_sections {
        if sections.aliases.is_some() {
            from_db.push(format!("aliases@{db}"));
        }
        if sections.service.is_some() {
            from_db.push(format!("service@{db}"));
        }
    }
    if !from_db.is_empty() {
        eprintln!("[ub] reload: __backend sections applied: {}", from_db.join(", "));
    }
    // Drain coalesced PATCHes into the engine before serving it. The
    // pending writes live in memory only — the same drain the shutdown
    // path runs (#234). Keys are dotted (db.collection) since writes;
    // split on the first dot against the running map (unknown prefix =
    // default + full key, same rule as provisioning — a stale map cannot
    // strand entries anywhere else).
    {
        let dbs = s.dbs.read().await.clone();
        drain_coalescer(&s, &dbs).await;
    }
    // Rate-limit numbers + auto-provision hot-reload too (no restart).
    s.limits.global.set_quota(Quota::per_minute(cfg.limit_global.0, cfg.limit_global.1));
    s.limits.auth.set_quota(Quota::per_minute(cfg.limit_auth.0, cfg.limit_auth.1));
    // Service keys rotate the same way (add new, reload, drop old). The
    // per-database sets ride along (#229 slice 2).
    *s.service.write().await = ServiceAuth::build_with_db(
        &cfg.service_keys,
        &cfg.service_allow,
        &sections.per_db_service,
    );
    // The hot snapshot was refetched DURING this reload (the coalescer
    // drain above), so the published copy still carries the PRE-swap
    // service auth: a rotated key would keep working for up to SNAP_TTL
    // (1s) and a freshly adopted per-db key would not work yet. Expire
    // the snapshot once more so the next request refetches the swapped
    // state (#229 slice 2 — found by the live probe).
    s.hot_cache.invalidate().await;
    // Alias table swaps atomically (Arc): in-flight requests keep the old
    // table, new ones get the new — same discipline as the hot snapshot.
    *s.aliases.write().unwrap() = Arc::new(alias::AliasTable::new(cfg.aliases.clone()));
    // Scalar ops knobs (issue #4) ride the same reload, no restart.
    // (Sweep interval rides via open_driver above; already-running
    // pollers keep their spawn-time interval until churn.)
    s.read_only.store(cfg.read_only, std::sync::atomic::Ordering::Relaxed);
    s.hql_enabled.store(cfg.hql_enabled, std::sync::atomic::Ordering::Relaxed);
    s.max_batch_ops
        .store(cfg.max_batch_ops, std::sync::atomic::Ordering::Relaxed);
    *s.rt_caps.write().unwrap() = realtime::RtCaps {
        snapshot_docs: cfg.realtime_snapshot_docs as usize,
        events_per_sec: cfg.realtime_events_per_sec,
        poll_secs: cfg.realtime_poll_secs,
        max_conn_docs: cfg.realtime_max_conn_docs as usize,
    };
    // ponytail: one snapshot fetch (each hot() clones Arcs; two
    // fetches would just double that for zero freshness gain).
    let hot = s.hot().await;
    auto_provision_all(&hot.dbs, &hot.policy, &cfg.indexes).await;
    // Honest report (issue #34): diff the config the running state was
    // built from against the one just applied, so a key reload cannot
    // touch (admin_uids, listeners, files, ...) is named instead of being
    // implied by "ok". Unknown keys default to requires_restart.
    let snapshot = config::config_snapshot(&cfg);
    let (applied, requires_restart, effective) = {
        let old = s.last_config.lock().unwrap();
        let (applied, requires_restart) = config::reload_diff(&old, &snapshot);
        (
            applied,
            requires_restart,
            config::applied_snapshot(&old, &snapshot),
        )
    };
    *s.last_config.lock().unwrap() = effective;
    // Same path but edited content: the policy file is re-read by mtime,
    // the rest only on reload — list both so the operator knows what to
    // look at when a path did not change.
    let watched: Vec<String> = [Some(cfg.source.clone()), cfg.rules.clone()]
        .into_iter()
        .flatten()
        .filter(|p| !p.is_empty())
        .collect();
    let msg = format!("reload ok: driver={} data={} auth={}", cfg.driver, cfg.data, cfg.auth.as_deref().unwrap_or("off"));
    eprintln!("[ub] {msg}");
    audit::reload(&admin, &ip, true, &msg);
    Json(serde_json::json!({
        "ok": true,
        "message": msg,
        "applied": applied,
        "requires_restart": requires_restart,
        "watched": watched
    }))
    .into_response()
}

async fn list_collections(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    match dbh.list_collections().await {
        // Enumeration guard (issue #47): names reveal product surface, so
        // the listing shows only collections whose List rule passes for
        // this caller (evaluated without a target doc — UidSelf-scoped
        // collections stay hidden here and remain directly addressable).
        // Fully-public deployments see the same list as before.
        Ok(all) => {
            let visible: Vec<String> = all
                .into_iter()
                .filter(|name| {
                    denied_internal(name).is_none()
                        && hot.policy.allows_without_data(auth.as_ref(), &dotted(&dbname, name), Method::List, None)
                })
                .collect();
            Json(visible).into_response()
        }
        Err(e) => driver_or_internal(e),
    }
}

/// Explicit collection creation (legacy `POST /api/collections {name}`).
/// Gated Create; drivers create lazily anyway, so this is a checked no-op
/// that fails closed instead of 405.
async fn create_collection(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let name = match body.get("name").and_then(|v| v.as_str()) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "body requires {name}"),
    };
    if denied_internal(&name).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    // ponytail: dotted policy name, bare driver name — the firewall.
    // `stored()` never sees the db; drivers stay single-namespace.
    let pol = dotted(&dbname, &name);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Create, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Create) {
        return forbidden();
    }
    match dbh.ensure_collection(&stored(&name)).await {
        Ok(()) => ok_true(),
                Err(_) => err_internal(),
    }
}


fn parse_options(q: &HashMap<String, String>) -> Result<QueryOptions, String> {
    match q.get("options") {
        None => Ok(QueryOptions::default()),
        Some(raw) => serde_json::from_str(raw).map_err(|_| "malformed \"options\" query parameter".to_string()),
    }
}

// Gateway stage profiler (hakobench-style accumulators, cf. PERFORMANCE_NOTE
// §7 where the v0.1.1 baseline tables live). Permanent since v0.1.1 so any
// future optimization re-measures handler stages without a rebuild: set
// UB_WSTATS=1, exercise the paths, GET /api/__wstats (404 when disabled).
// Cost when off: one atomic load per request; when on: 1/16 sampling.
mod wstats {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static ENABLED: AtomicBool = AtomicBool::new(false);
    pub fn set_enabled(on: bool) {
        ENABLED.store(on, Ordering::Relaxed);
    }
    pub fn enabled() -> bool {
        ENABLED.load(Ordering::Relaxed)
    }
    pub struct T {
        pub n: AtomicU64,
        pub ns: AtomicU64,
    }
    impl T {
        pub const fn new() -> T {
            T { n: AtomicU64::new(0), ns: AtomicU64::new(0) }
        }
    }
    static REQ: AtomicU64 = AtomicU64::new(0);
    #[inline]
    pub fn sampled() -> bool {
        if !enabled() {
            return false;
        }
        REQ.fetch_add(1, Ordering::Relaxed) % 16 == 0
    }
    #[inline]
    pub fn add(t: &T, ns: u64) {
        t.n.fetch_add(1, Ordering::Relaxed);
        t.ns.fetch_add(ns, Ordering::Relaxed);
    }
    // PUT: authz / get_old / allow / preproc / eng_set / emit / serdom
    pub static W: [T; 7] = [T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new()];
    // GET-single: authz / eng_get / overlay / allow / ser
    pub static G: [T; 5] = [T::new(), T::new(), T::new(), T::new(), T::new()];
    // LIST: authz / eng_list / filter / serdom
    pub static L: [T; 4] = [T::new(), T::new(), T::new(), T::new()];
    // FILES (issue #11): upload stream+store / upload meta-commit /
    // download meta+authz / download response build (the byte send
    // streams after the handler returns, so this is headers+open).
    pub static B: [T; 4] = [T::new(), T::new(), T::new(), T::new()];
    // Per-shape LIST split (same 3 inner stages): order / filter /
    // filter-order / cursor / paged / plain. L stays as the blended total
    // (recorded baselines keep comparing); S isolates the shape.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ListShape {
        Order,
        Filter,
        FilterOrder,
        Cursor,
        Paged,
        Plain,
    }
    pub struct ShapeStats {
        pub eng: T,
        pub filter: T,
        pub serdom: T,
    }
    impl ShapeStats {
        pub const fn new() -> ShapeStats {
            ShapeStats { eng: T::new(), filter: T::new(), serdom: T::new() }
        }
    }
    pub static S: [ShapeStats; 6] = [
        ShapeStats::new(),
        ShapeStats::new(),
        ShapeStats::new(),
        ShapeStats::new(),
        ShapeStats::new(),
        ShapeStats::new(),
    ];
    const SHAPE_LABELS: [&str; 6] = ["order", "filter", "filter-order", "cursor", "paged", "plain"];
    pub fn classify(q: &hakobackend_core::QueryOptions) -> ListShape {
        let cursor = q.start_at.is_some()
            || q.start_after.is_some()
            || q.end_at.is_some()
            || q.end_before.is_some();
        if cursor {
            ListShape::Cursor
        } else if !q.order_by.is_empty() && !q.filters.is_empty() {
            ListShape::FilterOrder
        } else if !q.order_by.is_empty() {
            ListShape::Order
        } else if !q.filters.is_empty() {
            ListShape::Filter
        } else if q.limit.is_some() || q.offset.is_some() {
            ListShape::Paged
        } else {
            ListShape::Plain
        }
    }
    // FRONT (packet-in to handler): total / mw_auth / mw_limit / collect / parse
    pub static F: [T; 5] = [T::new(), T::new(), T::new(), T::new(), T::new()];
    fn row(l: &str, t: &T) -> (String, u64) {
        let n = t.n.load(Ordering::Relaxed);
        let ns = t.ns.load(Ordering::Relaxed);
        let t10 = if n == 0 { 0 } else { ns.saturating_mul(10) / n.max(1) / 1000 };
        (format!("  {l:<10}{}.{}us/req   (n={n})\n", t10 / 10, t10 % 10), t10)
    }
    fn tab(name: &str, labels: &[&str], t: &[&T]) -> String {
        let mut o = format!("\n[GWSTATS {name}]\n");
        let mut tot10 = 0u64;
        for (i, l) in labels.iter().enumerate() {
            let (r, t10) = row(l, t[i]);
            o += &r;
            tot10 += t10;
        }
        o + &format!("  {:<10}{}.{}us/req   (approx total)\n", "total", tot10 / 10, tot10 % 10)
    }
    pub fn render() -> String {
        let mut o = tab(
            "put",
            &["authz", "get_old", "allow", "preproc", "eng_set", "emit", "serdom"],
            &[&W[0], &W[1], &W[2], &W[3], &W[4], &W[5], &W[6]],
        ) + &tab(
            "get",
            &["authz", "eng_get", "overlay", "allow", "ser"],
            &[&G[0], &G[1], &G[2], &G[3], &G[4]],
        ) + &tab(
            "list",
            &["authz", "eng_list", "filter", "serdom"],
            &[&L[0], &L[1], &L[2], &L[3]],
        ) + &tab(
            "file",
            &["up_stream", "up_meta", "dn_meta", "dn_send"],
            &[&B[0], &B[1], &B[2], &B[3]],
        ) + &tab(
            "front",
            &["total", "mw_auth", "mw_limit", "collect", "parse"],
            &[&F[0], &F[1], &F[2], &F[3], &F[4]],
        );
        for (i, s) in S.iter().enumerate() {
            o += &tab(
                &format!("shape-{}", SHAPE_LABELS[i]),
                &["eng", "filter", "serdom"],
                &[&s.eng, &s.filter, &s.serdom],
            );
        }
        o
    }
}

// Per-request sample flag, set by the outermost timing layer and read by
// middlewares, extractors and handlers with zero signature changes.
// Absent (tests, direct calls) = unsampled.
tokio::task_local! {
    pub(crate) static WSAMP: bool;
}

/// Outermost timing layer (registered last = runs first): total server-side
/// latency per sampled request + the sample flag for everything inside.
/// Streams (WS/SSE) and the endpoint itself are excluded: for streams the
/// handler return is not the response end.
async fn front_mw(req: Request, next: Next) -> Response {
    if !wstats::enabled() {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    let samp = wstats::sampled();
    let t0 = std::time::Instant::now();
    let resp = WSAMP.scope(samp, next.run(req)).await;
    if samp
        && !path.starts_with("/ws")
        && !path.starts_with("/api/stream")
        && path != "/api/__wstats"
    {
        wstats::add(&wstats::F[0], t0.elapsed().as_nanos() as u64);
    }
    resp
}

/// Body extractor that splits body-collect vs JSON-parse into the FRONT
/// table. Behavior is axum's `Json` exactly: same content-type rule (same
/// `mime` logic), same `Bytes` collection (same errors), same
/// `Json::from_bytes` classification (same 400/415/422). A parity test
/// below pins the status codes.
struct TimedJson<T>(T);

/// axum's content-type rule, verbatim (axum 0.8 `json.rs`): application/json
/// or any application/*+json suffix. Kept in sync by the parity test.
fn json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(content_type) = content_type.to_str() else {
        return false;
    };
    let Ok(mime) = content_type.parse::<mime::Mime>() else {
        return false;
    };
    mime.type_() == "application"
        && (mime.subtype() == "json" || mime.suffix().is_some_and(|name| name == "json"))
}

impl<S, T> axum::extract::FromRequest<S> for TimedJson<T>
where
    T: serde::de::DeserializeOwned + std::fmt::Debug,
    S: Send + Sync,
{
    type Rejection = <axum::Json<T> as axum::extract::FromRequest<S>>::Rejection;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !json_content_type(req.headers()) {
            // Reproduce axum's exact rejection (status+body) via a bodyless
            // clone: same headers, so axum fails on the same check without
            // touching a body. Pinned by the parity test below.
            let (parts, _) = req.into_parts();
            let bare = Request::from_parts(parts, axum::body::Body::empty());
            return Err(axum::Json::<T>::from_request(bare, state).await.unwrap_err());
        }
        let samp = WSAMP.try_get().unwrap_or(false);
        let t0 = std::time::Instant::now();
        let bytes = axum::body::Bytes::from_request(req, state).await?;
        if samp {
            wstats::add(&wstats::F[3], t0.elapsed().as_nanos() as u64);
            // Re-anchor: parse time excludes collection.
        }
        let t1 = std::time::Instant::now();
        let v = axum::Json::<T>::from_bytes(&bytes)?;
        if samp {
            wstats::add(&wstats::F[4], t1.elapsed().as_nanos() as u64);
        }
        Ok(TimedJson(v.0))
    }
}

async fn wstats_dump() -> Response {
    if !wstats::enabled() {
        return err(StatusCode::NOT_FOUND, "not found");
    }
    wstats::render().into_response()
}

fn etag_of(version: u64) -> String {
    format!("\"{version}\"")
}

/// If-None-Match against a version ETag: `*` or an exact (strong or weak)
/// match. Auth/allow run first, so a 304 never leaks existence to the
/// unauthorized — the check order in the handler guarantees it.
fn etag_match(headers: &HeaderMap, version: u64) -> bool {
    let strong = etag_of(version);
    let weak = format!("W/{strong}");
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(',').any(|t| {
                let t = t.trim();
                t == "*" || t == strong || t == weak
            })
        })
}

fn not_modified(version: u64) -> Response {
    let mut h = HeaderMap::new();
    if let Ok(v) = header::HeaderValue::from_str(&etag_of(version)) {
        h.insert(header::ETAG, v);
    }
    (StatusCode::NOT_MODIFIED, h, "").into_response()
}

fn raw_json(body: Vec<u8>, version: Option<u64>) -> Response {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    if let Some(v) = version {
        if let Ok(ev) = header::HeaderValue::from_str(&etag_of(v)) {
            h.insert(header::ETAG, ev);
        }
    }
    (h, body).into_response()
}

/// Owned GET fallback: drivers without pre-serialized reads, docs with
/// pending coalesced PATCHes, and TTL-carrying docs (filtered here).
/// Same bytes as before, only reached off the fast path.
#[allow(clippy::too_many_arguments)]
/// Reference expansion (#107): `?expand=a,b` embeds sibling
/// `{field}__doc` for top-level `__ref__` markers in doc objects
/// (single-doc and list payloads). Depth 1 only; missing or
/// Get-denied targets omit the sibling (never leak). Only 200 JSON
/// payloads transform; ETag is dropped (the body changed).
async fn expand_refs_response(
    resp: Response,
    dbh: Arc<dyn Database>,
    policy: &PolicyFile,
    auth: &Option<AuthContext>,
    dbname: &str,
    fields: &[String],
) -> Response {
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let bytes = match axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_internal(),
    };
    let mut v: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return raw_json(bytes.to_vec(), None),
    };
    let docs: Vec<&mut serde_json::Map<String, serde_json::Value>> = match &mut v {
        serde_json::Value::Object(m) => vec![m],
        serde_json::Value::Array(arr) => arr.iter_mut().filter_map(|d| d.as_object_mut()).collect(),
        _ => return raw_json(bytes.to_vec(), None),
    };
    for obj in docs {
        let mut inserts: Vec<(String, serde_json::Value)> = Vec::new();
        for field in fields {
            let Some(marker) = obj.get(field).and_then(|x| x.as_object()) else { continue };
            if marker.len() != 1 { continue; }
            let Some(r) = marker.get("__ref__").and_then(|x| x.as_str()) else { continue };
            let Some((tcol, tid)) = r.split_once('/') else { continue };
            if tcol.is_empty() || tid.is_empty() { continue; }
            if denied_internal(tcol).is_some() { continue; }
            let tstored = stored(tcol);
            let Ok(Some(tdoc)) = dbh.get(&tstored, tid).await else { continue };
            let tpol = dotted(dbname, tcol);
            if !policy.allow(auth.as_ref(), &tpol, Method::Get, Some(&tdoc)) { continue; }
            inserts.push((format!("{field}__doc"), serde_json::to_value(&tdoc).unwrap_or(serde_json::Value::Null)));
        }
        for (k, val) in inserts { obj.insert(k, val); }
    }
    match serde_json::to_vec(&v) {
        Ok(out) => raw_json(out, None),
        Err(_) => err_internal(),
    }
}

async fn get_owned(
    s: AppState,
    policy: Arc<PolicyFile>,
    auth: Option<AuthContext>,
    collection: String,
    stored: String,
    id: String,
    db: Arc<dyn Database>,
    samp: bool,
    mut ws_t: std::time::Instant,
) -> Response {
    // `collection` arrives dotted (policy namespace); `stored` stays
    // bare (driver namespace). `db` is the selected handle — never
    // re-derived here (one snapshot per request, from the caller).
    // allow was already checked on the shell; re-check on the real doc is
    // free here (µs) and keeps one authorization rule for both paths.
    match db.get(&stored, &id).await {
        Ok(maybe_doc) => {
            if samp {
                wstats::add(&wstats::G[1], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            let overlaid = s.coalescer.overlay(
                &collection,
                &id,
                maybe_doc.as_ref().map(|d| d.data.clone()),
            );
            let doc = match overlaid {
                Some(data) => Some(Doc { id: id.clone(), data }),
                None => maybe_doc,
            };
            if samp {
                wstats::add(&wstats::G[2], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            match doc {
                Some(doc) => {
                    if !policy.allow(auth.as_ref(), &collection, Method::Get, Some(&doc)) {
                        return forbidden();
                    }
                    if samp {
                        wstats::add(&wstats::G[3], ws_t.elapsed().as_nanos() as u64);
                        ws_t = std::time::Instant::now();
                    }
                    // ponytail: serialize Doc straight to bytes; the old
                    // to_value() built a throwaway Value DOM first.
                    let r = Json(doc).into_response();
                    if samp {
                        wstats::add(&wstats::G[4], ws_t.elapsed().as_nanos() as u64);
                    }
                    r
                }
                None => err(StatusCode::NOT_FOUND, "Document not found"),
            }
        }
        Err(e) => driver_or_internal(e),
    }
}

/// Conditional gzip: one expression (the app builder below must stay a
/// single `let` chain — splitting it into statements breaks Router<S>
/// inference on this axum version and surfaces as bogus AppState errors
/// at the listener sites). `on=false` returns the router untouched.
fn maybe_compress<S>(router: Router<S>, on: bool, min_bytes: u16) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    if !on {
        return router;
    }
    // gzip JSON responses, but never the live streams: compressing
    // SSE would buffer flushes and add event latency for little gain
    // (stream frames are already tiny; WS upgrades carry no body).
    // min_bytes (default 1024): gzip below ~1 KB costs more than it saves
    // (measured 13-33% overhead on small docs when clients compress).
    // Binary (SSE + file bytes) never compresses: re-gzipping
    // already-compressed bytes burns CPU for zero or negative gain.
    // ponytail: prefix match, not an allowlist copy — custom file MIME
    // types stay excluded too, with no list to keep in sync.
    router.layer(
        tower_http::compression::CompressionLayer::new().compress_when(
            tower_http::compression::predicate::SizeAbove::new(min_bytes)
                .and(tower_http::compression::predicate::NotForContentType::new("text/event-stream"))
                .and(NoBinary),
        ),
    )
}

/// Compression predicate: skip already-compressed / streaming bytes.
#[derive(Clone, Copy)]
struct NoBinary;
impl tower_http::compression::predicate::Predicate for NoBinary {
    fn should_compress<B>(&self, response: &axum::http::Response<B>) -> bool {
        let t = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        !(t.starts_with("image/")
            || t.starts_with("video/")
            || t.starts_with("audio/")
            || t == "application/octet-stream"
            || t == "application/pdf"
            || t == "application/zip"
            || t == "application/gzip")
    }
}

/// Dotted descent into a doc data map: ["a","b"] on {a:{b:1}} → Some(1).
/// Only maps are descended (arrays are values, never traversed); a
/// missing key or a non-map mid-segment resolves to None. Shared by
/// field-path GET and options.fields stripping.
fn descend_json<'a>(
    data: &'a std::collections::HashMap<String, serde_json::Value>,
    path: &[String],
) -> Option<&'a serde_json::Value> {
    let mut cur = data.get(path.first()?)?;
    for seg in &path[1..] {
        match cur {
            serde_json::Value::Object(m) => cur = m.get(seg)?,
            _ => return None,
        }
    }
    Some(cur)
}

/// Keep only the listed fields, rebuilding dotted nesting (["a.b"] on
/// {a:{b:1,c:2},z:3} → {a:{b:1}}). Empty list = full doc (backward
/// compatible). Missing fields are omitted (engine `select`
/// semantics); `id` lives on the envelope and is never stripped.
fn project_fields(
    data: &std::collections::HashMap<String, serde_json::Value>,
    fields: &[String],
) -> std::collections::HashMap<String, serde_json::Value> {
    if fields.is_empty() {
        return data.clone();
    }
    let mut out: std::collections::HashMap<String, serde_json::Value> = std::collections::HashMap::new();
    for f in fields {
        let segs: Vec<String> = f.split('.').map(|x| x.to_string()).collect();
        if segs.iter().any(|x| x.is_empty()) {
            continue;
        }
        let Some(v) = descend_json(data, &segs) else { continue };
        if segs.len() == 1 {
            out.insert(segs[0].clone(), v.clone());
            continue;
        }
        // ponytail: a colliding scalar is replaced by the object the
        // deeper field needs (last field wins the shape).
        let mut cur = out
            .entry(segs[0].clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        for seg in &segs[1..segs.len() - 1] {
            if !cur.is_object() {
                *cur = serde_json::Value::Object(serde_json::Map::new());
            }
            cur = cur
                .as_object_mut()
                .expect("just ensured object")
                .entry(seg.clone())
                .or_insert(serde_json::Value::Object(serde_json::Map::new()));
        }
        if !cur.is_object() {
            *cur = serde_json::Value::Object(serde_json::Map::new());
        }
        cur.as_object_mut()
            .expect("just ensured object")
            .insert(segs.last().expect("nonempty").clone(), v.clone());
    }
    out
}

/// Field-path GET (issue #21 B): paths try as doc + dotted field
/// descent before legacy handling. Even doc-boundary depths,
/// shallowest first (2, 4, … below `max_depth`): the first boundary
/// whose doc exists AND whose field path resolves wins. Odd-segment
/// callers pass `segs.len()` (pure projection attempt); even-segment
/// callers pass `segs.len() - 1` and only on exact-doc miss (legacy
/// doc GETs keep absolute priority). Anything unresolved returns None
/// and the caller falls back to legacy behavior — subcollection paths
/// keep working byte-for-byte, and the only behavior change is the
/// rare both-present case (a present field beats a same-named
/// subcollection list, documented).
/// AuthZ mirrors single-doc reads on the winning doc: shell pre-check
/// per boundary (fail closed), then full-doc Get + field-conds on the
/// complete data (authorize on full context, disclose the subset).
/// ETag rides the whole-doc version (projection is a pure function of
/// versioned bytes); the coalescer overlay applies before projecting.
async fn field_path_get(
    s: &AppState,
    hot: &Hot,
    dbh: std::sync::Arc<dyn hakobackend_core::Database>,
    auth: Option<AuthContext>,
    dbname: &str,
    raw_path: &str,
    headers: &HeaderMap,
    max_depth: usize,
) -> Option<Response> {
    let clean = raw_path.trim_matches('/');
    let segs: Vec<&str> = clean.split('/').filter(|x| !x.is_empty()).collect();
    if segs.len() < 3 {
        return None;
    }
    let mut depth = 2usize;
    while depth < max_depth {
        let (collpath, id, fields) = (
            segs[..depth - 1].join("/"),
            segs[depth - 1].to_string(),
            segs[depth..].iter().map(|x| x.to_string()).collect::<Vec<_>>(),
        );
        let pol = dotted(dbname, &collpath);
        let shell = Doc { id: id.clone(), data: Default::default() };
        if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::Get, Some(&shell)) {
            return Some(forbidden());
        }
        let stored_coll = stored(&collpath);
        let fetched = dbh.get(&stored_coll, &id).await.ok()?;
        if let Some(mut doc) = fetched {
            // Coalescer overlay first (same keying as the Document branch):
            // authorization judges the doc the caller would actually see.
            let ckey = dotted(dbname, &stored_coll);
            if !s.coalescer.is_empty() && s.coalescer.has(&ckey, &id) {
                if let Some(data) = s.coalescer.overlay(&ckey, &id, Some(doc.data.clone())) {
                    doc.data = data;
                }
            }
            // Whole-doc gates on the complete data (same as the list
            // per-doc filter), then disclose the projected subset.
            if !hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&doc)) {
                return Some(forbidden());
            }
            if !hot.policy.allow_fields(auth.as_ref(), &pol, Method::Get, &doc.data) {
                return Some(forbidden());
            }
            if let Some(v) = descend_json(&doc.data, &fields) {
                // ETag on the whole-doc version (see fn docs).
                if let Ok(Some(ver)) = dbh.doc_version(&stored_coll, &id).await {
                    if etag_match(headers, ver) {
                        return Some(not_modified(ver));
                    }
                }
                return Some(Json(v.clone()).into_response());
            }
            // Field missing here: keep probing deeper doc-boundaries
            // (a subcollection doc further down may resolve); only when
            // no boundary resolves does the caller fall back to the
            // legacy collection list.
        }
        depth += 2;
    }
    None
}

async fn get_or_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let samp = WSAMP.try_get().unwrap_or(false);
    let mut ws_t = std::time::Instant::now();
    // One snapshot fetch serves policy + db (a single mutex for the
    // hottest endpoint; other handlers fetch per access, ~100 ns each).
    let hot = s.hot().await;
    // Multidatabase (issue #13): one resolution up front; `pol` is the
    // policy namespace (dotted), `stored` stays the driver namespace.
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let expand_fields: Vec<String> = q.get("expand")
        .map(|v| v.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string).collect())
        .unwrap_or_default();
    match parse_collection_path(&path) {
        PathKind::Document { collection, id } => {
            if let Some(r) = denied_internal(&collection) {
                return r;
            }
            if let Some(r) = valid_names(&collection, Some(&id)) {
                return r;
            }
            let stored = stored(&collection);
            let pol = dotted(&dbname, &collection);
            // Coalescer keys are driver-namespace + db (default bare):
            // same stored+id in two DBs must not share entries.
            let ckey = dotted(&dbname, &stored);
            if samp {
                wstats::add(&wstats::G[0], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            // ponytail: shell doc for the pre-check. The id-only verdict
            // (allow_pre) defers fields branches; the definite verdict
            // (allows_without_data) decides whether the zero-decode fast
            // path may stream bytes or the owned path must decode and
            // judge row-level read rules on the stored doc (#243).
            let shell = Doc { id: id.clone(), data: Default::default() };
            if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::Get, Some(&shell)) {
                return forbidden();
            }
            let definite = hot
                .policy
                .allows_without_data(auth.as_ref(), &pol, Method::Get, Some(&shell));
            // Field-path fallback (issue #21 B): on 4+-segment paths whose
            // exact doc is missing, retry as doc + dotted field descent
            // (nested projection under subcollection docs). Legacy doc
            // GETs keep absolute priority — this only runs on miss.
            {
                let segs_now: Vec<&str> = path.trim_matches('/').split('/').filter(|x| !x.is_empty()).collect();
                if segs_now.len() >= 4 && segs_now.len() % 2 == 0
                    && match dbh.get(&stored, &id).await {
                        Ok(d) => d.is_none(),
                        Err(e) => return driver_err(e),
                    }
                {
                    if let Some(r) = field_path_get(&s, &hot, dbh.clone(), auth.clone(), &dbname, &path, &headers, segs_now.len() - 1).await {
                        return r;
                    }
                }
            }
            if samp {
                wstats::add(&wstats::G[3], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            // ETag pre-check (version probe only, no fetch): equality means
            // unchanged, so polling clients get a 304 without any decode.
            // Data-dependent read rules skip it: a 304 would confirm the
            // doc without judging its fields (#243).
            if definite {
                if let Ok(Some(v)) = dbh.doc_version(&stored, &id).await {
                    if etag_match(&headers, v) {
                        return not_modified(v);
                    }
                }
            }
            // Coalescer overlay: pending PATCHes merge over storage, so
            // read-your-write holds inside the window. Pending docs take
            // the owned path (merge needs the real body); everything else
            // streams pre-serialized bytes with zero DOM — unless the read
            // rule needs the stored fields to decide (row-level read,
            // #243), which also takes the owned path.
            let resp: Response = if !definite || (!s.coalescer.is_empty() && s.coalescer.has(&ckey, &id)) {
                get_owned(
                    s.clone(),
                    hot.policy.clone(),
                    auth.clone(),
                    pol.clone(),
                    stored.clone(),
                    id.clone(),
                    dbh.clone(),
                    samp,
                    ws_t,
                )
                .await
                .into_response()
            } else {
                match dbh.get_json(&stored, &id).await {
                    Ok(Some(raw)) => {
                        if samp {
                            wstats::add(&wstats::G[1], ws_t.elapsed().as_nanos() as u64);
                            ws_t = std::time::Instant::now();
                        }
                        let body = hakobackend_core::frame_doc_json(&id, &raw.json_inner);
                        if samp {
                            wstats::add(&wstats::G[4], ws_t.elapsed().as_nanos() as u64);
                        }
                        if let Some(v) = raw.version {
                            if etag_match(&headers, v) {
                                return not_modified(v);
                            }
                            raw_json(body, Some(v))
                        } else {
                            raw_json(body, None)
                        }
                    }
                    // Driver can't pre-serialize (or doc missing): owned fallback.
                    _ => get_owned(s.clone(), hot.policy.clone(), auth.clone(), pol.clone(), stored.clone(), id.clone(), dbh.clone(), samp, ws_t).await.into_response(),
                }
            };
            if expand_fields.is_empty() {
                resp
            } else {
                expand_refs_response(resp, dbh.clone(), &hot.policy, &auth, &dbname, &expand_fields).await
            }
        }
        PathKind::Collection { collection } => {
            if let Some(r) = denied_internal(&collection) {
                return r;
            }
            if let Some(r) = valid_names(&collection, None) {
                return r;
            }
            // Field-path GET (issue #21 B): odd-segment paths (3+) first
            // try as doc + dotted field descent, shallowest even
            // doc-boundary first. A resolving field wins; anything else
            // falls through to the legacy collection list below, so
            // subcollection listings keep working byte-for-byte.
            let segs_now: Vec<&str> = path.trim_matches('/').split('/').filter(|x| !x.is_empty()).collect();
            if let Some(r) = field_path_get(&s, &hot, dbh.clone(), auth.clone(), &dbname, &path, &headers, segs_now.len()).await {
                return r;
            }
            let stored = stored(&collection);
            let pol = dotted(&dbname, &collection);
            // Row-level read (#243): a data-dependent List verdict defers
            // (caller may see some rows) — the per-doc filter below then
            // judges List+Get on each stored doc. Definite-False denies.
            if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::List, None) {
                return forbidden();
            }
            match parse_options(&q) {
                Err(msg) => err(StatusCode::BAD_REQUEST, msg),
                Ok(opts) => {
                    if samp {
                        wstats::add(&wstats::L[0], ws_t.elapsed().as_nanos() as u64);
                        ws_t = std::time::Instant::now();
                    }
                    let shape = wstats::classify(&opts) as usize;
                    match dbh.list(&stored, &opts).await {
                    // Per-doc filter (replacement for the server.ts:233 loop): documents
                    // failing the rule are excluded from the response, with no extra N+1
                    // queries when drivers push rules into queries (phase 3).
                    // Policy sees logical names: one file serves all tenants.
                    Ok(docs) => {
                        if samp {
                            wstats::add(&wstats::L[2], ws_t.elapsed().as_nanos() as u64);
                            wstats::add(&wstats::S[shape].filter, ws_t.elapsed().as_nanos() as u64);
                            ws_t = std::time::Instant::now();
                        }
                        // ponytail: authorize on full docs first (field-conds
                        // see complete context), then disclose the projected
                        // subset. Server-side for all drivers alike; engine
                        // pushdown stays a follow-up (policy-aware planning).
                        // Row-level read (#243): both the List slot and the
                        // Get slot judge each stored doc.
                        let visible: Vec<_> = docs
                            .into_iter()
                            .filter(|d| {
                                hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(d))
                                    && hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(d))
                            })
                            .map(|mut d| {
                                if !opts.fields.is_empty() {
                                    d.data = project_fields(&d.data, &opts.fields);
                                }
                                d
                            })
                            .collect();
                        if samp {
                            wstats::add(&wstats::L[2], ws_t.elapsed().as_nanos() as u64);
                            wstats::add(&wstats::S[shape].filter, ws_t.elapsed().as_nanos() as u64);
                            ws_t = std::time::Instant::now();
                        }
                        // ponytail: direct serialization, no intermediate Value DOM.
                        let r = Json(visible).into_response();
                        if samp {
                            wstats::add(&wstats::L[3], ws_t.elapsed().as_nanos() as u64);
                            wstats::add(&wstats::S[shape].serdom, ws_t.elapsed().as_nanos() as u64);
                        }
                        if expand_fields.is_empty() {
                            r
                        } else {
                            expand_refs_response(r, dbh.clone(), &hot.policy, &auth, &dbname, &expand_fields).await
                        }
                    }
                    Err(e) => driver_or_internal(e),
                    }
                }
            }
        }
    }
}

fn incoming_doc(id: &str, body: serde_json::Value) -> Doc {
    let mut data: std::collections::HashMap<String, serde_json::Value> = match body {
        serde_json::Value::Object(m) => m.into_iter().collect(),
        _ => HashMap::new(),
    };
    // ponytail: honor an explicit body id on create (id == "") — same
    // validity rule as URL ids — and remove it from data so stored JSON
    // never carries duplicate id keys (POST storms with one id used to
    // multiply docs instead of conflicting). Non-empty id (PUT/batch
    // paths) keeps existing behavior: URL id wins, body untouched.
    let doc_id = if id.is_empty() {
        match data.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()) {
            Some(bid) if hakobackend_core::valid_doc_id(&bid) => {
                data.remove("id");
                bid
            }
            _ => id.to_string(),
        }
    } else {
        id.to_string()
    };
    Doc { id: doc_id, data }
}

// --- Index (HTTP_CONTRACT.md §index): manage simple/composite/FTS ---
//
// New shape: POST/GET/DELETE /api/indexes (+collection as field/query).
// Legacy shape (POST /api/collections/<coll>/index) handled by the shim in create().
// Policy gate: Update (schema ops = write), except list = List.

/// Detect the legacy shim: ".../`<coll>`/index" → Some(coll). Plain "index" (a real
/// collection named index) → None so it stays a document operation.
fn legacy_index_collection(path: &str) -> Option<String> {
    path.trim_matches('/').strip_suffix("/index").map(|s| s.to_string())
}

fn parse_index_spec(body: &serde_json::Value) -> Result<hakobackend_core::IndexSpec, String> {
    serde_json::from_value(body.clone()).map_err(|_| "body requires {collection, fields[], name?, unique?, kind?}".to_string())
}

async fn index_create(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let collection = match body.get("collection").and_then(|v| v.as_str()) {
        Some(c) if !c.is_empty() => c.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "collection required"),
    };
    index_create_inner(s, auth, collection, body, &dbname).await
}

/// Legacy shim: body {name, fields} (+optional kind/unique), response {success:true}.
async fn index_create_legacy(
    s: AppState,
    auth: Option<AuthContext>,
    collection: String,
    body: serde_json::Value,
    dbname: &str,
) -> Response {
    index_create_inner(s, auth, collection, body, dbname).await
}

// --- Collection schemas (#156): engine-native declaration surface.
/// Writes are Update-gated with the fields-rule fail-closed deny
/// (wave-2a pattern); reads are List-gated. Non-hako drivers reject
/// loudly (501 Unsupported from the trait default).
fn schema_coll_check(path: &str) -> Result<String, Response> {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "schema needs a collection path"));
    }
    if denied_internal(&collection).is_some() {
        return Err(err(StatusCode::FORBIDDEN, "reserved __ prefix"));
    }
    if let Some(r) = valid_names(&collection, None) {
        return Err(r);
    }
    Ok(collection)
}

async fn schema_set(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<hakobackend_core::CollectionSchema>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let collection = match schema_coll_check(&path) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) || hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    match dbh.set_schema(&stored(&collection), &body).await {
        Ok(()) => Json(serde_json::json!({ "success": true, "schema": body })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn schema_get(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let collection = match schema_coll_check(&path) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) || hot.policy.rule_is_fields(&pol, Method::List) {
        return forbidden();
    }
    match dbh.get_schema(&stored(&collection)).await {
        Ok(Some(schema)) => Json(schema).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "no schema for collection"),
        Err(e) => driver_err(e),
    }
}

async fn schema_clear(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let collection = match schema_coll_check(&path) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) || hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    match dbh.clear_schema(&stored(&collection)).await {
        Ok(()) => Json(serde_json::json!({ "success": true })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn schema_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    match dbh.list_schemas().await {
        Ok(all) => {
            // Same enumeration guard as list_collections: only names
            // whose List rule passes for this caller.
            let visible: Vec<String> = all
                .into_keys()
                .filter(|name| {
                    denied_internal(name).is_none()
                        && hot.policy.allows_without_data(auth.as_ref(), &dotted(&dbname, name), Method::List, None)
                })
                .collect();
            Json(visible).into_response()
        }
        Err(e) => driver_err(e),
    }
}

async fn index_create_inner(
    s: AppState,
    auth: Option<AuthContext>,
    collection: String,
    body: serde_json::Value,
    dbname: &str,
) -> Response {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let spec = match parse_index_spec(&body) {
        Ok(spec) => spec,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    let stored = stored(&collection);
    let _ = dbh.ensure_collection(&stored).await;
    match dbh.create_index(&stored, &spec).await {
        Ok(info) => Json(serde_json::json!({ "success": true, "index": info })).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

async fn index_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let collection = match q.get("collection").map(|s| s.as_str()) {
        Some(c) if !c.is_empty() => c.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "query ?collection= required"),
    };
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    match dbh.list_indexes(&stored(&collection)).await {
        Ok(indexes) => Json(indexes).into_response(),
                Err(e) => driver_or_internal(e),
    }
}

async fn index_drop(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let (collection, name) = match (q.get("collection"), q.get("name")) {
        (Some(c), Some(n)) if !c.is_empty() && !n.is_empty() => (c.clone(), n.clone()),
        _ => return err(StatusCode::BAD_REQUEST, "query ?collection= & ?name= required"),
    };
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    match dbh.drop_index(&stored(&collection), &name).await {
        Ok(()) => ok_true(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

async fn create(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    TimedJson(body): TimedJson<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    // Legacy compat shim: POST /api/collections/<coll>/index {name, fields}
    // (legacy backend, server.ts:193). New shape: POST /api/indexes.
    // Collections actually named "index" are accessed via the new shape.
    if let Some(collection) = legacy_index_collection(&path) {
        return index_create_legacy(s, auth, collection, body, &dbname).await;
    }
    match parse_collection_path(&path) {
        PathKind::Document { .. } => (
            StatusCode::BAD_REQUEST,
            "POST requests must target collection endpoints, not document routes.",
        )
            .into_response(),
        PathKind::Collection { collection } => {
            if let Some(r) = denied_internal(&collection) {
                return r;
            }
            if let Some(r) = valid_names(&collection, None) {
                return r;
            }
            let hot = s.hot().await;
            let dbh = match hot.db_for(&dbname) {
                Ok(h) => h,
                Err(r) => return r,
            };
            let pol = dotted(&dbname, &collection);
            let incoming = incoming_doc("", body);
            if !hot.policy.allow(auth.as_ref(), &pol, Method::Create, Some(&incoming)) {
                return forbidden();
            }
            let stored = stored(&collection);
            let _ = dbh.ensure_collection(&stored).await;
            // Atomics collapse (legacy parity) + createdAt/updatedAt stamping.
            let shell = Doc { id: incoming.id.clone(), data: Default::default() };
            let incoming = Doc {
                id: incoming.id,
                data: strip_write(
                    &hot.policy,
                    auth.as_ref(),
                    &pol,
                    Method::Create,
                    Some(&shell),
                    hakobackend_core::atomics::stamp_new(
                        hakobackend_core::atomics::resolve_for_create(incoming.data),
                    ),
                ),
            };
            if !hot.policy.allow_fields(auth.as_ref(), &pol, Method::Create, &incoming.data) {
                return forbidden();
            }
            match dbh.insert(&stored, incoming).await {
                Ok(doc) => {
                    // Gateway bus (instant lane; poller reconciles foreign writes).
                    // Dotted emit: realtime lanes partition by database.
                    realtime::emit(
                        &pol,
                        Change {
                            collection: pol.clone(),
                            id: doc.id.clone(),
                            kind: ChangeKind::Change,
                            old: None,
                            new: Some(doc.clone()),
                        },
                    );
                    Json(doc).into_response()
                }
                Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
            }
        }
    }
}

async fn put(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    TimedJson(body): TimedJson<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    write_doc(s, auth, path, body, false, skip_hint(&headers), &dbname).await
}

async fn patch(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    TimedJson(body): TimedJson<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    // ponytail: merge=true uses the same path as PUT; no manual read-modify-write.
    write_doc(s, auth, path, body, true, skip_hint(&headers), &dbname).await
}

/// Per-request read-before-write skip hint (advisory perf only, never
/// authZ): `X-Hako-Skip-RBW: 1|true`. Safe by construction — `allow` with
/// `None` decides identically for every non-Owner rule, and Owner-governed
/// writes always read (the hint is ignored there, see write_doc). Only
/// observable effect: PUT-overwrite resets `createdAt`. Header (any API
/// caller) beats cookie here: BFF cookies are browser-only, and a
/// server-set cookie would add state for zero extra trust (the hint is
/// client-asserted either way and harmless by the argument above).
fn skip_hint(headers: &HeaderMap) -> bool {
    headers
        .get("x-hako-skip-rbw")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
}

async fn write_doc(
    s: AppState,
    auth: Option<AuthContext>,
    path: String,
    body: serde_json::Value,
    merge: bool,
    skip_hint: bool,
    dbname: &str,
) -> Response {
    let samp = WSAMP.try_get().unwrap_or(false);
    let mut ws_t = std::time::Instant::now();
    match parse_collection_path(&path) {
        PathKind::Collection { .. } => (
            StatusCode::BAD_REQUEST,
            "PUT/PATCH requests must target explicit document endpoints.",
        )
            .into_response(),
        PathKind::Document { collection, id } => {
            if let Some(r) = denied_internal(&collection) {
                return r;
            }
            if let Some(r) = valid_names(&collection, Some(&id)) {
                return r;
            }
            let hot = s.hot().await;
            let dbh = match hot.db_for(dbname) {
                Ok(h) => h,
                Err(r) => return r,
            };
            let pol = dotted(dbname, &collection);
            let stored = stored(&collection);
            let ckey = dotted(dbname, &stored);
            // Policy-level read-before-write skip (PUT only): with no Owner
            // rule governing the write the old doc is pure overhead (~115us).
            // The per-request header hint joins the policy flag; both lose
            // to Owner (authZ-neutral by construction, see skip_hint).
            // PATCH merge always reads (needs the base + missing→404).
            if samp {
                wstats::add(&wstats::W[0], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            // Strips configured → the read must happen (#49 carry-over):
            // replace semantics need the stored stripped values.
            let skip_rbw = !merge
                && hot.policy.strip_fields(&pol, Method::Update).is_empty()
                && !hot.policy.needs_existing(&pol, Method::Update)
                && (skip_hint || hot.policy.skip_read_before_write(&pol, Method::Update));
            let existing = if skip_rbw {
                None
            } else {
                match dbh.get(&stored, &id).await {
                    Ok(d) => d,
                    Err(e) => return driver_err(e),
                }
            };
            if files::forged_file_meta(&body, existing.as_ref()) {
                return err(StatusCode::BAD_REQUEST, "file metadata is server-managed; use the file endpoints");
            }
            if samp {
                wstats::add(&wstats::W[1], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            // Owner rule evaluated against the existing document (who owns this data?).
            if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, existing.as_ref()) {
                return forbidden();
            }
            if samp {
                wstats::add(&wstats::W[2], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            // Legacy parity: PATCH on a missing doc is 404 (use PUT to create).
            if merge && existing.is_none() {
                return err(StatusCode::NOT_FOUND, "Document not found");
            }
            // Opt-in coalescing: eligible PATCH bodies merge into the pending
            // entry and ack now; the flusher stores once per window.
            // Atomics/dot-paths bypass (exactness, see coalesce.rs).
            if merge && s.coalesce_on {
                // No strip bypass: collections with claim strips skip the
                // coalescer (its flusher stores without re-gating).
                if hot.policy.strip_fields(&pol, Method::Update).is_empty() {
                    if let Some(obj) = body.as_object() {
                        let map: HashMap<String, serde_json::Value> =
                            obj.clone().into_iter().collect();
                        if coalesce::Coalescer::eligible(&body)
                            && s.coalescer.merge(&ckey, &id, map)
                        {
                            return ok_true();
                        }
                    }
                }
            }
            let _ = dbh.ensure_collection(&stored).await;
            let created_at = existing.as_ref().and_then(|d| d.data.get("createdAt").cloned());
            let is_new = existing.is_none();
            // Claim strips scope to the incoming delta (#49): the writer
            // can neither set nor delete stripped fields, but stored
            // values survive merge/replace (carry-over below for PUT).
            // Caller-aware strips (#243): a staff branch of an OR update
            // rule writes status/amount; the owner branch still cannot.
            let strips = hot.policy.strip_fields_for(auth.as_ref(), &pol, Method::Update, existing.as_ref());
            let existing_data = existing.as_ref().map(|d| d.data.clone());
            let mut body = incoming_doc(&id, body).data;
            for f in &strips {
                body.remove(f);
            }
            let data = if merge {
                hakobackend_core::atomics::apply_update(
                    existing.map(|d| d.data).unwrap_or_default(),
                    body,
                )
            } else {
                hakobackend_core::atomics::resolve_for_create(body)
            };
            // New doc (PUT-create): both stamps. Rewrite: preserve createdAt.
            let mut data = if is_new {
                hakobackend_core::atomics::stamp_new(data)
            } else {
                hakobackend_core::atomics::stamp_update(data, created_at)
            };
            if !merge {
                if let Some(ex) = &existing_data {
                    for f in &strips {
                        if let Some(v) = ex.get(f) {
                            data.insert(f.clone(), v.clone());
                        }
                    }
                }
            }
            // Field conditionals on the final data (incoming/merged — no read).
            if !hot.policy.allow_fields(auth.as_ref(), &pol, Method::Update, &data) {
                return forbidden();
            }
            // Merge already applied above; store the final body as-is.
            if samp {
                wstats::add(&wstats::W[3], ws_t.elapsed().as_nanos() as u64);
                ws_t = std::time::Instant::now();
            }
            match dbh.set(&stored, &id, Doc { id: id.clone(), data }, false).await {
                Ok(doc) => {
                    // Gateway bus: instant lane for subscribers (the shared
                    // poller stays as reconciler for foreign writes).
                    // Wire shape unchanged ({success:true}).
                    if samp {
                        wstats::add(&wstats::W[4], ws_t.elapsed().as_nanos() as u64);
                        ws_t = std::time::Instant::now();
                    }
                    realtime::emit(
                        &pol,
                        Change {
                            collection: pol.clone(),
                            id: id.clone(),
                            kind: ChangeKind::Change,
                            old: None,
                            new: Some(doc),
                        },
                    );
                    if samp {
                        wstats::add(&wstats::W[5], ws_t.elapsed().as_nanos() as u64);
                        ws_t = std::time::Instant::now();
                    }
                    let r = ok_true();
                    if samp {
                        wstats::add(&wstats::W[6], ws_t.elapsed().as_nanos() as u64);
                    }
                    r
                }
                Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
            }
        }
    }
}

async fn remove(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    match parse_collection_path(&path) {
        PathKind::Collection { .. } => (
            StatusCode::BAD_REQUEST,
            "DELETE requests must target explicit document endpoints.",
        )
            .into_response(),
        PathKind::Document { collection, id } => {
            if let Some(r) = denied_internal(&collection) {
                return r;
            }
            if let Some(r) = valid_names(&collection, Some(&id)) {
                return r;
            }
            let hot = s.hot().await;
            let dbh = match hot.db_for(&dbname) {
                Ok(h) => h,
                Err(r) => return r,
            };
            let pol = dotted(&dbname, &collection);
            let stored = stored(&collection);
            let existing = match dbh.get(&stored, &id).await {
                Ok(d) => d,
                Err(e) => return driver_err(e),
            };
            if !hot.policy.allow(auth.as_ref(), &pol, Method::Delete, existing.as_ref()) {
                return forbidden();
            }
            let _ = dbh.ensure_collection(&stored).await;
            // ?mode=force = legacy tombstone-only hard delete (issue #63);
            // unknown mode values reject clearly.
            let force = match q.get("mode").map(|m| m.as_str()) {
                None | Some("") => false,
                Some("force") => true,
                Some(other) => {
                    return err(
                        StatusCode::BAD_REQUEST,
                        format!("unknown delete mode {other:?}: only \"force\" is valid"),
                    )
                }
            };
            match if force {
                dbh.delete_force(&stored, &id).await
            } else {
                dbh.delete(&stored, &id).await
            } {
                Ok(_) => {
                    // Gateway bus (subscriber snapshot supplies the old doc).
                    realtime::emit(
                        &pol,
                        Change {
                            collection: pol.clone(),
                            id: id.clone(),
                            kind: ChangeKind::Remove,
                            old: None,
                            new: None,
                        },
                    );
                    ok_true()
                }
                Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
            }
        }
    }
}

// --- Batch + transaction (legacy server.ts:392-603 parity) ---
//
// One op = `{type, collection, id?, data?, options?}`. Gates run per op
// (method mapped like legacy, collection created only after the gate),
// then the whole write set applies in ONE driver transaction: all or none.
// `add` forces merge (upsert path); `set` honors `options.merge`
// (merge on a missing doc creates — Firestore parity); `update` errors
// when absent; unknown types are rejected in batch, mapped by existence
// in transaction (legacy compat).

#[derive(Debug, serde::Deserialize)]
struct BatchOpBody {
    #[serde(rename = "type")]
    op_type: String,
    collection: String,
    id: Option<String>,
    data: Option<serde_json::Value>,
    options: Option<BatchOpOptions>,
}

#[derive(Debug, serde::Deserialize, Default)]
struct BatchOpOptions {
    #[serde(default)]
    merge: bool,
}

fn op_method(op_type: &str, existed: bool, is_tx: bool) -> Method {
    match op_type {
        "get" => Method::Get,
        "delete" => Method::Delete,
        "update" => Method::Update,
        "set" => {
            if existed {
                Method::Update
            } else {
                Method::Create
            }
        }
        "add" | "create" => {
            // Existence-mapped in BOTH modes: add/create on an existing
            // doc merges as an update and must be gated as one (the old
            // batch-mode Create mapping let add dodged Update denies).
            if existed {
                Method::Update
            } else {
                Method::Create
            }
        }
        _ if is_tx => {
            if existed {
                Method::Update
            } else {
                Method::Create
            }
        }
        _ => Method::Create, // 'add' and anything else in batch mode
    }
}

/// Shared runner. Batch shapes: every op → `{id, success}`. Transaction
/// shapes: `get` → doc-or-null, writes → `{success: true}`.
///
/// Result items are small `Value`s except tx-`get` hits, which carry their
/// pre-serialized bytes (`Raw`): the response assembler writes them once
/// instead of building a throwaway Value DOM per doc + re-serializing.
/// `into_value` (re-parse) exists only for tests; production never parses.
enum OpOut {
    V(serde_json::Value),
    Raw(String),
}

impl OpOut {
    fn into_value(self) -> serde_json::Value {
        match self {
            OpOut::V(v) => v,
            OpOut::Raw(s) => serde_json::from_str(&s).unwrap_or(serde_json::Value::Null),
        }
    }
}

/// `{success:true, results:[...]}` with `Raw` fragments spliced verbatim.
/// All-small batches take the single-`Json` path exactly as before.
fn render_results(results: Vec<OpOut>) -> Response {
    if results.iter().all(|r| matches!(r, OpOut::V(_))) {
        let vs: Vec<serde_json::Value> = results.into_iter().map(OpOut::into_value).collect();
        return Json(serde_json::json!({ "success": true, "results": vs })).into_response();
    }
    let mut b = String::from("{\"success\":true,\"results\":[");
    for (i, r) in results.into_iter().enumerate() {
        if i > 0 {
            b.push(',');
        }
        match r {
            OpOut::V(v) => b.push_str(&serde_json::to_string(&v).unwrap_or_else(|_| "null".into())),
            OpOut::Raw(s) => b.push_str(&s),
        }
    }
    b.push_str("]}");
    ([(header::CONTENT_TYPE, "application/json")], b).into_response()
}

async fn run_ops(
    db: &Arc<dyn Database>,
    policy: &Arc<PolicyFile>,
    auth: Option<&AuthContext>,
    ops: Vec<BatchOpBody>,
    is_tx: bool,
    dbname: &str,
) -> Result<Vec<OpOut>, (StatusCode, String, &'static str)> {
    use hakobackend_core::{TxOp, TxOpKind};
    // Phase 1: resolve + gate each op (reads tolerate missing tables).
    // Unknown op types are rejected outright (fail-closed: an unknown type
    // must never silently become a write, e.g. dodging an Update-deny via
    // the legacy create-fallback).
    const KNOWN: &[&str] = &["get", "set", "add", "update", "delete", "create"];
    struct Gated {
        body: BatchOpBody,
        id: String,
        existed: bool,
        existing: Option<Doc>,
        stored: String,
        pol: String,
        method: Method,
    }
    let mut gated = Vec::with_capacity(ops.len());
    for op in ops {
        let t = op.op_type.to_ascii_lowercase();
        // Transaction maps any other string by existence (legacy compat);
        // batch is strict.
        let mapped_unknown = is_tx && !KNOWN.contains(&t.as_str());
        if !KNOWN.contains(&t.as_str()) && !mapped_unknown {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown op type: {}", op.op_type),
                "bad-request",
            ));
        }
        let id = op
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or((StatusCode::BAD_REQUEST, "op requires id".to_string(), "bad-request"))?;
        if denied_internal(&op.collection).is_some() {
            return Err((StatusCode::FORBIDDEN, "reserved __ prefix".to_string(), "permission-denied"));
        }
        if !hakobackend_core::valid_collection_path(&op.collection) {
            return Err((StatusCode::BAD_REQUEST, "invalid collection name".to_string(), "bad-request"));
        }
        if !hakobackend_core::valid_doc_id(&id) {
            return Err((StatusCode::BAD_REQUEST, "invalid document id".to_string(), "bad-request"));
        }
        let pol = dotted(dbname, &op.collection);
        let stored = stored(&op.collection);
        let existing = match db.get(&stored, &id).await {
            Ok(d) => d,
            Err(e) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                    "internal",
                ))
            }
        };
        let existed = existing.is_some();
        let method = op_method(&t, existed, is_tx);
        if !policy.allow(auth, &pol, method, existing.as_ref()) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Permission denied: {method:?} on {pol}/{id}"),
                "permission-denied",
            ));
        }
        let _ = db.ensure_collection(&stored).await;
        gated.push(Gated { body: op, id, existed, existing, stored, pol, method });
    }
    // Phase 2: one atomic transaction.
    if !db.capabilities().supports_transactions {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("driver {} has no transaction support", db.capabilities().driver),
            "bad-request",
        ));
    }
    // Phase 2: one atomic transaction. Put bodies are preprocessed first
    // (atomics + stamps, same as the single-write paths), so drivers store
    // exactly what they receive — no second merge inside the tx.
    // Field gates need the final data, so this loop is fallible (403
    // aborts the batch before anything is written).
    let mut tx_ops: Vec<TxOp> = Vec::with_capacity(gated.len());
    // Tx-overlay final state per touched doc, for re-judging tx reads
    // against the doc they will actually return (#243).
    let mut final_state: HashMap<(String, String), Option<Doc>> = HashMap::new();
    for g in &gated {
        let t = g.body.op_type.to_ascii_lowercase();
            let merge = match t.as_str() {
                "add" | "update" => true,
                "set" => g.body.options.as_ref().is_some_and(|o| o.merge),
                _ => g.existed,
            };
            let mut raw = g.body.data.as_ref().map(|v| incoming_doc(&g.id, v.clone()).data).unwrap_or_default();
            // Claim strips scope to the incoming delta (#49), like write_doc;
            // caller-aware under compositions (#243).
            let strips = policy.strip_fields_for(auth, &g.pol, g.method, g.existing.as_ref());
            for f in &strips {
                raw.remove(f);
            }
            {
                let raw_value = serde_json::Value::Object(raw.clone().into_iter().collect());
                if files::forged_file_meta(&raw_value, g.existing.as_ref()) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "file metadata is server-managed; use the file endpoints".to_string(),
                        "bad-request",
                    ));
                }
            }
            let created_at = g.existing.as_ref().and_then(|d| d.data.get("createdAt").cloned());
            let data = if t == "get" || t == "delete" {
                raw
            } else if merge {
                hakobackend_core::atomics::stamp_update(
                    hakobackend_core::atomics::apply_update(
                        g.existing.as_ref().map(|d| d.data.clone()).unwrap_or_default(),
                        raw,
                    ),
                    created_at,
                )
            } else if g.existed {
                hakobackend_core::atomics::stamp_update(
                    hakobackend_core::atomics::resolve_for_create(raw),
                    created_at,
                )
            } else {
                // Brand-new doc inside the batch: both stamps, like POST.
                hakobackend_core::atomics::stamp_new(hakobackend_core::atomics::resolve_for_create(raw))
            };
            // Replace-on-existing: carry stripped fields over from the
            // stored doc (writer can neither set nor delete them).
            let mut data = data;
            if t != "get" && t != "delete" && !merge && g.existed {
                if let Some(ex) = &g.existing {
                    for f in &strips {
                        if let Some(v) = ex.data.get(f) {
                            data.insert(f.clone(), v.clone());
                        }
                    }
                }
            }
            // Field conditionals on final data (no read); fail-closed 403.
            if t != "get" && t != "delete"
                && !policy.allow_fields(auth, &g.pol, g.method, &data)
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("Permission denied: fields on {}/{}", g.pol, g.id),
                    "permission-denied",
                ));
            }
            // Tx reads judge the overlay doc (earlier writes in this tx win
            // over the stored doc phase 1 gated on); writes update the map.
            let key = (g.stored.clone(), g.id.clone());
            if t == "get" {
                let effective: Option<&Doc> = match final_state.get(&key) {
                    Some(Some(d)) => Some(d),
                    Some(None) => None,
                    None => g.existing.as_ref(),
                };
                if let Some(d) = effective {
                    if !policy.allow(auth, &g.pol, Method::Get, Some(d)) {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!("Permission denied: {:?} on {}/{}", Method::Get, g.pol, g.id),
                            "permission-denied",
                        ));
                    }
                }
            } else if t == "delete" {
                final_state.insert(key, None);
            } else {
                final_state.insert(key, Some(Doc { id: g.id.clone(), data: data.clone() }));
            }
            let kind = match t.as_str() {
                "get" => TxOpKind::Read,
                "delete" => TxOpKind::Delete,
                "update" => TxOpKind::Put { merge: false, must_exist: true },
                _ if is_tx && g.existed && t != "set" && t != "add" => TxOpKind::Put { merge: false, must_exist: true },
                _ => TxOpKind::Put { merge: false, must_exist: false },
            };
            tx_ops.push(TxOp {
                collection: g.stored.clone(),
                id: g.id.clone(),
                kind,
                doc: Some(Doc { id: g.id.clone(), data }),
            });
        }
    // Reads resolve against the batch's own writes (driver overlay/tx reads).
    // (Cloned: the emit walk below reuses the preprocessed bodies.)
    let outs = db
        .run_transaction(tx_ops.clone())
        .await
        .map_err(|e| {
            (
                StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                e.to_string(),
                e.code(),
            )
        })?;
    // Gateway bus: instant lane for subscribers. Puts carry the final
    // preprocessed body, deletes only the id — subscriber snapshots
    // supply the old docs, so no extra reads here.
    for (g, t) in gated.iter().zip(tx_ops.iter()) {
        match t.kind {
            TxOpKind::Read => {}
            TxOpKind::Delete => {
                realtime::emit(
                    &g.pol,
                    Change {
                        collection: g.pol.clone(),
                        id: g.id.clone(),
                        kind: ChangeKind::Remove,
                        old: None,
                        new: None,
                    },
                );
            }
            TxOpKind::Put { .. } => {
                realtime::emit(
                    &g.pol,
                    Change {
                        collection: g.pol.clone(),
                        id: g.id.clone(),
                        kind: ChangeKind::Change,
                        old: None,
                        new: t.doc.clone(),
                    },
                );
            }
        }
    }
    // Phase 3: legacy result shapes — batch: every op → `{id, success}`;
    // transaction: `get` → doc-or-null, writes → `{success: true}`.
    // tx-get hits serialize once into Raw (no intermediate Value DOM).
    Ok(gated
        .into_iter()
        .zip(outs)
        .map(|(g, o)| {
            let t = g.body.op_type.to_ascii_lowercase();
            if !is_tx {
                OpOut::V(serde_json::json!({ "id": g.id, "success": true }))
            } else {
                match t.as_str() {
                    "get" => match o.doc {
                        Some(d) => OpOut::Raw(
                            serde_json::to_string(&d).unwrap_or_else(|_| "null".into()),
                        ),
                        None => OpOut::V(serde_json::Value::Null),
                    },
                    _ => OpOut::V(serde_json::json!({ "success": true })),
                }
            }
        })
        .collect())
}

async fn batch(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    // Legacy quirk preserved: batch failures are always 500, no code.
    let ops: Vec<BatchOpBody> = match serde_json::from_value(body.get("operations").cloned().unwrap_or_default()) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "body requires {operations[]}"),
    };
    let max_ops = s.max_batch_ops.load(std::sync::atomic::Ordering::Relaxed) as usize;
    if ops.len() > max_ops {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("too many ops (max {max_ops})"),
        );
    }
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    match run_ops(&dbh, &hot.policy, auth.as_ref(), ops, false, &dbname).await {
        Ok(results) => render_results(results),
        Err((StatusCode::INTERNAL_SERVER_ERROR, msg, _)) => err(StatusCode::INTERNAL_SERVER_ERROR, msg),
        Err((_, msg, _)) => err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn transaction(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let ops: Vec<BatchOpBody> = match serde_json::from_value(body.get("operations").cloned().unwrap_or_default()) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "body requires {operations[]}"),
    };
    let max_ops = s.max_batch_ops.load(std::sync::atomic::Ordering::Relaxed) as usize;
    if ops.len() > max_ops {
        return err_code(
            StatusCode::BAD_REQUEST,
            format!("too many ops (max {max_ops})"),
            "bad-request",
        );
    }
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    match run_ops(&dbh, &hot.policy, auth.as_ref(), ops, true, &dbname).await {
        Ok(results) => render_results(results),
        Err((status, msg, code)) => err_code(status, msg, code),
    }
}

/// Move docs between collections (archive/restore).
/// POST /api/relocate {src, dst, ids[]} -> {moved[], missing[]}.
/// Policy per id: src needs Get+Delete, dst needs Create (moved docs are
/// new homes; overwrite is operator-explicit). The engine re-checks its
/// own gate (sync-excluded/local-only/lazy-unloaded → 400, never 500).
async fn relocate(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let src = match body.get("src").and_then(|v| v.as_str()) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "body requires {src, dst, ids[]}"),
    };
    let dst = match body.get("dst").and_then(|v| v.as_str()) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "body requires {src, dst, ids[]}"),
    };
    let ids: Vec<String> = body
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(|x| x.to_string())).collect())
        .unwrap_or_default();
    let max_ops = s.max_batch_ops.load(std::sync::atomic::Ordering::Relaxed) as usize;
    if ids.len() > max_ops {
        return err(StatusCode::BAD_REQUEST, format!("too many ids (max {max_ops})"));
    }
    for col in [&src, &dst] {
        if denied_internal(col).is_some() {
            return err(StatusCode::FORBIDDEN, "reserved __ prefix");
        }
        if valid_names(col, None).is_some() {
            return err(StatusCode::BAD_REQUEST, "invalid collection name");
        }
    }
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let (stored_src, stored_dst) = (stored(&src), stored(&dst));
    let (pol_src, pol_dst) = (dotted(&dbname, &src), dotted(&dbname, &dst));
    for id in &ids {
        if valid_names(&src, Some(id)).is_some() {
            return err(StatusCode::BAD_REQUEST, "invalid doc id");
        }
        // ponytail: shell doc for the pre-check (same as single-doc
        // reads: id-only verdict first, stored-doc verdicts on the real
        // doc below).
        let shell = Doc { id: id.clone(), data: Default::default() };
        if !hot.policy.allow_pre(auth.as_ref(), &pol_src, Method::Get, Some(&shell)) {
            return forbidden();
        }
        if !hot.policy.allow_pre(auth.as_ref(), &pol_src, Method::Delete, Some(&shell)) {
            return forbidden();
        }
        if !hot.policy.allow_pre(auth.as_ref(), &pol_dst, Method::Create, Some(&shell)) {
            return forbidden();
        }
        // Real-doc gates (review H3): moved content must pass the src
        // Get/Delete row rules and the dst Create field conditions, not
        // just the shell id checks.
        match dbh.get(&stored_src, id).await {
            Ok(Some(real)) => {
                if !hot.policy.allow(auth.as_ref(), &pol_src, Method::Get, Some(&real))
                    || !hot.policy.allow(auth.as_ref(), &pol_src, Method::Delete, Some(&real))
                {
                    return forbidden();
                }
                if !hot.policy.allow_fields(auth.as_ref(), &pol_dst, Method::Create, &real.data) {
                    return forbidden();
                }
            }
            Ok(None) => {}
            Err(e) => return driver_err(e),
        }
    }
    match dbh.relocate(&stored_src, &stored_dst, &ids).await {
        Ok((moved, missing)) => {
            // Strip dst claim-bound fields from moved docs post-move:
            // the engine transplant must not smuggle stripped fields in.
            // Caller-aware per doc (#243).
            if !hot.policy.strip_fields(&pol_dst, Method::Create).is_empty() {
                for mid in &moved {
                    match dbh.get(&stored_dst, mid).await {
                        Ok(Some(mut d)) => {
                            let strips = hot.policy.strip_fields_for(auth.as_ref(), &pol_dst, Method::Create, Some(&d));
                            let before = d.data.len();
                            for f in &strips {
                                d.data.remove(f);
                            }
                            if d.data.len() != before {
                                if let Err(e) = dbh.set(&stored_dst, mid, d, false).await {
                                    return driver_err(e);
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => return driver_err(e),
                    }
                }
            }
            Json(serde_json::json!({ "moved": moved, "missing": missing })).into_response()
        }
        Err(e) => driver_err(e),
    }
}

/// Explicit load of one (usually lazy archive) collection.
/// POST /api/collections/load {collection} -> {ok}. Get gate: residency
/// management needs no more trust than reading the collection.
async fn collection_load(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    residency_op(s, auth, q, body, false).await
}

/// Explicit evict of one lazy collection (refuses non-lazy).
/// POST /api/collections/unload {collection} -> {ok}. Get gate.
async fn collection_unload(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    residency_op(s, auth, q, body, true).await
}

async fn residency_op(
    s: AppState,
    auth: Option<AuthContext>,
    q: HashMap<String, String>,
    body: serde_json::Value,
    unload: bool,
) -> Response {
    if unload {
        if let Some(r) = deny_if_read_only(&s) {
            return r;
        }
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let name = match body.get("collection").and_then(|v| v.as_str()) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => return err(StatusCode::BAD_REQUEST, "body requires {collection}"),
    };
    if denied_internal(&name).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if valid_names(&name, None).is_some() {
        return err(StatusCode::BAD_REQUEST, "invalid collection name");
    }
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let (stored_col, pol) = (stored(&name), dotted(&dbname, &name));
    let shell = Doc { id: String::new(), data: Default::default() };
    if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::Get, Some(&shell)) {
        return forbidden();
    }
    let r = if unload {
        dbh.unload_collection(&stored_col).await
    } else {
        dbh.load_collection(&stored_col).await
    };
    match r {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Archive-group collections present but not loaded.
/// GET /api/collections/unloaded -> [names]. No gate beyond routing
/// (names only, same visibility as the collection list).
async fn unloaded_list(
    State(s): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    match dbh.unloaded_collections().await {
        Ok(c) => Json(c).into_response(),
        Err(e) => driver_err(e),
    }
}

/// Driver errors to HTTP: refusal-style BadRequest stays 400 (never
/// 500), permission stays 403, everything else is a server fault.
fn driver_err(e: hakobackend_core::AppError) -> Response {
    use hakobackend_core::AppError::*;
    match e {
        BadRequest(m) => err(StatusCode::BAD_REQUEST, m),
        PermissionDenied => forbidden(),
        NotFound => err(StatusCode::NOT_FOUND, "not found"),
        AlreadyExists => err(StatusCode::BAD_REQUEST, "already exists"),
        Conflict(m) => err(StatusCode::CONFLICT, m),
        Internal(m) => err(StatusCode::INTERNAL_SERVER_ERROR, m),
        Unsupported(m) => err(StatusCode::NOT_IMPLEMENTED, m),
    }
}

/// Get-boundary fast path (#141): true when the Get slot admits every
/// doc for this caller without per-doc data (definite-true verdict:
/// Public / Auth-with-auth / matching Claim, incl. outright branches of
/// a composition). Doc-dependent rules (UidSelf, Fields) never take
/// the fast path — hits/aggregates must be filtered per doc instead.
fn get_allows_all(policy: &PolicyFile, auth: &Option<AuthContext>, pol: &str) -> bool {
    policy.allows_without_data(auth.as_ref(), pol, Method::Get, None)
}

// --- Collection group (legacy server.ts:325-362 parity) ---
//
// `GET /api/collectionGroup/:name`: every collection whose name matches the
// group (exact, path suffix, or `_` suffix) lists under a List gate, then
// each doc passes its own Get gate (resolved against the real parent path
// when the doc carries one).

async fn collection_group(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let opts = match parse_options(&q) {
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
        Ok(o) => o,
    };
    if let Some(r) = denied_internal(&name) {
        return r;
    }
    if let Some(r) = valid_names(&name, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let collections = match dbh.list_collections().await {
        Ok(c) => c,
        Err(e) => return driver_or_internal(e),
    };
    let mut out = Vec::new();
    for stored in collections {
        let logical = stored.clone();
        if denied_internal(&logical).is_some() {
            continue;
        }
        if !realtime::matches_group(&logical, &name) {
            continue;
        }
        if !hot.policy.allow(auth.as_ref(), &dotted(&dbname, &logical), Method::List, None) {
            continue;
        }
        let docs = match dbh.list(&stored, &opts).await {
            Ok(d) => d,
            Err(_) => continue,
        };
        for doc in docs {
            let doc_coll = doc
                .data
                .get("_collectionPath")
                .and_then(|v| v.as_str())
                .unwrap_or(&logical);
            // Same-db bare path (docs came from this handle) → dotted.
            // Row-level read (#243): List and Get slots both judge the doc.
            let dpol = dotted(&dbname, doc_coll);
            if hot.policy.allow(auth.as_ref(), &dpol, Method::List, Some(&doc))
                && hot.policy.allow(auth.as_ref(), &dpol, Method::Get, Some(&doc))
            {
                out.push(doc);
            }
        }
    }
    Json(out).into_response()
}

// --- Aggregates (legacy POST /api/aggregate/* parity) ---
//
// Body `{options?, group_by?, aggregations: [{type: count|sum|avg|min|max, field?, alias?}]}`.
// Key = alias, else `{type}_{field|'count'}`.sum/avg/min/max push down to
// native driver aggregation where available; the 50k reduce guard only
// applies to gateway list-reduce paths (#86). With `group_by`, the
// response is an array of `{key, <aggkey>: value…}` rows instead of the
// flat object.

#[derive(Debug, serde::Deserialize)]
struct AggBody {
    #[serde(default)]
    options: QueryOptions,
    #[serde(default)]
    group_by: Option<String>,
    #[serde(default)]
    aggregations: Vec<AggSpec>,
}

#[derive(Debug, serde::Deserialize)]
struct AggSpec {
    #[serde(rename = "type")]
    agg_type: String,
    field: Option<String>,
    alias: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct JoinBody {
    #[serde(default)]
    options: QueryOptions,
    join: hakobackend_core::JoinSpec,
}

/// Join (#88): outer rows of the path collection inner-joined against
/// `body.join.collection`. Policy: outer `List` gate (fields-ruled List
/// denied fail-closed, wave-2a); both sides then respect their own
/// `Get` boundary per doc (#141 discipline) unless the Get slot is
/// doc-independent for this caller. Drivers without a native lane
/// serve the capped gateway reduce (trait default); limit/offset slice
/// joined rows. Cursor options are rejected by the trait lanes.
async fn join_handler(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<JoinBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "join needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let spec = &body.join;
    if denied_internal(&spec.collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&spec.collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    // Row-level read (#243): data-dependent List defers to the per-row
    // filter below instead of denying the whole join.
    if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let inner_pol = dotted(&dbname, &spec.collection);
    let stored = stored(&collection);
    match dbh.join(&stored, &body.options, spec).await {
        Ok(mut rows) => {
            let outer_fast = get_allows_all(&hot.policy, &auth, &pol);
            let outer_list_fast =
                hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            let inner_fast = get_allows_all(&hot.policy, &auth, &inner_pol);
            if !outer_fast || !outer_list_fast || !inner_fast {
                rows.retain(|r| {
                    (outer_list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&r.outer)))
                        && (outer_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&r.outer)))
                        && (inner_fast || hot.policy.allow(auth.as_ref(), &inner_pol, Method::Get, Some(&r.inner)))
                });
            }
            let flat = |d: &hakobackend_core::Doc| {
                let mut m = serde_json::Map::new();
                m.insert("id".to_string(), serde_json::json!(d.id));
                for (k, v) in &d.data {
                    m.insert(k.clone(), v.clone());
                }
                serde_json::Value::Object(m)
            };
            let arr: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| serde_json::json!({ "outer": flat(&r.outer), "inner": flat(&r.inner) }))
                .collect();
            Json(serde_json::Value::Array(arr)).into_response()
        }
        Err(e) => driver_err(e),
    }
}

async fn aggregate(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<AggBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "aggregate needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    // Aggregates ignore paging (legacy passes options through to count/sum/avg).
    let mut opts = body.options.clone();
    opts.limit = None;
    opts.offset = None;
    if !get_allows_all(&hot.policy, &auth, &pol)
        || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
    {
        // Row-restricted aggregate (#141, #243): List/Get may be
        // doc-dependent — aggregates must cover only visible docs.
        // Scan the matched set (reduce cap applies), filter, reduce locally
        // with the same conventions as the driver lanes.
        match dbh.count(&stored, &opts).await {
            Ok(n) if n > realtime::MAX_AGG_SCAN_DOCS => {
                return err(StatusCode::BAD_REQUEST, "collection too large to reduce: narrow with filters");
            }
            Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
            _ => {}
        }
        let mut scan_opts = opts.clone();
        scan_opts.fields = Vec::new();
        scan_opts.order_by = Vec::new();
        let docs = match dbh.list(&stored, &scan_opts).await {
            Ok(d) => d,
            Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
        };
        let visible: Vec<hakobackend_core::Doc> = docs
            .into_iter()
            .filter(|d| {
                hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(d))
                    && hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(d))
            })
            .collect();
        if let Some(group_field) = body.group_by.as_deref().filter(|f| !f.is_empty()) {
            if body.aggregations.is_empty() {
                return err(StatusCode::BAD_REQUEST, "group_by needs at least one aggregation");
            }
            let mut ops: Vec<AggOp> = Vec::new();
            let mut keys: Vec<String> = Vec::new();
            for agg in &body.aggregations {
                let t = agg.agg_type.to_ascii_lowercase();
                let op = match t.as_str() {
                    "count" => AggOp::Count,
                    "sum" | "avg" | "min" | "max" | "count_distinct" => {
                        let f = match agg.field.as_deref().filter(|f| !f.is_empty()) {
                            Some(f) => f.to_string(),
                            None => return err(StatusCode::BAD_REQUEST, format!("{t} needs a field")),
                        };
                        match t.as_str() {
                            "sum" => AggOp::Sum(f),
                            "avg" => AggOp::Avg(f),
                            "min" => AggOp::Min(f),
                            "count_distinct" => AggOp::CountDistinct(f),
                            _ => AggOp::Max(f),
                        }
                    }
                    _ => return err(StatusCode::BAD_REQUEST, format!("unknown aggregation: {}", agg.agg_type)),
                };
                keys.push(agg.alias.clone().unwrap_or_else(|| op.key()));
                ops.push(op);
            }
            let rows = hakobackend_core::conformance::group_reduce(&visible, group_field, &ops);
            let arr: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|r| {
                    let mut m = serde_json::Map::new();
                    m.insert("key".to_string(), r.key);
                    for (k, v) in keys.iter().zip(r.values.iter()) {
                        m.insert(k.clone(), serde_json::json!(v));
                    }
                    serde_json::Value::Object(m)
                })
                .collect();
            return Json(serde_json::Value::Array(arr)).into_response();
        }
        let mut result2 = serde_json::Map::new();
        for agg in &body.aggregations {
            let t = agg.agg_type.to_ascii_lowercase();
            let key = agg.alias.clone().unwrap_or_else(|| match t.as_str() {
                "count" => "count_count".to_string(),
                _ => format!("{t}_{}", agg.field.as_deref().unwrap_or("count")),
            });
            let value = match t.as_str() {
                "count" => serde_json::json!(visible.len()),
                "sum" | "avg" | "min" | "max" | "count_distinct" => {
                    let field = match agg.field.as_deref().filter(|f| !f.is_empty()) {
                        Some(f) => f,
                        None => return err(StatusCode::BAD_REQUEST, format!("{t} needs a field")),
                    };
                    if t == "count_distinct" {
                        serde_json::json!(hakobackend_core::distinct_count(
                            visible.iter().filter_map(|d| d.data.get(field))
                        ))
                    } else {
                        let nums: Vec<f64> = visible
                            .iter()
                            .filter_map(|d| d.data.get(field).and_then(hakobackend_core::agg_number))
                            .collect();
                        serde_json::json!(match t.as_str() {
                            "sum" => nums.iter().sum::<f64>(),
                            "avg" => {
                                if nums.is_empty() {
                                    0.0
                                } else {
                                    nums.iter().sum::<f64>() / nums.len() as f64
                                }
                            }
                            "min" => nums.iter().copied().fold(f64::INFINITY, f64::min),
                            _ => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                        })
                    }
                }
                _ => return err(StatusCode::BAD_REQUEST, format!("unknown aggregation: {}", agg.agg_type)),
            };
            result2.insert(key, value);
        }
        return Json(serde_json::Value::Object(result2)).into_response();
    }
    // Grouped form (#86): rows of {key, <aggkey>: value}. The grouped
    // path is a gateway list-reduce on every driver today (no native
    // grouped aggregation in the pinned engine — arrives with #85), so
    // the 50k reduce guard applies here unconditionally.
    if let Some(group_field) = body.group_by.as_deref().filter(|f| !f.is_empty()) {
        if body.aggregations.is_empty() {
            return err(StatusCode::BAD_REQUEST, "group_by needs at least one aggregation");
        }
        let mut ops: Vec<AggOp> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for agg in &body.aggregations {
            let t = agg.agg_type.to_ascii_lowercase();
            let op = match t.as_str() {
                "count" => AggOp::Count,
                "sum" | "avg" | "min" | "max" | "count_distinct" => {
                    let f = match agg.field.as_deref().filter(|f| !f.is_empty()) {
                        Some(f) => f.to_string(),
                        None => return err(StatusCode::BAD_REQUEST, format!("{t} needs a field")),
                    };
                    match t.as_str() {
                        "sum" => AggOp::Sum(f),
                        "avg" => AggOp::Avg(f),
                        "min" => AggOp::Min(f),
                        "count_distinct" => AggOp::CountDistinct(f),
                        _ => AggOp::Max(f),
                    }
                }
                _ => return err(StatusCode::BAD_REQUEST, format!("unknown aggregation: {}", agg.agg_type)),
            };
            keys.push(agg.alias.clone().unwrap_or_else(|| op.key()));
            ops.push(op);
        }
        match dbh.count(&stored, &opts).await {
            Ok(n) if n > realtime::MAX_AGG_SCAN_DOCS => {
                return err(StatusCode::BAD_REQUEST, "collection too large to reduce: narrow with filters");
            }
            Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
            _ => {}
        }
        return match dbh.group_aggregation(&stored, group_field, &ops, &opts).await {
            Ok(rows) => {
                let arr: Vec<serde_json::Value> = rows
                    .into_iter()
                    .map(|r| {
                        let mut m = serde_json::Map::new();
                        m.insert("key".to_string(), r.key);
                        for (k, v) in keys.iter().zip(r.values.iter()) {
                            m.insert(k.clone(), serde_json::json!(v));
                        }
                        serde_json::Value::Object(m)
                    })
                    .collect();
                Json(serde_json::Value::Array(arr)).into_response()
            }
            Err(e) => err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
        };
    }
    let mut result = serde_json::Map::new();
    for agg in body.aggregations {
        let t = agg.agg_type.to_ascii_lowercase();
        let key = agg.alias.clone().unwrap_or_else(|| match t.as_str() {
            "count" => "count_count".to_string(),
            _ => format!("{t}_{}", agg.field.as_deref().unwrap_or("count")),
        });
        let value = match t.as_str() {
            "count" => match dbh.count(&stored, &opts).await {
                Ok(n) => serde_json::json!(n),
                Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
            },
            "sum" | "avg" | "min" | "max" | "count_distinct" => {
                let field = match agg.field.as_deref().filter(|f| !f.is_empty()) {
                    Some(f) => f,
                    None => return err(StatusCode::BAD_REQUEST, format!("{t} needs a field")),
                };
                // Reduce guard (#86): only gateway list-reduce paths list
                // into RAM — refuse past the cap there. Native-aggregation
                // drivers (hako) aggregate engine-side and never fetch,
                // so the guard must not refuse them.
                if !dbh.capabilities().supports_native_aggregation {
                    match dbh.count(&stored, &opts).await {
                        Ok(n) if n > realtime::MAX_AGG_SCAN_DOCS => {
                            return err(
                                StatusCode::BAD_REQUEST,
                                "collection too large to reduce: narrow with filters",
                            )
                        }
                        Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
                        _ => {}
                    }
                }
                let r = match t.as_str() {
                    "sum" => dbh.sum(&stored, field, &opts).await,
                    "avg" => dbh.avg(&stored, field, &opts).await,
                    "min" => dbh.min(&stored, field, &opts).await,
                    "count_distinct" => dbh.count_distinct(&stored, field, &opts).await,
                    _ => dbh.max(&stored, field, &opts).await,
                };
                match r {
                    Ok(n) => serde_json::json!(n),
                    Err(e) => return err(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string()),
                }
            }
            _ => return err(StatusCode::BAD_REQUEST, format!("unknown aggregation: {}", agg.agg_type)),
        };
        result.insert(key, value);
    }
    Json(serde_json::Value::Object(result)).into_response()
}

// --- Bulk query mutation (#103) ---
//
// POST /api/patch-where/{collection} {options:{filters}, patch:{...}}
// POST /api/delete-where/{collection} {options:{filters}}
// Only `filters` of options apply (paging/order/cursors ignored,
// documented). Fail-closed gating: List gate on the collection, then a
// per-doc Update/Delete gate over the pre-check match list — any denied
// doc rejects the whole request before anything is applied. Plain
// patch fields only: __type__ atomics are rejected (single-doc PATCH
// resolves them per doc).

#[derive(Debug, serde::Deserialize)]
struct PatchWhereBody {
    #[serde(default)]
    options: QueryOptions,
    patch: serde_json::Value,
}

#[derive(Debug, serde::Deserialize)]
struct DeleteWhereBody {
    #[serde(default)]
    options: QueryOptions,
}

fn json_has_sentinel(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(m) => m.contains_key("__type__") || m.values().any(json_has_sentinel),
        serde_json::Value::Array(a) => a.iter().any(json_has_sentinel),
        _ => false,
    }
}

async fn patch_where_handler(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<PatchWhereBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "patch-where needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if !body.patch.is_object() {
        return err(StatusCode::BAD_REQUEST, "patch must be a JSON object");
    }
    if json_has_sentinel(&body.patch) {
        return err(StatusCode::BAD_REQUEST, "patch-where does not resolve __type__ atomics; use single-doc PATCH per document");
    }
    if files::forged_file_meta(&body.patch, None) {
        return err(StatusCode::BAD_REQUEST, "patch-where cannot set file metadata; use the file endpoints");
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let filters_q = QueryOptions { filters: body.options.filters.clone(), ..Default::default() };
    let matched = match dbh.list(&stored, &filters_q).await {
        Ok(docs) => docs,
        Err(e) => return driver_err(e),
    };
    // Strip claim-bound fields from the patch itself (same discipline
    // as single-doc writes), then gate every matched doc on the merged
    // result — bulk patch must not bypass fields: rules. One patch
    // serves every matched doc, so strip the union of the per-doc
    // caller-aware strips (#243).
    let mut patch = body.patch.clone();
    if let Some(obj) = patch.as_object_mut() {
        let mut strip_all: Vec<String> = Vec::new();
        if matched.is_empty() {
            strip_all = hot.policy.strip_fields(&pol, Method::Update);
        } else {
            for d in &matched {
                for f in hot.policy.strip_fields_for(auth.as_ref(), &pol, Method::Update, Some(d)) {
                    if !strip_all.contains(&f) {
                        strip_all.push(f);
                    }
                }
            }
        }
        for f in strip_all {
            obj.remove(&f);
        }
    }
    for d in &matched {
        if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, Some(d)) {
            return forbidden();
        }
        let mut merged = d.data.clone();
        if let Some(pobj) = patch.as_object() {
            for (k, v) in pobj {
                merged.insert(k.clone(), v.clone());
            }
        }
        if !hot.policy.allow_fields(auth.as_ref(), &pol, Method::Update, &merged) {
            return forbidden();
        }
    }
    let matched_n = matched.len() as u64;
    match dbh.patch_where(&stored, &body.options.filters, &patch).await {
        Ok(n) => Json(serde_json::json!({ "matched": matched_n, "applied": n })).into_response(),
        Err(e) => driver_err(e),
    }
}

async fn delete_where_handler(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<DeleteWhereBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "delete-where needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let filters_q = QueryOptions { filters: body.options.filters.clone(), ..Default::default() };
    let matched = match dbh.list(&stored, &filters_q).await {
        Ok(docs) => docs,
        Err(e) => return driver_err(e),
    };
    for d in &matched {
        if !hot.policy.allow(auth.as_ref(), &pol, Method::Delete, Some(d)) {
            return forbidden();
        }
    }
    let matched_n = matched.len() as u64;
    match dbh.delete_where(&stored, &body.options.filters).await {
        Ok(n) => Json(serde_json::json!({ "matched": matched_n, "applied": n })).into_response(),
        Err(e) => driver_err(e),
    }
}

// --- Vector KNN: uniform contract, native-or-exact serving ---
//
// Over HTTP a vector field is a JSON array of numbers, period. The hako
// driver encodes matching float arrays to Binary LE-f32 at write time
// (the only shape its vector hook indexes); other drivers store the
// array as-is and serve the gateway exact scan over it. Scores are
// exact metric distances in both paths (lower is nearer).

#[derive(Debug, serde::Deserialize)]
struct VectorIndexBody {
    collection: String,
    field: String,
    dim: u32,
    #[serde(default)]
    metric: Option<String>,
    /// Popcount stage-1 (#190); omitted = int8 stage-1.
    #[serde(default)]
    binary_stage1: bool,
    /// HNSW knobs (#87); omitted = engine defaults. 0 is rejected 400.
    #[serde(default)]
    m: Option<u32>,
    #[serde(default)]
    ef_construction: Option<u32>,
    #[serde(default)]
    ef_search: Option<u32>,
}

fn parse_vector_metric(raw: Option<&str>) -> Result<hakobackend_core::VectorMetric, Response> {
    use hakobackend_core::VectorMetric;
    match raw.unwrap_or("cosine") {
        "cosine" => Ok(VectorMetric::Cosine),
        "l2" => Ok(VectorMetric::L2),
        "inner_product" | "innerproduct" | "ip" => Ok(VectorMetric::InnerProduct),
        other => Err(err(
            StatusCode::BAD_REQUEST,
            format!("unknown vector metric '{other}' (cosine|l2|inner_product)"),
        )),
    }
}

async fn vector_index_create(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<VectorIndexBody>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let collection = body.collection.trim().to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "collection required");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "field required");
    }
    if body.dim == 0 || body.dim > 4096 {
        return err(
            StatusCode::BAD_REQUEST,
            format!("vector dim {} out of range 1..=4096", body.dim),
        );
    }
    let metric = match parse_vector_metric(body.metric.as_deref()) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    let stored = stored(&collection);
    let _ = dbh.ensure_collection(&stored).await;
    // HNSW knobs: zero is never meaningful — loud 400 here (and in the
    // hako adapter) instead of a silent engine clamp.
    for (name, v) in [("m", body.m), ("ef_construction", body.ef_construction), ("ef_search", body.ef_search)] {
        if v == Some(0) {
            return err(StatusCode::BAD_REQUEST, format!("vector {name} must be >= 1"));
        }
    }
    let field = body.field.clone();
    let spec = hakobackend_core::VectorIndexSpec {
        field: body.field,
        dim: body.dim,
        metric,
        binary_stage1: body.binary_stage1,
        m: body.m,
        ef_construction: body.ef_construction,
        ef_search: body.ef_search,
    };
    match dbh.create_vector_index(&stored, &spec).await {
        Ok(info) => {
            // Readiness at create time (#87): backfill usually still runs;
            // clients poll GET /api/vector-index instead of blind retries.
            let ready = dbh.vector_index_ready(&stored, &field).await.unwrap_or(false);
            Json(serde_json::json!({ "success": true, "index": info, "ready": ready })).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

/// `GET /api/vector-index?collection=&field=` → `{collection, field, ready}`
/// (#87): is the vector index built/searchable yet?
async fn vector_index_status(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let collection = q.get("collection").cloned().unwrap_or_default();
    let field = q.get("field").cloned().unwrap_or_default();
    if collection.is_empty() || field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "collection and field required");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    match dbh.vector_index_ready(&stored, &field).await {
        Ok(ready) => Json(serde_json::json!({ "collection": collection, "field": field, "ready": ready })).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct VectorSearchBody {
    field: String,
    query: Vec<f64>,
    #[serde(default)]
    k: Option<usize>,
    #[serde(default)]
    metric: Option<String>,
    /// Admission filters (#87): only `filters` ride the filtered lane;
    /// present (even empty) selects `vector_search_filtered`.
    #[serde(default)]
    filters: Option<QueryOptions>,
    /// Distance cap (#87): keep hits with exact distance <= cap.
    #[serde(default)]
    max_distance: Option<f64>,
}

async fn vector_search(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<VectorSearchBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "vector-search needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "field required");
    }
    if body.query.is_empty() {
        return err(StatusCode::BAD_REQUEST, "query needs >= 1 float");
    }
    if body.query.iter().any(|f| !f.is_finite()) {
        return err(StatusCode::BAD_REQUEST, "query must be finite floats");
    }
    let k = body.k.unwrap_or(10);
    if k == 0 || k > hakobackend_core::MAX_VECTOR_K {
        return err(
            StatusCode::BAD_REQUEST,
            format!("k out of range 1..={}", hakobackend_core::MAX_VECTOR_K),
        );
    }
    let metric = match parse_vector_metric(body.metric.as_deref()) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    // The scan cap lives in the driver's default method (count-guard);
    // native drivers override vector_search and never list, so no
    // handler-side guard is needed here.
    let query: Vec<f32> = body.query.iter().map(|f| *f as f32).collect();
    // Filtered lane (#87) when the caller asks for admission filters or a
    // distance cap; plain bodies keep the unfiltered native lane.
    if let Some(cap) = body.max_distance {
        if !cap.is_finite() || cap < 0.0 {
            return err(StatusCode::BAD_REQUEST, "max_distance must be a finite number >= 0");
        }
    }
    let result = dispatch_vector_search(&dbh, &stored, &body.field, query, k, metric, body.filters, body.max_distance).await;
    match result {
        Ok(mut hits) => {
            let get_fast = get_allows_all(&hot.policy, &auth, &pol);
            let list_fast = hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            if !get_fast || !list_fast {
                hits.retain(|h| {
                    (list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

/// Shared vector dispatch (#130): filtered lane when admission filters
/// or a distance cap are present, plain native lane otherwise.
async fn dispatch_vector_search(
    dbh: &Arc<dyn Database>,
    stored: &str,
    field: &str,
    query: Vec<f32>,
    k: usize,
    metric: hakobackend_core::VectorMetric,
    filters: Option<QueryOptions>,
    max_distance: Option<f64>,
) -> Result<Vec<hakobackend_core::ScoredDoc>, hakobackend_core::AppError> {
    match (filters, max_distance) {
        (Some(f), d) => dbh.vector_search_filtered(stored, field, &query, k, metric, &f, d).await,
        (None, Some(d)) => {
            dbh.vector_search_filtered(stored, field, &query, k, metric, &QueryOptions::default(), Some(d)).await
        }
        (None, None) => dbh.vector_search(stored, field, &query, k, metric).await,
    }
}

#[derive(Debug, serde::Deserialize)]
struct VectorSearchTextBody {
    field: String,
    text: String,
    k: Option<usize>,
    metric: Option<String>,
    #[serde(default)]
    filters: Option<QueryOptions>,
    #[serde(default)]
    max_distance: Option<f64>,
}

/// Text variant (#130): embed the query server-side (after the policy
/// check, so unauthorized callers never spend a model call), then run
/// the identical dispatch as numeric search.
async fn vector_search_text(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<VectorSearchTextBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "vector-search-text needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "field required");
    }
    if body.text.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "text required");
    }
    let k = body.k.unwrap_or(10);
    if k == 0 || k > hakobackend_core::MAX_VECTOR_K {
        return err(
            StatusCode::BAD_REQUEST,
            format!("k out of range 1..={}", hakobackend_core::MAX_VECTOR_K),
        );
    }
    let metric = match parse_vector_metric(body.metric.as_deref()) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    if let Some(cap) = body.max_distance {
        if !cap.is_finite() || cap < 0.0 {
            return err(StatusCode::BAD_REQUEST, "max_distance must be a finite number >= 0");
        }
    }
    let Some(embed) = &hot.embed else {
        return err(StatusCode::BAD_REQUEST, "server-side embedding is not configured (set [embed] url)");
    };
    let query = match embed.embed_one(&body.text).await {
        Ok(v) => v,
        Err(f) => return err_code(StatusCode::BAD_GATEWAY, f.to_string(), f.code()),
    };
    let stored = stored(&collection);
    match dispatch_vector_search(&dbh, &stored, &body.field, query, k, metric, body.filters, body.max_distance).await {
        Ok(mut hits) => {
            let get_fast = get_allows_all(&hot.policy, &auth, &pol);
            let list_fast = hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            if !get_fast || !list_fast {
                hits.retain(|h| {
                    (list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct VectorSearchBatchBody {
    field: String,
    queries: Vec<Vec<f64>>,
    #[serde(default)]
    k: Option<usize>,
    #[serde(default)]
    metric: Option<String>,
}

/// Batch KNN (#106): one hit list per query vector, input order.
async fn vector_search_batch(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<VectorSearchBatchBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "vector-search-batch needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "field required");
    }
    if body.queries.iter().any(|v| v.is_empty() || v.iter().any(|f| !f.is_finite())) {
        return err(StatusCode::BAD_REQUEST, "each query needs >= 1 finite floats");
    }
    let k = body.k.unwrap_or(10);
    if k == 0 || k > hakobackend_core::MAX_VECTOR_K {
        return err(StatusCode::BAD_REQUEST, format!("k out of range 1..={}", hakobackend_core::MAX_VECTOR_K));
    }
    let metric = match parse_vector_metric(body.metric.as_deref()) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let queries: Vec<Vec<f32>> = body.queries.iter().map(|v| v.iter().map(|f| *f as f32).collect()).collect();
    match dbh.vector_search_batch(&stored, &body.field, &queries, k, metric).await {
        Ok(mut hits) => {
            let get_fast = get_allows_all(&hot.policy, &auth, &pol);
            let list_fast = hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            if !get_fast || !list_fast {
                for list in &mut hits {
                    list.retain(|h| {
                        (list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&h.doc)))
                            && (get_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&h.doc)))
                    });
                }
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct ExplainBody {
    #[serde(default)]
    options: QueryOptions,
}

#[derive(Debug, serde::Deserialize)]
struct HqlBody {
    script: String,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

/// HQL execution (#203): classify every statement with the engine parser,
/// policy-gate reads/mutations by slot, then execute as one engine call.
/// Read rows are post-filtered by the Get slot exactly like list reads.
/// Field-scoped and strip-guarded mutation rules are refused (403) —
/// field conditions/stripping are REST-handler concerns, so use REST for
/// field-controlled writes. Mutation scripts 503 under `read_only`
/// (#208, REST parity), and every statement's collection/id names pass
/// the same `valid_names` charset gate as REST routes. Two-layer close
/// (#211): the server kill-switch (`hql_enabled = false`) answers 404
/// for every caller, and the policy `[hql] execute` rule gates callers
/// before classify (403) — both before any statement runs.
/// `?db=` selects the database like every other route.
async fn hql_handler(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<HqlBody>,
) -> impl IntoResponse {
    use hakobackend_core::HqlStmtKind;
    let audit_uid = auth.as_ref().map(|a| a.uid.clone()).unwrap_or_else(|| "anon".to_string());
    let caller_ip = audit_ip(&headers, s.limits.trust_proxy);
    // Kill-switch (#211): operator-closed endpoint answers 404 for every
    // caller — indistinguishable from an unmounted route, policy and
    // admin included. Audited like every other refusal (0 statements:
    // nothing was classified). Checked BEFORE the size guard: a closed
    // endpoint must not leak its existence through a 400 on big scripts.
    if !s.hql_enabled.load(std::sync::atomic::Ordering::Relaxed) {
        audit::hql_exec(&audit_uid, &caller_ip, 0, 0, false);
        return err(StatusCode::NOT_FOUND, "not found");
    }
    if body.script.chars().count() > 65_536 {
        return err(StatusCode::BAD_REQUEST, "hql script too large");
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    // Policy execute gate (#211): per-caller permission to run scripts at
    // all, before classify (no parse oracle for denied callers). The
    // per-statement slot gates below still apply afterwards.
    if !hot.policy.allow_hql(auth.as_ref(), &dbname) {
        audit::hql_exec(&audit_uid, &caller_ip, 0, 0, false);
        return forbidden();
    }
    let stmts = match dbh.hql_classify(&body.script).await {
        Ok(v) => v,
        Err(e) => return driver_err(e),
    };
    if stmts.is_empty() {
        return err(StatusCode::BAD_REQUEST, "empty hql script");
    }
    if stmts.len() > 100 {
        return err(StatusCode::BAD_REQUEST, "hql script has too many statements");
    }
    // Read-only maintenance mode (#208): REST write handlers 503 before
    // any policy work; a mutation-bearing script does the same here.
    // Reads (and BEGIN/COMMIT markers alone) still execute.
    let has_mutation = stmts.iter().any(|i| {
        matches!(
            i.kind,
            HqlStmtKind::Insert | HqlStmtKind::Update | HqlStmtKind::Delete | HqlStmtKind::Upsert
                // 0.26.11: DDL mutates engine state (schema/index
                // definitions) outside the document write slots — maintenance
                // mode must refuse it just like a document write (#260).
                | HqlStmtKind::SchemaAdmin | HqlStmtKind::IndexAdmin
        )
    });
    if has_mutation {
        if let Some(r) = deny_if_read_only(&s) {
            audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
            return r;
        }
    }
    let mut read_colls: Vec<String> = Vec::new();
    let mut distinct: Vec<String> = Vec::new();
    for info in &stmts {
        if !info.collection.is_empty() {
            if let Some(r) = denied_internal(&info.collection) {
                return r;
            }
            // Name charset gate (#208): identical to REST routes, so
            // quoted HQL identifiers cannot reach REST-forbidden names
            // (dotted names would also resolve policy in the wrong
            // namespace). Literal point-read/INSERT ids ride along.
            if let Some(r) = valid_names(&info.collection, info.doc_id.as_deref()) {
                return r;
            }
            if !distinct.contains(&info.collection) {
                distinct.push(info.collection.clone());
            }
        }
        let pol = dotted(&dbname, &info.collection);
        match info.kind {
            HqlStmtKind::Select | HqlStmtKind::Traverse | HqlStmtKind::Match | HqlStmtKind::Near | HqlStmtKind::Hybrid => {
                if !info.collection.is_empty() {
                    // Traverse/Match also touch their `via` edge collection
                    // (classified as a second read info for the same kind).
                    if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::List, None)
                    {
                        audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                        return forbidden();
                    }
                    if !read_colls.contains(&info.collection) {
                        read_colls.push(info.collection.clone());
                    }
                }
            }
            HqlStmtKind::PointRead => {
                if !read_colls.contains(&info.collection) {
                    read_colls.push(info.collection.clone());
                }
            }
            // A join reads TWO collections (#231): the driver classifies
            // both sides, so both take the List gate here. Missing one
            // would let a join read a collection the caller may not read.
            HqlStmtKind::Join => {
                if !info.collection.is_empty() {
                    if !hot.policy.allow_pre(auth.as_ref(), &pol, Method::List, None)
                    {
                        audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                        return forbidden();
                    }
                    if !read_colls.contains(&info.collection) {
                        read_colls.push(info.collection.clone());
                    }
                }
            }
            // Mutation gates (#208): slot allow on auth context alone
            // (REST parity for public/auth/claim rules; UidSelf needs the
            // doc id and fails closed with no resource). Fields-ruled
            // slots refuse (per-field conditions need final write data)
            // and strip-guarded slots refuse (REST drops !fields from
            // the write; engine writes cannot be stripped here).
            HqlStmtKind::Insert => {
                if !hot.policy.allow(auth.as_ref(), &pol, Method::Create, None)
                    || hot.policy.rule_is_fields(&pol, Method::Create)
                    || !hot.policy.strip_fields(&pol, Method::Create).is_empty()
                {
                    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                    return forbidden();
                }
            }
            HqlStmtKind::Update => {
                if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None)
                    || hot.policy.rule_is_fields(&pol, Method::Update)
                    || !hot.policy.strip_fields(&pol, Method::Update).is_empty()
                {
                    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                    return forbidden();
                }
            }
            HqlStmtKind::Delete => {
                if !hot.policy.allow(auth.as_ref(), &pol, Method::Delete, None)
                    || hot.policy.rule_is_fields(&pol, Method::Delete)
                    || !hot.policy.strip_fields(&pol, Method::Delete).is_empty()
                {
                    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                    return forbidden();
                }
            }
            // An upsert inserts OR updates (#231): both write slots must
            // allow it — a collection that may be created but not updated
            // refuses the upsert (the conflict branch would write).
            HqlStmtKind::Upsert => {
                if !hot.policy.allow(auth.as_ref(), &pol, Method::Create, None)
                    || hot.policy.rule_is_fields(&pol, Method::Create)
                    || !hot.policy.strip_fields(&pol, Method::Create).is_empty()
                    || !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None)
                    || hot.policy.rule_is_fields(&pol, Method::Update)
                    || !hot.policy.strip_fields(&pol, Method::Update).is_empty()
                {
                    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                    return forbidden();
                }
            }
            HqlStmtKind::Begin | HqlStmtKind::Commit | HqlStmtKind::Rollback => {}
            // 0.26.11 DDL (#754/#755): the engine has no ACL for schema/index
            // operations, so this gateway is the only policy boundary. Admin-only,
            // independent of the target collection's document slots; SHOW is
            // metadata disclosure, SET/CLEAR/CREATE/DROP mutate engine state.
            HqlStmtKind::SchemaAdmin | HqlStmtKind::IndexAdmin => {
                if !is_admin(auth.as_ref(), &s.admin_uids) {
                    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
                    return forbidden();
                }
            }
            // EXPLAIN recursed into the inner read at classify time, so that
            // read already took its List/Get gates above; nothing extra here.
            HqlStmtKind::Explain => {}
        }
    }
    // Per-row Get filtering needs one read collection to filter against.
    // Multi-collection read scripts require unrestricted Get on every read
    // collection; otherwise refuse before anything executes.
    //
    // A JOIN is always a multi-collection read (#231): its row is a JOINED
    // row (the outer document + the inner document's fields), not a
    // document, so the per-row Get filter cannot judge it. A self-join
    // (one collection on both sides) would otherwise slip into the
    // single-collection path and expose the inner side's fields under a
    // per-document rule — so the join takes the strict path.
    let has_join = stmts.iter().any(|i| i.kind == HqlStmtKind::Join);
    let filter_coll: Option<String> = if read_colls.is_empty() {
        None
    } else if distinct.len() == 1 && !has_join {
        Some(read_colls[0].clone())
    } else {
        for c in &read_colls {
            let cpol = dotted(&dbname, c);
            if !get_allows_all(&hot.policy, &auth, &cpol)
                || !hot.policy.allows_without_data(auth.as_ref(), &cpol, Method::List, None)
            {
                return err(
                    StatusCode::FORBIDDEN,
                    "multi-collection HQL scripts require unrestricted Get rules on read collections",
                );
            }
        }
        None
    };
    let rows = match dbh.hql_execute(&body.script, body.params.unwrap_or(serde_json::Value::Null)).await {
        Ok(r) => r,
        Err(e) => {
            audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), 0, false);
            return driver_err(e);
        }
    };
    if rows.len() > 10_000 {
        audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), rows.len(), false);
        return err(StatusCode::BAD_REQUEST, "hql result too large; narrow the query");
    }
    let visible: Vec<serde_json::Value> = match &filter_coll {
        None => rows,
        Some(coll) => {
            let pol = dotted(&dbname, coll);
            // Fast path (#208): when List+Get admit every doc for this
            // caller (public/auth/claim), skip the per-row Doc clone —
            // same shortcut the join/explain handlers take. Doc-dependent
            // rules (UidSelf/Fields) keep the per-row filter.
            if get_allows_all(&hot.policy, &auth, &pol)
                && hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
            {
                rows
            } else {
                rows.into_iter()
                    .filter(|row| {
                        let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let data: std::collections::HashMap<String, serde_json::Value> = row
                            .as_object()
                            .map(|o| {
                                o.iter()
                                    .filter(|(k, _)| k.as_str() != "id")
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let doc = Doc { id, data };
                        hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&doc))
                            && hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&doc))
                    })
                    .collect()
            }
        }
    };
    audit::hql_exec(&audit_uid, &caller_ip, stmts.len(), visible.len(), true);
    Json(visible).into_response()
}

/// Query plan introspection (#106): driver explain report as JSON.
async fn explain_handler(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<ExplainBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "explain needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    if !get_allows_all(&hot.policy, &auth, &pol)
        || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
    {
        return forbidden();
    }
    match dbh.engine_explain(&stored, &body.options).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => driver_err(e),
    }
}

// --- Graph traversal: uniform contract, native-only serving ---
//
// Only the hako driver serves walks (backlink index); other drivers
// reject clearly at the trait default (no bounded gateway fallback
// exists — reverse hops without an index are full scans per level).

#[derive(Debug, serde::Deserialize)]
struct TraverseIndexBody {
    collection: String,
}

fn parse_traverse_direction(raw: Option<&str>) -> Result<hakobackend_core::TraverseDirection, Response> {
    use hakobackend_core::TraverseDirection;
    match raw.unwrap_or("outgoing") {
        "outgoing" => Ok(TraverseDirection::Outgoing),
        "incoming" => Ok(TraverseDirection::Incoming),
        "both" => Ok(TraverseDirection::Both),
        other => Err(err(
            StatusCode::BAD_REQUEST,
            format!("unknown traverse direction '{other}' (outgoing|incoming|both)"),
        )),
    }
}

async fn traverse_index_create(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<TraverseIndexBody>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let collection = body.collection.trim().to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "collection required");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    let stored = stored(&collection);
    let _ = dbh.ensure_collection(&stored).await;
    match dbh.create_traverse_index(&stored).await {
        Ok(info) => Json(serde_json::json!({ "success": true, "index": info })).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

async fn edge_index_create(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<TraverseIndexBody>,
) -> impl IntoResponse {
    if let Some(r) = deny_if_read_only(&s) {
        return r;
    }
    let collection = body.collection.trim().to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "collection required");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::Update, None) {
        return forbidden();
    }
    if hot.policy.rule_is_fields(&pol, Method::Update) {
        return forbidden();
    }
    let stored = stored(&collection);
    let _ = dbh.ensure_collection(&stored).await;
    match dbh.create_edge_index(&stored).await {
        Ok(info) => Json(serde_json::json!({ "success": true, "index": info })).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

/// One traverse predicate (#105): field defaults per slot at conversion.
#[derive(Debug, serde::Deserialize)]
struct PredBody {
    #[serde(default)]
    field: Option<String>,
    value: serde_json::Value,
}

#[derive(Debug, serde::Deserialize)]
struct TraverseSearchBody {
    start_id: String,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    edge: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    k: Option<usize>,
    /// Phase B: edge collection (docs with _from/_to join the walk).
    #[serde(default)]
    via: Option<String>,
    /// Phase B: numeric prop on edge docs for Dijkstra ordering.
    #[serde(default)]
    weight: Option<String>,
    /// Node predicate (#105): hit docs must carry field == value.
    #[serde(default)]
    node_match: Option<PredBody>,
    /// Edge-doc predicate, field defaults to "type" (#105).
    #[serde(default)]
    edge_type: Option<PredBody>,
    /// Edge-doc predicate on any property (#105).
    #[serde(default)]
    edge_match: Option<PredBody>,
    #[serde(default)]
    include_path: bool,
    #[serde(default)]
    include_via: bool,
}

/// Body → engine traverse options (#105); edge_type field defaults to "type".
fn traverse_opts_from(
    node_match: &Option<PredBody>,
    edge_type: &Option<PredBody>,
    edge_match: &Option<PredBody>,
    include_path: bool,
    include_via: bool,
) -> hakobackend_core::TraverseOptions {
    let pred = |p: &Option<PredBody>, default_field: &str| {
        p.as_ref().map(|b| (b.field.clone().unwrap_or_else(|| default_field.to_string()), b.value.clone()))
    };
    hakobackend_core::TraverseOptions {
        node_match: pred(node_match, ""),
        edge_type: pred(edge_type, "type"),
        edge_match: pred(edge_match, ""),
        include_path,
        include_via,
    }
}

async fn traverse_search(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<TraverseSearchBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "traverse-search needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.start_id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "start_id required");
    }
    let direction = match parse_traverse_direction(body.direction.as_deref()) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let max_depth = body.max_depth.unwrap_or(10);
    if max_depth == 0 || max_depth > hakobackend_core::MAX_TRAVERSE_DEPTH {
        return err(
            StatusCode::BAD_REQUEST,
            format!("max_depth out of range 1..={}", hakobackend_core::MAX_TRAVERSE_DEPTH),
        );
    }
    let k = body.k.unwrap_or(100);
    if k == 0 || k > hakobackend_core::MAX_TRAVERSE_K {
        return err(
            StatusCode::BAD_REQUEST,
            format!("k out of range 1..={}", hakobackend_core::MAX_TRAVERSE_K),
        );
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let opts = traverse_opts_from(&body.node_match, &body.edge_type, &body.edge_match, body.include_path, body.include_via);
    match dbh.traverse_search(&stored, &body.start_id, direction, body.edge.as_deref(), body.via.as_deref(), body.weight.as_deref(), max_depth, k, &opts).await {
        Ok(mut hits) => {
            if !get_allows_all(&hot.policy, &auth, &pol)
                || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
            {
                let mut fast_cache: std::collections::HashMap<String, (bool, bool)> =
                    std::collections::HashMap::new();
                hits.retain(|h| {
                    let hpol = dotted(&dbname, &h.collection);
                    let (get_fast, list_fast) = *fast_cache
                        .entry(h.collection.clone())
                        .or_insert_with(|| {
                            (
                                get_allows_all(&hot.policy, &auth, &hpol),
                                hot.policy.allows_without_data(auth.as_ref(), &hpol, Method::List, None),
                            )
                        });
                    (list_fast || hot.policy.allow(auth.as_ref(), &hpol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &hpol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

async fn simple_paths(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<TraverseSearchBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "simple-paths needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.start_id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "start_id required");
    }
    let direction = match parse_traverse_direction(body.direction.as_deref()) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let max_depth = body.max_depth.unwrap_or(10);
    if max_depth == 0 || max_depth > hakobackend_core::MAX_TRAVERSE_DEPTH {
        return err(StatusCode::BAD_REQUEST, format!("max_depth out of range 1..={}", hakobackend_core::MAX_TRAVERSE_DEPTH));
    }
    let k = body.k.unwrap_or(100);
    if k == 0 || k > hakobackend_core::MAX_TRAVERSE_K {
        return err(StatusCode::BAD_REQUEST, format!("k out of range 1..={}", hakobackend_core::MAX_TRAVERSE_K));
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let opts = traverse_opts_from(&body.node_match, &body.edge_type, &body.edge_match, body.include_path, body.include_via);
    match dbh.simple_paths(&stored, &body.start_id, direction, body.edge.as_deref(), body.via.as_deref(), body.weight.as_deref(), max_depth, k, &opts).await {
        Ok(mut hits) => {
            if !get_allows_all(&hot.policy, &auth, &pol)
                || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
            {
                let mut fast_cache: std::collections::HashMap<String, (bool, bool)> =
                    std::collections::HashMap::new();
                hits.retain(|h| {
                    let hpol = dotted(&dbname, &h.collection);
                    let (get_fast, list_fast) = *fast_cache
                        .entry(h.collection.clone())
                        .or_insert_with(|| {
                            (
                                get_allows_all(&hot.policy, &auth, &hpol),
                                hot.policy.allows_without_data(auth.as_ref(), &hpol, Method::List, None),
                            )
                        });
                    (list_fast || hot.policy.allow(auth.as_ref(), &hpol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &hpol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct GraphAnalysisBody {
    analysis: String,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    edge: Option<String>,
    #[serde(default)]
    via: Option<String>,
    #[serde(default)]
    weight: Option<String>,
    #[serde(default)]
    node_match: Option<PredBody>,
    #[serde(default)]
    edge_type: Option<PredBody>,
    #[serde(default)]
    edge_match: Option<PredBody>,
}

async fn graph_analysis(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<GraphAnalysisBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "graph-analysis needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    let direction = match parse_traverse_direction(body.direction.as_deref()) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let opts = traverse_opts_from(&body.node_match, &body.edge_type, &body.edge_match, false, false);
    if !get_allows_all(&hot.policy, &auth, &pol)
        || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
    {
        return forbidden();
    }
    match dbh.graph_analysis(&stored, &body.analysis, direction, body.edge.as_deref(), body.via.as_deref(), body.weight.as_deref(), &opts).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct HybridSearchBody {
    text_field: String,
    text_query: String,
    vec_field: String,
    query: Vec<f64>,
    #[serde(default)]
    k: Option<usize>,
    /// 0 = engine default 60.
    #[serde(default)]
    rrf_k: Option<usize>,
    /// Admission filters (#87); present selects the filtered lane.
    #[serde(default)]
    filters: Option<QueryOptions>,
}

async fn hybrid_search(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<HybridSearchBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "hybrid-search needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.text_field.is_empty() || body.vec_field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "text_field and vec_field required");
    }
    if body.text_query.is_empty() {
        return err(StatusCode::BAD_REQUEST, "text_query required");
    }
    if body.query.is_empty() || body.query.iter().any(|f| !f.is_finite()) {
        return err(StatusCode::BAD_REQUEST, "query needs finite floats");
    }
    let k = body.k.unwrap_or(10);
    if k == 0 || k > hakobackend_core::MAX_VECTOR_K {
        return err(
            StatusCode::BAD_REQUEST,
            format!("k out of range 1..={}", hakobackend_core::MAX_VECTOR_K),
        );
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let query: Vec<f32> = body.query.iter().map(|f| *f as f32).collect();
    let result = dispatch_hybrid_search(&dbh, &stored, &body.text_field, &body.text_query, &body.vec_field, query, k, body.rrf_k.unwrap_or(0), body.filters).await;
    match result {
        Ok(mut hits) => {
            let get_fast = get_allows_all(&hot.policy, &auth, &pol);
            let list_fast = hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            if !get_fast || !list_fast {
                hits.retain(|h| {
                    (list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

/// Shared hybrid dispatch (#130): filtered lane when admission
/// filters are present, plain lane otherwise.
#[allow(clippy::too_many_arguments)]
async fn dispatch_hybrid_search(
    dbh: &Arc<dyn Database>,
    stored: &str,
    text_field: &str,
    text_query: &str,
    vec_field: &str,
    query: Vec<f32>,
    k: usize,
    rrf_k: usize,
    filters: Option<QueryOptions>,
) -> Result<Vec<hakobackend_core::HybridDoc>, hakobackend_core::AppError> {
    match &filters {
        Some(f) => dbh.hybrid_search_filtered(stored, text_field, text_query, vec_field, &query, k, rrf_k, f).await,
        None => dbh.hybrid_search(stored, text_field, text_query, vec_field, &query, k, rrf_k).await,
    }
}

#[derive(Debug, serde::Deserialize)]
struct HybridSearchTextBody {
    text_field: String,
    text: String,
    vec_field: String,
    k: Option<usize>,
    rrf_k: Option<usize>,
    #[serde(default)]
    filters: Option<QueryOptions>,
}

/// Text variant (#130): embed once server-side (after policy), then
/// the identical hybrid dispatch as numeric search.
async fn hybrid_search_text(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<HybridSearchTextBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "hybrid-search-text needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.text_field.is_empty() || body.vec_field.is_empty() {
        return err(StatusCode::BAD_REQUEST, "text_field and vec_field required");
    }
    if body.text.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "text required");
    }
    let k = body.k.unwrap_or(10);
    if k == 0 || k > hakobackend_core::MAX_VECTOR_K {
        return err(
            StatusCode::BAD_REQUEST,
            format!("k out of range 1..={}", hakobackend_core::MAX_VECTOR_K),
        );
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let Some(embed) = &hot.embed else {
        return err(StatusCode::BAD_REQUEST, "server-side embedding is not configured (set [embed] url)");
    };
    let query = match embed.embed_one(&body.text).await {
        Ok(v) => v,
        Err(f) => return err_code(StatusCode::BAD_GATEWAY, f.to_string(), f.code()),
    };
    let stored = stored(&collection);
    match dispatch_hybrid_search(&dbh, &stored, &body.text_field, &body.text, &body.vec_field, query, k, body.rrf_k.unwrap_or(0), body.filters).await {
        Ok(mut hits) => {
            let get_fast = get_allows_all(&hot.policy, &auth, &pol);
            let list_fast = hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None);
            if !get_fast || !list_fast {
                hits.retain(|h| {
                    (list_fast || hot.policy.allow(auth.as_ref(), &pol, Method::List, Some(&h.doc)))
                        && (get_fast || hot.policy.allow(auth.as_ref(), &pol, Method::Get, Some(&h.doc)))
                });
            }
            Json(serde_json::json!(hits)).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct GraphPagerankBody {
    #[serde(default)]
    seeds: Option<Vec<String>>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    edge: Option<String>,
    #[serde(default)]
    via: Option<String>,
    /// 0 = engine default 0.85.
    #[serde(default)]
    damping: Option<f64>,
    /// 0 = all nodes.
    #[serde(default)]
    top: Option<usize>,
}

async fn graph_pagerank(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<GraphPagerankBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "graph-pagerank needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if let Some(d) = body.damping {
        if !(0.0..=1.0).contains(&d) {
            return err(StatusCode::BAD_REQUEST, format!("damping out of range [0, 1]: {d}"));
        }
    }
    let direction = match parse_traverse_direction(body.direction.as_deref()) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let seeds = body.seeds.unwrap_or_default();
    if !get_allows_all(&hot.policy, &auth, &pol)
        || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
    {
        return forbidden();
    }
    match dbh.graph_pagerank(&stored, &seeds, direction, body.edge.as_deref(), body.via.as_deref(), body.damping.unwrap_or(0.0), body.top.unwrap_or(0)).await {
        Ok(rows) => Json(serde_json::json!(rows)).into_response(),
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}

#[derive(Debug, serde::Deserialize)]
struct SubgraphBody {
    seed_id: String,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    edge: Option<String>,
    /// Edge collection hop (#140-7).
    #[serde(default)]
    via: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
    /// Node-doc field projection (#105); omitted = full docs.
    #[serde(default)]
    project_fields: Option<Vec<String>>,
}

async fn subgraph(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<SubgraphBody>,
) -> impl IntoResponse {
    let collection = path.trim_matches('/').to_string();
    if collection.is_empty() {
        return err(StatusCode::BAD_REQUEST, "subgraph needs a collection path");
    }
    if denied_internal(&collection).is_some() {
        return err(StatusCode::FORBIDDEN, "reserved __ prefix");
    }
    if let Some(r) = valid_names(&collection, None) {
        return r;
    }
    if body.seed_id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "seed_id required");
    }
    let direction = match parse_traverse_direction(body.direction.as_deref()) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let max_depth = body.max_depth.unwrap_or(10);
    if max_depth == 0 || max_depth > hakobackend_core::MAX_TRAVERSE_DEPTH {
        return err(
            StatusCode::BAD_REQUEST,
            format!("max_depth out of range 1..={}", hakobackend_core::MAX_TRAVERSE_DEPTH),
        );
    }
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let pol = dotted(&dbname, &collection);
    if !hot.policy.allow(auth.as_ref(), &pol, Method::List, None) {
        return forbidden();
    }
    let stored = stored(&collection);
    let result = match &body.project_fields {
        Some(fields) => dbh.subgraph_projected(&stored, &body.seed_id, direction, body.edge.as_deref(), body.via.as_deref(), max_depth, Some(fields.clone())).await,
        None => dbh.subgraph(&stored, &body.seed_id, direction, body.edge.as_deref(), body.via.as_deref(), max_depth).await,
    };
    match result {
        Ok(mut value) => {
            if !get_allows_all(&hot.policy, &auth, &pol)
                || !hot.policy.allows_without_data(auth.as_ref(), &pol, Method::List, None)
            {
                let mut surviving: std::collections::HashSet<String> = std::collections::HashSet::new();
                if let Some(nodes) = value.get_mut("nodes").and_then(|n| n.as_array_mut()) {
                    nodes.retain(|n| {
                        let ncol = n
                            .get("collection")
                            .and_then(|v| v.as_str())
                            .unwrap_or(collection.as_str())
                            .to_string();
                        let nid = n.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let doc = hakobackend_core::Doc {
                            id: nid.clone(),
                            data: n
                                .get("doc")
                                .and_then(|d| d.as_object())
                                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                                .unwrap_or_default(),
                        };
                        let npol = dotted(&dbname, &ncol);
                        let ok = hot.policy.allow(auth.as_ref(), &npol, Method::List, Some(&doc))
                            && hot.policy.allow(auth.as_ref(), &npol, Method::Get, Some(&doc));
                        if ok {
                            surviving.insert(format!("{ncol}/{nid}"));
                        }
                        ok
                    });
                }
                if let Some(edges) = value.get_mut("edges").and_then(|e| e.as_array_mut()) {
                    edges.retain(|e| {
                        let from = e.get("from").and_then(|v| v.as_str()).unwrap_or("");
                        let to = e.get("to").and_then(|v| v.as_str()).unwrap_or("");
                        surviving.contains(from) && surviving.contains(to)
                    });
                }
            }
            Json(value).into_response()
        }
        Err(e) => err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code()),
    }
}
// --- Local auth (BFF): two HttpOnly cookies, browser never holds tokens ---

fn session_cookies(
    local: &LocalAuth,
    tokens: &hakobackend_auth_local::SessionTokens,
    conf: &CookieConf,
) -> HeaderMap {
    let mut h = HeaderMap::new();
    let pair = [
        (ACCESS_COOKIE, &tokens.access_jwt, local.access_ttl()),
        (REFRESH_COOKIE, &tokens.refresh_opaque, local.refresh_ttl()),
    ];
    for (name, value, age) in pair {
        // __Host- shape when defaulted (Secure + Path=/ + no Domain);
        // deployers opting into Domain/SameSite=None own the consequence.
        h.append(header::SET_COOKIE, conf.pair(name, value, age).parse().unwrap());
    }
    h
}

fn clear_cookies(conf: &CookieConf) -> HeaderMap {
    let mut h = HeaderMap::new();
    for name in [ACCESS_COOKIE, REFRESH_COOKIE] {
        h.append(header::SET_COOKIE, conf.pair(name, "", 0).parse().unwrap());
    }
    h
}

/// Issuance rendering (Firebase-style dual-mode, all config-gated):
/// cookies per `cookies_on`, JSON body tokens per `token_response`.
/// Default (cookies on, tokens off): cookies only, body `{uid}` —
/// byte-identical to the old shape. Pure function, tested below.
fn render_issuance(
    conf: &CookieConf,
    local: &LocalAuth,
    tokens: &hakobackend_auth_local::SessionTokens,
    uid: &str,
    token_response: bool,
    cookies_on: bool,
) -> (HeaderMap, serde_json::Value) {
    let h = if cookies_on {
        session_cookies(local, tokens, conf)
    } else {
        HeaderMap::new()
    };
    let mut body = serde_json::json!({ "uid": uid });
    if token_response {
        body["access_token"] = tokens.access_jwt.clone().into();
        body["refresh_token"] = tokens.refresh_opaque.clone().into();
        body["expires_in"] = local.access_ttl().into();
        body["token_type"] = "Bearer".into();
    }
    (h, body)
}

async fn local_or_400(s: &AppState) -> Result<Arc<LocalAuth>, Response> {
    s.hot().await.local.clone().ok_or_else(|| {
        (StatusCode::BAD_REQUEST, "local auth is not active (see --auth)").into_response()
    })
}

fn str_field(body: &HashMap<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| body.get(*k)).and_then(|v| v.as_str()).map(|s| s.to_string())
}

async fn issuance_local(s: &AppState) -> Result<Arc<LocalAuth>, Response> {
    local_or_400(s).await
}

/// Client IP for audit records without an extractor: axum's
/// `ConnectInfo` is only available to handlers that declare it, and the
/// auth handlers deliberately don't (unix arrivals would 500 — the peer
/// there is UnixPeer, not SocketAddr; see limit_mw). So: trusted proxy
/// header when enabled, else the client-facing port's own address is
/// unknowable here — record "direct". Proxy deployments set trust_proxy
/// and get the real client; direct deployments share one box anyway.
fn audit_ip(headers: &HeaderMap, trust_proxy: bool) -> String {
    audit::peer_ip(headers, trust_proxy, None).replace("unix", "direct")
}

async fn auth_register(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    // No ConnectInfo extractor (unix arrivals would 500 — see limit_mw):
    // audit peer falls back to "unix" when no TCP peer is present.
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    // Settled deployments close self-service — but admins can still
    // create users ("admin-created users only", Temuan #5 fixed).
    // Anonymous + closed = 403; admin + closed = through (audited why).
    let admin = is_admin(auth.as_ref(), &s.admin_uids);
    if !s.local_register && !admin {
        audit::register("-", &ip, false, "closed");
        return err(StatusCode::FORBIDDEN, "registration closed by administrator");
    }
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let mut body = match body.as_object() {
        Some(m) => m.clone().into_iter().collect::<HashMap<_, _>>(),
        None => return err(StatusCode::BAD_REQUEST, "JSON object body required"),
    };
    let id = body.remove("id").and_then(|v| v.as_str().map(str::to_string));
    let email = body.remove("email").and_then(|v| v.as_str().map(str::to_string));
    let password = match body.remove("password").and_then(|v| v.as_str().map(str::to_string)) {
        Some(p) => p,
        None => return err(StatusCode::BAD_REQUEST, "password required"),
    };
    match local.register(id.clone(), email, &password, body).await {
        Ok(doc) => {
            audit::register(&doc.id, &ip, true, if admin && !s.local_register { "admin" } else { "ok" });
            // Gateway bus: user creates are CRUD events too.
            let users = s.hot().await.policy.identity.users_collection.clone();
            let stored = stored(&users);
            realtime::emit(
                &stored,
                Change {
                    collection: stored.clone(),
                    id: doc.id.clone(),
                    kind: ChangeKind::Change,
                    old: None,
                    new: Some(doc.clone()),
                },
            );
            (StatusCode::CREATED, Json(serde_json::json!({ "id": doc.id }))).into_response()
        }
        Err(e) => {
            audit::register(id.as_deref().unwrap_or("-"), &ip, false, &e.to_string());
            err_code(StatusCode::from_u16(e.status_code()).unwrap(), e.to_string(), e.code())
        }
    }
}

/// Path-alias endpoint (issue #5): `GET|POST|PUT|PATCH|DELETE /api/alias/*`.
///
/// Owner-declared rewrites for regular endpoints (htaccess-RewriteRule
/// spirit, not a script engine). The handler rewrites the URI to the
/// TARGET and re-enters routing via the bare table, so downstream (auth,
/// policy, limits, wstats) sees the call exactly like a direct one and
/// policy evaluates the TARGET (one rule surface).
///
/// Why a route and not middleware: axum's `Router::layer` wraps endpoints
/// post-match, so a rewrite middleware can never affect routing (the
/// request would already have missed). The route matches first; the
/// redispatch routes again on the rewritten URI.
///
/// Gates run once, on the outer pass (limit/auth/host/cors are
/// path-independent anyway); the bare redispatch carries method/headers/
/// body plus the auth context, so handlers self-gate on the target.
/// Unmatched alias = empty 404 (same as an unknown route).
async fn alias_dispatch(State(s): State<AppState>, req: Request) -> Response {
    // The router matched `/api/alias/{*path}`; patterns compile WITHOUT
    // the prefix (see compile), so strip it before matching.
    let path = req.uri().path().to_string();
    let sub = path.strip_prefix("/api/alias").unwrap_or(&path);
    let table = s.aliases.read().unwrap().clone();
    if table.is_empty() {
        // No aliases declared: an /api/alias/* path matches nothing.
        return StatusCode::NOT_FOUND.into_response();
    }
    // Per-db entries (#165): resolve the request db for matching only
    // (percent-decoded; invalid names fall back to default here; the
    // dispatched target handler still 400s on them downstream).
    let req_db = alias::request_db(req.uri().query());
    let Some((target_path, target_q)) = table.rewrite(sub, &req_db) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let merged = alias::merge_query(&target_q, req.uri().query());
    let pq = if merged.is_empty() {
        target_path
    } else {
        format!("{target_path}?{merged}")
    };
    // Targets carry JSON in the query (options={...}): `{`, `}`, `"`,
    // `[`, `]`, spaces are legal after axum decodes the query but NOT in
    // a raw Uri string (InvalidUriChar -> worker crash, empty reply).
    // Re-encode the query side (path side is already slot-encoded).
    // allow: unreserved + sub-delims + :@/? (RFC 3986 query) + `%`
    // (slot-encoded %XX from capture substitution, never double-encoded).
    // Everything else (notably `{`, `}`, `"`) becomes %XX; downstream
    // Query decoding restores the exact JSON bytes.
    let pq = reencode_query(&pq);
    let (mut parts, body) = req.into_parts();
    // Fresh request, cherry-picked extensions. Rationale: axum APPENDS
    // route params (UrlParams) on every match instead of replacing, so
    // forwarding the outer match's extensions would poison the inner
    // `Path` extractor ("expected 1 but got 2"). Carried: auth context
    // (handlers require it; note axum's `Extension<T>` extractor reads
    // the BARE `T`, so carry `Option<AuthContext>` unwrapped),
    // OriginalUri (still the client-facing URI). Left behind: UrlParams
    // + MatchedPath (inner match re-inserts both), ConnectInfo (no inner
    // consumer; audit is header-based).
    let auth = parts.extensions.remove::<Option<AuthContext>>();
    let original_uri = parts
        .extensions
        .get::<axum::extract::OriginalUri>()
        .cloned();
    let mut fresh = Request::new(body);
    *fresh.method_mut() = parts.method;
    *fresh.uri_mut() = pq.parse().expect("alias target re-encodes to valid URI");
    *fresh.version_mut() = parts.version;
    *fresh.headers_mut() = parts.headers;
    if let Some(auth) = auth {
        fresh.extensions_mut().insert(auth);
    }
    if let Some(original_uri) = original_uri {
        fresh.extensions_mut().insert(original_uri);
    }
    let bare = s.bare.get().expect("bare router installs at boot").clone();
    tower::ServiceExt::oneshot(bare, fresh)
        .await
        .unwrap()
}

/// Percent-encode a `path?query` string's query side for Uri parsing.
/// Path passes through (slot-encoded at rewrite); every query byte
/// outside the allowed set becomes %XX.
fn reencode_query(pq: &str) -> String {
    let Some(qi) = pq.find('?') else {
        return pq.to_string();
    };
    let (path, query) = pq.split_at(qi);
    let query = &query[1..]; // skip the `?` itself (split_at keeps it)
    let mut out = String::with_capacity(pq.len() + 16);
    out.push_str(path);
    out.push('?');
    for b in query.as_bytes() {
        match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            | b'-' | b'_' | b'.' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')'
            | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' | b'%' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// DPoP proof components for issuance (login/refresh): htu = absolute URI of this endpoint.
/// Missing Host / broken proof → fails in bind_dpop (fail-closed).
fn issuance_parts(s: &AppState, headers: &HeaderMap, path: &str) -> (Option<String>, String) {
    let uri = base_uri(s.tls, headers, path);
    let proof = headers.get("DPoP").and_then(|v| v.to_str().ok()).map(str::to_string);
    (proof, uri)
}

async fn auth_login(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let map = match body.as_object() {
        Some(m) => m,
        None => return err(StatusCode::BAD_REQUEST, "JSON object body required"),
    };
    let owned: HashMap<String, serde_json::Value> = map.clone().into_iter().collect();
    let login = str_field(&owned, &["login", "id", "email", "username"]);
    let password = str_field(&owned, &["password"]);
    match (login, password) {
        (Some(l), Some(p)) => {
            // Per-account lockout BEFORE verification: locked attempts
            // never burn Argon2 CPU, and the 429 (with Retry-After) is
            // uniform whether or not the account exists.
            if let Some(retry) = s.login_guard.locked_secs(&l) {
                let mut h = HeaderMap::new();
                h.insert(header::RETRY_AFTER, retry.to_string().parse().unwrap());
                audit::login_fail(&l, &ip, true);
                return (StatusCode::TOO_MANY_REQUESTS, h, "too many login attempts").into_response();
            }
            let (proof, uri) = issuance_parts(&s, &headers, "/api/auth/login");
            let dpop = proof.as_deref().map(|proof| DpopRequest { proof, method: "POST", uri: &uri });
            match local.login(&l, &p, dpop).await {
                Ok((ctx, tokens)) => {
                    s.login_guard.clear(&l);
                    audit::login_ok(&l, &ip);
                    let (headers, body) = render_issuance(
                        &s.cookies,
                        &local,
                        &tokens,
                        &ctx.uid,
                        s.local_token_response,
                        s.local_cookies,
                    );
                    (StatusCode::OK, headers, Json(body)).into_response()
                }
                // Obfuscate: wrong login vs password vs dpop are not distinguished (anti-enumeration).
                Err(_) => {
                    // Transition edge only: one `auth.lockout` per lock
                    // (fail() returns Some exactly on open→locked).
                    if let Some(retry) = s.login_guard.fail(&l) {
                        audit::lockout(&l, &ip, retry);
                    }
                    audit::login_fail(&l, &ip, false);
                    err(StatusCode::UNAUTHORIZED, "invalid credentials")
                }
            }
        }
        _ => err(StatusCode::BAD_REQUEST, "login + password required"),
    }
}

async fn auth_refresh(
    State(s): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    // Cookie first; JSON body `{refresh_token}` when the token-response
    // knob is on (Firebase-style, no-cookie clients). Bytes (not Json):
    // malformed bodies must stay 401, never 422 — identical to before
    // when the knob is off (the body is not even looked at).
    let mut presented = read_cookie(&headers, REFRESH_COOKIE);
    if presented.is_none() && s.local_token_response {
        presented = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("refresh_token").and_then(|t| t.as_str()).map(str::to_string));
    }
    let presented = match presented {
        Some(t) => t,
        None => return unauthorized(),
    };
    let (proof, uri) = issuance_parts(&s, &headers, "/api/auth/refresh");
    let dpop = proof.as_deref().map(|proof| DpopRequest { proof, method: "POST", uri: &uri });
    match local.refresh_classified(&presented, dpop).await {
        Ok((ctx, tokens)) => {
            let (h, body) = render_issuance(
                &s.cookies,
                &local,
                &tokens,
                &ctx.uid,
                s.local_token_response,
                s.local_cookies,
            );
            (StatusCode::OK, h, Json(body)).into_response()
        }
        // Reuse (revocation + revoke-all) audits distinctly from plain
        // expiry: the former is an attack signal, the latter routine.
        // Both fail closed identically (401 + cleared cookies).
        Err(hakobackend_auth_local::RefreshDeny::ReuseRevoked) => {
            audit::refresh_reuse("-", &ip);
            let h = if s.local_cookies {
                clear_cookies(&s.cookies)
            } else {
                HeaderMap::new()
            };
            (StatusCode::UNAUTHORIZED, h, Json(serde_json::json!({ "error": "invalid session" }))).into_response()
        }
        Err(hakobackend_auth_local::RefreshDeny::Gone) => {
            audit::refresh_fail(&ip);
            let h = if s.local_cookies {
                clear_cookies(&s.cookies)
            } else {
                HeaderMap::new()
            };
            (StatusCode::UNAUTHORIZED, h, Json(serde_json::json!({ "error": "invalid session" }))).into_response()
        }
    }
}

async fn auth_logout(
    State(s): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    // Best-effort revoke; clearing cookies is the real logout. Body token
    // accepted under the same knob as refresh (pure-token clients hold no
    // cookies); Bearer access token evicted from the resolve cache either
    // way (cookie and header share the key space).
    let mut presented = read_cookie(&headers, REFRESH_COOKIE);
    if presented.is_none() && s.local_token_response {
        presented = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("refresh_token").and_then(|t| t.as_str()).map(str::to_string));
    }
    if let Some(t) = presented {
        if let Some(local) = s.hot().await.local.clone() {
            let _ = local.logout(&t).await;
        }
        // The access token may be cached: kill it now, TTL notwithstanding.
        // (Refresh-token logout above kills future issuance; this kills the
        // live bearer. Cookie tokens share the same cache key space.)
        if let Some(a) = read_cookie(&headers, ACCESS_COOKIE).or_else(|| bearer(&headers)) {
            s.tokcache.remove(&a);
        }
        audit::logout("-", &audit_ip(&headers, s.limits.trust_proxy), "refresh");
    }
    let h = if s.local_cookies {
        clear_cookies(&s.cookies)
    } else {
        HeaderMap::new()
    };
    (StatusCode::OK, h, Json(serde_json::json!({ "success": true }))).into_response()
}

/// Account linking (#169, ADR AUTH_CONTRACT section 8): an authenticated
/// target explicitly binds a provider identity it controls. Links live
/// in the default db's `__auth_links` (HTTP-denied internal collection):
/// doc id = provider uid, data {target, provider, linked_at}. Resolution
/// (apply_link_mapping in resolve_token) rewrites the uid to the target;
/// the provider identity rides along in `linked_from`.
const LINKS_COLLECTION: &str = "__auth_links";

async fn apply_link_mapping(db: &dyn Database, ctx: &mut AuthContext) {
    match db.get(LINKS_COLLECTION, &ctx.uid).await {
        Ok(Some(link)) => {
            if let Some(target) = link.data.get("target").and_then(|v| v.as_str()) {
                // Planted-link guard (#170 wave-3 L4): a link can never
                // elevate into a service identity or the internal
                // namespace, however the doc got there.
                let bad_target = target.starts_with(hakobackend_core::SVC_UID_PREFIX)
                    || target.split('/').next().is_some_and(|s| s.starts_with("__"));
                if bad_target {
                    eprintln!("[ub] WARN: ignoring __auth_links entry for {} with reserved target {target}", ctx.uid);
                } else if !target.is_empty() && target != ctx.uid {
                    ctx.extra.insert(
                        "linked_from".to_string(),
                        serde_json::Value::String(ctx.uid.clone()),
                    );
                    ctx.uid = target.to_string();
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("[ub] WARN: __auth_links lookup failed for {}: {e}", ctx.uid);
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct LinkBody {
    token: String,
}

#[derive(Debug, serde::Deserialize)]
struct UnlinkBody {
    provider_uid: String,
}

fn link_caller(auth: &Option<AuthContext>) -> Result<AuthContext, Response> {
    match auth {
        // Service identities never link targets (no user doc behind them).
        Some(c) if !c.uid.starts_with(hakobackend_core::SVC_UID_PREFIX) => Ok(c.clone()),
        _ => Err(forbidden()),
    }
}

async fn auth_link(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Json(body): Json<LinkBody>,
) -> impl IntoResponse {
    let caller = match link_caller(&auth) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let hot = s.hot().await;
    // Raw chain resolution (no link mapping): the presented identity
    // itself is what gets linked.
    let presented = hot
        .auth
        .resolve(&hot.policy.identity, Some(hot.db.as_ref()), &body.token)
        .await;
    let Some(p) = presented else {
        return err(StatusCode::UNAUTHORIZED, "invalid provider token");
    };
    // DPoP (#170 wave-3 H2): a presented LOCAL token must prove possession
    // exactly like a bearer call — a stolen DPoP-bound JWT cannot be
    // replayed into a persistent link without the key proof.
    let uri = base_uri(s.tls, &headers, "/api/auth/link");
    let presented =
        enforce_dpop(&s, &headers, "POST", &uri, Some(body.token.clone()), Some(p)).await;
    let Some(p) = presented else {
        return err(StatusCode::UNAUTHORIZED, "invalid provider token");
    };
    if p.uid == caller.uid {
        return err(StatusCode::BAD_REQUEST, "already this identity");
    }
    let existing = hot.db.get(LINKS_COLLECTION, &p.uid).await.unwrap_or(None);
    let already = match &existing {
        Some(link) => link.data.get("target").and_then(|v| v.as_str()) == Some(caller.uid.as_str()),
        None => false,
    };
    if existing.is_some() && !already {
        return err(StatusCode::CONFLICT, "provider identity already linked to another account");
    }
    if already {
        audit::auth_link(&caller.uid, &p.uid, &ip);
        return Json(serde_json::json!({ "success": true, "linked": p.uid, "already": true })).into_response();
    }
    // Atomic claim (#170 wave-3 M6): Read+Put in one serializable tx — a
    // concurrent linker commits first and our commit conflicts (mapped
    // below by re-reading the winner).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let provider = p.extra.get("provider").cloned().unwrap_or(serde_json::Value::Null);
    let doc = hakobackend_core::Doc {
        id: p.uid.clone(),
        data: [
            ("target".to_string(), serde_json::Value::String(caller.uid.clone())),
            ("provider".to_string(), provider),
            ("linked_at".to_string(), serde_json::Value::from(now)),
        ]
        .into_iter()
        .collect(),
    };
    let ops = vec![
        hakobackend_core::TxOp {
            collection: LINKS_COLLECTION.into(),
            id: p.uid.clone(),
            kind: hakobackend_core::TxOpKind::Read,
            doc: None,
        },
        hakobackend_core::TxOp {
            collection: LINKS_COLLECTION.into(),
            id: p.uid.clone(),
            kind: hakobackend_core::TxOpKind::Put { merge: false, must_exist: false },
            doc: Some(doc),
        },
    ];
    match hot.db.run_transaction(ops).await {
        Ok(out) => {
            // Belt: if the in-tx read saw a rival doc, refuse (serializable
            // drivers should have conflicted at commit instead).
            if let Some(cur) = out.first().and_then(|o| o.doc.as_ref()) {
                if cur.data.get("target").and_then(|v| v.as_str()) != Some(caller.uid.as_str()) {
                    return err(StatusCode::CONFLICT, "provider identity already linked to another account");
                }
            }
            audit::auth_link(&caller.uid, &p.uid, &ip);
            Json(serde_json::json!({ "success": true, "linked": p.uid, "already": false })).into_response()
        }
        Err(hakobackend_core::AppError::Conflict(_)) => {
            // Lost a concurrent claim race: re-read the winner.
            match hot.db.get(LINKS_COLLECTION, &p.uid).await {
                Ok(Some(link)) if link.data.get("target").and_then(|v| v.as_str()) == Some(caller.uid.as_str()) => {
                    audit::auth_link(&caller.uid, &p.uid, &ip);
                    Json(serde_json::json!({ "success": true, "linked": p.uid, "already": true })).into_response()
                }
                _ => err(StatusCode::CONFLICT, "provider identity already linked to another account"),
            }
        }
        Err(e) => driver_err(e),
    }
}

async fn auth_unlink(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Json(body): Json<UnlinkBody>,
) -> impl IntoResponse {
    let caller = match link_caller(&auth) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let hot = s.hot().await;
    match hot.db.get(LINKS_COLLECTION, &body.provider_uid).await {
        Ok(Some(link)) if link.data.get("target").and_then(|v| v.as_str()) == Some(caller.uid.as_str()) => {
            if let Err(e) = hot.db.delete(LINKS_COLLECTION, &body.provider_uid).await {
                return driver_err(e);
            }
            // No tokcache flush (#170 wave-3 L7): link mapping re-applies
            // after the cache on every request, so unlink is immediate.
            audit::auth_unlink(&caller.uid, &body.provider_uid, &ip);
            Json(serde_json::json!({ "success": true })).into_response()
        }
        _ => err(StatusCode::NOT_FOUND, "no such link for this account"),
    }
}

async fn auth_links_list(
    State(s): State<AppState>,
    Extension(auth): Extension<Option<AuthContext>>,
) -> impl IntoResponse {
    let caller = match link_caller(&auth) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let mut q = hakobackend_core::QueryOptions::default();
    q.filters.push(hakobackend_core::Filter {
        field: "target".into(),
        op: hakobackend_core::FilterOp::Eq,
        value: serde_json::Value::String(caller.uid.clone()),
    });
    match hot.db.list(LINKS_COLLECTION, &q).await {
        Ok(docs) => Json(
            docs.into_iter()
                .map(|d| {
                    serde_json::json!({
                        "provider_uid": d.id,
                        "provider": d.data.get("provider").cloned().unwrap_or(serde_json::Value::Null),
                        "linked_at": d.data.get("linked_at").cloned().unwrap_or(serde_json::Value::Null),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => driver_err(e),
    }
}

// --- Action tokens (#170): email verification + password reset.
// The consumer owns email addresses and delivery (this server sends no
// mail): issuance returns the raw token only to authorized callers
// (self / admin / service key) or delivers it to the operator-configured
// UB_AUTH_TOKEN_WEBHOOK; confirms are public + single-use + uniform-denied.

fn caller_doc_id(uid: &str) -> String {
    uid.strip_prefix("local:").unwrap_or(uid).to_string()
}

fn is_service_caller(auth: &Option<AuthContext>) -> bool {
    auth.as_ref().is_some_and(|c| c.uid.starts_with(hakobackend_core::SVC_UID_PREFIX))
}

/// Token-issuance privilege (#170 wave-3 M1): admins always; service keys
/// only unscoped (legacy) or with an explicit `__auth_tokens:write` scope
/// — a read-scoped microservice key must never mint reset tokens.
fn privileged_caller(s: &AppState, auth: &Option<AuthContext>) -> bool {
    if is_admin(auth.as_ref(), &s.admin_uids) {
        return true;
    }
    let Some(c) = auth.as_ref() else { return false };
    if !c.uid.starts_with(hakobackend_core::SVC_UID_PREFIX) {
        return false;
    }
    match c.extra.get(hakobackend_core::SVC_SCOPE).and_then(|v| v.as_array()) {
        None => true,
        Some(scopes) if scopes.is_empty() => true,
        Some(scopes) => scopes
            .iter()
            .filter_map(|v| v.as_str())
            .any(|s| s == "__auth_tokens:write"),
    }
}

/// Fire-and-forget token delivery to the operator webhook (#170 wave-3
/// L3): https (http only for loopback), no redirects, and failures log
/// only the origin — never the full URL (may embed a secret) or the raw
/// transport error.
fn deliver_action_token(payload: serde_json::Value) {
    let url = std::env::var("UB_AUTH_TOKEN_WEBHOOK").unwrap_or_default();
    if url.is_empty() {
        return;
    }
    let parsed = match reqwest::Url::parse(&url) {
        Ok(u) => u,
        Err(_) => {
            eprintln!("[ub] auth token webhook: UB_AUTH_TOKEN_WEBHOOK is not a valid URL; skipping delivery");
            return;
        }
    };
    let host = parsed.host_str().unwrap_or("").to_string();
    let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    let origin = format!("{}://{}", parsed.scheme(), host);
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
        eprintln!("[ub] auth token webhook {origin}: refused (https required; http only for loopback)");
        return;
    }
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build();
        let client = match client {
            Ok(c) => c,
            Err(_) => {
                eprintln!("[ub] auth token webhook {origin}: client build failed");
                return;
            }
        };
        match client.post(parsed).json(&payload).send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => eprintln!("[ub] auth token webhook {origin}: HTTP {}", r.status()),
            Err(_) => eprintln!("[ub] auth token webhook {origin}: transport failure"),
        }
    });
}

fn webhook_configured() -> bool {
    std::env::var("UB_AUTH_TOKEN_WEBHOOK").is_ok_and(|v| !v.is_empty())
}

fn uniform_token_denied() -> Response {
    err(StatusCode::BAD_REQUEST, "invalid or expired token")
}

/// Verify-email issuance (#170 wave-3 M2): the token NEVER returns to a
/// self caller (that would make verification self-attested). Privileged
/// callers (admin / scoped service) receive it in the response for
/// operator-assisted delivery; self requests deliver via the configured
/// webhook only (the app mails it onward); without a webhook the request
/// is an acknowledged no-op with a loud server WARN.
async fn auth_verify_request(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let Some(caller) = auth.clone() else {
        return forbidden();
    };
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let requested = body.get("uid").and_then(|v| v.as_str()).map(caller_doc_id);
    let privileged = privileged_caller(&s, &auth);
    let target = match &requested {
        Some(u) => {
            if *u != caller_doc_id(&caller.uid) && !privileged {
                return forbidden();
            }
            u.clone()
        }
        None => caller_doc_id(&caller.uid),
    };
    if privileged {
        return match local.issue_action_token(&target, hakobackend_auth_local::PURPOSE_VERIFY).await {
            Ok((token, exp)) => {
                audit::token_issue(hakobackend_auth_local::PURPOSE_VERIFY, &target, &ip);
                Json(serde_json::json!({ "token": token, "exp": exp, "uid": target })).into_response()
            }
            Err(hakobackend_core::AppError::NotFound) => err(StatusCode::NOT_FOUND, "no such user"),
            Err(e) => driver_err(e),
        };
    }
    // Self-service: deliver via webhook only (consumer mails the token).
    if webhook_configured() && local.try_reserve_webhook(&target, hakobackend_auth_local::PURPOSE_VERIFY) {
        if let Ok((token, _exp)) = local
            .issue_action_token(&target, hakobackend_auth_local::PURPOSE_VERIFY)
            .await
        {
            audit::token_issue(hakobackend_auth_local::PURPOSE_VERIFY, &target, &ip);
            let email = local
                .user_for_reset(&target)
                .await
                .ok()
                .flatten()
                .and_then(|d| d.data.get("email").cloned())
                .unwrap_or(serde_json::Value::Null);
            deliver_action_token(serde_json::json!({
                "purpose": hakobackend_auth_local::PURPOSE_VERIFY,
                "uid": target.clone(),
                "email": email,
                "token": token,
            }));
        }
    } else {
        eprintln!("[ub] WARN: verify-email requested for {target} but UB_AUTH_TOKEN_WEBHOOK is unset or in cooldown; no token delivered (configure the webhook or issue via admin/service)");
    }
    Json(serde_json::json!({ "success": true, "uid": target })).into_response()
}

async fn auth_verify_confirm(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let Some(token) = body.get("token").and_then(|v| v.as_str()) else {
        return err(StatusCode::BAD_REQUEST, "token required");
    };
    match local.confirm_email_verification(token).await {
        Ok(uid) => {
            audit::token_confirm(hakobackend_auth_local::PURPOSE_VERIFY, &uid, true, &ip);
            Json(serde_json::json!({ "success": true })).into_response()
        }
        Err(hakobackend_core::AppError::PermissionDenied) | Err(hakobackend_core::AppError::NotFound) => {
            audit::token_confirm(hakobackend_auth_local::PURPOSE_VERIFY, "", false, &ip);
            uniform_token_denied()
        }
        Err(e) => driver_err(e),
    }
}

async fn auth_reset_request(
    State(s): State<AppState>,
    headers: HeaderMap,
    Extension(auth): Extension<Option<AuthContext>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let ack = || Json(serde_json::json!({ "success": true })).into_response();
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let login = str_field(
        &body.as_object().cloned().unwrap_or_default().into_iter().collect::<std::collections::HashMap<_, _>>(),
        &["login", "id", "email", "username"],
    );
    let Some(login) = login else {
        return err(StatusCode::BAD_REQUEST, "login required");
    };
    // Anti-enumeration: unknown/ambiguous logins get the same ack.
    let user = match local.user_for_reset(&login).await {
        Ok(u) => u,
        Err(e) => return driver_err(e),
    };
    let Some(user) = user else {
        return ack();
    };
    let self_caller = auth.as_ref().is_some_and(|c| caller_doc_id(&c.uid) == user.id);
    if privileged_caller(&s, &auth) || self_caller {
        return match local.issue_action_token(&user.id, hakobackend_auth_local::PURPOSE_RESET).await {
            Ok((token, exp)) => {
                audit::token_issue(hakobackend_auth_local::PURPOSE_RESET, &user.id, &ip);
                Json(serde_json::json!({ "success": true, "token": token, "exp": exp })).into_response()
            }
            Err(e) => driver_err(e),
        };
    }
    // Anonymous: deliver only via the operator webhook (consumer mails
    // it onward), cooldown-bounded (#170 wave-3 M3); without a webhook
    // this is an acknowledged no-op.
    if webhook_configured() && local.try_reserve_webhook(&user.id, hakobackend_auth_local::PURPOSE_RESET) {
        if let Ok((token, _exp)) = local
            .issue_action_token(&user.id, hakobackend_auth_local::PURPOSE_RESET)
            .await
        {
            audit::token_issue(hakobackend_auth_local::PURPOSE_RESET, &user.id, &ip);
            let email = user.data.get("email").cloned().unwrap_or(serde_json::Value::Null);
            deliver_action_token(serde_json::json!({
                "purpose": hakobackend_auth_local::PURPOSE_RESET,
                "uid": user.id.clone(),
                "email": email,
                "token": token,
            }));
        }
    }
    ack()
}

async fn auth_reset_confirm(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let ip = audit_ip(&headers, s.limits.trust_proxy);
    let local = match issuance_local(&s).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if token.is_empty() || password.is_empty() {
        return err(StatusCode::BAD_REQUEST, "token + password required");
    }
    match local.confirm_password_reset(token, password).await {
        Ok(uid) => {
            audit::token_confirm(hakobackend_auth_local::PURPOSE_RESET, &uid, true, &ip);
            // A completed reset severs any provider link bound TO this
            // identity as the source (#170 wave-3 H2 persistence): the
            // link doc id is the provider uid (`local:<uid>` here).
            let hot = s.hot().await;
            let _ = hot.db.delete(LINKS_COLLECTION, &format!("local:{uid}")).await;
            // Stolen access tokens keep verifying statelessly until exp;
            // flushing the cache at least drops per-token resolution
            // state immediately (documented residual window: access TTL).
            s.tokcache.clear();
            Json(serde_json::json!({ "success": true })).into_response()
        }
        Err(hakobackend_core::AppError::BadRequest(m)) => err(StatusCode::BAD_REQUEST, m),
        Err(hakobackend_core::AppError::PermissionDenied) | Err(hakobackend_core::AppError::NotFound) => {
            audit::token_confirm(hakobackend_auth_local::PURPOSE_RESET, "", false, &ip);
            uniform_token_denied()
        }
        Err(e) => driver_err(e),
    }
}

async fn auth_me(Extension(auth): Extension<Option<AuthContext>>) -> impl IntoResponse {
    match auth {
        Some(ctx) => Json(serde_json::to_value(ctx).unwrap()).into_response(),
        None => unauthorized(),
    }
}

// --- Realtime: two-way WS + one-way SSE (HTTP_CONTRACT.md §realtime) ---
//
// WS:  -> {"type":"subscribe","key","collection","options"?, "group"?, "token"?}
//      -> {"type":"unsubscribe","key"} | {"type":"ping"} | {"type":"auth","token"}
//      <- {"type":"ready","key"} | {"type":"change","key","kind","doc"}
//      <- {"type":"error","key"?,"message"} | {"type":"pong"}
// SSE: GET /api/stream/<coll>?options=&token= → event: change, data: {kind,doc}.
// Token via Bearer/cookie preferred; ?token= fallback (logged in URL —
// recommended only via TLS; see TLS phase). 100 subs/WS connection limit.

// WS caps live on AppState (ws_max_msg_kb / ws_max_subs); the old
// `WS_MAX_MSG` const is retired. Over-budget subscribes are rejected,
// never silently dropped (see the error above).
async fn ws_handler(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    ws: ws::WebSocketUpgrade,
) -> Response {
    let init = bearer(&headers)
        .or_else(|| read_cookie(&headers, ACCESS_COOKIE))
        .or_else(|| {
            if query_token_allowed(s.tls, &headers) {
                q.get("token").cloned()
            } else {
                None
            }
        });
    let uri = base_uri(s.tls, &headers, "/ws");
    let mut auth = None;
    if let Some(t) = init.clone() {
        auth = resolve_token(&s, &t).await;
    }
    // DPoP-bound tokens must prove at upgrade (per-message proofs don't
    // exist on WS); failure degrades to anonymous like HTTP.
    auth = enforce_dpop(&s, &headers, "GET", &uri, init, auth).await;
    ws.on_upgrade(move |socket| ws_loop(s, socket, auth))
}

async fn ws_send(socket: &mut ws::WebSocket, value: serde_json::Value) -> bool {
    socket.send(ws::Message::Text(value.to_string().into())).await.is_ok()
}

fn ws_err(key: Option<&str>, message: &str) -> serde_json::Value {
    match key {
        Some(k) => serde_json::json!({"type": "error", "key": k, "message": message}),
        None => serde_json::json!({"type": "error", "message": message}),
    }
}

async fn ws_loop(s: AppState, mut socket: ws::WebSocket, mut auth: Option<AuthContext>) {
    let mut subs: HashMap<String, realtime::Subscription> = HashMap::new();
    loop {
        // Single task: socket messages + drain all subscriptions (no dynamic select!).
        let msg = tokio::select! {
            m = socket.recv() => m,
            _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => None,
        };
        if let Some(msg) = msg {
            let text = match msg {
                Ok(ws::Message::Text(t)) => {
                    if t.len() > s.ws_max_msg {
                        break;
                    }
                    t.to_string()
                }
                Ok(ws::Message::Close(_)) | Err(_) => break,
                _ => continue,
            };
            let v: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    if !ws_send(&mut socket, ws_err(None, "message is not JSON")).await {
                        break;
                    }
                    continue;
                }
            };
            match v.get("type").and_then(|t| t.as_str()) {
                Some("ping") => {
                    if !ws_send(&mut socket, serde_json::json!({"type": "pong"})).await {
                        break;
                    }
                }
                Some("auth") => {
                    let token = v.get("token").and_then(|t| t.as_str()).unwrap_or("");
                    let mut next = resolve_token(&s, token).await;
                    // No headers mid-socket: a DPoP-bound token can't prove
                    // here, so Require/MustVerify degrades it to anonymous.
                    if let Some(local) = s.hot().await.local.clone() {
                        let is_local = next
                            .as_ref()
                            .and_then(|c| c.extra.get("provider"))
                            .and_then(|vv| vv.as_str())
                            == Some(hakobackend_auth_local::NAME);
                        if !matches!(dpop_action(local.dpop_mode(), is_local, false), DpopAction::Keep) {
                            next = None;
                        }
                    }
                    auth = next;
                    let ok = auth.is_some();
                    if !ws_send(&mut socket, serde_json::json!({"type": "auth", "ok": ok})).await {
                        break;
                    }
                }
                Some("subscribe") => {
                    let key = v.get("key").and_then(|k| k.as_str()).unwrap_or("").to_string();
                    let collection = v.get("collection").and_then(|c| c.as_str()).unwrap_or("").to_string();
                    if key.is_empty() || collection.is_empty() {
                        if !ws_send(&mut socket, ws_err(None, "key + collection required")).await {
                            break;
                        }
                        continue;
                    }
                    // Multidatabase (issue #13): per-message `db` (absent =
                    // default), validated like the URL channel.
                    let dbname = match v
                        .get("db")
                        .and_then(|d| d.as_str())
                        .map(|d| {
                            if d.is_empty() || !hakobackend_core::valid_db_name(d) {
                                Err(())
                            } else {
                                Ok(d.to_string())
                            }
                        })
                        .unwrap_or_else(|| Ok("default".to_string()))
                    {
                        Ok(d) => d,
                        Err(()) => {
                            if !ws_send(&mut socket, ws_err(Some(&key), "invalid db name")).await {
                                break;
                            }
                            continue;
                        }
                    };
                    if subs.len() >= s.ws_max_subs && !subs.contains_key(&key) {
                        if !ws_send(&mut socket, ws_err(Some(&key), "subscription limit exceeded")).await {
                            break;
                        }
                        continue;
                    }
                    let spec = realtime::SubSpec {
                        collection,
                        options: v
                            .get("options")
                            .map(|o| serde_json::from_value(o.clone()).unwrap_or_default())
                            .unwrap_or_default(),
                        group: v.get("group").and_then(|g| g.as_bool()).unwrap_or(false),
                        db: dbname.clone(),
                    };
                    // Per-subscribe token (legacy authData pattern) overrides connection auth.
                    // Same DPoP rule as the `auth` message: no proof possible here.
                    let mut sub_auth = match v.get("token").and_then(|t| t.as_str()) {
                        Some(t) => resolve_token(&s, t).await,
                        None => auth.clone(),
                    };
                    if v.get("token").is_some() {
                        if let Some(local) = s.hot().await.local.clone() {
                            let is_local = sub_auth
                                .as_ref()
                                .and_then(|c| c.extra.get("provider"))
                                .and_then(|vv| vv.as_str())
                                == Some(hakobackend_auth_local::NAME);
                            if !matches!(dpop_action(local.dpop_mode(), is_local, false), DpopAction::Keep) {
                                sub_auth = None;
                            }
                        }
                    }
                    let hot = s.hot().await;
                    let dbh = match hot.db_for(&dbname) {
                        Ok(h) => h,
                        Err(_) => {
                            if !ws_send(&mut socket, ws_err(Some(&key), "unknown database")).await {
                                break;
                            }
                            continue;
                        }
                    };
                    let policy = hot.policy;
                    let caps = *s.rt_caps.read().unwrap();
                    match realtime::subscribe(dbh, policy, sub_auth, spec, caps).await {
                        Ok(sub) => {
                            // Per-connection snapshot budget (anti memory-bomb).
                            let total: usize =
                                subs.values().map(|s| s.snapshot_docs).sum::<usize>() + sub.snapshot_docs;
                            if total > caps.max_conn_docs {
                                drop(sub);
                                if !ws_send(&mut socket, ws_err(Some(&key), "connection snapshot budget exceeded")).await {
                                    break;
                                }
                                continue;
                            }
                            subs.insert(key.clone(), sub);
                            if !ws_send(&mut socket, serde_json::json!({"type": "ready", "key": key})).await {
                                break;
                            }
                        }
                        Err(e) => {
                            let msg = if matches!(e, hakobackend_core::AppError::PermissionDenied) {
                                "Permission denied by policy"
                            } else {
                                "subscribe failed"
                            };
                            if !ws_send(&mut socket, ws_err(Some(&key), msg)).await {
                                break;
                            }
                        }
                    }
                }
                Some("unsubscribe") => {
                    if let Some(k) = v.get("key").and_then(|k| k.as_str()) {
                        subs.remove(k);
                    }
                }
                _ => {
                    if !ws_send(&mut socket, ws_err(None, "unknown type")).await {
                        break;
                    }
                }
            }
        }
        // Drain all subscriptions to the socket.
        let mut dead = false;
        for (key, sub) in subs.iter_mut() {
            while let Ok(ev) = sub.rx.try_recv() {
                let w = ev.wire();
                let msg = serde_json::json!({"type": "change", "key": key, "kind": w.kind, "doc": w.doc});
                if !ws_send(&mut socket, msg).await {
                    dead = true;
                    break;
                }
            }
            if dead {
                break;
            }
        }
        if dead {
            break;
        }
    }
}

async fn sse_handler(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let collection = match parse_collection_path(&path) {
        PathKind::Collection { collection } if !collection.is_empty() => collection,
        _ => return err(StatusCode::BAD_REQUEST, "SSE only supports collection endpoints"),
    };
    let token = bearer(&headers)
        .or_else(|| read_cookie(&headers, ACCESS_COOKIE))
        .or_else(|| {
            if query_token_allowed(s.tls, &headers) {
                q.get("token").cloned()
            } else {
                None
            }
        });
    let uri = base_uri(s.tls, &headers, &format!("/api/stream/{path}"));
    let auth = match token.clone() {
        Some(t) => resolve_token(&s, &t).await,
        None => None,
    };
    // SSE is a GET: the DPoP proof (if any) rides the handshake headers.
    let auth = enforce_dpop(&s, &headers, "GET", &uri, token, auth).await;
    let options = match parse_options(&q) {
        Ok(o) => o,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    let group = matches!(q.get("group").map(|g| g.as_str()), Some("1") | Some("true"));
    let dbname = match resolve_db_name(&q) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let hot = s.hot().await;
    let dbh = match hot.db_for(&dbname) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let policy = hot.policy;
    let caps = *s.rt_caps.read().unwrap();
    let sub = match realtime::subscribe(dbh, policy, auth, realtime::SubSpec { collection, options, group, db: dbname }, caps).await {
        Ok(sub) => sub,
        Err(e) if matches!(e, hakobackend_core::AppError::PermissionDenied) => return forbidden(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    // Bridge: Subscription (source-task owner) lives in the forwarder task; when
    // the client disconnects, send fails → task stops → source aborted (clean chain).
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<sse::Event, std::convert::Infallible>>();
    tokio::spawn(async move {
        let mut sub = sub;
        while let Some(ev) = sub.rx.recv().await {
            let w = ev.wire();
            match sse::Event::default().event("change").json_data(w) {
                Ok(e) => {
                    if tx.send(Ok(e)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    sse::Sse::new(tokio_stream::wrappers::UnboundedReceiverStream::new(rx))
        .keep_alive(sse::KeepAlive::new().interval(std::time::Duration::from_secs(15)).text("keep-alive"))
        .into_response()
}

// --- GitHub OAuth, BFF pattern: browser redirect, tokens never reach the browser ---

async fn github_login(
    State(s): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let _ = q;
    let g = match s.github.read().await.clone() {
        Some(g) => g,
        None => return err(StatusCode::BAD_REQUEST, "github oauth is not configured"),
    };
    match g.login_url_for(None).await {
            Ok((url, nonce)) => {
                // Browser-binding nonce for the callback (login-CSRF guard).
                let mut h = HeaderMap::new();
                h.append(
                    header::SET_COOKIE,
                    format!("__Host-gh_nonce={nonce}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax")
                        .parse()
                        .unwrap(),
                );
                (StatusCode::FOUND, h, Redirect::to(&url)).into_response()
            }
            Err(_) => err_internal(),
        }
}

async fn github_callback(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let (code, state) = match (q.get("code").cloned(), q.get("state").cloned()) {
        (Some(c), Some(st)) => (c, st),
        _ => return err(StatusCode::BAD_REQUEST, "code + state required"),
    };
    // Global flow only (single-user backend, no tenant bundles).
    let (g, local) = match (s.github.read().await.clone(), s.hot().await.local.clone()) {
        (Some(g), Some(l)) => (g, l),
        _ => return err(StatusCode::BAD_REQUEST, "github oauth requires env credentials + `local` in the chain"),
    };
    // Obfuscate all failures (bad code, stale state, github down).
    let nonce = read_cookie(&headers, "__Host-gh_nonce");
    let (uid, email, login) = match g.callback(&code, &state, nonce.as_deref()).await {
        Ok(v) => v,
        Err(_) => return err(StatusCode::UNAUTHORIZED, "github verification failed"),
    };
    let mut profile = HashMap::new();
    if let Some(l) = login {
        profile.insert("login".to_string(), serde_json::Value::String(l));
    }
    match local.login_external(&uid, email, profile).await {
        Ok((_ctx, tokens)) => {
            let mut h = session_cookies(&local, &tokens, &s.cookies);
            // Single-use nonce: consume the cookie too.
            h.append(
                header::SET_COOKIE,
                "__Host-gh_nonce=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax".parse().unwrap(),
            );
            // BFF: browser returns to the app with a session cookie; no tokens in URL.
            h.insert(header::LOCATION, g.after_login().parse().unwrap());
            (StatusCode::FOUND, h).into_response()
        }
                Err(_) => err_internal(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpop_decision_table() {
        use DpopAction::*;
        // Off / non-local always passes.
        assert_eq!(dpop_action(DpopMode::Off, true, true), Keep);
        assert_eq!(dpop_action(DpopMode::Require, false, false), Keep);
        // Require without proof = strip; with proof = verify.
        assert_eq!(dpop_action(DpopMode::Require, true, false), Strip);
        assert_eq!(dpop_action(DpopMode::Require, true, true), MustVerify);
        // Accept: bearer fallback without proof, verify when proof is present.
        assert_eq!(dpop_action(DpopMode::Accept, true, false), Keep);
        assert_eq!(dpop_action(DpopMode::Accept, true, true), MustVerify);
    }
    #[test]
    fn host_allowlist_matching() {
        // Empty = off (yesterday's default: everything passes).
        assert!(host_allowed(&[], Some("api.example.com")));
        assert!(host_allowed(&[], None));
        let allowed = vec!["api.example.com".to_string()];
        // Exact, case-insensitive, port-stripped.
        assert!(host_allowed(&allowed, Some("api.example.com")));
        assert!(host_allowed(&allowed, Some("API.EXAMPLE.COM")));
        assert!(host_allowed(&allowed, Some("api.example.com:3010")));
        // Loopback ALWAYS passes (local probes, loopback svc, dev) even
        // with a list set — infra-local traffic is never gated.
        assert!(host_allowed(&allowed, Some("127.0.0.1:3005")));
        assert!(host_allowed(&allowed, Some("localhost")));
        assert!(host_allowed(&allowed, Some("[::1]:3005")));
        // Wrong host or missing Host header = refuse.
        assert!(!host_allowed(&allowed, Some("evil.example")));
        assert!(!host_allowed(&allowed, Some("other.internal:9")));
        assert!(!host_allowed(&allowed, None));
    }

    #[test]
    fn request_host_prefers_header_falls_back_to_authority() {
        // h1 shape: Host header wins.
        let req = Request::builder()
            .uri("https://127.0.0.1:3005/api/ready")
            .header(header::HOST, "evil.example")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(request_host(&req), Some("evil.example"));
        // h2 shape: no Host header, :authority from the URI.
        let req = Request::builder()
            .uri("https://api.example.com:3005/api/ready")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(request_host(&req), Some("api.example.com:3005"));
        // Neither: refuse path (host_allowed handles).
        let req = Request::builder()
            .uri("/api/ready")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(request_host(&req), None);
    }

    #[test]
    fn plain_companion_only_when_tls_leaves_loopback_plain() {
        use std::net::{IpAddr, SocketAddr};
        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let any4: IpAddr = "0.0.0.0".parse().unwrap();
        let pub4: IpAddr = "203.0.113.237".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();
        // TLS off: plain is already served wherever it binds - no companion.
        assert_eq!(plain_companion_for(false, true, &[pub4], 3005), None);
        // Opted out: none even with TLS on a public IP.
        assert_eq!(plain_companion_for(true, false, &[pub4], 3005), None);
        // Any bind covering loopback suppresses the companion (one check
        // across the whole multi-bind set - a single companion max).
        for ips in [vec![any4], vec![lo4], vec![lo6], vec!["::".parse().unwrap()], vec![pub4, lo4]] {
            assert_eq!(plain_companion_for(true, true, &ips, 3005), None);
        }
        // TLS on public IP(s) only: one plain companion on loopback.
        assert_eq!(
            plain_companion_for(true, true, &[pub4], 3010),
            Some("127.0.0.1:3010".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            plain_companion_for(true, true, &[pub4, "10.10.8.8".parse().unwrap()], 3010),
            Some("127.0.0.1:3010".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn host_list_splits_trims_and_drops_empties() {
        assert_eq!(split_hosts("0.0.0.0"), vec!["0.0.0.0".to_string()]);
        assert_eq!(
            split_hosts("somehost.com,10.10.8.8"),
            vec!["somehost.com".to_string(), "10.10.8.8".to_string()]
        );
        assert_eq!(
            split_hosts("  a.com ,, b.com, "),
            vec!["a.com".to_string(), "b.com".to_string()]
        );
        assert!(split_hosts("  , ").is_empty());
    }

    #[test]
    fn cors_echoes_http_origins_only() {
        // Mirrors the nginx map it replaces: echo any http(s) Origin.
        let open: Vec<String> = vec![];
        let h = cors_headers(Some("https://app.example.com"), &open).unwrap();
        assert_eq!(
            h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            h.get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        assert!(h.contains_key(header::VARY));
        assert!(cors_headers(Some("http://localhost:3000"), &open).is_some());
        // Non-http, null, missing = no CORS headers.
        assert!(cors_headers(Some("ftp://x"), &open).is_none());
        assert!(cors_headers(Some("null"), &open).is_none());
        assert!(cors_headers(None, &open).is_none());
    }

    #[test]
    fn cors_allowlist_is_exact() {
        let allowed = vec!["https://app.example.com".to_string()];
        assert!(cors_headers(Some("https://app.example.com"), &allowed).is_some());
        // Subdomain, scheme, port, and prefix games all miss.
        assert!(cors_headers(Some("https://evil.example.com"), &allowed).is_none());
        assert!(cors_headers(Some("http://app.example.com"), &allowed).is_none());
        assert!(cors_headers(Some("https://app.example.com:8443"), &allowed).is_none());
        assert!(cors_headers(Some("https://app.example.com.evil.com"), &allowed).is_none());
    }

    #[test]
    fn cookie_pair_shapes_flags() {
        let strict = CookieConf {
            secure: true,
            samesite: "Strict".into(),
            path: "/".into(),
            domain: None,
        };
        assert_eq!(
            strict.pair("ub_access", "tok", 600),
            "ub_access=tok; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Strict"
        );
        let lax = CookieConf {
            secure: false,
            samesite: "Lax".into(),
            path: "/api".into(),
            domain: Some("example.com".into()),
        };
        assert_eq!(
            lax.pair("n", "", 0),
            "n=; Path=/api; Max-Age=0; HttpOnly; Domain=example.com; SameSite=Lax"
        );
    }

    #[test]
    fn csrf_strips_ports_both_sides() {
        let none: &[String] = &[];
        // Cross-port same-host: app :443 -> API :3000. Origin as
        // browsers send it (default port omitted) vs Host with port.
        assert!(csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://api.example.com"),
            none
        ));
        // Exact same + explicit port both sides.
        assert!(csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://api.example.com:3000"),
            none
        ));
        // True cross-site still fails (with and without ports).
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://evil.example.com"),
            none
        ));
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://evil.example.com:3000"),
            none
        ));
        // Subdomain games fail.
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://api.example.com.evil.com"),
            none
        ));
        // Absent Origin (curl/scripts) passes; absent Host fails closed
        // against any Origin.
        assert!(csrf_origin_ok(Some("h:3000"), None, none));
        assert!(!csrf_origin_ok(None, Some("https://h"), none));
        // Bracketed v6 with ports.
        assert!(csrf_origin_ok(Some("[::1]:3000"), Some("http://[::1]:3000"), none));
        assert!(csrf_origin_ok(Some("[::1]:3000"), Some("http://[::1]"), none));
        assert!(!csrf_origin_ok(Some("[::1]:3000"), Some("http://[::2]:3000"), none));
    }

    #[test]
    fn csrf_trusts_cors_allowlist() {
        // Issue #4: an Origin exactly on the CORS allowlist passes even
        // when the Host differs (operator-trusted web origin).
        let allow = vec!["https://app.example.com".to_string()];
        assert!(csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://app.example.com"),
            &allow
        ));
        // Exact match only: scheme, suffix and substring games fail.
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("http://app.example.com"),
            &allow
        ));
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://app.example.com.evil.com"),
            &allow
        ));
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://evil.example.com"),
            &allow
        ));
        // Empty allowlist = yesterday's behavior (host match only).
        let none: &[String] = &[];
        assert!(!csrf_origin_ok(
            Some("api.example.com:3000"),
            Some("https://app.example.com"),
            none
        ));
    }

    #[test]
    fn reencode_query_keeps_json() {
        // options={...} must survive Uri parsing (the #5 crash vector:
        // `{`, `}`, `"` are InvalidUriChar raw) and decode back byte-identical.
        let pq = "/api/collections/s?options={\"filters\":[],\"limit\":1}";
        let out = reencode_query(pq);
        // Structural chars are encoded, never raw.
        assert!(out.contains("%7B") && out.contains("%7D") && out.contains("%22"));
        // The encoded form parses as a Uri (this panicked before the fix).
        let uri: axum::http::Uri = out.parse().expect("re-encoded alias target parses");
        assert_eq!(uri.path(), "/api/collections/s");
        // Spaces encode; paths without query pass through.
        assert_eq!(reencode_query("/a?x=a b"), "/a?x=a%20b");
        assert_eq!(reencode_query("/a"), "/a");
    }

    #[test]
    fn alias_e2e_transform() {
        // Full middleware transform (minus tower): the exact pq the router sees.
        let table = alias::AliasTable::new(
            alias::compile_all(&[(
                "/api/alias/students/:sid/:pin".into(),
                "/api/collections/students".into(),
                "options={\"filters\":[{\"field\":\"sid\",\"op\":\"==\",\"value\":\"{sid}\"},{\"field\":\"pin\",\"op\":\"==\",\"value\":\"{pin}\"}],\"limit\":1}".into(),
                None,
            )])
            .unwrap(),
        );
        let sub = "/students/S1/987";
        let (target_path, target_q) = table.rewrite(sub, "default").expect("match");
        let merged = alias::merge_query(&target_q, None);
        let pq = format!("{target_path}?{merged}");
        let pq = reencode_query(&pq);
        let uri: axum::http::Uri = pq.parse().expect("parses");
        assert_eq!(uri.path(), "/api/collections/students");
        // The decoded query must equal the direct-call query byte-for-byte.
        let decoded: String = percent_decode(uri.query().unwrap());
        assert_eq!(
            decoded,
            "options={\"filters\":[{\"field\":\"sid\",\"op\":\"==\",\"value\":\"S1\"},{\"field\":\"pin\",\"op\":\"==\",\"value\":\"987\"}],\"limit\":1}"
        );
    }

    /// Full-stack alias proof (issue #5): alias and direct call travel
    /// the production router + all layers and return byte-identical bodies.
    #[tokio::test]
    async fn alias_routes_end_to_end() {
        use tower::ServiceExt;
        let (st, raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "alias_stack").await;
        raw.set(
            "students",
            "S1",
            incoming_doc("S1", serde_json::json!({"sid": "S1", "pin": "987"})),
            false,
        )
        .await
        .unwrap();
        *st.aliases.write().unwrap() = Arc::new(alias::AliasTable::new(
            alias::compile_all(&[(
                "/api/alias/students/:sid/:pin".into(),
                "/api/collections/students".into(),
                "options={\"filters\":[{\"field\":\"sid\",\"op\":\"==\",\"value\":\"{sid}\"},{\"field\":\"pin\",\"op\":\"==\",\"value\":\"{pin}\"}],\"limit\":1}".into(),
                None,
            )])
            .unwrap(),
        ));
        async fn get(app: Router, uri: &str) -> (StatusCode, Vec<u8>) {
            let req = Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        // Raw `{ } "` never hit the wire: clients percent-encode, exactly
        // like reencode_query does for rewritten targets.
        let direct_uri = reencode_query("/api/collections/students?options={\"filters\":[{\"field\":\"sid\",\"op\":\"==\",\"value\":\"S1\"},{\"field\":\"pin\",\"op\":\"==\",\"value\":\"987\"}],\"limit\":1}");
        // SAME router instance for every call below.
        let app = build_router(st.clone(), vec![], false);
        let (as_, via_alias) = get(app.clone(), "/api/alias/students/S1/987").await;
        let (ds, direct) = get(app.clone(), &direct_uri).await;
        assert_eq!(as_, StatusCode::OK);
        assert_eq!(ds, StatusCode::OK);
        assert_eq!(via_alias, direct);
        // Wrong pin: same shape, empty result (never a leak, never an error).
        let (ws, wrong) = get(app.clone(), "/api/alias/students/S1/000").await;
        assert_eq!(ws, StatusCode::OK);
        assert_eq!(wrong, b"[]");
        // Unmatched alias pattern: empty 404, like an unknown route.
        let (ns, _) = get(app, "/api/alias/students/only-one").await;
        assert_eq!(ns, StatusCode::NOT_FOUND);
    }

    /// Alias x multidb (#165): per-db entries select by resolved request
    /// db, db-less entries match any db, a target_query db pin beats the
    /// request ?db=, and dotted policy applies on the target.
    #[tokio::test]
    async fn alias_multidb_end_to_end() {
        use tower::ServiceExt;
        let st = rbw_cluster_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.\"app1.secret\"]\nread = \"deny\"\n",
            "aliasmdb",
            &[("default", "db0"), ("app1", "db1")],
        )
        .await;
        *st.aliases.write().unwrap() = Arc::new(alias::AliasTable::new(
            alias::compile_all(&[
                // Per-db entry: only matches ?db=app1 requests.
                ("/api/alias/things/:id".into(), "/api/collections/things".into(), "".into(), Some("app1".into())),
                // Global entry (any db), reached when no per-db entry matches.
                ("/api/alias/things/:id".into(), "/api/collections/things".into(), "".into(), None),
                // Pinned-db entry: target_query pin wins over request ?db=.
                ("/api/alias/pinned/:id".into(), "/api/collections/things".into(), "db=app1".into(), None),
                // Dotted-policy probe through an alias.
                ("/api/alias/secret/:id".into(), "/api/collections/secret".into(), "db=app1".into(), None),
            ])
            .unwrap(),
        ));
        let app = build_router(st.clone(), vec![], false);
        async fn call(app: Router, method: &str, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b.header("content-type", "application/json").body(axum::body::Body::from(v.to_string())).unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024).await.unwrap().to_vec();
            (status, body)
        }
        // Seed the same id in both databases with different payloads.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/things/x", Some(serde_json::json!({"db": "default"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/things/x?db=app1", Some(serde_json::json!({"db": "app1"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/secret/s?db=app1", Some(serde_json::json!({"z": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        // Per-db entry: ?db=app1 selects the app1 entry (and db), absent db selects global/default.
        let (s, b) = call(app.clone(), "GET", "/api/alias/things/x?db=app1", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("app1"), "got: {}", String::from_utf8_lossy(&b));
        let (s, b) = call(app.clone(), "GET", "/api/alias/things/x", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("default"), "got: {}", String::from_utf8_lossy(&b));
        // Pinned db beats a conflicting request ?db= (alias-wins, singular).
        let (s, b) = call(app.clone(), "GET", "/api/alias/pinned/x?db=default", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("app1"), "got: {}", String::from_utf8_lossy(&b));
        // Dotted policy on the alias target: app1.secret read=deny -> 403 via alias.
        let (s, _) = call(app.clone(), "GET", "/api/alias/secret/s", None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    /// Ops knobs end-to-end (issue #4): read_only 503s writes with
    /// Retry-After while reads pass; max_batch_ops caps batch/transaction.
    #[tokio::test]
    async fn ops_knobs_end_to_end() {
        use tower::ServiceExt;
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "ops_knobs").await;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let headers = res.headers().clone();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, headers, body)
        }
        let app = build_router(st.clone(), vec![], false);
        // Seed with the gate open.
        let (s, _, _) = call(app.clone(), "PUT", "/api/collections/m/a", Some(serde_json::json!({"z": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        // Maintenance on: writes 503 + Retry-After, reads pass.
        st.read_only.store(true, std::sync::atomic::Ordering::Relaxed);
        let (s, h, _) = call(app.clone(), "PUT", "/api/collections/m/a", Some(serde_json::json!({"z": 2}))).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert!(h.contains_key("retry-after"));
        let (s, _, _) = call(app.clone(), "DELETE", "/api/collections/m/a", None).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        let (s, _, _) = call(
            app.clone(),
            "POST",
            "/api/batch",
            Some(serde_json::json!({"operations": []})),
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        let (s, body) = {
            let (s, _, b) = call(app.clone(), "GET", "/api/collections/m/a", None).await;
            (s, b)
        };
        assert_eq!(s, StatusCode::OK);
        // The blocked overwrite never landed (still z:1, not z:2).
        assert!(String::from_utf8_lossy(&body).contains("\"z\":1"));
        // Gate off, cap tightened: oversized batch/tx refuse.
        st.read_only.store(false, std::sync::atomic::Ordering::Relaxed);
        st.max_batch_ops.store(1, std::sync::atomic::Ordering::Relaxed);
        let two = serde_json::json!({"operations": [
            {"type": "get", "collection": "m", "id": "a"},
            {"type": "get", "collection": "m", "id": "a"},
        ]});
        let (s, _, b) = call(app.clone(), "POST", "/api/batch", Some(two.clone())).await;
        // Legacy quirk preserved: batch failures are always 500, no code.
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(String::from_utf8_lossy(&b).contains("too many ops (max 1)"));
        let (s, _, b) = call(app.clone(), "POST", "/api/transaction", Some(two)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&b).contains("too many ops (max 1)"));
    }

    /// Document references over HTTP (issue #21 addendum 2): the
    /// {"__ref__":"col/id"} marker survives the write path as a typed
    /// Reference (roundtrip + Eq filter), reads surface the marker for
    /// client-side follow (field-path GET included).
    #[tokio::test]
    async fn reference_marker_roundtrip_and_filter() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_ref_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/users/u1",
            Some(serde_json::json!({"name": "Ann"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/orders/o1",
            Some(serde_json::json!({"owner": {"__ref__": "users/u1"}}))).await;
        assert_eq!(s, StatusCode::OK);
        // Marker roundtrips (typed server-side, marker on the wire).
        let (s, b) = call(app.clone(), "GET", "/api/collections/orders/o1", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"__ref__\":\"users/u1\""));
        // Field-path GET surfaces the marker for client-side follow.
        let (s, b) = call(app.clone(), "GET", "/api/collections/orders/o1/owner", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"__ref__\":\"users/u1\""));
        // Eq filter on the ref field matches (marker value, both sides).
        let (s, b) = call(app.clone(), "GET",
            &reencode_query("/api/collections/orders?options={\"filters\":[{\"field\":\"owner\",\"op\":\"==\",\"value\":{\"__ref__\":\"users/u1\"}}]}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"o1\""));
    }

    /// Vector HTTP loop, native (hako): PUT float arrays → create index →
    /// KNN search ordered with exact scores; dim mismatch + bad dim +
    /// unknown metric are loud 400s. Polls to settle background indexing
    /// (same rule as engine tests: Near fail-closes before ready).
    #[tokio::test]
    async fn vector_http_native() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_vec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        // Index BEFORE writing: pre-index docs land as plain arrays and
        // stay unindexed (only Binary encodes index; create-first is the
        // documented order).
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("vector(emb)"));
        for (id, emb) in [("a", "[1.0,0.0]"), ("b", "[0.0,1.0]"), ("c", "[1.0,1.0]")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/pts/{id}"),
                Some(serde_json::json!({"emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let search = || call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.5], "k": 2})));
        // Settle polling: 2 req/s stays far under the test limiter
        // (600/min); 429s are tolerated, anything else fails fast.
        let mut hits = serde_json::Value::Null;
        for _ in 0..90 {
            let (s, b) = search().await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            hits = serde_json::from_slice(&b).unwrap();
            if hits.as_array().is_some_and(|a| a.len() == 2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let arr = hits.as_array().expect("2 hits after settle");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], "c");
        assert_eq!(arr[1]["id"], "a");
        assert!((arr[0]["score"].as_f64().unwrap() - 0.0513167).abs() < 1e-4);
        // Loud 400s: dim mismatch, bad dim, unknown metric, k=0.
        let (s, _) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.5, 0.0]}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 0}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0], "metric": "dot"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.5], "k": 0}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// Vector HTTP loop, gateway fallback (sqlite has no native vector):
    /// search works with no index at all (exact scan), create rejects
    /// clearly naming the hako driver.
    #[tokio::test]
    async fn vector_http_gateway_fallback() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "vecfb").await;
        let app = build_router(st.clone(), vec![], false);
        for (id, emb) in [("a", "[1.0,0.0]"), ("b", "[0.0,1.0]"), ("c", "[1.0,1.0]")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/pts/{id}"),
                Some(serde_json::json!({"emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, b) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.5], "k": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let arr = hits.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], "c");
        assert_eq!(arr[1]["id"], "a");
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 2}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("no vector-index support"));
    }

    /// Graph HTTP loop, native (hako): track -> PUT refs -> BFS walk with
    /// depths; loud 400s for bad direction/depth/k. Settle polling mirrors
    /// the vector loop (2 req/s, 429-tolerant).
    #[tokio::test]
    async fn traverse_http_native() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_trav_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, b) = call(app.clone(), "POST", "/api/traverse-index",
            Some(serde_json::json!({"collection": "g"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("traverse(g)"));
        for (id, tgt) in [("a", "g/b"), ("b", "g/c")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/g/{id}"),
                Some(serde_json::json!({"link": {"__ref__": tgt}}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, _) = call(app.clone(), "PUT", "/api/collections/g/c",
            Some(serde_json::json!({"v": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let search = || call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a", "direction": "outgoing", "max_depth": 10, "k": 100})));
        let mut hits = serde_json::Value::Null;
        for _ in 0..90 {
            let (s, b) = search().await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            hits = serde_json::from_slice(&b).unwrap();
            if hits.as_array().is_some_and(|a| a.len() == 2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let arr = hits.as_array().expect("2 hits after settle");
        assert_eq!(arr[0]["id"], "b");
        assert_eq!(arr[0]["depth"], 1);
        assert_eq!(arr[1]["id"], "c");
        assert_eq!(arr[1]["depth"], 2);
        // Loud 400s: bad direction, depth 0, k 0, missing start_id.
        let (s, _) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a", "direction": "sideways"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a", "max_depth": 0}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a", "k": 0}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": ""}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Weighted leg: edge docs a -1-> b -1-> c plus a -10-> c.
        let (s, b) = call(app.clone(), "POST", "/api/edge-index",
            Some(serde_json::json!({"collection": "rel"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, f, t, w) in [("e1", "a", "b", 1.0), ("e2", "b", "c", 1.0), ("e3", "a", "c", 10.0)] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/rel/{id}"),
                Some(serde_json::json!({"_from": {"__ref__": format!("n/{f}")}, "_to": {"__ref__": format!("n/{t}")}, "w": w}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        for id in ["a", "b", "c"] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/n/{id}"),
                Some(serde_json::json!({"v": 1}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, b) = call(app.clone(), "POST", "/api/traverse-search/n",
            Some(serde_json::json!({"start_id": "a", "via": "rel", "weight": "w", "max_depth": 10, "k": 100}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let whits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let warr = whits.as_array().unwrap();
        assert_eq!(warr.len(), 2);
        assert_eq!(warr[0]["id"], "b");
        assert!((warr[0]["cost"].as_f64().unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(warr[1]["id"], "c");
        assert!((warr[1]["cost"].as_f64().unwrap() - 2.0).abs() < 1e-9, "cheapest a-b-c: {warr:?}");
    }

    /// Filtered vector lane + readiness (#87) over HTTP: HNSW params
    /// accepted (0 → loud 400), readiness pollable, admission filters
    /// run before truncation, distance cap applies.
    #[tokio::test]
    async fn vector_filtered_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_vfilt87_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        // HNSW params ride through; zero is a loud 400.
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 2, "m": 16, "ef_search": 64}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let created: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert!(created["ready"].is_boolean(), "create response carries readiness: {created}");
        let (s, _) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb2", "dim": 2, "m": 0}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        for (id, cat, emb) in [("a", "y", "[1.0,0.0]"), ("b", "x", "[0.9,0.1]"), ("c", "x", "[0.0,1.0]")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/pts/{id}"),
                Some(serde_json::json!({"cat": cat, "emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        // Readiness poll (bounded, 429-tolerant).
        let mut ready = false;
        for _ in 0..60 {
            let (s, b) = call(app.clone(), "GET", "/api/vector-index?collection=pts&field=emb", None).await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            if serde_json::from_slice::<serde_json::Value>(&b).map(|v| v["ready"] == serde_json::json!(true)).unwrap_or(false) {
                ready = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(ready, "vector index never became ready");
        // Filtered search: global nearest (a, cat=y) excluded by admission.
        let (s, b) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.0], "k": 1,
                "filters": {"filters": [{"field": "cat", "op": "==", "value": "x"}]}}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(hits[0]["id"], "b");
        // Distance cap: nothing within 0.001 of [1,0] among cat=x.
        let (s, b) = call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.0], "k": 10, "max_distance": 0.001,
                "filters": {"filters": [{"field": "cat", "op": "==", "value": "x"}]}}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(hits.as_array().unwrap().len(), 0);
        // Inner-product metric parses and creates/scores.
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts2", "field": "emb", "dim": 2, "metric": "inner_product"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    }

    /// Policy eval endpoint (#35): admin-gated, pure evaluation —
    /// claim rules, fields gates, anonymous identity, method parsing.
    #[tokio::test]
    async fn admin_policy_eval_endpoint() {
        use axum::response::IntoResponse as _;
        let (mut st, _db) = rbw_state(
            "[collections.docs]\nread = \"claim:role=maintainer,admin\"\ncreate = \"fields:unit=auth.unit\"\n[collections.open]\nread = \"public\"\n",
            "polic35",
        )
        .await;
        st.admin_uids = Arc::new(vec!["local:admin".into()]);
        let admin = Some(AuthContext { uid: "local:admin".into(), extra: Default::default() });
        let body = |collection: &str, method: &str, uid: Option<&str>, claims: serde_json::Value, doc: Option<serde_json::Value>, data: Option<serde_json::Value>| {
            PolicyEvalBody {
                collection: collection.into(),
                method: method.into(),
                uid: uid.map(|s| s.to_string()),
                claims: serde_json::from_value(claims).unwrap(),
                doc: doc.map(|d| d.as_object().unwrap().clone()),
                data: data.map(|d| d.as_object().unwrap().clone()),
            }
        };
        let call = |auth: Option<AuthContext>, b: PolicyEvalBody| {
            let st = st.clone();
            async move {
                let resp = admin_policy_eval(State(st), Extension(auth), Query(std::collections::HashMap::new()), Json(b)).await.into_response();
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or(serde_json::Value::Null))
            }
        };
        // Anonymous against a claim-gated read: denied, with diagnostics.
        let (s, v) = call(admin.clone(), body("docs", "get", None, serde_json::json!({}), None, None)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["allowed"], serde_json::json!(false));
        assert_eq!(v["rule_is_fields"], serde_json::json!(false));
        // Matching claim: allowed.
        let (s, v) = call(admin.clone(), body("docs", "get", Some("local:u1"), serde_json::json!({"role": "admin"}), None, None)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["allowed"], serde_json::json!(true));
        // Wrong claim: denied.
        let (_, v) = call(admin.clone(), body("docs", "get", Some("local:u1"), serde_json::json!({"role": "viewer"}), None, None)).await;
        assert_eq!(v["allowed"], serde_json::json!(false));
        // Public read, anonymous: allowed.
        let (_, v) = call(admin.clone(), body("open", "get", None, serde_json::json!({}), None, None)).await;
        assert_eq!(v["allowed"], serde_json::json!(true));
        // Fields rule on create: rule flagged, data gate decides.
        let (_, v) = call(admin.clone(), body("docs", "create", Some("local:u1"), serde_json::json!({"unit": "ops"}), None, Some(serde_json::json!({"unit": "ops"})))).await;
        assert_eq!(v["rule_is_fields"], serde_json::json!(true));
        assert_eq!(v["fields_allowed"], serde_json::json!(true));
        let (_, v) = call(admin.clone(), body("docs", "create", Some("local:u1"), serde_json::json!({"unit": "ops"}), None, Some(serde_json::json!({"unit": "sec"})))).await;
        assert_eq!(v["fields_allowed"], serde_json::json!(false));
        // Non-admin caller: 403 before any evaluation.
        let (s, _) = call(None, body("open", "get", None, serde_json::json!({}), None, None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = call(Some(AuthContext { uid: "local:mallory".into(), extra: Default::default() }), body("open", "get", None, serde_json::json!({}), None, None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Unknown method: 400.
        let (s, _) = call(admin, body("docs", "teleport", None, serde_json::json!({}), None, None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// Aggregates over HTTP (#86): min/max (native on hako) + grouped
    /// rows, through the TtlDb production wrapper — an expired doc with
    /// an extreme value must not leak into min/max or group counts.
    /// #141: List admits but Get is doc-dependent ("auth") — vector hits
    /// must be Get-filtered (anonymous sees none), aggregate likewise
    /// covers only Get-visible docs. Fast path (get=public) unchanged.
    /// Schema endpoints (#156): sqlite has no schema surface (loud 501);
    /// a fields-ruled Update slot denies fail-closed before the driver.
    #[tokio::test]
    async fn schema_endpoints_gates() {
        use tower::ServiceExt;
        // Public update: driver Unsupported -> 501 on PUT and GET.
        let (st, _db) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "schemapub").await;
        let app = build_router(st, vec![], false);
        let req = |m: &str, uri: &str, body: Option<serde_json::Value>| {
            let b = Request::builder().method(m).uri(uri).header("content-type", "application/json");
            match body {
                Some(v) => b.body(axum::body::Body::from(v.to_string())).unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            }
        };
        let resp = app.clone().oneshot(req("PUT", "/api/schema/users", Some(serde_json::json!({"fields": [{"name": "nip", "kind": "string", "required": true}]})))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "sqlite schema PUT must 501");
        let resp = app.clone().oneshot(req("GET", "/api/schema/users", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "sqlite schema GET must 501");
        let resp = app.oneshot(req("GET", "/api/schemas", None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "sqlite schema list must 501");
        // Fields-ruled update on the collection: denied before driver.
        let (st, _db) = rbw_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.users]\nupdate = \"fields:nip=auth.unit\"\n",
            "schemafields",
        )
        .await;
        let app = build_router(st, vec![], false);
        let resp = app.oneshot(req("PUT", "/api/schema/users", Some(serde_json::json!({"fields": []})))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "fields-ruled update must deny schema writes");
    }

    /// Join endpoint (#88): gateway lane on sqlite serves keyed joins;
    /// List admits outer, but doc-dependent Get on EITHER side filters
    /// rows per doc (#141 discipline).
    #[tokio::test]
    async fn join_endpoint_gateway_and_get_boundary() {
        use tower::ServiceExt;
        for (tag, policy, expect_rows) in [
            ("joinpub", "[defaults]\nread = \"public\"\nwrite = \"public\"\n", 1usize),
            ("joinouter", "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.posts]\nget = \"auth\"\n", 0usize),
            ("joininner", "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.authors]\nget = \"auth\"\n", 0usize),
        ] {
            let (st, db) = rbw_state(policy, tag).await;
            let mkdoc = |id: &str, v: serde_json::Value| hakobackend_core::Doc {
                id: id.into(),
                data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
            };
            db.set("authors", "a1", mkdoc("a1", serde_json::json!({"name": "Ada"})), false).await.unwrap();
            db.set("posts", "p1", mkdoc("p1", serde_json::json!({"author": "a1"})), false).await.unwrap();
            let app = build_router(st, vec![], false);
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/join/posts")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!({ "join": { "collection": "authors", "on_outer": "author", "mode": "keyed" } }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "tag={tag}");
            let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), expect_rows, "tag={tag} rows={rows}");
            if expect_rows == 1 {
                assert_eq!(rows[0]["outer"]["id"], serde_json::json!("p1"));
                assert_eq!(rows[0]["inner"]["name"], serde_json::json!("Ada"));
            }
        }
    }

    /// #142: generic writes cannot forge file metadata; downloads
    /// verify content against the declared type and never serve
    /// relabeled payloads inline on the API origin.
    #[tokio::test]
    async fn file_meta_forgery_and_download_hardening() {
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;
        let (st, db) = rbw_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n",
            "filemeta",
        )
        .await;
        let meta = |sha: &str, mime: &str, size: u64| {
            serde_json::json!({ "state": "ready", "sha256": sha, "mime": mime, "size": size, "name": "x.bin" })
        };
        // Forged meta on create -> 400.
        let forged = "a".repeat(64);
        let r = write_doc(
            st.clone(),
            None,
            "docs/d1".into(),
            serde_json::json!({ "file": meta(&forged, "text/html", 3) }),
            false,
            false,
            "default",
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "forged meta create must reject");
        // Seed a legit file doc directly (simulating commit_file) + blob.
        let png: &[u8] = b"\x89PNG\r\n\x1a\nPAYLOADDATA";
        let sha = format!("{:x}", Sha256::digest(png));
        let dir = st.files.dir.clone().expect("files on in test state");
        let fpath = files::bytes_path(&dir, &sha);
        std::fs::create_dir_all(fpath.parent().unwrap()).unwrap();
        std::fs::write(&fpath, png).unwrap();
        let mut data = std::collections::HashMap::new();
        data.insert("file".to_string(), meta(&sha, "image/png", png.len() as u64));
        data.insert("title".to_string(), serde_json::json!("t1"));
        db.set("docs", "d1", hakobackend_core::Doc { id: "d1".into(), data }, false).await.unwrap();
        // Echo of the identical meta on full PUT is allowed.
        let echo = write_doc(
            st.clone(),
            None,
            "docs/d1".into(),
            serde_json::json!({ "title": "t2", "file": meta(&sha, "image/png", png.len() as u64) }),
            false,
            false,
            "default",
        )
        .await;
        assert_eq!(echo.status(), StatusCode::OK, "unchanged meta echo must pass");
        // Changed meta (relabel) -> 400.
        let r = write_doc(
            st.clone(),
            None,
            "docs/d1".into(),
            serde_json::json!({ "title": "t3", "file": meta(&sha, "text/html", png.len() as u64) }),
            false,
            false,
            "default",
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "relabel must reject");
        // Download: legit png serves inline + nosniff.
        let app = build_router(st, vec![], false);
        let get_dl = |app: Router, uri: String| async move {
            app.oneshot(Request::builder().method("GET").uri(uri).body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap()
        };
        let resp = get_dl(app.clone(), "/api/files/docs/d1".to_string()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        assert_eq!(resp.headers()["content-disposition"], "inline");
        // Relabel the stored meta directly in the DB (simulating a doc
        // written before this guard / via another path): download must
        // not serve it inline as HTML.
        let mut relabeled = std::collections::HashMap::new();
        relabeled.insert("file".to_string(), meta(&sha, "text/html", png.len() as u64));
        db.set("docs", "d2", hakobackend_core::Doc { id: "d2".into(), data: relabeled }, false).await.unwrap();
        let resp = get_dl(app.clone(), "/api/files/docs/d2".to_string()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()["content-disposition"].to_str().unwrap().starts_with("attachment"),
            "relabeled payload must be attachment, got {:?}",
            resp.headers().get("content-disposition")
        );
        // Magic mismatch (declared png, html bytes) -> refused 502.
        let html: &[u8] = b"<html><script>alert(1)</script></html>";
        let sha2_hex = format!("{:x}", Sha256::digest(html));
        let fpath2 = files::bytes_path(&dir, &sha2_hex);
        std::fs::create_dir_all(fpath2.parent().unwrap()).unwrap();
        std::fs::write(&fpath2, html).unwrap();
        let mut bad = std::collections::HashMap::new();
        bad.insert("file".to_string(), meta(&sha2_hex, "image/png", html.len() as u64));
        db.set("docs", "d3", hakobackend_core::Doc { id: "d3".into(), data: bad }, false).await.unwrap();
        let resp = get_dl(app, "/api/files/docs/d3".to_string()).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "magic mismatch must refuse");
    }

    #[tokio::test]
    async fn search_surfaces_respect_get_boundary() {
        use tower::ServiceExt;
        for (tag, get_rule, expect_hits) in [("getauth", "auth", 0usize), ("getpub", "public", 1usize)] {
            let (st, db) = rbw_state(
                &format!("[collections.docs]\nlist = \"public\"\nget = \"{get_rule}\"\n"),
                tag,
            )
            .await;
            let app = build_router(st, vec![], false);
            // Seed one doc with a 2-dim embedding (sqlite exact-scan lane).
            let mut data = std::collections::HashMap::new();
            data.insert("emb".to_string(), serde_json::json!([1.0, 0.0]));
            data.insert("n".to_string(), serde_json::json!(7));
            db.set("docs", "d1", hakobackend_core::Doc { id: "d1".into(), data }, false).await.unwrap();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/vector-search/docs")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!({ "field": "emb", "query": [1.0, 0.0], "k": 5 }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "tag={tag}");
            let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            let hits: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(hits.as_array().unwrap().len(), expect_hits, "tag={tag} hits={hits}");
            // Aggregate count follows the same boundary.
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/aggregate/docs")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!({ "options": {}, "aggregations": [{ "type": "count" }, { "type": "sum", "field": "n" }] }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "tag={tag}");
            let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            let agg: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let want_count = expect_hits as u64;
            assert_eq!(agg["count_count"].as_u64(), Some(want_count), "tag={tag} agg={agg}");
        }
    }

    #[tokio::test]
    async fn aggregate_minmax_group_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_agg86_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> = Arc::new(hakobackend_core::ttl::TtlDb::new(
            HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap(),
        ));
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        for (id, body) in [
            ("a", serde_json::json!({"cat": "x", "age": 10})),
            ("b", serde_json::json!({"cat": "x", "age": 30})),
            ("c", serde_json::json!({"cat": "y", "age": 5})),
            ("dead", serde_json::json!({"cat": "y", "age": 1, "__ttl_at": 1})),
        ] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/items/{id}"), Some(body)).await;
            assert_eq!(s, StatusCode::OK);
        }
        // Flat min/max: expired age=1 must not win min.
        let (s, b) = call(app.clone(), "POST", "/api/aggregate/items",
            Some(serde_json::json!({"aggregations": [
                {"type": "min", "field": "age"},
                {"type": "max", "field": "age"},
                {"type": "count"},
                {"type": "count_distinct", "field": "age"},
            ]}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let flat: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(flat["min_age"], serde_json::json!(5.0));
        assert_eq!(flat["max_age"], serde_json::json!(30.0));
        assert_eq!(flat["count_count"], serde_json::json!(3));
        assert_eq!(flat["count_distinct_age"], serde_json::json!(3.0), "COUNT(DISTINCT age) #257: {flat}");
        // Grouped rows: y counts only the live doc.
        let (s, b) = call(app.clone(), "POST", "/api/aggregate/items",
            Some(serde_json::json!({"group_by": "cat", "aggregations": [
                {"type": "count"},
                {"type": "sum", "field": "age"},
                {"type": "min", "field": "age"},
                {"type": "count_distinct", "field": "age"},
            ]}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let rows: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let arr = rows.as_array().expect("group rows array");
        let by = |k: &str| arr.iter().find(|r| r["key"] == serde_json::json!(k)).expect("group row").clone();
        assert_eq!(by("x")["count"], serde_json::json!(2.0));
        assert_eq!(by("x")["sum_age"], serde_json::json!(40.0));
        assert_eq!(by("y")["count"], serde_json::json!(1.0));
        assert_eq!(by("y")["min_age"], serde_json::json!(5.0));
        assert_eq!(by("x")["count_distinct_age"], serde_json::json!(2.0));
        assert_eq!(by("y")["count_distinct_age"], serde_json::json!(1.0));
        // Unknown type still loud 400.
        let (s, _) = call(app.clone(), "POST", "/api/aggregate/items",
            Some(serde_json::json!({"aggregations": [{"type": "median", "field": "age"}]}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }


    /// Production-wiring regression (#82): the server wraps every driver
    /// in `TtlDb`; vector/traverse creation + search must reach the
    /// driver's native impls through that wrapper (the trait defaults
    /// used to shadow them with 400s). Mirrors the native loops above
    /// but constructed exactly like `open_driver` does it.
    #[tokio::test]
    async fn vector_traverse_through_ttl_wrapper() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_ttl82_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> = Arc::new(hakobackend_core::ttl::TtlDb::new(
            HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap(),
        ));
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        // Vector leg through the wrapper.
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, emb) in [("a", "[1.0,0.0]"), ("b", "[0.0,1.0]"), ("c", "[1.0,1.0]")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/pts/{id}"),
                Some(serde_json::json!({"emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let search = || call(app.clone(), "POST", "/api/vector-search/pts",
            Some(serde_json::json!({"field": "emb", "query": [1.0, 0.5], "k": 2})));
        let mut hits = serde_json::Value::Null;
        for _ in 0..90 {
            let (s, b) = search().await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            hits = serde_json::from_slice(&b).unwrap();
            if hits.as_array().is_some_and(|a| a.len() == 2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let arr = hits.as_array().expect("2 hits after settle");
        assert_eq!(arr[0]["id"], "c");
        // Traverse leg through the wrapper.
        let (s, b) = call(app.clone(), "POST", "/api/traverse-index",
            Some(serde_json::json!({"collection": "g"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("traverse(g)"));
        for (id, tgt) in [("a", "g/b"), ("b", "g/c")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/g/{id}"),
                Some(serde_json::json!({"link": {"__ref__": tgt}}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, _) = call(app.clone(), "PUT", "/api/collections/g/c",
            Some(serde_json::json!({"v": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a", "direction": "outgoing", "max_depth": 10, "k": 100}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let trav: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let tarr = trav.as_array().expect("traverse hits array");
        assert_eq!(tarr.len(), 2);
        assert_eq!(tarr[0]["id"], "b");
        assert_eq!(tarr[1]["id"], "c");
    }

    /// Bulk mutation over HTTP (#103): patch/delete by filter with
    /// matched/applied counts; sentinel patches rejected; gate denied
    /// collection rejects before applying.
    #[tokio::test]
    async fn bulk_mutate_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_bulk103_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        for (id, name, age) in [("a", "ann", 30), ("b", "bob", 10), ("c", "cid", 20)] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/people/{id}"),
                Some(serde_json::json!({"name": name, "age": age}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        // Sentinel patch rejected before any apply.
        let (s, _) = call(app.clone(), "POST", "/api/patch-where/people",
            Some(serde_json::json!({"options": {"filters": []}, "patch": {"age": {"__type__": "increment", "n": 1}}}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Patch age > 15 → a, c flagged.
        let (s, b) = call(app.clone(), "POST", "/api/patch-where/people",
            Some(serde_json::json!({"options": {"filters": [{"field": "age", "op": ">", "value": 15}]}, "patch": {"flag": true}}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["matched"], serde_json::json!(2));
        assert_eq!(v["applied"], serde_json::json!(2));
        let (s, b) = call(app.clone(), "GET", "/api/collections/people/a", None).await;
        assert_eq!(s, StatusCode::OK);
        let doc: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(doc["flag"], serde_json::json!(true));
        assert_eq!(doc["age"], serde_json::json!(30), "merge semantics keep other fields");
        // Delete by name.
        let (s, b) = call(app.clone(), "POST", "/api/delete-where/people",
            Some(serde_json::json!({"options": {"filters": [{"field": "name", "op": "==", "value": "bob"}]}}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["applied"], serde_json::json!(1));
        let (s, _) = call(app.clone(), "GET", "/api/collections/people/b", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    /// Graph predicates + analytics over HTTP (#105): include_path rides
    /// hits, node_match prunes, simple-paths and graph-analysis answer,
    /// subgraph projection strips node fields.
    #[tokio::test]
    async fn graph_predicates_analytics_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_graph105_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, b) = call(app.clone(), "POST", "/api/traverse-index",
            Some(serde_json::json!({"collection": "g"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, body) in [
            ("a", serde_json::json!({"link": {"__ref__": "g/b"}, "cat": "keep", "secret": "s1"})),
            ("b", serde_json::json!({"link": {"__ref__": "g/c"}, "cat": "skip", "secret": "s2"})),
            ("c", serde_json::json!({"cat": "keep", "secret": "s3"})),
        ] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/g/{id}"), Some(body)).await;
            assert_eq!(s, StatusCode::OK);
        }
        // include_path: c's hit carries the full route.
        let search = |extra: serde_json::Value| {
            let mut body = serde_json::json!({"start_id": "a", "direction": "outgoing", "max_depth": 10, "k": 100});
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            call(app.clone(), "POST", "/api/traverse-search/g", Some(body))
        };
        let (s, b) = search(serde_json::json!({"include_path": true})).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let c_hit = hits.as_array().unwrap().iter().find(|h| h["id"] == "c").expect("c hit");
        assert_eq!(c_hit["path"], serde_json::json!(["g/a", "g/b", "g/c"]));
        // node_match prunes cat=skip (b never a hit).
        let (s, b) = search(serde_json::json!({"node_match": {"field": "cat", "value": "keep"}})).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert!(!hits.as_array().unwrap().iter().any(|h| h["id"] == "b"), "b pruned: {hits}");
        // Simple paths carry routes.
        let (s, b) = call(app.clone(), "POST", "/api/simple-paths/g",
            Some(serde_json::json!({"start_id": "a", "direction": "outgoing", "include_path": true}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hits: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert!(hits.as_array().unwrap().iter().any(|h| h["id"] == "c" && h["path"].as_array().is_some_and(|p| p.len() >= 3)), "simple path to c: {hits}");
        // Analytics: components + degree.
        let (s, b) = call(app.clone(), "POST", "/api/graph-analysis/g",
            Some(serde_json::json!({"analysis": "components"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert!(v["components"].as_array().is_some_and(|cs| cs.iter().any(|g| g.as_array().is_some_and(|n| n.len() == 3))), "components: {v}");
        let (s, _) = call(app.clone(), "POST", "/api/graph-analysis/g",
            Some(serde_json::json!({"analysis": "bogus"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Subgraph projection strips secret/link from node docs.
        let (s, b) = call(app.clone(), "POST", "/api/subgraph/g",
            Some(serde_json::json!({"seed_id": "a", "project_fields": ["cat"]}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        for node in v["nodes"].as_array().unwrap() {
            let keys: Vec<&str> = node["doc"].as_object().unwrap().keys().map(|k| k.as_str()).collect();
            assert!(keys.iter().all(|k| *k == "cat"), "projected keys: {keys:?}");
        }
    }

    /// Batch vector search + explain over HTTP (#106).
    #[tokio::test]
    async fn vector_batch_explain_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_vbatch106_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "pts", "field": "emb", "dim": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, emb) in [("a", "[1.0,0.0]"), ("b", "[0.0,1.0]")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/pts/{id}"),
                Some(serde_json::json!({"n": 1, "emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        // Poll readiness then batch.
        for _ in 0..60 {
            let (s, b) = call(app.clone(), "GET", "/api/vector-index?collection=pts&field=emb", None).await;
            if s == StatusCode::OK && serde_json::from_slice::<serde_json::Value>(&b).map(|v| v["ready"] == serde_json::json!(true)).unwrap_or(false) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        let (s, b) = call(app.clone(), "POST", "/api/vector-search-batch/pts",
            Some(serde_json::json!({"field": "emb", "queries": [[1.0, 0.0], [0.0, 1.0]], "k": 1}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v[0][0]["id"], "a");
        assert_eq!(v[1][0]["id"], "b");
        let (s, b) = call(app.clone(), "POST", "/api/explain/pts",
            Some(serde_json::json!({"options": {"filters": [{"field": "n", "op": "==", "value": 1}]}}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["collection"], serde_json::json!("pts"));
        assert!(v["scan"].as_str().is_some_and(|s| !s.is_empty()), "explain: {v}");
    }

    /// Reference expansion (#107): ?expand= embeds {field}__doc on doc +
    /// list reads; missing/denied targets omit the sibling; absent param
    /// keeps responses byte-identical.
    #[tokio::test]
    async fn ref_expand_http() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_expand107_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.people]\nread = \"public\"\nwrite = \"public\"\n", ).unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/people/u1",
            Some(serde_json::json!({"name": "Ann"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/posts/p1",
            Some(serde_json::json!({"title": "Hi", "author": {"__ref__": "people/u1"}, "ghost": {"__ref__": "people/nope"}}))).await;
        assert_eq!(s, StatusCode::OK);
        // No expand: marker only, no sibling.
        let (s, b) = call(app.clone(), "GET", "/api/collections/posts/p1", None).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["author"], serde_json::json!({"__ref__": "people/u1"}));
        assert!(v.get("author__doc").is_none(), "no expansion without param: {v}");
        // Doc expand: sibling embeds the target doc; ghost target absent → omitted.
        let (s, b) = call(app.clone(), "GET", "/api/collections/posts/p1?expand=author,ghost", None).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["author"], serde_json::json!({"__ref__": "people/u1"}), "marker untouched");
        assert_eq!(v["author__doc"]["name"], serde_json::json!("Ann"));
        assert_eq!(v["author__doc"]["id"], serde_json::json!("u1"));
        assert!(v.get("ghost__doc").is_none(), "missing target must not leak a sibling: {v}");
        // List expand: per-row siblings.
        let (s, b) = call(app.clone(), "GET", "/api/collections/posts?expand=author", None).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let row = v.as_array().unwrap().iter().find(|r| r["id"] == "p1").expect("row p1");
        assert_eq!(row["author__doc"]["name"], serde_json::json!("Ann"));
    }

    /// Claim strips on the single-write path (#49): PATCH merge and PUT
    /// replace both preserve the stored stripped field; the writer's
    /// escalation attempt is dropped from the delta. Direct write_doc
    /// calls (handler-level, like the __backend tests).
    #[tokio::test]
    async fn claim_strip_preserves_stored_write_doc() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_strip49_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[collections.profiles]\nread = \"auth\"\nupdate = \"claim:uid=self !role\"\n",
        )
        .unwrap();
        let db: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), db.clone())]);
        let st = finish_state(db.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let me = || Some(AuthContext { uid: "local:u1".into(), extra: Default::default() });
        db.set("profiles", "local:u1", Doc {
            id: "local:u1".into(),
            data: [
                ("nick".to_string(), serde_json::json!("u1")),
                ("role".to_string(), serde_json::json!("member")),
            ].into_iter().collect(),
        }, false).await.unwrap();
        // PATCH merge with escalation attempt: role preserved.
        let res = write_doc(st.clone(), me(), "profiles/local:u1".into(),
            serde_json::json!({"nick": "uno", "role": "admin"}), true, false, "default").await;
        assert_eq!(res.status(), StatusCode::OK);
        let doc = db.get("profiles", "local:u1").await.unwrap().unwrap();
        assert_eq!(doc.data.get("nick").and_then(|v| v.as_str()), Some("uno"));
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("member"), "PATCH merge preserves stored role");
        // PUT replace without role in body: carried over, not deleted.
        let res = write_doc(st.clone(), me(), "profiles/local:u1".into(),
            serde_json::json!({"nick": "tre"}), false, false, "default").await;
        assert_eq!(res.status(), StatusCode::OK);
        let doc = db.get("profiles", "local:u1").await.unwrap().unwrap();
        assert_eq!(doc.data.get("nick").and_then(|v| v.as_str()), Some("tre"));
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("member"), "PUT replace carries role over");
        // PUT replace WITH escalation attempt: incoming dropped, stored kept.
        let res = write_doc(st.clone(), me(), "profiles/local:u1".into(),
            serde_json::json!({"nick": "vier", "role": "owner"}), false, false, "default").await;
        assert_eq!(res.status(), StatusCode::OK);
        let doc = db.get("profiles", "local:u1").await.unwrap().unwrap();
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("member"), "replace escalation dropped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GraphRAG HTTP loop (hako native): pagerank over the ref chain,
    /// seed-scoped subgraph, hybrid FTS+KNN. Settle polling mirrors the
    /// traverse loop (429-tolerant).
    #[tokio::test]
    async fn graphrag_http_native() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_grag_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        let (s, b) = call(app.clone(), "POST", "/api/traverse-index",
            Some(serde_json::json!({"collection": "g"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, tgt) in [("a", "g/b"), ("b", "g/c")] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/g/{id}"),
                Some(serde_json::json!({"link": {"__ref__": tgt}}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, _) = call(app.clone(), "PUT", "/api/collections/g/c",
            Some(serde_json::json!({"v": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        // Pagerank (classic): settles once the graph backfills.
        let rank = || call(app.clone(), "POST", "/api/graph-pagerank/g", Some(serde_json::json!({})));
        let mut rows = serde_json::Value::Null;
        for _ in 0..90 {
            let (s, b) = rank().await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            rows = serde_json::from_slice(&b).unwrap();
            if rows.as_array().is_some_and(|a| a.len() == 3) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let arr = rows.as_array().expect("3 ranked nodes after settle");
        assert!(arr[0]["score"].as_f64().unwrap() >= arr[2]["score"].as_f64().unwrap());
        assert!(arr.iter().any(|r| r["node"] == "g/c"));
        // Subgraph from the head: both hops present.
        let (s, b) = call(app.clone(), "POST", "/api/subgraph/g",
            Some(serde_json::json!({"seed_id": "a", "max_depth": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let sg: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(sg["nodes"].as_array().map(|a| a.len()), Some(3), "{sg}");
        // Hybrid: FTS (sparse) + KNN (dense) over one collection.
        let (s, b) = call(app.clone(), "POST", "/api/indexes",
            Some(serde_json::json!({"collection": "docs", "fields": ["title"], "kind": "fts"}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (s, b) = call(app.clone(), "POST", "/api/vector-index",
            Some(serde_json::json!({"collection": "docs", "field": "emb", "dim": 2}))).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        for (id, title, emb) in [
            ("d1", "red apple", "[1.0,0.0]"),
            ("d2", "blue sky", "[0.0,1.0]"),
            ("d3", "red sky", "[0.9,0.1]"),
        ] {
            let (s, _) = call(app.clone(), "PUT", &format!("/api/collections/docs/{id}"),
                Some(serde_json::json!({"title": title, "emb": serde_json::from_str::<serde_json::Value>(emb).unwrap()}))).await;
            assert_eq!(s, StatusCode::OK);
        }
        let hyb = || call(app.clone(), "POST", "/api/hybrid-search/docs",
            Some(serde_json::json!({"text_field": "title", "text_query": "red", "vec_field": "emb", "query": [1.0, 0.0], "k": 2})));
        let mut hits = serde_json::Value::Null;
        for _ in 0..90 {
            let (s, b) = hyb().await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            hits = serde_json::from_slice(&b).unwrap();
            if hits.as_array().is_some_and(|a| !a.is_empty()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let harr = hits.as_array().expect("hybrid hits after settle");
        assert!(harr.len() <= 2);
        assert!(harr.iter().all(|h| h["id"] != "d2"), "red-dominant fusion: {harr:?}");
    }

    /// Graph on a non-hako driver: create + search both reject clearly
    /// (no bounded gateway fallback exists for reverse hops).
    #[tokio::test]
    async fn traverse_http_unsupported_driver() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "travunsup").await;
        let app = build_router(st.clone(), vec![], false);
        let (s, b) = call(app.clone(), "POST", "/api/traverse-index",
            Some(serde_json::json!({"collection": "g"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("no graph support"));
        let (s, b) = call(app.clone(), "POST", "/api/traverse-search/g",
            Some(serde_json::json!({"start_id": "a"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("no graph support"));
    }

    /// Readiness cache (external audit): LB-speed probes must not walk
    /// storage per request; verdict cached 1s, still truthful within it.
    #[tokio::test]
    async fn ready_cache_serves_and_caches() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
        ) -> (StatusCode, Vec<u8>) {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "ready").await;
        let app = build_router(st.clone(), vec![], false);
        assert!(st.ready_cache.lock().unwrap().is_none());
        let (s, b) = call(app.clone(), "GET", "/api/ready").await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"ready\":true"));
        assert!(st.ready_cache.lock().unwrap().is_some());
        // Second probe inside the TTL: same verdict, no storage walk.
        let (s, b) = call(app.clone(), "GET", "/api/ready").await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"ready\":true"));
    }

    /// Field-path GET + options.fields (issue #21 B): single and nested
    /// projection, missing-field legacy fallback, subcollection listing
    /// preserved, both-present field-wins, list stripping (incl. dotted).
    #[tokio::test]
    async fn projection_paths_and_options_fields() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "proj").await;
        let app = build_router(st.clone(), vec![], false);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m/a",
            Some(serde_json::json!({"z": 1, "n": {"x": 5, "y": 6}, "drop": true}))).await;
        assert_eq!(s, StatusCode::OK);
        // Single + nested field projection (raw JSON values).
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a/z", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&b), "1");
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a/n/x", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&b), "5");
        // Missing field, no subcollection: legacy empty list.
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a/nope", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&b), "[]");
        // Subcollection listing preserved (doc has no such field).
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m/a/sub/d1",
            Some(serde_json::json!({"k": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a/sub", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"d1\""));
        // Both present: present field wins over the subcollection list.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m2/b",
            Some(serde_json::json!({"sub": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m2/b/sub/d1",
            Some(serde_json::json!({"k": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "GET", "/api/collections/m2/b/sub", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&b), "1");
        // options.fields strips lists (top-level + dotted); [] = full.
        let (s, b) = call(app.clone(), "GET", &reencode_query("/api/collections/m?options={\"fields\":[\"z\"]}"), None).await;
        assert_eq!(s, StatusCode::OK);
        let text = String::from_utf8_lossy(&b).to_string();
        assert!(text.contains("\"z\":1"));
        assert!(!text.contains("\"drop\""));
        assert!(!text.contains("\"n\":"));
        let (s, b) = call(app.clone(), "GET", &reencode_query("/api/collections/m?options={\"fields\":[\"n.x\"]}"), None).await;
        assert_eq!(s, StatusCode::OK);
        let text = String::from_utf8_lossy(&b).to_string();
        assert!(text.contains("\"x\":5"));
        assert!(!text.contains("\"y\":6"));
        let (s, b) = call(app.clone(), "GET", &reencode_query("/api/collections/m?options={\"fields\":[]}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"drop\":true"));
    }

    /// Archive moves + lazy residency over HTTP (issue #21 A): relocate
    /// roundtrip + refusals, load/unload/unloaded, and the non-hako
    /// rejection. Hako-backed (sqlite rejects archive ops by design).
    #[tokio::test]
    async fn relocate_and_residency_end_to_end() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_reloc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        let app = build_router(st.clone(), vec![], false);
        // Seed, move, verify both sides.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m/a", Some(serde_json::json!({"z": 1}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "POST", "/api/relocate",
            Some(serde_json::json!({"src": "m", "dst": "m2", "ids": ["a", "ghost"]}))).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["moved"], serde_json::json!(["a"]));
        assert_eq!(v["missing"], serde_json::json!(["ghost"]));
        let (s, _) = call(app.clone(), "GET", "/api/collections/m/a", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, b) = call(app.clone(), "GET", "/api/collections/m2/a", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"z\":1"));
        // Refusals: same-side 400, reserved prefix 403, oversize 400.
        let (s, _) = call(app.clone(), "POST", "/api/relocate",
            Some(serde_json::json!({"src": "m", "dst": "m", "ids": ["a"]}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/relocate",
            Some(serde_json::json!({"src": "__x", "dst": "m", "ids": ["a"]}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Residency: load ok, unload of non-lazy 400, unloaded list empty.
        let (s, b) = call(app.clone(), "POST", "/api/collections/load",
            Some(serde_json::json!({"collection": "m2"}))).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"ok\":true"));
        let (s, _) = call(app.clone(), "POST", "/api/collections/unload",
            Some(serde_json::json!({"collection": "m2"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, b) = call(app.clone(), "GET", "/api/collections/unloaded", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&b).unwrap(), serde_json::json!([]));
        // Non-hako driver rejects clearly (sqlite state).
        let (st2, _raw2) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "reloc").await;
        let app2 = build_router(st2.clone(), vec![], false);
        let (s, b) = call(app2.clone(), "POST", "/api/relocate",
            Some(serde_json::json!({"src": "m", "dst": "m2", "ids": ["a"]}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&b).contains("no relocate support"));
        // Non-hako residency probes reject clearly too (400, never 500).
        let (s, b) = call(app2.clone(), "GET", "/api/collections/unloaded", None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&b).contains("no lazy-collection support"));
    }

    /// Files end-to-end (issue #11): upload -> metadata -> bytes ->
    /// range/etag -> signed URL -> delete, plus the 415/400/403 edges.
    #[tokio::test]
    async fn files_end_to_end() {
        use tower::ServiceExt;
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "files_e2e").await;
        fn part(boundary: &str, mime: &str, bytes: &[u8]) -> Vec<u8> {
            let mut o = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: {mime}\r\n\r\n"
            )
            .into_bytes();
            o.extend_from_slice(bytes);
            o.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            o
        }
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            content_type: Option<&str>,
            body: Vec<u8>,
            headers: Vec<(&str, &str)>,
        ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(ct) = content_type {
                b = b.header("content-type", ct);
            }
            for (k, v) in headers {
                b = b.header(k, v);
            }
            let req = b.body(axum::body::Body::from(body)).unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let h = res.headers().clone();
            let body = axum::body::to_bytes(res.into_body(), 64 * 1024 * 1024).await.unwrap().to_vec();
            (status, h, body)
        }
        let app = build_router(st.clone(), vec![], false);
        let png: Vec<u8> = b"\x89PNG\r\n\x1a\n".iter().chain(std::iter::repeat(&7u8).take(100)).copied().collect();
        let bd = "BOUNDARY";
        let ct = format!("multipart/form-data; boundary={bd}");
        // Upload single.
        let (s, _, b) = call(app.clone(), "POST", "/api/files/avatars/u1", Some(&ct), part(bd, "image/png", &png), vec![]).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let sha = v["file"]["sha256"].as_str().unwrap().to_string();
        assert_eq!(v["file"]["state"], "ready");
        assert_eq!(v["file"]["size"], png.len() as u64);
        // Metadata readable as an ordinary doc.
        let (s, _, b) = call(app.clone(), "GET", "/api/collections/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains(&sha));
        // Bytes back, byte-identical, with ETag.
        let (s, h, b) = call(app.clone(), "GET", "/api/files/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b, png);
        assert_eq!(h["content-type"], "image/png");
        let etag = h["etag"].to_str().unwrap().to_string();
        assert!(etag.contains(&sha));
        // Conditional + range.
        let (s, _, _) = call(app.clone(), "GET", "/api/files/avatars/u1", None, vec![], vec![("if-none-match", &etag)]).await;
        assert_eq!(s, StatusCode::NOT_MODIFIED);
        let (s, h, b) = call(app.clone(), "GET", "/api/files/avatars/u1", None, vec![], vec![("range", "bytes=0-7")]).await;
        assert_eq!(s, StatusCode::PARTIAL_CONTENT);
        assert_eq!(b, &png[..8]);
        assert!(h["content-range"].to_str().unwrap().starts_with("bytes 0-7/"));
        // Signed URL mint + consume (parses + verifies; policy here is
        // public so the MAC leg is also proven by the tamper case in
        // files::tests::sig_roundtrip_and_expiry).
        let (s, _, b) = call(app.clone(), "GET", "/api/files/avatars/u1?sign=60", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::OK);
        let url = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["url"].as_str().unwrap().to_string();
        assert!(url.contains("exp=") && url.contains("sig="));
        let (s, _, b) = call(app.clone(), "GET", &url, None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b, png);
        // Edges: unlisted mime, lying magic, batch cap (test max_batch=4).
        let (s, _, _) = call(app.clone(), "POST", "/api/files/avatars/u2", Some(&ct), part(bd, "text/plain", b"hi"), vec![]).await;
        assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (s, _, _) = call(app.clone(), "POST", "/api/files/avatars/u2", Some(&ct), part(bd, "image/png", b"not a png at all"), vec![]).await;
        assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let mut big = Vec::new();
        for _ in 0..5 {
            big.extend_from_slice(format!("--{bd}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n").as_bytes());
            big.extend_from_slice(&png);
            big.extend_from_slice(b"\r\n");
        }
        big.extend_from_slice(format!("--{bd}--\r\n").as_bytes());
        let (s, _, _) = call(app.clone(), "POST", "/api/files/many", Some(&ct), big, vec![]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Delete: bytes 404 after, metadata-only doc dropped entirely.
        let (s, _, _) = call(app.clone(), "DELETE", "/api/files/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, _) = call(app.clone(), "GET", "/api/files/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _, _) = call(app.clone(), "GET", "/api/collections/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // Deny policy: bytes 403 without a signature.
        let (st2, _r2) = rbw_state("[defaults]\nread = \"deny\"\nwrite = \"public\"\n", "files_deny").await;
        let app2 = build_router(st2.clone(), vec![], false);
        let (s, _, _) = call(app2.clone(), "POST", "/api/files/avatars/u1", Some(&ct), part(bd, "image/png", &png), vec![]).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, _) = call(app2.clone(), "GET", "/api/files/avatars/u1", None, vec![], vec![]).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    /// Per-db policy files (#172): merged at load — own-file collections
    /// land under the db's dotted namespace (own file wins collisions),
    /// own-file defaults govern that namespace, global file governs the rest.
    #[test]
    fn policy_hot_merges_per_db_files() {
        let dir = std::env::temp_dir().join(format!("hakobackend_pol172_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        let app1 = dir.join("app1.toml");
        std::fs::write(&global, "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap();
        std::fs::write(&app1, "[defaults]\nread = \"public\"\nwrite = \"deny\"\n[collections.things]\nread = \"public\"\n[collections.secrets]\nread = \"deny\"\n").unwrap();
        let hot = PolicyHot::with_files(Some(global.to_string_lossy().into_owned()), vec![("app1".into(), app1.to_string_lossy().into_owned())]);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let merged = rt.block_on(hot.get());
        // Own-file explicit deny under the dotted name.
        assert!(!merged.allow(None, "app1.secrets", Method::Get, None));
        // Own-file defaults: public read for unlisted app1 collections.
        assert!(merged.allow(None, "app1.anything", Method::Get, None));
        assert!(merged.allow(None, "app1.things", Method::Get, None));
        // Global defaults still deny the bare namespace.
        assert!(!merged.allow(None, "anything", Method::Get, None));
        // Collision with a global dotted section now refuses to load
        // (#170 wave-3 L1: fail-closed instead of silent override).
        let global2 = dir.join("global2.toml");
        std::fs::write(&global2, "[collections.\"app1.things\"]\nread = \"deny\"\n").unwrap();
        let specs = vec![
            (None, global2.to_string_lossy().into_owned()),
            (Some("app1".to_string()), app1.to_string_lossy().into_owned()),
        ];
        assert!(PolicyHot::load_merged(&specs).is_err(), "collection collision must refuse");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Per-db HQL permission (#220): the db's own file may carry
    /// `[hql] execute = ...`; the global `[hql]` stays the floor for
    /// every db, and two sources for one db collide loudly.
    #[test]
    fn policy_hot_merges_per_db_hql_rules() {
        let dir = std::env::temp_dir().join(format!("hakobackend_pol220_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        let app1 = dir.join("app1.toml");
        std::fs::write(&global, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        std::fs::write(
            &app1,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"deny\"\n",
        )
        .unwrap();
        let hot = PolicyHot::with_files(
            Some(global.to_string_lossy().into_owned()),
            vec![("app1".into(), app1.to_string_lossy().into_owned())],
        );
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let merged = rt.block_on(hot.get());
        // The per-db rule closes HQL for that database only.
        assert!(!merged.allow_hql(None, "app1"));
        assert!(merged.allow_hql(None, "default"));
        assert!(merged.allow_hql(None, "app2"));
        // Two sources for one db = collision (never a silent override).
        let global2 = dir.join("global2.toml");
        std::fs::write(&global2, "[db_hql.\"app1\"]\nexecute = \"deny\"\n").unwrap();
        let specs = vec![
            (None, global2.to_string_lossy().into_owned()),
            (Some("app1".to_string()), app1.to_string_lossy().into_owned()),
        ];
        let err = PolicyHot::load_merged(&specs).unwrap_err();
        assert!(err.contains("collision"), "must refuse loudly: {err}");
        // The global file's own per-db slot works without a per-db file.
        let specs = vec![(None, global2.to_string_lossy().into_owned())];
        let merged = PolicyHot::load_merged(&specs).unwrap();
        assert!(!merged.allow_hql(None, "app1"));
        assert!(merged.allow_hql(None, "default"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Per-db in-database policy documents (#223): a named database's own
    /// `__backend/policy` doc is that database's per-db policy (the
    /// default db's doc keeps the global role). The doc wins over the
    /// db's policy file, and the file takes over again when the doc is
    /// gone (the rollback path).
    #[test]
    fn policy_sources_per_db_doc() {
        let dir = std::env::temp_dir().join(format!("hakobackend_pol223_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        let app1 = dir.join("app1.toml");
        std::fs::write(&global, "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap();
        std::fs::write(
            &app1,
            "[defaults]\nread = \"public\"\nwrite = \"deny\"\n[collections.things]\nread = \"public\"\n",
        )
        .unwrap();
        let global_path = global.to_string_lossy().into_owned();
        let app1_path = app1.to_string_lossy().into_owned();
        let app1_doc = "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n\n[collections.things]\nread = \"public\"\n\n[hql]\nexecute = \"deny\"\n".to_string();

        // The doc wins over the db's policy file (the lattice, #229).
        let sources = build_policy_sources(
            Some(global_path.clone()),
            None,
            &[("app1".to_string(), app1_path.clone())],
            &[("app1".to_string(), app1_doc.clone())],
        );
        assert!(
            matches!(sources.per_db[0].1, PerDbSource::Doc(_)),
            "the in-database doc must win over the per-db file"
        );
        let merged = PolicyHot::merge_sources(&sources).unwrap();
        // The doc governs that db only: its own collection is public...
        assert!(merged.allow(None, "app1.things", Method::Get, None));
        // ...its own defaults deny (not the file's public read)...
        assert!(!merged.allow(None, "app1.other", Method::Get, None));
        // ...and its HQL rule closes HQL for that db only.
        assert!(!merged.allow_hql(None, "app1"));
        assert!(merged.allow_hql(None, "default"));
        // The global policy still governs the default db.
        assert!(!merged.allow(None, "things", Method::Get, None));

        // The doc removed: the db's policy file takes over again.
        let sources = build_policy_sources(
            Some(global_path.clone()),
            None,
            &[("app1".to_string(), app1_path)],
            &[],
        );
        assert!(
            matches!(sources.per_db[0].1, PerDbSource::File(_)),
            "without the doc the per-db file is in charge again"
        );
        let merged = PolicyHot::merge_sources(&sources).unwrap();
        assert!(merged.allow(None, "app1.anything", Method::Get, None));
        assert!(merged.allow_hql(None, "app1"));

        // The default db's doc keeps the global role (it IS the global policy).
        let global_doc = PolicyFile::load_str(
            "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n\n[collections.posts]\nread = \"public\"\n",
        )
        .unwrap();
        let sources = build_policy_sources(Some(global_path), Some(global_doc), &[], &[]);
        assert!(matches!(sources.global, Some(GlobalSource::Doc(_))));
        let merged = PolicyHot::merge_sources(&sources).unwrap();
        assert!(merged.allow(None, "posts", Method::Get, None));
        assert!(!merged.allow(None, "other", Method::Get, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A per-db policy document is fail-closed (#223): a malformed doc, a
    /// global-only section or a collision with the global policy refuses
    /// the merge loudly — skipping it would silently widen that database
    /// to the global policy.
    #[test]
    fn policy_sources_refuse_bad_per_db_doc() {
        // Malformed TOML.
        let sources = PolicySources {
            global: None,
            per_db: vec![(
                "app1".to_string(),
                PerDbSource::Doc("nonsense =[".to_string()),
            )],
        };
        let err = PolicyHot::merge_sources(&sources).unwrap_err();
        assert!(
            err.contains("__backend/policy@app1"),
            "the refusal must name the doc: {err}"
        );
        // A global-only section in a per-db doc (#219's rule, for docs).
        let sources = PolicySources {
            global: None,
            per_db: vec![(
                "app1".to_string(),
                PerDbSource::Doc("[identity]\nusers_collection = \"users\"\n".to_string()),
            )],
        };
        let err = PolicyHot::merge_sources(&sources).unwrap_err();
        assert!(
            err.contains("[identity]") && err.contains("global-only"),
            "must refuse loudly: {err}"
        );
        // The global policy's own per-db slot collides with the doc.
        let global = PolicyFile::load_str("[db_hql.\"app1\"]\nexecute = \"deny\"\n").unwrap();
        let sources = PolicySources {
            global: Some(GlobalSource::Doc(global)),
            per_db: vec![(
                "app1".to_string(),
                PerDbSource::Doc("[hql]\nexecute = \"deny\"\n".to_string()),
            )],
        };
        let err = PolicyHot::merge_sources(&sources).unwrap_err();
        assert!(err.contains("collision"), "must refuse loudly: {err}");
    }

    /// Per-db HQL rules hot-reload with their own file (#220): editing
    /// the per-db file swaps that db's rule; a broken file keeps the
    /// previous policy (fail-closed, never a silent widening).
    #[tokio::test]
    async fn policy_hot_reloads_per_db_hql_rule() {
        let dir = std::env::temp_dir().join(format!("hakobackend_pol220hot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        let app1 = dir.join("app1.toml");
        std::fs::write(&global, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        std::fs::write(
            &app1,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"deny\"\n",
        )
        .unwrap();
        let hot = PolicyHot::with_files(
            Some(global.to_string_lossy().into_owned()),
            vec![("app1".into(), app1.to_string_lossy().into_owned())],
        );
        assert!(!hot.get().await.allow_hql(None, "app1"));
        // Drop the per-db rule -> HQL open again, other dbs untouched.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        std::fs::write(&app1, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let merged = hot.get().await;
        assert!(merged.allow_hql(None, "app1"));
        assert!(merged.allow_hql(None, "default"));
        // A broken per-db file keeps the last good policy.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        std::fs::write(&app1, "[hql]\nexecute = \"claim:uid=self\"\n").unwrap();
        assert!(hot.get().await.allow_hql(None, "app1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL execute gate is per-db (#220): the per-db file closes HQL for
    /// its own database only; the operator kill-switch still wins (404).
    #[tokio::test]
    async fn hql_handler_per_db_permission() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlperdb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        let app1 = dir.join("app1.toml");
        std::fs::write(&global, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        std::fs::write(
            &app1,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"deny\"\n",
        )
        .unwrap();
        let default_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("d.ub").to_string_lossy().as_ref()).unwrap());
        let app1_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("a.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::with_files(
            Some(global.to_string_lossy().into_owned()),
            vec![("app1".into(), app1.to_string_lossy().into_owned())],
        ));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> = HashMap::from([
            ("default".to_string(), default_db.clone()),
            ("app1".to_string(), app1_db.clone()),
        ]);
        let st = finish_state(default_db.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let call = |db: Option<&'static str>| {
            let st2 = st.clone();
            async move {
                let mut q = std::collections::HashMap::<String, String>::new();
                if let Some(d) = db {
                    q.insert("db".into(), d.into());
                }
                hql_handler(
                    State(st2),
                    Extension(None),
                    axum::http::HeaderMap::new(),
                    Query(q),
                    Json(HqlBody { script: "SELECT * FROM users".to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        // Per-db deny: only app1 is closed, the default db still runs.
        assert_eq!(call(Some("app1")).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call(Some("default")).await.status(), StatusCode::OK);
        assert_eq!(call(None).await.status(), StatusCode::OK);
        // The operator kill-switch still wins over a per-db rule (404).
        st.hql_enabled.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(call(Some("app1")).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(call(None).await.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A per-db policy file may carry only the per-db sections (#219):
    /// a global-only section is refused loudly at load instead of being
    /// dropped in silence (which, for a permission, fails open).
    #[test]
    fn policy_hot_refuses_global_only_sections_in_per_db_files() {
        let dir = std::env::temp_dir().join(format!("hakobackend_pol219_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.toml");
        std::fs::write(
            &global,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[identity]\nusers_collection = \"users\"\n\n[performance]\nskip_read_before_write = true\n\n[db_hql.\"app2\"]\nexecute = \"deny\"\n",
        )
        .unwrap();
        // The global file may carry every global-only section.
        let specs = vec![(None, global.to_string_lossy().into_owned())];
        assert!(
            PolicyHot::load_merged(&specs).is_ok(),
            "the global file may carry global-only sections"
        );
        for (section, body) in [
            ("identity", "[identity]\nusers_collection = \"app1_users\"\n"),
            ("performance", "[performance]\nskip_read_before_write = true\n"),
            ("db_defaults", "[db_defaults.app2]\nread = \"public\"\nwrite = \"public\"\n"),
            ("db_hql", "[db_hql.\"app2\"]\nexecute = \"deny\"\n"),
        ] {
            let per_db = dir.join(format!("perdb-{section}.toml"));
            std::fs::write(&per_db, body).unwrap();
            let specs = vec![
                (None, global.to_string_lossy().into_owned()),
                (Some("app1".to_string()), per_db.to_string_lossy().into_owned()),
            ];
            let err = PolicyHot::load_merged(&specs).unwrap_err();
            assert!(
                err.contains(&format!("[{section}]")) && err.contains("global-only"),
                "{section} must refuse loudly: {err}"
            );
        }
        // Presence, not value: an empty section is still misplaced.
        let per_db = dir.join("empty.toml");
        std::fs::write(&per_db, "[identity]\n").unwrap();
        let specs = vec![
            (None, global.to_string_lossy().into_owned()),
            (Some("app1".to_string()), per_db.to_string_lossy().into_owned()),
        ];
        assert!(
            PolicyHot::load_merged(&specs).is_err(),
            "an empty global-only section must refuse too"
        );
        // The per-db sections themselves still load.
        let per_db = dir.join("ok.toml");
        std::fs::write(
            &per_db,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"deny\"\n\n[collections.things]\nread = \"public\"\n",
        )
        .unwrap();
        let specs = vec![
            (None, global.to_string_lossy().into_owned()),
            (Some("app1".to_string()), per_db.to_string_lossy().into_owned()),
        ];
        assert!(PolicyHot::load_merged(&specs).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Multidatabase end-to-end (issue #13): cluster-backed default +
    /// app1. Isolation both directions, dotted policy, unknown → 404,
    /// batch inside a db, bare default untouched.
    #[tokio::test]
    async fn multidb_end_to_end() {
        use tower::ServiceExt;
        let st = rbw_cluster_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n[collections.\"app1.secret\"]\nread = \"deny\"\n",
            "multidb",
            &[("default", "db0"), ("app1", "db1")],
        )
        .await;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let app = build_router(st.clone(), vec![], false);
        let doc = Some(serde_json::json!({"z": 1}));
        // Same id, both databases, independent.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m/a", doc.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/m/a?db=app1", doc.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"z\":1"));
        let (s, b) = call(app.clone(), "GET", "/api/collections/m/a?db=app1", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains("\"z\":1"));
        // Isolation: app1-only doc invisible on default and vice versa.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/only/b?db=app1", doc.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "GET", "/api/collections/only/b", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, b) = call(app.clone(), "GET", "/api/collections?db=app1", None).await;
        assert_eq!(s, StatusCode::OK);
        let lists = String::from_utf8_lossy(&b);
        assert!(lists.contains("\"only\"") && lists.contains("\"m\""), "got: {lists}");
        // Dotted policy: app1.secret denied, bare secret (default) open.
        let (s, _) = call(app.clone(), "PUT", "/api/collections/secret/s?db=app1", doc.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "GET", "/api/collections/secret/s?db=app1", None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/secret/s", doc.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "GET", "/api/collections/secret/s", None).await;
        assert_eq!(s, StatusCode::OK);
        // Unknown database: 404 (never a silent default).
        let (s, _) = call(app.clone(), "GET", "/api/collections/m/a?db=nope", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // Batch stays inside its db (structural, single ?db=).
        let two = serde_json::json!({"operations": [
            {"type": "set", "collection": "m", "id": "b1", "data": {"z": 2}},
        ]});
        let (s, _) = call(app.clone(), "POST", "/api/batch?db=app1", Some(two)).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "GET", "/api/collections/m/b1", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(app.clone(), "GET", "/api/collections/m/b1?db=app1", None).await;
        assert_eq!(s, StatusCode::OK);
    }

    /// Embedded multi-db (#164): open_dbs opens a hako instance per
    /// [databases] entry; handles stay isolated (same id, two dirs).
    #[tokio::test]
    async fn open_dbs_hako_two_instances_isolated() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d0 = std::env::temp_dir().join(format!("hakobackend_mdb164_{nanos}_d"));
        let d1 = std::env::temp_dir().join(format!("hakobackend_mdb164_{nanos}_a"));
        let mut extra = std::collections::HashMap::new();
        extra.insert("app1".to_string(), crate::config::DbEntry::Path(d1.to_string_lossy().into_owned()));
        let m = open_dbs("hako", &d0.to_string_lossy(), &extra, None, Vec::new(), 0, None, None, None)
            .await
            .expect("open two hako instances");
        let doc = |id: &str, v: i64| hakobackend_core::Doc {
            id: id.into(),
            data: [("v".to_string(), serde_json::json!(v))].into_iter().collect(),
        };
        m["default"].set("c", "x", doc("x", 1), false).await.unwrap();
        m["app1"].set("c", "x", doc("x", 2), false).await.unwrap();
        assert_eq!(m["default"].get("c", "x").await.unwrap().unwrap().data.get("v"), Some(&serde_json::json!(1)));
        assert_eq!(m["app1"].get("c", "x").await.unwrap().unwrap().data.get("v"), Some(&serde_json::json!(2)));
        m["app1"].delete("c", "x").await.unwrap();
        assert!(m["app1"].get("c", "x").await.unwrap().is_none());
        assert!(m["default"].get("c", "x").await.unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d0);
        let _ = std::fs::remove_dir_all(&d1);
    }

    /// Single-db deployments serve `default` only (issue #13): explicit
    /// non-default is 400 (teaches the rule), absent is today's paths.
    #[tokio::test]
    async fn multidb_single_db_400() {
        use tower::ServiceExt;
        let (st, _raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "multidb400").await;
        let app = build_router(st.clone(), vec![], false);
        async fn get(app: Router, uri: &str) -> StatusCode {
            let req = Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap();
            app.oneshot(req).await.unwrap().status()
        }
        assert_eq!(get(app.clone(), "/api/collections?db=x").await, StatusCode::BAD_REQUEST);
        assert_eq!(get(app.clone(), "/api/collections?db=default").await, StatusCode::OK);
        assert_eq!(get(app.clone(), "/api/collections").await, StatusCode::OK);
    }

    /// Listing enumerates only List-visible collections (issue #47):
    /// internal names never leak through enumeration to callers who
    /// couldn't open them directly.
    #[tokio::test]
    async fn collection_listing_filters_by_list() {
        use tower::ServiceExt;
        async fn call(
            app: Router,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Vec<u8>) {
            let b = Request::builder().method(method).uri(uri);
            let req = match body {
                Some(v) => b
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(v.to_string()))
                    .unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
        let (st, _raw) = rbw_state(
            "[defaults]\nread = \"deny\"\nwrite = \"public\"\n[collections.posts]\nread = \"public\"\n",
            "listfilter",
        )
        .await;
        let app = build_router(st.clone(), vec![], false);
        let doc = serde_json::json!({"v": 1});
        let (s, _) = call(app.clone(), "PUT", "/api/collections/posts/a", Some(doc.clone())).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "PUT", "/api/collections/priv/b", Some(doc.clone())).await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = call(app.clone(), "GET", "/api/collections", None).await;
        assert_eq!(s, StatusCode::OK);
        let names = String::from_utf8_lossy(&b);
        assert!(names.contains("\"posts\""), "got: {names}");
        assert!(!names.contains("\"priv\""), "got: {names}");
    }

    /// Minimal percent-decoder for the transform test (no new deps).
    fn percent_decode(s: &str) -> String {
        let mut out = Vec::with_capacity(s.len());
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8(out).unwrap()
    }

    fn hex(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'A'..=b'F' => Some(c - b'A' + 10),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }

    #[test]
    fn render_issuance_matrix() {
        // render_issuance needs a LocalAuth for access_ttl; build one over
        // the auth crate's empty test db (no env, no behavior).
        let conf = CookieConf {
            secure: true,
            samesite: "Strict".into(),
            path: "/".into(),
            domain: None,
        };
        let local = LocalAuth::build_test();
        let tokens = || hakobackend_auth_local::SessionTokens {
            access_jwt: "ACC".into(),
            refresh_opaque: "REF".into(),
        };
        // Default: cookies only, body {uid} — byte-identical to the old shape.
        let (h, b) = render_issuance(&conf, &local, &tokens(), "u1", false, true);
        assert_eq!(b, serde_json::json!({ "uid": "u1" }));
        assert!(h.contains_key(header::SET_COOKIE));
        // Dual-mode: cookies + body tokens.
        let (h2, b2) = render_issuance(&conf, &local, &tokens(), "u1", true, true);
        assert!(h2.contains_key(header::SET_COOKIE));
        assert_eq!(b2["access_token"], serde_json::json!("ACC"));
        assert_eq!(b2["refresh_token"], serde_json::json!("REF"));
        assert_eq!(b2["token_type"], serde_json::json!("Bearer"));
        assert!(b2["expires_in"].as_u64().is_some());
        // Pure-token: body tokens, NO cookies.
        let (h3, b3) = render_issuance(&conf, &local, &tokens(), "u1", true, false);
        assert!(!h3.contains_key(header::SET_COOKIE));
        assert_eq!(b3["access_token"], serde_json::json!("ACC"));
    }

    #[test]
    fn incoming_doc_honors_explicit_body_id() {

        // create() passes "": a valid body id becomes the primary id and
        // leaves data (no duplicate id keys downstream).
        let d = incoming_doc("", serde_json::json!({"id": "k1", "v": 1}));
        assert_eq!(d.id, "k1");
        assert!(!d.data.contains_key("id"));
        // Invalid body id: fall back to generated (lenient, no new 400).
        let d = incoming_doc("", serde_json::json!({"id": "", "v": 1}));
        assert!(d.id.is_empty());
        // Non-empty id (PUT/batch paths): body id never overrides.
        let d = incoming_doc("url-id", serde_json::json!({"id": "body-id"}));
        assert_eq!(d.id, "url-id");
    }

    #[test]
    fn shim_legacy_index() {
        assert_eq!(legacy_index_collection("posts/index").as_deref(), Some("posts"));        assert_eq!(
            legacy_index_collection("/posts/p1/revisions/index/").as_deref(),
            Some("posts/p1/revisions")
        );
        // A real collection named "index" is not hijacked.
        assert_eq!(legacy_index_collection("index"), None);
        assert_eq!(legacy_index_collection("posts"), None);
    }

    #[test]
    fn svc_key_match_and_loopback() {
        use std::net::SocketAddr;
        let key = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let svc = ServiceAuth::build(&[key.into()], &["ai_configs:read".into()]);
        assert!(svc_key_match(&svc.hashes, key));
        assert!(!svc_key_match(&svc.hashes, "wrong"));
        assert!(!svc_key_match(&[], key), "no keys = feature off");
        // Loopback reads the socket peer, never headers.
        let mut spoof = HeaderMap::new();
        spoof.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        spoof.insert(header::HOST, "127.0.0.1".parse().unwrap());
        let mut req = Request::builder().uri("/").body(axum::body::Body::empty()).unwrap();
        assert!(!loopback_peer(&req), "no peer info = deny");
        req.extensions_mut().insert(ConnectInfo("10.0.0.1:5".parse::<SocketAddr>().unwrap()));
        assert!(!loopback_peer(&req), "remote + spoofed headers = deny");
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:5".parse::<SocketAddr>().unwrap()));
        assert!(loopback_peer(&req));
        req.extensions_mut().insert(ConnectInfo("[::1]:5".parse::<SocketAddr>().unwrap()));
        assert!(loopback_peer(&req));
    }

    #[test]
    fn svc_scope_arm_beats_deny() {
        let pol = PolicyFile::load_str("[collections.ai_configs]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap();
        let ctx = svc_context(&["ai_configs:read".to_string()]);
        assert!(pol.allow(Some(&ctx), "ai_configs", Method::Get, None));
        assert!(pol.allow(Some(&ctx), "ai_configs", Method::List, None));
        assert!(!pol.allow(Some(&ctx), "ai_configs", Method::Update, None), "read != write");
        assert!(!pol.allow(Some(&ctx), "other", Method::Get, None), "scope is per-collection");
        assert!(!pol.allow(None, "ai_configs", Method::Get, None), "anon still denied");
    }

    #[test]
    fn svc_config_validation() {
        assert!(config::valid_svc_key(&"ab".repeat(32)));
        assert!(!config::valid_svc_key("short"));
        assert!(!config::valid_svc_key(&"zz".repeat(32)));
        assert!(config::parse_svc_scope("ai_configs:read"));
        assert!(config::parse_svc_scope("ai_configs:write"));
        assert!(!config::parse_svc_scope("ai_configs"));
        assert!(!config::parse_svc_scope("ai_configs:admin"));
        assert!(!config::parse_svc_scope(":read"));
    }

    // Unix arrivals carry UnixPeer instead of a TCP peer: loopback_peer
    // must accept the marker (unix-only: type exists only there).
    #[cfg(unix)]
    #[test]
    fn uds_marker_counts_as_loopback() {
        let mut req = Request::builder().uri("/").body(axum::body::Body::empty()).unwrap();
        assert!(!loopback_peer(&req));
        req.extensions_mut().insert(ConnectInfo(UnixPeer));
        assert!(loopback_peer(&req));
    }

    #[test]
    fn rate_limit_key() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let peer: SocketAddr = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 1234).into();
        let plain = HeaderMap::new();
        // Without trust_proxy: always peer IP (spoofed XFF ignored).
        let mut spoof = HeaderMap::new();
        spoof.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
        assert_eq!(client_key(&spoof, peer, false), "10.0.0.1");
        assert_eq!(client_key(&plain, peer, false), "10.0.0.1");
        // With trust_proxy: first XFF entry.
        assert_eq!(client_key(&spoof, peer, true), "1.2.3.4");
        // Empty/broken XFF → peer fallback.
        assert_eq!(client_key(&plain, peer, true), "10.0.0.1");
    }

    #[test]
    fn schema_base_uri_follows_tls() {        let mut h = HeaderMap::new();
        h.insert(header::HOST, "api.x.id:8080".parse().unwrap());
        assert_eq!(base_uri(false, &h, "/api/auth/login"), "http://api.x.id:8080/api/auth/login");
        assert_eq!(base_uri(true, &h, "/api/auth/login"), "https://api.x.id:8080/api/auth/login");
        // Missing Host → "unknown" (fail-closed in htu verification).
        assert_eq!(base_uri(true, &HeaderMap::new(), "/x"), "https://unknown/x");
    }

        #[test]
    fn op_method_mapping() {        use Method::*;
        assert_eq!(op_method("get", false, false), Get);
        assert_eq!(op_method("delete", true, true), Delete);
        assert_eq!(op_method("update", true, false), Update);
        assert_eq!(op_method("set", false, false), Create);
        assert_eq!(op_method("set", true, false), Update);
        assert_eq!(op_method("add", false, false), Create);
        assert_eq!(op_method("add", true, false), Update);
        assert_eq!(op_method("create", true, false), Update);
        assert_eq!(op_method("create", false, false), Create);
        assert_eq!(op_method("bogus", true, true), Update);
        assert_eq!(op_method("bogus", false, true), Create);
        assert_eq!(op_method("bogus", true, false), Create);
    }

    fn batch_op(t: &str, collection: &str, id: &str, data: serde_json::Value) -> BatchOpBody {
        BatchOpBody {
            op_type: t.into(),
            collection: collection.into(),
            id: Some(id.into()),
            data: Some(data),
            options: None,
        }
    }

    /// Batch shapes + atomicity on sqlite: set/add/update/delete roundtrip,
    /// unknown-type-as-create, and must_exist abort rolling everything back.
    /// Claim rules end to end: uid-self gates by doc id, role strips drop
    /// without a read, claim:role matches token attrs. No RBW added.
    #[tokio::test]
    async fn claim_self_strip_role_sqlite() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_claim_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::load_str(
            "[collections.profiles]\nread = \"auth\"\nupdate = \"claim:uid=self !role\"\n",
        ).unwrap());
        let me = || {
            Some(AuthContext { uid: "local:u1".into(), extra: Default::default() })
        };
        let other = || {
            Some(AuthContext { uid: "local:u2".into(), extra: Default::default() })
        };
        // Seed own profile directly (setup, not policy-gated).
        db.set("profiles", "local:u1", Doc {
            id: "local:u1".into(),
            data: [
                ("nick".to_string(), serde_json::json!("u1")),
                ("role".to_string(), serde_json::json!("member")),
            ].into_iter().collect(),
        }, false).await.unwrap();
        // Self update with an escalation attempt: allowed, but the
        // writer's role is dropped and the stored role survives (#49).
        let res = run_ops(
            &db,
            &policy,
            me().as_ref(),
            vec![batch_op("update", "profiles", "local:u1",
                serde_json::json!({"nick": "uno", "role": "admin"}))],
            false,
            "default",
        )
        .await
        .unwrap();
        assert!(vals(res).iter().all(|r| r.get("success") == Some(&serde_json::json!(true))));
        let doc = db.get("profiles", "local:u1").await.unwrap().unwrap();
        assert_eq!(doc.data.get("nick").and_then(|v| v.as_str()), Some("uno"));
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("member"), "stored role preserved, escalation dropped");
        // Replace (set) without role in body: stored role carries over.
        let res = run_ops(
            &db,
            &policy,
            me().as_ref(),
            vec![batch_op("set", "profiles", "local:u1", serde_json::json!({"nick": "tre"}))],
            false,
            "default",
        )
        .await
        .unwrap();
        assert!(vals(res).iter().all(|r| r.get("success") == Some(&serde_json::json!(true))));
        let doc = db.get("profiles", "local:u1").await.unwrap().unwrap();
        assert_eq!(doc.data.get("nick").and_then(|v| v.as_str()), Some("tre"));
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("member"), "replace carries stripped field over");
        // Cross-user update: denied.
        let denied = run_ops(
            &db,
            &policy,
            other().as_ref(),
            vec![batch_op("update", "profiles", "local:u1", serde_json::json!({"nick": "x"}))],
            false,
            "default",
        )
        .await;
        assert!(denied.is_err());
        // Anonymous: denied.
        let denied = run_ops(
            &db,
            &policy,
            None,
            vec![batch_op("update", "profiles", "local:u1", serde_json::json!({"nick": "x"}))],
            false,
            "default",
        )
        .await;
        assert!(denied.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// claim:role matches token attrs (minted at login, zero per-request reads).
    #[tokio::test]
    async fn claim_role_attrs_sqlite() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_claimrole_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::load_str(
            "[collections.posts]\nread = \"public\"\ndelete = \"claim:role=maintainer\"\n",
        ).unwrap());
        let staff = || {
            Some(AuthContext {
                uid: "local:s".into(),
                extra: [("role".to_string(), serde_json::json!("staf"))].into_iter().collect(),
            })
        };
        let boss = || {
            Some(AuthContext {
                uid: "local:b".into(),
                extra: [("role".to_string(), serde_json::json!(["staf", "maintainer"]))].into_iter().collect(),
            })
        };
        db.set("posts", "p1", Doc {
            id: "p1".into(),
            data: [("t".to_string(), serde_json::json!(1))].into_iter().collect(),
        }, false).await.unwrap();
        // Staff without the role: denied.
        assert!(run_ops(&db, &policy, staff().as_ref(),
            vec![batch_op("delete", "posts", "p1", serde_json::json!({}))], false, "default").await.is_err());
        // Maintainer (array member): allowed.
        run_ops(&db, &policy, boss().as_ref(),
            vec![batch_op("delete", "posts", "p1", serde_json::json!({}))], false, "default").await.unwrap();
        assert!(db.get("posts", "p1").await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn batch_end_to_end_sqlite() {        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_batch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let d = |age: i64| serde_json::json!({"age": age});

        let res = run_ops(
            &db,
            &policy,
            None,
            vec![
                batch_op("set", "w", "a", d(1)),
                batch_op("add", "w", "b", d(2)),
                batch_op("create", "w", "c", d(3)),
                batch_op("get", "w", "a", d(0)),
            ],
            false,
            "default",
        )
        .await
        .unwrap();
        let res = vals(res);
        assert_eq!(res.len(), 4);
        assert!(res.iter().all(|r| r.get("success") == Some(&serde_json::json!(true))));
        assert_eq!(res[0].get("id"), Some(&serde_json::json!("a")));
        // Unknown op types are rejected, never silently created.
        let bad_type = run_ops(&db, &policy, None, vec![batch_op("bogus", "w", "z", d(0))], false, "default").await;
        assert!(bad_type.is_err());

        // must_exist failure aborts the whole batch (d is untouched).
        let bad = run_ops(
            &db,
            &policy,
            None,
            vec![batch_op("set", "w", "d", d(4)), batch_op("update", "w", "ghost", d(5))],
            false,
            "default",
        )
        .await;
        assert!(bad.is_err());
        assert!(db.get("w", "d").await.unwrap().is_none());

        // Transaction shapes: get → doc, writes → {success}.
        let res = vals(
            run_ops(&db, &policy, None, vec![batch_op("get", "w", "a", d(0))], true, "default")
                .await
                .unwrap(),
        );
        assert_eq!(res[0].get("age"), Some(&serde_json::json!(1)));

        // Atomics + stamps flow through batch writes (legacy __type__ wire).
        let res = run_ops(
            &db,
            &policy,
            None,
            vec![batch_op(
                "update",
                "w",
                "a",
                serde_json::json!({
                    "age": {"__type__": "increment", "n": 5},
                    "nick": {"__type__": "serverTimestamp"},
                    "gone": {"__type__": "deleteField"},
                    "profile.city": "bdg",
                }),
            )],
            false,
            "default",
        )
        .await
        .unwrap();
        let res = vals(res);
        assert_eq!(res[0].get("success"), Some(&serde_json::json!(true)));
        let a = db.get("w", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("age"), Some(&serde_json::json!(6)));
        assert!(a.data.get("nick").and_then(|v| v.as_str()).is_some());
        assert!(!a.data.contains_key("gone"));
        assert_eq!(
            a.data.get("profile"),
            Some(&serde_json::json!({"city": "bdg"})),
        );
        assert!(a.data.get("createdAt").and_then(|v| v.as_str()).is_some());
        assert!(a.data.get("updatedAt").and_then(|v| v.as_str()).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn rbw_state(policy_toml: &str, tag: &str) -> (AppState, Arc<dyn Database>) {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, policy_toml).unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        // Single-db (default only); multidb coverage gets its own state below.
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir).await;
        (st, raw)
    }

    /// Account linking (#169): explicit provider binding while
    /// authenticated as the target; resolution rewrites the uid to the
    /// target; conflicts/self/anon refused; unlink restores separation.
    #[tokio::test]
    async fn account_linking_end_to_end() {
        use tower::ServiceExt;
        let (mut st, raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "link169").await;
        let local = hakobackend_auth_local::LocalAuth::build_for_test(raw.clone(), Identity::default());
        let chain = hakobackend_auth_core::AuthChain {
            providers: vec![local.clone() as Arc<dyn hakobackend_core::AuthProvider>],
            mapping: Default::default(),
            provider_mappings: std::collections::HashMap::new(),
        };
        *st.auth.write().await = Arc::new(chain);
        *st.local.write().await = Some(local);
        st.local_token_response = true;
        // Auth-lane limiter would 429 the many logins/links below.
        st.limits = Arc::new(LimitLayers {
            global: Arc::new(Limiter::new(hakobackend_ratelimit::Quota::per_minute(100_000, 100_000))),
            auth: Arc::new(Limiter::new(hakobackend_ratelimit::Quota::per_minute(100_000, 100_000))),
            trust_proxy: false,
        });
        st.hot_cache.invalidate().await;
        let app = build_router(st.clone(), vec![], false);
        async fn call(app: Router, method: &str, uri: &str, bearer: Option<&str>, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(t) = bearer {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            let req = match body {
                Some(v) => b.header("content-type", "application/json").body(axum::body::Body::from(v.to_string())).unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 65536).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }
        let login_token = |app: Router, id: &'static str| {
            let app = app.clone();
            async move {
                let (s, v) = call(app, "POST", "/api/auth/login", None, Some(serde_json::json!({"login": id, "password": "password123"}))).await;
                assert_eq!(s, StatusCode::OK, "login {id}");
                v["access_token"].as_str().unwrap().to_string()
            }
        };
        for id in ["alice", "bob", "carol"] {
            let (s, _) = call(app.clone(), "POST", "/api/auth/register", None, Some(serde_json::json!({"id": id, "password": "password123"}))).await;
            assert!(s == StatusCode::OK || s == StatusCode::CREATED, "register {id}: {s}");
        }
        let tok_a = login_token(app.clone(), "alice").await;
        let tok_b = login_token(app.clone(), "bob").await;
        let tok_c = login_token(app.clone(), "carol").await;
        // Anonymous link: refused.
        let (s, _) = call(app.clone(), "POST", "/api/auth/link", None, Some(serde_json::json!({"token": tok_b.clone()}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Self-link: 400.
        let (s, _) = call(app.clone(), "POST", "/api/auth/link", Some(&tok_a), Some(serde_json::json!({"token": tok_a.clone()}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Alice links bob's identity.
        let (s, v) = call(app.clone(), "POST", "/api/auth/link", Some(&tok_a), Some(serde_json::json!({"token": tok_b.clone()}))).await;
        assert_eq!(s, StatusCode::OK, "link: {v}");
        assert_eq!(v["linked"], serde_json::json!("local:bob"));
        // Bob's token now resolves to alice (target), linked_from preserved.
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_b), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["uid"], serde_json::json!("local:alice"));
        assert_eq!(v["extra"]["linked_from"], serde_json::json!("local:bob"));
        // Idempotent re-link by the same target.
        let (s, v) = call(app.clone(), "POST", "/api/auth/link", Some(&tok_a), Some(serde_json::json!({"token": tok_b.clone()}))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["already"], serde_json::json!(true));
        // Carol cannot steal bob's linked identity.
        let (s, _) = call(app.clone(), "POST", "/api/auth/link", Some(&tok_c), Some(serde_json::json!({"token": tok_b.clone()}))).await;
        assert_eq!(s, StatusCode::CONFLICT);
        // Links list shows ownership.
        let (s, v) = call(app.clone(), "GET", "/api/auth/links", Some(&tok_a), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v.as_array().unwrap().len(), 1);
        // Unlink by a non-owner: 404. By the owner: bob resolves as himself again.
        let (s, _) = call(app.clone(), "POST", "/api/auth/unlink", Some(&tok_c), Some(serde_json::json!({"provider_uid": "local:bob"}))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(app.clone(), "POST", "/api/auth/unlink", Some(&tok_a), Some(serde_json::json!({"provider_uid": "local:bob"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_b), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["uid"], serde_json::json!("local:bob"));
    }

    /// Password reset + email verification (#170): consumer-delivered
    /// single-use tokens; verified claim mints at next login; reset
    /// revokes sessions; anonymous requests never receive a token.
    #[tokio::test]
    async fn auth_reset_verify_end_to_end() {
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;
        let (mut st, raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "reset170").await;
        let local = hakobackend_auth_local::LocalAuth::build_for_test(raw.clone(), Identity::default());
        let chain = hakobackend_auth_core::AuthChain {
            providers: vec![local.clone() as Arc<dyn hakobackend_core::AuthProvider>],
            mapping: Default::default(),
            provider_mappings: std::collections::HashMap::new(),
        };
        *st.auth.write().await = Arc::new(chain);
        *st.local.write().await = Some(local);
        st.local_token_response = true;
        st.admin_uids = Arc::new(vec!["local:admin".into()]);
        st.limits = Arc::new(LimitLayers {
            global: Arc::new(Limiter::new(Quota::per_minute(100_000, 100_000))),
            auth: Arc::new(Limiter::new(Quota::per_minute(100_000, 100_000))),
            trust_proxy: false,
        });
        st.hot_cache.invalidate().await;
        let app = build_router(st.clone(), vec![], false);
        async fn call(app: Router, method: &str, uri: &str, bearer: Option<&str>, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(t) = bearer {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            let req = match body {
                Some(v) => b.header("content-type", "application/json").body(axum::body::Body::from(v.to_string())).unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 65536).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }
        let (s, _) = call(app.clone(), "POST", "/api/auth/register", None, Some(serde_json::json!({"id": "alice", "email": "alice@example.com", "password": "password123"}))).await;
        assert!(s == StatusCode::OK || s == StatusCode::CREATED, "register alice: {s}");
        let (s, _) = call(app.clone(), "POST", "/api/auth/register", None, Some(serde_json::json!({"id": "admin", "password": "password123"}))).await;
        assert!(s == StatusCode::OK || s == StatusCode::CREATED, "register admin: {s}");
        let login = |app: Router, id: &'static str, pw: &'static str| {
            let app = app.clone();
            async move { call(app, "POST", "/api/auth/login", None, Some(serde_json::json!({"login": id, "password": pw}))).await }
        };
        let (s, v) = login(app.clone(), "alice", "password123").await;
        assert_eq!(s, StatusCode::OK);
        let tok_a = v["access_token"].as_str().unwrap().to_string();
        let refresh_a = v["refresh_token"].as_str().unwrap().to_string();
        let (s, v) = login(app.clone(), "admin", "password123").await;
        assert_eq!(s, StatusCode::OK);
        let tok_admin = v["access_token"].as_str().unwrap().to_string();
        // Before verification: no email_verified claim.
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["extra"].get("email_verified").is_none(), "unverified must carry no claim: {v}");
        // Verify request: self gets NO token back (M2: delivery only via
        // webhook/admin — self-attestation would defeat the claim);
        // requesting for another uid as non-admin 403s.
        let (s, _) = call(app.clone(), "POST", "/api/auth/verify-email/request", Some(&tok_a), Some(serde_json::json!({"uid": "admin"}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, v) = call(app.clone(), "POST", "/api/auth/verify-email/request", Some(&tok_a), Some(serde_json::json!({}))).await;
        assert_eq!(s, StatusCode::OK, "verify request: {v}");
        assert!(v.get("token").is_none(), "self request must not return a token: {v}");
        // Admin-assisted issuance returns the token for operator delivery.
        let (s, v) = call(app.clone(), "POST", "/api/auth/verify-email/request", Some(&tok_admin), Some(serde_json::json!({"uid": "alice"}))).await;
        assert_eq!(s, StatusCode::OK, "admin verify request: {v}");
        let vtok = v["token"].as_str().unwrap().to_string();
        // Confirm (public), then single-use burns.
        let (s, _) = call(app.clone(), "POST", "/api/auth/verify-email/confirm", None, Some(serde_json::json!({"token": vtok.clone()}))).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(app.clone(), "POST", "/api/auth/verify-email/confirm", None, Some(serde_json::json!({"token": vtok.clone()}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Next login mints the claim.
        let (s, v) = login(app.clone(), "alice", "password123").await;
        assert_eq!(s, StatusCode::OK);
        let tok_a2 = v["access_token"].as_str().unwrap().to_string();
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a2), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["extra"]["email_verified"], serde_json::json!("true"));
        // Anonymous reset request: uniform ack, NO token in response.
        let (s, v) = call(app.clone(), "POST", "/api/auth/password-reset/request", None, Some(serde_json::json!({"login": "alice"}))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["success"], serde_json::json!(true));
        assert!(v.get("token").is_none(), "anonymous must never receive a token: {v}");
        // Unknown login: same uniform ack.
        let (s, v) = call(app.clone(), "POST", "/api/auth/password-reset/request", None, Some(serde_json::json!({"login": "ghost"}))).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v.get("token").is_none());
        // Admin-assisted reset: token issued to the admin caller.
        let (s, v) = call(app.clone(), "POST", "/api/auth/password-reset/request", Some(&tok_admin), Some(serde_json::json!({"login": "alice@example.com"}))).await;
        assert_eq!(s, StatusCode::OK, "admin reset request: {v}");
        let rtok = v["token"].as_str().unwrap().to_string();
        // Short password: 400 and does NOT burn the token.
        let (s, _) = call(app.clone(), "POST", "/api/auth/password-reset/confirm", None, Some(serde_json::json!({"token": rtok.clone(), "password": "short"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = call(app.clone(), "POST", "/api/auth/password-reset/confirm", None, Some(serde_json::json!({"token": rtok.clone(), "password": "newpassword123"}))).await;
        assert_eq!(s, StatusCode::OK);
        // Single-use: replay refused.
        let (s, _) = call(app.clone(), "POST", "/api/auth/password-reset/confirm", None, Some(serde_json::json!({"token": rtok.clone(), "password": "another12345"}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Old password dead; old refresh token revoked with the sessions.
        let (s, _) = login(app.clone(), "alice", "password123").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = call(app.clone(), "POST", "/api/auth/refresh", None, Some(serde_json::json!({"refresh_token": refresh_a.clone()}))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = login(app.clone(), "alice", "newpassword123").await;
        assert_eq!(s, StatusCode::OK);
        // Expired token refused: backdate a fresh verify token's stored exp.
        let (s, v) = call(app.clone(), "POST", "/api/auth/verify-email/request", Some(&tok_admin), Some(serde_json::json!({"uid": "alice"}))).await;
        assert_eq!(s, StatusCode::OK);
        let etok = v["token"].as_str().unwrap().to_string();
        let id = format!("{:x}", Sha256::digest(etok.as_bytes()));
        let mut tok_doc = raw.get("__auth_tokens", &id).await.unwrap().expect("token doc stored");
        tok_doc.data.insert("exp".to_string(), serde_json::json!(1));
        raw.set("__auth_tokens", &id, tok_doc, false).await.unwrap();
        let (s, _) = call(app.clone(), "POST", "/api/auth/verify-email/confirm", None, Some(serde_json::json!({"token": etok.clone()}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    /// Soft-delete admin surface (issue #63): routes exist, admin-gated,
    /// and the delete mode param rejects unknown values before touching
    /// the driver. Semantics (roundtrip/cancel/force) live in the db-hako
    /// driver test.
    #[tokio::test]
    async fn soft_delete_admin_gates() {
        use tower::ServiceExt;
        let (st, _raw) = rbw_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n",
            "softdel_gates",
        )
        .await;
        let app = build_router(st.clone(), vec![], false);
        async fn call(app: Router, method: &str, uri: &str) -> StatusCode {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
        // No auth → admin gate (403) on every admin surface. Restore carries
        // a valid JSON body because the Json extractor rejects (415) before
        // the handler's gate otherwise.
        assert_eq!(
            call(app.clone(), "GET", "/api/admin/restore-available").await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app.clone(), "GET", "/api/admin/delete-queue").await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app.clone(), "POST", "/api/admin/sweep").await,
            StatusCode::FORBIDDEN
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/admin/restore")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
        // Unknown delete mode rejects before the driver (400).
        assert_eq!(
            call(
                app.clone(),
                "DELETE",
                "/api/collections/users/u1?mode=bogus"
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }

    /// Multidatabase state (issue #13): hakocluster-backed, one single-dir
    /// cluster per database (N=1: no mesh needed, works everywhere).
    /// `dbs` maps names (the first is `default`) to data dirs.
    async fn rbw_cluster_state(
        policy_toml: &str,
        tag: &str,
        dbs: &[(&str, &str)],
    ) -> AppState {
        use hakobackend_db_hakocluster::ClusterDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_rbw_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, policy_toml).unwrap();
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let mut map: HashMap<String, Arc<dyn Database>> = HashMap::new();
        let mut raw = None;
        for (name, sub) in dbs {
            let d = dir.join(sub);
            std::fs::create_dir_all(&d).unwrap();
            let h: Arc<dyn Database> = Arc::new(
                ClusterDb::open(d.to_string_lossy().as_ref()).map_err(|e| e.to_string()).unwrap(),
            );
            if name == &"default" {
                raw = Some(h.clone());
            }
            map.insert(name.to_string(), h);
        }
        finish_state(raw.expect("need a default database"), map, policy_hot, chain_root, dir).await
    }

    /// Shared AppState construction for test states (single source for
    /// the literal: new AppState fields land here once, not per helper).
    async fn finish_state(
        raw: Arc<dyn Database>,
        dbs: HashMap<String, Arc<dyn Database>>,
        policy_hot: Arc<PolicyHot>,
        chain_root: Arc<AuthChain>,
        dir: std::path::PathBuf,
    ) -> AppState {
        let dbh = Arc::new(tokio::sync::RwLock::new(raw.clone()));
        let dbs_arc = Arc::new(dbs);
        let st = AppState {
            db: dbh.clone(),
            dbs: Arc::new(tokio::sync::RwLock::new(dbs_arc.clone())),
            policy: policy_hot.clone(),
            auth: Arc::new(tokio::sync::RwLock::new(chain_root.clone())),
            local: Arc::new(tokio::sync::RwLock::new(None)),
            embed: Arc::new(tokio::sync::RwLock::new(None)),
            github: Arc::new(tokio::sync::RwLock::new(None)),
            limits: Arc::new(LimitLayers {
                global: Arc::new(Limiter::new(Quota::per_minute(600, 100))),
                auth: Arc::new(Limiter::new(Quota::per_minute(20, 5))),
                trust_proxy: false,
            }),
            tls: false,
            admin_uids: Arc::new(vec![]),
            cli: Arc::new(Args {
                config: None, driver: None, data: None, rules: None, auth: None,
                host: None, port: None, admin_uids: vec![],
                public_url: None, limit_global: None,
                limit_global_burst: None, limit_auth: None, limit_auth_burst: None,
                trust_proxy: false, tls_cert: None, tls_key: None, validate: false,
                print_default_config: false, coalesce_writes: false,
                compress: false, body_limit_mb: None, cors_allowed_origins: vec![],
                no_local_register: false, read_only: false, no_hql: false,
                wstats: false, benchmark: false, sock: None, http2: false,
                sync_serve: None, sync_peer: vec![], allowed_hosts: vec![],
            }),
            coalescer: Arc::new(coalesce::Coalescer::default()),
            coalesce_on: false,
            service: Arc::new(tokio::sync::RwLock::new(ServiceAuth::build(&[], &[]))),
            tokcache: Arc::new(tokcache::TokenCache::new()),
            enrich: Arc::new(enrich::EnrichCache::new()),
            hot_cache: Arc::new(HotCache::new(Hot {
                policy: policy_hot.get().await,
                db: raw.clone(),
                dbs: dbs_arc.clone(),
                auth: chain_root.clone(),
                service: ServiceAuth::build(&[], &[]),
                local: None,
                embed: None,
            })),
            cors_allowed: Arc::new(vec![]),
            cookies: Arc::new(CookieConf {
                secure: true,
                samesite: "Strict".into(),
                path: "/".into(),
                domain: None,
            }),
            body_limit: 8 * 1024 * 1024,
            hsts_max_age: 31_536_000,
            compress_min_bytes: 1024,
            ws_max_msg: 1024 * 1024,
            ws_max_subs: 100,
            csrf_check: true,
            login_guard: Arc::new(loginguard::LoginGuard::new(0, 300)),
            local_register: true,
            read_only: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            hql_enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            max_batch_ops: Arc::new(std::sync::atomic::AtomicU64::new(1000)),
            ready_cache: Arc::new(std::sync::Mutex::new(None)),
            rt_caps: Arc::new(std::sync::RwLock::new(realtime::RtCaps::default())),
            local_token_response: false,
            local_cookies: true,
            aliases: Arc::new(std::sync::RwLock::new(Arc::new(alias::AliasTable::default()))),
            last_config: Arc::new(std::sync::Mutex::new(serde_json::Value::Null)),
            bare: Arc::new(std::sync::OnceLock::new()),
            // Files on with a temp dir (per-test tag dir above); small
            // caps keep the suite fast, secret enables the signed-URL leg.
            files: Arc::new(files::FileConf::from_cfg(
                Some(dir.join("files").to_string_lossy().into_owned()),
                8,
                4,
                vec!["image/png".into(), "image/jpeg".into()],
                "test-secret".into(),
            )),
        };
        st
    }

    fn ok_put(r: Response) {
        assert_eq!(r.status(), StatusCode::OK);
    }

    /// run_ops yields OpOut (Raw for tx-get hits); tests assert on Values.
    fn vals(res: Vec<OpOut>) -> Vec<serde_json::Value> {
        res.into_iter().map(OpOut::into_value).collect()
    }

    /// ListShape classification drives the per-shape wstats tables.
    #[test]
    fn list_shape_classify() {
        use hakobackend_core::{Direction, Filter, FilterOp, OrderBy, QueryOptions};
        use wstats::ListShape;
        let f = || Filter { field: "age".into(), op: FilterOp::Eq, value: serde_json::json!(1) };
        let o = || OrderBy { field: "age".into(), direction: Direction::Asc };
        let q = QueryOptions::default();
        assert_eq!(wstats::classify(&q), ListShape::Plain);
        let mut q = QueryOptions::default();
        q.limit = Some(10);
        assert_eq!(wstats::classify(&q), ListShape::Paged);
        let mut q = QueryOptions::default();
        q.filters.push(f());
        assert_eq!(wstats::classify(&q), ListShape::Filter);
        let mut q = QueryOptions::default();
        q.order_by.push(o());
        assert_eq!(wstats::classify(&q), ListShape::Order);
        let mut q = QueryOptions::default();
        q.filters.push(f());
        q.order_by.push(o());
        assert_eq!(wstats::classify(&q), ListShape::FilterOrder);
        let mut q = QueryOptions::default();
        q.start_after = Some(serde_json::json!(1));
        q.order_by.push(o());
        assert_eq!(wstats::classify(&q), ListShape::Cursor);
    }

    /// TimedJson rejects exactly like axum's Json (415/400 pinned here;
    /// 422 flows from the same `from_bytes` both use).
    #[tokio::test]
    async fn timed_json_parity() {
        use axum::extract::FromRequest;
        async fn code(ct: Option<&str>, body: &'static str) -> StatusCode {
            let mut b = axum::http::Request::builder().uri("/x").method("PUT");
            if let Some(c) = ct {
                b = b.header("content-type", c);
            }
            let req = b.body(axum::body::Body::from(body)).unwrap();
            match TimedJson::<serde_json::Value>::from_request(req, &()).await {
                Ok(_) => StatusCode::OK,
                Err(e) => axum::response::IntoResponse::into_response(e).status(),
            }
        }
        assert_eq!(code(Some("application/json"), "{\"a\":1}").await, StatusCode::OK);
        assert_eq!(
            code(Some("application/cloudevents+json"), "{\"a\":1}").await,
            StatusCode::OK
        );
        assert_eq!(
            code(Some("text/json"), "{\"a\":1}").await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(code(None, "{\"a\":1}").await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(code(Some("application/json"), "{nope").await, StatusCode::BAD_REQUEST);
    }

    /// Field conditionals end to end (no extra reads): PUT evaluates the
    /// incoming body, PATCH the merged doc; violations deny.
    #[tokio::test]
    async fn fields_gate_write_paths() {
        let (st, db) = rbw_state(
            "[collections.docs]\nread = \"public\"\ncreate = \"fields:unit=auth.unit,score=int:0..100\"\nupdate = \"fields:unit=auth.unit,score=int:0..100\"\n",
            "fields",
        )
        .await;
        let staff = || {
            Some(AuthContext {
                uid: "local:s".into(),
                extra: [("unit".to_string(), serde_json::json!("ops"))].into_iter().collect(),
            })
        };
        // PUT-create with matching fields: allowed.
        ok_put(
            write_doc(st.clone(), staff(), "docs/d1".into(),
                serde_json::json!({"unit": "ops", "score": 10}), false, false, "default").await,
        );
        // PUT-create with wrong unit: denied.
        let r = write_doc(st.clone(), staff(), "docs/d2".into(),
            serde_json::json!({"unit": "hr", "score": 10}), false, false, "default").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(db.get("docs", "d2").await.unwrap().is_none());
        // PATCH merged eval: patch only score, unit comes from the base.
        let r = write_doc(st.clone(), staff(), "docs/d1".into(),
            serde_json::json!({"score": 99}), true, false, "default").await;
        assert_eq!(r.status(), StatusCode::OK);
        // PATCH breaking the range: denied, stored doc untouched.
        let r = write_doc(st.clone(), staff(), "docs/d1".into(),
            serde_json::json!({"score": 101}), true, false, "default").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let d1 = db.get("docs", "d1").await.unwrap().unwrap();
        assert_eq!(d1.data.get("score").and_then(|v| v.as_i64()), Some(99));
        // Anonymous: auth.* unresolvable → denied.
        let r = write_doc(st.clone(), None, "docs/d3".into(),
            serde_json::json!({"unit": "ops", "score": 1}), false, false, "default").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    /// Quoted EqLit literal gate end to end (#245): a space-bearing
    /// initial status guards creates; wrong status denies, doc untouched.
    #[tokio::test]
    async fn fields_quoted_literal_gate() {
        let (st, db) = rbw_state(
            "[collections.orders]\nread = \"public\"\ncreate = \"fields:buyer_id=auth.uid,status=\\\"Menunggu Verifikasi\\\"\"\nupdate = \"fields:buyer_id=auth.uid,status=\\\"Menunggu Verifikasi\\\"\"\n",
            "quoted245",
        )
        .await;
        let alice = || {
            Some(AuthContext {
                uid: "local:alice".into(),
                extra: Default::default(),
            })
        };
        // PUT-create with the quoted initial status: allowed.
        ok_put(
            write_doc(
                st.clone(),
                alice(),
                "orders/o1".into(),
                serde_json::json!({"buyer_id": "local:alice", "status": "Menunggu Verifikasi"}),
                false,
                false,
                "default",
            )
            .await,
        );
        // Wrong status: denied, nothing stored.
        let r = write_doc(
            st.clone(),
            alice(),
            "orders/o2".into(),
            serde_json::json!({"buyer_id": "local:alice", "status": "Lunas"}),
            false,
            false,
            "default",
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(db.get("orders", "o2").await.unwrap().is_none());
        // PATCH breaking the quoted literal: denied, stored doc untouched.
        let r = write_doc(
            st.clone(),
            alice(),
            "orders/o1".into(),
            serde_json::json!({"status": "Terdiskon Lunas"}),
            true,
            false,
            "default",
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let d1 = db.get("orders", "o1").await.unwrap().unwrap();
        assert_eq!(d1.data.get("status"), Some(&serde_json::json!("Menunggu Verifikasi")));
    }

    /// Privileged attr promotion end to end (#249): admin promotes alice
    /// via PATCH /api/admin/users/{id}/attrs; her next login mints the
    /// claim. Non-admins 403, non-allowlisted fields 400 (doc untouched),
    /// empty string clears, audit carries field names only, never values.
    #[tokio::test]
    async fn admin_user_attrs_promotion_end_to_end() {
        use tower::ServiceExt;
        let (mut st, raw) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "attrs249").await;
        let local = hakobackend_auth_local::LocalAuth::build_for_test(
            raw.clone(),
            Identity {
                users_collection: "users".into(),
                attrs: vec!["role".into()],
            },
        );
        let chain = hakobackend_auth_core::AuthChain {
            providers: vec![local.clone() as Arc<dyn hakobackend_core::AuthProvider>],
            mapping: Default::default(),
            provider_mappings: std::collections::HashMap::new(),
        };
        *st.auth.write().await = Arc::new(chain);
        *st.local.write().await = Some(local);
        st.local_token_response = true;
        st.admin_uids = Arc::new(vec!["local:boss".into()]);
        st.limits = Arc::new(LimitLayers {
            global: Arc::new(hakobackend_ratelimit::Limiter::new(hakobackend_ratelimit::Quota::per_minute(100_000, 100_000))),
            auth: Arc::new(hakobackend_ratelimit::Limiter::new(hakobackend_ratelimit::Quota::per_minute(100_000, 100_000))),
            trust_proxy: false,
        });
        st.hot_cache.invalidate().await;
        let app = build_router(st.clone(), vec![], false);
        async fn call(app: Router, method: &str, uri: &str, bearer: Option<&str>, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(t) = bearer {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            let req = match body {
                Some(v) => b.header("content-type", "application/json").body(axum::body::Body::from(v.to_string())).unwrap(),
                None => b.body(axum::body::Body::empty()).unwrap(),
            };
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 65536).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }
        let login_token = |app: Router, id: &'static str| {
            let app = app.clone();
            async move {
                let (s, v) = call(app, "POST", "/api/auth/login", None, Some(serde_json::json!({"login": id, "password": "password123"}))).await;
                assert_eq!(s, StatusCode::OK, "login {id}");
                v["access_token"].as_str().unwrap().to_string()
            }
        };
        for id in ["boss", "alice"] {
            let (s, _) = call(app.clone(), "POST", "/api/auth/register", None, Some(serde_json::json!({"id": id, "password": "password123"}))).await;
            assert!(s == StatusCode::OK || s == StatusCode::CREATED, "register {id}: {s}");
        }
        let tok_boss = login_token(app.clone(), "boss").await;
        let tok_a1 = login_token(app.clone(), "alice").await;
        // Born claimless.
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a1), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["extra"].get("role").is_none(), "claimless at birth: {v}");
        // Non-admin cannot promote (even herself).
        let (s, _) = call(app.clone(), "PATCH", "/api/admin/users/alice/attrs", Some(&tok_a1), Some(serde_json::json!({"role": "admin"}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Anonymous neither.
        let (s, _) = call(app.clone(), "PATCH", "/api/admin/users/alice/attrs", None, Some(serde_json::json!({"role": "admin"}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Non-allowlisted fields and bad value types reject, doc untouched.
        for bad in [
            serde_json::json!({"password_hash": "x"}),
            serde_json::json!({"email_verified": "true"}),
            serde_json::json!({"role": 42}),
            serde_json::json!({}),
        ] {
            let (s, _) = call(app.clone(), "PATCH", "/api/admin/users/alice/attrs", Some(&tok_boss), Some(bad)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "bad attrs body must reject");
        }
        // Missing target 404s.
        let (s, _) = call(app.clone(), "PATCH", "/api/admin/users/ghost/attrs", Some(&tok_boss), Some(serde_json::json!({"role": "admin"}))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // Promote: response echoes applied attrs immediately.
        let (s, v) = call(app.clone(), "PATCH", "/api/admin/users/alice/attrs", Some(&tok_boss), Some(serde_json::json!({"role": "admin"}))).await;
        assert_eq!(s, StatusCode::OK, "promote: {v}");
        assert_eq!(v["uid"], serde_json::json!("local:alice"));
        assert_eq!(v["attrs"]["role"], serde_json::json!("admin"));
        // Next login mints the claim; the pre-promotion token does not.
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a1), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["extra"].get("role").is_none(), "old token unchanged: {v}");
        let tok_a2 = login_token(app.clone(), "alice").await;
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a2), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["extra"]["role"], serde_json::json!("admin"));
        // Audit ring: names only, never the value.
        let (s, v) = call(app.clone(), "GET", "/api/admin/audit?ev=admin.user.attrs&limit=20", Some(&tok_boss), None).await;
        assert_eq!(s, StatusCode::OK);
        let rows = v.as_array().expect("audit rows");
        assert!(rows.iter().any(|r| r["admin"] == "local:boss" && r["target"] == "local:alice" && r["ok"] == "true" && r["fields"].as_str().is_some_and(|f| f.contains("role"))), "promotion audited: {v}");
        assert!(rows.iter().any(|r| r["ok"] == "false"), "rejections audited too: {v}");
        assert!(!v.to_string().contains("\":\"admin\""), "attr values never audited: {v}");
        // Clear via uid-form id + empty string; next login is claimless again.
        let (s, v) = call(app.clone(), "PATCH", "/api/admin/users/local:alice/attrs", Some(&tok_boss), Some(serde_json::json!({"role": ""}))).await;
        assert_eq!(s, StatusCode::OK, "clear: {v}");
        assert_eq!(v["attrs"]["role"], serde_json::json!(""));
        let tok_a3 = login_token(app.clone(), "alice").await;
        let (s, v) = call(app.clone(), "GET", "/api/auth/me", Some(&tok_a3), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["extra"].get("role").is_none(), "cleared: {v}");
    }

    /// Row-level read + composed update (#243): `fields:` read sees the
    /// stored doc (owner subset list, staff sees all, single GET judged
    /// per row); the OR update rule strips status/amount from owners
    /// but not from staff. `auth.uid` binds create ownership (#242).
    #[tokio::test]
    async fn row_level_read_and_update_composition() {
        use axum::response::IntoResponse;
        let (st, db) = rbw_state(
            "[collections.orders]\nread = \"fields:buyer_id=auth.uid | claim:role=staff\"\ncreate = \"fields:buyer_id=auth.uid\"\nupdate = \"claim:role=staff | fields:buyer_id=auth.uid !status !amount\"\ndelete = \"claim:role=staff | fields:buyer_id=auth.uid\"\n",
            "rowlevel243",
        )
        .await;
        let alice = || {
            Some(AuthContext {
                uid: "local:alice".into(),
                extra: Default::default(),
            })
        };
        let staff = || {
            Some(AuthContext {
                uid: "local:s".into(),
                extra: [("role".to_string(), serde_json::json!("staff"))]
                    .into_iter()
                    .collect(),
            })
        };
        let order = |id: &str, buyer: &str| Doc {
            id: id.into(),
            data: [
                ("buyer_id".to_string(), serde_json::json!(buyer)),
                ("status".to_string(), serde_json::json!("paid")),
                ("amount".to_string(), serde_json::json!(10)),
            ]
            .into_iter()
            .collect(),
        };
        db.set("orders", "o1", order("o1", "local:alice"), false).await.unwrap();
        db.set("orders", "o2", order("o2", "local:bob"), false).await.unwrap();
        async fn get(
            st: AppState,
            auth: Option<AuthContext>,
            path: &str,
        ) -> (StatusCode, serde_json::Value) {
            let resp = get_or_list(
                State(st),
                Extension(auth),
                Path(path.to_string()),
                Query(std::collections::HashMap::new()),
                HeaderMap::new(),
            )
            .await
            .into_response();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }
        fn ids(v: &serde_json::Value) -> Vec<String> {
            let mut out: Vec<String> = v
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.get("id").and_then(|x| x.as_str()).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            out.sort();
            out
        }
        // Single GET: own row 200, other's 403, staff 200, anon 403.
        let (s, v) = get(st.clone(), alice(), "orders/o1").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["buyer_id"], serde_json::json!("local:alice"));
        let (s, _) = get(st.clone(), alice(), "orders/o2").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = get(st.clone(), staff(), "orders/o2").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = get(st.clone(), None, "orders/o1").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // LIST: owner sees only their row, staff sees all, anon denied.
        let (s, v) = get(st.clone(), alice(), "orders").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(ids(&v), vec!["o1".to_string()]);
        let (s, v) = get(st.clone(), staff(), "orders").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(ids(&v), vec!["o1".to_string(), "o2".to_string()]);
        let (s, _) = get(st.clone(), None, "orders").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Owner PATCH: status/amount stripped, other fields land.
        ok_put(
            write_doc(
                st.clone(),
                alice(),
                "orders/o1".into(),
                serde_json::json!({"status": "shipped", "amount": 999, "note": "mine"}),
                true,
                false,
                "default",
            )
            .await,
        );
        let d1 = db.get("orders", "o1").await.unwrap().unwrap();
        assert_eq!(d1.data.get("status"), Some(&serde_json::json!("paid")));
        assert_eq!(d1.data.get("amount"), Some(&serde_json::json!(10)));
        assert_eq!(d1.data.get("note"), Some(&serde_json::json!("mine")));
        // Owner PATCH on someone else's row: denied, untouched.
        let r = write_doc(
            st.clone(),
            alice(),
            "orders/o2".into(),
            serde_json::json!({"note": "nope"}),
            true,
            false,
            "default",
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let d2 = db.get("orders", "o2").await.unwrap().unwrap();
        assert!(d2.data.get("note").is_none());
        // Staff PATCH: financial/status fields land (outright branch).
        ok_put(
            write_doc(
                st.clone(),
                staff(),
                "orders/o1".into(),
                serde_json::json!({"status": "shipped"}),
                true,
                false,
                "default",
            )
            .await,
        );
        let d1 = db.get("orders", "o1").await.unwrap().unwrap();
        assert_eq!(d1.data.get("status"), Some(&serde_json::json!("shipped")));
        // Create ownership binds auth.uid on the live policy (#242).
        let pol = st.policy.get().await;
        let mine: std::collections::HashMap<String, serde_json::Value> =
            [("buyer_id".to_string(), serde_json::json!("local:alice"))].into_iter().collect();
        let theirs: std::collections::HashMap<String, serde_json::Value> =
            [("buyer_id".to_string(), serde_json::json!("local:bob"))].into_iter().collect();
        assert!(pol.allow_fields(alice().as_ref(), "orders", Method::Create, &mine));
        assert!(!pol.allow_fields(alice().as_ref(), "orders", Method::Create, &theirs));
    }

    /// Raw fragments splice verbatim; all-small takes the Json fast path.
    #[tokio::test]
    async fn render_results_splices_raw() {
        let doc = Doc {
            id: "a".into(),
            data: [("v".to_string(), serde_json::json!(1))].into_iter().collect(),
        };
        let raw = serde_json::to_string(&doc).unwrap();
        let resp = render_results(vec![
            OpOut::Raw(raw),
            OpOut::V(serde_json::json!({ "success": true })),
        ]);
        assert_eq!(resp.headers()["content-type"], "application/json");
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["success"], serde_json::json!(true));
        assert_eq!(v["results"][0]["v"], serde_json::json!(1));
        assert_eq!(v["results"][0]["id"], serde_json::json!("a"));
        assert_eq!(v["results"][1]["success"], serde_json::json!(true));
        let resp2 = render_results(vec![OpOut::V(serde_json::json!({ "success": true }))]);
        let b2 = axum::body::to_bytes(resp2.into_body(), 65536).await.unwrap();
        let v2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(v2["results"][0]["success"], serde_json::json!(true));
    }

    /// Policy-level read-before-write skip (perf opt-in): public PUT skips
    /// the old-doc lookup (overwrite resets createdAt — documented tradeoff);
    /// Owner-governed writes ignore the flag (a stranger stays 403). The
    /// `X-Hako-Skip-RBW` header does the same per request; also Owner-bound.
    #[tokio::test]
    async fn put_skip_read_before_write() {
        let (st, db) = rbw_state(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n[performance]\nskip_read_before_write = true\n",
            "skip",
        )
        .await;
        ok_put(
            write_doc(
                st.clone(),
                None,
                "w/d1".into(),
                serde_json::json!({"v": 1, "createdAt": "orig"}),
                false,
                false,
                "default",
            )
            .await,
        );
        ok_put(write_doc(st, None, "w/d1".into(), serde_json::json!({"v": 2}), false, false, "default").await);
        let d = db.get("w", "d1").await.unwrap().unwrap();
        assert_eq!(d.data.get("v"), Some(&serde_json::json!(2)));
        // Skip = stamp_new on overwrite: no old doc to preserve createdAt from.
        assert_ne!(d.data.get("createdAt").and_then(|v| v.as_str()), Some("orig"));

        // Control: flag off → createdAt preserved on overwrite.
        let (st2, db2) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "keep").await;
        ok_put(
            write_doc(
                st2.clone(),
                None,
                "w/d1".into(),
                serde_json::json!({"v": 1, "createdAt": "orig"}),
                false,
                false,
                "default",
            )
            .await,
        );
        ok_put(write_doc(st2, None, "w/d1".into(), serde_json::json!({"v": 2}), false, false, "default").await);
        let d2 = db2.get("w", "d1").await.unwrap().unwrap();
        assert_eq!(d2.data.get("createdAt").and_then(|v| v.as_str()), Some("orig"));

        // Header hint without the policy flag: same skip, per request.
        let (st4, db4) = rbw_state("[defaults]\nread = \"public\"\nwrite = \"public\"\n", "hint").await;
        assert!(!st4.policy.get().await.performance.skip_read_before_write);
        ok_put(
            write_doc(
                st4.clone(),
                None,
                "w/d1".into(),
                serde_json::json!({"v": 1, "createdAt": "orig"}),
                false,
                true,
                "default",
            )
            .await,
        );
        ok_put(write_doc(st4, None, "w/d1".into(), serde_json::json!({"v": 2}), false, true, "default").await);
        let d4 = db4.get("w", "d1").await.unwrap().unwrap();
        assert_ne!(d4.data.get("createdAt").and_then(|v| v.as_str()), Some("orig"));
        // Header parsing itself: 1/true yes, everything else no.
        let mut h = HeaderMap::new();
        assert!(!skip_hint(&h));
        h.insert("x-hako-skip-rbw", "1".parse().unwrap());
        assert!(skip_hint(&h));
        h.insert("x-hako-skip-rbw", "true".parse().unwrap());
        assert!(skip_hint(&h));
        h.insert("x-hako-skip-rbw", "0".parse().unwrap());
        assert!(!skip_hint(&h));

        // Auth-only policy + flag: stranger (anonymous) stays 403.
        let (st3, db3) = rbw_state(
            "[defaults]\nread = \"public\"\nwrite = \"auth\"\n[performance]\nskip_read_before_write = true\n",
            "owner",
        )
        .await;
        db3
            .set(
                "w",
                "d9",
                Doc {
                    id: "d9".into(),
                    data: [("ownerId".to_string(), serde_json::json!("u1"))]
                        .into_iter()
                        .collect(),
                },
                false,
            )
            .await
            .unwrap();
        let stranger: Option<hakobackend_core::AuthContext> = None;
        let r = write_doc(st3.clone(), stranger.clone(), "w/d9".into(), serde_json::json!({"v": 2}), false, false, "default").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        // Header hint under Owner: also ignored, still 403.
        let r = write_doc(st3, stranger, "w/d9".into(), serde_json::json!({"v": 2}), false, true, "default").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    fn merge_op(t: &str, id: &str, data: serde_json::Value) -> BatchOpBody {
        BatchOpBody {
            op_type: t.into(),
            collection: "m".into(),
            id: Some(id.into()),
            data: Some(data),
            options: Some(BatchOpOptions { merge: true }),
        }
    }

    /// merge=true evaluation, locked: `set`+merge creates when missing and
    /// merges when present; plain `set` replaces; `update`/`add` keep
    /// their must-exist/upsert shapes; tx unknown types map by existence.
    #[tokio::test]
    async fn merge_semantics_sqlite() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_merge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db: Arc<dyn Database> =
            Arc::new(SqliteDb::open(dir.join("t.db").to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());

        // set+merge on a missing doc creates (Firestore parity).
        run_ops(&db, &policy, None, vec![merge_op("set", "a", serde_json::json!({"x": 1}))], false, "default")
            .await
            .unwrap();
        let a = db.get("m", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("x"), Some(&serde_json::json!(1)));

        // set+merge on a present doc merges (old keys survive).
        run_ops(&db, &policy, None, vec![merge_op("set", "a", serde_json::json!({"y": 2}))], false, "default")
            .await
            .unwrap();
        let a = db.get("m", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("x"), Some(&serde_json::json!(1)));
        assert_eq!(a.data.get("y"), Some(&serde_json::json!(2)));

        // Plain set on a present doc replaces (old keys gone).
        run_ops(&db, &policy, None, vec![batch_op("set", "m", "a", serde_json::json!({"z": 3}))], false, "default")
            .await
            .unwrap();
        let a = db.get("m", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("z"), Some(&serde_json::json!(3)));
        assert!(!a.data.contains_key("x"));

        // update on a missing doc aborts the whole batch.
        let bad = run_ops(&db, &policy, None, vec![batch_op("update", "m", "ghost", serde_json::json!({"q": 1}))], false, "default").await;
        assert!(bad.is_err());
        assert!(db.get("m", "ghost").await.unwrap().is_none());

        // add upserts: merge over present, create when missing.
        run_ops(&db, &policy, None, vec![batch_op("add", "m", "a", serde_json::json!({"w": 9}))], false, "default")
            .await
            .unwrap();
        let a = db.get("m", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("z"), Some(&serde_json::json!(3)));
        assert_eq!(a.data.get("w"), Some(&serde_json::json!(9)));

        // Transaction unknown types map by existence (merge when present).
        run_ops(&db, &policy, None, vec![batch_op("frobnicate", "m", "a", serde_json::json!({"u": 7}))], true, "default")
            .await
            .unwrap();
        let a = db.get("m", "a").await.unwrap().unwrap();
        assert_eq!(a.data.get("u"), Some(&serde_json::json!(7)));
        assert_eq!(a.data.get("w"), Some(&serde_json::json!(9)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Engine admin endpoints (#100): admin-gated handlers called
    /// directly (gate is `is_admin` in-handler, like __backend).
    #[tokio::test]
    async fn engine_admin_endpoints_gate_and_ops() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_engadm_http_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = || Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let peer = || Some(AuthContext { uid: "local:peer".into(), extra: Default::default() });
        let q: HashMap<String, String> = HashMap::new();
        // Non-admin rejected everywhere.
        let res = admin_engine_stats(State(st.clone()), Extension(peer()), Query(q.clone())).await;
        assert_eq!(res.into_response().status(), StatusCode::FORBIDDEN);
        let res = admin_collection_drop(
            State(st.clone()), Extension(peer()), Query(q.clone()),
            Json(serde_json::json!({ "collection": "t" })),
        ).await;
        assert_eq!(res.into_response().status(), StatusCode::FORBIDDEN);
        // Seed + admin happy paths.
        raw.set("t", "a", Doc { id: "a".into(), data: [("n".to_string(), serde_json::json!(1))].into_iter().collect() }, false).await.unwrap();
        let res = admin_engine_stats(State(st.clone()), Extension(admin()), Query(q.clone())).await;
        assert_eq!(res.into_response().status(), StatusCode::OK);
        let res = admin_indexes_ready(State(st.clone()), Extension(admin()), Query(q.clone())).await;
        assert_eq!(res.into_response().status(), StatusCode::OK);
        let mut qc = q.clone();
        qc.insert("collection".into(), "t".into());
        let res = admin_collection_stats(State(st.clone()), Extension(admin()), Query(qc.clone())).await;
        assert_eq!(res.into_response().status(), StatusCode::OK);
        // Drop via handler empties the collection.
        let res = admin_collection_drop(
            State(st.clone()), Extension(admin()), Query(q.clone()),
            Json(serde_json::json!({ "collection": "t" })),
        ).await;
        assert_eq!(res.into_response().status(), StatusCode::OK);
        assert_eq!(raw.list("t", &QueryOptions::default()).await.unwrap().len(), 0);
        // Backup lands on disk (dest outside the data dir — see adapter).
        let dest = dir.parent().unwrap().join(format!("hakobackend_engadm_http_backup_{}", std::process::id())).to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&dest);
        let res = admin_backup(
            State(st.clone()), Extension(admin()), Query(q.clone()),
            Json(serde_json::json!({ "dest": dest })),
        ).await;
        assert_eq!(res.into_response().status(), StatusCode::OK);
        assert!(std::path::Path::new(&dest).exists());
        let _ = std::fs::remove_dir_all(&dest);
        // Missing collection param = 400 even for admin.
        let res = admin_collection_stats(State(st.clone()), Extension(admin()), Query(q.clone())).await;
        assert_eq!(res.into_response().status(), StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cluster admin endpoints (#37): admin-gated; on a non-cluster
    /// driver the trait default answers 501 (never a silent no-op).
    #[tokio::test]
    async fn cluster_admin_endpoints_gate() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_cladm_http_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = || Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let peer = || Some(AuthContext { uid: "local:peer".into(), extra: Default::default() });
        let q: HashMap<String, String> = HashMap::new();
        // Non-admin rejected everywhere.
        for res in [
            admin_cluster_info(State(st.clone()), Extension(peer()), Query(q.clone())).await.into_response().status(),
            admin_cluster_health(State(st.clone()), Extension(peer()), Query(q.clone())).await.into_response().status(),
            admin_cluster_promote(State(st.clone()), Extension(peer()), Query(q.clone()), Json(ClusterPromoteBody { index: 1 })).await.into_response().status(),
        ] {
            assert_eq!(res, StatusCode::FORBIDDEN);
        }
        // Admin on a non-cluster driver: loud 501, not a silent no-op.
        assert_eq!(admin_cluster_info(State(st.clone()), Extension(admin()), Query(q.clone())).await.into_response().status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(admin_cluster_health(State(st.clone()), Extension(admin()), Query(q.clone())).await.into_response().status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(admin_cluster_promote(State(st.clone()), Extension(admin()), Query(q.clone()), Json(ClusterPromoteBody { index: 1 })).await.into_response().status(), StatusCode::NOT_IMPLEMENTED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Audit read surface (#159): admin gate, ring window newest-first,
    /// actor filter, limit validation.
    #[tokio::test]
    async fn audit_read_endpoint_gate_and_filters() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_audit159_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = || Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let peer = || Some(AuthContext { uid: "local:peer".into(), extra: Default::default() });
        audit::set_enabled(true);
        audit::set_level(2);
        audit::login_ok("audit159probe", "127.0.0.1");
        let res = admin_audit_read(State(st.clone()), Extension(peer()), Query(HashMap::new())).await;
        assert_eq!(res.into_response().status(), StatusCode::FORBIDDEN);
        let mut q: HashMap<String, String> = HashMap::new();
        q.insert("actor".into(), "audit159probe".into());
        let res = admin_audit_read(State(st.clone()), Extension(admin()), Query(q)).await.into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let arr = v.as_array().expect("bare array");
        assert!(arr.iter().any(|e| e["login"] == "audit159probe" && e["ev"] == "auth.login.ok"), "seeded entry listed: {v}");
        let mut q: HashMap<String, String> = HashMap::new();
        q.insert("ev".into(), "no.such.event".into());
        let res = admin_audit_read(State(st.clone()), Extension(admin()), Query(q)).await.into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap().as_array().unwrap().len(), 0);
        let mut q: HashMap<String, String> = HashMap::new();
        q.insert("limit".into(), "abc".into());
        let res = admin_audit_read(State(st.clone()), Extension(admin()), Query(q)).await;
        assert_eq!(res.into_response().status(), StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL endpoint (#203): classify-gated execution on the hako driver.
    #[tokio::test]
    async fn hql_handler_gates_and_executes() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlgw_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[collections.secret]\nread = \"deny\"\nwrite = \"deny\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let anon = || None;
        let q: HashMap<String, String> = HashMap::new();
        let call = |script: &'static str| {
            let st2 = st.clone();
            let q2 = q.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(anon()),
                    axum::http::HeaderMap::new(),
                    Query(q2),
                    Json(HqlBody { script: script.to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        // INSERT + SELECT on a public collection work anonymously.
        let res = call("INSERT INTO users ID 'u1' VALUES {name: 'Alice', age: 30}").await;
        assert_eq!(res.status(), StatusCode::OK);
        let res = call("SELECT name FROM users WHERE age >= 18").await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Alice"));
        // Denied collection: read and write both 403 before execution.
        assert_eq!(call("SELECT * FROM secret").await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call("INSERT INTO secret ID 's1' VALUES {v: 1}").await.status(), StatusCode::FORBIDDEN);
        // Parse errors are 400.
        assert_eq!(call("SELECT FROM WHERE").await.status(), StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 0.26.11 (#260): DDL/SHOW are admin-only at the gateway (the engine
    /// has no ACL), and EXPLAIN gates its inner read exactly as execution
    /// would — no read-oracle escape through a plan report.
    #[tokio::test]
    async fn hql_handler_ddl_admin_and_explain_gate() {
        use axum::response::IntoResponse as _;
        use hakobackend_core::AuthContext;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlddlgw_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[collections.secret]\nread = \"deny\"\nwrite = \"deny\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let mut st = finish_state(
            raw.clone(),
            HashMap::from([("default".to_string(), raw.clone())]),
            Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned()))),
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds")),
            dir.clone(),
        )
        .await;
        st.admin_uids = Arc::new(vec!["local:boss".to_string()]);
        let call = |script: &'static str, admin: bool| {
            let st2 = st.clone();
            async move {
                let auth = admin.then(|| AuthContext { uid: "local:boss".into(), ..Default::default() });
                hql_handler(
                    State(st2),
                    Extension(auth),
                    axum::http::HeaderMap::new(),
                    Query(HashMap::new()),
                    Json(HqlBody { script: script.to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        for script in ["SHOW SCHEMA users", "SHOW INDEXES users", "SET SCHEMA users FIELDS {name: string}", "CREATE INDEX users.email", "DROP INDEX users.email"] {
            assert_eq!(call(script, false).await.status(), StatusCode::FORBIDDEN, "{script}");
            assert_eq!(call(script, true).await.status(), StatusCode::OK, "{script}");
        }
        // An EXPLAIN of a denied read is still denied; of an allowed read, OK.
        assert_eq!(call("EXPLAIN SELECT * FROM secret", true).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(call("EXPLAIN SELECT * FROM users", false).await.status(), StatusCode::OK);
        // DDL also refuses in read-only maintenance mode, even for admin.
        let mut ro = st.clone();
        ro.read_only.store(true, std::sync::atomic::Ordering::Relaxed);
        let denied = hql_handler(
            State(ro),
            Extension(Some(AuthContext { uid: "local:boss".into(), ..Default::default() })),
            axum::http::HeaderMap::new(),
            Query(HashMap::new()),
            Json(HqlBody { script: "CREATE INDEX users.email".to_string(), params: None }),
        )
        .await
        .into_response();
        assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL parity gates (#208): read-only 503s mutations (reads pass),
    /// REST name charset applies to collections and ids, claim-strip
    /// slots refuse HQL writes (REST owns stripped writes).
    #[tokio::test]
    async fn hql_handler_parity_gates() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlpar_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[collections.profiles]\ncreate = \"claim:role=editor !role\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let editor = || {
            Some(AuthContext {
                uid: "local:ed".into(),
                extra: [("role".to_string(), serde_json::json!("editor"))]
                    .into_iter()
                    .collect(),
            })
        };
        let call = |auth: Option<AuthContext>, script: &'static str, params: Option<serde_json::Value>| {
            let st2 = st.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(auth),
                    axum::http::HeaderMap::new(),
                    Query(std::collections::HashMap::<String, String>::new()),
                    Json(HqlBody { script: script.to_string(), params }),
                )
                .await
                .into_response()
            }
        };
        // Control: plain public insert works.
        assert_eq!(
            call(None, "INSERT INTO users ID 'u1' VALUES {name: 'Alice'}", None).await.status(),
            StatusCode::OK
        );
        // Read-only mode: mutations 503 (REST parity), reads still pass.
        st.read_only.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            call(None, "INSERT INTO users ID 'u2' VALUES {name: 'Bob'}", None).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            call(None, "UPDATE users SET name = 'Bob'", None).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(call(None, "SELECT * FROM users", None).await.status(), StatusCode::OK);
        st.read_only.store(false, std::sync::atomic::Ordering::Relaxed);
        // Name charset: quoted dotted collection and slash ids are 400.
        assert_eq!(
            call(None, "INSERT INTO \"a.b\" ID 'd1' VALUES {v: 1}", None).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(None, "INSERT INTO users ID $id VALUES {v: 1}", Some(serde_json::json!({"id": "a/b"}))).await.status(),
            StatusCode::BAD_REQUEST
        );
        // Claim-strip slot: even a matching editor is refused (REST
        // strips `role`; HQL cannot), and nothing is written.
        assert_eq!(
            call(editor(), "INSERT INTO profiles ID 'p1' VALUES {role: 'superuser'}", None).await.status(),
            StatusCode::FORBIDDEN
        );
        let res = call(None, "SELECT * FROM profiles", None).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("superuser"));
        // The refusal is slot-scoped: the same caller writes elsewhere.
        assert_eq!(
            call(editor(), "INSERT INTO users ID 'e1' VALUES {name: 'Ed'}", None).await.status(),
            StatusCode::OK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL 0.26.4 surface (#231): a JOIN reads TWO collections (both
    /// take the List gate — a denied side refuses the whole join), an
    /// UPSERT takes the create+update write gates (a create-only slot
    /// refuses it), and read-only mode refuses the new mutation.
    #[tokio::test]
    async fn hql_handler_join_and_upsert_gates() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlnew_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n\
             [collections.secret]\nread = \"deny\"\nwrite = \"deny\"\n\n\
             [collections.partial]\ncreate = \"public\"\nupdate = \"deny\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let call = |script: &'static str| {
            let st2 = st.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(None),
                    axum::http::HeaderMap::new(),
                    Query(std::collections::HashMap::<String, String>::new()),
                    Json(HqlBody { script: script.to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        // Fixtures: a user pointing at an order, and the order itself.
        assert_eq!(
            call("INSERT INTO users ID 'u1' VALUES {name: 'Alice', orderId: 'o1'}").await.status(),
            StatusCode::OK
        );
        assert_eq!(
            call("INSERT INTO orders ID 'o1' VALUES {total: 42}").await.status(),
            StatusCode::OK
        );
        // The join works: both sides are readable, and the joined row
        // carries the inner side's fields in the reserved namespace.
        let res = call("JOIN users orders ON orderId = _id").await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("Alice"), "the outer side is in the row: {text}");
        assert!(text.contains("_inner_total"), "the inner side is in the row: {text}");
        // A denied side refuses the WHOLE join (both sides are gated).
        assert_eq!(
            call("JOIN users secret ON orderId = _id").await.status(),
            StatusCode::FORBIDDEN
        );
        // The upsert writes: allowed when both write slots allow it.
        let res = call("UPSERT INTO users ID 'u2' CONFLICT email VALUES {email: 'a@b', name: 'Bob'}").await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("inserted"));
        // An upsert into a create-only slot refuses (the conflict branch
        // would update a document the caller may not update).
        assert_eq!(
            call("UPSERT INTO partial ID 'p1' CONFLICT email VALUES {email: 'c@d', name: 'Cal'}").await.status(),
            StatusCode::FORBIDDEN
        );
        // A denied collection refuses the upsert outright.
        assert_eq!(
            call("UPSERT INTO secret ID 's1' CONFLICT email VALUES {email: 'e@f', name: 'Eve'}").await.status(),
            StatusCode::FORBIDDEN
        );
        // Read-only mode: the new mutation is 503 (REST parity), the
        // join (a read) still runs.
        st.read_only.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            call("UPSERT INTO users ID 'u3' CONFLICT email VALUES {email: 'g@h', name: 'Gil'}").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(call("JOIN users orders ON orderId = _id").await.status(), StatusCode::OK);
        st.read_only.store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL two-layer close (#211): policy execute="deny" refuses every
    /// caller (403, reads and writes); the server kill-switch wins over
    /// policy (404, indistinguishable from an absent route).
    #[tokio::test]
    async fn hql_handler_kill_switch_and_policy_deny() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlkill_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"deny\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let call = |script: String| {
            let st2 = st.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(None),
                    axum::http::HeaderMap::new(),
                    Query(std::collections::HashMap::<String, String>::new()),
                    Json(HqlBody { script, params: None }),
                )
                .await
                .into_response()
            }
        };
        // Policy deny: reads and writes refused before classify.
        assert_eq!(
            call("SELECT * FROM users".to_string()).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call("INSERT INTO users ID 'u1' VALUES {name: 'A'}".to_string()).await.status(),
            StatusCode::FORBIDDEN
        );
        // Kill-switch wins over policy.
        st.hql_enabled.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            call("SELECT * FROM users".to_string()).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call("INSERT INTO users ID 'u1' VALUES {name: 'A'}".to_string()).await.status(),
            StatusCode::NOT_FOUND
        );
        // A closed endpoint stays indistinguishable from an unmounted
        // route: even an oversized script answers 404, not 400.
        let big = "x".repeat(65_537);
        assert_eq!(call(big).await.status(), StatusCode::NOT_FOUND);
        // Re-enabled: the size guard applies again (400), then policy deny.
        st.hql_enabled.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(call("x".repeat(65_537)).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            call("SELECT * FROM users".to_string()).await.status(),
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HQL execute rule per caller (#211): claim matching decides;
    /// scoped service keys never execute, unscoped keys fall through.
    #[tokio::test]
    async fn hql_handler_hql_claim_and_svc() {
        use axum::response::IntoResponse as _;
        // State 1: execute = claim:role=editor.
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlclaim_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"claim:role=editor\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let editor = || {
            Some(AuthContext {
                uid: "local:ed".into(),
                extra: [("role".to_string(), serde_json::json!("editor"))]
                    .into_iter()
                    .collect(),
            })
        };
        let plain = || {
            Some(AuthContext {
                uid: "local:vw".into(),
                extra: Default::default(),
            })
        };
        let call = |auth: Option<AuthContext>, script: &'static str| {
            let st2 = st.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(auth),
                    axum::http::HeaderMap::new(),
                    Query(std::collections::HashMap::<String, String>::new()),
                    Json(HqlBody { script: script.to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        assert_eq!(
            call(editor(), "INSERT INTO users ID 'e1' VALUES {name: 'Ed'}").await.status(),
            StatusCode::OK
        );
        assert_eq!(call(editor(), "SELECT * FROM users").await.status(), StatusCode::OK);
        assert_eq!(
            call(None, "INSERT INTO users ID 'a1' VALUES {name: 'An'}").await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(plain(), "INSERT INTO users ID 'v1' VALUES {name: 'Vw'}").await.status(),
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&dir);
        // State 2: execute = "auth" — service-key behavior.
        let dir = std::env::temp_dir().join(format!("hakobackend_hqlsvc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(
            &pol,
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n\n[hql]\nexecute = \"auth\"\n",
        )
        .unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("h.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let scoped_svc = || {
            Some(AuthContext {
                uid: "svc:key1".into(),
                extra: [(hakobackend_core::SVC_SCOPE.to_string(), serde_json::json!(["users:write"]))]
                    .into_iter()
                    .collect(),
            })
        };
        let unscoped_svc = || {
            Some(AuthContext {
                uid: "svc:key1".into(),
                extra: Default::default(),
            })
        };
        let call = |auth: Option<AuthContext>, script: &'static str| {
            let st2 = st.clone();
            async move {
                hql_handler(
                    State(st2),
                    Extension(auth),
                    axum::http::HeaderMap::new(),
                    Query(std::collections::HashMap::<String, String>::new()),
                    Json(HqlBody { script: script.to_string(), params: None }),
                )
                .await
                .into_response()
            }
        };
        assert_eq!(
            call(None, "INSERT INTO users ID 'a1' VALUES {name: 'An'}").await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(scoped_svc(), "INSERT INTO users ID 's1' VALUES {name: 'Sc'}").await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(unscoped_svc(), "INSERT INTO users ID 's2' VALUES {name: 'Un'}").await.status(),
            StatusCode::OK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reload keeps unflushed writes (#212) and keeps the writer (#235).
    ///
    /// The reload used to open a second writer on the same data dir, so the
    /// live engine had to be flushed first — without the flush, the docs
    /// written just before the reload were discarded with the old instance.
    /// The reload does not reopen the engine any more (#235: the outgoing
    /// instance's late `Drop` rewrote the WAL from its stale state and lost
    /// every write that came after the reload), so the flush is now a
    /// durability step, not a handover step — and the write survives.
    #[tokio::test]
    async fn reload_preserves_unflushed_writes() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_reload212_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hako_path = dir.join("h.ub");
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(hako_path.to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        // The reload resolves the config from the CLI args — point them at
        // this test's data dir so the reload reads the same sources.
        let cfg = dir.join("hakobackend.toml");
        std::fs::write(
            &cfg,
            format!(
                "driver = \"hako\"\ndata = \"{}\"\nrules = \"{}\"\n",
                hako_path.to_string_lossy(),
                pol.to_string_lossy()
            ),
        )
        .unwrap();
        let mut cli = (*st.cli).clone();
        cli.config = Some(cfg.to_string_lossy().into_owned());
        st.cli = Arc::new(cli);
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        // A write and a config section, both unpersisted at this point.
        raw.insert(
            "keep",
            Doc { id: "k1".into(), data: [("v".to_string(), serde_json::json!("payload"))].into_iter().collect() },
        )
        .await
        .unwrap();
        raw.set(
            dbconf::COLL,
            "policy",
            Doc {
                id: "policy".into(),
                data: [("toml".to_string(), serde_json::json!("[defaults]\nread = \"public\"\n"))]
                    .into_iter()
                    .collect(),
            },
            false,
        )
        .await
        .unwrap();
        // Reload: flushes the live engine, adopts the world, keeps the writer.
        let res = reload(State(st.clone()), Extension(admin), axum::http::HeaderMap::new())
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::OK);
        // The doc must still be there (it was 404 before the flush fix).
        let db = st.hot().await.db.clone();
        assert!(
            db.get("keep", "k1").await.unwrap().is_some(),
            "reload dropped an unflushed document"
        );
        // The `__backend` section must survive too (DB-owned policy route).
        let sec = db.get(dbconf::COLL, "policy").await.unwrap();
        assert!(sec.is_some(), "reload dropped the __backend section");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The flush spy: a driver that only remembers whether it was flushed
    /// (and whether the flush fails). The flush is the durability boundary
    /// the shutdown path owns (#234), so the boundary's rules need a driver
    /// whose flush outcome is observable.
    struct FlushSpy {
        flushed: std::sync::atomic::AtomicUsize,
        fail: bool,
    }

    impl FlushSpy {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                flushed: std::sync::atomic::AtomicUsize::new(0),
                fail,
            })
        }
        fn flushes(&self) -> usize {
            self.flushed.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl Database for FlushSpy {
        fn capabilities(&self) -> hakobackend_core::Capabilities {
            hakobackend_core::Capabilities {
                driver: "spy",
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
        async fn ensure_collection(&self, _path: &str) -> Result<(), hakobackend_core::AppError> {
            Ok(())
        }
        async fn list_collections(&self) -> Result<Vec<String>, hakobackend_core::AppError> {
            Ok(Vec::new())
        }
        async fn get(
            &self,
            _collection: &str,
            _id: &str,
        ) -> Result<Option<Doc>, hakobackend_core::AppError> {
            Ok(None)
        }
        async fn list(
            &self,
            _collection: &str,
            _q: &hakobackend_core::QueryOptions,
        ) -> Result<Vec<Doc>, hakobackend_core::AppError> {
            Ok(Vec::new())
        }
        async fn insert(&self, _collection: &str, _doc: Doc) -> Result<Doc, hakobackend_core::AppError> {
            Err(hakobackend_core::AppError::Unsupported("spy".into()))
        }
        async fn set(
            &self,
            _collection: &str,
            _id: &str,
            _doc: Doc,
            _merge: bool,
        ) -> Result<Doc, hakobackend_core::AppError> {
            Err(hakobackend_core::AppError::Unsupported("spy".into()))
        }
        async fn delete(
            &self,
            _collection: &str,
            _id: &str,
        ) -> Result<Option<Doc>, hakobackend_core::AppError> {
            Ok(None)
        }
        async fn count(
            &self,
            _collection: &str,
            _q: &hakobackend_core::QueryOptions,
        ) -> Result<u64, hakobackend_core::AppError> {
            Ok(0)
        }
        async fn subscribe(
            &self,
            _collection: &str,
        ) -> Result<tokio::sync::broadcast::Receiver<Change>, hakobackend_core::AppError> {
            let (_tx, rx) = tokio::sync::broadcast::channel(1);
            Ok(rx)
        }
        async fn create_index(
            &self,
            _collection: &str,
            _spec: &hakobackend_core::IndexSpec,
        ) -> Result<hakobackend_core::IndexInfo, hakobackend_core::AppError> {
            Err(hakobackend_core::AppError::Unsupported("spy".into()))
        }
        async fn list_indexes(
            &self,
            _collection: &str,
        ) -> Result<Vec<hakobackend_core::IndexInfo>, hakobackend_core::AppError> {
            Ok(Vec::new())
        }
        async fn drop_index(
            &self,
            _collection: &str,
            _name: &str,
        ) -> Result<(), hakobackend_core::AppError> {
            Err(hakobackend_core::AppError::Unsupported("spy".into()))
        }
        async fn engine_flush(&self) -> Result<(), hakobackend_core::AppError> {
            self.flushed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                Err(hakobackend_core::AppError::Internal("the spy refuses".into()))
            } else {
                Ok(())
            }
        }
    }

    /// The exit boundary flushes every open database (#234): the engine's
    /// write-behind buffer never reaches the WAL on its own, and the
    /// engine's `Drop` does not persist it — without this flush a write is
    /// lost on every graceful restart.
    #[tokio::test]
    async fn shutdown_flushes_every_open_database() {
        let a = FlushSpy::new(false);
        let b = FlushSpy::new(false);
        let dbs: HashMap<String, Arc<dyn Database>> = HashMap::from([
            ("default".to_string(), a.clone() as Arc<dyn Database>),
            ("app1".to_string(), b.clone() as Arc<dyn Database>),
        ]);
        flush_databases(&dbs).await;
        assert_eq!(a.flushes(), 1, "the default database was not flushed");
        assert_eq!(b.flushes(), 1, "the named database was not flushed");
    }

    /// A failing flush must not take the other databases down with it, and
    /// it must not hang the exit (#234): the shutdown continues, and the
    /// failure is reported (the operator has to know the last writes may
    /// be lost).
    #[tokio::test]
    async fn shutdown_flush_survives_a_failing_database() {
        let bad = FlushSpy::new(true);
        let good = FlushSpy::new(false);
        let dbs: HashMap<String, Arc<dyn Database>> = HashMap::from([
            ("default".to_string(), bad.clone() as Arc<dyn Database>),
            ("app1".to_string(), good.clone() as Arc<dyn Database>),
        ]);
        flush_databases(&dbs).await;
        assert_eq!(bad.flushes(), 1, "the failing database was not attempted");
        assert_eq!(good.flushes(), 1, "the healthy database was skipped");
    }

    /// A driver without a write-behind buffer is a no-op (#234): the
    /// trait's default `engine_flush` answers `Unsupported` (the SQL
    /// drivers commit per statement). Reporting that as a failure would
    /// put "the last writes may be lost" noise on every SQL deployment's
    /// shutdown — the acceptance rule is no error, no warning noise.
    #[test]
    fn a_driver_without_flush_support_is_a_no_op() {
        assert_eq!(classify_flush(Ok(())), FlushOutcome::Flushed);
        assert_eq!(
            classify_flush(Err(hakobackend_core::AppError::Unsupported(
                "engine flush".into()
            ))),
            FlushOutcome::NotSupported
        );
        assert!(matches!(
            classify_flush(Err(hakobackend_core::AppError::Internal("boom".into()))),
            FlushOutcome::Failed(_)
        ));
    }

    /// A reload must NOT swap the engine's writer (#235): the second
    /// instance on the same data dir is a second writer, and its late
    /// `Drop` rewrites the WAL from its stale state — every write that
    /// came after the reload was lost.
    #[tokio::test]
    async fn the_reload_keeps_the_engine_instance() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_keepengine_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hako_path = dir.join("h.ub");
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(hako_path.to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let cfg = dir.join("hakobackend.toml");
        std::fs::write(
            &cfg,
            format!(
                "driver = \"hako\"\ndata = \"{}\"\nrules = \"{}\"\n",
                hako_path.to_string_lossy(),
                pol.to_string_lossy()
            ),
        )
        .unwrap();
        let mut cli = (*st.cli).clone();
        cli.config = Some(cfg.to_string_lossy().into_owned());
        st.cli = Arc::new(cli);
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        // The handle before the reload.
        let before = st.dbs.read().await.clone();
        let res = reload(State(st.clone()), Extension(admin), axum::http::HeaderMap::new())
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let after = st.dbs.read().await.clone();
        // The SAME instance: the writer was not swapped.
        let before_default = before.get("default").expect("the default database");
        let after_default = after.get("default").expect("the default database");
        assert!(
            Arc::ptr_eq(before_default, after_default),
            "the reload replaced the engine instance — the writer was swapped (#235)"
        );
        // The default handle in `s.db` is the same one, too.
        let hot = st.hot().await;
        assert!(
            Arc::ptr_eq(before_default, &hot.db),
            "the reload replaced the default handle"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An engine-level configuration change needs a restart (#235): the
    /// reload does not reopen the engine, so it must SAY so — the key
    /// lands in `requires_restart`, never in `applied`.
    #[tokio::test]
    async fn an_engine_config_change_requires_a_restart() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_enginekey_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hako_path = dir.join("h.ub");
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let raw: Arc<dyn Database> =
            Arc::new(HakoDb::open(hako_path.to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> =
            HashMap::from([("default".to_string(), raw.clone())]);
        let mut st = finish_state(raw.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        // The running state was built from THIS config ...
        let cfg = dir.join("hakobackend.toml");
        std::fs::write(
            &cfg,
            format!(
                "driver = \"hako\"\ndata = \"{}\"\nrules = \"{}\"\n",
                hako_path.to_string_lossy(),
                pol.to_string_lossy()
            ),
        )
        .unwrap();
        let mut cli = (*st.cli).clone();
        cli.config = Some(cfg.to_string_lossy().into_owned());
        st.cli = Arc::new(cli);
        *st.last_config.lock().unwrap() =
            crate::config::config_snapshot(&crate::config::resolve(&st.cli));
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        // ... and the config on disk now points at a DIFFERENT data dir.
        let other = dir.join("other.ub");
        std::fs::write(
            &cfg,
            format!(
                "driver = \"hako\"\ndata = \"{}\"\nrules = \"{}\"\n",
                other.to_string_lossy(),
                pol.to_string_lossy()
            ),
        )
        .unwrap();
        let admin = Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let res = reload(State(st.clone()), Extension(admin), axum::http::HeaderMap::new())
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let applied = v["applied"].as_array().cloned().unwrap_or_default();
        let restart = v["requires_restart"].as_array().cloned().unwrap_or_default();
        assert!(
            !applied.iter().any(|k| k == "data"),
            "the reload claimed to apply the data dir: {applied:?}"
        );
        assert!(
            restart.iter().any(|k| k == "data"),
            "the data dir change was not reported as requiring a restart: {restart:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// __backend admin endpoints (issue #68): gate, validate, store, remove.
    /// Handlers called directly (the auth middleware only threads the
    /// Extension; the gate itself is `is_admin` in the handler).
    #[tokio::test]
    async fn backend_cfg_endpoints_gate_validate_store_delete() {
        let (mut st, db) = rbw_state("[defaults]\nread = \"deny\"\nwrite = \"deny\"\n", "backendcfg").await;
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = || Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let peer = || Some(AuthContext { uid: "local:peer".into(), extra: Default::default() });
        let hdr = HeaderMap::new();
        let pol_toml = "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n";

        // Non-admin rejected before anything touches the db.
        let res = admin_backend_put(
            State(st.clone()), Extension(peer()), hdr.clone(), axum::extract::Path("policy".into()),
            Query(HashMap::new()),
            Json(serde_json::json!({ "toml": pol_toml })),
        ).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        // Unknown section = 400 even for the admin.
        let res = admin_backend_put(
            State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("users".into()),
            Query(HashMap::new()),
            Json(serde_json::json!({ "toml": pol_toml })),
        ).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // Bad policy TOML → 400, nothing stored.
        let res = admin_backend_put(
            State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("policy".into()),
            Query(HashMap::new()),
            Json(serde_json::json!({ "toml": "nonsense =[" })),
        ).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(matches!(db.get(dbconf::COLL, "policy").await, Ok(None) | Err(_)));
        // Empty service keys → 400 (would silently disable the file keys).
        let res = admin_backend_put(
            State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("service".into()),
            Query(HashMap::new()),
            Json(serde_json::json!({ "keys": [] })),
        ).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Valid policy stored (id stripped from the doc data).
        let res = admin_backend_put(
            State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("policy".into()),
            Query(HashMap::new()),
            Json(serde_json::json!({ "id": "policy", "toml": pol_toml })),
        ).await;
        assert_eq!(res.status(), StatusCode::OK);
        let doc = db.get(dbconf::COLL, "policy").await.unwrap().unwrap();
        assert!(doc.data.get("toml").unwrap().is_string());

        // Round-trip read, then removal (rollback path), then 404s.
        let res = admin_backend_get(State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("policy".into()), Query(HashMap::new())).await;
        assert_eq!(res.status(), StatusCode::OK);
        let res = admin_backend_delete(State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("policy".into()), Query(HashMap::new())).await;
        assert_eq!(res.status(), StatusCode::OK);
        let res = admin_backend_delete(State(st.clone()), Extension(admin()), hdr.clone(), axum::extract::Path("policy".into()), Query(HashMap::new())).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let res = admin_backend_get(State(st.clone()), Extension(admin()), hdr, axum::extract::Path("policy".into()), Query(HashMap::new())).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Adopt: a DB-owned policy replaces the cache; the file watch
        // follows the ACTIVE sources (a doc-owned scope has no file).
        let hot = PolicyHot::from_policy(PolicyFile::load_str("[defaults]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap());
        let doc_policy = PolicyFile::load_str("[collections.posts]\nread = \"auth\"\n").unwrap();
        hot.adopt(
            PolicySources {
                global: Some(GlobalSource::Doc(doc_policy.clone())),
                per_db: Vec::new(),
            },
            doc_policy,
        )
        .await;
        assert!(hot.get().await.collections.contains_key("posts"));
        // The section removed: the file takes over again (the watch is
        // restored); no source at all = dev-open with a loud WARN.
        let dir = std::env::temp_dir().join(format!("hakobackend_bcfg_rs_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("p.toml");
        std::fs::write(&pol, "[collections.anchors]\nread = \"auth\"\n").unwrap();
        let file_sources = PolicySources {
            global: Some(GlobalSource::File(pol.to_string_lossy().into_owned())),
            per_db: Vec::new(),
        };
        let merged = PolicyHot::merge_sources(&file_sources).unwrap();
        hot.adopt(file_sources, merged).await;
        assert!(hot.get().await.collections.contains_key("anchors"));
        hot.adopt(PolicySources::default(), PolicyFile::default()).await;
        assert!(hot.get().await.allow(None, "anything", Method::Get, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The configuration lattice (#229 slice 2): the global scope's doc
    /// wins over the file, the per-db scopes merge into the same table
    /// (the more specific scope first), and a collision refuses the load.
    #[test]
    fn config_lattice_merges_scopes() {
        let gkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pkey = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let decl = |pattern: &str, db: Option<&str>| crate::config::AliasDecl {
            pattern: pattern.into(),
            target_path: "/api/collections/x".into(),
            target_query: String::new(),
            db: db.map(|s| s.to_string()),
        };
        let file_aliases = vec![alias::compile("/api/alias/file/:id", "/api/collections/x", "", None).unwrap()];
        let file_keys = vec![gkey.to_string()];
        let empty = dbconf::DbConfig::default();

        // 1. No doc: the file's values stay in charge.
        let out = build_config_sections(&empty, &file_aliases, &file_keys, &[], &[]).unwrap();
        assert_eq!(out.aliases.len(), 1);
        assert_eq!(out.aliases[0].pattern, "/api/alias/file/:id");
        assert_eq!(out.service_keys, file_keys);
        assert!(out.per_db_service.is_empty());

        // 2. The doc wins over the file (the global scope).
        let global = dbconf::DbConfig {
            aliases: vec![decl("/api/alias/doc/:id", None)],
            service_keys: vec![gkey.to_string()],
            ..Default::default()
        };
        let out = build_config_sections(&global, &file_aliases, &file_keys, &[], &[]).unwrap();
        assert_eq!(out.aliases.len(), 1);
        assert_eq!(out.aliases[0].pattern, "/api/alias/doc/:id");

        // 3. The per-db scope merges: its alias is pinned to its own db
        //    and comes FIRST (the more specific scope wins the match).
        let per_db = vec![(
            "app1".to_string(),
            dbconf::PerDbSections {
                aliases: Some(vec![decl("/api/alias/x/:id", None)]),
                service: Some(dbconf::ServiceSection {
                    keys: Some(vec![pkey.to_string()]),
                    allow: Some(vec!["app1.users:read".into()]),
                }),
            },
        )];
        let out = build_config_sections(&global, &file_aliases, &file_keys, &[], &per_db).unwrap();
        assert_eq!(out.aliases.len(), 2);
        assert_eq!(out.aliases[0].db.as_deref(), Some("app1"));
        assert_eq!(out.aliases[0].pattern, "/api/alias/x/:id");
        assert_eq!(out.aliases[1].db.as_deref(), None, "the global scope stays db-less");
        assert_eq!(out.per_db_service.len(), 1);
        assert_eq!(out.per_db_service[0].0, "app1");
        assert_eq!(out.per_db_service[0].1.scopes, vec!["app1.users:read".to_string()]);

        // 4. A duplicate pattern in one scope refuses the load.
        let dup = vec![(
            "app1".to_string(),
            dbconf::PerDbSections {
                aliases: Some(vec![
                    decl("/api/alias/d/:id", None),
                    decl("/api/alias/d/:id", None),
                ]),
                ..Default::default()
            },
        )];
        let err = build_config_sections(&empty, &file_aliases, &file_keys, &[], &dup).unwrap_err();
        assert!(err.contains("duplicate"), "{err}");

        // 5. A key in two scopes refuses the load (one secret, two scope
        //    bindings — the scope it carries would be ambiguous).
        let collide = vec![(
            "app1".to_string(),
            dbconf::PerDbSections {
                service: Some(dbconf::ServiceSection {
                    keys: Some(vec![gkey.to_string()]),
                    allow: Some(vec!["app1.users:read".into()]),
                }),
                ..Default::default()
            },
        )];
        let err =
            build_config_sections(&global, &file_aliases, &file_keys, &[], &collide).unwrap_err();
        assert!(err.contains("collision"), "{err}");

        // 6. A per-db alias pinning another db refuses the load.
        let wrong = vec![(
            "app1".to_string(),
            dbconf::PerDbSections {
                aliases: Some(vec![decl("/api/alias/x/:id", Some("app2"))]),
                ..Default::default()
            },
        )];
        let err = build_config_sections(&empty, &file_aliases, &file_keys, &[], &wrong).unwrap_err();
        assert!(err.contains("app2"), "{err}");
    }

    /// A per-database service key is bounded to its database (#229 slice
    /// 2): it authenticates only for that database's requests, it mints a
    /// db-scoped uid (never an admin credential), and its scope binds the
    /// db-pinned namespace only.
    #[test]
    fn per_db_service_key_is_bounded_to_its_database() {
        let gkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pkey = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let svc = ServiceAuth::build_with_db(
            &[gkey.to_string()],
            &["users:read".to_string()],
            &[(
                "app1".to_string(),
                ServiceSet {
                    hashes: vec![hash_key(pkey)],
                    scopes: vec!["app1.users:read".to_string()],
                },
            )],
        );
        let admins = vec!["svc:loopback".to_string()];

        // The global key: the plain svc uid (admin-capable, unchanged).
        let c = svc_context_for(&svc, gkey, "app1").unwrap();
        assert_eq!(c.uid, "svc:loopback");
        assert!(is_admin(Some(&c), &admins));

        // The per-db key on its own db: the db-scoped uid, never admin.
        let c = svc_context_for(&svc, pkey, "app1").unwrap();
        assert_eq!(c.uid, "svc:loopback@app1");
        assert!(!is_admin(Some(&c), &admins));
        // The operator may still name it explicitly (an explicit choice).
        assert!(is_admin(Some(&c), &["svc:loopback@app1".to_string()]));

        // The per-db key on another db: the set is not consulted at all.
        assert!(svc_context_for(&svc, pkey, "app2").is_none());
        assert!(svc_context_for(&svc, pkey, "default").is_none());

        // The scope bound: only the pinned namespace passes.
        let policy = PolicyFile::load_str("[defaults]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap();
        assert!(policy.allow(Some(&c), "app1.users", Method::List, None));
        assert!(!policy.allow(Some(&c), "app2.users", Method::List, None));
        assert!(!policy.allow(Some(&c), "users", Method::List, None));
        assert!(!policy.allow(Some(&c), "app1.users", Method::Create, None));
    }

    /// A reload swaps the service key sets; the hot snapshot the next
    /// request reads must carry the NEW sets (#229 slice 2).
    ///
    /// The reload refetches the hot snapshot mid-flight (the coalescer
    /// drain), so the published copy still holds the PRE-swap service
    /// auth: without a second expiry, a rotated key kept working for up
    /// to SNAP_TTL (1s) and a freshly adopted per-db key did not work
    /// yet (found by the live probe).
    #[tokio::test]
    async fn reload_publishes_the_swapped_service_key_sets() {
        use axum::response::IntoResponse as _;
        let dir = std::env::temp_dir().join(format!("hakobackend_svcreload_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pkey = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"deny\"\nwrite = \"deny\"\n").unwrap();
        let default_path = dir.join("d.ub");
        let app1_path = dir.join("a.ub");
        let cfg = dir.join("hakobackend.toml");
        std::fs::write(
            &cfg,
            format!(
                "driver = \"hako\"\ndata = \"{}\"\nrules = \"{}\"\n\n[service]\nkeys = [\"{}\"]\nallow = [\"users:read\"]\n\n[databases]\napp1 = \"{}\"\n",
                default_path.to_string_lossy(),
                pol.to_string_lossy(),
                gkey,
                app1_path.to_string_lossy()
            ),
        )
        .unwrap();
        let default_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(default_path.to_string_lossy().as_ref()).unwrap());
        let app1_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(app1_path.to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> = HashMap::from([
            ("default".to_string(), default_db.clone()),
            ("app1".to_string(), app1_db.clone()),
        ]);
        let mut st = finish_state(default_db.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        let mut cli = (*st.cli).clone();
        cli.config = Some(cfg.to_string_lossy().into_owned());
        st.cli = Arc::new(cli);
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        // The app1 database owns its own service key set.
        app1_db
            .set(
                dbconf::COLL,
                "service",
                Doc {
                    id: "service".into(),
                    data: [
                        ("keys".to_string(), serde_json::json!([pkey])),
                        ("allow".to_string(), serde_json::json!(["app1.users:read"])),
                    ]
                    .into_iter()
                    .collect(),
                },
                false,
            )
            .await
            .unwrap();
        // Publish the pre-reload snapshot (the stale copy the reload's own
        // fetch would leave behind).
        let stale = st.hot().await.service.clone();
        assert!(svc_context_for(&stale, pkey, "app1").is_none(), "the key is not live yet");
        let admin = Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let res = reload(State(st.clone()), Extension(admin), axum::http::HeaderMap::new())
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::OK);
        // The next request's snapshot carries the NEW sets — no 1s wait.
        let svc = st.hot().await.service.clone();
        let c = svc_context_for(&svc, pkey, "app1").expect("the per-db key works right after the reload");
        assert_eq!(c.uid, "svc:loopback@app1");
        assert!(svc_context_for(&svc, pkey, "default").is_none(), "still bounded to app1");
        assert!(svc_context_for(&svc, gkey, "default").is_some(), "the global key keeps working");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `__backend` admin API owns a per-database scope for every
    /// section (#229 slice 2): the write-time gate refuses what the load
    /// would refuse (an alias pinning another db, a scope that is not
    /// db-pinned).
    #[tokio::test]
    async fn backend_cfg_per_db_sections_gate() {
        let dir = std::env::temp_dir().join(format!("hakobackend_cfgdb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol = dir.join("policy.toml");
        std::fs::write(&pol, "[defaults]\nread = \"public\"\nwrite = \"public\"\n").unwrap();
        let default_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("d.ub").to_string_lossy().as_ref()).unwrap());
        let app1_db: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.join("a.ub").to_string_lossy().as_ref()).unwrap());
        let policy_hot = Arc::new(PolicyHot::new(Some(pol.to_string_lossy().into_owned())));
        let chain_root: Arc<AuthChain> =
            Arc::new(open_chain(&AuthSpec::Off, None, None).expect("off chain builds"));
        let dbs: HashMap<String, Arc<dyn Database>> = HashMap::from([
            ("default".to_string(), default_db.clone()),
            ("app1".to_string(), app1_db.clone()),
        ]);
        let mut st = finish_state(default_db.clone(), dbs, policy_hot, chain_root, dir.clone()).await;
        st.admin_uids = Arc::new(vec!["local:root".into()]);
        let admin = || Some(AuthContext { uid: "local:root".into(), extra: Default::default() });
        let hdr = HeaderMap::new();
        let q = |db: Option<&str>| {
            let mut m = HashMap::new();
            if let Some(d) = db {
                m.insert("db".into(), d.into());
            }
            m
        };
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // The per-db scope is writable now (every section has one).
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("aliases".into()),
            Query(q(Some("app1"))),
            Json(serde_json::json!({ "decl": [ { "pattern": "/api/alias/a/:id", "target_path": "/api/collections/a", "target_query": "" } ] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        // The doc landed in the app1 db, NOT in the default one.
        assert!(app1_db.get(dbconf::COLL, "aliases").await.unwrap().is_some());
        assert!(default_db.get(dbconf::COLL, "aliases").await.unwrap().is_none());

        // An alias pinning another db is refused (the load would refuse it).
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("aliases".into()),
            Query(q(Some("app1"))),
            Json(serde_json::json!({ "decl": [ { "pattern": "/api/alias/a/:id", "target_path": "/api/collections/a", "target_query": "", "db": "app2" } ] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // A service doc with a bare scope is refused in a per-db scope
        // (it would silently mean the default db).
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("service".into()),
            Query(q(Some("app1"))),
            Json(serde_json::json!({ "keys": [key], "allow": ["users:read"] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // ... and with a db-pinned scope it is accepted.
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("service".into()),
            Query(q(Some("app1"))),
            Json(serde_json::json!({ "keys": [key], "allow": ["app1.users:read"] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        // The GLOBAL scope may still carry a bare scope (unchanged).
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("service".into()),
            Query(q(None)),
            Json(serde_json::json!({ "keys": [key], "allow": ["users:read"] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);

        // An unknown database = 404 (the scope does not exist).
        let res = admin_backend_put(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("aliases".into()),
            Query(q(Some("nope"))),
            Json(serde_json::json!({ "decl": [] })),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Read + remove the per-db section (the rollback path).
        let res = admin_backend_get(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("aliases".into()),
            Query(q(Some("app1"))),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let res = admin_backend_delete(
            State(st.clone()),
            Extension(admin()),
            hdr.clone(),
            axum::extract::Path("aliases".into()),
            Query(q(Some("app1"))),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(app1_db.get(dbconf::COLL, "aliases").await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
