//! Config: CLI flags > config file > defaults.
//! `./universalbackend --driver sqlite --data ./app.db --rules ./rules.toml
//! --auth local --host 127.0.0.1 --port 8080`
//! or `./universalbackend --config ./config.toml`.
//! The legacy shape (`[server] listen`, `[database]`, `policy_file`) is still read
//! as deprecated aliases so old configs don't break.

use clap::Parser;
use std::collections::HashMap;

pub const KNOWN_DRIVERS: &[&str] = &["hako", "hakocluster", "postgres", "sqlite", "mysql"];

#[derive(Parser, Debug, Clone)]
#[command(name = "universalbackend", version, about = "1 backend, multi database")]
pub struct Args {
    /// Config file (TOML). Default: ./hakobackend.toml (legacy ./ub.toml) if present.
    #[arg(long)]
    pub config: Option<String>,
    /// Database driver (see KNOWN_DRIVERS).
    #[arg(long)]
    pub driver: Option<String>,
    /// File path (hako/sqlite) or DSN (postgres/mysql).
    #[arg(long)]
    pub data: Option<String>,
    /// Endpoint rules file (TOML, hot-reload).
    #[arg(long)]
    pub rules: Option<String>,
    /// off | local | chain:a,b | ./custom.toml
    #[arg(long)]
    pub auth: Option<String>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    /// Unix-domain socket path (extra listener next to TCP; absent = TCP
    /// only). Same app, local-only. Nginx: `proxy_pass http://unix:/path`.
    /// Unix-only: a Windows build fails closed when it is set.
    #[arg(long)]
    pub sock: Option<String>,
    /// Host allowlist for domain-designated backends (repeatable flag;
    /// appended to the file list). Requests with other Host values get
    /// 421 before limiter/auth/policy. Empty = off. Loopback
    /// (localhost/127.0.0.1/::1) always passes regardless.
    #[arg(long)]
    pub allowed_hosts: Vec<String>,
    /// CORS strict origin allowlist (repeatable flag; file base + flag
    /// extras, same merge as allowed_hosts). Empty = legacy echo-any
    /// http(s) origin (today's behavior, documented risk).
    #[arg(long)]
    pub cors_allowed_origins: Vec<String>,
    /// Max JSON/body bytes in MB (default 8, legacy json-limit parity).
    #[arg(long)]
    pub body_limit_mb: Option<u64>,
    /// Hako socket_sync: serve this instance on a unix socket so peers can
    /// replicate from it (absent = no serving). Unix-only: fails closed at
    /// startup when set on other platforms.
    #[arg(long)]
    pub sync_serve: Option<String>,
    /// Hako socket_sync peers to dial (repeatable flag; appended to the
    /// file list). Dial retries in the background until peered — boot
    /// order independent, and self-heals across peer restarts.
    #[arg(long)]
    pub sync_peer: Vec<String>,
    /// Admin UIDs allowed to call /api/admin/* (repeatable flag;
    /// single-user backend uses UIDs, not roles).
    #[arg(long)]
    pub admin_uids: Vec<String>,
    /// Public origin URL (for OAuth callbacks). UB_PUBLIC_URL env wins when set.
    #[arg(long)]
    pub public_url: Option<String>,
    /// Global rate limit req/min/IP (default 600) + burst (default 100).
    #[arg(long)]
    pub limit_global: Option<u32>,
    #[arg(long)]
    pub limit_global_burst: Option<u32>,
    /// Strict rate limit for /api/auth/* req/min/IP (default 20) + burst (default 5).
    #[arg(long)]
    pub limit_auth: Option<u32>,
    #[arg(long)]
    pub limit_auth_burst: Option<u32>,
    /// Trust X-Forwarded-For (ONLY behind a sanitizing proxy).
    #[arg(long, default_value_t = false)]
    pub trust_proxy: bool,
    /// TLS: certificate + PEM key paths (both required to enable).
    #[arg(long)]
    pub tls_cert: Option<String>,
    #[arg(long)]
    pub tls_key: Option<String>,
    /// Plain-TCP HTTP/2 (h2c, prior knowledge). Default h1 (yesterday's
    /// behavior). Ignored with a warning under TLS (ALPN already serves
    /// h2 there). Multiplexing + HPACK for header-heavy API traffic.
    #[arg(long, default_value_t = false)]
    pub http2: bool,
    /// Check config + rules + auth without starting the server.
    #[arg(long)]
    pub validate: bool,
    /// Print the default config template and exit.
    #[arg(long)]
    pub print_default_config: bool,
    /// Merge rapid PATCHes to the same doc (100 ms window). Opt-in:
    /// acks at merge time, driver failures surface in logs.
    #[arg(long, default_value_t = false)]
    pub coalesce_writes: bool,
    /// Close self-service registration (admin-created users only).
    /// Default open (today's behavior); file `local_register = false`
    /// does the same without the flag.
    #[arg(long = "no-local-register", default_value_t = false)]
    pub no_local_register: bool,
    /// Maintenance mode: refuse all data-plane writes (collections,
    /// batch/transaction, indexes) with 503 so migrations and backups run
    /// undisturbed. Reads, health and session flows stay up. File
    /// `read_only = true` does the same without the flag.
    #[arg(long, default_value_t = false)]
    pub read_only: bool,
    /// Close the HQL endpoint entirely (POST /api/hql answers 404 for
    /// every caller, policy included). Default open; file
    /// `hql_enabled = false` does the same without the flag. Reloadable.
    #[arg(long = "no-hql", default_value_t = false)]
    pub no_hql: bool,
    /// Gzip responses above 1 KB (default OFF: realtime backend optimizes
    /// latency + CPU; bandwidth is the proxy's job when one fronts this).
    #[arg(long, default_value_t = false)]
    pub compress: bool,
    /// Stage profiler (PERFORMANCE_NOTE §7): UB_WSTATS=1 / config / this flag.
    /// 1/16 sampling + GET /api/__wstats (404 when off).
    #[arg(long, default_value_t = false)]
    pub wstats: bool,
    /// Internal per-driver benchmark: fixed shapes, auto-clean seeds, then
    /// exit (no serving). Comparability first: sequential, same N every run.
    #[arg(long, default_value_t = false)]
    pub benchmark: bool,
}
/// Final result after merge (the only one the server uses).
#[derive(Debug, Clone)]
pub struct UbConfig {
    pub host: String,
    pub port: u16,
    pub driver: String,
    pub data: String,
    pub rules: Option<String>,
    pub auth: Option<String>,
    pub admin_uids: Vec<String>,
    /// Unix socket path (None = TCP only). Hot-reload ignores it (listener
    /// shape is boot-time; changing it needs a restart, unlike rules/auth).
    pub sock: Option<String>,
    /// Plain-HTTP loopback companion (file-only, no flag): with TLS on and
    /// the TLS bind outside loopback, also serve plaintext on
    /// 127.0.0.1:<same port>. Default true. Boot-time like listeners.
    pub plain_loopback: bool,
    /// Host allowlist, same semantics as the flag. Set in config like
    /// listen/bind (file base + flag extras). Empty = off.
    pub allowed_hosts: Vec<String>,
    /// CORS strict origin allowlist (file base + flag extras). Empty =
    /// legacy echo-any http(s) origin. Boot-time like listeners.
    pub cors_allowed_origins: Vec<String>,
    /// Session cookie flags (file-only, boot-time): Secure default true
    /// (plain-http dev sets false), SameSite Strict|Lax|None (default
    /// Strict; None requires Secure), Path default "/", Domain unset.
    pub cookie_secure: bool,
    pub cookie_samesite: String,
    pub cookie_path: String,
    pub cookie_domain: Option<String>,
    /// Max JSON/body bytes in MB (default 8). Boot-time like listeners.
    pub body_limit_mb: u64,
    /// HSTS max-age seconds (default 31536000, TLS only). 0 = omit header.
    pub hsts_max_age_secs: u64,
    /// gzip minimum body bytes (default 1024; only with compress on).
    pub compress_min_bytes: u64,
    /// WS caps: max message KB (default 1024) + max subs per socket
    /// (default 100). Boot-time.
    pub ws_max_msg_kb: u64,
    pub ws_max_subs: u64,
    /// CSRF Origin-vs-Host gate on (default true; file-only, boot-time).
    pub csrf_origin_check: bool,
    /// Self-service registration open (default true; flag
    /// --no-local-register closes). Boot-time.
    pub local_register: bool,
    /// Local-auth tuning (all file-only, boot-time; env wins when set —
    /// see bridge_local_env): password minimum chars (default 8),
    /// session TTLs seconds (defaults 600 / 30 days), Argon2id costs
    /// (defaults m 19456 KB / t 2 / p 1), login lockout attempts (0 = off,
    /// default) + lockout seconds (default 300).
    pub local_password_min_length: u32,
    pub local_access_ttl_secs: u64,
    pub local_refresh_ttl_secs: u64,
    pub local_argon2_m_kb: u32,
    pub local_argon2_t_cost: u32,
    pub local_argon2_p_cost: u32,
    pub login_max_attempts: u32,
    pub login_lockout_secs: u64,
    /// Maintenance mode (default false; flag --read-only sets). Reads,
    /// health and session flows stay up; data writes 503. Boot-time.
    pub read_only: bool,
    /// HQL kill-switch (default true; flag --no-hql / file false closes).
    /// False = POST /api/hql answers 404 for every caller regardless of
    /// policy. Hot-reloadable like read_only.
    pub hql_enabled: bool,
    /// TTL sweeper interval seconds (default 300; 0 = off, immortal docs
    /// stay without the periodic delete pass). Boot-time (spawner).
    pub ttl_sweep_secs: u64,
    /// Batch/transaction op cap (default 1000, cloudserver parity).
    /// Larger payloads 400; align with body_limit_mb on big writes.
    pub max_batch_ops: u64,
    /// File endpoints (issue #11): None = off (uploads 503). Byte files
    /// under dir, metadata docs in the addressed collection. Boot-time.
    pub file_dir: Option<String>,
    /// Per-file MB cap (default = body_limit_mb; that layer is the hard
    /// ceiling regardless). Boot-time.
    pub file_max_mb: u64,
    /// Batch upload part cap (default 1, same idiom as max_batch_ops).
    /// Larger counts 400. Boot-time.
    pub file_max_batch: u64,
    /// MIME allowlist (default images + pdf). The declared part type must
    /// be listed AND magic bytes must agree where known. Boot-time.
    pub file_mime_allow: Vec<String>,
    /// Signed-URL HMAC secret (empty = signed URLs off). Boot-time.
    pub file_sign_secret: String,
    /// Multidatabase (issue #13/#172): extra named databases (name ->
    /// `DbEntry`). `data` is always `default`. Empty = single-db. Boot-time.
    pub databases: HashMap<String, DbEntry>,
    /// Realtime guards for small boxes (defaults = today's constants):
    /// per-subscription snapshot doc cap, deliveries per sub per second
    /// (overflow resyncs, never queues), shared poller interval seconds,
    /// per-connection snapshot doc budget across all subs.
    pub realtime_snapshot_docs: u64,
    pub realtime_events_per_sec: u64,
    pub realtime_poll_secs: u64,
    pub realtime_max_conn_docs: u64,
    /// Audit stream verbosity: off | auth | all (default all = today).
    /// Unknown values warn + fall back to all (never fail boot on a
    /// logging typo). File-only, boot-time.
    pub audit_level: String,
    /// Firebase-style issuance (boot-time; see above).
    pub local_token_response: bool,
    pub local_cookies: bool,
    /// Compiled alias table (hot-reload via /api/admin/reload).
    pub aliases: Vec<crate::alias::Alias>,
    /// Socket_sync serve path (None = not serving). Boot-time like sock.
    pub sync_serve: Option<String>,
    /// Socket_sync dial peers (empty = dial none; pure serve is valid).
    pub sync_peer: Vec<String>,
    /// Cluster N+1 sync tailer, default database only (file-only,
    /// boot-time). At most one lane; the cluster open enforces the rest
    /// (unix-only, feature transport, exclusive lanes).
    pub cluster_tailer: Option<ClusterTailer>,
    /// Engine knobs (#33): `[engine]` table, hako driver only (cluster
    /// members keep engine defaults). Applied at open; reload reopens
    /// drivers, so edits take effect there. Encryption key is env-only.
    pub engine: Option<hakobackend_db_hako::EngineKnobs>,
    /// Server-side embedder (#130): `[embed]` table; None = disabled.
    /// Built into a client at boot/reload (probe semantics there);
    /// the token rides `UB_EMBED_TOKEN` env only.
    pub embed: Option<EmbedSection>,
    /// Cluster knobs (#32): `[cluster]` scalars for the hakocluster
    /// driver (durability/stagger/lag guard/sock dir). Reloadable via
    /// driver reopen like `engine`.
    pub cluster: Option<hakobackend_db_hakocluster::ClusterKnobs>,
    pub public_url: Option<String>,
    pub limit_global: (u32, u32),
    pub limit_auth: (u32, u32),
    pub trust_proxy: bool,
    pub coalesce_writes: bool,
    /// Gzip responses above 1 KB (flag --compress wins when set).
    pub compress: bool,
    /// Stage profiler on (env UB_WSTATS=1 also enables).
    pub wstats: bool,
    /// Run the internal benchmark then exit instead of serving.
    pub benchmark: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// Plain-TCP HTTP/2 (boot-time like listeners; hot-reload ignores it).
    pub http2: bool,
    /// Ready-to-use index declarations (created at startup + reload — legacy
    /// autoCreateTablesFromRules pattern, extended to indexes).
    pub indexes: Vec<IndexDecl>,
    /// Loopback service keys (raw hex from `[service]` + `UB_SVC_KEYS` env,
    /// validated). Empty = feature off (zero behavior change).
    pub service_keys: Vec<String>,
    /// Service scope slots (`collection:read|write`, validated).
    pub service_allow: Vec<String>,
    /// Which file it came from (for /api/admin/reload); "" when pure default+flags.
    pub source: String,
}

/// One alias declaration (`[[aliases]]`): pattern with `:param`
/// segments, target path + query with `{param}` slots. Optional `db`
/// scopes the entry to one database (#165); absent = any database.
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct AliasDecl {
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub target_path: String,
    #[serde(default)]
    pub target_query: String,
    #[serde(default)]
    pub db: Option<String>,
}

/// One `[databases]` entry (#172): a bare data string, or a table with
/// its own `data` + optional per-db `policy_file`. The per-db file's
/// collections are merged into the hot policy under this db's dotted
/// namespace, with the file's `[defaults]` applying to that namespace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DbEntry {
    Path(String),
    Detailed {
        data: String,
        #[serde(default)]
        policy_file: Option<String>,
    },
}

impl DbEntry {
    pub fn data(&self) -> &str {
        match self {
            DbEntry::Path(p) => p,
            DbEntry::Detailed { data, .. } => data,
        }
    }
    pub fn policy_file(&self) -> Option<&str> {
        match self {
            DbEntry::Path(_) => None,
            DbEntry::Detailed { policy_file, .. } => policy_file.as_deref().filter(|s| !s.is_empty()),
        }
    }
}

/// Cluster N+1 sync tailer (issue hakocluster#23): one bridge for the
/// box outward. Mesh joins a LAN room; cloud joins a hub (client) or
/// hosts this box's room (server).
#[derive(Debug, Clone)]
pub enum ClusterTailer {
    Mesh {
        name: String,
        room_key: String,
        port: u16,
    },
    Cloud {
        mode: String,
        client_id: String,
        auth_token: String,
        room_name: String,
        room_key: String,
        server_url: String,
        bind_addr: String,
    },
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
struct ClusterTailerMeshFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    room_key: String,
    #[serde(default)]
    port: u16,
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
struct ClusterTailerCloudFile {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    auth_token: String,
    #[serde(default)]
    room_name: String,
    #[serde(default)]
    room_key: String,
    #[serde(default)]
    server_url: String,
    #[serde(default)]
    bind_addr: String,
}

/// `[embed]` section (#130): server-side text embedding client config.
/// Absent = text endpoints disabled (400). The bearer token is env-only
/// (`UB_EMBED_TOKEN`), never a field here, so snapshots stay secret-free.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct EmbedSection {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub dim: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
struct ClusterFile {
    // Cluster knobs (#32): scalars under [cluster] alongside the
    // tailer subtables; absent = hakocluster defaults.
    #[serde(default)]
    durability_mode: Option<String>,
    #[serde(default)]
    group_commit_interval_ms: Option<u64>,
    #[serde(default)]
    stagger: Option<String>,
    #[serde(default)]
    stagger_offset_ms: Option<u64>,
    #[serde(default)]
    per_instance_intervals: Option<Vec<u64>>,
    #[serde(default)]
    max_replica_lag_versions: Option<u64>,
    #[serde(default)]
    sock_dir: Option<String>,
    #[serde(default)]
    tailer_mesh: Option<ClusterTailerMeshFile>,
    #[serde(default)]
    tailer_cloud: Option<ClusterTailerCloudFile>,
}

/// Default for `plain_loopback` (serde default fn): on unless opted out.
fn default_plain_loopback() -> bool {
    true
}

/// Loopback service key for co-hosted consumers (no user identity):
/// static Bearer, socket-peer must be loopback, scope copied from config.
/// Fail-closed: no keys = the whole feature is off.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceSection {
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
}

/// Key hygiene: hex, ≥128 bit. Malformed keys fail fast (boot/validate),
/// never silently ignored.
pub fn valid_svc_key(k: &str) -> bool {
    k.len() >= 32 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Scope slot shape: `collection:read|write` (`read` = Get+List).
pub fn parse_svc_scope(s: &str) -> bool {
    match s.split_once(':') {
        Some((c, "read")) | Some((c, "write")) => !c.is_empty(),
        _ => false,
    }
}

/// The database a service-key scope names, if any (#222).
///
/// A scope names a **policy namespace**: a bare scope (`users:read`)
/// reaches the default database, a dotted scope (`app1.users:read`) the
/// named one. Dots are illegal inside a collection segment, so the
/// split is unambiguous — the first dot separates the database from the
/// collection.
pub fn scope_db(scope: &str) -> Option<&str> {
    let (coll, _) = scope.split_once(':')?;
    let (db, _) = coll.split_once('.')?;
    if db.is_empty() { None } else { Some(db) }
}

/// Scopes naming a database that is not configured (#222): such a scope
/// can never match — it is dead config, not a working scope. The boot
/// log says so by name, instead of letting the scope fail silently on
/// the first request.
pub fn scopes_with_unknown_db<'a>(
    scopes: &'a [String],
    dbs: &std::collections::HashSet<String>,
) -> Vec<&'a str> {
    scopes
        .iter()
        .filter(|s| match scope_db(s) {
            Some(db) => !dbs.contains(db),
            None => false,
        })
        .map(|s| s.as_str())
        .collect()
}

/// One `[[indexes]]` declaration: `collection` + `fields[]` (+options).
/// `kind`: simple (default) | composite | fts.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct IndexDecl {
    pub collection: String,
    pub fields: Vec<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub unique: bool,
    /// Sparse unique (#157); requires unique=true at create time.
    #[serde(default)]
    pub sparse: bool,
    #[serde(default = "simple_kind")]
    pub kind: String,
}

fn simple_kind() -> String {
    "simple".into()
}

impl IndexDecl {
    pub fn validate(&self) -> Result<hakobackend_core::IndexSpec, String> {
        if self.collection.is_empty() {
            return Err("[[indexes]] requires collection".into());
        }
        if self.fields.is_empty() {
            return Err(format!("[[indexes]] {} requires >= 1 field", self.collection));
        }
        let kind = match self.kind.as_str() {
            "simple" => hakobackend_core::IndexKind::Simple,
            "composite" => hakobackend_core::IndexKind::Composite,
            "fts" | "fulltext" => hakobackend_core::IndexKind::FullText,
            other => return Err(format!("[[indexes]] kind `{other}` unknown (simple|composite|fts)")),
        };
        Ok(hakobackend_core::IndexSpec {
            name: self.name.clone(),
            fields: self.fields.clone(),
            unique: self.unique,
            sparse: self.sparse,
            kind,
        })
    }
}

impl UbConfig {
    /// First listen address, for display/diagnostics.
    /// (Serving binds every resolved address — see resolve_bind_ips.)
    #[cfg(test)]
    pub fn listen(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
    host: Option<String>,
    port: Option<u16>,
    driver: Option<String>,
    data: Option<String>,
    rules: Option<String>,
    auth: Option<String>,
    sock: Option<String>,
    /// Plain-HTTP loopback companion (default true when absent).
    #[serde(default = "default_plain_loopback")]
    plain_loopback: bool,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    /// CORS strict origin allowlist (flag extras append).
    #[serde(default)]
    cors_allowed_origins: Vec<String>,
    /// Session cookie flags (all file-only, boot-time).
    cookie_secure: Option<bool>,
    cookie_samesite: Option<String>,
    cookie_path: Option<String>,
    cookie_domain: Option<String>,
    body_limit_mb: Option<u64>,
    hsts_max_age_secs: Option<u64>,
    compress_min_bytes: Option<u64>,
    ws_max_msg_kb: Option<u64>,
    ws_max_subs: Option<u64>,
    /// CSRF Origin-vs-Host gate for cookie-authed mutations (default on).
    /// Off only behind a sanitizing gateway (documented risk).
    csrf_origin_check: Option<bool>,
    local_register: Option<bool>,
    local_password_min_length: Option<u32>,
    local_access_ttl_secs: Option<u64>,
    local_refresh_ttl_secs: Option<u64>,
    local_argon2_m_kb: Option<u32>,
    local_argon2_t_cost: Option<u32>,
    local_argon2_p_cost: Option<u32>,
    login_max_attempts: Option<u32>,
    login_lockout_secs: Option<u64>,
    #[serde(default)]
    read_only: bool,
    /// HQL kill-switch (None = enabled; false closes the endpoint).
    hql_enabled: Option<bool>,
    ttl_sweep_secs: Option<u64>,
    max_batch_ops: Option<u64>,
    /// File endpoints (issue #11, all file-only, boot-time): storage dir
    /// (None = off, uploads 503); per-file MB cap (default body_limit_mb,
    /// the hard ceiling anyway); batch part cap (default 1); MIME
    /// allowlist (default images + pdf); signed-URL HMAC secret (empty =
    /// signed URLs off; env UB_FILE_SIGN_SECRET wins, never logged).
    file_dir: Option<String>,
    file_max_mb: Option<u64>,
    file_max_batch: Option<u64>,
    file_mime_allow: Option<Vec<String>>,
    file_sign_secret: Option<String>,
    /// Config references (issue #11): TOML fragments holding [[aliases]]
    /// / [[indexes]] tables, merged after inline (inline matches first,
    /// so inline wins). Re-read by /api/admin/reload like the main file.
    alias_file: Option<String>,
    index_file: Option<String>,
    /// Multidatabase (issue #13/#164/#172): extra named databases as
    /// name -> `DbEntry` (`app2 = "other.db"` or
    /// `app2 = { data = "...", policy_file = "..." }`). `data` stays
    /// the `default` database (absent = single-db, today's behavior
    /// exactly). Every driver opens each entry as its own instance.
    #[serde(default)]
    databases: HashMap<String, DbEntry>,
    realtime_snapshot_docs: Option<u64>,
    realtime_events_per_sec: Option<u64>,
    realtime_poll_secs: Option<u64>,
    realtime_max_conn_docs: Option<u64>,
    audit_level: Option<String>,
    /// Firebase-style issuance (all file-only, boot-time): return tokens
    /// in the JSON body alongside cookies (`local_token_response`, default
    /// false) and/or stop setting cookies entirely (`local_cookies`,
    /// default true). Cookies off without token response is a useless
    /// login — refused at boot. OAuth callback needs cookies (redirect
    /// flow carries no body) — that combo is refused at boot too.
    local_token_response: Option<bool>,
    local_cookies: Option<bool>,
    /// Path aliases (issue #5): `[[aliases]]` table, reloaded via
    /// POST /api/admin/reload. Pure rewrites (no scripts) — the target
    /// flows through the same auth/policy/limit as a direct call.
    #[serde(default)]
    aliases: Vec<AliasDecl>,
    /// Cluster tailer (file-only, boot-time): `[cluster.tailer_mesh]`
    /// or `[cluster.tailer_cloud]`, never both. Applies to the default
    /// database's cluster only. See `ClusterTailerMesh/Cloud`.
    #[serde(default)]
    cluster: ClusterFile,
    /// `[engine]` knobs (#33): hako-driver engine config (see
    /// `hakobackend_db_hako::EngineKnobs`); absent = engine defaults.
    #[serde(default)]
    engine: Option<hakobackend_db_hako::EngineKnobs>,
    /// `[embed]` (#130): embed-srv client config; absent = disabled.
    #[serde(default)]
    embed: Option<EmbedSection>,
    sync_serve: Option<String>,
    #[serde(default)]
    sync_peer: Vec<String>,
    #[serde(default)]
    admin_uids: Vec<String>,
    public_url: Option<String>,
    limit_global: Option<u32>,
    limit_global_burst: Option<u32>,
    limit_auth: Option<u32>,
    limit_auth_burst: Option<u32>,
    trust_proxy: Option<bool>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    /// Plain-TCP HTTP/2 (flag `--http2` wins when set).
    #[serde(default)]
    http2: bool,
    #[serde(default)]
    coalesce_writes: bool,
    /// Gzip responses above 1 KB (flag --compress wins when set).
    #[serde(default)]
    compress: bool,
    /// Stage profiler (flag `--wstats` wins when set).
    #[serde(default)]
    wstats: bool,
    /// Internal benchmark then exit (flag `--benchmark` wins when set).
    #[serde(default)]
    benchmark: bool,
    #[serde(default)]
    indexes: Vec<IndexDecl>,
    /// Loopback service keys (see `[service]`).
    #[serde(default)]
    service: ServiceSection,
    #[serde(default)]
    server: LegacyServer,
    #[serde(default)]
    database: LegacyDb,
    policy_file: Option<String>,
}

/// Issuance-mode guard for Firebase-style local auth (see the FileConfig
/// keys above): a cookies-off + tokens-off login would succeed
/// server-side but hand the client nothing, and the GitHub OAuth callback
/// can only complete through cookies (redirect carries no body). Both
/// call sites must run this: boot and --validate (via validate()).
/// `pub` (not pub(crate)): the binary's `main.rs` and the unit tests both
/// call it (separate crates under the hood for test targets).
pub fn validate_local_modes(cfg: &UbConfig) -> Result<(), String> {
    if !cfg.local_cookies && !cfg.local_token_response {
        return Err("local_cookies=false needs local_token_response=true (else logins are useless)".into());
    }
    if !cfg.local_cookies && cfg.auth.as_deref().is_some_and(|a| a.contains("github")) {
        return Err("local_cookies=false breaks the github OAuth callback (redirect carries no body)".into());
    }
    Ok(())
}

#[derive(Debug, Default, serde::Deserialize)]
struct LegacyServer {
    listen: Option<String>,
    host: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct LegacyDb {
    driver: Option<String>,
    path: Option<String>,
    // Loose legacy placement: root keys written under
    // [database]/[server] are still read (previously ignored by serde — compat bug).
    data: Option<String>,
    rules: Option<String>,
    policy_file: Option<String>,
}

/// One `[[aliases]]` / `[[indexes]]` fragment file (see alias_file /
/// index_file): same table shapes as the main config, merged after
/// inline. Explicit path = parse failure panics (fail-closed, same
/// discipline as the main file).
#[derive(Debug, Default, serde::Deserialize)]
struct AliasFragment {
    #[serde(default)]
    aliases: Vec<AliasDecl>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct IndexFragment {
    #[serde(default)]
    indexes: Vec<IndexDecl>,
}

fn load_alias_fragment(path: &str) -> Vec<AliasDecl> {
    match std::fs::read_to_string(path) {
        Ok(raw) => match toml::from_str::<AliasFragment>(&raw) {
            Ok(f) => f.aliases,
            Err(e) => panic!("[ub] failed to parse alias_file {path}: {e}"),
        },
        Err(e) => panic!("[ub] could not read alias_file {path}: {e}"),
    }
}

fn load_index_fragment(path: &str) -> Vec<IndexDecl> {
    match std::fs::read_to_string(path) {
        Ok(raw) => match toml::from_str::<IndexFragment>(&raw) {
            Ok(f) => f.indexes,
            Err(e) => panic!("[ub] failed to parse index_file {path}: {e}"),
        },
        Err(e) => panic!("[ub] could not read index_file {path}: {e}"),
    }
}

/// Config path: --config > UB_CONFIG > ./hakobackend.toml > ./ub.toml (legacy) > no file.
pub fn config_path(args: &Args) -> Option<String> {
    if let Some(p) = &args.config {
        return Some(p.clone());
    }
    if let Ok(p) = std::env::var("UB_CONFIG") {
        if !p.is_empty() {
            return Some(p);
        }
    }
    for def in ["./hakobackend.toml", "./ub.toml"] {
        if std::fs::metadata(def).is_ok() {
            return Some(def.to_string());
        }
    }
    None
}

fn load_file(path: &str, explicit: bool) -> FileConfig {
    match std::fs::read_to_string(path) {
        Ok(raw) => match toml::from_str(&raw) {
            Ok(cfg) => cfg,
            Err(e) if explicit => panic!("[ub] failed to parse {path}: {e}"),
            Err(e) => {
                eprintln!("[ub] WARN: failed to parse {path} ({e}); using defaults");
                FileConfig::default()
            }
        },
        Err(_) if explicit => panic!("[ub] could not read config {path}"),
        Err(_) => FileConfig::default(),
    }
}

/// Merge: flags > file > defaults. Legacy aliases trigger WARN once.
pub fn resolve(args: &Args) -> UbConfig {
    let path = config_path(args);
    let explicit = args.config.is_some() || std::env::var("UB_CONFIG").map(|v| !v.is_empty()).unwrap_or(false);
    let mut file: FileConfig = path.as_deref().map(|p| load_file(p, explicit)).unwrap_or_default();
    // Config references (issue #11): fragments appended AFTER inline, so
    // inline tables match first (inline wins). Fail-closed on bad path.
    if let Some(p) = file.alias_file.clone() {
        file.aliases.extend(load_alias_fragment(&p));
    }
    if let Some(p) = file.index_file.clone() {
        file.indexes.extend(load_index_fragment(&p));
    }

    // Configured database names (#222): a service-key scope names a
    // policy namespace, so a dotted scope (`app1.users:read`) points at
    // one of them. Captured before `file.databases` moves into the
    // resolved config.
    let configured_dbs: std::collections::HashSet<String> =
        file.databases.keys().cloned().collect();

    if file.server.listen.is_some()
        || file.database.driver.is_some()
        || file.policy_file.is_some()
        || file.database.policy_file.is_some()
    {
        eprintln!("[ub] WARN: legacy keys ([server] listen / [database] / policy_file) are deprecated; use host/port/driver/data/rules (see --print-default-config)");
    }
    let (mut host, mut port) = ("0.0.0.0".to_string(), 3000u16);
    if let Some(listen) = file.server.listen {
        if let Some((h, p)) = listen.rsplit_once(':') {
            host = h.to_string();
            port = p.parse().unwrap_or_else(|_| panic!("[ub] listen `{listen}` has an invalid port"));
        }
    }


    // ponytail: one binding for both body caps — file_max_mb defaults
    // to the body layer that hard-ceilings it anyway (see files.rs).
    let body_mb = args.body_limit_mb.or(file.body_limit_mb).unwrap_or(8);

    UbConfig {
        host: args.host.clone().or(file.host).or(file.server.host).unwrap_or(host),
        port: args.port.or(file.port).or(file.server.port).unwrap_or(port),
        driver: args
            .driver
            .clone()
            .or(file.driver)
            .or(file.database.driver)
            .unwrap_or_else(|| "hako".into()),
        data: args
            .data
            .clone()
            .or(file.data)
            .or(file.database.data)
            .or(file.database.path)
            .unwrap_or_else(|| "./data/hako.ub".into()),
        rules: args
            .rules
            .clone()
            .or(file.rules)
            .or(file.policy_file)
            .or(file.database.rules)
            .or(file.database.policy_file),
        auth: args.auth.clone().or(file.auth),
        sock: args.sock.clone().or(file.sock),
        plain_loopback: file.plain_loopback,
        allowed_hosts: {
            // File base + flag extras (same append idiom as peers).
            let mut v = file.allowed_hosts;
            v.extend(args.allowed_hosts.clone());
            v
        },
        cors_allowed_origins: {
            let mut v = file.cors_allowed_origins;
            v.extend(args.cors_allowed_origins.clone());
            v
        },
        cookie_secure: file.cookie_secure.unwrap_or(true),
        cookie_samesite: file.cookie_samesite.unwrap_or_else(|| "Strict".into()),
        cookie_path: file.cookie_path.unwrap_or_else(|| "/".into()),
        cookie_domain: file.cookie_domain,
        body_limit_mb: body_mb,
        hsts_max_age_secs: file.hsts_max_age_secs.unwrap_or(31_536_000),
        compress_min_bytes: file.compress_min_bytes.unwrap_or(1024),
        ws_max_msg_kb: file.ws_max_msg_kb.unwrap_or(1024),
        ws_max_subs: file.ws_max_subs.unwrap_or(100),
        csrf_origin_check: file.csrf_origin_check.unwrap_or(true),
        local_register: !args.no_local_register && file.local_register.unwrap_or(true),
        local_password_min_length: file.local_password_min_length.unwrap_or(8),
        local_access_ttl_secs: file.local_access_ttl_secs.unwrap_or(600),
        local_refresh_ttl_secs: file.local_refresh_ttl_secs.unwrap_or(30 * 86400),
        local_argon2_m_kb: file.local_argon2_m_kb.unwrap_or(19456),
        local_argon2_t_cost: file.local_argon2_t_cost.unwrap_or(2),
        local_argon2_p_cost: file.local_argon2_p_cost.unwrap_or(1),
        login_max_attempts: file.login_max_attempts.unwrap_or(0),
        login_lockout_secs: file.login_lockout_secs.unwrap_or(300),
        read_only: args.read_only || file.read_only,
        hql_enabled: !args.no_hql && file.hql_enabled.unwrap_or(true),
        ttl_sweep_secs: file.ttl_sweep_secs.unwrap_or(300),
        max_batch_ops: file.max_batch_ops.unwrap_or(1000),
        file_dir: file.file_dir,
        file_max_mb: file.file_max_mb.unwrap_or(body_mb),
        file_max_batch: file.file_max_batch.unwrap_or(1),
        file_mime_allow: file.file_mime_allow.unwrap_or_else(|| {
            ["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        }),
        file_sign_secret: {
            // Rotation-friendly secret path: env wins, never logged (same
            // discipline as UB_SVC_KEYS above).
            match std::env::var("UB_FILE_SIGN_SECRET") {
                Ok(v) if !v.trim().is_empty() => v,
                _ => file.file_sign_secret.unwrap_or_default(),
            }
        },
        databases: file.databases,
        realtime_snapshot_docs: file.realtime_snapshot_docs.unwrap_or(5000),
        realtime_events_per_sec: file.realtime_events_per_sec.unwrap_or(200),
        realtime_poll_secs: file.realtime_poll_secs.unwrap_or(2),
        realtime_max_conn_docs: file.realtime_max_conn_docs.unwrap_or(20_000),
        audit_level: file.audit_level.unwrap_or_else(|| "all".into()),
        local_token_response: file.local_token_response.unwrap_or(false),
        local_cookies: file.local_cookies.unwrap_or(true),
        aliases: crate::alias::compile_all(
            &file
                .aliases
                .iter()
                .map(|d| (d.pattern.clone(), d.target_path.clone(), d.target_query.clone(), d.db.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|e| panic!("[ub] aliases: {e}")),
        sync_serve: args.sync_serve.clone().or(file.sync_serve),
        sync_peer: {
            // ponytail: peers append (file base + flag extras), serve
            // replaces — you dial a SET but serve ONE socket.
            let mut v = file.sync_peer;
            v.extend(args.sync_peer.clone());
            v
        },
        engine: file.engine.clone(),
        embed: file.embed.clone(),
        cluster: {
            let c = &file.cluster;
            if c.durability_mode.is_some()
                || c.group_commit_interval_ms.is_some()
                || c.stagger.is_some()
                || c.stagger_offset_ms.is_some()
                || c.per_instance_intervals.is_some()
                || c.max_replica_lag_versions.is_some()
                || c.sock_dir.is_some()
            {
                Some(hakobackend_db_hakocluster::ClusterKnobs {
                    durability_mode: c.durability_mode.clone(),
                    group_commit_interval_ms: c.group_commit_interval_ms,
                    stagger: c.stagger.clone(),
                    stagger_offset_ms: c.stagger_offset_ms,
                    per_instance_intervals: c.per_instance_intervals.clone(),
                    max_replica_lag_versions: c.max_replica_lag_versions,
                    sock_dir: c.sock_dir.clone(),
                })
            } else {
                None
            }
        },
        cluster_tailer: match (&file.cluster.tailer_mesh, &file.cluster.tailer_cloud) {
            (None, None) => None,
            (Some(m), None) => Some(ClusterTailer::Mesh {
                name: m.name.clone(),
                room_key: m.room_key.clone(),
                port: m.port,
            }),
            (None, Some(c)) => Some(ClusterTailer::Cloud {
                mode: c.mode.clone(),
                client_id: c.client_id.clone(),
                auth_token: c.auth_token.clone(),
                room_name: c.room_name.clone(),
                room_key: c.room_key.clone(),
                server_url: c.server_url.clone(),
                bind_addr: c.bind_addr.clone(),
            }),
            (Some(_), Some(_)) => {
                // Fail-closed here (not just validate): resolve() feeds
                // boot directly, and a both-lanes config must never
                // produce a half-bridged box.
                panic!("[ub] [cluster] tailer_mesh + tailer_cloud are exclusive")
            }
        },
        admin_uids: {
            let mut v = file.admin_uids;
            v.extend(args.admin_uids.clone());
            v
        },
        public_url: args.public_url.clone().or(file.public_url),
        limit_global: (
            args.limit_global.or(file.limit_global).unwrap_or(600),
            args.limit_global_burst.or(file.limit_global_burst).unwrap_or(100),
        ),
        limit_auth: (
            args.limit_auth.or(file.limit_auth).unwrap_or(20),
            args.limit_auth_burst.or(file.limit_auth_burst).unwrap_or(5),
        ),
        trust_proxy: args.trust_proxy || file.trust_proxy.unwrap_or(false),
        coalesce_writes: args.coalesce_writes || file.coalesce_writes,
        compress: args.compress || file.compress,
        wstats: args.wstats || file.wstats,
        benchmark: args.benchmark || file.benchmark,
        tls_cert: args.tls_cert.clone().or(file.tls_cert),
        tls_key: args.tls_key.clone().or(file.tls_key),
        http2: args.http2 || file.http2,
        indexes: file.indexes,
        service_keys: {
            let mut keys = file.service.keys;
            // Rotation-friendly secret path: env appends, never logged.
            if let Ok(env) = std::env::var("UB_SVC_KEYS") {
                keys.extend(env.split(',').map(|k| k.trim().to_string()).filter(|k| !k.is_empty()));
            }
            for k in &keys {
                if !valid_svc_key(k) {
                    panic!("[ub] [service] key rejected (need hex, >= 32 chars)");
                }
            }
            keys
        },
        service_allow: {
            for s in &file.service.allow {
                if !parse_svc_scope(s) {
                    panic!("[ub] [service] allow slot `{s}` malformed (want `collection:read|write`)");
                }
            }
            // A scope naming a database that is not configured can never
            // match (#222): say so loudly at boot instead of letting it
            // fail silently on the first request. A warning, not a boot
            // refusal — the scope grants nothing today (fail-closed), so
            // refusing to boot over a stale scope would break
            // deployments for no security gain.
            for s in scopes_with_unknown_db(&file.service.allow, &configured_dbs) {
                let db = scope_db(s).unwrap_or("");
                eprintln!(
                    "[ub] WARNING: [service] scope `{s}` names the database `{db}`, which is not configured — the scope can never match (a bare scope like `users:read` reaches the default database)"
                );
            }
            file.service.allow
        },
        source: path.unwrap_or_default(),
    }
}

/// TLS active when BOTH paths are set (clear failure when lopsided).
pub fn tls_pair(cfg: &UbConfig) -> Result<Option<(String, String)>, String> {
    match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Ok(Some((c.clone(), k.clone()))),
        (None, None) => Ok(None),
        _ => Err("tls requires both tls_cert + tls_key (or leave both empty)".into()),
    }
}

/// `[databases]` entry validation (#170 wave-3 L2): shared by boot
/// `validate()` and `open_dbs` (boot + reload), so illegal names,
/// empty data, a `default` squatter, or sync-flag combos refuse
/// BEFORE anything opens — never mid-open with partial state.
pub fn validate_databases(
    databases: &std::collections::HashMap<String, DbEntry>,
    sync_present: bool,
) -> Result<(), String> {
    // Multidatabase (issue #13 + #164): every driver opens each entry
    // as its own instance. Socket peering is single-database topology.
    if !databases.is_empty() && sync_present {
        return Err("sync_serve/sync_peer are single-database only; remove [databases] or the sync flags (one instance per database for peering)".into());
    }
    for (name, entry) in databases {
        if entry.data().is_empty() {
            return Err(format!("database `{name}` has empty data path"));
        }
    }
    for name in databases.keys() {
        if !hakobackend_core::valid_db_name(name) {
            return Err(format!("database name `{name}` illegal (charset/len, no __ prefix)"));
        }
    }
    if databases.contains_key("default") {
        return Err("[databases] must not name `default` (that is `data`)".into());
    }
    Ok(())
}

/// Dry validation: known driver + parseable rules + openable auth spec + valid indexes.
pub fn validate(cfg: &UbConfig) -> Result<String, String> {
    if !KNOWN_DRIVERS.contains(&cfg.driver.as_str()) {
        return Err(format!("driver `{}` unknown (choices: {})", cfg.driver, KNOWN_DRIVERS.join(", ")));
    }
    validate_local_modes(cfg).map_err(|e| format!("[ub] {e}"))?;
    if let Some(r) = &cfg.rules {
        hakobackend_policy::PolicyFile::load(r)?;
    }
    if let Some(a) = &cfg.auth {
        let spec = hakobackend_auth_core::AuthSpec::parse(a);
        if let hakobackend_auth_core::AuthSpec::File(p) = &spec {
            hakobackend_auth_core::CustomAuth::load(p)?;
        }
    }
    for decl in &cfg.indexes {
        decl.validate()?;
    }
    // Ops-knob floors (issue #4): a zero poll interval would panic the
    // tokio ticker at runtime; a zero batch cap rejects every write.
    // Refuse at boot with a clear message instead.
    if cfg.realtime_poll_secs < 1 {
        return Err("realtime_poll_secs must be >= 1".into());
    }
    if cfg.max_batch_ops < 1 {
        return Err("max_batch_ops must be >= 1".into());
    }
    if cfg.file_max_batch < 1 {
        return Err("file_max_batch must be >= 1".into());
    }
    validate_databases(&cfg.databases, cfg.sync_serve.is_some() || !cfg.sync_peer.is_empty())?;
    // Cluster tailer (issue hakocluster#23): file-only, default database
    // only, hakocluster driver only. The cluster open re-validates, but
    // config errors deserve config-shaped messages at boot.
    if let Some(tailer) = &cfg.cluster_tailer {
        if cfg.driver != "hakocluster" {
            return Err("cluster tailer needs driver `hakocluster`".into());
        }
        match tailer {
            ClusterTailer::Mesh { name, room_key, .. } => {
                if name.is_empty() || room_key.is_empty() {
                    return Err("[cluster.tailer_mesh] needs name + room_key".into());
                }
            }
            ClusterTailer::Cloud {
                mode,
                client_id,
                auth_token,
                room_name,
                room_key,
                server_url,
                bind_addr,
            } => {
                if client_id.is_empty() || auth_token.is_empty() {
                    return Err("[cluster.tailer_cloud] needs client_id + auth_token".into());
                }
                match mode.as_str() {
                    "client" => {
                        if room_name.is_empty()
                            || room_key.is_empty()
                            || server_url.is_empty()
                        {
                            return Err(
                                "[cluster.tailer_cloud] client mode needs room_name + room_key + server_url".into(),
                            );
                        }
                    }
                    "server" => {
                        if room_name.is_empty()
                            || room_key.is_empty()
                            || bind_addr.is_empty()
                        {
                            return Err(
                                "[cluster.tailer_cloud] server mode needs room_name + room_key + bind_addr".into(),
                            );
                        }
                    }
                    _ => {
                        return Err(
                            "[cluster.tailer_cloud] mode must be \"client\" or \"server\"".into(),
                        )
                    }
                }
            }
        }
    }
    match tls_pair(cfg)? {
        Some((c, k)) => {
            for (label, p) in [("tls_cert", &c), ("tls_key", &k)] {
                std::fs::metadata(p).map_err(|_| format!("{label} unreadable: {p}"))?;
            }
        }
        None => {}
    }
    Ok(format!(
        "ok: {}:{} driver={} data={} rules={} auth={}",
        cfg.host,
        cfg.port,
        cfg.driver,
        cfg.data,
        cfg.rules.as_deref().unwrap_or("-"),
        cfg.auth.as_deref().unwrap_or("off"),
    ))
}

pub const DEFAULT_CONFIG_TEMPLATE: &str = r#"# universalbackend — config template (see --help for CLI flags).
# CLI flags always win over this file.
# host: IP literal binds as-is; a hostname resolves via DNS at startup
# (unknown names refuse to boot). "0.0.0.0", "127.0.0.1",
# "api.example.com" all work — generic listen like any other service.
host = "0.0.0.0"
port = 3000

driver = "hako"          # choices: hako | hakocluster (comma-separated dirs)
data = "./data/hako.ub"  # file path or DSN

rules = "./policy.toml"  # hot-reload; leave empty = open dev mode
auth = "off"             # off | local | chain:github,local | ./custom.toml

# Admin UIDs for /api/admin/* (repeatable; UIDs like "local:root").
# admin_uids = ["local:root"]

# Public origin for OAuth callbacks (or UB_PUBLIC_URL env which wins when set).
# public_url = "https://api.example.com"

# In-process flood protection (without redis): req/min per IP + burst.
# Strict layer just for /api/auth/* (anti credential brute-force).
# A 0 rate turns that layer fully OFF (bypassed, zero hot-path cost).
limit_global = 600
limit_global_burst = 100
limit_auth = 20
limit_auth_burst = 5
# trust_proxy = false  # true ONLY behind a proxy that strips X-Forwarded-For

# CORS strict origin allowlist (same as --cors-allowed-origins, appends).
# Empty (default) = legacy echo-any http(s) Origin + credentials. That is
# INTENTIONALLY loose: one backend serves many apps on many ports, often
# TLS-direct without a proxy to normalize origins. Lock it down only when
# the client set is fixed and known (exact match: scheme + host + port —
# "https://app.example.com" does NOT cover ":8443" or subdomains).
# cors_allowed_origins = ["https://app.example.com"]

# Session cookie flags (defaults = today's behavior). SameSite=None
# requires Secure (boot refuses otherwise); plain-http dev sets
# cookie_secure = false (browsers drop Secure cookies over http).
# cookie_secure = true
# cookie_samesite = "Strict"  # Strict|Lax|None
# cookie_path = "/"
# cookie_domain = "example.com"  # unset = host-only (default)

# Max JSON/body size in MB (default 8, legacy json-limit parity; larger 413).
# body_limit_mb = 8
# HSTS max-age seconds on TLS responses (default 31536000; 0 = omit header).
# hsts_max_age_secs = 31536000
# Gzip minimum body bytes, only with compress on (default 1024).
# compress_min_bytes = 1024
# WS caps: max inbound message KB (default 1024) + max subs per socket
# (default 100, over-budget subscribes are rejected, never silently dropped).
# ws_max_msg_kb = 1024
# ws_max_subs = 100
# CSRF Origin-vs-Host gate for cookie-authed mutations (default on).
# Same-host cross-port (portal :443 -> API :3000) passes: ports strip
# from both sides before compare. An Origin exactly matching
# cors_allowed_origins also passes (operator-trusted web origin).
# Off only behind a sanitizing gateway.
# csrf_origin_check = true

# Maintenance mode: refuse data-plane writes with 503 (migrations,
# backups). Reads, health and session flows stay up. Boot-time.
# read_only = false  # or --read-only
# hql_enabled = true  # false closes POST /api/hql entirely (404 for every caller); or --no-hql. Reloadable.

# Local-auth hardening (all file-only, boot-time; UB_LOCAL_* env wins
# when set). Defaults = today's behavior.
# Self-service registration (default open; false = admin-created only).
# local_register = true  # or --no-local-register
# Password minimum chars (default 8) + Argon2id costs (m KiB / t / p).
# local_password_min_length = 8
# local_argon2_m_kb = 19456
# local_argon2_t_cost = 2
# local_argon2_p_cost = 1
# Session TTLs seconds (defaults 600 / 30 days).
# local_access_ttl_secs = 600
# local_refresh_ttl_secs = 2592000
# Per-account login lockout: N consecutive fails within the window lock
# the login for the same window (0 = off, default). Uniform 429 while
# locked; success clears. Complements the per-IP rate limiter.
# login_max_attempts = 10
# login_lockout_secs = 300

# Operations follow-ups (issue #4; defaults = today's behavior).
# TTL sweeper interval seconds (0 = off, docs without __ttl_at are
# immortal anyway). Boot-time (spawner).
# ttl_sweep_secs = 300
# Batch/transaction op cap (larger payloads 400; align with
# body_limit_mb on big writes).
# max_batch_ops = 1000
# File endpoints (issue #11; all commented = feature off). Bytes land
# under file_dir, metadata docs in the addressed collection; uploads 503
# without file_dir. Per-file cap defaults to body_limit_mb (that layer
# hard-ceilings regardless); batch part cap default 1; MIME allowlist
# default images + pdf; signed URLs off without file_sign_secret
# (or UB_FILE_SIGN_SECRET env, which wins and is never logged).
# file_dir = "./data/files"
# file_max_mb = 8
# file_max_batch = 1
# file_mime_allow = ["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"]
# file_sign_secret = "change-me"
# Config references: fragments holding [[aliases]] / [[indexes]],
# merged after inline (inline wins). Re-read by /api/admin/reload.
# alias_file = "./aliases.toml"
# index_file = "./indexes.toml"
# Multidatabase (issue #13/#164/#172): extra named databases (name ->
# driver `data`; `data` stays `default`). Absent = single-db. Every
# driver opens each entry as its own instance (own hako dir / sqlite
# file / DSN). An entry may instead be a table with its own policy
# file: app2 = { data = "./data/app2.ub", policy_file = "./app2.toml" }
# (collections in that file resolve under the app2. namespace, with
# the file's [defaults]). sync_serve/sync_peer with extras refuse at
# boot (peering is a single-database topology).
# [databases]
# app2 = "./data/app2.ub"
# Cluster knobs (#32, hakocluster driver only; absent = defaults).
# manual durability requires manual_rotation stagger (and warns:
# unflushed writes are invisible to replicas). The lag guard only runs
# when refresh_health() is driven — the gateway does not tick it.
# [cluster]
# durability_mode = "interval"     # always | interval | manual | oncommit
# group_commit_interval_ms = 5     # clamped 1..=30000
# stagger = "staggered"            # staggered | per_instance | manual_rotation
# stagger_offset_ms = 1            # staggered only
# per_instance_intervals = [5, 7]  # per_instance only (len == members)
# max_replica_lag_versions = 5000000  # 0 disables the guard
# sock_dir = "/run/hakobackend/cluster.socks"
# Cluster N+1 sync tailer (issue hakocluster#23; all commented = off).
# File-only, boot-time, default database + hakocluster driver only.
# At most one lane; the cluster open re-validates (unix-only,
# exclusive lanes, feature transport).
# [cluster.tailer_mesh]
# name = "box-a"
# room_key = "shared-room-secret"
# port = 17891
# [cluster.tailer_cloud]
# mode = "client"  # or "server"
# client_id = "box-a"
# auth_token = "shared-secret"
# room_name = "ops"
# room_key = "shared-secret"
# server_url = "ws://hub:8080"   # client mode
# bind_addr = "0.0.0.0:8080"     # server mode
# Engine knobs (#33, hako driver only; absent = engine defaults).
# Applied at open; POST /api/admin/reload reopens drivers, so edits
# take effect there. Encryption key is env-only
# (UB_HAKO_ENCRYPTION_KEY), never a config value.
# [engine]
# durability_mode = "interval"        # always | interval | manual | on_commit
# query_workers = 4
# group_commit_interval_ms = 5          # clamped 1..=30000 by the engine
# value_blob_threshold_bytes = 1048576  # 1 MiB (engine default: 16384).
#   Field values larger than this spill to blob storage and resolve on
#   read. Raise it when whole documents carry large text that is read
#   inline (e.g. blog posts ~200 KB+: inline reads beat per-value blob
#   resolves). Keep it at/near the default when big values live in
#   dedicated fields read via projections with manual blob resolve.
#   Hako driver only — cluster members keep the engine default.
# use_compression = true
# background_maintenance = true
# max_inlined_memory_bytes = 67108864 # 64 MiB inline/memory bound
# wal_reserve_bytes = 4194304         # 4 MiB WAL headroom (cloud disks)
# lazy_collections = ["archive-*"]
# encrypted_cols = ["secrets"]        # requires UB_HAKO_ENCRYPTION_KEY
# Server-side text embedding (#130): external embed-srv (hakomemory-
# embed-srv protocol: GET /dim + POST /embed). When url is set the
# /api/vector-search-text + /api/hybrid-search-text endpoints go live;
# token comes from UB_EMBED_TOKEN env only. dim is probed from /dim
# when unset; a configured dim disagreeing with the service fails boot.
# [embed]
# url = "http://127.0.0.1:7416"
# dim = 384
# timeout_ms = 5000
# Realtime guards for small boxes: per-subscription snapshot doc cap
# (over-budget subscribes 400, never silent drops), deliveries per
# sub per second (overflow resyncs, never queues), shared poller
# interval seconds, per-connection snapshot budget across subs.
# realtime_snapshot_docs = 5000
# realtime_events_per_sec = 200
# realtime_poll_secs = 2
# realtime_max_conn_docs = 20000
# Audit stream verbosity: off | auth | all (auth.* events only vs
# everything; unknown values warn + fall back to all).
# audit_level = "all"

# Firebase-style local issuance (cross-origin without browser-cookie
# surgery): login/refresh also return tokens in the JSON body
# ({uid, access_token, refresh_token, expires_in, token_type:"Bearer"}),
# and refresh/logout accept {refresh_token} in the body. Cookies are
# still set (dual-mode). local_cookies=false stops Set-Cookie entirely
# (pure-token mode) — requires token_response, and breaks the GitHub
# OAuth callback (redirect carries no body); both refused at boot.
# local_token_response = false
# local_cookies = true

# Path aliases (issue #5): short client shapes rewritten to regular
# endpoints — pure syntax sugar, no scripts. The rewritten request flows
# through the SAME auth/policy/limit as a direct call (policy applies to
# the TARGET). Exact segments + :param captures only (no regex);
# {param} slots in target; request query merges (request wins).
# Reloaded via POST /api/admin/reload (like the rest of this file).
# Empty (default) = zero behavior change.
# [[aliases]]
# pattern = "/api/alias/students/:sid/:pin"
# target_path = "/api/collections/students"
# target_query = "options={\"filters\":[{\"field\":\"sid\",\"op\":\"==\",\"value\":\"{sid}\"},{\"field\":\"pin\",\"op\":\"==\",\"value\":\"{pin}\"}],\"limit\":1}"

# Stage profiler: same as UB_WSTATS=1 / --wstats (GET /api/__wstats).
# wstats = false
# Internal per-driver benchmark (same as --benchmark): fixed shapes,
# auto-clean seeds, then exit without serving.
# benchmark = false

# TLS (both required; empty = plain http). DPoP scheme + Secure cookies follow automatically.
# tls_cert = "./cert.pem"
# tls_key = "./key.pem"

# Unix-domain socket: extra local-only listener next to TCP (absent = TCP
# only). Same app; nginx: `proxy_pass http://unix:/run/hakobackend/hako.sock;`
# (upstream keepalive works over it). Bypasses the TCP loopback pps cap that
# bounds the proxy path. Created mode 777 (nginx user must write). Unix-only:
# a Windows build refuses to start with sock set (no silent half-config).
# Changing it needs a restart (not hot-reloaded).
# sock = "/run/hakobackend/hako.sock"

# Plain-HTTP loopback companion (file-only, default true): with TLS on and
# the TLS bind outside loopback, plaintext is also served on
# 127.0.0.1:<same port> — testing, debugging, local microservices and
# reverse proxies with no cert flags. Loopback-only by construction, same
# app and gates. `plain_loopback = false` disables.
# plain_loopback = true

# Domain designation: serve ONLY these Host values (plus loopback, which
# always passes). Anything else is refused with 421 before limiter/auth.
# Empty = serve all Hosts (yesterday's default). Boot-time like listen.
# allowed_hosts = ["api.example.com"]

# Hako socket_sync peering (hako driver ONLY; other drivers refuse these
# keys at startup). Serve this instance and/or dial peers over unix
# sockets so N backends hold identical data (LWW converge, echo-safe).
# Dials retry in the background: boot order free, peer restarts self-heal.
# Absent = standalone (yesterday's default). Unix-only: a Windows build
# refuses to start with either set. Changing needs a restart.
# sync_serve = "/run/hakobackend/sync1.sock"
# sync_peer = ["/run/hakobackend/sync2.sock"]

# Gzip responses above 1 KB (same as --compress). Default OFF: this is a
# realtime backend (latency + CPU first); put compression on the edge
# proxy when bandwidth matters. Changing it needs a restart.
# compress = false

# Plain-TCP HTTP/2 (h2c, prior knowledge; default h1 = unchanged). Same app;
# multiplexing + HPACK helps header-heavy API traffic (Bearer JWTs). Ignored
# under TLS (ALPN already serves h2 there). Changing it needs a restart.
# http2 = false

# Loopback service key for a co-hosted consumer without user identity
# (e.g. sibling service reading ai_configs). Static Bearer, accepted ONLY
# from 127.0.0.1/::1 (socket peer, not X-Forwarded-For). Empty = off.
# Keys rotate without restart: edit + POST /api/admin/reload.
# [service]
# keys = ["<64-hex>"]            # or UB_SVC_KEYS env (comma-separated)
# allow = ["ai_configs:read"]    # slots "collection:read|write"; read=Get+List
"#;

// --- Admin introspection (issue #34) ---------------------------------
//
// One flat map is the single source for both admin endpoints: the reload
// response diffs two snapshots, and `GET /api/admin/config` serves the
// redacted copy. Built by hand (not derived) for two reasons: secrets are
// opt-in (a new `UbConfig` field cannot leak by default), and nested
// secret-bearing values (tailer room keys) are redacted by key name.

/// Keys `/api/admin/reload` actually applies to the running state.
///
/// Everything else is reported as `requires_restart` — an unknown/new key
/// defaults to the honest answer instead of being claimed as applied.
/// `rules` is absent on purpose: the policy file is watched by mtime and
/// applies without a reload, so it is reported under `watched` instead.
///
/// The engine-identity keys (`driver`, `data`, `databases`, the sync
/// settings, the TTL interval, the cluster tailer, the engine + cluster
/// knobs) are **absent on purpose** (#235): the reload does not reopen the
/// engine, so it cannot apply them. Reopening the engine means a second
/// writer on the same data dir — and the outgoing instance's late `Drop`
/// rewrites the WAL from its stale state, losing every write that came
/// after the reload. An engine-level change needs a restart, and the
/// reload says so.
pub const RELOADABLE: &[&str] = &[
    "embed",
    "auth",
    "audit_level",
    "limit_global",
    "limit_auth",
    "service_keys",
    "service_allow",
    "aliases",
    "indexes",
    "read_only",
    "hql_enabled",
    "max_batch_ops",
    "realtime_snapshot_docs",
    "realtime_events_per_sec",
    "realtime_poll_secs",
    "realtime_max_conn_docs",
];

/// Field names whose value is a secret, wherever they appear in the tree.
const SECRET_KEYS: &[&str] = &[
    "file_sign_secret",
    "room_key",
    "auth_token",
    "api_key",
    "jwt_secret",
];

/// Flat, complete view of a resolved config. Contains secrets — callers
/// must run [`config_public`] before sending it anywhere.
pub fn config_snapshot(cfg: &UbConfig) -> serde_json::Value {
    use serde_json::json;
    let tailer = match &cfg.cluster_tailer {
        None => serde_json::Value::Null,
        Some(ClusterTailer::Mesh { name, room_key, port }) => json!({
            "kind": "mesh", "name": name, "room_key": room_key, "port": port
        }),
        Some(ClusterTailer::Cloud {
            mode,
            client_id,
            auth_token,
            room_name,
            room_key,
            server_url,
            bind_addr,
        }) => json!({
            "kind": "cloud", "mode": mode, "client_id": client_id,
            "auth_token": auth_token, "room_name": room_name,
            "room_key": room_key, "server_url": server_url,
            "bind_addr": bind_addr
        }),
    };
    let aliases: Vec<serde_json::Value> = cfg
        .aliases
        .iter()
        .map(|a| {
            json!({
                "pattern": a.pattern,
                "target_path": a.target_path,
                "target_query": a.target_query
            })
        })
        .collect();
    let indexes: Vec<serde_json::Value> = cfg
        .indexes
        .iter()
        .map(|i| {
            json!({
                "collection": i.collection,
                "fields": i.fields,
                "name": i.name,
                "unique": i.unique,
                "kind": i.kind
            })
        })
        .collect();
    json!({
        "source": cfg.source,
        "host": cfg.host,
        "port": cfg.port,
        "driver": cfg.driver,
        "data": cfg.data,
        "rules": cfg.rules,
        "auth": cfg.auth,
        "admin_uids": cfg.admin_uids,
        "sock": cfg.sock,
        "plain_loopback": cfg.plain_loopback,
        "allowed_hosts": cfg.allowed_hosts,
        "cors_allowed_origins": cfg.cors_allowed_origins,
        "cookie_secure": cfg.cookie_secure,
        "cookie_samesite": cfg.cookie_samesite,
        "cookie_path": cfg.cookie_path,
        "cookie_domain": cfg.cookie_domain,
        "body_limit_mb": cfg.body_limit_mb,
        "hsts_max_age_secs": cfg.hsts_max_age_secs,
        "compress_min_bytes": cfg.compress_min_bytes,
        "ws_max_msg_kb": cfg.ws_max_msg_kb,
        "ws_max_subs": cfg.ws_max_subs,
        "csrf_origin_check": cfg.csrf_origin_check,
        "local_register": cfg.local_register,
        "local_password_min_length": cfg.local_password_min_length,
        "local_access_ttl_secs": cfg.local_access_ttl_secs,
        "local_refresh_ttl_secs": cfg.local_refresh_ttl_secs,
        "local_argon2_m_kb": cfg.local_argon2_m_kb,
        "local_argon2_t_cost": cfg.local_argon2_t_cost,
        "local_argon2_p_cost": cfg.local_argon2_p_cost,
        "login_max_attempts": cfg.login_max_attempts,
        "login_lockout_secs": cfg.login_lockout_secs,
        "read_only": cfg.read_only,
        "hql_enabled": cfg.hql_enabled,
        "ttl_sweep_secs": cfg.ttl_sweep_secs,
        "max_batch_ops": cfg.max_batch_ops,
        "file_dir": cfg.file_dir,
        "file_max_mb": cfg.file_max_mb,
        "file_max_batch": cfg.file_max_batch,
        "file_mime_allow": cfg.file_mime_allow,
        "file_sign_secret": cfg.file_sign_secret,
        "databases": cfg.databases,
        "realtime_snapshot_docs": cfg.realtime_snapshot_docs,
        "realtime_events_per_sec": cfg.realtime_events_per_sec,
        "realtime_poll_secs": cfg.realtime_poll_secs,
        "realtime_max_conn_docs": cfg.realtime_max_conn_docs,
        "audit_level": cfg.audit_level,
        "local_token_response": cfg.local_token_response,
        "local_cookies": cfg.local_cookies,
        "aliases": aliases,
        "sync_serve": cfg.sync_serve,
        "sync_peer": cfg.sync_peer,
        "cluster_tailer": tailer,
        "engine": serde_json::to_value(&cfg.engine).unwrap_or(serde_json::Value::Null),
        "embed": serde_json::to_value(&cfg.embed).unwrap_or(serde_json::Value::Null),
        "cluster": serde_json::to_value(&cfg.cluster).unwrap_or(serde_json::Value::Null),
        "public_url": cfg.public_url,
        "limit_global": cfg.limit_global,
        "limit_auth": cfg.limit_auth,
        "trust_proxy": cfg.trust_proxy,
        "coalesce_writes": cfg.coalesce_writes,
        "compress": cfg.compress,
        "wstats": cfg.wstats,
        "benchmark": cfg.benchmark,
        "tls_cert": cfg.tls_cert,
        "tls_key": cfg.tls_key,
        "http2": cfg.http2,
        "indexes": indexes,
        "service_keys": cfg.service_keys,
        "service_allow": cfg.service_allow
    })
}

/// Redacted copy of [`config_snapshot`]: service keys become a count,
/// every [`SECRET_KEYS`] value becomes `[set]` / `[unset]`.
pub fn config_public(snapshot: &serde_json::Value) -> serde_json::Value {
    fn walk(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    if SECRET_KEYS.contains(&key.as_str()) {
                        let set = child.as_str().is_some_and(|s| !s.is_empty());
                        *child = serde_json::json!(if set { "[set]" } else { "[unset]" });
                    } else {
                        walk(child);
                    }
                }
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    let mut out = snapshot.clone();
    walk(&mut out);
    if let Some(map) = out.as_object_mut() {
        if let Some(keys) = map.get("service_keys") {
            let count = keys.as_array().map(|a| a.len()).unwrap_or(0);
            map.insert("service_keys".into(), serde_json::json!({ "count": count }));
        }
    }
    out
}

/// Classify changed keys into `(applied, requires_restart)`, sorted.
pub fn reload_diff(
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> (Vec<String>, Vec<String>) {
    use std::collections::BTreeSet;
    let mut applied = BTreeSet::new();
    let mut restart = BTreeSet::new();
    if let (Some(old), Some(new)) = (before.as_object(), after.as_object()) {
        for key in old.keys().chain(new.keys()) {
            if old.get(key) != new.get(key) {
                if RELOADABLE.contains(&key.as_str()) {
                    applied.insert(key.clone());
                } else {
                    restart.insert(key.clone());
                }
            }
        }
    }
    (
        applied.into_iter().collect(),
        restart.into_iter().collect(),
    )
}

/// The snapshot the running state should remember after a reload: new
/// values for reloadable keys, the old values for everything else. Keeping
/// the old values means a `requires_restart` key stays reported on every
/// later reload until the process actually restarts.
pub fn applied_snapshot(before: &serde_json::Value, after: &serde_json::Value) -> serde_json::Value {
    let mut out = after.clone();
    if let (Some(old), Some(new)) = (before.as_object(), out.as_object_mut()) {
        for (key, value) in old {
            if !RELOADABLE.contains(&key.as_str()) {
                new.insert(key.clone(), value.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> Args {
        Args {
            config: None,
            driver: None,
            data: None,
            rules: None,
            auth: None,
            host: None,
            port: None,
            admin_uids: vec![],
            public_url: None,
            limit_global: None,
            limit_global_burst: None,
            limit_auth: None,
            limit_auth_burst: None,
            trust_proxy: false,
            tls_cert: None,
            tls_key: None,
            sock: None,
            allowed_hosts: vec![],
            cors_allowed_origins: vec![],
            body_limit_mb: None,
            sync_serve: None,
            sync_peer: vec![],
            http2: false,
            validate: false,
            print_default_config: false,
            coalesce_writes: false,
            no_local_register: false,
            read_only: false,
            no_hql: false,
            compress: false,
            wstats: false,
            benchmark: false,
        }
    }

    fn write_tmp(name: &str, content: &str) -> String {
        let p = std::env::temp_dir().join(name);
        std::fs::write(&p, content).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn embed_table_parses_into_resolved_config() {
        let f = write_tmp(
            "hakobackend_embed_test.toml",
            "driver = \"hako\"\n[embed]\nurl = \"http://127.0.0.1:7416\"\ndim = 384\ntimeout_ms = 2500\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        let emb = cfg.embed.clone().expect("[embed] must resolve");
        assert_eq!(emb.url.as_deref(), Some("http://127.0.0.1:7416"));
        assert_eq!(emb.dim, Some(384));
        assert_eq!(emb.timeout_ms, Some(2500));
        // Snapshot carries the section (no token exists to redact) and
        // reload treats it as applied (client rebuilds on reload).
        let snap = config_snapshot(&cfg);
        assert_eq!(snap["embed"]["url"], serde_json::json!("http://127.0.0.1:7416"));
        assert_eq!(snap["embed"]["dim"], serde_json::json!(384));
        assert!(RELOADABLE.contains(&"embed"));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn engine_table_parses_into_resolved_config() {
        let f = write_tmp(
            "hakobackend_engine_test.toml",
            "driver = \"hako\"\n[engine]\ndurability_mode = \"always\"\nquery_workers = 2\nbackground_maintenance = false\nlazy_collections = [\"arch-*\"]\nvalue_blob_threshold_bytes = 1048576\ngroup_commit_interval_ms = 7\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        let eng = cfg.engine.clone().expect("[engine] must resolve");
        assert_eq!(eng.durability_mode.as_deref(), Some("always"));
        assert_eq!(eng.query_workers, Some(2));
        assert_eq!(eng.background_maintenance, Some(false));
        assert_eq!(eng.lazy_collections.as_deref(), Some(["arch-*".to_string()].as_slice()));
        assert_eq!(eng.value_blob_threshold_bytes, Some(1_048_576));
        assert_eq!(eng.group_commit_interval_ms, Some(7));
        // Snapshot carries the table under `engine`; the reload does NOT
        // apply it (#235 — the drivers are not reopened on reload), so it
        // is reported as requiring a restart.
        let snap = config_snapshot(&cfg);
        assert_eq!(snap["engine"]["durability_mode"], serde_json::json!("always"));
        assert!(!RELOADABLE.contains(&"engine"));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn cluster_table_parses_into_resolved_config() {
        let f = write_tmp(
            "hakobackend_cluster_test.toml",
            "driver = \"hakocluster\"\ndata = \"./a.ub,./b.ub\"\n[cluster]\ndurability_mode = \"always\"\ngroup_commit_interval_ms = 9\nstagger = \"per_instance\"\nper_instance_intervals = [5, 7]\nmax_replica_lag_versions = 0\nsock_dir = \"/tmp/cluster.socks\"\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        let knobs = cfg.cluster.clone().expect("[cluster] must resolve");
        assert_eq!(knobs.durability_mode.as_deref(), Some("always"));
        assert_eq!(knobs.group_commit_interval_ms, Some(9));
        assert_eq!(knobs.stagger.as_deref(), Some("per_instance"));
        assert_eq!(knobs.per_instance_intervals.as_deref(), Some([5, 7].as_slice()));
        assert_eq!(knobs.max_replica_lag_versions, Some(0));
        assert_eq!(knobs.sock_dir.as_deref(), Some("/tmp/cluster.socks"));
        let snap = config_snapshot(&cfg);
        assert_eq!(snap["cluster"]["durability_mode"], serde_json::json!("always"));
        // The engine knobs are NOT reloadable (#235): the reload does not
        // reopen the engine, so a change needs a restart.
        assert!(!RELOADABLE.contains(&"cluster"));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn cluster_tailer_mesh_parses_and_validates() {
        let f = write_tmp(
            "hakobackend_tailer_test.toml",
            "driver = \"hakocluster\"\ndata = \"./a.ub,./b.ub\"\n[cluster.tailer_mesh]\nname = \"box-a\"\nroom_key = \"s3cret\"\nport = 17891\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        match &cfg.cluster_tailer {
            Some(ClusterTailer::Mesh { name, port, .. }) => {
                assert_eq!(name, "box-a");
                assert_eq!(*port, 17891);
            }
            other => panic!("expected mesh tailer, got {other:?}"),
        }
        assert!(validate(&cfg).is_ok());
        let _ = std::fs::remove_file(f);
    }

    #[test]
    #[should_panic(expected = "exclusive")]
    fn cluster_tailer_rejects_both_lanes_at_resolve() {
        let f = write_tmp(
            "hakobackend_tailer_both_test.toml",
            "driver = \"hakocluster\"\ndata = \"./a.ub\"\n[cluster.tailer_mesh]\nname = \"b\"\nroom_key = \"k\"\nport = 1\n[cluster.tailer_cloud]\nmode = \"client\"\nclient_id = \"b\"\nauth_token = \"t\"\nroom_name = \"r\"\nroom_key = \"k\"\nserver_url = \"ws://x\"\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let _ = resolve(&a);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn cluster_tailer_rejects_wrong_driver_at_validate() {
        // Single lane on a non-cluster driver: resolve ok, validate refuses.
        let f2 = write_tmp(
            "hakobackend_tailer_driver_test.toml",
            "driver = \"sqlite\"\ndata = \"./x.db\"\n[cluster.tailer_mesh]\nname = \"b\"\nroom_key = \"k\"\nport = 1\n",
        );
        let mut a2 = args();
        a2.config = Some(f2.clone());
        let cfg2 = resolve(&a2);
        assert!(validate(&cfg2).is_err());
        let _ = std::fs::remove_file(f2);
    }

    #[test]
    fn presedensi_flag_menang_atas_file() {        let f = write_tmp("hakobackend_cli_test.toml", "port = 1111\ndriver = \"hako\"\n");
        let mut a = args();
        a.config = Some(f.clone());
        a.port = Some(8080);
        let cfg = resolve(&a);
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.driver, "hako");
        assert_eq!(cfg.host, "0.0.0.0");
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn legacy_alias_still_read() {
        let f = write_tmp(
            "hakobackend_legacy_test.toml",
            // Exact legacy layout (policy_file under [database]).
            "[server]\nlisten = \"127.0.0.1:4040\"\n[database]\ndriver = \"hako\"\npath = \"./x.ub\"\npolicy_file = \"./r.toml\"\n",        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert_eq!(cfg.listen(), "127.0.0.1:4040");
        assert_eq!(cfg.data, "./x.ub");
        assert_eq!(cfg.rules.as_deref(), Some("./r.toml"));
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn sock_opsional_file_dan_flag() {
        // Absent = TCP only (yesterday's default).
        assert_eq!(resolve(&args()).sock, None);
        // File sets it.
        let f = write_tmp("hakobackend_sock_test.toml", "sock = \"/tmp/hako-test.sock\"\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert_eq!(resolve(&a).sock.as_deref(), Some("/tmp/hako-test.sock"));
        // Flag wins over file.
        a.sock = Some("/tmp/hako-flag.sock".into());
        assert_eq!(resolve(&a).sock.as_deref(), Some("/tmp/hako-flag.sock"));
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn sync_opsional_file_dan_flag() {
        // Absent = no peering (yesterday's default).
        let cfg = resolve(&args());
        assert_eq!(cfg.sync_serve, None);
        assert!(cfg.sync_peer.is_empty());
        // File sets both.
        let f = write_tmp(
            "hakobackend_sync_test.toml",
            "sync_serve = \"/tmp/s1.sock\"\nsync_peer = [\"/tmp/s2.sock\"]\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert_eq!(cfg.sync_serve.as_deref(), Some("/tmp/s1.sock"));
        assert_eq!(cfg.sync_peer, vec!["/tmp/s2.sock".to_string()]);
        // Flags win over file (peers append).
        a.sync_serve = Some("/tmp/flag.sock".into());
        a.sync_peer = vec!["/tmp/s3.sock".into()];
        let cfg = resolve(&a);
        assert_eq!(cfg.sync_serve.as_deref(), Some("/tmp/flag.sock"));
        assert_eq!(
            cfg.sync_peer,
            vec!["/tmp/s2.sock".to_string(), "/tmp/s3.sock".to_string()]
        );
        let _ = std::fs::remove_file(f);
    }

    #[test]
    #[should_panic(expected = "failed to parse")]
    fn unknown_service_key_fails_loud_not_silent() {
        // Regression: a misplaced key inside [service] (e.g. sync_serve
        // appended at EOF) used to vanish silently. Explicit configs panic.
        let f = write_tmp(
            "hakobackend_svc_typo_test.toml",
            "[service]\nallow = []\nsync_serve = \"/tmp/x.sock\"\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let _ = resolve(&a);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn svc_scope_database_vocabulary() {
        // A scope names a policy namespace: bare = the default database,
        // dotted = that named database (#222).
        assert_eq!(scope_db("users:read"), None);
        assert_eq!(scope_db("users:write"), None);
        assert_eq!(scope_db("app1.users:read"), Some("app1"));
        assert_eq!(scope_db("app1.posts/p1:read"), Some("app1"));
        assert_eq!(scope_db(".users:read"), None);
        // A scope naming an unconfigured database can never match.
        let scopes = vec![
            "users:read".to_string(),
            "app1.users:read".to_string(),
            "app2.posts:write".to_string(),
        ];
        let dbs = ["app1".to_string()].into_iter().collect();
        assert_eq!(
            scopes_with_unknown_db(&scopes, &dbs),
            vec!["app2.posts:write"]
        );
        let dbs = ["app1".to_string(), "app2".to_string()].into_iter().collect();
        assert!(scopes_with_unknown_db(&scopes, &dbs).is_empty());
    }

    #[test]
    fn allowed_hosts_file_dan_flag_append() {
        // Absent = serve all Hosts.
        assert!(resolve(&args()).allowed_hosts.is_empty());
        let f = write_tmp(
            "hakobackend_hosts_test.toml",
            "allowed_hosts = [\"api.example.com\"]\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        assert_eq!(resolve(&a).allowed_hosts, vec!["api.example.com".to_string()]);
        // Flags append to the file base.
        a.allowed_hosts = vec!["other.example".into()];
        assert_eq!(
            resolve(&a).allowed_hosts,
            vec!["api.example.com".to_string(), "other.example".to_string()]
        );
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn http2_opsional_default_h1() {
        // Absent = h1 (zero behavior change).
        assert!(!resolve(&args()).http2);
        let f = write_tmp("hakobackend_h2_test.toml", "http2 = true\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(resolve(&a).http2);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn vital_defaults_match_today() {
        // Every new knob defaults to today's hardcoded behavior.
        let cfg = resolve(&args());
        assert!(cfg.cors_allowed_origins.is_empty());
        assert!(cfg.cookie_secure);
        assert_eq!(cfg.cookie_samesite, "Strict");
        assert_eq!(cfg.cookie_path, "/");
        assert!(cfg.cookie_domain.is_none());
        assert_eq!(cfg.body_limit_mb, 8);
        assert_eq!(cfg.hsts_max_age_secs, 31_536_000);
        assert_eq!(cfg.compress_min_bytes, 1024);
        assert_eq!(cfg.ws_max_msg_kb, 1024);
        assert_eq!(cfg.ws_max_subs, 100);
        // File overrides stick.
        let f = write_tmp(
            "hakobackend_vital_test.toml",
            "cors_allowed_origins = [\"https://a.example\"]\ncookie_secure = false\ncookie_samesite = \"Lax\"\nbody_limit_mb = 16\nhsts_max_age_secs = 0\nws_max_subs = 10\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert_eq!(cfg.cors_allowed_origins, vec!["https://a.example".to_string()]);
        assert!(!cfg.cookie_secure);
        assert_eq!(cfg.cookie_samesite, "Lax");
        assert_eq!(cfg.body_limit_mb, 16);
        assert_eq!(cfg.hsts_max_age_secs, 0);
        assert_eq!(cfg.ws_max_subs, 10);
        // Flags append (cors) / win (body).
        a.cors_allowed_origins = vec!["https://b.example".into()];
        a.body_limit_mb = Some(32);
        let cfg = resolve(&a);
        assert_eq!(
            cfg.cors_allowed_origins,
            vec!["https://a.example".to_string(), "https://b.example".to_string()]
        );
        assert_eq!(cfg.body_limit_mb, 32);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn auth_hardening_defaults_and_overrides() {
        // Defaults = today's behavior (open register, min 8, no lockout).
        let cfg = resolve(&args());
        assert!(cfg.local_register);
        assert_eq!(cfg.local_password_min_length, 8);
        assert_eq!((cfg.local_access_ttl_secs, cfg.local_refresh_ttl_secs), (600, 30 * 86400));
        assert_eq!((cfg.local_argon2_m_kb, cfg.local_argon2_t_cost, cfg.local_argon2_p_cost), (19456, 2, 1));
        assert_eq!((cfg.login_max_attempts, cfg.login_lockout_secs), (0, 300));
        // File closes register + tightens policy + enables lockout.
        let f = write_tmp(
            "hakobackend_authn_test.toml",
            "local_register = false\nlocal_password_min_length = 12\nlogin_max_attempts = 5\nlogin_lockout_secs = 120\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert!(!cfg.local_register);
        assert_eq!(cfg.local_password_min_length, 12);
        assert_eq!((cfg.login_max_attempts, cfg.login_lockout_secs), (5, 120));
        // Flag closes too (file stays open).
        let mut a2 = args();
        a2.no_local_register = true;
        assert!(!resolve(&a2).local_register);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn ops_followup_defaults_and_overrides() {
        // Defaults = today's hardcoded behavior (issue #4).
        let cfg = resolve(&args());
        assert!(!cfg.read_only);
        assert_eq!(cfg.ttl_sweep_secs, 300);
        assert_eq!(cfg.max_batch_ops, 1000);
        assert_eq!(
            (
                cfg.realtime_snapshot_docs,
                cfg.realtime_events_per_sec,
                cfg.realtime_poll_secs,
                cfg.realtime_max_conn_docs
            ),
            (5000, 200, 2, 20_000)
        );
        assert_eq!(cfg.audit_level, "all");
        // File overrides stick, including sweeper-off.
        let f = write_tmp(
            "hakobackend_ops_test.toml",
            "read_only = true\nttl_sweep_secs = 0\nmax_batch_ops = 50\nrealtime_snapshot_docs = 100\nrealtime_events_per_sec = 10\nrealtime_poll_secs = 5\nrealtime_max_conn_docs = 1000\naudit_level = \"auth\"\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert!(cfg.read_only);
        assert_eq!(cfg.ttl_sweep_secs, 0);
        assert_eq!(cfg.max_batch_ops, 50);
        assert_eq!(
            (
                cfg.realtime_snapshot_docs,
                cfg.realtime_events_per_sec,
                cfg.realtime_poll_secs,
                cfg.realtime_max_conn_docs
            ),
            (100, 10, 5, 1000)
        );
        assert_eq!(cfg.audit_level, "auth");
        // Flag flips read_only without the file.
        let mut a2 = args();
        a2.read_only = true;
        assert!(resolve(&a2).read_only);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn hql_enabled_defaults_on_file_and_flag_close_it() {
        // Default open (back-compat); reloadable like read_only.
        assert!(resolve(&args()).hql_enabled);
        assert!(RELOADABLE.contains(&"hql_enabled"));
        let f = write_tmp("hakobackend_hqlcfg_test.toml", "hql_enabled = false\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(!resolve(&a).hql_enabled);
        let _ = std::fs::remove_file(f);
        let mut a2 = args();
        a2.no_hql = true;
        assert!(!resolve(&a2).hql_enabled);
    }

    #[test]
    fn file_endpoints_and_references() {
        // Defaults: files off, batch 1, images+pdf, no secret.
        let cfg = resolve(&args());
        assert!(cfg.file_dir.is_none());
        assert_eq!(cfg.file_max_mb, 8);
        assert_eq!(cfg.file_max_batch, 1);
        assert!(cfg.file_sign_secret.is_empty());
        assert!(cfg.file_mime_allow.contains(&"image/png".to_string()));
        // Floor enforced like max_batch_ops.
        let f = write_tmp("hakobackend_file0_test.toml", "file_max_batch = 0\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(validate(&resolve(&a)).is_err());
        let _ = std::fs::remove_file(f);
        // Fragments merge after inline (inline wins = matched first).
        let fa = write_tmp(
            "hakobackend_aliasfrag_test.toml",
            "[[aliases]]\npattern = \"/api/alias/x\"\ntarget_path = \"/api/files/y\"\n",
        );
        let fi = write_tmp(
            "hakobackend_indexfrag_test.toml",
            "[[indexes]]\ncollection = \"avatars\"\nfields = [\"file.sha256\"]\n",
        );
        let f = write_tmp(
            "hakobackend_file_test.toml",
            &format!(
                "file_dir = \"/tmp/ub_files_test\"\nfile_max_mb = 16\nfile_max_batch = 3\nfile_sign_secret = \"s\"\nalias_file = '{fa}'\nindex_file = '{fi}'\n[[aliases]]\npattern = \"/api/alias/w\"\ntarget_path = \"/api/collections/w\"\n"
            ),
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert_eq!(cfg.file_dir.as_deref(), Some("/tmp/ub_files_test"));
        assert_eq!((cfg.file_max_mb, cfg.file_max_batch), (16, 3));
        assert_eq!(cfg.file_sign_secret, "s");
        assert_eq!(cfg.aliases.len(), 2);
        // Inline first, fragment second.
        assert!(cfg.aliases[0].pattern.contains("/api/alias/w"));
        assert!(cfg.aliases[1].pattern.contains("/api/alias/x"));
        assert_eq!(cfg.indexes.len(), 1);
        assert!(validate(&cfg).is_ok());
        let _ = std::fs::remove_file(f);
        let _ = std::fs::remove_file(fa);
        let _ = std::fs::remove_file(fi);
    }

        #[test]
    fn multidb_databases_validate() {
        // Absent = single-db, no constraint.
        assert!(validate(&resolve(&args())).is_ok());
        // Embedded drivers accept [databases] (#164): each entry opens
        // its own instance (default driver here is hako via resolve).
        let f = write_tmp("hakobackend_db_test.toml", "[databases]\napp1 = \"x.ub\"\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(validate(&resolve(&a)).is_ok());
        let _ = std::fs::remove_file(f);
        // Name gate + `default` reservation (any driver).
        for bad in ["[databases]\n\"a/b\" = \"x\"\n", "[databases]\n__x = \"x\"\n", "[databases]\ndefault = \"x\"\n"] {
            let f = write_tmp("hakobackend_db2_test.toml", bad);
            let mut a = args();
            a.config = Some(f.clone());
            a.driver = Some("postgres".into());
            assert!(validate(&resolve(&a)).is_err(), "accepted: {bad}");
            let _ = std::fs::remove_file(f);
        }
        // Postgres + well-formed entries passes validation (live open
        // is a different step, needs a server).
        let f = write_tmp("hakobackend_db3_test.toml", "[databases]\napp1 = \"postgres://u@/a\"\n");
        let mut a = args();
        a.config = Some(f.clone());
        a.driver = Some("postgres".into());
        let cfg = resolve(&a);
        assert!(validate(&cfg).is_ok());
        assert_eq!(cfg.databases.get("app1").map(|e| e.data()), Some("postgres://u@/a"));
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn token_modes_validate_at_config() {        // Defaults: cookies only (today's shape).
        let cfg = resolve(&args());
        assert!(!cfg.local_token_response && cfg.local_cookies);
        assert!(validate_local_modes(&cfg).is_ok());
        // Dual-mode ok; pure-token ok.
        let f = write_tmp("hakobackend_token_test.toml", "local_token_response = true\n");
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert!(cfg.local_token_response && cfg.local_cookies);
        assert!(validate_local_modes(&cfg).is_ok());
        let f2 = write_tmp(
            "hakobackend_token2_test.toml",
            "local_token_response = true\nlocal_cookies = false\n",
        );
        let mut b = args();
        b.config = Some(f2.clone());
        assert!(validate_local_modes(&resolve(&b)).is_ok());
        // Cookies off without tokens: useless login, refused.
        let f3 = write_tmp("hakobackend_token3_test.toml", "local_cookies = false\n");
        let mut c = args();
        c.config = Some(f3.clone());
        assert!(validate_local_modes(&resolve(&c)).is_err());
        let _ = std::fs::remove_file(f);
        let _ = std::fs::remove_file(f2);
        let _ = std::fs::remove_file(f3);
    }

    #[test]
    fn validate_menolak_driver_asing() {
        let mut a = args();
        a.driver = Some("oracle".into());
        a.config = Some(write_tmp("hakobackend_empty_test.toml", ""));
        let cfg = resolve(&a);
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn databases_table_entry_policy_file() {
        // #172: [databases] entries accept {data, policy_file} tables;
        // plain strings stay Path entries.
        let f = write_tmp(
            "hakobackend_dbtable_test.toml",
            "[databases]\napp2 = { data = \"./app2.ub\", policy_file = \"./app2.toml\" }\napp3 = \"./app3.ub\"\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        a.driver = Some("hako".into());
        let cfg = resolve(&a);
        assert!(validate(&cfg).is_ok());
        assert_eq!(cfg.databases["app2"].data(), "./app2.ub");
        assert_eq!(cfg.databases["app2"].policy_file(), Some("./app2.toml"));
        assert_eq!(cfg.databases["app3"].data(), "./app3.ub");
        assert_eq!(cfg.databases["app3"].policy_file(), None);
        // Empty data in a table entry refuses at boot.
        let f2 = write_tmp("hakobackend_dbtable2_test.toml", "[databases]\napp2 = { data = \"\", policy_file = \"./x.toml\" }\n");
        let mut a = args();
        a.config = Some(f2.clone());
        a.driver = Some("hako".into());
        assert!(validate(&resolve(&a)).is_err());
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&f2);
    }

    #[test]
    fn validate_multidb_embedded_dan_sync() {
        // #164: hako/sqlite + [databases] boots (each entry its own
        // instance); sync flags + extras refuse (single-db topology).
        let f = write_tmp("hakobackend_multidb_test.toml", "[databases]\napp2 = \"./app2.ub\"\n");
        let mut a = args();
        a.config = Some(f.clone());
        a.driver = Some("hako".into());
        assert!(validate(&resolve(&a)).is_ok(), "hako + [databases] must validate");
        let mut a = args();
        a.config = Some(f.clone());
        a.driver = Some("sqlite".into());
        assert!(validate(&resolve(&a)).is_ok(), "sqlite + [databases] must validate");
        let f2 = write_tmp("hakobackend_multidb_sync_test.toml", "sync_serve = \"/tmp/x.sock\"\n[databases]\napp2 = \"./app2.ub\"\n");
        let mut a = args();
        a.config = Some(f2.clone());
        a.driver = Some("hako".into());
        assert!(validate(&resolve(&a)).is_err(), "sync + [databases] must refuse at boot");
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&f2);
    }

    #[test]
    fn validate_menolak_knob_nol() {
        // Zero poll interval / batch cap can never serve: refuse at boot.
        let f = write_tmp("hakobackend_nol_test.toml", "realtime_poll_secs = 0\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(validate(&resolve(&a)).is_err());
        let f = write_tmp("hakobackend_nol_test.toml", "max_batch_ops = 0\n");
        let mut a = args();
        a.config = Some(f.clone());
        assert!(validate(&resolve(&a)).is_err());
        // Defaults validate clean.
        assert!(validate(&resolve(&args())).is_ok());
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn wstats_benchmark_flag_file_env() {
        // Defaults off.
        let cfg = resolve(&args());
        assert!(!cfg.wstats && !cfg.benchmark);
        // Flag wins.
        let mut a = args();
        a.wstats = true;
        a.benchmark = true;
        let cfg = resolve(&a);
        assert!(cfg.wstats && cfg.benchmark);
        // File enables when flags off.
        let f = write_tmp("hakobackend_diag_test.toml", "wstats = true\nbenchmark = true\n");
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert!(cfg.wstats && cfg.benchmark);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn indexes_decl_validasi() {
        let f = write_tmp(
            "hakobackend_indexes_test.toml",
            "[[indexes]]\ncollection = \"posts\"\nfields = [\"age\", \"title\"]\nkind = \"composite\"\n\n[[indexes]]\ncollection = \"x\"\nfields = []\n",
        );
        let mut a = args();
        a.config = Some(f.clone());
        let cfg = resolve(&a);
        assert_eq!(cfg.indexes.len(), 2);
        assert!(cfg.indexes[0].validate().is_ok());
        assert_eq!(cfg.indexes[0].validate().unwrap().kind, hakobackend_core::IndexKind::Composite);
        assert!(cfg.indexes[1].validate().is_err());
        assert!(validate(&cfg).is_err());
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn admin_uids_flag_dan_file() {
        let cfg = resolve(&args());
        assert!(cfg.admin_uids.is_empty());
        let mut a = args();
        a.admin_uids = vec!["local:root".into(), "github:7".into()];
        let cfg = resolve(&a);
        assert_eq!(cfg.admin_uids, vec!["local:root", "github:7"]);
        let f = write_tmp("hakobackend_admin_test.toml", "admin_uids = [\"local:f\"]\n");
        let mut a = args();
        a.config = Some(f.clone());
        a.admin_uids = vec!["local:g".into()];
        let cfg = resolve(&a);
        assert_eq!(cfg.admin_uids, vec!["local:f", "local:g"]);
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn config_snapshot_redacts_and_reload_diff_classifies() {
        let mut old = resolve(&args());
        old.driver = "hako".into();
        old.admin_uids = vec!["local:a".into()];
        let mut new = old.clone();
        new.driver = "hakocluster".into(); // restart-only (#235: no reopen)
        new.admin_uids = vec!["local:b".into()]; // restart-only
        new.rules = Some("./policy.toml".into()); // watched, not reloadable
        new.read_only = !old.read_only; // reloadable
        let (applied, restart) =
            reload_diff(&config_snapshot(&old), &config_snapshot(&new));
        assert_eq!(applied, vec!["read_only"]);
        assert_eq!(restart, vec!["admin_uids", "driver", "rules"]);

        // A restart-only change stays reported until a real restart: the
        // remembered snapshot keeps the old value for those keys.
        let remembered = applied_snapshot(&config_snapshot(&old), &config_snapshot(&new));
        let (applied, restart) = reload_diff(&remembered, &config_snapshot(&new));
        assert!(applied.is_empty());
        assert_eq!(restart, vec!["admin_uids", "driver", "rules"]);

        // Nothing changed -> both buckets empty.
        let (applied, restart) =
            reload_diff(&config_snapshot(&old), &config_snapshot(&old));
        assert!(applied.is_empty() && restart.is_empty());

        // Secrets never survive the public view, including nested ones.
        let mut cfg = new;
        cfg.service_keys = vec!["deadbeef".into(), "cafebabe".into()];
        cfg.file_sign_secret = "topsecret".into();
        cfg.cluster_tailer = Some(ClusterTailer::Mesh {
            name: "n".into(),
            room_key: "roomsecret".into(),
            port: 9000,
        });
        let public = config_public(&config_snapshot(&cfg));
        let text = public.to_string();
        for secret in ["deadbeef", "cafebabe", "topsecret", "roomsecret"] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
        assert_eq!(public["service_keys"]["count"], 2);
        assert_eq!(public["file_sign_secret"], "[set]");
        assert_eq!(public["cluster_tailer"]["room_key"], "[set]");
    }
}
