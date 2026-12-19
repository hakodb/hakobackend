//! realtime: WS + SSE fan-out over `Database::subscribe` (watch), polling,
//! or the gateway write-path bus.
//!
//! Three lanes feed the same per-subscription snapshot pipeline:
//! - BUS (fastest): every committed gateway write emits a `Change`
//!   (legacy `triggerLocalChange` pattern — zero DB cost, microsecond
//!   latency). External/foreign writes are invisible here by design.
//! - DRIVER PUSH: `Database::subscribe` feeds (hako watch
//!   changefeeds), one per collection shared by all subscribers.
//! - POLL (slowest, always on): one `list` per collection per tick shared
//!   by all polling subscriptions; catches external writes and heals
//!   anything the faster lanes missed.
//!
//! Lanes converge idempotently: a change already in the snapshot with
//! identical content is not redelivered, and a poll tick that misses a
//! just-committed doc verifies candidate-removes with a targeted `get`
//! before emitting (a stale list can no longer resurrect-then-drop).
//! The single source of truth for add/change/remove classification is the
//! per-subscription SNAPSHOT + full option matching (filter + cursor) — the
//! legacy `changeHandler` pattern. Policy: `List` gate at subscribe,
//! per-document `Get` at delivery (unknown document = rule with None resource).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use hakobackend_core::{AppError, AuthContext, Change, ChangeKind, Database, Doc, Method, QueryOptions};
use hakobackend_policy::PolicyFile;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

/// One poller task per (db, collection), shared by all polling
/// subscriptions: a single `list` per tick no matter how many watchers.
/// Registry entry; the task prunes itself once the last receiver is gone.
static POLLERS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, tokio::sync::broadcast::Sender<Vec<Doc>>>>> =
    std::sync::OnceLock::new();

/// Gateway write-path bus (legacy `triggerLocalChange` pattern): one
/// broadcast channel per STORED collection. Write paths `emit` after a
/// successful commit; subscriptions drain it into the same snapshot
/// pipeline as watch/poll (idempotent — see `ingest_change`).
/// No receiver = no work: `emit` is a map lookup when nobody listens.
/// Dead senders are evicted on emit and replaced on next subscribe.
static BUS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, tokio::sync::broadcast::Sender<Change>>>> =
    std::sync::OnceLock::new();

/// Publish a committed gateway write. Fire-and-forget: lagged receivers
/// resync via poll instead of blocking writers.
pub fn emit(collection: &str, change: Change) {
    let Some(bus) = BUS.get() else { return };
    let mut reg = bus.lock().unwrap();
    match reg.get(collection) {
        Some(tx) if tx.receiver_count() > 0 => {
            let _ = tx.send(change);
        }
        Some(_) => {
            reg.remove(collection);
        }
        None => {}
    }
}

/// Subscribe to the bus lane for one stored collection.
async fn bus_stream(collection: &str) -> tokio::sync::broadcast::Receiver<Change> {
    let reg = BUS.get_or_init(Default::default);
    {
        let reg = reg.lock().unwrap();
        if let Some(tx) = reg.get(collection) {
            if tx.receiver_count() > 0 {
                return tx.subscribe();
            }
        }
    }
    let (tx, rx0) = tokio::sync::broadcast::channel(256);
    reg.lock().unwrap().insert(collection.to_string(), tx);
    rx0
}

/// Subscribe to the shared poller for one collection, spawning it on first
/// use. Each tick carries the FULL doc list (unfiltered — subscribers apply
/// their own filters when diffing), so a missed tick self-heals on the next.
async fn shared_poll_stream(
    db: Arc<dyn Database>,
    collection: &str,
    poll_secs: u64,
) -> tokio::sync::broadcast::Receiver<Vec<Doc>> {
    let key = format!("{:p}/{collection}", Arc::as_ptr(&db));
    {
        let reg = POLLERS.get_or_init(Default::default).lock().unwrap();
        if let Some(tx) = reg.get(&key) {
            if tx.receiver_count() > 0 {
                return tx.subscribe();
            }
        }
    }
    let (tx, rx0) = tokio::sync::broadcast::channel(4);
    let txc = tx.clone();
    let dbc = db.clone();
    let coll = collection.to_string();
    let keyc = key.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs.max(1)));
        loop {
            tick.tick().await;
            if txc.receiver_count() == 0 {
                if let Some(reg) = POLLERS.get() {
                    reg.lock().unwrap().remove(&keyc);
                }
                return;
            }
            let docs = dbc.list(&coll, &QueryOptions::default()).await.unwrap_or_default();
            let _ = txc.send(docs);
        }
    });
    POLLERS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .insert(key, tx);
    rx0
}

/// Polling interval for drivers without watch (single-instance; Redis fan-out follows).
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Snapshot guard: a filtered universe bigger than this is rejected so one
/// greedy subscription can't OOM the server (narrow with filters instead).
pub const MAX_SNAPSHOT_DOCS: usize = 5000;
/// Fan-out guard: deliveries per subscription per second; overflow resyncs
/// the snapshot instead of queueing unboundedly.
pub const MAX_EVENTS_PER_SEC: u64 = 200;
/// Subscription budget per WS connection: 100 subs × 5000-doc snapshots
/// would be ~500k docs on one socket without this.
pub const MAX_CONN_SNAPSHOT_DOCS: usize = 20_000;
/// Aggregate reduce guard: sum/avg list into RAM — refuse past this.
pub const MAX_AGG_SCAN_DOCS: u64 = 50_000;

/// Tunable realtime guards (config `realtime_*`, issue #4). Cloned per
/// subscription from AppState (Copy-small); reload swaps the source, and
/// already-running pollers keep their spawn-time interval until churn.
/// `Default` = the legacy constants above (zero behavior change).
#[derive(Debug, Clone, Copy)]
pub struct RtCaps {
    /// Per-subscription snapshot doc cap (over-budget subscribes 400).
    pub snapshot_docs: usize,
    /// Deliveries per sub per second (overflow resyncs, never queues).
    pub events_per_sec: u64,
    /// Shared poller interval seconds (drivers without watch).
    pub poll_secs: u64,
    /// Per-connection snapshot doc budget across all subs (handler-side).
    pub max_conn_docs: usize,
}

impl Default for RtCaps {
    fn default() -> Self {
        Self {
            snapshot_docs: MAX_SNAPSHOT_DOCS,
            events_per_sec: MAX_EVENTS_PER_SEC,
            poll_secs: POLL_INTERVAL.as_secs(),
            max_conn_docs: MAX_CONN_SNAPSHOT_DOCS,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubSpec {
    pub collection: String,
    #[serde(default)]
    pub options: QueryOptions,
    #[serde(default)]
    pub group: bool,
    /// Multidatabase (issue #13): bare collection + this db select the
    /// namespace. Absent = default. Validated in subscribe().
    #[serde(default)]
    pub db: String,
}

#[derive(Debug, Clone)]
pub struct OutEvent {
    pub kind: ChangeKind,
    pub doc: Option<Doc>,
}

/// Wire shape to WS/SSE (kind as string).
#[derive(Debug, Clone, Serialize)]
pub struct WireEvent {
    pub kind: &'static str,
    pub doc: Option<Doc>,
}

impl OutEvent {
    pub fn wire(&self) -> WireEvent {
        WireEvent {
            kind: match self.kind {
                ChangeKind::Add => "add",
                ChangeKind::Change => "change",
                ChangeKind::Remove => "remove",
            },
            doc: self.doc.clone(),
        }
    }
}

/// Max subscription lifetime (#139 M3): aligns with the default
/// access-token TTL scale; streams close at the bound and clients
/// reconnect (re-authenticating) — a revoked/expired token's window
/// is capped at this even though auth itself is resolved at upgrade.
const SUB_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(600);

pub struct Subscription {
    pub rx: tokio::sync::mpsc::UnboundedReceiver<OutEvent>,
    handle: tokio::task::JoinHandle<()>,
    /// Snapshot size at subscribe time (per-connection budgeting).
    pub snapshot_docs: usize,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// `posts_revisions` / `posts/revisions` match group `revisions`
/// (legacy `matchesGroupTable` parity).
pub fn matches_group(table: &str, target: &str) -> bool {
    table == target || table.ends_with(&format!("/{target}")) || table.ends_with(&format!("_{target}"))
}

fn matches_full(doc: &Doc, q: &QueryOptions) -> bool {
    hakobackend_core::conformance::doc_matches_options(doc, q) && hakobackend_core::conformance::matches_cursor(doc, q)
}

/// Options for snapshot: filters only (no limit/cursor/offset — diff needs the universe).
fn snapshot_options(q: &QueryOptions) -> QueryOptions {
    QueryOptions { filters: q.filters.clone(), ..Default::default() }
}

/// Flood guard: counts deliveries per 1 s window; when the cap trips the
/// caller resyncs the snapshot (drop the burst, keep consistency).
struct RateGate {
    window: tokio::time::Instant,
    count: u64,
    cap: u64,
}

impl RateGate {
    fn new(cap: u64) -> Self {
        Self { window: tokio::time::Instant::now(), count: 0, cap }
    }

    fn observe(&mut self, n: u64) -> bool {
        let now = tokio::time::Instant::now();
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.count = 0;
        }
        self.count += n;
        self.count > self.cap
    }
}

/// Re-list one collection into the snapshot (lag/flood recovery).
async fn resync_collection(
    db: &Arc<dyn Database>,
    snap_q: &QueryOptions,
    snapshot: &mut HashMap<String, Doc>,
    bus: &str,
    stored: &str,
) {
    if let Ok(docs) = db.list(stored, snap_q).await {
        let prefix = format!("{bus}\0");
        snapshot.retain(|k, _| !k.starts_with(&prefix));
        for doc in docs {
            snapshot.insert(format!("{bus}\0{}", doc.id), doc);
        }
    }
}
/// Transition classification (legacy changeHandler parity): (old_match, new_match).
fn transition(old_match: bool, new_match: bool) -> Option<ChangeKind> {
    match (old_match, new_match) {
        (false, true) => Some(ChangeKind::Add),
        (true, false) => Some(ChangeKind::Remove),
        (true, true) => Some(ChangeKind::Change),
        (false, false) => None,
    }
}

/// Stored collection name → logical name for policy evaluation.
fn logical_name<'a>(map: &'a HashMap<String, String>, stored: &'a str) -> &'a str {
    map.get(stored).map(|s| s.as_str()).unwrap_or(stored)
}

/// Open subscription: List gate → snapshot → per-collection watch/poll source.
/// Single-user backend: collection names pass through (no tenant prefix).
pub async fn subscribe(
    db: Arc<dyn Database>,
    policy: Arc<PolicyFile>,
    auth: Option<AuthContext>,
    spec: SubSpec,
    caps: RtCaps,
) -> Result<Subscription, AppError> {
    if !hakobackend_core::valid_collection_path(&spec.collection) {
        return Err(AppError::BadRequest("invalid collection name".into()));
    }
    // Reserved `__` namespace is never subscribable (same invariant as
    // the document surface's denied_internal gate).
    if spec.collection.split('/').next().is_some_and(|s| s.starts_with("__")) {
        return Err(AppError::PermissionDenied);
    }
    // Multidatabase (issue #13): empty db = default. Triple namespace
    // from here on — bus names (dotted, match dotted emits), driver
    // names (bare, storage), policy names (dotted). Default collapses
    // all three to the bare collection (today's behavior exactly).
    let dbname = if spec.db.is_empty() { "default" } else { spec.db.as_str() };
    if !hakobackend_core::valid_db_name(dbname) {
        return Err(AppError::BadRequest("invalid db name".into()));
    }
    let pol = if dbname == "default" {
        spec.collection.clone()
    } else {
        format!("{dbname}.{}", spec.collection)
    };
    // Row-level read (#243): a data-dependent List verdict defers — the
    // snapshot stays server-side and every delivered event is judged
    // per doc (Get slot) in deliver_in, so owners see only their rows.
    if !policy.allow_pre(auth.as_ref(), &pol, Method::List, None) {
        return Err(AppError::PermissionDenied);
    }
    // (bus, stored) pairs downstream; policy always sees logical (= bus).
    // `stored_of` feeds every driver touch; bus keys feed streams/snapshots.
    let pairs: Vec<(String, String)> = if spec.group {
        let all = db.list_collections().await?;
        all.into_iter()
            .filter(|c| !c.split('/').next().is_some_and(|s| s.starts_with("__")))
            .filter(|c| matches_group(c, &spec.collection))
            .map(|c| {
                let bus = if dbname == "default" { c.clone() } else { format!("{dbname}.{c}") };
                (bus, c)
            })
            .collect()
    } else {
        vec![(pol.clone(), spec.collection.clone())]
    };
    let mut collections: Vec<String> = pairs.iter().map(|(s, _)| s.clone()).collect();
    // Bus names feed streams/snapshots/policy; stored names feed the
    // driver. Identical on default (today's behavior exactly).
    let mut stored_of: HashMap<String, String> =
        pairs.iter().map(|(b, s)| (b.clone(), s.clone())).collect();
    // Logical == bus (dotted policy namespace); the map stays so
    // run_source/apply_diff keep one lookup shape.
    let mut logical_of: HashMap<String, String> =
        pairs.iter().map(|(b, _)| (b.clone(), b.clone())).collect();
    if collections.is_empty() {
        logical_of.insert(pol.clone(), pol.clone());
        stored_of.insert(pol.clone(), spec.collection.clone());
        collections.push(pol.clone());
    }
    // Initial snapshot (no burst to client — client GETs first like legacy).
    let snap_q = snapshot_options(&spec.options);
    let mut snapshot: HashMap<String, Doc> = HashMap::new();
    for coll in &collections {
        let stored = stored_of.get(coll).map(|s| s.as_str()).unwrap_or(coll);
        let _ = db.ensure_collection(stored).await;
        for doc in db.list(stored, &snap_q).await? {
            snapshot.insert(format!("{coll}\0{}", doc.id), doc);
        }
    }
    if snapshot.len() > caps.snapshot_docs {
        return Err(AppError::BadRequest(
            "collection too large for realtime: narrow with filters".into(),
        ));
    }

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let watch = db.capabilities().supports_watch;
    let snapshot_docs = snapshot.len();
    // Ready handshake: subscribe() returns only after the source registered
    // its bus receivers. Without it, an emit landing between spawn and first
    // poll is dropped silently (fire-and-forget bus) — the subscriber misses
    // its own echo until the next tick. Timeout degrades to today's behavior
    // (never hang a subscribe on a dying source).
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(run_source(
        db, policy, auth, spec.options, collections, stored_of, logical_of, snapshot, watch, tx, ready_tx, caps,
    ));
    if tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx)
        .await
        .is_err()
    {
        eprintln!("[realtime] subscribe ready timeout (degraded: first echo may lag a tick)");
    }
    // Bound subscription lifetime (#139 M3): the auth snapshot is taken
    // at upgrade; aborting the source after SUB_MAX_AGE forces re-auth
    // on reconnect instead of streaming forever on a stale token.
    let abort = handle.abort_handle();
    tokio::spawn(async move {
        tokio::time::sleep(SUB_MAX_AGE).await;
        abort.abort();
    });
    Ok(Subscription { rx, handle, snapshot_docs })
}

#[allow(clippy::too_many_arguments)]
async fn run_source(
    db: Arc<dyn Database>,
    policy: Arc<PolicyFile>,
    auth: Option<AuthContext>,
    options: QueryOptions,
    collections: Vec<String>,
    stored_of: HashMap<String, String>,
    logical_of: HashMap<String, String>,
    mut snapshot: HashMap<String, Doc>,
    watch: bool,
    tx: tokio::sync::mpsc::UnboundedSender<OutEvent>,
    ready: tokio::sync::oneshot::Sender<()>,
    caps: RtCaps,
) {
    // Policy sees logical names; storage/snapshot use stored names.
    let lf = &logical_of;
    // ponytail: one closure, not repeated get() chains — every driver
    // touch below resolves bus→stored in exactly one place. Owned
    // String (not borrowed): the borrow would not survive the awaits
    // below, and these are cold paths (setup/resync, never hot reads).
    let stored = |coll: &str| stored_of.get(coll).cloned().unwrap_or_else(|| coll.to_string());
    if watch {
        // One stream per collection in a StreamMap: true push (no polling
        // sleep, no added latency), keyed so a lagged collection resyncs
        // from a fresh list instead of drifting on a skipped change.
        // The gateway bus rides alongside (`bus\0{coll}` keys): instant
        // lane for our own commits, same ingest path as driver feeds.
        use tokio_stream::StreamMap;
        let mut map = StreamMap::new();
        for coll in &collections {
            if let Ok(rx) = db.subscribe(&stored(coll)).await {
                map.insert(coll.clone(), BroadcastStream::new(rx));
            }
            map.insert(format!("bus\0{coll}"), BroadcastStream::new(bus_stream(coll).await));
        }
        if map.is_empty() {
            return;
        }
        // Bus receivers registered: subscribe() may return now.
        let _ = ready.send(());
        let snap_q = snapshot_options(&options);
        let mut gate = RateGate::new(caps.events_per_sec);
        loop {
            match map.next().await {
                // (collection, Ok(change)): normal path.
                Some((key, Ok(change))) => {
                    let coll = key.strip_prefix("bus\0").unwrap_or(&key).to_string();
                    let sent = ingest_change(
                        &policy,
                        auth.as_ref(),
                        &options,
                        &mut snapshot,
                        &coll,
                        logical_name(lf, &coll),
                        change,
                        &tx,
                    )
                    .await;
                    // Flood: drop the burst, resync, keep consistency.
                    if sent && gate.observe(1) {
                        resync_collection(&db, &snap_q, &mut snapshot, &coll, &stored(&coll)).await;
                    }
                }
                // Lagged: we missed broadcasts; resync instead of drifting.
                Some((coll, Err(_))) => {
                    resync_collection(&db, &snap_q, &mut snapshot, &coll, &stored(&coll)).await;
                }
                // All streams closed (bridges torn down): nothing left to hear.
                None => return,
            }
            if tx.is_closed() {
                return;
            }
        }
    } else {
        // Shared pollers (one list per collection per tick) merged back
        // into per-subscription diffs: N watchers cost 1 list, not N.
        // The gateway bus joins as instant lane (boxed: tick lists and
        // bus changes are different stream types).
        use tokio_stream::StreamMap;
        enum Lane {
            Tick(Vec<Doc>),
            TickLagged,
            Bus(Change),
            BusLagged,
        }
        type Boxed = std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Lane> + Send>>;
        let mut gate = RateGate::new(caps.events_per_sec);
        let mut map: StreamMap<String, Boxed> = StreamMap::new();
        for coll in &collections {
            let ticks = BroadcastStream::new(shared_poll_stream(db.clone(), &stored(coll), caps.poll_secs).await).map(|r| match r {
                Ok(docs) => Lane::Tick(docs),
                Err(_) => Lane::TickLagged,
            });
            map.insert(coll.clone(), Box::pin(ticks) as Boxed);
            let bus = BroadcastStream::new(bus_stream(coll).await).map(|r| match r {
                Ok(change) => Lane::Bus(change),
                Err(_) => Lane::BusLagged,
            });
            map.insert(format!("bus\0{coll}"), Box::pin(bus) as Boxed);
        }
        // Bus receivers registered: subscribe() may return now.
        let _ = ready.send(());
        let snap_q = snapshot_options(&options);
        loop {
            match map.next().await {
                Some((key, Lane::Tick(docs))) => {
                    let coll = key.as_str();
                    let sent =
                        apply_diff(&db, &policy, auth.as_ref(), &options, &mut snapshot, &logical_of, &stored_of, {
                            let mut fresh: HashMap<String, Doc> = HashMap::new();
                            for doc in docs {
                                fresh.insert(format!("{coll}\0{}", doc.id), doc);
                            }
                            fresh
                        }, &tx)
                        .await;
                    // Flood: the next tick carries full state, so just reset
                    // the window — the diff below already self-heals.
                    if gate.observe(sent) {
                        gate = RateGate::new(caps.events_per_sec);
                    }
                }
                // Lagged tick: skipped on purpose — the next tick carries
                // the full state, so the diff below self-heals.
                Some((_, Lane::TickLagged)) => {}
                // Bus lane: instant gateway commits through the same ingest
                // path as driver feeds (idempotent — see ingest_change).
                Some((key, Lane::Bus(change))) => {
                    let coll = key.strip_prefix("bus\0").unwrap_or(&key).to_string();
                    let sent = ingest_change(
                        &policy,
                        auth.as_ref(),
                        &options,
                        &mut snapshot,
                        &coll,
                        logical_name(lf, &coll),
                        change,
                        &tx,
                    )
                    .await;
                    if sent && gate.observe(1) {
                        resync_collection(&db, &snap_q, &mut snapshot, &coll, &stored(&coll)).await;
                    }
                }
                // Lagged bus: a poll tick is at most 2 s away and carries
                // full state — nothing to do (same reasoning as TickLagged).
                Some((_, Lane::BusLagged)) => {}
                None => return,
            }
            if tx.is_closed() {
                return;
            }
        }
    }
}

/// Diff a fresh full-state list against the subscription snapshot,
/// delivering Add/Change/Remove per the subscription's own filters.
/// Snapshot keys are stored names; policy sees logical names.
/// Candidate-removes are verified with a targeted `get`: a tick that
/// went stale under a concurrent commit converges silently instead of
/// emitting a spurious Remove (and a failed `get` keeps the entry —
/// transient driver errors no longer wipe snapshots).
/// Returns the number of delivered events (for the flood guard).
async fn apply_diff(
    db: &Arc<dyn Database>,
    policy: &PolicyFile,
    auth: Option<&AuthContext>,
    options: &QueryOptions,
    snapshot: &mut HashMap<String, Doc>,
    logical_of: &HashMap<String, String>,
    stored_of: &HashMap<String, String>,
    fresh: HashMap<String, Doc>,
    tx: &tokio::sync::mpsc::UnboundedSender<OutEvent>,
) -> u64 {
    let mut sent = 0u64;
    for (key, doc) in &fresh {
        let coll = key.split('\0').next().unwrap_or("");
        let old = snapshot.get(key);
        let old_match = old.map(|d| matches_full(d, options)).unwrap_or(false);
        let new_match = matches_full(doc, options);
        if old.map(|d| &d.data) != Some(&doc.data) || !old_match || !new_match {
            if deliver_in(policy, auth, logical_name(logical_of, coll), old, Some(doc), old_match, new_match, tx).await {
                sent += 1;
            }
        }
    }
    // Candidate removes first (owned copy: verification mutates below).
    let missing: Vec<(String, Doc)> = snapshot
        .iter()
        .filter(|(k, _)| !fresh.contains_key(*k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (key, old) in &missing {
        let coll = key.split('\0').next().unwrap_or("");
        let id = key.split('\0').nth(1).unwrap_or("");
        // Verify before removing: a stale tick must not drop a doc
        // committed concurrently (bus already delivered it).
        let stored = stored_of.get(key.split('\0').next().unwrap_or("")).map(|s| s.as_str()).unwrap_or("");
        match db.get(stored, id).await {
            Ok(Some(current)) => {
                // Converge silently — content decides on the next diff.
                snapshot.insert(key.clone(), current);
                continue;
            }
            Ok(None) => {}
            // Transient failure: keep the entry (next tick heals).
            Err(_) => continue,
        }
        if matches_full(old, options) {
            if deliver_in(policy, auth, logical_name(logical_of, coll), Some(old), None, true, false, tx).await {
                sent += 1;
            }
        }
        snapshot.remove(key);
    }
    // Fresh wins for everything present (converged keys above are absent
    // from fresh by construction, so they survive).
    for (key, doc) in fresh {
        snapshot.insert(key, doc);
    }
    sent
}

/// Apply one watch change to the snapshot + send on match.
/// `collection` is the stored name (snapshot keys); `policy_coll` is the
/// logical name policy rules are written against. Returns true when an
/// event was actually delivered.
async fn ingest_change(
    policy: &PolicyFile,
    auth: Option<&AuthContext>,
    options: &QueryOptions,
    snapshot: &mut HashMap<String, Doc>,
    collection: &str,
    policy_coll: &str,
    change: hakobackend_core::Change,
    tx: &tokio::sync::mpsc::UnboundedSender<OutEvent>,
) -> bool {
    // Snapshot key includes the collection (multi-collection groups safe).
    let key = format!("{collection}\0{}", change.id);
    match change.kind {
        ChangeKind::Remove => {
            if let Some(old) = snapshot.remove(&key) {
                if matches_full(&old, options) {
                    return deliver_in(policy, auth, policy_coll, Some(&old), None, true, false, tx).await;
                }
            }
            false
        }
        ChangeKind::Add | ChangeKind::Change => {
            if let Some(doc) = change.new {
                let old = snapshot.get(&key);
                let old_match = old.map(|d| matches_full(d, options)).unwrap_or(false);
                let new_match = matches_full(&doc, options);
                // Lane convergence: bus + poller/feed can carry the same
                // commit. Identical content + identical match state means
                // redelivery would repeat the same transition — skip.
                // (Policy hot-reload between lanes is the known edge: the
                // next real change re-evaluates under the new policy.)
                if old.map(|d| &d.data) == Some(&doc.data) && old_match == new_match {
                    return false;
                }
                let sent =
                    deliver_in(policy, auth, policy_coll, old, Some(&doc), old_match, new_match, tx).await;
                snapshot.insert(key, doc);
                return sent;
            }
            false
        }
    }
}

/// Collection-aware deliver wrapper (for hierarchical rule resolution).
/// Returns true when the event reached the subscriber.
pub async fn deliver_in(
    policy: &PolicyFile,
    auth: Option<&AuthContext>,
    collection: &str,
    old: Option<&Doc>,
    new: Option<&Doc>,
    old_match: bool,
    new_match: bool,
    tx: &tokio::sync::mpsc::UnboundedSender<OutEvent>,
) -> bool {
    let Some(kind) = transition(old_match, new_match) else {
        return false;
    };
    let doc = match kind {
        ChangeKind::Add | ChangeKind::Change => new,
        ChangeKind::Remove => old,
    };
    if !policy.allow(auth, collection, Method::Get, doc) {
        return false;
    }
    tx.send(OutEvent { kind, doc: doc.cloned() }).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(id: &str, age: i64) -> Doc {
        Doc {
            id: id.into(),
            data: [("age".to_string(), serde_json::json!(age))].into_iter().collect(),
        }
    }

    fn opts() -> QueryOptions {
        QueryOptions {
            filters: vec![hakobackend_core::Filter {
                field: "age".into(),
                op: hakobackend_core::FilterOp::Gte,
                value: serde_json::json!(18),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn transition_add_change_remove_skip() {
        assert_eq!(transition(false, true), Some(ChangeKind::Add));
        assert_eq!(transition(true, false), Some(ChangeKind::Remove));
        assert_eq!(transition(true, true), Some(ChangeKind::Change));
        assert_eq!(transition(false, false), None);
    }

    #[test]
    fn group_match_legacy() {
        assert!(matches_group("revisions", "revisions"));
        assert!(matches_group("posts/p1/revisions", "revisions"));
        assert!(matches_group("posts_revisions", "revisions"));
        assert!(!matches_group("posts", "revisions"));
    }

    /// End-to-end through the hako bridge: a Put crosses as `Change`, yet
    /// the server still emits `Add` for a first-seen id (transition comes
    /// from the server snapshot, never from the bridge kind); a delete
    /// emits `Remove`.
    #[tokio::test]
    async fn watch_end_to_end_add_then_remove() {        use hakobackend_db_hako::HakoDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_rte_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db: Arc<dyn Database> =
            Arc::new(HakoDb::open(dir.to_string_lossy().as_ref()).unwrap());
        let policy = Arc::new(PolicyFile::open());
        let mut sub = subscribe(
            db.clone(),
            policy,
            None,
            SubSpec { collection: "rt".into(), options: QueryOptions::default(), group: false, db: String::new() },
            RtCaps::default(),
        )
        .await
        .unwrap();

        // Watch has no backlog: a put that lands before the bridge thread
        // starts listening is lost. Retry with fresh ids until one lands,
        // then delete that same id.
        let mut landed: Option<String> = None;
        for i in 0..8 {
            let id = if i == 0 { "a".to_string() } else { format!("a{i}") };
            db.set("rt", &id, Doc { id: id.clone(), data: Default::default() }, false)
                .await
                .unwrap();
            if let Ok(got) = tokio::time::timeout(std::time::Duration::from_secs(1), sub.rx.recv()).await {
                let ev = got.unwrap();
                assert_eq!(ev.kind, ChangeKind::Add);
                landed = Some(id);
                break;
            }
        }
        let landed = landed.expect("watch delivers the put");

        db.delete("rt", &landed).await.unwrap();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(5), sub.rx.recv())
            .await
            .expect("watch delivers the delete")
            .unwrap();
        assert_eq!(ev.kind, ChangeKind::Remove);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Polling path through the shared poller (sqlite has no watch): two
    /// subscriptions on one collection share a single list per tick, and
    /// both still observe the Add.
    #[tokio::test]
    async fn poll_shared_two_subscribers_one_list() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_poll_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db: Arc<dyn Database> = Arc::new(SqliteDb::open(path.to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let spec = SubSpec { collection: "ev".into(), options: QueryOptions::default(), group: false, db: String::new() };
        let mut s1 = subscribe(db.clone(), policy.clone(), None, spec.clone(), RtCaps::default()).await.unwrap();
        let mut s2 = subscribe(db.clone(), policy, None, spec, RtCaps::default()).await.unwrap();

        db.set("ev", "a", Doc { id: "a".into(), data: Default::default() }, false)
            .await
            .unwrap();
        for rx in [&mut s1.rx, &mut s2.rx] {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
                .await
                .expect("shared poller delivers to every subscriber")
                .unwrap();
            assert_eq!(ev.kind, ChangeKind::Add);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Snapshot cap is honored per caps (issue #4): a universe bigger
    /// than the configured cap refuses instead of OOMing the server.
    #[tokio::test]
    async fn snapshot_cap_uses_caps() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db: Arc<dyn Database> = Arc::new(SqliteDb::open(path.to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let spec = SubSpec { collection: "ev".into(), options: QueryOptions::default(), group: false, db: String::new() };
        db.set("ev", "a", Doc { id: "a".into(), data: Default::default() }, false)
            .await
            .unwrap();
        db.set("ev", "b", Doc { id: "b".into(), data: Default::default() }, false)
            .await
            .unwrap();
        // Default cap (5000) admits the 2-doc universe.
        let _sub = subscribe(db.clone(), policy.clone(), None, spec.clone(), RtCaps::default())
            .await
            .unwrap();
        // Tight cap refuses the same universe.
        let tight = RtCaps { snapshot_docs: 1, ..RtCaps::default() };
        assert!(subscribe(db, policy, None, spec, tight).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_match_filter_and_cursor() {
        let q = opts();
        assert!(matches_full(&doc("a", 20), &q));
        assert!(!matches_full(&doc("b", 10), &q));
        let mut qc = opts();
        qc.order_by.push(hakobackend_core::OrderBy {
            field: "age".into(),
            direction: hakobackend_core::Direction::Asc,
        });
        qc.start_after = Some(serde_json::json!(20));
        assert!(!matches_full(&doc("a", 20), &qc));
        assert!(matches_full(&doc("c", 30), &qc));
    }

    /// Bus lane: a gateway emit reaches the subscriber instantly (well
    /// under the 2 s poll tick), classified from the subscriber snapshot.
    #[tokio::test]
    async fn bus_instant_lane() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_bus_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db: Arc<dyn Database> = Arc::new(SqliteDb::open(path.to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let spec = SubSpec { collection: "ev".into(), options: QueryOptions::default(), group: false, db: String::new() };
        let mut sub = subscribe(db, policy, None, spec, RtCaps::default()).await.unwrap();
        emit(
            "ev",
            Change { collection: "ev".into(), id: "a".into(), kind: ChangeKind::Change, old: None, new: Some(doc("a", 1)) },
        );
        let ev = tokio::time::timeout(std::time::Duration::from_secs(1), sub.rx.recv())
            .await
            .expect("bus delivers instantly")
            .unwrap();
        assert_eq!(ev.kind, ChangeKind::Add);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lanes converge without duplicates: bus-delivered state is not
    /// redelivered by the following poll tick.
    #[tokio::test]
    async fn bus_poller_converge_no_dup() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_nodup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db: Arc<dyn Database> = Arc::new(SqliteDb::open(path.to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let spec = SubSpec { collection: "ev".into(), options: QueryOptions::default(), group: false, db: String::new() };
        let mut sub = subscribe(db.clone(), policy, None, spec, RtCaps::default()).await.unwrap();
        // Commit through the driver AND emit (what write_doc does).
        db.set("ev", "a", Doc { id: "a".into(), data: [("age".to_string(), serde_json::json!(1))].into_iter().collect() }, false)
            .await
            .unwrap();
        emit(
            "ev",
            Change { collection: "ev".into(), id: "a".into(), kind: ChangeKind::Change, old: None, new: Some(doc("a", 1)) },
        );
        let ev = tokio::time::timeout(std::time::Duration::from_secs(1), sub.rx.recv())
            .await
            .expect("bus delivers")
            .unwrap();
        assert_eq!(ev.kind, ChangeKind::Add);
        // Next poll tick (~2 s) must stay silent: same content converged.
        let silent = tokio::time::timeout(std::time::Duration::from_millis(2600), sub.rx.recv()).await;
        assert!(silent.is_err(), "poller must not redeliver converged state");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stale-tick protection: a candidate-remove verified present by
    /// `get` converges silently instead of emitting a spurious Remove.
    #[tokio::test]
    async fn apply_diff_verifies_removes() {
        use hakobackend_db_sqlite::SqliteDb;
        let dir = std::env::temp_dir().join(format!("hakobackend_verify_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let db: Arc<dyn Database> = Arc::new(SqliteDb::open(path.to_string_lossy().as_ref()).await.unwrap());
        let policy = Arc::new(PolicyFile::open());
        let options = QueryOptions::default();
        let logical_of: HashMap<String, String> = [("ev".to_string(), "ev".to_string())].into_iter().collect();
        let stored_of: HashMap<String, String> = [("ev".to_string(), "ev".to_string())].into_iter().collect();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        db.set("ev", "a", Doc { id: "a".into(), data: Default::default() }, false).await.unwrap();
        // Stale tick: list missed the just-committed doc.
        let mut snapshot = HashMap::new();
        snapshot.insert("ev\0a".to_string(), doc("a", 1));
        let sent = apply_diff(&db, &policy, None, &options, &mut snapshot, &logical_of, &stored_of, HashMap::new(), &tx).await;
        assert_eq!(sent, 0, "verified-present must not emit Remove");
        assert!(snapshot.contains_key("ev\0a"), "snapshot keeps converged doc");
        // Genuine delete: get finds nothing → Remove delivered.
        db.delete("ev", "a").await.unwrap();
        let sent = apply_diff(&db, &policy, None, &options, &mut snapshot, &logical_of, &stored_of, HashMap::new(), &tx).await;
        assert_eq!(sent, 1);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.kind, ChangeKind::Remove);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
