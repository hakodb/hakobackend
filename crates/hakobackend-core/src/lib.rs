//! hakobackend-core: the shared hakobackend contract.
//! Ported from `rethink-firestore/backend/src/lib/{query,rdb}.ts`.
//! All DB drivers (hako, postgres, mysql, sqlite) implement the [`Database`] trait
//! and must pass the same contract test.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub mod atomics;
pub mod ttl;

// --- Document: id + flexible fields (schemaless, like Firestore) ---

/// One document: identical to the JSON shape used by the legacy wire protocol
/// (`GET /api/collections/<path>/<id>` returns this object + `id`).
///
/// Serialization is MANUAL (not derived): `id` first, then data keys in
/// byte-sorted order, no DOM. A derived `flatten` would emit the HashMap
/// in RANDOM order per request (live DHP proof: 5 identical bodies, 5
/// md5s) — breaking byte-caches, signatures, and snapshots for zero
/// benefit. Matches `frame_doc_json` (id-first) on the fast path.
#[derive(Debug, Clone, Deserialize)]
pub struct Doc {
    pub id: String,
    // flatten kept for DEserialization only (flat wire shape: id lives
    // alongside the fields). Serialization is manual above (sorted).
    #[serde(flatten)]
    pub data: HashMap<String, serde_json::Value>,
}

impl Serialize for Doc {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(Some(self.data.len() + 1))?;
        m.serialize_entry("id", &self.id)?;
        let mut keys: Vec<&String> = self.data.keys().collect();
        keys.sort();
        for k in keys {
            m.serialize_entry(k, &self.data[k])?;
        }
        m.end()
    }
}

/// Numeric coercion for sum/avg: JSON numbers only (ints exact while small
/// in f64); strings/bools/null/missing never coerce.
pub fn agg_number(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// Distinct count over present values (#257), keyed by JSON rendering
/// (type-sensitive: `1` vs `"1"` vs `1.0` stay apart, like the engine's
/// encoded distinct keys).
pub fn distinct_count<'a>(values: impl Iterator<Item = &'a serde_json::Value>) -> usize {
    let mut seen: Vec<String> = Vec::new();
    for v in values {
        let k = v.to_string();
        if !seen.contains(&k) {
            seen.push(k);
        }
    }
    seen.len()
}

/// One aggregation operation for grouped aggregation (#86). Mirrors the
/// engine's `AggregateOp` shape; `Count` ignores the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggOp {
    Count,
    Sum(String),
    Avg(String),
    Min(String),
    Max(String),
    /// Distinct-value count of a field (engine 0.26.10, #257).
    CountDistinct(String),
}

impl AggOp {
    /// Result key name (`count`, `sum_<field>`, …) — same convention the
    /// engine uses for its aggregation result map.
    pub fn key(&self) -> String {
        match self {
            AggOp::Count => "count".to_string(),
            AggOp::Sum(f) => format!("sum_{f}"),
            AggOp::Avg(f) => format!("avg_{f}"),
            AggOp::Min(f) => format!("min_{f}"),
            AggOp::Max(f) => format!("max_{f}"),
            AggOp::CountDistinct(f) => format!("count_distinct_{f}"),
        }
    }
}

/// One grouped-aggregation row (#86): the group key value (the raw JSON
/// found at the group field; `null` when absent) and one value per
/// requested op, in request order. Empty numeric sets read as 0.0
/// (same convention as native `sum`/`avg` on empty input).
#[derive(Debug, Clone, Serialize)]
pub struct GroupAggRow {
    pub key: serde_json::Value,
    pub values: Vec<f64>,
}

/// Join modes (#88): how the outer row's key field (`on_outer`) is read.
/// - `Keyed`: the key is looked up in the inner collection — by inner
///   doc id (`on_inner` empty) or by an indexed inner field (engine
///   requires the secondary index; the gateway lane builds a map).
/// - `Hash`: like `Keyed` by inner field, but the inner side needs no
///   index (engine hashed build, memory-capped; gateway map).
/// - `Reference`: `on_outer` holds a `{"__ref__": "coll/id"}` marker
///   naming the inner document directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinMode {
    #[default]
    Keyed,
    Hash,
    Reference,
}

/// A join clause (#88): outer rows of `collection` joined against
/// `spec.collection` on `on_outer` (see [`JoinMode`]). `fields` (when
/// non-empty) prunes inner docs to those fields (id always kept).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinSpec {
    pub collection: String,
    pub on_outer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_inner: Option<String>,
    #[serde(default)]
    pub mode: JoinMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// One joined row (#88): a matched outer/inner pair. Outer rows with
/// no inner match (or no key) produce no row — inner-join semantics.
#[derive(Debug, Clone, Serialize)]
pub struct JoinRow {
    pub outer: Doc,
    pub inner: Doc,
}

/// Declared type of a schema field (#156). Mirrors the engine's
/// `FieldKind` wire names (lower-case); no implicit coercion anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    String,
    Int,
    Float,
    Bool,
    Null,
    Array,
    Map,
    Bytes,
    Timestamp,
    /// Any value, including Null ("required but untyped").
    Any,
}

/// One declared field rule (#156): top-level field name, declared kind,
/// required-ness, and an optional default filled when the field is
/// absent on write (never overwrites a present value).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldRule {
    pub name: String,
    pub kind: FieldKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
}

/// Per-collection schema declaration (#156): constrains only the fields
/// it declares (undeclared fields stay free), enforced by the engine
/// write gate on the hako driver; other drivers reject loudly (501).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CollectionSchema {
    #[serde(default)]
    pub fields: Vec<FieldRule>,
}

// --- Query: ported from FILTER_OPS (query.ts) + RethinkDBOptions (rdb.ts) ---

/// Filter operators supported by the gateway. The HakoDB superset covers all of them
/// (see `hakodb/src/query/filter.rs`); SQL drivers translate them to JSON paths.
/// The wire protocol accepts the legacy SYMBOLIC form (`==`, `>`, `array-contains`, …)
/// as well as words (`eq`, `gt`, …) — both map to the same variant.
/// The word/text group (`match`, `match-prefix`, `contains`, `starts-with`,
/// `not-in`, `array-all-eq`, #84) mirrors engine `Operator` semantics exactly
/// in the conformance reference below; drivers that cannot push an op down
/// faithfully reject it loudly (see each driver's `push_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Gte,
    Lte,
    ArrayContains,
    ArrayContainsAny,
    In,
    /// Whole-word match: every whitespace-separated query word (lowercased)
    /// appears as a whole word in the doc string. (Engine `Match`.)
    Match,
    /// Word-prefix match: every query word is a prefix of some doc word.
    /// (Engine `MatchPrefix`.)
    MatchPrefix,
    /// Case-sensitive substring. (Engine `Contains`.)
    Contains,
    /// Case-sensitive prefix. (Engine `StartsWith`.)
    StartsWith,
    /// Negated `In`: true when the present doc value equals no listed
    /// element (absent field fails closed, engine 0.25 unified-match);
    /// a non-array operand matches every present value.
    NotIn,
    /// Every element equal: non-empty doc array whose elements all equal
    /// the operand. (Engine `ArrayAllEq`; empty arrays fail closed.)
    ArrayAllEq,
    /// Inclusive range: present value between `[lo, hi]` (operand must be
    /// a 2-element array). (Engine `Between`.)
    Between,
    /// Present-and-null (operand ignored). Absent field is not null.
    IsNull,
    /// Present-and-not-null (operand ignored).
    IsNotNull,
    /// Field present, any value incl. null (operand ignored).
    Exists,
    /// SQL-`LIKE` pattern match: `%` any sequence, `_` one char, `\`
    /// escapes; anchored, case-sensitive, strings only. (Engine `Like`.)
    Like,
    /// Case-sensitive suffix match, strings only. (Engine `EndsWith`.)
    EndsWith,
    /// Array contains EVERY listed value; empty operand list fails
    /// closed. (Engine `ArrayContainsAll`, #612.)
    ArrayContainsAll,
    /// Every element satisfies the element predicate. Operand is
    /// `{"op": "<element op>", "value": <rhs>}` (element op may be any
    /// wire op, recursively). Non-array/empty doc arrays fail closed.
    /// (Engine `ArrayAll`, #612.)
    ArrayAll,
}

impl FilterOp {
    pub fn as_wire(&self) -> &'static str {
        match self {
            FilterOp::Eq => "==",
            FilterOp::Ne => "!=",
            FilterOp::Gt => ">",
            FilterOp::Lt => "<",
            FilterOp::Gte => ">=",
            FilterOp::Lte => "<=",
            FilterOp::ArrayContains => "array-contains",
            FilterOp::ArrayContainsAny => "array-contains-any",
            FilterOp::In => "in",
            FilterOp::Match => "match",
            FilterOp::MatchPrefix => "match-prefix",
            FilterOp::Contains => "contains",
            FilterOp::StartsWith => "starts-with",
            FilterOp::NotIn => "not-in",
            FilterOp::ArrayAllEq => "array-all-eq",
            FilterOp::Between => "between",
            FilterOp::IsNull => "is-null",
            FilterOp::IsNotNull => "is-not-null",
            FilterOp::Exists => "exists",
            FilterOp::Like => "like",
            FilterOp::EndsWith => "ends-with",
            FilterOp::ArrayContainsAll => "array-contains-all",
            FilterOp::ArrayAll => "array-all",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "==" | "eq" => FilterOp::Eq,
            "!=" | "ne" => FilterOp::Ne,
            ">" | "gt" => FilterOp::Gt,
            "<" | "lt" => FilterOp::Lt,
            ">=" | "gte" => FilterOp::Gte,
            "<=" | "lte" => FilterOp::Lte,
            "array-contains" => FilterOp::ArrayContains,
            "array-contains-any" => FilterOp::ArrayContainsAny,
            "in" => FilterOp::In,
            "match" => FilterOp::Match,
            "match-prefix" | "matchPrefix" => FilterOp::MatchPrefix,
            "contains" => FilterOp::Contains,
            "starts-with" | "startsWith" => FilterOp::StartsWith,
            "not-in" | "notIn" => FilterOp::NotIn,
            "array-all-eq" | "arrayAllEq" => FilterOp::ArrayAllEq,
            "between" => FilterOp::Between,
            "is-null" | "isNull" => FilterOp::IsNull,
            "is-not-null" | "isNotNull" => FilterOp::IsNotNull,
            "exists" => FilterOp::Exists,
            "like" => FilterOp::Like,
            "ends-with" | "endsWith" => FilterOp::EndsWith,
            "array-contains-all" | "arrayContainsAll" => FilterOp::ArrayContainsAll,
            "array-all" | "arrayAll" => FilterOp::ArrayAll,
            _ => return None,
        })
    }
}

impl Serialize for FilterOp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_wire())
    }
}

impl<'de> Deserialize<'de> for FilterOp {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        FilterOp::parse(&s).ok_or_else(|| serde::de::Error::unknown_variant(&s, &["==", "!=", ">", "<", ">=", "<=", "array-contains", "array-contains-any", "in", "match", "match-prefix", "contains", "starts-with", "not-in", "array-all-eq", "between", "is-null", "is-not-null", "exists", "like", "ends-with", "array-contains-all", "array-all"]))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Filter {
    pub field: String,
    pub op: FilterOp,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderBy {
    pub field: String,
    #[serde(default = "asc_default")]
    pub direction: Direction,
}

fn asc_default() -> Direction {
    Direction::Asc
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Asc,
    Desc,
}

/// List/query options — parsed from `?options=<json>` exactly like the legacy server.
/// Legacy camelCase keys (`orderBy`, `startAt`, …) are accepted via alias.
/// `offset` is a new capability (legacy lacked it; HakoDB/Firestore-style).
/// One elemMatch clause (#104): the stored field must be an array
/// containing an element where ALL sub-filters hold. Sub-filter fields
/// are element-relative paths (`""` = the element value itself).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElemMatch {
    pub field: String,
    #[serde(default)]
    pub filters: Vec<Filter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueryOptions {
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// OR groups (#104): the doc matches when ANY filter in ANY group
    /// matches (engine flattened-any semantics), ANDed with `filters`.
    #[serde(default)]
    pub or_groups: Vec<Vec<Filter>>,
    /// NOT groups (#104): the doc matches when NO group fully matches
    /// (every filter in the group), ANDed with everything else.
    #[serde(default)]
    pub not_groups: Vec<Vec<Filter>>,
    /// NOT-OR groups (#139): like `not_groups` but each group is
    /// OR-combined before negation (engine `where_not_any`).
    #[serde(default)]
    pub not_or_groups: Vec<Vec<Filter>>,
    /// elemMatch clauses (#104), ANDed with everything else.
    #[serde(default)]
    pub elem_match: Vec<ElemMatch>,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default, alias = "orderBy")]
    pub order_by: Vec<OrderBy>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    #[serde(default, alias = "startAt")]
    pub start_at: Option<serde_json::Value>,
    #[serde(default, alias = "startAfter")]
    pub start_after: Option<serde_json::Value>,
    #[serde(default, alias = "endAt")]
    pub end_at: Option<serde_json::Value>,
    #[serde(default, alias = "endBefore")]
    pub end_before: Option<serde_json::Value>,
    /// Index hint (#257, engine 0.26.10): prefer this index name.
    /// Drivers without planner hints ignore it.
    #[serde(default)]
    pub use_index: Option<String>,
    /// Index hint (#257): require this index; drivers that cannot honor
    /// it fail closed instead of silently ignoring.
    #[serde(default)]
    pub require_index: Option<String>,
}

impl QueryOptions {
    /// Or/not/elemMatch shape present (#104) — drivers that cannot push
    /// the full shape down fall back to conformance filtering.
    pub fn has_complex(&self) -> bool {
        !self.or_groups.is_empty()
            || !self.not_groups.is_empty()
            || !self.not_or_groups.is_empty()
            || !self.elem_match.is_empty()
    }
    /// Any `match`/`match-prefix` filter present (#120): SQL drivers serve
    /// these via the capped RAM-scan lane (dialect FTS tokenization differs
    /// from engine word matching, so they never push down).
    pub fn has_match(&self) -> bool {
        self.filters.iter().any(|f| matches!(f.op, FilterOp::Match | FilterOp::MatchPrefix))
    }
    /// Composite (tuple) cursor bound present (#104): any bound is an
    /// array matching a multi-field `order_by`. SQL drivers push scalar
    /// cursors into WHERE; tuple bounds ride the in-memory path.
    pub fn has_composite_cursor(&self) -> bool {
        if self.order_by.len() <= 1 {
            return false;
        }
        [&self.start_at, &self.start_after, &self.end_at, &self.end_before]
            .iter()
            .any(|b| b.as_ref().and_then(|v| v.as_array()).is_some_and(|a| a.len() == self.order_by.len()))
    }
}

// --- Path: even/odd rules (server.ts:getPathInfo) ---

/// Parse result of `/api/collections/{*path}`: an even segment count = document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathKind {
    Document { collection: String, id: String },
    Collection { collection: String },
}

pub fn parse_collection_path(raw: &str) -> PathKind {
    let clean = raw.trim_matches('/');
    let segments: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() % 2 == 0 && !segments.is_empty() {
        PathKind::Document {
            collection: segments[..segments.len() - 1].join("/"),
            id: segments[segments.len() - 1].to_string(),
        }
    } else {
        PathKind::Collection {
            collection: clean.to_string(),
        }
    }
}

/// Collection path charset: segments of `[A-Za-z0-9_-]`, 1–128 chars each,
/// no `.`/`..`/empty/control segments. Kills table-flood (10 KB names) and
/// path-traversal probes at the HTTP edge; drivers never see hostile names.
pub fn valid_collection_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 {
        return false;
    }
    let mut segs = 0;
    for seg in s.split('/').filter(|x| !x.is_empty()) {
        segs += 1;
        if seg.len() > 128
            || seg == "."
            || seg == ".."
            || !seg.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            return false;
        }
    }
    segs > 0
}

/// Database name gate (issue #13; multidatabase `?db=`): same charset
/// as one collection segment, no `__` prefix (server namespace).
/// Mirrors hakocluster's `valid_db_name` (separate crates, same rule —
/// noted, not deduplicated: no shared crate exists).
pub fn valid_db_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        && !s.starts_with("__")
}
/// Document id charset: anything except `/`, control chars, and emptiness
/// (≤512 chars). Unicode ids stay legal; traversal is impossible.
pub fn valid_doc_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.bytes().any(|c| c == b'/' || c < 0x20 || c == 0x7f)
}

/// `posts/123/revisions` -> `posts_revisions` (ported from `getFlatTableName`).
/// SQL drivers use this; HakoDB uses the original hierarchical path.
pub fn flat_table_name(collection_path: &str) -> String {    if !collection_path.contains('/') {
        return collection_path.to_string();
    }
    collection_path
        .split('/')
        .enumerate()
        .filter(|(i, _)| i % 2 == 0)
        .map(|(_, s)| s)
        .collect::<Vec<_>>()
        .join("_")
}

// --- Auth: uniform context for all providers (replacing Firebase-only auth) ---
//
// Two provider roles (AUTH_CONTRACT.md):
// - Verifier (all providers): only `verify` a foreign token into Claims. Stateless.
// - Issuer (ONLY `local`): issues + manages sessions/tokens (SessionIssuer, phase C).

/// Normalized claims from verification. Providers only fill in this struct;
/// policy never knows which provider was used.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthContext {
    /// Namespaced uid (`github:123`, `local:abc`) so providers never collide.
    pub uid: String,
    #[serde(default)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Loopback service-key identity (hakobackend-server `[service]`): minted
/// server-side only, never from a token provider. The policy arm requires
/// BOTH this uid prefix AND the scope key below.
pub const SVC_UID_PREFIX: &str = "svc:";
/// `extra` key carrying the service scope list (`["coll:read", ...]`,
/// copied from server config — the client cannot request scope).
pub const SVC_SCOPE: &str = "svc:scope";

/// Raw token-verification result from one provider, before role mapping + union.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    /// Provider name (`local`, `firebase`, `github`, `oidc`).
    pub provider: &'static str,
    /// Raw uid from the provider (unnamespaced; the resolver adds the namespace).
    pub uid: String,
    pub email: Option<String>,
    pub extra: HashMap<String, serde_json::Value>,
}

impl Claims {
    /// `github:123` — user-doc lookup key + final `AuthContext.uid`.
    pub fn namespaced(&self) -> String {
        format!("{}:{}", self.provider, self.uid)
    }
}

/// Verifier: required impl for all auth providers (including `local` for its own tokens).
#[async_trait::async_trait]
pub trait AuthProvider: Send + Sync {
    fn name(&self) -> &'static str;
    /// `Ok` = valid token owned by this provider; `Err` = not our token / invalid.
    /// The chain tries the next provider on Err — so don't error for a foreign token
    /// that is clearly not yours; only error for your own token failing verification.
    async fn verify(&self, token: &str) -> Result<Claims, AppError>;
}

/// Issuer: ONLY `local` (phase C). External providers never implement this —
/// the backend never issues tokens on behalf of Firebase/GitHub/OIDC.
#[async_trait::async_trait]
pub trait SessionIssuer: AuthProvider {
    async fn login(&self, user: &str, secret: &str) -> Result<AuthContext, AppError>;
    async fn refresh(&self, refresh_token: &str) -> Result<AuthContext, AppError>;
    async fn logout(&self, ctx: &AuthContext) -> Result<(), AppError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Get,
    List,
    Create,
    Update,
    Delete,
}

// --- Gateway error ---

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("permission denied")]
    PermissionDenied,
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    AlreadyExists,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("internal: {0}")]
    Internal(String),
    #[error("{0} not supported by this driver")]
    Unsupported(String),
}

impl AppError {
    /// HTTP status — mapped from the legacy server's `mapError`.
    pub fn status_code(&self) -> u16 {
        match self {
            AppError::PermissionDenied => 403,
            AppError::NotFound => 404,
            AppError::AlreadyExists => 400,
            AppError::BadRequest(_) => 400,
            AppError::Conflict(_) => 409,
            AppError::Internal(_) => 500,
            AppError::Unsupported(_) => 501,
        }
    }

    /// Legacy `mapError` code string for `{error, code}` write failures.
    pub fn code(&self) -> &'static str {
        match self {
            AppError::PermissionDenied => "permission-denied",
            AppError::NotFound => "not-found",
            AppError::AlreadyExists => "already-exists",
            AppError::BadRequest(_) => "bad-request",
            AppError::Conflict(_) => "conflict",
            AppError::Internal(_) => "internal",
            AppError::Unsupported(_) => "unsupported",
        }
    }
}

// --- Database trait: the plug-and-play contract (replacing RethinkDBService) ---

/// Document change for realtime fan-out. HakoDB: `ChangeEvent{path, Put|Delete}`;
/// other drivers: RethinkDB changefeed / pg LISTEN / polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Add,
    Change,
    Remove,
}

#[derive(Debug, Clone)]
pub struct Change {
    pub collection: String,
    /// Document id (always present; Delete carries no body).
    pub id: String,
    pub kind: ChangeKind,
    pub old: Option<Doc>,
    pub new: Option<Doc>,
}

/// Pre-serialized single document for the GET fast path: `json_inner` is
/// the doc body as response bytes WITHOUT the `id` member (engine-native
/// JSON emit, e.g. hakodb `write_json`), `version` feeds the ETag when the
/// driver tracks per-doc versions. The server splices `id` in at framing
/// time (see `frame_doc_json`), so no Value DOM is ever built on reads.
#[derive(Debug, Clone)]
pub struct RawDoc {
    /// Monotonic per-mutation version (None = driver doesn't track; no ETag).
    pub version: Option<u64>,
    /// `{"_time":..,...fields}` — everything except `id`.
    pub json_inner: Vec<u8>,
}

/// Frame a full GET response body: `{"id":<id>,<inner...>}`. Key order
/// differs from `serde_json::to_vec(Doc)` (there `id` sorts with the rest);
/// JSON-semantically identical, byte order not contracted. `id` goes
/// through serde escaping (unicode ids are legal).
pub fn frame_doc_json(id: &str, inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(id.len() + inner.len() + 16);
    out.extend_from_slice(b"{\"id\":");
    out.extend_from_slice(serde_json::to_string(id).unwrap_or_else(|_| "\"\"".into()).as_bytes());
    out.push(b',');
    // inner always starts with `{` (engine object emit); splice past it.
    // Defensive: a non-object inner falls back to a nested body instead
    // of producing corrupt JSON.
    match inner.strip_prefix(b"{") {
        Some(rest) => out.extend_from_slice(rest),
        None => {
            out.extend_from_slice(b"\"_value\":");
            out.extend_from_slice(inner);
            out.push(b'}');
        }
    }
    out
}

#[async_trait::async_trait]
pub trait Database: Send + Sync {
    /// Driver identity + capabilities (see DRIVER_CONTRACT.md).
    /// Core uses this to decide what to push down vs emulate.
    fn capabilities(&self) -> Capabilities;
    async fn ensure_collection(&self, path: &str) -> Result<(), AppError>;
    async fn list_collections(&self) -> Result<Vec<String>, AppError>;
    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError>;
    /// Monotonic per-doc version for ETag/304 (None = untracked → no ETag).
    /// Versions only ever increase per mutation, so equality means
    /// unchanged even when the version space is shared across collections
    /// (a collision only causes a redundant 200, never a stale 304).
    async fn doc_version(&self, collection: &str, id: &str) -> Result<Option<u64>, AppError> {
        let _ = (collection, id);
        Ok(None)
    }
    /// Pre-serialized read (None = driver can't → server falls back to
    /// `get` + serde). Same bytes `get` would produce, minus the DOM.
    async fn get_json(&self, collection: &str, id: &str) -> Result<Option<RawDoc>, AppError> {
        let _ = (collection, id);
        Ok(None)
    }
    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError>;
    /// `merge=false` = replace the whole body; `merge=true` = shallow top-level merge.
    async fn insert(&self, collection: &str, doc: Doc) -> Result<Doc, AppError>;
    async fn set(&self, collection: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError>;
    /// Returns the document before deletion (None when absent).
    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError>;

    // --- Soft delete surface (issue #63): defaults reject clearly; the
    // hako driver overrides. `delete_force` defaults to `delete` — identical
    // for hard-delete drivers. ---
    /// Hard delete: skip the retention record.
    async fn delete_force(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.delete(collection, id).await
    }
    /// Re-create a soft-deleted doc (fresh version), consuming the record.
    /// 404 when no record, 409 when the id was re-put (cancel rule).
    async fn restore(&self, collection: &str, id: &str) -> Result<Doc, AppError> {
        let _ = (collection, id);
        Err(AppError::Unsupported("restore".into()))
    }
    /// Restoreable retention records, all collections or one.
    async fn restore_available(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        let _ = collection;
        Err(AppError::Unsupported("restore_available".into()))
    }
    /// Due-for-sweep subset of the retention queue (same shape).
    async fn delete_queue(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        let _ = collection;
        Err(AppError::Unsupported("delete_queue".into()))
    }
    /// Run one sweep pass now; returns the purged count.
    async fn sweep_now(&self) -> Result<u64, AppError> {
        Err(AppError::Unsupported("sweep_now".into()))
    }
    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError>;
    /// Numeric coercion for sum/avg (JSON numbers only; strings/bools/null
    /// never coerce — matches the legacy server reduce exactly).
    /// Sum of a numeric top-level field (non-numeric/missing skipped).
    /// Default lists + reduces in RAM (uniform across drivers); drivers
    /// with native aggregation override (hako: index/sweep, no doc fetch).
    async fn sum(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        Ok(self
            .list(collection, q)
            .await?
            .iter()
            .filter_map(|d| d.data.get(field).and_then(agg_number))
            .sum())
    }
    /// Mean over the numeric values (0.0 when none). Same override rule.
    async fn avg(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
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
    /// Smallest numeric value of `field` (0.0 when none). Same override
    /// rule as sum/avg: drivers with native aggregation override.
    /// NOTE for decorators: min/max cannot be corrected by subtraction
    /// the way sum/avg can, so the TTL decorator intentionally leaves
    /// the default (list-reduce over its expiry-filtered `list`).
    async fn min(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        let nums: Vec<f64> = self
            .list(collection, q)
            .await?
            .iter()
            .filter_map(|d| d.data.get(field).and_then(agg_number))
            .collect();
        Ok(if nums.is_empty() {
            0.0
        } else {
            nums.iter().copied().fold(f64::INFINITY, f64::min)
        })
    }
    /// Largest numeric value of `field` (0.0 when none). Same rules as `min`.
    async fn max(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        let nums: Vec<f64> = self
            .list(collection, q)
            .await?
            .iter()
            .filter_map(|d| d.data.get(field).and_then(agg_number))
            .collect();
        Ok(if nums.is_empty() {
            0.0
        } else {
            nums.iter().copied().fold(f64::NEG_INFINITY, f64::max)
        })
    }
    /// Distinct count of present values of `field` (0.26.10, #257).
    /// Missing fields never contribute; present null does (engine
    /// semantics). Default lists + reduces; hako overrides natively.
    async fn count_distinct(
        &self,
        collection: &str,
        field: &str,
        q: &QueryOptions,
    ) -> Result<f64, AppError> {
        let docs = self.list(collection, q).await?;
        Ok(distinct_count(docs.iter().filter_map(|d| d.data.get(field))) as f64)
    }
    /// Grouped aggregation (#86): one row per distinct value at
    /// `group_field`, ordered by group key ascending. Default is a
    /// gateway list-reduce (uniform across drivers, TTL-correct through
    /// decorators — TtlDb deliberately never forwards so expiry stays
    /// exact); the hako driver overrides with the engine's general
    /// grouped path (hakodb ≥0.25.8 `execute_grouped_aggregation`:
    /// every op, any filter; the 1M-group cap surfaces as 400).
    async fn group_aggregation(
        &self,
        collection: &str,
        group_field: &str,
        ops: &[AggOp],
        q: &QueryOptions,
    ) -> Result<Vec<GroupAggRow>, AppError> {
        let docs = self.list(collection, q).await?;
        Ok(conformance::group_reduce(&docs, group_field, ops))
    }
    /// Join (#88): outer rows matching `q` in `collection`, inner-joined
    /// against `spec.collection`. Default is a gateway reduce (list both
    /// sides, hash the inner side under the RAM-scan cap) — uniform
    /// across drivers and TTL-correct through decorators. The hako
    /// driver overrides with the engine's native join lanes (keyed /
    /// hashed / reference, hakodb ≥0.25.8). `q.limit`/`q.offset` slice
    /// the JOINED rows (both lanes). Cursor shapes are rejected.
    async fn join(
        &self,
        collection: &str,
        q: &QueryOptions,
        spec: &JoinSpec,
    ) -> Result<Vec<JoinRow>, AppError> {
        if spec.on_outer.is_empty() || spec.collection.is_empty() {
            return Err(AppError::BadRequest("join needs on_outer and an inner collection".into()));
        }
        if spec.mode == JoinMode::Hash && spec.on_inner.as_deref().is_none_or(|s| s.is_empty()) {
            return Err(AppError::BadRequest("hash join needs on_inner".into()));
        }
        if q.start_at.is_some() || q.start_after.is_some() || q.end_at.is_some() || q.end_before.is_some() {
            return Err(AppError::BadRequest("join does not support cursor options".into()));
        }
        let inner_docs = self.list(&spec.collection, &QueryOptions::default()).await?;
        if inner_docs.len() as u64 > MAX_RAM_SCAN_DOCS {
            return Err(AppError::BadRequest(format!(
                "inner collection too large for gateway join ({total} docs, cap {MAX_RAM_SCAN_DOCS}): use the hako driver for the native join",
                total = inner_docs.len()
            )));
        }
        let mut outer_q = q.clone();
        outer_q.limit = None;
        outer_q.offset = None;
        let outer_docs = self.list(collection, &outer_q).await?;
        let rows = conformance::join_reduce(&outer_docs, &inner_docs, spec);
        let offset = q.offset.unwrap_or(0);
        let sliced: Vec<JoinRow> = rows.into_iter().skip(offset).collect();
        Ok(match q.limit {
            Some(n) => sliced.into_iter().take(n).collect(),
            None => sliced,
        })
    }
    /// Collection schema management (#156): declare/replace a schema
    /// (`set_schema`), read it back, clear it, list all. Defaults reject
    /// loudly (501); the hako driver overrides with the engine's native
    /// gate (hakodb >=0.25.8 `set_schema`/`schema`/`clear_schema`/
    /// `list_schemas`, persisted; writes are validated + defaults filled
    /// engine-side, non-retroactively).
    async fn set_schema(&self, _collection: &str, _schema: &CollectionSchema) -> Result<(), AppError> {
        Err(AppError::Unsupported("collection schemas".into()))
    }
    async fn get_schema(&self, _collection: &str) -> Result<Option<CollectionSchema>, AppError> {
        Err(AppError::Unsupported("collection schemas".into()))
    }
    async fn clear_schema(&self, _collection: &str) -> Result<(), AppError> {
        Err(AppError::Unsupported("collection schemas".into()))
    }
    async fn list_schemas(&self) -> Result<std::collections::HashMap<String, CollectionSchema>, AppError> {
        Err(AppError::Unsupported("collection schemas".into()))
    }
    // --- Engine admin surface (#100): defaults reject clearly (501);
    // the hako driver overrides with native engine calls. Admin-gated
    // at the HTTP layer (`admin_uids`), never policy slots. ---
    /// Engine-wide stats map (driver-specific keys; hako: `get_stats`).
    async fn engine_stats(&self) -> Result<serde_json::Value, AppError> {
        Err(AppError::Unsupported("engine stats".into()))
    }
    // --- Cluster admin surface (#37): defaults reject clearly (501);
    // only the hakocluster driver overrides. Admin-gated at HTTP. ---
    /// Cluster topology + accounting snapshot. `epoch` orders
    /// promotions in-process only — it is NOT a fencing token (never
    /// persisted or transmitted across members).
    async fn cluster_info(&self) -> Result<ClusterInfo, AppError> {
        Err(AppError::Unsupported("cluster admin".into()))
    }
    /// Current promotion epoch (see `cluster_info` caveat).
    async fn cluster_epoch(&self) -> Result<u64, AppError> {
        Err(AppError::Unsupported("cluster admin".into()))
    }
    /// Promote member `index` to writer; returns the new epoch.
    /// Serialised by the overriding driver (the crate's promote is
    /// unguarded against concurrent calls).
    async fn cluster_promote(&self, index: usize) -> Result<u64, AppError> {
        let _ = index;
        Err(AppError::Unsupported("cluster admin".into()))
    }
    /// Drive one health recomputation (lag + eject/re-admit guard).
    /// Explicit-call-only in hakocluster: the server ticks this for
    /// hakocluster databases (#37) and the health route drives it too.
    async fn cluster_refresh_health(&self) -> Result<(), AppError> {
        Err(AppError::Unsupported("cluster admin".into()))
    }
    /// Refresh, then snapshot per-replica health.
    async fn cluster_health(&self) -> Result<Vec<ReplicaHealthInfo>, AppError> {
        Err(AppError::Unsupported("cluster admin".into()))
    }
    // --- HQL surface (#203): classify-then-execute so the HTTP layer can
    // policy-gate every statement before anything runs. Defaults reject
    // clearly (501); the hako driver overrides natively. ---
    async fn hql_classify(&self, script: &str) -> Result<Vec<HqlStmtInfo>, AppError> {
        let _ = script;
        Err(AppError::Unsupported("hql".into()))
    }
    /// Execute a (possibly multi-statement) HQL script. `params` is a JSON
    /// object (named `$name`) or array (positional `$1`, `$2`, ...).
    /// Rows are `{id, ...fields}` objects.
    async fn hql_execute(&self, script: &str, params: serde_json::Value) -> Result<Vec<serde_json::Value>, AppError> {
        let _ = (script, params);
        Err(AppError::Unsupported("hql".into()))
    }
    /// Per-collection size/accounting snapshot (hako `collection_stats`).
    async fn collection_stats(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        let _ = collection;
        Err(AppError::Unsupported("collection stats".into()))
    }
    /// Resolved engine configuration (hako `effective_config`).
    async fn effective_config(&self) -> Result<serde_json::Value, AppError> {
        Err(AppError::Unsupported("effective config".into()))
    }
    /// Are all indexes built/searchable? Default true (drivers without
    /// async backfill are always ready).
    async fn indexes_ready(&self) -> Result<bool, AppError> {
        Ok(true)
    }
    /// Drop a collection entirely; returns the engine report as JSON.
    async fn drop_collection(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        let _ = collection;
        Err(AppError::Unsupported("drop collection".into()))
    }
    /// Rename a collection; returns docs moved affected as JSON number-ish report.
    async fn rename_collection(&self, from: &str, to: &str) -> Result<serde_json::Value, AppError> {
        let _ = (from, to);
        Err(AppError::Unsupported("rename collection".into()))
    }
    /// Reset a collection (tombstone purge); returns purged count.
    async fn reset_collection(&self, collection: &str) -> Result<u64, AppError> {
        let _ = collection;
        Err(AppError::Unsupported("reset collection".into()))
    }
    /// Flush engine buffers to disk.
    async fn engine_flush(&self) -> Result<(), AppError> {
        Err(AppError::Unsupported("engine flush".into()))
    }
    /// Compact storage (whole engine, or one collection when given).
    async fn engine_compact(&self, collection: Option<&str>) -> Result<(), AppError> {
        let _ = collection;
        Err(AppError::Unsupported("engine compact".into()))
    }
    /// Vacuum one collection.
    async fn engine_vacuum(&self, collection: &str) -> Result<(), AppError> {
        let _ = collection;
        Err(AppError::Unsupported("engine vacuum".into()))
    }
    /// Backup the whole engine database to `dest` (server-side path).
    async fn engine_backup(&self, dest: &str) -> Result<(), AppError> {
        let _ = dest;
        Err(AppError::Unsupported("engine backup".into()))
    }
    /// Bulk patch by filter (#103): set top-level `patch` fields on every
    /// doc matching `filters`; returns applied count. Default:
    /// list + one transaction (atomic). Native drivers override.
    async fn patch_where(
        &self,
        collection: &str,
        filters: &[Filter],
        patch: &serde_json::Value,
    ) -> Result<u64, AppError> {
        conformance::patch_where_reduce(self, collection, filters, patch).await
    }
    /// Bulk delete by filter (#103): soft-delete every match; returns
    /// applied count. Default: list + one transaction.
    async fn delete_where(&self, collection: &str, filters: &[Filter]) -> Result<u64, AppError> {
        conformance::delete_where_reduce(self, collection, filters).await
    }
    /// Change stream; bridged to broadcast in hakobackend-server (WS/SSE + Redis fan-out).
    async fn subscribe(&self, collection: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError>;
    /// Create an index (simple/composite/FTS). Unsupported capability → reject clearly.
    async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError>;
    /// Track a collection as a traversal target. Default: reject clearly
    /// (only the hako driver serves graph walks natively).
    async fn create_traverse_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        let _ = collection;
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Register an edge collection (tracks it + `_from`/`_to` lookup).
    /// Default: same clear rejection.
    async fn create_edge_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        let _ = collection;
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Graph walk from one anchor: BFS, or Dijkstra when `weight_field`
    /// is set (Phase B: cost-ordered over `via_edge` edge docs).
    /// Default: reject clearly (unlike vector there is no bounded
    /// gateway fallback — reverse hops without an index are full scans
    /// per level).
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
        let _ = (collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts);
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Simple-paths walk (#105): every simple path to each reached node
    /// (cost-ordered), hits carry the full `path`. Default: reject.
    #[allow(clippy::too_many_arguments)]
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
        let _ = (collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts);
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Graph analytics (#105): `components` | `cycle` | `topo_sort` |
    /// `degree` | `communities` over the spec'd adjacency. Default: reject.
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
        let _ = (collection, analysis, direction, edge, via_edge, weight_field, opts);
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Create a vector (KNN) index. Default: reject clearly (drivers
    /// advertising `supports_vector` override with a native index).
    async fn create_vector_index(&self, collection: &str, spec: &VectorIndexSpec) -> Result<IndexInfo, AppError> {
        let _ = (collection, spec);
        Err(AppError::BadRequest(format!("driver {} has no vector-index support", self.capabilities().driver)))
    }
    /// Hybrid retrieval (#193): FTS (sparse) + KNN (dense) fused with
    /// RRF; rows fused-score desc. Default: reject clearly (needs both
    /// an FTS and a vector index; no gateway fallback exists).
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
        let _ = (collection, text_field, text_query, vec_field, query, k, rrf_k);
        Err(AppError::BadRequest(format!("driver {} has no hybrid-search support", self.capabilities().driver)))
    }
    /// Filtered hybrid retrieval (#87): admission `filters.filters` apply
    /// before fusion/truncation. Default: reject clearly (needs both an
    /// FTS and a vector index natively; no gateway emulation exists).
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
        let _ = (collection, text_field, text_query, vec_field, query, k, rrf_k, filters);
        Err(AppError::BadRequest(format!("driver {} has no filtered hybrid-search support", self.capabilities().driver)))
    }
    /// Personalized PageRank (#196): teleport mass `1 - damping` on the
    /// seed set (empty = classic PageRank); damping 0 = engine default
    /// 0.85; top 0 = all nodes. Default: reject clearly.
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
        let _ = (collection, seeds, direction, edge, via_edge, damping, top);
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Seed-scoped N-hop subgraph (#198): `{nodes, edges}` around one
    /// seed, same shape as a graph export. Default: reject clearly.
    async fn subgraph(
        &self,
        collection: &str,
        seed_id: &str,
        direction: TraverseDirection,
        edge: Option<&str>,
        via_edge: Option<&str>,
        max_depth: usize,
    ) -> Result<serde_json::Value, AppError> {
        let _ = (collection, seed_id, direction, edge, via_edge, max_depth);
        Err(AppError::BadRequest(format!("driver {} has no graph support", self.capabilities().driver)))
    }
    /// Projected subgraph (#105): `fields` keeps only those node-doc
    /// fields (raw blobs never reach graph clients). Default: delegate
    /// to `subgraph` when unprojected, reject projection otherwise.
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
        match fields {
            None => self.subgraph(collection, seed_id, direction, edge, via_edge, max_depth).await,
            Some(_) => Err(AppError::BadRequest(format!("driver {} has no subgraph projection support", self.capabilities().driver))),
        }
    }
    /// KNN search, nearest-first. Default: gateway exact scan (uniform
    /// across drivers — same rule as the sum/avg list-and-reduce
    /// defaults); native drivers override (hako: index/ANN, no doc
    /// fetch). Count-guarded like the aggregate reduce path; per-doc dim
    /// mismatch skips the doc (fail-closed per doc, never per query).
    /// `metric` steers the fallback; native drivers score with their
    /// index's own metric (authoritative) and take it as a hint only.
    async fn vector_search(
        &self,
        collection: &str,
        field: &str,
        query: &[f32],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<ScoredDoc>, AppError> {
        let n = self.count(collection, &QueryOptions::default()).await?;
        if n > MAX_VECTOR_SCAN_DOCS {
            return Err(AppError::BadRequest(format!(
                "collection too large for exact scan on this driver ({n} docs, cap {MAX_VECTOR_SCAN_DOCS}): use the hako driver for indexed search"
            )));
        }
        let mut scored: Vec<(f64, Doc)> = self
            .list(collection, &QueryOptions::default())
            .await?
            .into_iter()
            .filter_map(|d| {
                let v = d.data.get(field).and_then(json_float_array)?;
                if v.len() != query.len() {
                    return None;
                }
                Some((vector_distance(metric, query, &v), d))
            })
            .collect();
        scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(k);
        Ok(scored
            .into_iter()
            .map(|(score, doc)| ScoredDoc { id: doc.id.clone(), score, doc })
            .collect())
    }
    /// Filtered KNN (#87): admission filters (`filters.filters` only —
    /// paging/sort fields of the passed options are ignored) apply
    /// BEFORE rank truncation, so a filtered search returns a full `k`
    /// from the admitted set; `max_distance` caps the exact distance
    /// (lower is nearer, every metric). Default: gateway exact scan with
    /// the same admission semantics (count-guarded like `vector_search`);
    /// native drivers override with their indexed filtered lane.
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
        let n = self.count(collection, &QueryOptions::default()).await?;
        if n > MAX_VECTOR_SCAN_DOCS {
            return Err(AppError::BadRequest(format!(
                "collection too large for exact scan on this driver ({n} docs, cap {MAX_VECTOR_SCAN_DOCS}): use the hako driver for indexed search"
            )));
        }
        let mut scored: Vec<(f64, Doc)> = self
            .list(collection, &QueryOptions::default())
            .await?
            .into_iter()
            .filter(|d| conformance::doc_matches(d, &filters.filters))
            .filter_map(|d| {
                let v = d.data.get(field).and_then(json_float_array)?;
                if v.len() != query.len() {
                    return None;
                }
                let score = vector_distance(metric, query, &v);
                if max_distance.is_some_and(|cap| score > cap) {
                    return None;
                }
                Some((score, d))
            })
            .collect();
        scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(k);
        Ok(scored
            .into_iter()
            .map(|(score, doc)| ScoredDoc { id: doc.id.clone(), score, doc })
            .collect())
    }
    /// Batch KNN (#106): one hit list per query vector, same order.
    /// Default loops `vector_search`; native drivers override.
    async fn vector_search_batch(
        &self,
        collection: &str,
        field: &str,
        queries: &[Vec<f32>],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<Vec<ScoredDoc>>, AppError> {
        let mut out = Vec::with_capacity(queries.len());
        for q in queries {
            out.push(self.vector_search(collection, field, q, k, metric).await?);
        }
        Ok(out)
    }
    /// Query plan introspection (#106): engine explain report as JSON.
    /// Default: unsupported (501) — plans are driver-internal.
    async fn engine_explain(&self, collection: &str, q: &QueryOptions) -> Result<serde_json::Value, AppError> {
        let _ = (collection, q);
        Err(AppError::Unsupported("explain".into()))
    }
    /// Is `field`'s vector index built and searchable (#87)? Default
    /// true: drivers serving exact scans are always searchable. Native
    /// drivers override with their backfill status so clients can poll
    /// instead of blind-retrying searches.
    async fn vector_index_ready(&self, _collection: &str, _field: &str) -> Result<bool, AppError> {
        Ok(true)
    }
    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError>;
    /// Drop an index by name. Drivers without a drop API → reject clearly.
    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError>;
    /// Atomic multi-op batch (`/api/batch`, `/api/transaction`): all ops
    /// apply or none do. Reads inside observe the batch's own writes.
    /// Default: reject clearly (drivers advertising `supports_transactions`
    /// must override).
    async fn run_transaction(&self, _ops: Vec<TxOp>) -> Result<Vec<TxOut>, AppError> {
        Err(AppError::BadRequest("driver has no transaction support".into()))
    }
    /// Move docs between collections, timestamp-preserving put at dst +
    /// fresh tombstone at src; returns (moved, missing). Archive use only
    /// makes sense on hako (lazy residency, sync-withhold gate); other
    /// drivers reject clearly.
    async fn relocate(&self, _src: &str, _dst: &str, _ids: &[String]) -> Result<(Vec<String>, Vec<String>), AppError> {
        Err(AppError::BadRequest("driver has no relocate support".into()))
    }
    /// Explicit load of one (usually lazy archive) collection. Hako-only.
    async fn load_collection(&self, _collection: &str) -> Result<(), AppError> {
        Err(AppError::BadRequest("driver has no lazy-collection support".into()))
    }
    /// Explicit evict of one lazy collection. Hako-only.
    async fn unload_collection(&self, _collection: &str) -> Result<(), AppError> {
        Err(AppError::BadRequest("driver has no lazy-collection support".into()))
    }
    /// Archive-group collections present but not loaded. Hako-only.
    async fn unloaded_collections(&self) -> Result<Vec<String>, AppError> {
        Err(AppError::BadRequest("driver has no lazy-collection support".into()))
    }
    /// Delete expired (`__ttl_at`) docs; returns (collections, deleted).
    /// Default lists + deletes through normal paths (works for bare
    /// drivers); TTL decorators override to reach past their own filter.
    async fn sweep_expired(&self, per_collection_cap: usize) -> Result<(usize, usize), AppError> {
        let mut visited = 0;
        let mut deleted = 0;
        for coll in self.list_collections().await? {
            if coll.starts_with("__") {
                continue;
            }
            visited += 1;
            let expired: Vec<String> = self
                .list(&coll, &QueryOptions::default())
                .await?
                .into_iter()
                .filter(|d| ttl::is_expired(d))
                .take(per_collection_cap)
                .map(|d| d.id)
                .collect();
            for id in expired {
                if self.delete(&coll, &id).await.is_ok() {
                    deleted += 1;
                }
            }
        }
        Ok((visited, deleted))
    }
}

/// Shared handles (`Arc`) forward to the driver: decorators and caches hold
/// one handle type everywhere.
#[async_trait::async_trait]
impl<D: Database + Send + Sync> Database for Arc<D> {
    fn capabilities(&self) -> Capabilities {
        self.as_ref().capabilities()
    }
    async fn ensure_collection(&self, path: &str) -> Result<(), AppError> {
        self.as_ref().ensure_collection(path).await
    }
    async fn list_collections(&self) -> Result<Vec<String>, AppError> {
        self.as_ref().list_collections().await
    }
    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.as_ref().get(collection, id).await
    }
    async fn doc_version(&self, collection: &str, id: &str) -> Result<Option<u64>, AppError> {
        self.as_ref().doc_version(collection, id).await
    }
    async fn get_json(&self, collection: &str, id: &str) -> Result<Option<RawDoc>, AppError> {
        self.as_ref().get_json(collection, id).await
    }
    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
        self.as_ref().list(collection, q).await
    }
    async fn insert(&self, collection: &str, doc: Doc) -> Result<Doc, AppError> {
        self.as_ref().insert(collection, doc).await
    }
    async fn set(&self, collection: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError> {
        self.as_ref().set(collection, id, doc, merge).await
    }
    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.as_ref().delete(collection, id).await
    }
    async fn delete_force(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        self.as_ref().delete_force(collection, id).await
    }
    async fn restore(&self, collection: &str, id: &str) -> Result<Doc, AppError> {
        self.as_ref().restore(collection, id).await
    }
    async fn restore_available(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        self.as_ref().restore_available(collection).await
    }
    async fn delete_queue(
        &self,
        collection: Option<&str>,
    ) -> Result<Vec<RestoreRecord>, AppError> {
        self.as_ref().delete_queue(collection).await
    }
    async fn sweep_now(&self) -> Result<u64, AppError> {
        self.as_ref().sweep_now().await
    }
    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        self.as_ref().count(collection, q).await
    }
    async fn sum(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.as_ref().sum(collection, field, q).await
    }
    async fn avg(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.as_ref().avg(collection, field, q).await
    }
    async fn min(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.as_ref().min(collection, field, q).await
    }
    async fn max(&self, collection: &str, field: &str, q: &QueryOptions) -> Result<f64, AppError> {
        self.as_ref().max(collection, field, q).await
    }
    async fn group_aggregation(
        &self,
        collection: &str,
        group_field: &str,
        ops: &[AggOp],
        q: &QueryOptions,
    ) -> Result<Vec<GroupAggRow>, AppError> {
        self.as_ref().group_aggregation(collection, group_field, ops, q).await
    }
    async fn join(
        &self,
        collection: &str,
        q: &QueryOptions,
        spec: &JoinSpec,
    ) -> Result<Vec<JoinRow>, AppError> {
        self.as_ref().join(collection, q, spec).await
    }
    async fn set_schema(&self, collection: &str, schema: &CollectionSchema) -> Result<(), AppError> {
        self.as_ref().set_schema(collection, schema).await
    }
    async fn get_schema(&self, collection: &str) -> Result<Option<CollectionSchema>, AppError> {
        self.as_ref().get_schema(collection).await
    }
    async fn clear_schema(&self, collection: &str) -> Result<(), AppError> {
        self.as_ref().clear_schema(collection).await
    }
    async fn list_schemas(&self) -> Result<std::collections::HashMap<String, CollectionSchema>, AppError> {
        self.as_ref().list_schemas().await
    }
    async fn engine_stats(&self) -> Result<serde_json::Value, AppError> {
        self.as_ref().engine_stats().await
    }
    async fn cluster_info(&self) -> Result<ClusterInfo, AppError> {
        self.as_ref().cluster_info().await
    }
    async fn cluster_epoch(&self) -> Result<u64, AppError> {
        self.as_ref().cluster_epoch().await
    }
    async fn cluster_promote(&self, index: usize) -> Result<u64, AppError> {
        self.as_ref().cluster_promote(index).await
    }
    async fn cluster_refresh_health(&self) -> Result<(), AppError> {
        self.as_ref().cluster_refresh_health().await
    }
    async fn cluster_health(&self) -> Result<Vec<ReplicaHealthInfo>, AppError> {
        self.as_ref().cluster_health().await
    }
    async fn hql_classify(&self, script: &str) -> Result<Vec<HqlStmtInfo>, AppError> {
        self.as_ref().hql_classify(script).await
    }
    async fn hql_execute(&self, script: &str, params: serde_json::Value) -> Result<Vec<serde_json::Value>, AppError> {
        self.as_ref().hql_execute(script, params).await
    }
    async fn collection_stats(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.as_ref().collection_stats(collection).await
    }
    async fn effective_config(&self) -> Result<serde_json::Value, AppError> {
        self.as_ref().effective_config().await
    }
    async fn indexes_ready(&self) -> Result<bool, AppError> {
        self.as_ref().indexes_ready().await
    }
    async fn drop_collection(&self, collection: &str) -> Result<serde_json::Value, AppError> {
        self.as_ref().drop_collection(collection).await
    }
    async fn rename_collection(&self, from: &str, to: &str) -> Result<serde_json::Value, AppError> {
        self.as_ref().rename_collection(from, to).await
    }
    async fn reset_collection(&self, collection: &str) -> Result<u64, AppError> {
        self.as_ref().reset_collection(collection).await
    }
    async fn engine_flush(&self) -> Result<(), AppError> {
        self.as_ref().engine_flush().await
    }
    async fn engine_compact(&self, collection: Option<&str>) -> Result<(), AppError> {
        self.as_ref().engine_compact(collection).await
    }
    async fn engine_vacuum(&self, collection: &str) -> Result<(), AppError> {
        self.as_ref().engine_vacuum(collection).await
    }
    async fn engine_backup(&self, dest: &str) -> Result<(), AppError> {
        self.as_ref().engine_backup(dest).await
    }
    async fn patch_where(
        &self,
        collection: &str,
        filters: &[Filter],
        patch: &serde_json::Value,
    ) -> Result<u64, AppError> {
        self.as_ref().patch_where(collection, filters, patch).await
    }
    async fn delete_where(&self, collection: &str, filters: &[Filter]) -> Result<u64, AppError> {
        self.as_ref().delete_where(collection, filters).await
    }
    async fn subscribe(
        &self,
        collection: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        self.as_ref().subscribe(collection).await
    }
    async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError> {
        self.as_ref().create_index(collection, spec).await
    }
    async fn create_traverse_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        self.as_ref().create_traverse_index(collection).await
    }
    async fn create_edge_index(&self, collection: &str) -> Result<IndexInfo, AppError> {
        self.as_ref().create_edge_index(collection).await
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
        self.as_ref()
            .traverse_search(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts)
            .await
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
        self.as_ref()
            .simple_paths(collection, doc_id, direction, edge, via_edge, weight_field, max_depth, k, opts)
            .await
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
        self.as_ref()
            .graph_analysis(collection, analysis, direction, edge, via_edge, weight_field, opts)
            .await
    }
    async fn create_vector_index(&self, collection: &str, spec: &VectorIndexSpec) -> Result<IndexInfo, AppError> {
        self.as_ref().create_vector_index(collection, spec).await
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
        self.as_ref()
            .hybrid_search(collection, text_field, text_query, vec_field, query, k, rrf_k)
            .await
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
        self.as_ref()
            .graph_pagerank(collection, seeds, direction, edge, via_edge, damping, top)
            .await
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
        self.as_ref()
            .hybrid_search_filtered(collection, text_field, text_query, vec_field, query, k, rrf_k, filters)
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
        self.as_ref()
            .subgraph(collection, seed_id, direction, edge, via_edge, max_depth)
            .await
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
        self.as_ref()
            .subgraph_projected(collection, seed_id, direction, edge, via_edge, max_depth, fields)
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
        self.as_ref().vector_search(collection, field, query, k, metric).await
    }
    async fn vector_search_batch(
        &self,
        collection: &str,
        field: &str,
        queries: &[Vec<f32>],
        k: usize,
        metric: VectorMetric,
    ) -> Result<Vec<Vec<ScoredDoc>>, AppError> {
        self.as_ref().vector_search_batch(collection, field, queries, k, metric).await
    }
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
        self.as_ref()
            .vector_search_filtered(collection, field, query, k, metric, filters, max_distance)
            .await
    }
    async fn vector_index_ready(&self, collection: &str, field: &str) -> Result<bool, AppError> {
        self.as_ref().vector_index_ready(collection, field).await
    }
    async fn engine_explain(&self, collection: &str, q: &QueryOptions) -> Result<serde_json::Value, AppError> {
        self.as_ref().engine_explain(collection, q).await
    }
    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
        self.as_ref().list_indexes(collection).await
    }
    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        self.as_ref().drop_index(collection, name).await
    }
    async fn run_transaction(&self, ops: Vec<TxOp>) -> Result<Vec<TxOut>, AppError> {
        self.as_ref().run_transaction(ops).await
    }
    async fn relocate(&self, src: &str, dst: &str, ids: &[String]) -> Result<(Vec<String>, Vec<String>), AppError> {
        self.as_ref().relocate(src, dst, ids).await
    }
    async fn load_collection(&self, collection: &str) -> Result<(), AppError> {
        self.as_ref().load_collection(collection).await
    }
    async fn unload_collection(&self, collection: &str) -> Result<(), AppError> {
        self.as_ref().unload_collection(collection).await
    }
    async fn unloaded_collections(&self) -> Result<Vec<String>, AppError> {
        self.as_ref().unloaded_collections().await
    }
    async fn sweep_expired(&self, per_collection_cap: usize) -> Result<(usize, usize), AppError> {
        self.as_ref().sweep_expired(per_collection_cap).await
    }
}

/// One operation inside `run_transaction`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOp {
    pub collection: String,
    pub id: String,
    pub kind: TxOpKind,
    /// Body for Put (ignored for Read/Delete).
    #[serde(default)]
    pub doc: Option<Doc>,
}

/// Operation kind. `Put.must_exist` mirrors the legacy `update` (error when
/// absent); plain `set`/`add` create freely.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxOpKind {
    Read,
    Put { merge: bool, must_exist: bool },
    Delete,
}

/// One result, aligned with its op: the doc read/written (None for deletes
/// of absent docs) plus whether the doc existed before this op ran.
#[derive(Debug, Clone)]
pub struct TxOut {
    pub doc: Option<Doc>,
    pub existed: bool,
}

/// Cluster topology snapshot (#37 admin surface).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterInfo {
    pub members: usize,
    pub writer_index: usize,
    /// Promotion counter: in-process ordering for humans, NOT a
    /// fencing token (never persisted/transmitted across members).
    pub epoch: u64,
    /// Reads served per member (fan-out accounting).
    pub read_counts: Vec<u64>,
    /// Live socket peerings (0 = not meshed).
    pub peer_count: usize,
}

/// Statement classification for the HQL gateway (#203): the kind of one
/// parsed HQL statement plus the (logical) collection it targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HqlStmtKind {
    Select,
    /// `FROM collection/id` — a single-document read.
    PointRead,
    /// A `JOIN` command — reads **two** collections (the outer side and
    /// the inner side); the driver classifies both, so the gateway gates
    /// both (#231).
    Join,
    Insert,
    Update,
    Delete,
    /// An `UPSERT` command — inserts **or** updates, so it takes both
    /// write gates (#231).
    Upsert,
    Traverse,
    Match,
    Near,
    Hybrid,
    Begin,
    Commit,
    Rollback,
    /// `SET/CLEAR/SHOW SCHEMA` (0.26.11, #754) — engine schema ops have
    /// no ACL of their own, so the gateway gates them as admin-only.
    SchemaAdmin,
    /// `CREATE/DROP/SHOW INDEXES` (0.26.11, #755) — same admin gate.
    IndexAdmin,
    /// `EXPLAIN <read>` (0.26.11, #757): classification recurses into the
    /// inner statement, so an EXPLAIN never gates more loosely than the
    /// statement it describes. Kept as a kind for audit/introspection.
    Explain,
}

#[derive(Debug, Clone)]
pub struct HqlStmtInfo {
    pub kind: HqlStmtKind,
    /// Logical collection name (joined path segments; empty for
    /// transaction markers).
    pub collection: String,
    /// Literal document id where the statement carries one statically:
    /// the point-read segment (`FROM coll/id`) and a literal-string
    /// INSERT id. `None` when the id is parameter-bound (resolved at
    /// execution) or the statement kind has no id.
    pub doc_id: Option<String>,
}

/// One replica's health row (#37): lag in write-micros vs the writer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaHealthInfo {
    pub index: usize,
    pub lag_versions: u64,
    pub healthy: bool,
}

/// Capabilities declared by each addon driver.
#[derive(Debug, Clone)]
pub struct Capabilities {
    /// Driver name, matching `name` in driver.toml (`hako`, `postgres`, …).
    pub driver: &'static str,
    /// Realtime change watch/push (when false, core uses polling).
    pub supports_watch: bool,
    /// Atomic multi-op transactions (batch/transaction endpoint).
    pub supports_transactions: bool,
    /// Multi-field composite index (when false → reject clearly, don't stay silent).
    pub supports_composite: bool,
    /// Full-text search (when false → reject clearly).
    pub supports_fts: bool,
    /// Drop index (when false → reject clearly).
    pub supports_drop_index: bool,
    /// Unique constraint (when false → reject clearly; e.g. HakoDB).
    pub supports_unique: bool,
    /// Custom index names honored (when false → always auto, e.g. HakoDB).
    pub supports_named_index: bool,
    /// Native count/sum/avg pushdown (when true, TtlDb may compute
    /// total−expired natively instead of listing; when false it lists).
    pub supports_native_aggregation: bool,
    /// Native vector index + KNN (when true the driver serves
    /// `vector_search` from an index; when false the trait-default exact
    /// scan serves it, capped by MAX_VECTOR_SCAN_DOCS).
    pub supports_vector: bool,
    /// Soft delete / restore / sweeper surface (issue #63): when false,
    /// the admin soft-delete endpoints reject with 501 and `?mode=force`
    /// delete degrades to a plain `delete`.
    pub supports_soft_delete: bool,
}

/// One soft-delete retention record (issue #63 admin surface). Shape
/// mirrors the engine's `__hako_softdel` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreRecord {
    pub col: String,
    pub id: String,
    /// Unix seconds when the delete happened.
    pub deleted_at: i64,
    /// Unix seconds when the sweeper may purge the record.
    pub scheduled_at: i64,
    /// Encoded payload size in bytes.
    pub bytes: u64,
}

// --- Index: simple/composite/FTS management contract (HTTP_CONTRACT.md §index) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexKind {
    Simple,
    Composite,
    #[serde(rename = "fts")]
    FullText,
    /// Vector (KNN) index. Only creatable via the vector endpoint
    /// (`POST /api/vector-index`); the generic index endpoint rejects it
    /// clearly (validate_spec) so the dim/metric contract can't be skipped.
    Vector,
    /// Graph-traversal target tracking. Only creatable via the traverse
    /// endpoint (`POST /api/traverse-index`); same rejection rule.
    Traverse,
}

fn simple_kind() -> IndexKind {
    IndexKind::Simple
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSpec {
    /// Free-form name; drivers without naming (HakoDB) ignore it + auto-generate.
    pub name: Option<String>,
    /// 1 field = simple/FTS; >1 = composite (requires supports_composite).
    pub fields: Vec<String>,
    #[serde(default)]
    pub unique: bool,
    /// Sparse unique (#157): documents where any indexed field is absent
    /// (or null) are not indexed / not uniqueness-claimed, so any number
    /// of field-less docs coexist while present values stay unique.
    /// Requires `unique: true` (the engine treats sparse as inert for
    /// non-unique indexes); default false. SQL drivers implement it as a
    /// partial unique index (MySQL has no partial indexes — NULL-distinct
    /// unique semantics already give the same observable behavior).
    #[serde(default)]
    pub sparse: bool,
    #[serde(default = "simple_kind")]
    pub kind: IndexKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexInfo {
    pub name: String,
    pub fields: Vec<String>,
    pub unique: bool,
    #[serde(default)]
    pub sparse: bool,
    pub kind: IndexKind,
}

// --- Vector (KNN): uniform contract, native-or-exact serving ---

/// Exact-scan cap for the gateway fallback (same scale as the aggregate
/// reduce guard). Native drivers never list, so the cap only bounds the
/// legacy path — like MAX_AGG_SCAN_DOCS bounds the legacy reduce.
pub const MAX_VECTOR_SCAN_DOCS: u64 = 50_000;

/// Cap for RAM-scan emulation lanes that cannot push down natively
/// (`match`/`match-prefix` on SQL drivers, #120) — same policy family and
/// scale as MAX_VECTOR_SCAN_DOCS: above the cap the lane rejects loudly
/// (400) instead of scanning an unbounded collection into memory.
pub const MAX_RAM_SCAN_DOCS: u64 = 50_000;

/// Enforce MAX_RAM_SCAN_DOCS for a RAM-scan lane (#120): loud 400 above cap.
pub fn check_ram_scan_cap(total: u64) -> Result<(), AppError> {
    if total > MAX_RAM_SCAN_DOCS {
        return Err(AppError::BadRequest(format!(
            "collection too large for in-memory scan on this driver ({total} docs, cap {MAX_RAM_SCAN_DOCS}): use the hako driver for native word matching"
        )));
    }
    Ok(())
}

/// Max KNN neighbors per request (bounds the rescore/sort work; RAG
/// needs tens, not millions).
pub const MAX_VECTOR_K: usize = 1000;

/// Max BFS hits per traverse request (bounds walk + verify work).
pub const MAX_TRAVERSE_K: usize = 1000;

/// Max BFS depth per traverse request (engine hard-caps at 32; the
/// gateway clamps earlier for shared servers).
pub const MAX_TRAVERSE_DEPTH: usize = 32;

/// Distance metric for vector indexes (mirrors the engine's
/// `Metric::from_u32`: 0 = cosine, 1 = l2, 2 = inner product as
/// negated dot product, keeping "lower is nearer").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VectorMetric {
    Cosine,
    L2,
    InnerProduct,
}

/// Vector index definition for `create_vector_index`. Dim is validated
/// against the engine range (1..=4096) before reaching any driver.
#[derive(Debug, Clone)]
pub struct VectorIndexSpec {
    pub field: String,
    pub dim: u32,
    pub metric: VectorMetric,
    /// Popcount stage-1 (#190); false = int8 stage-1 (engine default).
    pub binary_stage1: bool,
    /// HNSW M (max neighbors per node); None = engine per-dim derived.
    pub m: Option<u32>,
    /// HNSW beam width at build; None = engine per-dim derived.
    pub ef_construction: Option<u32>,
    /// HNSW beam width at search; None = engine default.
    pub ef_search: Option<u32>,
}

/// One KNN hit: doc id, exact metric distance (lower is nearer), and
/// the doc itself (id-first shape, like every other row).
#[derive(Debug, Clone, Serialize)]
pub struct ScoredDoc {
    pub id: String,
    pub score: f64,
    pub doc: Doc,
}

/// One hybrid-retrieval row (#193): fused RRF score (HIGHER is better,
/// unlike ScoredDoc's distance) and the doc.
#[derive(Debug, Clone, Serialize)]
pub struct HybridDoc {
    pub id: String,
    pub score: f64,
    pub doc: Doc,
}

/// One PageRank row (#196): node as "col/id", score desc then node asc.
#[derive(Debug, Clone, Serialize)]
pub struct PagerankRow {
    pub node: String,
    pub score: f64,
}

// --- Graph traversal (uniform contract, native-only serving) ---

/// BFS direction (mirrors the engine TraverseDir).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraverseDirection {
    Outgoing,
    Incoming,
    Both,
}

/// One BFS hit: collection + id (paths cross collections), depth, doc.
#[derive(Debug, Clone, Serialize)]
pub struct PathHit {
    pub collection: String,
    pub id: String,
    pub depth: u64,
    /// Accumulated cost (BFS: hops; Dijkstra: weight sum).
    pub cost: f64,
    pub doc: Doc,
    /// Discovery route as `"collection/id"` chain incl. both ends —
    /// empty unless `include_path` was requested (#105).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    /// Edge doc (`"edge_col/id"`) per hop, `null` for inline-ref hops —
    /// aligned with `path` hops; empty unless `include_via` (#105).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<Option<String>>,
}

/// Optional traverse refinements (#105): engine `TraverseSpec`
/// predicates + route projections. All off by default (pre-#105 shape).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TraverseOptions {
    /// `(field, value)` the hit doc must carry (start node exempt).
    pub node_match: Option<(String, serde_json::Value)>,
    /// `(field, value)` edge docs must carry (via-edge hops only).
    pub edge_match: Option<(String, serde_json::Value)>,
    /// `(field, value)` routing predicate on edge docs (via hops only).
    pub edge_type: Option<(String, serde_json::Value)>,
    pub include_path: bool,
    pub include_via: bool,
}

/// Exact metric distance: cosine in [0, 2], L2 squared (sqrt-free —
/// ordering-identical to L2, same convention as the engine rescore).
/// Length mismatch (caller bug — drivers check dims first) scores INFINITY.
pub fn vector_distance(metric: VectorMetric, a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() {
        return f64::INFINITY;
    }
    match metric {
        VectorMetric::Cosine => {
            let (mut dot, mut na, mut nb) = (0.0f64, 0.0f64, 0.0f64);
            for i in 0..a.len() {
                let (x, y) = (a[i] as f64, b[i] as f64);
                dot += x * y;
                na += x * x;
                nb += y * y;
            }
            if na == 0.0 || nb == 0.0 {
                return 1.0;
            }
            1.0 - dot / (na.sqrt() * nb.sqrt())
        }
        VectorMetric::L2 => {
            a.iter().zip(b.iter()).map(|(x, y)| ((x - y) as f64).powi(2)).sum()
        }
        // Distance = -dot (engine convention): lower still means nearer.
        VectorMetric::InnerProduct => {
            -a.iter().zip(b.iter()).map(|(x, y)| (*x as f64) * (*y as f64)).sum::<f64>()
        }
    }
}

/// JSON number array (ints or floats) to f32 vector. Anything else
/// (missing, strings, nested, non-numbers) is None — the doc simply
/// doesn't participate in KNN (fail-closed per doc, never per query).
pub fn json_float_array(v: &serde_json::Value) -> Option<Vec<f32>> {
    match v {
        serde_json::Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|n| n.as_f64().map(|f| f as f32))
            .collect::<Option<Vec<_>>>(),
        _ => None,
    }
}

// --- Policy trait: replacing userrules.ts ---

/// `resource` = existing document (None for create/list), `incoming` = write body.
pub struct PolicyInput<'a> {
    pub auth: Option<&'a AuthContext>,
    pub collection: &'a str,
    pub method: Method,
    pub resource: Option<&'a Doc>,
    pub incoming: Option<&'a Doc>,
}

#[async_trait::async_trait]
pub trait Policy: Send + Sync {
    async fn allow(&self, input: PolicyInput<'_>) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parity_with_legacy_get_path_info() {
        assert_eq!(
            parse_collection_path("posts"),
            PathKind::Collection {
                collection: "posts".into()
            }
        );
        assert_eq!(
            parse_collection_path("posts/abc"),
            PathKind::Document {
                collection: "posts".into(),
                id: "abc".into()
            }
        );
        assert_eq!(
            parse_collection_path("posts/abc/revisions"),
            PathKind::Collection {
                collection: "posts/abc/revisions".into()
            }
        );
        assert_eq!(
            parse_collection_path("posts/abc/revisions/r1"),
            PathKind::Document {
                collection: "posts/abc/revisions".into(),
                id: "r1".into()
            }
        );
    }

    #[test]
    fn flat_table_parity_with_legacy() {
        assert_eq!(flat_table_name("posts"), "posts");
        assert_eq!(flat_table_name("posts/123/revisions"), "posts_revisions");
    }

    #[test]
    fn frame_doc_json_splices_id() {
        // Framed body parses to the same object `get` + serde would emit
        // (key order is id-first, which JSON does not contract).
        let inner = br#"{"_time":5,"a":1}"#;
        let out = frame_doc_json("abc", inner);
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v, serde_json::json!({"id": "abc", "_time": 5, "a": 1}));
        // Unicode ids escape; non-object inners nest instead of corrupting.
        let uni = frame_doc_json("a\"b", br#"{"x":1}"#);
        let v2: serde_json::Value = serde_json::from_slice(&uni).unwrap();
        assert_eq!(v2["id"], serde_json::json!("a\"b"));
        let odd = frame_doc_json("z", b"[1,2]");
        let v3: serde_json::Value = serde_json::from_slice(&odd).unwrap();
        assert_eq!(v3, serde_json::json!({"id": "z", "_value": [1, 2]}));
    }

    #[test]
    fn doc_serializes_sorted_id_first() {
        // Field report: 5 identical bodies, 5 md5s (HashMap order).
        // id first, data keys byte-sorted — byte-stable across requests.
        let doc = Doc {
            id: "S25000001".into(),
            data: [
                ("sid".to_string(), serde_json::json!("S25000001")),
                ("_time".to_string(), serde_json::json!(1)),
                ("status".to_string(), serde_json::json!("aktif")),
            ]
            .into_iter()
            .collect(),
        };
        let bytes = serde_json::to_vec(&doc).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.starts_with(r#"{"id":"S25000001","_time":1,"sid":"S25000001","status":"aktif"}"#), "{s}");
        // Flat wire shape still deserializes (id + sibling fields).
        let back: Doc = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.id, "S25000001");
        assert_eq!(back.data.len(), 3);
    }

    #[test]
    fn sort_by_id_uses_doc_id() {
        // `id` lives outside `data` (drivers strip it into a column):
        // ordering must follow the id, never the (absent) data field.
        let doc = |id: &str| Doc { id: id.into(), data: Default::default() };
        let mut q = QueryOptions::default();
        q.order_by.push(OrderBy { field: "id".into(), direction: Direction::Asc });
        let ids: Vec<_> = conformance::sort_and_limit(
            vec![doc("c"), doc("a"), doc("b")],
            &q,
        )
        .into_iter()
        .map(|d| d.id)
        .collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
    }

    #[test]
    fn filter_op_wire_legacy() {
        // Legacy symbolic (used by the old SDK) + word (new form) → same variant.
        for (wire, word, op) in [
            ("==", "eq", FilterOp::Eq),
            ("!=", "ne", FilterOp::Ne),
            (">", "gt", FilterOp::Gt),
            ("<", "lt", FilterOp::Lt),
            (">=", "gte", FilterOp::Gte),
            ("<=", "lte", FilterOp::Lte),
            ("array-contains", "array-contains", FilterOp::ArrayContains),
            ("array-contains-any", "array-contains-any", FilterOp::ArrayContainsAny),
            ("in", "in", FilterOp::In),
        ] {
            assert_eq!(FilterOp::parse(wire), Some(op));
            assert_eq!(FilterOp::parse(word), Some(op));
            let back: FilterOp = serde_json::from_str(&format!("\"{wire}\"")).unwrap();
            assert_eq!(back, op);
        }
        assert_eq!(FilterOp::parse("!="), Some(FilterOp::Ne));
        // #84 activated the previously-reserved word ops; engine-only ops
        // that arrive with hakodb 0.25.x (#85) stay unparseable for now.
        assert_eq!(FilterOp::parse("contains"), Some(FilterOp::Contains));
        assert_eq!(FilterOp::parse("matchPrefix"), Some(FilterOp::MatchPrefix));
        // #120: has_match + RAM cap gate.
        let mut q = QueryOptions::default();
        assert!(!q.has_match());
        q.filters.push(Filter { field: "body".into(), op: FilterOp::Match, value: serde_json::json!("x") });
        assert!(q.has_match());
        q.filters[0].op = FilterOp::Eq;
        assert!(!q.has_match());
        assert!(check_ram_scan_cap(0).is_ok());
        assert!(check_ram_scan_cap(MAX_RAM_SCAN_DOCS).is_ok());
        assert!(matches!(check_ram_scan_cap(MAX_RAM_SCAN_DOCS + 1), Err(AppError::BadRequest(_))));
        assert_eq!(FilterOp::parse("between"), Some(FilterOp::Between));
        assert!(FilterOp::parse("near").is_none(), "near stays a dedicated endpoint, not a filter op");
        // Full options JSON as sent by the old SDK.
        let q: QueryOptions = serde_json::from_str(
            r#"{"filters":[{"field":"age","op":">","value":20}],"order_by":[{"field":"age","direction":"desc"}],"limit":1}"#,
        )
        .unwrap();
        assert_eq!(q.filters[0].op, FilterOp::Gt);
        assert_eq!(q.limit, Some(1));
        // Legacy camelCase keys are also accepted.
        let qc: QueryOptions = serde_json::from_str(
            r#"{"filters":[],"orderBy":[{"field":"age","direction":"desc"}],"startAt":10,"endBefore":99}"#,
        )
        .unwrap();
        assert_eq!(qc.order_by.len(), 1);
        assert_eq!(qc.start_at, Some(serde_json::json!(10)));
        assert_eq!(qc.end_before, Some(serde_json::json!(99)));
    }
}

/// Driver contract: conformance suite + emulation helpers.
///
/// Every database addon (`hakobackend-db-*`) **must** call
/// [`conformance::run_conformance_suite`] from its own test.
/// Helpers [`conformance::doc_matches`] / [`conformance::sort_and_limit`]
/// are used by drivers without native JSON ops so filter/sort/limit
/// semantics stay **identical** across drivers (see DRIVER_CONTRACT.md).
pub mod conformance {
    use super::*;
    use std::cmp::Ordering;

    pub(crate) fn nested<'a>(data: &'a HashMap<String, serde_json::Value>, field: &str) -> Option<&'a serde_json::Value> {
        let mut cur: Option<&serde_json::Value> = None;
        for (i, part) in field.split('.').enumerate() {
            if i == 0 {
                cur = data.get(part);
            } else {
                cur = cur.and_then(|v| v.as_object()).and_then(|m| m.get(part));
            }
        }
        cur
    }

    /// Engine ordering comparator port (hakodb#613, type weights
    /// Null<Bool<Number<String<Array<Object; numeric-string and
    /// bool-int bridges; bool-string bridge fails closed (None)).
    /// Ordering ops only — Eq/Ne keep serde equality in the matcher.
    fn cmp_json(a: &serde_json::Value, b: &serde_json::Value) -> Option<Ordering> {
        use serde_json::Value as J;
        fn weight(v: &J) -> u8 {
            match v {
                J::Null => 0,
                J::Bool(_) => 1,
                J::Number(_) => 2,
                J::String(_) => 4,
                J::Array(_) => 7,
                J::Object(_) => 8,
            }
        }
        fn num_cmp(x: &serde_json::Number, y: &serde_json::Number) -> Option<Ordering> {
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                return Some(xi.cmp(&yi));
            }
            if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
                return Some(xu.cmp(&yu));
            }
            x.as_f64()?.partial_cmp(&y.as_f64()?)
        }
        fn parse_bool_like(s: &str) -> Option<bool> {
            match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        }
        match (a, b) {
            (J::Number(x), J::Number(y)) => num_cmp(x, y),
            (J::String(x), J::String(y)) => Some(x.cmp(y)),
            (J::Bool(x), J::Bool(y)) => Some(x.cmp(y)),
            (J::Null, J::Null) => Some(Ordering::Equal),
            // Numeric-string bridges (engine arms): parseable strings
            // compare numerically; unparseable fall to type weight.
            (J::String(s), J::Number(n)) => {
                let parsed = if n.is_i64() || n.is_u64() {
                    s.parse::<i64>().ok().map(serde_json::Number::from).and_then(|p| num_cmp(&p, n))
                } else {
                    s.parse::<f64>().ok().and_then(serde_json::Number::from_f64).and_then(|p| num_cmp(&p, n))
                };
                Some(parsed.unwrap_or(Ordering::Greater)) // String(4) > Number(2)
            }
            (J::Number(n), J::String(s)) => {
                let parsed = if n.is_i64() || n.is_u64() {
                    s.parse::<i64>().ok().map(serde_json::Number::from).and_then(|p| num_cmp(n, &p))
                } else {
                    s.parse::<f64>().ok().and_then(serde_json::Number::from_f64).and_then(|p| num_cmp(n, &p))
                };
                Some(parsed.unwrap_or(Ordering::Less))
            }
            // Bool-int bridge (engine compat arm).
            (J::Bool(x), J::Number(n)) => {
                let xi = serde_json::Number::from(*x as i64);
                num_cmp(&xi, n)
            }
            (J::Number(n), J::Bool(y)) => {
                let yi = serde_json::Number::from(*y as i64);
                num_cmp(n, &yi)
            }
            // Bool-string bridge: unparseable fails closed (None).
            (J::Bool(x), J::String(s)) => parse_bool_like(s).map(|y| x.cmp(&y)),
            (J::String(s), J::Bool(y)) => parse_bool_like(s).map(|x| x.cmp(y)),
            (J::Array(x), J::Array(y)) => {
                let len = x.len().cmp(&y.len());
                if len != Ordering::Equal {
                    return Some(len);
                }
                for (xi, yi) in x.iter().zip(y.iter()) {
                    let c = cmp_json(xi, yi).unwrap_or_else(|| weight(xi).cmp(&weight(yi)));
                    if c != Ordering::Equal {
                        return Some(c);
                    }
                }
                Some(Ordering::Equal)
            }
            (J::Object(x), J::Object(y)) => {
                let len = x.len().cmp(&y.len());
                if len != Ordering::Equal {
                    return Some(len);
                }
                let mut xe: Vec<_> = x.iter().collect();
                let mut ye: Vec<_> = y.iter().collect();
                xe.sort_by(|a, b| a.0.cmp(b.0));
                ye.sort_by(|a, b| a.0.cmp(b.0));
                for ((kx, vx), (ky, vy)) in xe.iter().zip(ye.iter()) {
                    let kc = kx.cmp(ky);
                    if kc != Ordering::Equal {
                        return Some(kc);
                    }
                    let c = cmp_json(vx, vy).unwrap_or_else(|| weight(vx).cmp(&weight(vy)));
                    if c != Ordering::Equal {
                        return Some(c);
                    }
                }
                Some(Ordering::Equal)
            }
            _ => Some(weight(a).cmp(&weight(b))),
        }
    }

    fn filter_matches(doc: &Doc, f: &Filter) -> bool {
        // `id` predicates match the doc id when no literal "id" field is
        // stored (engine/native lanes always decide id; RAM/belt lanes
        // must agree or main-filter id silently breaks on complex shapes).
        let owned_id;
        let v = match nested(&doc.data, &f.field) {
            Some(v) => Some(v),
            None => {
                if f.field == "id" {
                    owned_id = serde_json::Value::String(doc.id.clone());
                    Some(&owned_id)
                } else {
                    None
                }
            }
        };
        match f.op {
            FilterOp::Eq => v == Some(&f.value),
            // Absent field fails every value op (#85, engine 0.25 unified-match
            // rule): a present null is a value and compares normally.
            FilterOp::Ne => v.is_some() && v != Some(&f.value),
            FilterOp::Gt => v.and_then(|x| cmp_json(x, &f.value)).is_some_and(|o| o == Ordering::Greater),
            FilterOp::Lt => v.and_then(|x| cmp_json(x, &f.value)).is_some_and(|o| o == Ordering::Less),
            FilterOp::Gte => v
                .and_then(|x| cmp_json(x, &f.value))
                .is_some_and(|o| o != Ordering::Less),
            FilterOp::Lte => v
                .and_then(|x| cmp_json(x, &f.value))
                .is_some_and(|o| o != Ordering::Greater),
            FilterOp::In => f
                .value
                .as_array()
                .is_some_and(|arr| arr.iter().any(|item| Some(item) == v)),
            FilterOp::ArrayContains => v
                .and_then(|x| x.as_array())
                .is_some_and(|arr| arr.contains(&f.value)),
            FilterOp::ArrayContainsAny => match (v.and_then(|x| x.as_array()), f.value.as_array()) {
                (Some(hay), Some(needles)) => needles.iter().any(|n| hay.contains(n)),
                _ => false,
            },
            // Engine `NotIn` (0.25): absent field fails closed like every
            // value op; present values match everything when the operand
            // is a non-array (engine quirk) or no element equals.
            FilterOp::NotIn => match v {
                None => false,
                Some(_) => match f.value.as_array() {
                    None => true,
                    Some(allowed) => !allowed.iter().any(|item| Some(item) == v),
                },
            },
            FilterOp::ArrayAllEq => match v.and_then(|x| x.as_array()) {
                Some(items) => !items.is_empty() && items.iter().all(|item| item == &f.value),
                None => false,
            },
            FilterOp::Contains => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(needle)) => doc.contains(needle),
                _ => false,
            },
            FilterOp::StartsWith => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(prefix)) => doc.starts_with(prefix),
                _ => false,
            },
            // Engine `Match`: lowercase whole-word containment (query word
            // set ⊆ doc word set); strings only.
            FilterOp::Match => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(query)) => {
                    let doc_words: Vec<String> = doc.to_lowercase().split_whitespace().map(str::to_string).collect();
                    query.to_lowercase().split_whitespace().all(|w| doc_words.iter().any(|d| d == w))
                }
                _ => false,
            },
            // Engine `MatchPrefix`: every query word prefixes some doc word.
            FilterOp::MatchPrefix => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(query)) => {
                    let doc_words: Vec<String> = doc.to_lowercase().split_whitespace().map(str::to_string).collect();
                    query.to_lowercase().split_whitespace().all(|w| doc_words.iter().any(|d| d.starts_with(w)))
                }
                _ => false,
            },
            // #96 (engine 0.25 ops): between = inclusive Gte/Lte comparator
            // pair; malformed bounds fail closed (drivers may reject louder).
            FilterOp::Between => match (v, f.value.as_array()) {
                (Some(x), Some(bounds)) if bounds.len() == 2 => {
                    cmp_json(x, &bounds[0]).is_some_and(|o| o != Ordering::Less)
                        && cmp_json(x, &bounds[1]).is_some_and(|o| o != Ordering::Greater)
                }
                _ => false,
            },
            // Presence ops decide on presence itself; operand ignored.
            // Absent is NOT null (engine: matcher never calls comparator).
            FilterOp::IsNull => v == Some(&serde_json::Value::Null),
            FilterOp::IsNotNull => matches!(v, Some(x) if !x.is_null()),
            FilterOp::Exists => v.is_some(),
            FilterOp::ArrayContainsAll => match (v.and_then(|x| x.as_array()), f.value.as_array()) {
                (Some(hay), Some(wanted)) => {
                    !wanted.is_empty() && wanted.iter().all(|n| hay.contains(n))
                }
                _ => false,
            },
            FilterOp::ArrayAll => {
                let items = v.and_then(|x| x.as_array());
                let pred = f.value.as_object();
                match (items, pred) {
                    (Some(items), Some(pred)) if !items.is_empty() => {
                        let elem_op = pred.get("op").and_then(|o| o.as_str()).and_then(FilterOp::parse);
                        let elem_rhs = pred.get("value");
                        match (elem_op, elem_rhs) {
                            (Some(op), Some(rhs)) => {
                                // Evaluate the element predicate by
                                // rebuilding a one-field doc at the same
                                // (possibly dotted) path — recursion gives
                                // nested array-all for free.
                                let segs: Vec<&str> = f.field.split('.').collect();
                                items.iter().all(|item| {
                                    let mut root = serde_json::Map::new();
                                    let mut cur = &mut root;
                                    for seg in &segs[..segs.len() - 1] {
                                        cur = cur
                                            .entry(seg.to_string())
                                            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                                            .as_object_mut()
                                            .expect("matcher-built path object");
                                    }
                                    cur.insert(segs[segs.len() - 1].to_string(), item.clone());
                                    let data: std::collections::HashMap<String, serde_json::Value> =
                                        root.into_iter().collect();
                                    let mini = Doc { id: doc.id.clone(), data };
                                    filter_matches(&mini, &Filter { field: f.field.clone(), op, value: rhs.clone() })
                                })
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                }
            }
            FilterOp::EndsWith => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(suffix)) => doc.ends_with(suffix),
                _ => false,
            },
            FilterOp::Like => match (v.and_then(|x| x.as_str()), f.value.as_str()) {
                (Some(doc), Some(pattern)) => like_match(doc, pattern),
                _ => false,
            },
        }
    }

    /// SQL-`LIKE` pattern match (engine `like_match` port): `%` = any
    /// sequence, `_` = one char, `\` escapes the next char (trailing `\`
    /// is a literal backslash); anchored at both ends.
    fn like_match(value: &str, pattern: &str) -> bool {
        enum Tok {
            Lit(char),
            Seq,
            One,
        }
        let mut toks: Vec<Tok> = Vec::new();
        let mut it = pattern.chars();
        while let Some(c) = it.next() {
            match c {
                '%' => toks.push(Tok::Seq),
                '_' => toks.push(Tok::One),
                '\\' => toks.push(Tok::Lit(it.next().unwrap_or('\\'))),
                c => toks.push(Tok::Lit(c)),
            }
        }
        let v: Vec<char> = value.chars().collect();
        let (mut vi, mut pi) = (0usize, 0usize);
        let (mut star, mut mark): (Option<usize>, usize) = (None, 0);
        loop {
            if pi < toks.len() {
                match &toks[pi] {
                    Tok::Seq => {
                        star = Some(pi);
                        mark = vi;
                        pi += 1;
                        continue;
                    }
                    Tok::One if vi < v.len() => {
                        pi += 1;
                        vi += 1;
                        continue;
                    }
                    Tok::Lit(c) if vi < v.len() && v[vi] == *c => {
                        pi += 1;
                        vi += 1;
                        continue;
                    }
                    _ => {}
                }
            } else if vi >= v.len() {
                return true;
            }
            let Some(s) = star else { return false };
            if mark >= v.len() {
                return false;
            }
            mark += 1;
            pi = s + 1;
            vi = mark;
        }
    }

    /// Bulk-mutation reduce (#103): list matches, apply one atomic
    /// transaction. `must_exist` makes a concurrently-vanished match
    /// abort the batch (fail-closed, never partial).
    pub async fn patch_where_reduce<D: Database + ?Sized>(
        db: &D,
        collection: &str,
        filters: &[Filter],
        patch: &serde_json::Value,
    ) -> Result<u64, AppError> {
        let base: std::collections::HashMap<String, serde_json::Value> = patch
            .as_object()
            .ok_or_else(|| AppError::BadRequest("patch must be a JSON object".into()))?
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut q = QueryOptions::default();
        q.filters = filters.to_vec();
        let docs = db.list(collection, &q).await?;
        if docs.is_empty() {
            return Ok(0);
        }
        let ops: Vec<TxOp> = docs
            .iter()
            .map(|d| TxOp {
                collection: collection.to_string(),
                id: d.id.clone(),
                kind: TxOpKind::Put { merge: true, must_exist: true },
                doc: Some(Doc { id: d.id.clone(), data: base.clone() }),
            })
            .collect();
        let n = ops.len() as u64;
        db.run_transaction(ops).await?;
        Ok(n)
    }

    /// Bulk-delete reduce (#103): list matches, delete in one transaction.
    pub async fn delete_where_reduce<D: Database + ?Sized>(
        db: &D,
        collection: &str,
        filters: &[Filter],
    ) -> Result<u64, AppError> {
        let mut q = QueryOptions::default();
        q.filters = filters.to_vec();
        let docs = db.list(collection, &q).await?;
        if docs.is_empty() {
            return Ok(0);
        }
        let ops: Vec<TxOp> = docs
            .iter()
            .map(|d| TxOp {
                collection: collection.to_string(),
                id: d.id.clone(),
                kind: TxOpKind::Delete,
                doc: None,
            })
            .collect();
        let n = ops.len() as u64;
        db.run_transaction(ops).await?;
        Ok(n)
    }

    /// Standard filter predicate. Drivers without a native JSON filter
    /// (or for verification) use this function so results are ALWAYS identical.
    pub fn doc_matches(doc: &Doc, filters: &[Filter]) -> bool {
        filters.iter().all(|f| filter_matches(doc, f))
    }

    /// One elemMatch sub-filter against one array element (#104):
    /// empty field compares the element itself; a non-empty path
    /// requires a Map element (fail-closed, engine semantics).
    fn elem_filter_matches(elem: &serde_json::Value, f: &Filter) -> bool {
        if f.field.is_empty() {
            let tmp = Doc { id: String::new(), data: [("_".to_string(), elem.clone())].into_iter().collect() };
            return filter_matches(&tmp, &Filter { field: "_".into(), op: f.op, value: f.value.clone() });
        }
        match elem.as_object() {
            Some(obj) => {
                let tmp = Doc {
                    id: String::new(),
                    data: obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                };
                filter_matches(&tmp, f)
            }
            None => false,
        }
    }

    /// Three-valued state of one NOT-group member (#135, engine #503):
    /// `Some(true)` holds, `Some(false)` definitely false, `None` =
    /// UNKNOWN — a value predicate over an absent field. Presence
    /// predicates (`Exists`/`IsNull`/`IsNotNull`) are decided even when
    /// the field is absent.
    fn not_filter_state(doc: &Doc, f: &Filter) -> Option<bool> {
        match f.op {
            // Presence predicates and `id` are decided even when the
            // stored field is absent (id always exists synthetically).
            FilterOp::Exists | FilterOp::IsNull | FilterOp::IsNotNull => Some(filter_matches(doc, f)),
            _ if f.field == "id" => Some(filter_matches(doc, f)),
            _ => nested(&doc.data, &f.field).map(|_| filter_matches(doc, f)),
        }
    }

    /// AND-group state under three-valued logic: one FALSE decides the
    /// group false; otherwise any UNKNOWN makes it UNKNOWN; all TRUE
    /// (including the vacuous empty group — the belt the engine worker
    /// also applies) holds.
    fn not_group_state(doc: &Doc, g: &[Filter]) -> Option<bool> {
        let mut unknown = false;
        for f in g {
            match not_filter_state(doc, f) {
                Some(false) => return Some(false),
                None => unknown = true,
                Some(true) => {}
            }
        }
        if unknown { None } else { Some(true) }
    }

    /// OR-group state under three-valued logic (#139): any TRUE decides
    /// the group true; otherwise any UNKNOWN keeps it UNKNOWN; all
    /// FALSE (including the vacuous empty group) is FALSE.
    fn not_or_group_state(doc: &Doc, g: &[Filter]) -> Option<bool> {
        let mut unknown = false;
        for f in g {
            match not_filter_state(doc, f) {
                Some(true) => return Some(true),
                None => unknown = true,
                Some(false) => {}
            }
        }
        if unknown { None } else { Some(false) }
    }

    /// Full-options predicate (#104, #135): main filters AND (any
    /// or-group filter matches) AND (every not-group is FALSE under
    /// three-valued evaluation — an UNKNOWN group rejects the row) AND
    /// (every elemMatch clause has a matching element). Empty elemMatch
    /// sub-filters fail closed (engine refuses the clause at plan time).
    pub fn doc_matches_options(doc: &Doc, q: &QueryOptions) -> bool {
        if !doc_matches(doc, &q.filters) {
            return false;
        }
        if !q.or_groups.is_empty()
            && !q.or_groups.iter().any(|g| g.iter().any(|f| filter_matches(doc, f)))
        {
            return false;
        }
        if q.not_groups.iter().any(|g| not_group_state(doc, g) != Some(false)) {
            return false;
        }
        if q.not_or_groups.iter().any(|g| not_or_group_state(doc, g) != Some(false)) {
            return false;
        }
        for em in &q.elem_match {
            if em.filters.is_empty() {
                return false;
            }
            let hit = nested(&doc.data, &em.field)
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|e| em.filters.iter().all(|f| elem_filter_matches(e, f))));
            if !hit {
                return false;
            }
        }
        true
    }

    /// Grouped-aggregation reduce (#86/#97): groups docs by the (possibly
    /// dotted) `group_field` value in first-encounter order. Docs where
    /// the field is **absent** are excluded from grouping entirely
    /// (engine unified-match rule — the native grouped lane reads index
    /// posting lists, which carry no absent entries); a present `null`
    /// forms the `null` group. Numeric ops skip non-numeric/missing
    /// values; empty numeric sets read as 0.0 (native convention).
    pub fn group_reduce(docs: &[Doc], group_field: &str, ops: &[AggOp]) -> Vec<GroupAggRow> {
        let mut rows: Vec<GroupAggRow> = Vec::new();
        let mut members: Vec<Vec<usize>> = Vec::new();
        for (i, doc) in docs.iter().enumerate() {
            let Some(key) = nested(&doc.data, group_field).cloned() else {
                continue;
            };
            match rows.iter().position(|r| r.key == key) {
                Some(pos) => members[pos].push(i),
                None => {
                    rows.push(GroupAggRow { key, values: vec![0.0; ops.len()] });
                    members.push(vec![i]);
                }
            }
        }
        for (row, idxs) in rows.iter_mut().zip(members.iter()) {
            for (vi, op) in ops.iter().enumerate() {
                row.values[vi] = match op {
                    AggOp::Count => idxs.len() as f64,
                    AggOp::CountDistinct(f) => {
                        distinct_count(idxs.iter().filter_map(|&i| docs[i].data.get(f))) as f64
                    }
                    AggOp::Sum(f) | AggOp::Avg(f) | AggOp::Min(f) | AggOp::Max(f) => {
                        let nums: Vec<f64> = idxs
                            .iter()
                            .filter_map(|&i| docs[i].data.get(f).and_then(agg_number))
                            .collect();
                        if nums.is_empty() {
                            0.0
                        } else {
                            match op {
                                AggOp::Sum(_) => nums.iter().sum(),
                                AggOp::Avg(_) => nums.iter().sum::<f64>() / nums.len() as f64,
                                AggOp::Min(_) => nums.iter().copied().fold(f64::INFINITY, f64::min),
                                _ => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                            }
                        }
                    }
                };
            }
        }
        // Order rows by group key ascending — the engine grouped lane's
        // order (#139 M6 align reduce with native; nulls first, numbers
        // numeric, then strings, then arrays/objects by repr).
        rows.sort_by(|a, b| group_key_cmp(&a.key, &b.key));
        rows
    }

    fn group_key_cmp(a: &serde_json::Value, b: &serde_json::Value) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        fn rank(v: &serde_json::Value) -> u8 {
            match v {
                serde_json::Value::Null => 0,
                serde_json::Value::Bool(_) => 1,
                serde_json::Value::Number(_) => 2,
                serde_json::Value::String(_) => 3,
                serde_json::Value::Array(_) => 4,
                serde_json::Value::Object(_) => 5,
            }
        }
        let (ra, rb) = (rank(a), rank(b));
        if ra != rb {
            return ra.cmp(&rb);
        }
        match (a, b) {
            (serde_json::Value::Bool(x), serde_json::Value::Bool(y)) => x.cmp(y),
            (serde_json::Value::Number(x), serde_json::Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
                (Some(i), Some(j)) => i.cmp(&j),
                _ => x.as_f64().partial_cmp(&y.as_f64()).unwrap_or(Ordering::Equal),
            },
            (serde_json::Value::String(x), serde_json::Value::String(y)) => x.cmp(y),
            _ => a.to_string().cmp(&b.to_string()),
        }
    }

    /// Gateway join reduce (#88): inner-join outer docs against inner
    /// docs per `spec` (see `Database::join`). Keyed-by-id and reference
    /// modes key the inner side by doc id; field modes key the JSON
    /// rendering of the inner field value (type-sensitive: 7 != "7").
    /// Outer rows with no key or no match produce no row. `spec.fields`
    /// prunes inner docs. Callers apply joined-row limit/offset.
    pub fn join_reduce(outer_docs: &[Doc], inner_docs: &[Doc], spec: &JoinSpec) -> Vec<JoinRow> {
        let mut by_key: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
        for (i, d) in inner_docs.iter().enumerate() {
            let key = match spec.mode {
                JoinMode::Reference => Some(d.id.clone()),
                _ => match spec.on_inner.as_deref().filter(|s| !s.is_empty()) {
                    Some(f) => nested(&d.data, f).map(|v| v.to_string()),
                    None => Some(d.id.clone()),
                },
            };
            if let Some(k) = key {
                by_key.entry(k).or_default().push(i);
            }
        }
        let mut rows: Vec<JoinRow> = Vec::new();
        for outer in outer_docs {
            let key: Option<String> = match spec.mode {
                JoinMode::Reference => match outer.data.get(&spec.on_outer) {
                    Some(serde_json::Value::Object(m)) => match m.get("__ref__").and_then(|v| v.as_str()) {
                        Some(r) if m.len() == 1 => r
                            .split_once('/')
                            .filter(|(c, _)| *c == spec.collection)
                            .map(|(_, id)| id.to_string()),
                        _ => None,
                    },
                    _ => None,
                },
                JoinMode::Keyed | JoinMode::Hash => match spec.on_inner.as_deref().filter(|s| !s.is_empty()) {
                    Some(_) => nested(&outer.data, &spec.on_outer).map(|v| v.to_string()),
                    None => match outer.data.get(&spec.on_outer) {
                        Some(serde_json::Value::String(s)) => Some(s.clone()),
                        _ => None,
                    },
                },
            };
            let Some(key) = key else { continue };
            let Some(idxs) = by_key.get(&key) else { continue };
            for &i in idxs {
                let mut inner = inner_docs[i].clone();
                if !spec.fields.is_empty() {
                    inner.data.retain(|k, _| spec.fields.iter().any(|f| f == k));
                }
                rows.push(JoinRow { outer: outer.clone(), inner });
            }
        }
        rows
    }

    /// Cursor reference field: `order_by[0]` or `"id"` (legacy `rdb.ts` parity).
    pub fn cursor_field(q: &QueryOptions) -> &str {
        q.order_by.first().map(|o| o.field.as_str()).unwrap_or("id")
    }

    /// Standard cursor predicate (`rdb.ts:cursorFilter` + legacy ReQL parity):
    /// startAt `>=`, startAfter `>`, endAt `<=`, endBefore `<` on the reference field.
    /// Bound present + missing/null/incomparable value = false.
    /// Sort direction is IGNORED (legacy parity).
    /// One order-field component value for cursor comparison ("id"
    /// lives outside data — synthesized like the single-field path).
    fn cursor_component<'a>(doc: &'a Doc, field: &str, owned: &'a mut Option<serde_json::Value>) -> Option<&'a serde_json::Value> {
        match nested(&doc.data, field) {
            Some(v) => Some(v),
            None if field == "id" => {
                *owned = Some(serde_json::Value::String(doc.id.clone()));
                owned.as_ref()
            }
            None => None,
        }
    }

    /// Doc-vs-bound ordering for one cursor bound (#104): an array bound
    /// whose length matches a multi-field `order_by` compares
    /// lexicographically over the tuple; anything else is the legacy
    /// single-reference-field comparison. Direction is ignored for
    /// both (legacy parity — sort direction never flips bounds).
    fn bound_ordering(doc: &Doc, q: &QueryOptions, bound: &serde_json::Value) -> Option<Ordering> {
        if q.order_by.len() > 1 {
            if let Some(items) = bound.as_array() {
                if items.len() == q.order_by.len() {
                    for (o, item) in q.order_by.iter().zip(items.iter()) {
                        let mut owned = None;
                        let x = cursor_component(doc, &o.field, &mut owned)?;
                        match cmp_json(x, item)? {
                            Ordering::Equal => continue,
                            ord => return Some(ord),
                        }
                    }
                    return Some(Ordering::Equal);
                }
            }
        }
        let mut owned = None;
        let x = cursor_component(doc, cursor_field(q), &mut owned)?;
        cmp_json(x, bound)
    }

    pub fn matches_cursor(doc: &Doc, q: &QueryOptions) -> bool {
        let checks: [(Option<&serde_json::Value>, fn(Ordering) -> bool); 4] = [
            (q.start_at.as_ref(), |o| o != Ordering::Less),
            (q.start_after.as_ref(), |o| o == Ordering::Greater),
            (q.end_at.as_ref(), |o| o != Ordering::Greater),
            (q.end_before.as_ref(), |o| o == Ordering::Less),
        ];
        for (bound, ok) in checks {
            let Some(b) = bound else { continue };
            let Some(o) = bound_ordering(doc, q, b) else { return false };
            if !ok(o) {
                return false;
            }
        }
        true
    }

    /// Filter by cursor (applied after sorting, before limit — legacy parity).
    pub fn apply_cursor(docs: Vec<Doc>, q: &QueryOptions) -> Vec<Doc> {
        docs.into_iter().filter(|d| matches_cursor(d, q)).collect()
    }

    /// Slice offset + limit (offset first, then limit — SQL convention).
    pub fn apply_offset_limit(docs: Vec<Doc>, q: &QueryOptions) -> Vec<Doc> {
        let off = q.offset.unwrap_or(0).min(docs.len());
        let mut docs = docs.into_iter().skip(off).collect::<Vec<_>>();
        if let Some(n) = q.limit {
            docs.truncate(n);
        }
        docs
    }

    /// Standard list pipeline: sort → cursor → offset → limit (legacy parity).
    /// Emulating drivers / MemDb use this so results are ALWAYS identical.
    /// `id` compares the document id (it lives outside `data`).
    pub fn sort_and_limit(mut docs: Vec<Doc>, q: &QueryOptions) -> Vec<Doc> {
        if !q.order_by.is_empty() {
            docs.sort_by(|a, b| {
                for o in &q.order_by {
                    let ord = if o.field == "id" {
                        a.id.cmp(&b.id)
                    } else {
                        match (nested(&a.data, &o.field), nested(&b.data, &o.field)) {
                            (Some(x), Some(y)) => cmp_json(x, y).unwrap_or(Ordering::Equal),
                            (Some(_), None) => Ordering::Greater,
                            (None, Some(_)) => Ordering::Less,
                            (None, None) => Ordering::Equal,
                        }
                    };
                    let ord = match o.direction {
                        Direction::Asc => ord,
                        Direction::Desc => ord.reverse(),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
        }
        apply_offset_limit(apply_cursor(docs, q), q)
    }

    fn mk(data: serde_json::Value) -> Doc {
        Doc {
            id: String::new(),
            data: data.as_object().unwrap().clone().into_iter().collect(),
        }
    }

    /// Conformance suite. Unique collection per run so parallel runs stay isolated.
    /// Failing here = the driver must not be registered yet.
    pub async fn run_conformance_suite(db: &impl Database) {
        assert!(!db.capabilities().driver.is_empty(), "capabilities().driver is required");
        let coll = format!("conf_{}_{}", std::process::id(), nanos());
        let q0 = QueryOptions::default();

        // 1. A fresh collection = empty list.
        assert!(db.list(&coll, &q0).await.unwrap().is_empty());

        // 2. Insert without id -> id filled; get roundtrip.
        let d = db
            .insert(&coll, mk(serde_json::json!({"name": "a", "age": 30, "tags": ["x", "y"]})))
            .await
            .unwrap();
        assert!(!d.id.is_empty(), "insert must fill an empty id");
        let got = db.get(&coll, &d.id).await.unwrap().expect("get after insert");
        assert_eq!(got.data.get("name"), Some(&serde_json::json!("a")));

        // 3. Extra data for queries.
        for (name, age, tags) in [("b", 25, vec!["y"]), ("c", 35, vec!["z"])] {
            db.insert(
                &coll,
                mk(serde_json::json!({"name": name, "age": age, "tags": tags})),
            )
            .await
            .unwrap();
        }
        assert_eq!(db.list(&coll, &q0).await.unwrap().len(), 3);

        // 4. All filter operators.
        let filtered = |op: FilterOp, value: serde_json::Value| {
            let mut q = QueryOptions::default();
            q.filters.push(Filter {
                field: "age".into(),
                op,
                value,
            });
            q
        };
        let n = |q: QueryOptions| {
            let coll = coll.clone();
            async move { db.list(&coll, &q).await.unwrap().len() }
        };
        assert_eq!(n(filtered(FilterOp::Eq, serde_json::json!(25))).await, 1);
        assert_eq!(n(filtered(FilterOp::Ne, serde_json::json!(25))).await, 2);
        assert_eq!(n(filtered(FilterOp::Gt, serde_json::json!(30))).await, 1);
        assert_eq!(n(filtered(FilterOp::Gte, serde_json::json!(30))).await, 2);
        assert_eq!(n(filtered(FilterOp::Lt, serde_json::json!(30))).await, 1);
        assert_eq!(n(filtered(FilterOp::Lte, serde_json::json!(30))).await, 2);

        let mut qi = QueryOptions::default();
        qi.filters.push(Filter {
            field: "age".into(),
            op: FilterOp::In,
            value: serde_json::json!([25, 35]),
        });
        assert_eq!(db.list(&coll, &qi).await.unwrap().len(), 2);

        let mut qt = QueryOptions::default();
        qt.filters.push(Filter {
            field: "tags".into(),
            op: FilterOp::ArrayContains,
            value: serde_json::json!("y"),
        });
        assert_eq!(db.list(&coll, &qt).await.unwrap().len(), 2);

        let mut qa = QueryOptions::default();
        qa.filters.push(Filter {
            field: "tags".into(),
            op: FilterOp::ArrayContainsAny,
            value: serde_json::json!(["x", "z"]),
        });
        assert_eq!(db.list(&coll, &qa).await.unwrap().len(), 2);

        // 5. Order + limit + count.
        let mut qo = QueryOptions::default();
        qo.order_by.push(OrderBy {
            field: "age".into(),
            direction: Direction::Desc,
        });
        qo.limit = Some(2);
        let rows = db.list(&coll, &qo).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].data.get("age"), Some(&serde_json::json!(35)));
        assert_eq!(db.count(&coll, &q0).await.unwrap(), 3);

        // 5a. Order by id follows id order, never insertion order (`id`
        // lives outside the doc body on every driver).
        let idcoll = format!("{coll}_ids");
        for id in ["c", "a", "b"] {
            db.set(&idcoll, id, mk(serde_json::json!({"v": 1})), false).await.unwrap();
        }
        let ids = |dir: Direction| {
            let coll = idcoll.clone();
            async move {
                let mut q = QueryOptions::default();
                q.order_by.push(OrderBy { field: "id".into(), direction: dir });
                db.list(&coll, &q)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|d| d.id)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(ids(Direction::Asc).await, vec!["a", "b", "c"]);
        assert_eq!(ids(Direction::Desc).await, vec!["c", "b", "a"]);
        for id in ["c", "a", "b"] {
            db.delete(&idcoll, id).await.unwrap();
        }

        // 5b. Cursor (reference = order_by[0]) + offset. rdb.ts:cursorFilter parity.
        let ordered = |cursor: QueryOptions| {
            let mut q = cursor;
            q.order_by.push(OrderBy { field: "age".into(), direction: Direction::Asc });
            q
        };
        let ages = |q: QueryOptions| {
            let coll = coll.clone();
            async move {
                db.list(&coll, &q)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|d| d.data.get("age").cloned().unwrap_or(serde_json::Value::Null))
                    .collect::<Vec<_>>()
            }
        };
        let mut qc = QueryOptions::default();
        qc.start_after = Some(serde_json::json!(25));
        assert_eq!(ages(ordered(qc)).await, vec![serde_json::json!(30), serde_json::json!(35)]);
        let mut qc2 = QueryOptions::default();
        qc2.start_at = Some(serde_json::json!(30));
        qc2.end_at = Some(serde_json::json!(35));
        assert_eq!(ages(ordered(qc2)).await, vec![serde_json::json!(30), serde_json::json!(35)]);
        let mut qc3 = QueryOptions::default();
        qc3.end_before = Some(serde_json::json!(30));
        assert_eq!(ages(ordered(qc3)).await, vec![serde_json::json!(25)]);
        // Offset after sorting, before limit.
        let mut qoff = QueryOptions::default();
        qoff.order_by.push(OrderBy { field: "age".into(), direction: Direction::Asc });
        qoff.offset = Some(1);
        qoff.limit = Some(1);
        assert_eq!(ages(qoff).await, vec![serde_json::json!(30)]);
        // Documents missing the reference field + an active cursor = excluded (ReQL parity).
        let ageless = db.insert(&coll, mk(serde_json::json!({"name": "d"}))).await.unwrap();
        let mut qnull = QueryOptions::default();
        qnull.order_by.push(OrderBy { field: "age".into(), direction: Direction::Asc });
        qnull.start_after = Some(serde_json::json!(0));
        let got = ages(qnull).await;
        assert!(!got.contains(&serde_json::Value::Null));
        db.delete(&coll, &ageless.id).await.unwrap();

        // 5c. Aggregates: min/max/sum/avg/count + grouped (#86). Runs
        // before section 6 replaces a doc (ages are 25/30/35 here).
        assert_eq!(db.min(&coll, "age", &q0).await.unwrap(), 25.0);
        assert_eq!(db.max(&coll, "age", &q0).await.unwrap(), 35.0);
        assert_eq!(db.min(&coll, "absent", &q0).await.unwrap(), 0.0);
        let gcoll = format!("{coll}_grp");
        for (cat, age) in [("x", 10), ("y", 5), ("x", 20)] {
            db.insert(&gcoll, mk(serde_json::json!({"cat": cat, "age": age}))).await.unwrap();
        }
        db.insert(&gcoll, mk(serde_json::json!({"cat": null, "age": 7}))).await.unwrap(); // present-null -> null group
        db.insert(&gcoll, mk(serde_json::json!({"age": 99}))).await.unwrap(); // absent cat -> excluded from grouping (#97)
        let rows = db
            .group_aggregation(
                &gcoll,
                "cat",
                &[AggOp::Count, AggOp::Sum("age".into()), AggOp::Min("age".into()), AggOp::Max("age".into()), AggOp::Avg("age".into())],
                &q0,
            )
            .await
            .unwrap();
        let by_key = |k: serde_json::Value| rows.iter().find(|r| r.key == k).expect("group row").values.clone();
        assert_eq!(by_key(serde_json::json!("x")), vec![2.0, 30.0, 10.0, 20.0, 15.0]);
        assert_eq!(by_key(serde_json::json!("y")), vec![1.0, 5.0, 5.0, 5.0, 5.0]);
        assert_eq!(by_key(serde_json::Value::Null), vec![1.0, 7.0, 7.0, 7.0, 7.0]);
        // Absent-cat doc (age 99) is in no group: counts sum to 4, not 5.
        assert_eq!(rows.iter().map(|r| r.values[0]).sum::<f64>(), 4.0);
        // 5c-ii. Join (#88): gateway reduce semantics every driver must
        // agree on (native lanes override with identical results).
        {
            let jinner = format!("{coll}_auth88");
            let jouter = format!("{coll}_post88");
            let doc = |id: &str, v: serde_json::Value| Doc {
                id: id.into(),
                data: v.as_object().unwrap().iter().map(|(k, val)| (k.clone(), val.clone())).collect(),
            };
            db.insert(&jinner, doc("a1", serde_json::json!({"name": "Ada", "code": "ada"}))).await.unwrap();
            db.insert(&jinner, doc("a2", serde_json::json!({"name": "Bo", "code": "bo"}))).await.unwrap();
            db.insert(&jouter, doc("p1", serde_json::json!({"author": "a1", "code": "bo", "ref": {"__ref__": format!("{jinner}/a2")}}))).await.unwrap();
            db.insert(&jouter, doc("p2", serde_json::json!({"author": "missing", "code": "bo"}))).await.unwrap();
            db.insert(&jouter, doc("p3", serde_json::json!({"title": "nokey"}))).await.unwrap();
            let pairs = |rows: &[JoinRow]| {
                let mut v: Vec<(String, String)> = rows.iter().map(|r| (r.outer.id.clone(), r.inner.id.clone())).collect();
                v.sort();
                v
            };
            // Keyed by inner doc id: p2 (missing target) and p3 (no key) drop out.
            let rows = db.join(&jouter, &q0, &JoinSpec { collection: jinner.clone(), on_outer: "author".into(), on_inner: None, mode: JoinMode::Keyed, fields: vec![] }).await.unwrap();
            assert_eq!(pairs(&rows), vec![("p1".to_string(), "a1".to_string())]);
            // Hash by inner field: both posts carry code "bo" -> a2.
            let rows = db.join(&jouter, &q0, &JoinSpec { collection: jinner.clone(), on_outer: "code".into(), on_inner: Some("code".into()), mode: JoinMode::Hash, fields: vec![] }).await.unwrap();
            assert_eq!(pairs(&rows), vec![("p1".to_string(), "a2".to_string()), ("p2".to_string(), "a2".to_string())]);
            // Reference: the __ref__ marker names the inner doc directly.
            let rows = db.join(&jouter, &q0, &JoinSpec { collection: jinner.clone(), on_outer: "ref".into(), on_inner: None, mode: JoinMode::Reference, fields: vec![] }).await.unwrap();
            assert_eq!(pairs(&rows), vec![("p1".to_string(), "a2".to_string())]);
            // Inner-field pruning + joined-row limit.
            let mut spec = JoinSpec { collection: jinner.clone(), on_outer: "code".into(), on_inner: Some("code".into()), mode: JoinMode::Hash, fields: vec!["name".into()] };
            let rows = db.join(&jouter, &q0, &spec).await.unwrap();
            assert!(rows.iter().all(|r| r.inner.data.len() == 1 && r.inner.data.contains_key("name")));
            spec.fields.clear();
            let mut ql = QueryOptions::default();
            ql.limit = Some(1);
            let rows = db.join(&jouter, &ql, &spec).await.unwrap();
            assert_eq!(rows.len(), 1, "limit slices joined rows");
        }
        // 5d. Word/text operators (#84): contains/starts-with (case-sensitive),
        // not-in (incl. the engine non-array quirk), array-all-eq. Match and
        // match-prefix live outside this suite — SQL drivers reject them
        // loudly (tokenization differs), so they're covered by the core
        // reference test and the hako-native adapter test instead.
        {
            let tc = format!("{coll}_txt84");
            for (title, n, tags) in [
                ("Hello World foo", 1, serde_json::json!(["x", "x"])),
                ("hello there", 2, serde_json::json!(["x", "y"])),
                ("HELLO", 3, serde_json::json!([])),
            ] {
                db.insert(&tc, mk(serde_json::json!({"title": title, "n": n, "tags": tags})))
                    .await
                    .unwrap();
            }
            let count_f = |field: &str, op: FilterOp, value: serde_json::Value| {
                let tc = tc.clone();
                let field = field.to_string();
                async move {
                    let mut q = QueryOptions::default();
                    q.filters.push(Filter { field, op, value });
                    db.list(&tc, &q).await.unwrap().len()
                }
            };
            assert_eq!(count_f("title", FilterOp::Contains, serde_json::json!("ello")).await, 2);
            assert_eq!(count_f("title", FilterOp::StartsWith, serde_json::json!("Hello")).await, 1);
            assert_eq!(count_f("n", FilterOp::NotIn, serde_json::json!([1, 3])).await, 1);
            assert_eq!(count_f("n", FilterOp::NotIn, serde_json::json!(5)).await, 3);
            assert_eq!(count_f("tags", FilterOp::ArrayAllEq, serde_json::json!("x")).await, 1);
            // Absent field fails every value op (engine 0.25 unified-match,
            // adopted by the contract in #85 — Ne included).
            assert_eq!(count_f("absent", FilterOp::NotIn, serde_json::json!([1])).await, 0);
            assert_eq!(count_f("absent", FilterOp::Ne, serde_json::json!(1)).await, 0);
            assert_eq!(count_f("absent", FilterOp::Contains, serde_json::json!("x")).await, 0);
        }

        // 5e. 0.25.x ops (#96): between, presence (is-null/is-not-null/
        // exists — absent is not null), like (anchored SQL pattern),
        // ends-with (case-sensitive).
        {
            let tc = format!("{coll}_ops025");
            for doc in [
                serde_json::json!({"n": 5, "s": "hello world", "v": null}),
                serde_json::json!({"n": 15, "s": "hello"}),
                serde_json::json!({"n": 25, "s": "bye world", "v": 1}),
            ] {
                db.insert(&tc, mk(doc)).await.unwrap();
            }
            let count_f = |field: &str, op: FilterOp, value: serde_json::Value| {
                let tc = tc.clone();
                let field = field.to_string();
                async move {
                    let mut q = QueryOptions::default();
                    q.filters.push(Filter { field, op, value });
                    db.list(&tc, &q).await.unwrap().len()
                }
            };
            assert_eq!(count_f("n", FilterOp::Between, serde_json::json!([10, 20])).await, 1);
            assert_eq!(count_f("n", FilterOp::Between, serde_json::json!([5, 25])).await, 3);
            assert_eq!(count_f("v", FilterOp::IsNull, serde_json::json!(null)).await, 1);
            assert_eq!(count_f("v", FilterOp::IsNotNull, serde_json::json!(null)).await, 1);
            assert_eq!(count_f("v", FilterOp::Exists, serde_json::json!(null)).await, 2);
            assert_eq!(count_f("absent", FilterOp::Exists, serde_json::json!(null)).await, 0);
            assert_eq!(count_f("absent", FilterOp::IsNull, serde_json::json!(null)).await, 0);
            assert_eq!(count_f("s", FilterOp::Like, serde_json::json!("hello%")).await, 2);
            assert_eq!(count_f("s", FilterOp::Like, serde_json::json!("%world")).await, 2);
            assert_eq!(count_f("s", FilterOp::Like, serde_json::json!("h_llo")).await, 1);
            assert_eq!(count_f("s", FilterOp::Like, serde_json::json!("HELLO%")).await, 0);
            assert_eq!(count_f("s", FilterOp::EndsWith, serde_json::json!("world")).await, 2);
            assert_eq!(count_f("s", FilterOp::EndsWith, serde_json::json!("World")).await, 0);
        }

        // 5g. Element-wise array ops (#612/#179) + NULL-ordering
        // conformance (#613): empty operands/arrays fail closed,
        // absent fields fail, null bounds decide by type weight.
        {
            let tc = format!("{coll}_arr26");
            for doc in [
                serde_json::json!({"tags": ["a", "b", "c"], "scores": [10, 20], "one": [5]}),
                serde_json::json!({"tags": ["a", "b"], "scores": [5, -1]}),
                serde_json::json!({"tags": "nope", "scores": []}),
                serde_json::json!({"other": 1}),
            ] {
                db.insert(&tc, mk(doc)).await.unwrap();
            }
            let count_f = |field: &str, op: FilterOp, value: serde_json::Value| {
                let tc = tc.clone();
                let field = field.to_string();
                async move {
                    let mut q = QueryOptions::default();
                    q.filters.push(Filter { field, op, value });
                    db.list(&tc, &q).await.unwrap().len()
                }
            };
            assert_eq!(count_f("tags", FilterOp::ArrayContainsAll, serde_json::json!(["a", "c"])).await, 1);
            assert_eq!(count_f("tags", FilterOp::ArrayContainsAll, serde_json::json!(["a"])).await, 2);
            assert_eq!(count_f("tags", FilterOp::ArrayContainsAll, serde_json::json!([])).await, 0, "empty operand fails closed");
            assert_eq!(count_f("tags", FilterOp::ArrayContainsAll, serde_json::json!(["a", "z"])).await, 0);
            assert_eq!(count_f("scores", FilterOp::ArrayAll, serde_json::json!({"op": "gt", "value": 0})).await, 1);
            assert_eq!(count_f("scores", FilterOp::ArrayAll, serde_json::json!({"op": ">=", "value": 5})).await, 1);
            assert_eq!(count_f("scores", FilterOp::ArrayAll, serde_json::json!({"op": "==", "value": 5})).await, 0);
            assert_eq!(count_f("one", FilterOp::ArrayAll, serde_json::json!({"op": "==", "value": 5})).await, 1);
            assert_eq!(count_f("tags", FilterOp::ArrayAll, serde_json::json!({"op": "in", "value": ["a", "b", "c"]})).await, 2);
            assert_eq!(count_f("scores", FilterOp::ArrayAll, serde_json::json!({"op": "between", "value": [0, 100]})).await, 1);
            assert_eq!(count_f("nope", FilterOp::ArrayAll, serde_json::json!({"op": "==", "value": 1})).await, 0);
        }
        {
            let tc = format!("{coll}_null26");
            for doc in [
                serde_json::json!({"v": null}),
                serde_json::json!({"v": 5}),
                serde_json::json!({"v": "x"}),
                serde_json::json!({"other": 1}),
                serde_json::json!({"v": false}),
            ] {
                db.insert(&tc, mk(doc)).await.unwrap();
            }
            let count_f = |field: &str, op: FilterOp, value: serde_json::Value| {
                let tc = tc.clone();
                let field = field.to_string();
                async move {
                    let mut q = QueryOptions::default();
                    q.filters.push(Filter { field, op, value });
                    db.list(&tc, &q).await.unwrap().len()
                }
            };
            // #613: Null is the lowest type weight.
            assert_eq!(count_f("v", FilterOp::Gt, serde_json::json!(null)).await, 3, "gt:null = present non-null");
            assert_eq!(count_f("v", FilterOp::Gte, serde_json::json!(null)).await, 4, "gte:null = all present");
            assert_eq!(count_f("v", FilterOp::Lt, serde_json::json!(null)).await, 0, "lt:null = nothing");
            assert_eq!(count_f("v", FilterOp::Lte, serde_json::json!(null)).await, 1, "lte:null = present-null only");
            assert_eq!(count_f("v", FilterOp::Between, serde_json::json!([null, null])).await, 1);
        }

        // 5f. Bulk mutation (#103): patch/delete by filter, exact counts.
        {
            let n = db
                .patch_where(
                    &coll,
                    &[Filter { field: "age".into(), op: FilterOp::Gt, value: serde_json::json!(28) }],
                    &serde_json::json!({"flag": true}),
                )
                .await
                .unwrap();
            assert_eq!(n, 2, "ages 30+35 patched, 25 not");
            let flagged = db.get(&coll, &d.id).await.unwrap().expect("doc a");
            assert_eq!(flagged.data.get("flag"), Some(&serde_json::json!(true)));
            let n = db
                .delete_where(&coll, &[Filter { field: "name".into(), op: FilterOp::Eq, value: serde_json::json!("b") }])
                .await
                .unwrap();
            assert_eq!(n, 1);
            assert_eq!(db.count(&coll, &q0).await.unwrap(), 2);
            let n = db
                .patch_where(&coll, &[Filter { field: "age".into(), op: FilterOp::Gt, value: serde_json::json!(1000) }], &serde_json::json!({"x": 1}))
                .await
                .unwrap();
            assert_eq!(n, 0, "no-match patch is a no-op");
        }

        // 5g. Query shape (#104): or-groups (flattened-any), not-groups
        // (no group fully matches), elemMatch (per-element AND), and
        // composite (tuple) cursors over multi-field order_by.
        {
            let gc = format!("{coll}_q104");
            for doc in [
                serde_json::json!({"name": "a", "age": 30, "tags": [{"sku": "x1", "qty": 2}, {"sku": "y1", "qty": 1}]}),
                serde_json::json!({"name": "b", "age": 20, "tags": [{"sku": "x2", "qty": 5}]}),
                serde_json::json!({"name": "c", "age": 10, "tags": []}),
            ] {
                db.insert(&gc, mk(doc)).await.unwrap();
            }
            let cnt = |build: &dyn Fn(&mut QueryOptions)| {
                let gc = gc.clone();
                let mut q = QueryOptions::default();
                build(&mut q);
                async move { db.list(&gc, &q).await.unwrap().len() }
            };
            let gt = |field: &str, v: i64| Filter { field: field.into(), op: FilterOp::Gt, value: serde_json::json!(v) };
            let eq = |field: &str, v: &str| Filter { field: field.into(), op: FilterOp::Eq, value: serde_json::json!(v) };
            assert_eq!(cnt(&|q: &mut QueryOptions| q.or_groups = vec![vec![gt("age", 25)], vec![eq("name", "b")]]).await, 2);
            assert_eq!(cnt(&|q: &mut QueryOptions| q.not_groups = vec![vec![Filter { field: "age".into(), op: FilterOp::Gte, value: serde_json::json!(20) }]]).await, 1);
            assert_eq!(cnt(&|q: &mut QueryOptions| q.elem_match = vec![ElemMatch { field: "tags".into(), filters: vec![eq("sku", "x1")] }]).await, 1);
            assert_eq!(cnt(&|q: &mut QueryOptions| q.elem_match = vec![ElemMatch { field: "tags".into(), filters: vec![gt("qty", 4)] }]).await, 1);
            assert_eq!(cnt(&|q: &mut QueryOptions| q.elem_match = vec![ElemMatch { field: "tags".into(), filters: vec![eq("sku", "x1"), gt("qty", 4)] }]).await, 0);
            assert_eq!(cnt(&|q: &mut QueryOptions| q.elem_match = vec![ElemMatch { field: "tags".into(), filters: vec![] }]).await, 0);
            // 5g-ii (#135): NOT groups are three-valued — a value
            // predicate over an absent field is UNKNOWN and rejects the
            // row; presence predicates are decided (NOT EXISTS passes
            // absent docs); present-null compares as a value.
            {
                let gc2 = format!("{coll}_q135");
                for doc in [
                    serde_json::json!({"name": "x", "age": 30}),
                    serde_json::json!({"name": "y"}),
                    serde_json::json!({"name": "z", "age": null}),
                ] {
                    db.insert(&gc2, mk(doc)).await.unwrap();
                }
                let cnt2 = |build: &dyn Fn(&mut QueryOptions)| {
                    let gc2 = gc2.clone();
                    let mut q = QueryOptions::default();
                    build(&mut q);
                    async move { db.list(&gc2, &q).await.unwrap().len() }
                };
                let gte = |field: &str, v: i64| Filter { field: field.into(), op: FilterOp::Gte, value: serde_json::json!(v) };
                let ex = |field: &str| Filter { field: field.into(), op: FilterOp::Exists, value: serde_json::json!(null) };
                // x: group holds -> out. y: absent -> UNKNOWN -> out. z: null >= 20 false -> group false -> in.
                assert_eq!(cnt2(&|q: &mut QueryOptions| q.not_groups = vec![vec![gte("age", 20)]]).await, 1);
                // NOT EXISTS: only the absent-age doc passes.
                assert_eq!(cnt2(&|q: &mut QueryOptions| q.not_groups = vec![vec![ex("age")]]).await, 1);
                // OR-NOT (#139): group holds when ANY member holds.
                // x(age30): age>=25 true -> out. y(no age): age UNKNOWN but
                // name=="y" true -> group true -> out. z(age null): false/false -> in.
                assert_eq!(
                    cnt2(&|q: &mut QueryOptions| {
                        q.not_or_groups = vec![vec![
                            Filter { field: "age".into(), op: FilterOp::Gte, value: serde_json::json!(25) },
                            Filter { field: "name".into(), op: FilterOp::Eq, value: serde_json::json!("y") },
                        ]]
                    })
                    .await,
                    1
                );
                // Empty NOT group: vacuously TRUE group -> nothing passes.
                assert_eq!(cnt2(&|q: &mut QueryOptions| q.not_groups = vec![vec![]]).await, 0);
            }
            // Composite cursor: order (age asc, name asc) -> c(10), b(20), a(30).
            let names = |build: &dyn Fn(&mut QueryOptions)| {
                let gc = gc.clone();
                let mut q = QueryOptions::default();
                q.order_by = vec![
                    OrderBy { field: "age".into(), direction: Direction::Asc },
                    OrderBy { field: "name".into(), direction: Direction::Asc },
                ];
                build(&mut q);
                async move {
                    db.list(&gc, &q).await.unwrap().iter().map(|d| d.data.get("name").cloned()).collect::<Vec<_>>()
                }
            };
            assert_eq!(names(&|q: &mut QueryOptions| q.start_after = Some(serde_json::json!([20, "b"]))).await, vec![Some(serde_json::json!("a"))]);
            assert_eq!(names(&|q: &mut QueryOptions| q.end_before = Some(serde_json::json!([20, "b"]))).await, vec![Some(serde_json::json!("c"))]);
        }

        // 6. set merge=false replaces; merge=true shallow-merges.
        db.set(&coll, &d.id, mk(serde_json::json!({"name": "a2"})), false)
            .await
            .unwrap();
        let r = db.get(&coll, &d.id).await.unwrap().unwrap();
        assert_eq!(r.data.get("name"), Some(&serde_json::json!("a2")));
        assert!(!r.data.contains_key("age"), "replace must drop old fields");

        db.set(&coll, &d.id, mk(serde_json::json!({"city": "bdg"})), true)
            .await
            .unwrap();
        let m = db.get(&coll, &d.id).await.unwrap().unwrap();
        assert_eq!(m.data.get("name"), Some(&serde_json::json!("a2")));
        assert_eq!(m.data.get("city"), Some(&serde_json::json!("bdg")));

        // 7. delete returns prev; get -> None.
        let prev = db.delete(&coll, &d.id).await.unwrap();
        assert!(prev.is_some(), "delete must return the previous document");
        assert!(db.get(&coll, &d.id).await.unwrap().is_none());
        assert!(db.delete(&coll, &d.id).await.unwrap().is_none());

        // 8. subscribe must not error.
        assert!(db.subscribe(&coll).await.is_ok());

        // 8b. Subcollections: slash paths are exact collections — a doc in
        // `posts/123/revisions` never leaks into `posts` or bare `revisions`.
        let sub = format!("{coll}/doc1/revisions");
        db.set(&sub, "r1", mk(serde_json::json!({"t": 1})), false).await.unwrap();
        assert!(db.get(&sub, "r1").await.unwrap().is_some());
        let top = db.list(&coll, &q0).await.unwrap();
        assert!(!top.iter().any(|d| d.id == "r1"), "sub doc must not leak into parent list");
        let grp = db.list(&sub, &q0).await.unwrap();
        assert_eq!(grp.len(), 1);
        db.delete(&sub, "r1").await.unwrap();

        // 9. run_transaction: read-your-writes, must_exist, atomic rollback.
        let txc = format!("{coll}_tx");
        let put = |id: &str, age: i64| TxOp {
            collection: txc.clone(),
            id: id.into(),
            kind: TxOpKind::Put { merge: false, must_exist: false },
            doc: Some(mk(serde_json::json!({"age": age}))),
        };
        let out = db
            .run_transaction(vec![
                put("t1", 1),
                put("t2", 2),
                TxOp {
                    collection: txc.clone(),
                    id: "t1".into(),
                    kind: TxOpKind::Read,
                    doc: None,
                },
            ])
            .await
            .unwrap();
        assert_eq!(out.len(), 3);
        assert!(!out[0].existed && !out[1].existed);
        assert!(out[2].existed);
        assert_eq!(out[2].doc.as_ref().unwrap().data.get("age"), Some(&serde_json::json!(1)));
        // must_exist on a missing doc aborts the whole batch.
        let bad = db
            .run_transaction(vec![
                put("t3", 3),
                TxOp {
                    collection: txc.clone(),
                    id: "ghost".into(),
                    kind: TxOpKind::Put { merge: true, must_exist: true },
                    doc: Some(mk(serde_json::json!({"age": 9}))),
                },
            ])
            .await;
        assert!(matches!(bad, Err(AppError::NotFound)));
        assert!(db.get(&txc, "t3").await.unwrap().is_none(), "abort must roll back t3");
        // Delete reports prev + existed.
        let del = db
            .run_transaction(vec![TxOp {
                collection: txc.clone(),
                id: "t1".into(),
                kind: TxOpKind::Delete,
                doc: None,
            }])
            .await
            .unwrap();
        assert!(del[0].existed && del[0].doc.is_some());
        assert!(db.get(&txc, "t1").await.unwrap().is_none());
    }

    fn nanos() -> u128 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    // --- Index contract: shared validation + suite ---

    /// Standard spec validation against capabilities. Used by all drivers so
    /// rejections are identical (no silent-ignore).
    pub fn validate_spec(caps: Capabilities, spec: &IndexSpec) -> Result<(), AppError> {
        if spec.kind == IndexKind::Vector {
            return Err(AppError::BadRequest("vector indexes need dim+metric: use POST /api/vector-index".into()));
        }
        if spec.kind == IndexKind::Traverse {
            return Err(AppError::BadRequest("traverse tracking needs no field: use POST /api/traverse-index".into()));
        }
        if spec.fields.is_empty() {
            return Err(AppError::BadRequest("index needs >= 1 field".into()));
        }
        match spec.kind {
            IndexKind::Simple | IndexKind::FullText if spec.fields.len() > 1 => {
                return Err(AppError::BadRequest("simple/fts index takes exactly 1 field (multi-field = composite)".into()))
            }
            _ => {}
        }
        if spec.sparse && spec.kind == IndexKind::FullText {
            return Err(AppError::BadRequest("sparse cannot apply to a full-text index".into()));
        }
        if spec.sparse && !spec.unique {
            // Engine semantics (hakodb composite defs): sparse is inert
            // without unique — reject loudly instead of silently ignoring.
            return Err(AppError::BadRequest("sparse index requires unique: true (sparse is inert for non-unique indexes)".into()));
        }
        if spec.kind == IndexKind::Composite && !caps.supports_composite {
            return Err(AppError::BadRequest(format!("driver {} has no composite index", caps.driver)));
        }
        if spec.kind == IndexKind::FullText && !caps.supports_fts {
            return Err(AppError::BadRequest(format!("driver {} has no full-text index", caps.driver)));
        }
        Ok(())
    }

    /// Deterministic auto name when spec.name is empty / the driver has no naming.
    pub fn auto_index_name(spec: &IndexSpec) -> String {
        let base = spec.fields.join("+");
        match spec.kind {
            IndexKind::Simple => base,
            IndexKind::Composite => format!("composite({base})"),
            IndexKind::FullText => format!("fts({base})"),
            IndexKind::Vector => format!("vector({base})"),
            IndexKind::Traverse => format!("traverse({base})"),
        }
    }

    /// Index conformance suite. Conditional on capabilities (composite/FTS/drop).
    pub async fn run_index_suite(db: &impl Database) {
        let caps = db.capabilities();
        let coll = format!("idx_{}_{}", std::process::id(), nanos());
        assert!(db.list_indexes(&coll).await.unwrap().is_empty());

        // An empty spec is always rejected.
        let bad = IndexSpec { name: None, fields: vec![], unique: false, sparse: false, kind: IndexKind::Simple };
        assert!(db.create_index(&coll, &bad).await.is_err());
        // Multi-field simple is rejected (must be composite).
        let bad2 = IndexSpec {
            name: None,
            fields: vec!["a".into(), "b".into()],
            unique: false,
            sparse: false,
            kind: IndexKind::Simple,
        };
        assert!(db.create_index(&coll, &bad2).await.is_err());

        let simple = db
            .create_index(&coll, &IndexSpec {
                name: Some("by_age".into()),
                fields: vec!["age".into()],
                unique: false,
                sparse: false,
                kind: IndexKind::Simple,
            })
            .await
            .unwrap();
        // Drivers without naming always go auto (fail-clear, not silent).
        let want_simple = if caps.supports_named_index { "by_age" } else { "age" };
        assert_eq!(simple.fields, vec!["age".to_string()]);
        // Deterministic auto name.
        let auto = db
            .create_index(&coll, &IndexSpec { name: None, fields: vec!["name".into()], unique: true, sparse: false, kind: IndexKind::Simple })
            .await;
        if caps.supports_unique {
            let auto = auto.unwrap();
            assert_eq!(auto.name, "name");
            assert!(auto.unique);
        } else {
            // Without a unique constraint → reject clearly (fail-clear, not silent).
            assert!(auto.is_err());
            // Retry without unique so the collection is ready for the next steps.
            db.create_index(&coll, &IndexSpec { name: None, fields: vec!["name".into()], unique: false, sparse: false, kind: IndexKind::Simple })
                .await
                .unwrap();
        }

        if caps.supports_composite {
            let comp = db
                .create_index(&coll, &IndexSpec {
                    name: None,
                    fields: vec!["a".into(), "b".into()],
                    unique: false,
                    sparse: false,
                    kind: IndexKind::Composite,
                })
                .await
                .unwrap();
            assert_eq!(comp.name, "composite(a+b)");
        }
        if caps.supports_fts {
            let fts = db
                .create_index(&coll, &IndexSpec {
                    name: None,
                    fields: vec!["body".into()],
                    unique: false,
                    sparse: false,
                    kind: IndexKind::FullText,
                })
                .await
                .unwrap();
            assert_eq!(fts.name, "fts(body)");
        }

        let all = db.list_indexes(&coll).await.unwrap();
        assert!(all.iter().any(|i| i.name == want_simple));

        // Sparse unique (#157): field-less docs coexist; present
        // duplicates rejected; flag round-trips through create/list.
        if caps.supports_unique {
            let scoll = format!("idx_sparse_{}_{}", std::process::id(), nanos());
            let bad_sparse = IndexSpec {
                name: None,
                fields: vec!["opt".into()],
                unique: false,
                sparse: true,
                kind: IndexKind::Simple,
            };
            assert!(db.create_index(&scoll, &bad_sparse).await.is_err());
            let sinfo = db
                .create_index(&scoll, &IndexSpec {
                    name: None,
                    fields: vec!["opt".into()],
                    unique: true,
                    sparse: true,
                    kind: IndexKind::Simple,
                })
                .await
                .unwrap();
            assert!(sinfo.sparse && sinfo.unique);
            let doc = |id: &str, data: serde_json::Value| Doc {
                id: id.to_string(),
                data: data.as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default(),
            };
            db.set(&scoll, "s1", doc("s1", serde_json::json!({})), false).await.unwrap();
            db.set(&scoll, "s2", doc("s2", serde_json::json!({"other": 1})), false).await.unwrap();
            db.set(&scoll, "s3", doc("s3", serde_json::json!({"opt": null})), false).await.unwrap();
            db.set(&scoll, "s4", doc("s4", serde_json::json!({"opt": "x"})), false).await.unwrap();
            assert!(db.set(&scoll, "s5", doc("s5", serde_json::json!({"opt": "x"})), false).await.is_err());
            let listed = db.list_indexes(&scoll).await.unwrap();
            assert!(listed.iter().any(|i| i.sparse && i.unique && i.fields == vec!["opt".to_string()]));
        }
        // Backfill (#192): docs that predate the index get claimed at
        // creation (dup insert afterwards rejected); historical
        // duplicates reject the creation itself on every driver.
        if caps.supports_unique {
            let bcoll = format!("idx_backfill_{}_{}", std::process::id(), nanos());
            let bdoc = |id: &str, v: serde_json::Value| Doc {
                id: id.to_string(),
                data: v.as_object().map(|o| o.iter().map(|(k, val)| (k.clone(), val.clone())).collect()).unwrap_or_default(),
            };
            db.set(&bcoll, "b1", bdoc("b1", serde_json::json!({"code": "x"})), false).await.unwrap();
            db.set(&bcoll, "b2", bdoc("b2", serde_json::json!({"code": "y"})), false).await.unwrap();
            db.create_index(&bcoll, &IndexSpec {
                name: None,
                fields: vec!["code".into()],
                unique: true,
                sparse: false,
                kind: IndexKind::Simple,
            })
            .await
            .unwrap();
            assert!(
                db.set(&bcoll, "b3", bdoc("b3", serde_json::json!({"code": "x"})), false).await.is_err(),
                "pre-existing value claimed by backfill"
            );
            let dcoll = format!("idx_histdup_{}_{}", std::process::id(), nanos());
            db.set(&dcoll, "d1", bdoc("d1", serde_json::json!({"code": "x"})), false).await.unwrap();
            db.set(&dcoll, "d2", bdoc("d2", serde_json::json!({"code": "x"})), false).await.unwrap();
            assert!(
                db.create_index(&dcoll, &IndexSpec {
                    name: None,
                    fields: vec!["code".into()],
                    unique: true,
                    sparse: false,
                    kind: IndexKind::Simple,
                })
                .await
                .is_err(),
                "historical duplicates reject unique creation"
            );
        }

        if caps.supports_drop_index {
            db.drop_index(&coll, want_simple).await.unwrap();
            assert!(db.list_indexes(&coll).await.unwrap().iter().all(|i| i.name != want_simple));
            assert!(db.drop_index(&coll, "missing").await.is_err());
        }
    }

    // --- In-memory reference driver: proof the suite is valid + minimal addon example ---

    /// The smallest `Database` implementation that passes the suite.
    /// Used as a hakobackend-core test; prospective driver authors can copy the pattern.
    #[cfg(test)]
    pub struct MemDb {
        store: std::sync::Mutex<HashMap<String, HashMap<String, Doc>>>,
        indexes: std::sync::Mutex<HashMap<String, Vec<IndexInfo>>>,
    }

    #[cfg(test)]
    impl MemDb {
        pub fn new() -> Self {
            Self {
                store: std::sync::Mutex::new(HashMap::new()),
                indexes: std::sync::Mutex::new(HashMap::new()),
            }
        }
    }

    #[cfg(test)]
    #[async_trait::async_trait]
    impl Database for MemDb {
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                driver: "mem",
                supports_watch: false,
                supports_transactions: false,
                supports_composite: true,
                supports_fts: true,
                supports_drop_index: true,
                supports_unique: true,
                supports_named_index: true,
                supports_native_aggregation: false,
                supports_vector: false,
                supports_soft_delete: false,
            }
        }
        async fn ensure_collection(&self, _path: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn list_collections(&self) -> Result<Vec<String>, AppError> {
            Ok(self.store.lock().unwrap().keys().cloned().collect())
        }
        async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.store.lock().unwrap().get(collection).and_then(|t| t.get(id)).cloned())
        }
        async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
            let docs: Vec<Doc> = self
                .store
                .lock()
                .unwrap()
                .get(collection)
                .map(|t| t.values().filter(|d| doc_matches_options(d, q)).cloned().collect())
                .unwrap_or_default();
            Ok(sort_and_limit(docs, q))
        }
        async fn insert(&self, collection: &str, mut doc: Doc) -> Result<Doc, AppError> {
            if doc.id.is_empty() {
                doc.id = format!("m{}", nanos());
            }
            self.set(collection, &doc.id.clone(), doc, false).await
        }
        async fn set(&self, collection: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError> {
            let mut store = self.store.lock().unwrap();
            let table = store.entry(collection.to_string()).or_default();
            let mut data = if merge {
                table.get(id).map(|old| old.data.clone()).unwrap_or_default()
            } else {
                HashMap::new()
            };
            data.extend(doc.data);
            // Unique enforcement (reference-driver parity): present,
            // non-null values of unique-indexed fields must be held by
            // at most one doc (absent/null exempt — SQL NULL parity,
            // which is also the sparse-unique rule).
            {
                let idxs = self.indexes.lock().unwrap().get(collection).cloned().unwrap_or_default();
                for info in idxs.iter().filter(|i| i.unique) {
                    for f in &info.fields {
                        if let Some(v) = data.get(f).filter(|v| !v.is_null()) {
                            if let Some(other) = table.iter().find(|(oid, od)| {
                                *oid != id && od.data.get(f) == Some(v)
                            }) {
                                let _ = other;
                                return Err(AppError::AlreadyExists);
                            }
                        }
                    }
                }
            }
            let out = Doc { id: id.to_string(), data };
            table.insert(id.to_string(), out.clone());
            Ok(out)
        }
        async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.store.lock().unwrap().get_mut(collection).and_then(|t| t.remove(id)))
        }
        async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
            Ok(self.list(collection, q).await?.len() as u64)
        }
        async fn subscribe(
            &self,
            _collection: &str,
        ) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
            Ok(tokio::sync::broadcast::channel(16).0.subscribe())
        }
        async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError> {
            validate_spec(self.capabilities(), spec)?;
            // Historical duplicates reject unique creation (#192
            // backfill parity with the hako/SQL drivers).
            if spec.unique {
                let store = self.store.lock().unwrap();
                if let Some(table) = store.get(collection) {
                    for f in &spec.fields {
                        let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
                        for (id, d) in table.iter() {
                            if let Some(v) = d.data.get(f).filter(|v| !v.is_null()) {
                                let key = v.to_string();
                                if let Some(other) = seen.insert(key, id.clone()) {
                                    if other != *id {
                                        return Err(AppError::BadRequest(format!(
                                            "unique index creation failed: duplicate value for field `{f}` (held by {other} and {id})"
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let info = IndexInfo {
                name: spec.name.clone().unwrap_or_else(|| auto_index_name(spec)),
                fields: spec.fields.clone(),
                unique: spec.unique,
                sparse: spec.sparse,
                kind: spec.kind,
            };
            self.indexes.lock().unwrap().entry(collection.into()).or_default().push(info.clone());
            Ok(info)
        }
        async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
            Ok(self.indexes.lock().unwrap().get(collection).cloned().unwrap_or_default())
        }
        async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
            let mut g = self.indexes.lock().unwrap();
            let v = g.entry(collection.into()).or_default();
            let n = v.len();
            v.retain(|i| i.name != name);
            if v.len() == n {
                return Err(AppError::NotFound);
            }
            Ok(())
        }
        async fn run_transaction(&self, ops: Vec<TxOp>) -> Result<Vec<TxOut>, AppError> {
            // In-memory: apply to a scratch clone under one lock hold, swap
            // on success. An error anywhere discards the scratch = rollback.
            let mut store = self.store.lock().unwrap();
            let mut scratch = store.clone();
            let mut out = Vec::with_capacity(ops.len());
            for op in ops {
                let table = scratch.entry(op.collection.clone()).or_default();
                match op.kind {
                    TxOpKind::Read => {
                        let doc = table.get(&op.id).cloned();
                        out.push(TxOut { existed: doc.is_some(), doc });
                    }
                    TxOpKind::Put { merge, must_exist } => {
                        let old = table.get(&op.id).cloned();
                        if must_exist && old.is_none() {
                            return Err(AppError::NotFound);
                        }
                        let existed = old.is_some();
                        let mut data = if merge {
                            old.map(|d| d.data).unwrap_or_default()
                        } else {
                            HashMap::new()
                        };
                        let mut body = op.doc.map(|d| d.data).unwrap_or_default();
                        data.extend(body.drain());
                        let doc = Doc { id: op.id.clone(), data };
                        table.insert(op.id.clone(), doc.clone());
                        out.push(TxOut { existed, doc: Some(doc) });
                    }
                    TxOpKind::Delete => {
                        let old = table.remove(&op.id);
                        out.push(TxOut { existed: old.is_some(), doc: old });
                    }
                }
            }
            *store = scratch;
            Ok(out)
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn conformance_memdb() {
        run_conformance_suite(&MemDb::new()).await;
        run_index_suite(&MemDb::new()).await;
    }

    /// Reference semantics for match/match-prefix (#84), mirroring engine
    /// `compare_values`: lowercase whole-word / word-prefix over
    /// whitespace-split strings; non-strings never match.
    #[test]
    fn match_ops_reference_semantics() {
        let d = |title: serde_json::Value| {
            let mut doc = mk(serde_json::json!({ "title": title }));
            doc.id = "d1".into();
            doc
        };
        let m = |doc: &Doc, op: FilterOp, v: serde_json::Value| {
            conformance::doc_matches(doc, &[Filter { field: "title".into(), op, value: v }])
        };
        let doc = d(serde_json::json!("The Quick Brown Fox"));
        assert!(m(&doc, FilterOp::Match, serde_json::json!("quick fox")));
        assert!(m(&doc, FilterOp::Match, serde_json::json!("QUICK")));
        assert!(!m(&doc, FilterOp::Match, serde_json::json!("qui")));
        assert!(!m(&doc, FilterOp::Match, serde_json::json!("quick wolf")));
        assert!(m(&doc, FilterOp::MatchPrefix, serde_json::json!("qui bro")));
        assert!(!m(&doc, FilterOp::MatchPrefix, serde_json::json!("qux")));
        // Non-string doc value or query never matches either word op.
        assert!(!m(&d(serde_json::json!(42)), FilterOp::Match, serde_json::json!("42")));
        assert!(!m(&doc, FilterOp::Match, serde_json::json!(42)));
        // Contains/starts-with stay case-SENSITIVE (engine semantics).
        assert!(m(&doc, FilterOp::Contains, serde_json::json!("Quick")));
        assert!(!m(&doc, FilterOp::Contains, serde_json::json!("quick")));
        assert!(m(&doc, FilterOp::StartsWith, serde_json::json!("The ")));
        assert!(!m(&doc, FilterOp::StartsWith, serde_json::json!("the")));
        // Wire roundtrip for the new ops.
        for wire in ["match", "match-prefix", "contains", "starts-with", "not-in", "array-all-eq"] {
            assert_eq!(FilterOp::parse(wire).unwrap().as_wire(), wire);
        }
    }

    /// Gateway exact fallback (default `vector_search`): nearest-first
    /// with exact scores; mistyped + dim-mismatched docs are skipped
    /// per-doc, never failing the query. `create_vector_index` rejects
    /// clearly on drivers without native support (MemDb included).
    #[tokio::test]
    async fn vector_fallback_exact() {
        let db = MemDb::new();
        let put = |id: &str, emb: serde_json::Value| {
            let mut d = mk(serde_json::json!({ "emb": emb }));
            d.id = id.into();
            d
        };
        db.set("pts", "a", put("a", serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.set("pts", "b", put("b", serde_json::json!([0.0, 1.0])), false).await.unwrap();
        db.set("pts", "c", put("c", serde_json::json!([1.0, 1.0])), false).await.unwrap();
        db.set("pts", "junk", put("junk", serde_json::json!("nope")), false).await.unwrap();
        db.set("pts", "wide", put("wide", serde_json::json!([1.0, 0.0, 0.0])), false).await.unwrap();
        let hits = db
            .vector_search("pts", "emb", &[1.0, 0.5], 2, VectorMetric::Cosine)
            .await
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "c");
        assert_eq!(hits[1].id, "a");
        assert!((hits[0].score - 0.0513167).abs() < 1e-4, "{}", hits[0].score);
        assert!((hits[1].score - 0.1055728).abs() < 1e-4, "{}", hits[1].score);
        // L2-squared: a and c tie at 0.25 (tie order unspecified), b at 1.25.
        let l2 = db.vector_search("pts", "emb", &[1.0, 0.5], 4, VectorMetric::L2).await.unwrap();
        assert_eq!(l2.len(), 3);
        assert!((l2[0].score - 0.25).abs() < 1e-9, "{}", l2[0].score);
        assert!((l2[1].score - 0.25).abs() < 1e-9, "{}", l2[1].score);
        assert_eq!(l2[2].id, "b");
        assert!(db
            .create_vector_index("pts", &VectorIndexSpec { field: "emb".into(), dim: 2, metric: VectorMetric::Cosine, binary_stage1: false, m: None, ef_construction: None, ef_search: None })
            .await
            .is_err());
    }

    /// Filtered fallback (#87): admission filters apply BEFORE truncation
    /// (full-k from the admitted set even when the global nearest is
    /// excluded) and `max_distance` caps by exact distance.
    #[tokio::test]
    async fn vector_filtered_gateway_fallback() {
        let db = MemDb::new();
        let put = |id: &str, cat: &str, emb: serde_json::Value| {
            let mut d = mk(serde_json::json!({ "cat": cat, "emb": emb }));
            d.id = id.into();
            d
        };
        // Query [1,0]: nearest is a (cat=y, excluded), then b/c (cat=x).
        db.set("pts", "a", put("a", "y", serde_json::json!([1.0, 0.0])), false).await.unwrap();
        db.set("pts", "b", put("b", "x", serde_json::json!([0.9, 0.1])), false).await.unwrap();
        db.set("pts", "c", put("c", "x", serde_json::json!([0.0, 1.0])), false).await.unwrap();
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
        assert_eq!(hits[0].id, "b", "admission before truncation: excluded nearest must not consume the slot");
        // Distance cap: b's cosine distance to [1,0] is ~0.006; c's is 1.0.
        let capped = db
            .vector_search_filtered("pts", "emb", &[1.0, 0.0], 10, VectorMetric::Cosine, &only_x, Some(0.5))
            .await
            .unwrap();
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].id, "b");
        assert!(capped[0].score <= 0.5);
        // Inner product: distance = -dot, nearer = larger dot = smaller score.
        let ip = db
            .vector_search_filtered("pts", "emb", &[1.0, 0.0], 3, VectorMetric::InnerProduct, &QueryOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(ip[0].id, "a");
        assert!((ip[0].score + 1.0).abs() < 1e-9);
        // Readiness default: exact-scan drivers are always searchable.
        assert!(db.vector_index_ready("pts", "emb").await.unwrap());
    }

    #[cfg(test)]
    #[test]
    fn helpers_parity() {
        let d = mk(serde_json::json!({"a": 1, "tags": ["x"]}));
        assert!(doc_matches(
            &d,
            &[Filter {
                field: "a".into(),
                op: FilterOp::Gte,
                value: serde_json::json!(1)
            }]
        ));
        assert!(!doc_matches(
            &d,
            &[Filter {
                field: "missing".into(),
                op: FilterOp::Eq,
                value: serde_json::json!(1)
            }]
        ));
    }
}
