//! hakobackend-policy: single-user policy file.
//!
//! Declarative rules in TOML, **hot-reloaded without restart** (hakobackend-server watches
//! the file mtime). Parse failures / rule typos = fail-closed (deny) + error message,
//! never fail-open.
//!
//! Three rules only: `public` (anyone, no auth), `auth` (any authenticated
//! caller), `deny` (nobody). Owner/role rules were removed with the tenant
//! system: per-user data control is the deployer's job (separate
//! collections, or an external tenant layer). Admin access is a UID
//! allowlist in server config, not a role.
//!
//! ```toml
//! [defaults]
//! read = "public"
//! write = "deny"
//!
//! [collections.posts]
//! read = "public"
//! create = "auth"
//! delete = "deny"
//! ```

use serde::Deserialize;
use std::collections::HashMap;
use hakobackend_core::{AuthContext, Doc, Method};

/// One rule. From a TOML string: `public|auth|deny`,
/// `claim:<field>=<v1>,<v2>[ !strip...]`, `claim:uid=self[ !strip...]`.
/// `owner` / `role:*` were removed (single-user backend): they fail LOUD
/// at parse time so stale policies break visibly, never silently open.
#[derive(Debug, Clone, PartialEq)]
pub enum Rule {
    Public,
    Auth,
    Deny,
    /// Caller attribute match: `auth.extra[field]` equals one of `values`
    /// (string equality; arrays match on member). Attributes ride the
    /// verified token (minted at login from allowlisted user-doc fields),
    /// so evaluation is a map lookup — no DB read, ever.
    Claim { field: String, values: Vec<String>, strip: Vec<String> },
    /// Self rule: `auth.uid` equals the target doc id (no read: the id is
    /// already in hand). Create with empty/absent id never matches
    /// (fail-closed).
    UidSelf { strip: Vec<String> },
    /// Field conditionals on the NEW data (incoming for create/PUT-full,
    /// merged for PATCH/batch): all must hold (AND), else deny. Never
    /// reads the old doc — change-detection stays with strip (or a read).
    Fields { conds: Vec<FieldCond>, strip: Vec<String> },
}

/// One field condition. Literals parse int → float → bool → string.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldCond {
    /// `field=auth.attr`: new-data field equals caller attr (JSON equality).
    EqAuth { field: String, attr: String },
    /// `field=literal`: new-data field equals a literal.
    EqLit { field: String, value: serde_json::Value },
    /// `field=int:min..max`: new-data field is an int in range (inclusive).
    IntRange { field: String, min: i64, max: i64 },
}

impl Rule {
    /// Parse a `claim:...` body. `None` = malformed (fail-closed Deny
    /// in `From`, loud error in `Deserialize`).
    fn parse_claim(body: &str) -> Option<Rule> {        let mut parts = body.split_whitespace();
        let head = parts.next().filter(|h| !h.is_empty())?;
        let mut strip = Vec::new();
        for p in parts {
            strip.push(p.strip_prefix('!')?.to_string());
        }
        if strip.iter().any(|s| s.is_empty()) {
            return None;
        }
        if head == "uid=self" {
            return Some(Rule::UidSelf { strip });
        }
        let (field, csv) = head.split_once('=')?;
        if field.is_empty() || field == "uid" {
            return None;
        }
        let values: Vec<String> =
            csv.split(',').map(str::to_string).filter(|v| !v.is_empty()).collect();
        // Values starting with `!` are almost certainly a misplaced strip
        // (`claim:role=a,!x` — strips are space-separated): fail loud.
        if values.is_empty() || values.iter().any(|v| v.starts_with('!')) {
            return None;
        }
        Some(Rule::Claim { field: field.to_string(), values, strip })
    }

    /// Parse a `fields:...` body: comma-separated conditions (AND), with
    /// optional space-separated `!strip` tail. `None` = malformed.
    /// Items: `f=auth.a` (caller-attr equality), `f=int:min..max` (range),
    /// `f=literal` (int→float→bool→string equality).
    fn parse_fields(body: &str) -> Option<Rule> {
        let mut parts = body.split_whitespace();
        let head = parts.next().filter(|h| !h.is_empty())?;
        let mut strip = Vec::new();
        for p in parts {
            strip.push(p.strip_prefix('!')?.to_string());
        }
        if strip.iter().any(|s| s.is_empty()) {
            return None;
        }
        let mut conds = Vec::new();
        for item in head.split(',') {
            let (field, rhs) = item.split_once('=')?;
            if field.is_empty() {
                return None;
            }
            if let Some(attr) = rhs.strip_prefix("auth.") {
                if attr.is_empty() {
                    return None;
                }
                conds.push(FieldCond::EqAuth { field: field.to_string(), attr: attr.to_string() });
            } else if let Some(rest) = rhs.strip_prefix("int:") {
                let (lo, hi) = rest.split_once("..")?;
                let (min, max): (i64, i64) = (lo.parse().ok()?, hi.parse().ok()?);
                if min > max {
                    return None;
                }
                conds.push(FieldCond::IntRange { field: field.to_string(), min, max });
            } else {
                conds.push(FieldCond::EqLit { field: field.to_string(), value: parse_lit(rhs) });
            }
        }
        if conds.is_empty() {
            return None;
        }
        Some(Rule::Fields { conds, strip })
    }
}

/// Literal parser for field conditions: int → float → bool → string.
fn parse_lit(raw: &str) -> serde_json::Value {
    if let Ok(i) = raw.parse::<i64>() {
        return serde_json::Value::from(i);
    }
    if let Ok(f) = raw.parse::<f64>() {
        if let Some(n) = serde_json::Number::from_f64(f) {
            return serde_json::Value::Number(n);
        }
    }
    match raw {
        "true" => serde_json::Value::Bool(true),
        "false" => serde_json::Value::Bool(false),
        "null" => serde_json::Value::Null,
        _ => serde_json::Value::String(raw.to_string()),
    }
}

impl From<String> for Rule {
    fn from(s: String) -> Self {
        match s.as_str() {
            "public" => Rule::Public,
            "auth" => Rule::Auth,
            // ponytail: unknown incl. malformed claim/fields = deny (fail-closed).
            _ => s
                .strip_prefix("claim:")
                .and_then(Rule::parse_claim)
                .or_else(|| s.strip_prefix("fields:").and_then(Rule::parse_fields))
                .unwrap_or(Rule::Deny),
        }
    }
}

impl Default for Rule {
    // ponytail: default = Deny (fail-closed).
    fn default() -> Self {
        Rule::Deny
    }
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        // Removed rules fail LOUD (not silent deny): a stale policy with
        // owner/role must break visibly at load, never lock out silently.
        if s == "owner" || s.starts_with("role:") {
            return Err(serde::de::Error::custom(
                "rule '".to_string() + &s + "' removed: single-user backend has public|auth|deny|claim:… only",
            ));
        }
        // Malformed claim/fields rules fail loud too (typos in values are silent
        // Deny via From — same fail-closed class as before).
        if let Some(body) = s.strip_prefix("claim:") {
            if Rule::parse_claim(body).is_none() {
                return Err(serde::de::Error::custom(
                    "malformed claim rule '".to_string() + &s + "'",
                ));
            }
        }
        if let Some(body) = s.strip_prefix("fields:") {
            if Rule::parse_fields(body).is_none() {
                return Err(serde::de::Error::custom(
                    "malformed fields rule '".to_string() + &s + "'",
                ));
            }
        }
        Ok(Rule::from(s))
    }
}

fn deny_default() -> Rule {
    Rule::Deny
}

fn default_users_collection() -> String {
    "users".into()
}

/// Identity owned by the USER, not core: which collection holds user
/// docs, and which user-doc fields are copied into token claims at
/// login (`attrs`, allowlist — JWT stays small, sensitive fields never
/// ride tokens unless listed here).
#[derive(Debug, Clone, Deserialize)]
pub struct Identity {
    /// User-document collection. Free-form: `users`, `members`, …
    #[serde(default = "default_users_collection")]
    pub users_collection: String,
    /// User-doc fields minted into token claims at login (e.g.
    /// `["role", "department"]`), visible to `claim:` rules as
    /// `auth.extra[field]`.
    #[serde(default)]
    pub attrs: Vec<String>,
}

impl Default for Identity {
    fn default() -> Self {
        Self { users_collection: default_users_collection(), attrs: Vec::new() }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Defaults {
    #[serde(default = "deny_default")]
    pub read: Rule,
    #[serde(default = "deny_default")]
    pub write: Rule,
}

/// Policy-level performance switches (all default off = legacy behavior).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Performance {
    /// Skip read-before-write on PUT (~115us saved per PUT: the `existing`
    /// lookup is pure overhead then). Tradeoff: PUT-overwrite resets
    /// `createdAt` (no old doc to preserve it from — use PATCH merge when
    /// that matters). PATCH merge always reads (it needs the base).
    #[serde(default)]
    pub skip_read_before_write: bool,
}
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CollectionPolicy {
    pub get: Option<Rule>,
    pub list: Option<Rule>,
    pub create: Option<Rule>,
    pub update: Option<Rule>,
    pub delete: Option<Rule>,
    pub read: Option<Rule>,
    pub write: Option<Rule>,
}

impl CollectionPolicy {
    fn slot<'a>(&'a self, method: Method, defaults: &'a Defaults) -> &'a Rule {
        let specific = match method {
            Method::Get => self.get.as_ref(),
            Method::List => self.list.as_ref(),
            Method::Create => self.create.as_ref(),
            Method::Update => self.update.as_ref(),
            Method::Delete => self.delete.as_ref(),
        };
        if let Some(r) = specific {
            return r;
        }
        match method {
            Method::Get | Method::List => self.read.as_ref().unwrap_or(&defaults.read),
            Method::Create | Method::Update | Method::Delete => {
                self.write.as_ref().unwrap_or(&defaults.write)
            }
        }
    }
}

/// HQL gateway permission (#211): who may execute `POST /api/hql`
/// scripts at all, evaluated per caller before classify. Absent section
/// = allow (back-compat); the per-statement collection slot gates still
/// apply afterwards. Only caller-only rules make sense here
/// (public|auth|deny|claim:<field>=<values> without strips) — doc-bound
/// kinds (fields:, claim:uid=self) are rejected loud at load.
#[derive(Debug, Clone, Deserialize)]
pub struct HqlSection {
    pub execute: Rule,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PolicyFile {
    /// User-owned identity config (user collection, role/owner fields).
    #[serde(default)]
    pub identity: Identity,
    /// HQL execute permission — the global floor for every database.
    /// Absent = allow (back-compat). A per-database rule may only TIGHTEN
    /// it (see [`PolicyFile::allow_hql`]); the global rule can never be
    /// widened by a per-db one.
    #[serde(default)]
    pub hql: Option<HqlSection>,
    /// Per-database HQL execute permission (#220): the rule that applies
    /// to one named database. Filled by the server's policy loader from
    /// that database's own policy file (`[hql] execute = ...`), or
    /// declared in the global file as `[db_hql."app1"]`. One slot per db:
    /// two sources for the same db refuse to load (loudly).
    #[serde(default)]
    pub db_hql: HashMap<String, HqlSection>,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub collections: HashMap<String, CollectionPolicy>,
    /// Per-database defaults (#172): merged in by the server's policy
    /// loader from per-db policy files (keyed by db name; the dotted
    /// policy-name prefix selects them in `defaults_for`). Empty for
    /// single-file deployments.
    #[serde(default)]
    pub db_defaults: HashMap<String, Defaults>,
    /// Performance switches (all default off). See [`Performance`].
    #[serde(default)]
    pub performance: Performance,
}

/// True for a scope-bounded loopback service key (server-minted `svc:` uid
/// carrying a non-empty `svc:scope` array). Scopes are a BOUND (#139 M2):
/// such keys never fall through to ordinary rules.
fn is_scoped_svc(a: &AuthContext) -> bool {
    a.uid.starts_with(hakobackend_core::SVC_UID_PREFIX)
        && a.extra
            .get(hakobackend_core::SVC_SCOPE)
            .and_then(|v| v.as_array())
            .is_some_and(|scopes| !scopes.is_empty())
}

/// Loopback service-key scope hit: `extra["svc:scope"]` holds config-copied
/// `"collection:read|write"` slots (`read` = Get+List). One string scan —
/// ns-scale, no policy-file involvement.
fn svc_scope_hit(
    extra: &HashMap<String, serde_json::Value>,
    collection: &str,
    method: Method,
) -> bool {
    let class = match method {
        Method::Get | Method::List => "read",
        _ => "write",
    };
    extra
        .get(hakobackend_core::SVC_SCOPE)
        .and_then(|v| v.as_array())
        .is_some_and(|scopes| {
            scopes.iter().filter_map(|v| v.as_str()).any(|s| {
                s.split_once(':').is_some_and(|(c, op)| op == class && c == collection)
            })
        })
}

impl PolicyFile {
    /// Without a policy file (dev mode): everything public + the server must log WARN.
    pub fn open() -> Self {
        Self {
            identity: Identity::default(),
            hql: None,
            db_hql: HashMap::new(),
            defaults: Defaults {
                read: Rule::Public,
                write: Rule::Public,
            },
            collections: HashMap::new(),
            db_defaults: HashMap::new(),
            performance: Performance::default(),
        }
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        Self::load_str(&raw).map_err(|e| format!("parse {path}: {e}"))
    }

    /// Load a policy file and report the top-level sections it declares.
    ///
    /// The section list is by **presence, not value**: an empty
    /// `[identity]` table is still a declared section (a misplaced
    /// section must be refused even when it changes nothing). The
    /// deserialized `PolicyFile` cannot tell an absent section from an
    /// empty one (every field has a default), so the presence list is
    /// read from the TOML value itself.
    pub fn load_with_sections(path: &str) -> Result<(Self, Vec<String>), String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let sections = Self::present_sections(&raw).map_err(|e| format!("parse {path}: {e}"))?;
        let pf = Self::load_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
        Ok((pf, sections))
    }

    /// Top-level section names a policy document declares (presence,
    /// not value).
    pub fn present_sections(raw: &str) -> Result<Vec<String>, String> {
        let v: toml::Value = toml::from_str(raw).map_err(|e| e.to_string())?;
        Ok(v.as_table()
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default())
    }

    /// Parse from a string (tenant policies stored in the DB, not files).
    pub fn load_str(raw: &str) -> Result<Self, String> {
        let pf: PolicyFile = toml::from_str(raw).map_err(|e| e.to_string())?;
        // [hql] kind restriction (#211): the execute rule decides on the
        // caller alone — doc-bound kinds would silently mis-decide
        // (fields: defers to true, uid=self needs a doc id, strips have
        // no write data to drop). Reject loud like removed rules.
        if let Some(h) = &pf.hql {
            check_hql_rule(&h.execute, "[hql]")?;
        }
        // Per-db rules (#220) obey the same restriction — a per-db rule
        // that decides on a document would mis-decide just as silently.
        for (db, h) in &pf.db_hql {
            check_hql_rule(&h.execute, &format!("[db_hql.\"{db}\"]"))?;
        }
        Ok(pf)
    }

    /// Collection resolution: exact (`posts/abc/revisions`) → wildcard
    /// (`posts/*/revisions`, `*` = exactly one `/`-separated segment, same
    /// segment count) → root (`posts`) → `[defaults]`. Deliberately NO
    /// last-segment fallback: a permissive generic rule (e.g. open
    /// `revisions`) must never silently cover every hierarchy (S3 audit).
    /// Name the full path or the root.
    ///
    /// Wildcard precedence is deterministic: fewest `*` wins; ties break
    /// toward the lexicographically smallest pattern (documented so
    /// overlapping patterns resolve predictably — prefer non-overlapping
    /// rules). Dots ride inside segments literally, so dotted db namespaces
    /// (`akademik.posts/*/revisions`) compose without dot parsing.
    fn find(&self, collection: &str) -> Option<&CollectionPolicy> {
        if let Some(p) = self.collections.get(collection) {
            return Some(p);
        }
        let segments: Vec<&str> = collection.split('/').collect();
        let mut best: Option<(usize, &str, &CollectionPolicy)> = None;
        for (pattern, policy) in &self.collections {
            if !pattern.contains('*') {
                continue;
            }
            let parts: Vec<&str> = pattern.split('/').collect();
            if parts.len() != segments.len() {
                continue;
            }
            let wilds = parts.iter().filter(|p| **p == "*").count();
            if !parts.iter().zip(segments.iter()).all(|(pat, seg)| *pat == "*" || pat == seg) {
                continue;
            }
            let candidate = (wilds, pattern.as_str(), policy);
            if best.is_none_or(|b| (candidate.0, candidate.1) < (b.0, b.1)) {
                best = Some(candidate);
            }
        }
        if let Some((_, _, policy)) = best {
            return Some(policy);
        }
        if collection.contains('/') {
            if let Some(root) = segments.first() {
                if let Some(p) = self.collections.get(*root) {
                    return Some(p);
                }
            }
        }
        None
    }

    /// `resource` is the target doc when one is in hand (existing for
    /// update/delete/get, incoming for create); `UidSelf` matches its id.
    pub fn allow(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
    ) -> bool {
        // Loopback service key (server-minted `svc:` uid + config scope):
        // explicit allow, policy file untouched. No match = fall through
        // to the normal rules (deny/deny stays denying).
        if let Some(a) = auth {
            if is_scoped_svc(a) {
                // Scope-bounded key: scopes are a BOUND, not just a
                // grant — no fallthrough to ordinary auth rules (#139 M2).
                return svc_scope_hit(&a.extra, collection, method);
            }
            // Unscoped key: governed by ordinary rules (legacy).
        }
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        let rule = policy.slot(method, self.defaults_for(collection));
        eval(rule, auth, resource)
    }

    /// HQL execute permission (#211, #220): may this caller run scripts on
    /// this database at all? Evaluated before classify; the per-statement
    /// slot gates still apply afterwards.
    ///
    /// Effective permission = the **global** rule AND the **per-db** rule
    /// (#220): a per-db rule can only tighten, never widen — the global
    /// rule stays the floor for every database, and two `claim:` rules on
    /// different fields must BOTH hold. Absent per-db rule = the global
    /// rule alone (a named db inherits it).
    ///
    /// Scoped service keys never execute HQL (their scopes bind them to
    /// REST collection slots — no hql scope exists); unscoped keys fall
    /// through to the rule like ordinary authenticated callers. Doc-bound
    /// rule kinds are load-rejected; the match arms below are defense in
    /// depth for directly constructed policies.
    pub fn allow_hql(&self, auth: Option<&AuthContext>, db: &str) -> bool {
        if let Some(a) = auth {
            if is_scoped_svc(a) {
                return false;
            }
        }
        // Global conjunct — the floor for every database.
        if let Some(h) = &self.hql {
            if !hql_rule_allows(&h.execute, auth) {
                return false;
            }
        }
        // Per-db conjunct — may only tighten.
        match self.db_hql.get(db) {
            None => true,
            Some(h) => hql_rule_allows(&h.execute, auth),
        }
    }

    /// Fields stripped from writes governed by claim rules (anti-escalation
    /// without read-before-write: dropped, not compared). Empty for all
    /// other rules. The server applies this to final write data.
    /// Effective defaults for a policy name (#172): dotted names whose
    /// db prefix has a per-db defaults entry resolve to it; everything
    /// else (bare default-db names, unknown prefixes) uses the file's
    /// global defaults.
    pub fn defaults_for(&self, collection: &str) -> &Defaults {
        let first = collection.split('/').next().unwrap_or(collection);
        if let Some((db, _)) = first.split_once('.') {
            if let Some(d) = self.db_defaults.get(db) {
                return d;
            }
        }
        &self.defaults
    }

    /// True when the governing rule needs document data (`fields:`) —
    /// no-data gates (schema/index/list/subscribe) must deny these
    /// explicitly instead of relying on `allow()` deferral (#140).
    pub fn rule_is_fields(&self, collection: &str, method: Method) -> bool {
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        matches!(policy.slot(method, self.defaults_for(collection)), Rule::Fields { .. })
    }

    pub fn strip_fields(&self, collection: &str, method: Method) -> Vec<String> {
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        match policy.slot(method, self.defaults_for(collection)) {
            Rule::Claim { strip, .. } | Rule::UidSelf { strip } | Rule::Fields { strip, .. } => {
                strip.clone()
            }
            _ => Vec::new(),
        }
    }

    /// Field gate on NEW data (incoming for create/PUT-full, merged for
    /// PATCH/batch): true unless the governing rule is `Fields` and a
    /// condition fails. Ownership/public/auth/claim rules ignore the data.
    pub fn allow_fields(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        data: &HashMap<String, serde_json::Value>,
    ) -> bool {
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        match policy.slot(method, self.defaults_for(collection)) {
            Rule::Fields { conds, .. } => eval_conds(conds, auth, data),
            _ => true,
        }
    }

    /// True when a rule governing `method` on `collection` reads the
    /// existing document. No remaining rule does (Owner did) — kept for
    /// callers; always false.
    pub fn needs_existing(&self, _collection: &str, _method: Method) -> bool {
        false
    }

    /// Policy-level read-before-write skip (perf, opt-in): true when the
    /// flag is set. PATCH merge always reads (it needs the base).
    pub fn skip_read_before_write(&self, _collection: &str, _method: Method) -> bool {
        self.performance.skip_read_before_write
    }
}

/// One HQL conjunct (#211, #220): caller-only rule kinds decide on the
/// caller alone. Doc-bound kinds (fields:, claim:uid=self) and strip
/// tails are rejected loud at load; here they fail closed (defense in
/// depth for directly constructed policies).
fn hql_rule_allows(rule: &Rule, auth: Option<&AuthContext>) -> bool {
    match rule {
        Rule::Fields { .. } | Rule::UidSelf { .. } => false,
        Rule::Claim { strip, .. } if !strip.is_empty() => false,
        rule => eval(rule, auth, None),
    }
}

/// HQL execute rule kind restriction (#211): only caller-only rules make
/// sense — the execute gate decides on the caller alone, before any
/// document is in hand. `where_` names the section for the error.
fn check_hql_rule(rule: &Rule, where_: &str) -> Result<(), String> {
    match rule {
        Rule::Public | Rule::Auth | Rule::Deny => Ok(()),
        Rule::Claim { strip, .. } if strip.is_empty() => Ok(()),
        other => Err(format!(
            "invalid {where_} execute rule {other:?}: only public|auth|deny|claim:<field>=<values> without !strip"
        )),
    }
}

fn eval(rule: &Rule, auth: Option<&AuthContext>, resource: Option<&Doc>) -> bool {
    match rule {
        Rule::Public => true,
        Rule::Deny => false,
        Rule::Auth => auth.is_some(),
        Rule::Claim { field, values, .. } => match auth.and_then(|a| a.extra.get(field)) {
            Some(serde_json::Value::String(s)) => values.iter().any(|v| v == s),
            Some(serde_json::Value::Array(a)) => {
                a.iter().filter_map(|v| v.as_str()).any(|s| values.iter().any(|v| v == s))
            }
            _ => false,
        },
        // ponytail: id-match only — full namespaced uid, plus the raw
        // suffix for providers whose docs use raw ids (local registers).
        // Mixed providers sharing one collection MUST use namespaced doc
        // ids, else suffixes can collide across providers (deployer's
        // modeling duty; separate collections avoid it entirely).
        Rule::UidSelf { .. } => match (auth, resource) {
            (Some(a), Some(doc)) if !doc.id.is_empty() => {
                doc.id == a.uid
                    || a.uid.split_once(':').is_some_and(|(_, raw)| !raw.is_empty() && doc.id == raw)
            }
            _ => false,
        },
        Rule::Fields { .. } => {
            // Deferred: field conditionals evaluate on final write data via
            // allow_fields() (incoming/merged — always in hand there).
            // allow() alone passes; no-data gates (schema/index/list) must
            // deny Fields-governed slots explicitly via rule_is_fields (#140).
            true
        }
    }
}

/// Shared field-condition evaluation over new-data fields (no reads).
fn eval_conds(
    conds: &[FieldCond],
    auth: Option<&AuthContext>,
    data: &HashMap<String, serde_json::Value>,
) -> bool {
    conds.iter().all(|c| match c {
        FieldCond::EqAuth { field, attr } => match (data.get(field), auth.and_then(|a| a.extra.get(attr))) {
            (Some(v), Some(w)) => v == w,
            _ => false,
        },
        FieldCond::EqLit { field, value } => data.get(field).is_some_and(|v| v == value),
        FieldCond::IntRange { field, min, max } => {
            data.get(field).and_then(|v| v.as_i64()).is_some_and(|n| n >= *min && n <= *max)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn auth(uid: &str) -> AuthContext {
        AuthContext {
            uid: uid.into(),
            ..Default::default()
        }
    }

    fn doc(owner: &str) -> Doc {
        Doc {
            id: "d1".into(),
            data: [("ownerId".to_string(), json!(owner))].into_iter().collect(),
        }
    }

    fn policy(toml: &str) -> PolicyFile {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn public_read_auth_write() {
        let p = policy(
            r#"
            [defaults]
            read = "public"
            write = "deny"
            [collections.posts]
            create = "auth"
            "#,
        );
        assert!(p.allow(None, "posts", Method::List, None));
        assert!(!p.allow(None, "posts", Method::Create, None));
        assert!(p.allow(Some(&auth("u1")), "posts", Method::Create, Some(&doc("u1"))));
        // unknown collection -> defaults
        assert!(p.allow(None, "lain", Method::Get, None));
        assert!(!p.allow(Some(&auth("u1")), "lain", Method::Delete, None));
    }

    #[test]
    fn removed_rules_fail_loud() {
        // owner/role were removed: stale policies break visibly at load,
        // never silently open or silently lock.
        assert!(PolicyFile::load_str("[collections.p]\nread = \"owner\"\n").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nread = \"role:x\"\n").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nread = \"auth\"\n").is_ok());
    }

    #[test]
    fn skip_read_before_write_flag() {
        // Off by default: legacy read-before-write everywhere.
        let p = policy("[defaults]\nread = \"public\"\nwrite = \"public\"\n");
        assert!(!p.skip_read_before_write("w", Method::Update));
        // Opt-in: skip allowed (no rule reads the document anymore).
        let p = policy(
            "[defaults]\nread = \"public\"\nwrite = \"public\"\n[performance]\nskip_read_before_write = true\n",
        );
        assert!(p.skip_read_before_write("w", Method::Update));
    }

    #[test]
    fn typo_fails_closed() {
        let p = policy(
            r#"
            [collections.posts]
            read = "public"
            update = "rolee:maintainer"
            "#,
        );
        // typo -> Deny
        assert!(!p.allow(Some(&auth("u1")), "posts", Method::Update, None));
    }

    #[test]
    fn wildcard_segments_resolve() {
        let p = policy(
            r#"
            [defaults]
            read = "deny"
            [collections.posts]
            read = "public"
            [collections."posts/*/revisions"]
            read = "deny"
            update = "deny"
            "#,
        );
        // Exact > wildcard > root > defaults.
        assert!(p.allow(None, "posts", Method::List, None));
        assert!(!p.allow(None, "posts/a/revisions", Method::List, None));
        assert!(!p.allow(None, "posts/a/revisions", Method::Update, None));
        // Wildcard needs the same segment count (no prefix matching).
        assert!(p.allow(None, "posts/a/revisions/deep", Method::List, None));
        // No last-segment fallback: a bare `revisions` rule never covers.
        let q = policy(
            r#"
            [defaults]
            read = "deny"
            [collections.revisions]
            read = "public"
            "#,
        );
        assert!(!q.allow(None, "posts/a/revisions", Method::List, None));
        // Dotted db namespaces compose (dots ride inside segments).
        let r = policy(
            r#"
            [defaults]
            read = "deny"
            [collections."akademik.posts/*/revisions"]
            read = "public"
            "#,
        );
        assert!(r.allow(None, "akademik.posts/m1/revisions", Method::List, None));
        assert!(!r.allow(None, "akademik.posts/m1/other", Method::List, None));
    }

    fn map(pairs: &[(&str, serde_json::Value)]) -> HashMap<String, serde_json::Value> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
    }

    #[test]
    fn fields_auth_literal_range() {
        let p = policy(
            r#"
            [collections.templates]
            read = "public"
            update = "fields:unit=auth.unit,score=int:0..100,status=draft"
            "#,
        );
        let staff = || {
            Some(AuthContext {
                uid: "local:s".into(),
                extra: [("unit".to_string(), json!("ops"))].into_iter().collect(),
            })
        };
        let good = map(&[
            ("unit", json!("ops")),
            ("score", json!(42)),
            ("status", json!("draft")),
        ]);
        assert!(p.allow_fields(staff().as_ref(), "templates", Method::Update, &good));
        // Wrong unit.
        let mut bad = good.clone();
        bad.insert("unit".into(), json!("hr"));
        assert!(!p.allow_fields(staff().as_ref(), "templates", Method::Update, &bad));
        // Out of range.
        let mut bad = good.clone();
        bad.insert("score".into(), json!(101));
        assert!(!p.allow_fields(staff().as_ref(), "templates", Method::Update, &bad));
        // Wrong literal / missing field.
        let mut bad = good.clone();
        bad.insert("status".into(), json!("published"));
        assert!(!p.allow_fields(staff().as_ref(), "templates", Method::Update, &bad));
        let mut bad = good.clone();
        bad.remove("score");
        assert!(!p.allow_fields(staff().as_ref(), "templates", Method::Update, &bad));
        // Anonymous: auth.* unresolvable.
        assert!(!p.allow_fields(None, "templates", Method::Update, &good));
        // Non-fields rules ignore data.
        assert!(p.allow_fields(staff().as_ref(), "templates", Method::Get, &good));
    }

    #[test]
    fn fields_malformed_loud() {
        assert!(PolicyFile::load_str("[collections.p]\nupdate = \"fields:\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nupdate = \"fields:noeq\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nupdate = \"fields:a=auth.\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nupdate = \"fields:a=int:5..1\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nupdate = \"fields:a=int:x..1\"").is_err());
        // Programmatic typos fail closed.
        assert_eq!(Rule::from("fields:".to_string()), Rule::Deny);
    }

    fn authed_extra(uid: &str, extra: &[(&str, serde_json::Value)]) -> AuthContext {
        AuthContext {
            uid: uid.into(),
            extra: extra.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        }
    }

    /// Per-db defaults (#172): dotted names resolve to their db's
    /// defaults entry; bare names keep the global defaults.
    #[test]
    fn db_defaults_resolution() {
        let mut p = PolicyFile::load_str("[collections.posts]\nread = \"deny\"\n").unwrap();
        let mut app1_defaults = Defaults::default();
        app1_defaults.read = Rule::Public;
        p.db_defaults.insert("app1".into(), app1_defaults);
        // app1.* falls back to app1's public read default.
        assert!(p.allow(None, "app1.anything", Method::Get, None));
        assert!(p.allow(None, "app1.deep/things", Method::List, None));
        // Bare names keep global (deny) defaults; explicit deny stays denied.
        assert!(!p.allow(None, "posts", Method::Get, None));
        assert!(!p.allow(None, "other", Method::Get, None));
        // Unknown db prefix: global defaults (deny).
        assert!(!p.allow(None, "app9.posts", Method::Get, None));
    }

    #[test]
    fn claim_rule_string_and_array() {
        let p = policy(
            r#"
            [collections.posts]
            read = "public"
            delete = "claim:role=maintainer,admin"
            "#,
        );
        let m = authed_extra("u1", &[("role", json!("maintainer"))]);
        assert!(p.allow(Some(&m), "posts", Method::Delete, None));
        let a = authed_extra("u2", &[("role", json!(["viewer", "admin"]))]);
        assert!(p.allow(Some(&a), "posts", Method::Delete, None));
        let v = authed_extra("u3", &[("role", json!("viewer"))]);
        assert!(!p.allow(Some(&v), "posts", Method::Delete, None));
        assert!(!p.allow(None, "posts", Method::Delete, None));
        assert!(!p.allow(Some(&auth("u1")), "posts", Method::Delete, None));
    }

    #[test]
    fn claim_malformed_fails_loud_or_closed() {
        // Loud at load…
        assert!(PolicyFile::load_str("[collections.p]\nread = \"claim:\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nread = \"claim:role=\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nread = \"claim:role=a,!\"").is_err());
        assert!(PolicyFile::load_str("[collections.p]\nread = \"claim:uid=abc\"").is_err());
        // …fail-closed when built programmatically.
        assert_eq!(Rule::from("claim:".to_string()), Rule::Deny);
        assert_eq!(Rule::from("claim:role=".to_string()), Rule::Deny);
    }

    #[test]
    fn uid_self_full_and_raw_suffix() {
        let p = policy(
            r#"
            [collections.profiles]
            read = "auth"
            update = "claim:uid=self !role"
            "#,
        );
        let me = || Doc { id: "local:u1".into(), data: Default::default() };
        let raw = || Doc { id: "u1".into(), data: Default::default() };
        let other = || Doc { id: "local:u2".into(), data: Default::default() };
        let empty = || Doc { id: "".into(), data: Default::default() };
        let a = auth("local:u1");
        assert!(p.allow(Some(&a), "profiles", Method::Update, Some(&me())));
        assert!(p.allow(Some(&a), "profiles", Method::Update, Some(&raw())));
        assert!(!p.allow(Some(&a), "profiles", Method::Update, Some(&other())));
        assert!(!p.allow(Some(&a), "profiles", Method::Update, Some(&empty())));
        assert!(!p.allow(Some(&a), "profiles", Method::Update, None));
        assert!(!p.allow(None, "profiles", Method::Update, Some(&me())));
        // strip list rides the rule.
        assert_eq!(p.strip_fields("profiles", Method::Update), vec!["role"]);
        assert!(p.strip_fields("profiles", Method::Get).is_empty());
    }

    /// [hql] execute gate (#211): caller-only rules decide execution
    /// permission; absent section allows (back-compat). The global rule
    /// is the floor for every database (#220).
    #[test]
    fn hql_execute_rule_gates_callers() {
        let absent = policy("[defaults]\nread = \"deny\"\n");
        assert!(absent.allow_hql(None, "default"));
        assert!(absent.allow_hql(Some(&auth("local:a")), "default"));
        let deny = policy("[hql]\nexecute = \"deny\"\n");
        assert!(!deny.allow_hql(None, "default"));
        assert!(!deny.allow_hql(Some(&auth("local:a")), "default"));
        let authonly = policy("[hql]\nexecute = \"auth\"\n");
        assert!(!authonly.allow_hql(None, "default"));
        assert!(authonly.allow_hql(Some(&auth("local:a")), "default"));
        let claim = policy("[hql]\nexecute = \"claim:role=editor\"\n");
        let mut ed = auth("local:ed");
        ed.extra.insert("role".into(), json!("editor"));
        assert!(claim.allow_hql(Some(&ed), "default"));
        let mut viewer = auth("local:vw");
        viewer.extra.insert("role".into(), json!("viewer"));
        assert!(!claim.allow_hql(Some(&viewer), "default"));
        assert!(!claim.allow_hql(None, "default"));
        // The global floor applies to every database, not just the default.
        assert!(!deny.allow_hql(None, "app1"));
        assert!(!claim.allow_hql(Some(&viewer), "app1"));
        // Scoped service keys never execute HQL (bound to REST collection
        // slots, #139 M2) — even under a permissive auth rule. Unscoped
        // keys fall through like ordinary authenticated callers.
        let mut scoped = auth("svc:key1");
        scoped
            .extra
            .insert(hakobackend_core::SVC_SCOPE.into(), json!(["posts:read"]));
        assert!(!authonly.allow_hql(Some(&scoped), "default"));
        let unscoped = auth("svc:key1");
        assert!(authonly.allow_hql(Some(&unscoped), "default"));
    }

    /// Per-db HQL permission (#220): effective = global AND per-db, so a
    /// per-db rule can only tighten — never widen — and two claim rules on
    /// different fields must BOTH hold.
    #[test]
    fn hql_per_db_rule_tightens_global() {
        // Global absent + per-db deny: only that database is closed.
        let p = PolicyFile::load_str("[db_hql.\"app1\"]\nexecute = \"deny\"\n").unwrap();
        assert!(!p.allow_hql(None, "app1"));
        assert!(p.allow_hql(None, "default"));
        assert!(p.allow_hql(None, "app2"));
        // Global deny is the floor: a per-db "public" cannot widen it.
        let p = PolicyFile::load_str(
            "[hql]\nexecute = \"deny\"\n[db_hql.\"app1\"]\nexecute = \"public\"\n",
        )
        .unwrap();
        assert!(!p.allow_hql(None, "app1"));
        assert!(!p.allow_hql(None, "default"));
        // Global claim AND per-db claim (different fields): both must hold.
        let p = PolicyFile::load_str(
            "[hql]\nexecute = \"claim:role=editor\"\n[db_hql.\"app1\"]\nexecute = \"claim:team=core\"\n",
        )
        .unwrap();
        let mut both = auth("local:u1");
        both.extra.insert("role".into(), json!("editor"));
        both.extra.insert("team".into(), json!("core"));
        assert!(p.allow_hql(Some(&both), "app1"));
        let mut only_role = auth("local:u2");
        only_role.extra.insert("role".into(), json!("editor"));
        assert!(!p.allow_hql(Some(&only_role), "app1"));
        let mut only_team = auth("local:u3");
        only_team.extra.insert("team".into(), json!("core"));
        assert!(!p.allow_hql(Some(&only_team), "app1"));
        // The global conjunct applies to the named db too.
        assert!(!p.allow_hql(None, "app1"));
        // Other databases keep the global rule alone.
        assert!(p.allow_hql(Some(&only_role), "default"));
        assert!(!p.allow_hql(Some(&only_team), "default"));
        // Per-db rule alone: only the named database is restricted.
        let p = PolicyFile::load_str("[db_hql.\"app1\"]\nexecute = \"claim:team=core\"\n").unwrap();
        assert!(p.allow_hql(Some(&only_role), "default"));
        assert!(!p.allow_hql(Some(&only_role), "app1"));
        assert!(p.allow_hql(Some(&both), "app1"));
    }

    /// Doc-bound execute rules are load-rejected loud (#211): fields:
    /// would defer to allow, uid=self would silently deny everyone,
    /// strips have no write data to drop here.
    #[test]
    fn hql_execute_rule_rejects_doc_bound_kinds_at_load() {
        for bad in ["fields:x=1", "claim:uid=self", "claim:role=editor !role"] {
            let toml = format!("[hql]\nexecute = \"{bad}\"\n");
            assert!(PolicyFile::load_str(&toml).is_err(), "{bad} must reject");
        }
        for good in ["public", "auth", "deny", "claim:role=editor"] {
            let toml = format!("[hql]\nexecute = \"{good}\"\n");
            assert!(PolicyFile::load_str(&toml).is_ok(), "{good} must load");
        }
    }

    /// Section presence, not value (#219): an empty table is still a
    /// declared section — a misplaced one must be refused even when it
    /// changes nothing.
    #[test]
    fn present_sections_lists_declared_sections() {
        let secs = PolicyFile::present_sections(
            "[identity]\n[performance]\nskip_read_before_write = false\n[collections.p]\nread = \"public\"\n",
        )
        .unwrap();
        assert!(secs.iter().any(|s| s == "identity"));
        assert!(secs.iter().any(|s| s == "performance"));
        assert!(secs.iter().any(|s| s == "collections"));
        assert!(!secs.iter().any(|s| s == "hql"));
        let only = PolicyFile::present_sections("[defaults]\nread = \"public\"\n").unwrap();
        assert!(only.iter().all(|s| s == "defaults"));
        assert!(PolicyFile::present_sections("").unwrap().is_empty());
        assert!(PolicyFile::present_sections("[broken").is_err());
    }

    /// Per-db execute rules obey the same caller-only restriction (#220):
    /// a doc-bound kind would mis-decide just as silently as in the
    /// global section.
    #[test]
    fn hql_per_db_rule_rejects_doc_bound_kinds_at_load() {
        for bad in ["fields:x=1", "claim:uid=self", "claim:role=editor !role"] {
            let toml = format!("[db_hql.\"app1\"]\nexecute = \"{bad}\"\n");
            assert!(PolicyFile::load_str(&toml).is_err(), "{bad} must reject");
        }
        for good in ["public", "auth", "deny", "claim:role=editor"] {
            let toml = format!("[db_hql.\"app1\"]\nexecute = \"{good}\"\n");
            assert!(PolicyFile::load_str(&toml).is_ok(), "{good} must load");
        }
    }

    #[test]
    fn hierarchy_exact_root() {
        let p = policy(
            r#"
            [defaults]
            read = "deny"
            write = "deny"
            [collections.posts]
            read = "public"
            [collections.revisions]
            read = "auth"
            [collections."posts/p1/revisions"]
            read = "public"
            "#,
        );
        // exact wins over everything
        assert!(p.allow(None, "posts/p1/revisions", Method::Get, None));
        // NO last-segment fallback (S3 audit): a generic `revisions` rule
        // must not silently cover hierarchies — root `posts` applies instead.
        assert!(p.allow(None, "posts/p9/revisions", Method::Get, None));
        assert!(p.allow(Some(&auth("u1")), "posts/p9/revisions", Method::Get, None));
        // root for subcollections without their own rule
        assert!(p.allow(None, "posts/p1/comments", Method::Get, None));
        // no match -> defaults (deny)
        assert!(!p.allow(None, "lain/x/y", Method::Get, None));
    }

    #[test]
    fn identity_user_owned() {
        // Only users_collection survives; stale role/owner keys are
        // ignored (serde default), never honored.
        let p: PolicyFile = toml::from_str(
            r#"
            [identity]
            users_collection = "members"
            role_field = "posisi"
            owner_field = "pemilikId"
            [collections.arsip]
            read = "auth"
            "#,
        )
        .unwrap();
        assert_eq!(p.identity.users_collection, "members");
        assert!(p.allow(Some(&auth("u1")), "arsip", Method::Get, None));
        assert!(!p.allow(None, "arsip", Method::Get, None));
    }
}
