//! hakobackend-policy: single-user policy file.
//!
//! Declarative rules in TOML, **hot-reloaded without restart** (hakobackend-server watches
//! the file mtime). Parse failures / rule typos = fail-closed (deny) + error message,
//! never fail-open.
//!
//! Base rules: `public` (anyone, no auth), `auth` (any authenticated
//! caller), `deny` (nobody), `claim:` (token-attribute match),
//! `claim:uid=self` (doc-id ownership), `fields:` (field conditionals on
//! the stored doc for reads, final write data for writes) — composable
//! with `&` / `|` (#243). Owner/role rules were removed with the tenant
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
/// `claim:<field>=<v1>,<v2>[ !strip...]`, `claim:uid=self[ !strip...]`,
/// `fields:<cond>,...[ !strip...]`, composed with whitespace-delimited
/// `&` (AND, binds tighter) and `|` (OR) — e.g.
/// `claim:role=staff | fields:buyer_id=auth.uid !status !amount`.
/// `!strip` tokens attach to the atom they follow. `owner` / `role:*`
/// were removed (single-user backend): they fail LOUD at parse time so
/// stale policies break visibly, never silently open.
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
    /// Field conditionals: all must hold (AND), else deny. On writes the
    /// data is the final write body (incoming for create/PUT-full, merged
    /// for PATCH/batch — never reads the old doc); on reads/deletes the
    /// data is the stored doc (row-level scoping, #243).
    Fields { conds: Vec<FieldCond>, strip: Vec<String> },
    /// Conjunction of sub-rules (all must admit).
    And(Vec<Rule>),
    /// Disjunction of sub-rules (any may admit).
    Or(Vec<Rule>),
}

/// One field condition. Literals parse int → float → bool → string.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldCond {
    /// `field=auth.attr`: data field equals caller attr (JSON equality;
    /// `auth.uid` resolves to the token uid).
    EqAuth { field: String, attr: String },
    /// `field=literal`: new-data field equals a literal.
    EqLit { field: String, value: serde_json::Value },
    /// `field=int:min..max`: new-data field is an int in range (inclusive).
    IntRange { field: String, min: i64, max: i64 },
}

impl Rule {
    /// Parse one `claim:...` atom (single whitespace token; strips are
    /// parsed by the expression layer and passed in). `None` = malformed
    /// (fail-closed Deny in `From`, loud error in `Deserialize`).
    fn parse_claim_head(body: &str, strip: Vec<String>) -> Option<Rule> {
        if body.is_empty() || strip.iter().any(|s| s.is_empty()) {
            return None;
        }
        if body == "uid=self" {
            return Some(Rule::UidSelf { strip });
        }
        let (field, csv) = body.split_once('=')?;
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

    /// Parse one `fields:...` atom (single quote-aware token): comma-
    /// separated conditions (AND; commas inside quotes are data).
    /// `None` = malformed. Items: `f=auth.a` (caller-attr equality),
    /// `f=int:min..max` (range), `f=literal` (int→float→bool→string
    /// equality), `f="quoted literal"` (always a string; may carry
    /// whitespace/commas/operators, `\"`/`\\` escapes — #245).
    fn parse_fields_head(body: &str, strip: Vec<String>) -> Option<Rule> {
        if body.is_empty() || strip.iter().any(|s| s.is_empty()) {
            return None;
        }
        let mut conds = Vec::new();
        for item in split_commas(body) {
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
            } else if rhs.starts_with('"') {
                // Quoted literal (#245): always a string; malformed
                // quoting rejects the whole atom (loud / fail-closed).
                conds.push(FieldCond::EqLit {
                    field: field.to_string(),
                    value: serde_json::Value::String(unquote_lit(rhs)?),
                });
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

/// Strict rule-expression parser (#243): atoms `public|auth|deny`,
/// `claim:...`, `fields:...` composed with whitespace-delimited `&`
/// (AND, binds tighter) and `|` (OR); `!strip` tokens attach to the
/// atom they follow. Tokenization is quote-aware (#245): whitespace
/// inside a double-quoted literal does not split tokens. A lone
/// unknown atom stays Deny (legacy typo =
/// fail-closed, silent); malformed claim/fields atoms and any broken
/// composition (dangling/duplicate operators, strips on
/// public/auth/deny, unknown atoms inside a composition) are `Err` —
/// loud at load via `Deserialize`, Deny via `From`.
fn parse_rule_strict(s: &str) -> Result<Rule, String> {
    let toks = tokenize_rule(s);
    if toks.is_empty() {
        return Ok(Rule::Deny);
    }
    let has_op = toks.iter().any(|t| t == "&" || t == "|");
    if !has_op {
        // Legacy shape: one atom plus optional `!strip` tail tokens.
        let (head, tail) = toks.split_at(1);
        let head = head[0].as_str();
        if is_removed_atom(head) {
            return Err(removed_rule_msg(head));
        }
        let mut strip: Vec<String> = Vec::new();
        for t in tail {
            match t.strip_prefix('!') {
                Some(name) if !name.is_empty() => strip.push(name.to_string()),
                _ => return Err(format!("malformed policy rule '{s}'")),
            }
        }
        return match head {
            "public" | "auth" | "deny" if strip.is_empty() => Ok(match head {
                "public" => Rule::Public,
                "auth" => Rule::Auth,
                _ => Rule::Deny,
            }),
            _ if head.starts_with("claim:") => Rule::parse_claim_head(&head[6..], strip)
                .ok_or_else(|| format!("malformed claim rule '{s}'")),
            _ if head.starts_with("fields:") => Rule::parse_fields_head(&head[7..], strip)
                .ok_or_else(|| format!("malformed fields rule '{s}'")),
            // Typo / unknown single atom (incl. strips on public/auth):
            // legacy fail-closed Deny.
            _ => Ok(Rule::Deny),
        };
    }
    // Composition: recursive descent over quote-aware tokens.
    struct P<'a> {
        toks: Vec<String>,
        i: usize,
        src: &'a str,
    }
    impl<'a> P<'a> {
        fn peek(&self) -> Option<&str> {
            self.toks.get(self.i).map(|t| t.as_str())
        }
        fn bump(&mut self) -> Option<String> {
            let t = self.toks.get(self.i).cloned();
            if t.is_some() {
                self.i += 1;
            }
            t
        }
        fn malformed(&self) -> String {
            format!("malformed policy rule '{}'", self.src)
        }
        fn parse_or(&mut self) -> Result<Rule, String> {
            let mut items = vec![self.parse_and()?];
            while self.peek() == Some("|") {
                self.i += 1;
                items.push(self.parse_and()?);
            }
            Ok(if items.len() == 1 {
                items.pop().expect("one item")
            } else {
                Rule::Or(items)
            })
        }
        fn parse_and(&mut self) -> Result<Rule, String> {
            let mut items = vec![self.parse_factor()?];
            while self.peek() == Some("&") {
                self.i += 1;
                items.push(self.parse_factor()?);
            }
            Ok(if items.len() == 1 {
                items.pop().expect("one item")
            } else {
                Rule::And(items)
            })
        }
        fn parse_factor(&mut self) -> Result<Rule, String> {
            let tok = self.bump().ok_or_else(|| self.malformed())?;
            if tok == "&" || tok == "|" || tok.starts_with('!') {
                return Err(self.malformed());
            }
            if is_removed_atom(&tok) {
                return Err(removed_rule_msg(&tok));
            }
            let mut strip: Vec<String> = Vec::new();
            while let Some(name) = self
                .toks
                .get(self.i)
                .and_then(|t| t.strip_prefix('!'))
                .map(|n| n.to_string())
            {
                if name.is_empty() {
                    return Err(self.malformed());
                }
                strip.push(name);
                self.i += 1;
            }
            match tok.as_str() {
                "public" | "auth" | "deny" => {
                    if !strip.is_empty() {
                        return Err(self.malformed());
                    }
                    Ok(match tok.as_str() {
                        "public" => Rule::Public,
                        "auth" => Rule::Auth,
                        _ => Rule::Deny,
                    })
                }
                _ if tok.starts_with("claim:") => Rule::parse_claim_head(&tok[6..], strip)
                    .ok_or_else(|| format!("malformed claim rule '{}'", self.src)),
                _ if tok.starts_with("fields:") => Rule::parse_fields_head(&tok[7..], strip)
                    .ok_or_else(|| format!("malformed fields rule '{}'", self.src)),
                _ => Err(self.malformed()),
            }
        }
    }
    let mut p = P { toks, i: 0, src: s };
    let rule = p.parse_or()?;
    if p.i != p.toks.len() {
        return Err(p.malformed());
    }
    Ok(rule)
}

fn is_removed_atom(tok: &str) -> bool {
    tok == "owner" || tok.starts_with("role:")
}

fn removed_rule_msg(tok: &str) -> String {
    format!(
        "rule '{tok}' removed: single-user backend has public|auth|deny|claim:|fields: (& | composition) only"
    )
}

/// Quote-aware rule tokenizer (#245): whitespace separates tokens only
/// outside double quotes; `\"` and `\\` escape inside quotes. Quote
/// characters stay in the token text (the fields parser interprets
/// them); an unterminated quote runs to end-of-input and the resulting
/// atom then fails its parser (loud at load, Deny via `From`).
fn tokenize_rule(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in s.chars() {
        if c == '"' && !escaped {
            in_quote = !in_quote;
            cur.push(c);
        } else if c.is_whitespace() && !in_quote {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
        escaped = c == '\\' && !escaped;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Split a `fields:` body on commas outside double quotes (#245), so a
/// quoted literal may carry commas (and operator characters) as data.
fn split_commas(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in body.chars() {
        if c == '"' && !escaped {
            in_quote = !in_quote;
            cur.push(c);
        } else if c == ',' && !in_quote {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        escaped = c == '\\' && !escaped;
    }
    out.push(cur);
    out
}

/// Unquote a `"..."` EqLit literal (#245): inner text with `\"`/`\\`
/// unescaped (other `\x` pairs keep both chars). `None` = malformed:
/// missing surrounding quotes, an unescaped inner quote, or a dangling
/// escape at the end.
fn unquote_lit(rhs: &str) -> Option<String> {
    let inner = rhs.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            },
            _ => out.push(c),
        }
    }
    Some(out)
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
        // ponytail: unknown incl. malformed claim/fields/composition = deny (fail-closed).
        parse_rule_strict(&s).unwrap_or(Rule::Deny)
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
            return Err(serde::de::Error::custom(removed_rule_msg(&s)));
        }
        // Malformed claim/fields atoms and broken compositions fail loud
        // too (a lone unknown atom stays silent Deny — legacy typo class).
        parse_rule_strict(&s).map_err(serde::de::Error::custom)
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

    /// Tri-state verdict for a slot. `data` is the field-data view for
    /// `fields:` branches (`None` = no data in hand: decidable branches
    /// resolve, data-dependent ones report Unknown). Scoped service keys
    /// are decided by scope alone (never Unknown).
    fn verdict_for(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
        data: Option<&HashMap<String, serde_json::Value>>,
        uid_deferred: bool,
    ) -> Verdict {
        // Loopback service key (server-minted `svc:` uid + config scope):
        // explicit allow, policy file untouched. No match = fall through
        // to the normal rules (deny/deny stays denying).
        if let Some(a) = auth {
            if is_scoped_svc(a) {
                // Scope-bounded key: scopes are a BOUND, not just a
                // grant — no fallthrough to ordinary auth rules (#139 M2).
                return if svc_scope_hit(&a.extra, collection, method) {
                    Verdict::True
                } else {
                    Verdict::False
                };
            }
            // Unscoped key: governed by ordinary rules (legacy).
        }
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        let rule = policy.slot(method, self.defaults_for(collection));
        eval_full(rule, auth, resource, data, uid_deferred)
    }

    /// `resource` is the target doc when one is in hand (existing for
    /// update/delete/get, incoming for create); `UidSelf` matches its id.
    /// For Get/List/Delete a present resource also feeds `fields:`
    /// branches (row-level read/delete, #243); for Create/Update the
    /// fields branches defer to `allow_fields` on the final write data.
    /// Unknown (needs data) passes — callers with data in hand must
    /// re-check via `allow`/`allow_fields`; no-data gates that cannot
    /// re-check must use `allows_without_data` instead.
    pub fn allow(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
    ) -> bool {
        let data = match method {
            Method::Get | Method::List | Method::Delete => resource.map(|d| &d.data),
            Method::Create | Method::Update => None,
        };
        self.verdict_for(auth, collection, method, resource, data, false) != Verdict::False
    }

    /// Shell/no-data pre-check: like `allow` but `fields:` branches never
    /// see data (deferred to the per-doc re-check). Use for id-only shell
    /// docs and collection-level gates that later filter per row.
    pub fn allow_pre(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
    ) -> bool {
        self.verdict_for(auth, collection, method, resource, None, false) != Verdict::False
    }

    /// True when the slot admits this caller for every document without
    /// seeing document data (definite-true no-data verdict). Fast paths
    /// that skip per-doc filtering must require this.
    pub fn allows_without_data(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
    ) -> bool {
        self.verdict_for(auth, collection, method, resource, None, false) == Verdict::True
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

    /// True when the governing rule contains a `fields:` branch anywhere
    /// (incl. inside a composition) — no-data gates (schema/index/
    /// enumeration) must deny these explicitly instead of relying on
    /// `allow()` deferral (#140, #243).
    pub fn rule_is_fields(&self, collection: &str, method: Method) -> bool {
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        rule_contains_fields(policy.slot(method, self.defaults_for(collection)))
    }

    /// Every `!strip` name anywhere in the governing rule (union, in
    /// rule order). Conservative: used for read-before-write decisions,
    /// HQL strip guards and admin display. Write paths that know the
    /// caller should use `strip_fields_for` so an OR branch that admits
    /// the caller outright does not strip fields they may write (#243).
    pub fn strip_fields(&self, collection: &str, method: Method) -> Vec<String> {
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        let mut out = Vec::new();
        collect_strips(policy.slot(method, self.defaults_for(collection)), &mut out);
        out
    }

    /// Caller-aware strips for a write (#243): the governing rule is
    /// analyzed against the caller (and `resource` id for `uid=self`).
    /// Inside an OR, when any admitted branch decides without data
    /// (claim/auth/public true), the strips are the *intersection* of
    /// the admitted branches' strips — a branch that admits outright
    /// writes everything. When only data-dependent branches may admit,
    /// their strips unite (the writer might enter through any of them).
    /// AND unions its branches' strips. Scoped service keys bypass the
    /// policy file: no strips.
    pub fn strip_fields_for(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        resource: Option<&Doc>,
    ) -> Vec<String> {
        if let Some(a) = auth {
            if is_scoped_svc(a) {
                return Vec::new();
            }
        }
        let empty = CollectionPolicy::default();
        let policy = self.find(collection).unwrap_or(&empty);
        let rule = policy.slot(method, self.defaults_for(collection));
        analyze_strips(rule, auth, resource).1
    }

    /// Field gate on explicit DATA (final write body for create/update —
    /// incoming/merged; stored doc for reads/deletes): the whole rule is
    /// evaluated with `fields:` branches decided against `data`.
    /// `claim:uid=self` branches defer (already decided by `allow` on the
    /// doc id), everything else must hold.
    pub fn allow_fields(
        &self,
        auth: Option<&AuthContext>,
        collection: &str,
        method: Method,
        data: &HashMap<String, serde_json::Value>,
    ) -> bool {
        self.verdict_for(auth, collection, method, None, Some(data), true) != Verdict::False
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
/// depth for directly constructed policies). Compositions of
/// caller-only atoms are allowed and recurse.
fn hql_rule_allows(rule: &Rule, auth: Option<&AuthContext>) -> bool {
    match rule {
        Rule::Fields { .. } | Rule::UidSelf { .. } => false,
        Rule::Claim { strip, .. } if !strip.is_empty() => false,
        Rule::And(items) => {
            !items.is_empty() && items.iter().all(|r| hql_rule_allows(r, auth))
        }
        Rule::Or(items) => items.iter().any(|r| hql_rule_allows(r, auth)),
        rule => eval_full(rule, auth, None, None, false) == Verdict::True,
    }
}

/// HQL execute rule kind restriction (#211): only caller-only rules make
/// sense — the execute gate decides on the caller alone, before any
/// document is in hand. `where_` names the section for the error.
fn check_hql_rule(rule: &Rule, where_: &str) -> Result<(), String> {
    match rule {
        Rule::Public | Rule::Auth | Rule::Deny => Ok(()),
        Rule::Claim { strip, .. } if strip.is_empty() => Ok(()),
        Rule::And(items) | Rule::Or(items) if !items.is_empty() => {
            for item in items {
                check_hql_rule(item, where_)?;
            }
            Ok(())
        }
        other => Err(format!(
            "invalid {where_} execute rule {other:?}: only public|auth|deny|claim:<field>=<values> without !strip (& | of those)"
        )),
    }
}

/// Tri-state rule verdict (#243): True/False are decided; Unknown means
/// a `fields:` branch needs document data that is not in hand (callers
/// with data re-check; gates that cannot must deny explicitly). AND:
/// any False → False, else any Unknown → Unknown. OR: any True → True,
/// else any Unknown → Unknown, else False.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    True,
    False,
    Unknown,
}

fn verdict_and(items: &[Verdict]) -> Verdict {
    let mut unknown = false;
    for v in items {
        match v {
            Verdict::False => return Verdict::False,
            Verdict::Unknown => unknown = true,
            Verdict::True => {}
        }
    }
    if unknown {
        Verdict::Unknown
    } else {
        Verdict::True
    }
}

fn verdict_or(items: &[Verdict]) -> Verdict {
    let mut unknown = false;
    for v in items {
        match v {
            Verdict::True => return Verdict::True,
            Verdict::Unknown => unknown = true,
            Verdict::False => {}
        }
    }
    if unknown {
        Verdict::Unknown
    } else {
        Verdict::False
    }
}

/// Caller attribute for `auth.<attr>`: `uid` resolves to the token uid
/// (full namespaced form; empty uid falls back to a minted `uid` extra)
/// — #242, special-cased here so `fields:<f>=auth.uid` ownership rules
/// bind without mirroring the uid into user-doc fields. Other attrs
/// come from `auth.extra` (minted token claims).
enum AuthVal<'a> {
    Uid(&'a str),
    Extra(&'a serde_json::Value),
}

fn auth_val<'a>(auth: Option<&'a AuthContext>, attr: &str) -> Option<AuthVal<'a>> {
    let a = auth?;
    if attr == "uid" && !a.uid.is_empty() {
        return Some(AuthVal::Uid(&a.uid));
    }
    a.extra.get(attr).map(AuthVal::Extra)
}

impl AuthVal<'_> {
    fn matches_json(&self, v: &serde_json::Value) -> bool {
        match self {
            AuthVal::Uid(u) => v.as_str() == Some(*u),
            AuthVal::Extra(w) => **w == *v,
        }
    }
}

fn eval_full(
    rule: &Rule,
    auth: Option<&AuthContext>,
    resource: Option<&Doc>,
    data: Option<&HashMap<String, serde_json::Value>>,
    uid_deferred: bool,
) -> Verdict {
    match rule {
        Rule::And(items) => {
            let vs: Vec<Verdict> = items
                .iter()
                .map(|r| eval_full(r, auth, resource, data, uid_deferred))
                .collect();
            if vs.is_empty() {
                Verdict::False
            } else {
                verdict_and(&vs)
            }
        }
        Rule::Or(items) => {
            let vs: Vec<Verdict> = items
                .iter()
                .map(|r| eval_full(r, auth, resource, data, uid_deferred))
                .collect();
            if vs.is_empty() {
                Verdict::False
            } else {
                verdict_or(&vs)
            }
        }
        rule => eval_leaf(rule, auth, resource, data, uid_deferred),
    }
}

fn eval_leaf(
    rule: &Rule,
    auth: Option<&AuthContext>,
    resource: Option<&Doc>,
    data: Option<&HashMap<String, serde_json::Value>>,
    uid_deferred: bool,
) -> Verdict {
    let b = |x: bool| if x { Verdict::True } else { Verdict::False };
    match rule {
        Rule::Public => Verdict::True,
        Rule::Deny => Verdict::False,
        Rule::Auth => b(auth.is_some()),
        Rule::Claim { field, values, .. } => b(match auth.and_then(|a| a.extra.get(field)) {
            Some(serde_json::Value::String(s)) => values.iter().any(|v| v == s),
            Some(serde_json::Value::Array(a)) => {
                a.iter().filter_map(|v| v.as_str()).any(|s| values.iter().any(|v| v == s))
            }
            _ => false,
        }),
        // ponytail: id-match only — full namespaced uid, plus the raw
        // suffix for providers whose docs use raw ids (local registers).
        // Mixed providers sharing one collection MUST use namespaced doc
        // ids, else suffixes can collide across providers (deployer's
        // modeling duty; separate collections avoid it entirely).
        Rule::UidSelf { .. } => {
            if uid_deferred {
                // allow_fields pass: the id check already ran in allow().
                Verdict::Unknown
            } else {
                b(match (auth, resource) {
                    (Some(a), Some(doc)) if !doc.id.is_empty() => {
                        doc.id == a.uid
                            || a.uid.split_once(':').is_some_and(|(_, raw)| !raw.is_empty() && doc.id == raw)
                    }
                    _ => false,
                })
            }
        }
        Rule::Fields { conds, .. } => {
            let vs: Vec<Verdict> = conds.iter().map(|c| eval_cond(c, auth, data)).collect();
            if vs.is_empty() {
                Verdict::False
            } else {
                verdict_and(&vs)
            }
        }
        Rule::And(_) | Rule::Or(_) => unreachable!("composites handled by eval_full"),
    }
}

fn eval_cond(
    cond: &FieldCond,
    auth: Option<&AuthContext>,
    data: Option<&HashMap<String, serde_json::Value>>,
) -> Verdict {
    let b = |x: bool| if x { Verdict::True } else { Verdict::False };
    match cond {
        FieldCond::EqAuth { field, attr } => match data {
            Some(m) => b(match (m.get(field), auth_val(auth, attr)) {
                (Some(v), Some(w)) => w.matches_json(v),
                _ => false,
            }),
            // No data: decidable only when the caller attribute itself is
            // missing (definitive False); a resolvable attr defers.
            None => match auth_val(auth, attr) {
                Some(_) => Verdict::Unknown,
                None => Verdict::False,
            },
        },
        FieldCond::EqLit { field, value } => match data {
            Some(m) => b(m.get(field).is_some_and(|v| v == value)),
            None => Verdict::Unknown,
        },
        FieldCond::IntRange { field, min, max } => match data {
            Some(m) => b(m
                .get(field)
                .and_then(|v| v.as_i64())
                .is_some_and(|n| n >= *min && n <= *max)),
            None => Verdict::Unknown,
        },
    }
}

fn rule_contains_fields(rule: &Rule) -> bool {
    match rule {
        Rule::Fields { .. } => true,
        Rule::And(items) | Rule::Or(items) => items.iter().any(rule_contains_fields),
        _ => false,
    }
}

fn leaf_strips(rule: &Rule) -> Vec<String> {
    match rule {
        Rule::Claim { strip, .. } | Rule::UidSelf { strip } | Rule::Fields { strip, .. } => {
            strip.clone()
        }
        _ => Vec::new(),
    }
}

fn collect_strips(rule: &Rule, out: &mut Vec<String>) {
    match rule {
        Rule::And(items) | Rule::Or(items) => {
            for item in items {
                collect_strips(item, out);
            }
        }
        leaf => {
            for s in leaf_strips(leaf) {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
}

fn union_strips(lists: &[Vec<String>]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for list in lists {
        for s in list {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
    }
    out
}

fn intersect_strips(lists: &[Vec<String>]) -> Vec<String> {
    let Some((first, rest)) = lists.split_first() else {
        return Vec::new();
    };
    first
        .iter()
        .filter(|s| rest.iter().all(|l| l.contains(s)))
        .cloned()
        .collect()
}

/// Strip analysis for `strip_fields_for` (no-data verdicts; `uid=self`
/// sees `resource`): denied subtrees contribute nothing. See the
/// `strip_fields_for` docs for the OR intersection/union rule.
fn analyze_strips(
    rule: &Rule,
    auth: Option<&AuthContext>,
    resource: Option<&Doc>,
) -> (Verdict, Vec<String>) {
    match rule {
        Rule::And(items) => {
            let mut verdicts = Vec::with_capacity(items.len());
            let mut lists = Vec::with_capacity(items.len());
            for item in items {
                let (v, s) = analyze_strips(item, auth, resource);
                verdicts.push(v);
                lists.push(s);
            }
            let v = if verdicts.is_empty() {
                Verdict::False
            } else {
                verdict_and(&verdicts)
            };
            let s = if v == Verdict::False {
                Vec::new()
            } else {
                union_strips(&lists)
            };
            (v, s)
        }
        Rule::Or(items) => {
            let mut verdicts = Vec::with_capacity(items.len());
            let mut lists = Vec::with_capacity(items.len());
            for item in items {
                let (v, s) = analyze_strips(item, auth, resource);
                verdicts.push(v);
                lists.push(s);
            }
            let v = if verdicts.is_empty() {
                Verdict::False
            } else {
                verdict_or(&verdicts)
            };
            if v == Verdict::False {
                return (v, Vec::new());
            }
            let admitted: Vec<Vec<String>> = verdicts
                .iter()
                .zip(lists.iter())
                .filter(|(cv, _)| **cv != Verdict::False)
                .map(|(_, s)| s.clone())
                .collect();
            let s = if verdicts.iter().any(|cv| *cv == Verdict::True) {
                intersect_strips(&admitted)
            } else {
                union_strips(&admitted)
            };
            (v, s)
        }
        leaf => {
            let v = eval_full(leaf, auth, resource, None, false);
            let s = if v == Verdict::False {
                Vec::new()
            } else {
                leaf_strips(leaf)
            };
            (v, s)
        }
    }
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

    fn buyer_doc(id: &str, buyer: &str) -> Doc {
        Doc {
            id: id.into(),
            data: [("buyer_id".to_string(), json!(buyer))].into_iter().collect(),
        }
    }

    /// Row-level read (#243): `fields:` on the read slot sees the STORED
    /// doc — owners see their own rows, staff (claim branch) sees all,
    /// everyone else nothing. Shell/no-data verdicts defer for owners
    /// and deny outright for anonymous (auth.uid unresolvable).
    #[test]
    fn row_level_read_fields_uid() {
        let p = policy(
            "[collections.orders]\nread = \"fields:buyer_id=auth.uid | claim:role=staff\"\n",
        );
        let alice = auth("local:alice");
        let bob = auth("local:bob");
        let staff = authed_extra("local:s", &[("role", json!("staff"))]);
        let oa = buyer_doc("o1", "local:alice");
        let ob = buyer_doc("o2", "local:bob");
        assert!(p.allow(Some(&alice), "orders", Method::Get, Some(&oa)));
        assert!(!p.allow(Some(&alice), "orders", Method::Get, Some(&ob)));
        assert!(p.allow(Some(&bob), "orders", Method::Get, Some(&ob)));
        assert!(p.allow(Some(&staff), "orders", Method::Get, Some(&oa)));
        assert!(p.allow(Some(&staff), "orders", Method::Get, Some(&ob)));
        assert!(!p.allow(None, "orders", Method::Get, Some(&oa)));
        // Per-row List slot agrees on stored data.
        assert!(p.allow(Some(&alice), "orders", Method::List, Some(&oa)));
        assert!(!p.allow(Some(&alice), "orders", Method::List, Some(&ob)));
        // Shell pre-check (no data): owner deferred-pass, anon denied;
        // only staff is definite-true without data (fast paths).
        let shell = Doc { id: "o1".into(), data: Default::default() };
        assert!(p.allow_pre(Some(&alice), "orders", Method::Get, Some(&shell)));
        assert!(!p.allow_pre(None, "orders", Method::Get, Some(&shell)));
        assert!(!p.allows_without_data(Some(&alice), "orders", Method::Get, Some(&shell)));
        assert!(p.allows_without_data(Some(&staff), "orders", Method::Get, Some(&shell)));
        // List gate with no doc: may-see-some-rows passes for owners.
        assert!(p.allow_pre(Some(&alice), "orders", Method::List, None));
        assert!(!p.allow_pre(None, "orders", Method::List, None));
        assert!(p.rule_is_fields("orders", Method::Get));
    }

    /// `auth.uid` binds in `fields:` on writes (#242 special-case route):
    /// the token uid itself, no user-doc mirroring required.
    #[test]
    fn fields_auth_uid_binds_writes() {
        let p = policy("[collections.orders]\ncreate = \"fields:buyer_id=auth.uid\"\n");
        let alice = auth("local:alice");
        let mine = map(&[("buyer_id", json!("local:alice"))]);
        let theirs = map(&[("buyer_id", json!("local:bob"))]);
        assert!(p.allow_fields(Some(&alice), "orders", Method::Create, &mine));
        assert!(!p.allow_fields(Some(&alice), "orders", Method::Create, &theirs));
        assert!(!p.allow_fields(None, "orders", Method::Create, &mine));
        assert!(p.allow_fields(Some(&alice), "orders", Method::Create, &mine));
        // Empty-uid context falls back to a minted `uid` extra.
        let legacy = AuthContext {
            uid: String::new(),
            extra: [("uid".to_string(), json!("local:alice"))].into_iter().collect(),
        };
        assert!(p.allow_fields(Some(&legacy), "orders", Method::Create, &mine));
    }

    /// AND composition (#243): claim AND fields must BOTH hold — the
    /// no-data verdict for a non-staff caller is definite False (not a
    /// deferral), staff defers to the final-data check.
    #[test]
    fn composition_and_requires_both() {
        let p = policy(
            "[collections.orders]\nupdate = \"claim:role=staff & fields:status=draft\"\n",
        );
        let staff = authed_extra("local:s", &[("role", json!("staff"))]);
        let alice = auth("local:alice");
        assert!(p.allow(Some(&staff), "orders", Method::Update, None));
        assert!(!p.allow(Some(&alice), "orders", Method::Update, None));
        let draft = map(&[("status", json!("draft"))]);
        let shipped = map(&[("status", json!("shipped"))]);
        assert!(p.allow_fields(Some(&staff), "orders", Method::Update, &draft));
        assert!(!p.allow_fields(Some(&staff), "orders", Method::Update, &shipped));
        assert!(!p.allow_fields(Some(&alice), "orders", Method::Update, &draft));
    }

    /// OR composition with per-branch strips (#243): staff writes
    /// everything (no strips), the owner branch cannot touch
    /// status/amount. Global union stays conservative for gates.
    #[test]
    fn composition_or_branch_strips() {
        let p = policy(
            "[collections.orders]\nread = \"public\"\nupdate = \"claim:role=staff | fields:buyer_id=auth.uid !status !amount\"\n",
        );
        let staff = authed_extra("local:s", &[("role", json!("staff"))]);
        let alice = auth("local:alice");
        let both = authed_extra("local:alice", &[("role", json!("staff"))]);
        let existing = buyer_doc("o1", "local:alice");
        assert!(p.strip_fields_for(Some(&staff), "orders", Method::Update, Some(&existing)).is_empty());
        assert_eq!(
            p.strip_fields_for(Some(&alice), "orders", Method::Update, Some(&existing)),
            vec!["status".to_string(), "amount".to_string()]
        );
        // A caller admitted by the outright branch too: intersection is empty.
        assert!(p.strip_fields_for(Some(&both), "orders", Method::Update, Some(&existing)).is_empty());
        assert_eq!(
            p.strip_fields("orders", Method::Update),
            vec!["status".to_string(), "amount".to_string()]
        );
        // Owner final-data gate: own buyer_id passes, someone else's fails.
        let mine = map(&[("buyer_id", json!("local:alice")), ("status", json!("paid"))]);
        let theirs = map(&[("buyer_id", json!("local:bob")), ("status", json!("paid"))]);
        assert!(p.allow_fields(Some(&alice), "orders", Method::Update, &mine));
        assert!(!p.allow_fields(Some(&alice), "orders", Method::Update, &theirs));
        assert!(p.allow_fields(Some(&staff), "orders", Method::Update, &theirs));
    }

    /// `&` binds tighter than `|`: `public | deny & deny` admits anon
    /// (equal-precedence left-assoc would deny).
    #[test]
    fn composition_precedence_and_binds_tighter() {
        let p = policy("[collections.x]\nread = \"public | deny & deny\"\n");
        assert!(p.allow(None, "x", Method::Get, None));
        let p = policy("[collections.x]\nread = \"deny | public & deny\"\n");
        assert!(!p.allow(None, "x", Method::Get, None));
        assert!(matches!(
            Rule::from("auth & public | deny".to_string()),
            Rule::Or(ref items) if items.len() == 2 && matches!(items[0], Rule::And(ref a) if a.len() == 2)
        ));
    }

    /// Malformed compositions fail loud at load, fail-closed when built
    /// programmatically. A lone unknown atom stays silent Deny (legacy).
    #[test]
    fn composition_malformed_loud_or_closed() {
        for bad in [
            "public |",
            "| public",
            "public & & auth",
            "!x | public",
            "public !x | auth",
            "public auth",
            "claim:role=a | bonds",
            "fields:a=1 |",
            "public | owner",
            "public | role:x",
            "claim:role=a ! | public",
        ] {
            let toml = format!("[collections.p]\nread = \"{bad}\"\n");
            assert!(PolicyFile::load_str(&toml).is_err(), "{bad} must reject");
            assert_eq!(Rule::from(bad.to_string()), Rule::Deny, "{bad} must fail closed");
        }
        assert_eq!(Rule::from("rolee:maintainer".to_string()), Rule::Deny);
    }

    /// Row-level delete: fields branches see the stored target doc.
    #[test]
    fn row_level_delete_fields() {
        let p = policy("[collections.orders]\ndelete = \"fields:buyer_id=auth.uid\"\n");
        let alice = auth("local:alice");
        assert!(p.allow(Some(&alice), "orders", Method::Delete, Some(&buyer_doc("o1", "local:alice"))));
        assert!(!p.allow(Some(&alice), "orders", Method::Delete, Some(&buyer_doc("o2", "local:bob"))));
        assert!(!p.allow(None, "orders", Method::Delete, Some(&buyer_doc("o1", "local:alice"))));
    }

    /// HQL execute compositions: caller-only atoms compose; a doc-bound
    /// atom anywhere in the composition still rejects loud at load.
    #[test]
    fn hql_execute_composition_of_caller_only() {
        let p = PolicyFile::load_str("[hql]\nexecute = \"claim:role=editor & claim:team=core\"\n").unwrap();
        let mut both = auth("local:u1");
        both.extra.insert("role".into(), json!("editor"));
        both.extra.insert("team".into(), json!("core"));
        assert!(p.allow_hql(Some(&both), "default"));
        let mut one = auth("local:u2");
        one.extra.insert("role".into(), json!("editor"));
        assert!(!p.allow_hql(Some(&one), "default"));
        assert!(PolicyFile::load_str("[hql]\nexecute = \"claim:role=editor | fields:x=1\"\n").is_err());
    }

    /// Quoted EqLit literals (#245): values may carry whitespace, commas
    /// and operator characters; quoted always means JSON string.
    #[test]
    fn fields_quoted_literals() {
        let p = policy(
            "[collections.orders]\ncreate = \"fields:buyer_id=auth.uid,status=\\\"Menunggu Verifikasi\\\"\"\n",
        );
        let alice = auth("local:alice");
        let good = map(&[
            ("buyer_id", json!("local:alice")),
            ("status", json!("Menunggu Verifikasi")),
        ]);
        assert!(p.allow_fields(Some(&alice), "orders", Method::Create, &good));
        let mut bad = good.clone();
        bad.insert("status".into(), json!("Lunas"));
        assert!(!p.allow_fields(Some(&alice), "orders", Method::Create, &bad));
        // Commas and operator chars inside quotes are data, not syntax.
        let p = policy("[collections.d]\ncreate = \"fields:note=\\\"a,b & c | d\\\",n=int:1..9\"\n");
        let with = |note: &str| {
            map(&[("note", json!(note)), ("n", json!(5))])
        };
        assert!(p.allow_fields(None, "d", Method::Create, &with("a,b & c | d")));
        assert!(!p.allow_fields(None, "d", Method::Create, &with("a")));
        // Escapes: \" and \\ inside quotes.
        let p = policy("[collections.d]\ncreate = \"fields:note=\\\"say \\\\\\\"hi\\\\\\\" \\\\\\\\ ok\\\"\"\n");
        let said = map(&[("note", json!("say \"hi\" \\ ok"))]);
        assert!(p.allow_fields(None, "d", Method::Create, &said));
        // Empty quoted literal matches only the empty string.
        let p = policy("[collections.d]\ncreate = \"fields:note=\\\"\\\"\"\n");
        assert!(p.allow_fields(None, "d", Method::Create, &map(&[("note", json!(""))])));
        assert!(!p.allow_fields(None, "d", Method::Create, &map(&[("note", json!("x"))])));
        // Quoted is a string even when it looks numeric.
        let p = policy("[collections.d]\ncreate = \"fields:code=\\\"42\\\"\"\n");
        assert!(p.allow_fields(None, "d", Method::Create, &map(&[("code", json!("42"))])));
        assert!(!p.allow_fields(None, "d", Method::Create, &map(&[("code", json!(42))])));
        // Quoted literal inside a composition stays one atom.
        let p = policy(
            "[collections.d]\nread = \"claim:role=staff | fields:status=\\\"In Progress\\\"\"\n",
        );
        let doc = Doc {
            id: "d1".into(),
            data: [("status".to_string(), json!("In Progress"))].into_iter().collect(),
        };
        assert!(p.allow(None, "d", Method::Get, Some(&doc)));
    }

    /// Malformed quoted literals fail loud at load / closed in From;
    /// unquoted space-bearing values stay malformed (loud), as before.
    #[test]
    fn fields_quoted_malformed_loud() {
        for bad in [
            "fields:status=\"unterminated",
            "fields:status=\"a\"b\"",
            "fields:status=Menunggu Verifikasi",
            "fields:status=\"a\\\"",
        ] {
            // TOML-escape the rule text for embedding in a basic string.
            let esc = bad.replace('\\', "\\\\").replace('"', "\\\"");
            let toml = format!("[collections.p]\ncreate = \"{esc}\"\n");
            assert!(PolicyFile::load_str(&toml).is_err(), "{bad} must reject");
            assert_eq!(Rule::from(bad.to_string()), Rule::Deny, "{bad} must fail closed");
        }
    }
}
