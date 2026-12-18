//! `__backend` reserved collection: config sections stored as docs
//! (issue #68, study 2) — policy, path aliases and service keys live in the
//! database instead of (or on top of) the config file.
//!
//! Doc shapes (one doc per section):
//! ```json
//! { "id": "policy",  "toml": "<policy.toml content>" }
//! { "id": "aliases", "decl": [ { "pattern": "/x/:id", "target_path": "/api/collections/x", "target_query": "" } ] }
//! { "id": "service", "keys": ["<hex>"], "allow": ["coll:read"] }
//! ```
//!
//! Precedence: a DB section that is present AND valid wins over the file
//! for that section; the file stays the bootstrap source (server listen,
//! driver/path and the auth chain must remain file/env — the DB cannot
//! hold its own connection info). Secrets stay env-only. `admin_uids`
//! stays file-only: a DB policy would make the policy self-amending.
//!
//! Fail-closed, per scope:
//!
//! - the **global** scope (the default database) keeps the #68 fallback —
//!   a malformed section is named loudly and the file's value stays in
//!   charge (the file is the bootstrap source); a **reload** refuses it
//!   instead (400, the old world is retained);
//! - a **per-database** scope refuses the load outright (boot refuses,
//!   a reload answers 400): skipping it would silently widen that
//!   database to the global source.
//!
//! Per-database scope (#223/#229): the docs are read per database — the
//! DEFAULT database's docs keep the global role (the global policy, the
//! global aliases, the global service keys), while a NAMED database's own
//! `__backend/<section>` doc is that database's scope:
//!
//! - `policy` (#223): the per-db policy (the in-database counterpart of
//!   the per-db policy file);
//! - `aliases` + `service` (#229 slice 2): the per-db alias set and the
//!   per-db service key set.
//!
//! The global scope keeps the #68 field-level fallback (an absent or
//! empty field leaves the file's value in place); a per-database scope has
//! no file counterpart — the fields its doc carries are the scope's
//! values.
//!
//! Reloading: `/api/admin/reload` re-reads the docs (boot does too). The
//! policy file's per-request mtime watch keeps working for file mode;
//! once a DB policy is adopted, the file watch is disabled and the DB
//! section owns the policy until the next reload says otherwise.

use hakobackend_core::{Database, Doc};
use serde_json::Value;

pub const COLL: &str = "__backend";

/// The `service` doc: the keys + the scope slots.
///
/// The fields are **optional** in the doc: an absent field means the
/// section does not touch that field (the global scope keeps the file's
/// value there). The global scope also treats an EMPTY field as "not
/// touched" (the #68 contract). A per-database scope has no file to fall
/// back to, so its fields ARE the scope's values — and the rules that keep
/// a scope meaningful apply there: the keys must not be empty (that would
/// silently disable the deployment's keys) and the scopes must not be
/// empty (an unbounded key would not be bound to its database).
#[derive(Debug, Default, Clone)]
pub struct ServiceSection {
    /// The service keys (hex, >= 32 chars).
    pub keys: Option<Vec<String>>,
    /// The scope slots (`collection:read|write`).
    pub allow: Option<Vec<String>>,
}

/// The `__backend` sections of ONE database (the global scope's read).
#[derive(Debug, Default, Clone)]
pub struct DbConfig {
    /// Raw `[policy]` TOML from the `policy` doc (validated by the caller
    /// through `PolicyFile::load_str`).
    pub policy_toml: Option<String>,
    /// Alias declarations from the `aliases` doc (empty = the section is
    /// absent → the file's aliases stay in charge).
    pub aliases: Vec<crate::config::AliasDecl>,
    /// Service keys + scope allow from the `service` doc (empty = the
    /// section does not touch that field → the file's value stays).
    pub service_keys: Vec<String>,
    pub service_allow: Vec<String>,
    /// The malformed sections, each entry naming the section + the reason.
    /// The global scope names them and falls back to the file (boot); a
    /// reload refuses them (400).
    pub malformed: Vec<String>,
}

/// One NAMED database's `__backend` sections (#229 slice 2): the alias set
/// and the service key set that database owns.
#[derive(Debug, Default, Clone)]
pub struct PerDbSections {
    /// The `aliases` doc's declarations (None = the section is absent).
    pub aliases: Option<Vec<crate::config::AliasDecl>>,
    /// The `service` doc (None = the section is absent).
    pub service: Option<ServiceSection>,
}

/// Read the three section docs. Absent docs / read errors = section absent
/// (a fresh DB boots clean); a present-but-malformed doc is collected in
/// `malformed` (the caller decides: the global scope falls back to the
/// file with a loud WARN, a reload refuses it).
pub async fn load(db: &dyn Database) -> DbConfig {
    let mut out = DbConfig::default();
    if let Some(doc) = get(db, "policy").await {
        match doc.data.get("toml").and_then(Value::as_str) {
            Some(t) if !t.trim().is_empty() => out.policy_toml = Some(t.to_string()),
            _ => out
                .malformed
                .push("__backend/policy doc has no `toml` string".into()),
        }
    }
    if let Some(doc) = get(db, "aliases").await {
        match doc.data.get("decl").cloned() {
            Some(v) => match serde_json::from_value::<Vec<crate::config::AliasDecl>>(v) {
                Ok(a) => out.aliases = a,
                Err(e) => out
                    .malformed
                    .push(format!("__backend/aliases doc malformed ({e})")),
            },
            None => out
                .malformed
                .push("__backend/aliases doc has no `decl` array".into()),
        }
    }
    if let Some(doc) = get(db, "service").await {
        match parse_service(&doc.data) {
            Ok(s) => {
                out.service_keys = s.keys.unwrap_or_default();
                out.service_allow = s.allow.unwrap_or_default();
            }
            Err(e) => out.malformed.push(format!("__backend/service doc {e}")),
        }
    }
    out
}

/// Parse a `service` doc: the keys + the scopes, each field optional.
///
/// The keys are validated like the file's (`[service]`): hex, >= 32 chars
/// — a weak key in the database would be a weak credential, and the file's
/// path refuses one. The scopes are validated the same way.
fn parse_service(data: &std::collections::HashMap<String, Value>) -> Result<ServiceSection, String> {
    let mut out = ServiceSection::default();
    match data.get("keys") {
        None => {}
        Some(v) => {
            let keys: Vec<String> = serde_json::from_value(v.clone())
                .map_err(|e| format!("`keys` malformed ({e})"))?;
            if keys.is_empty() {
                return Err("`keys` cannot be empty (omit the doc to keep the file keys)".into());
            }
            for k in &keys {
                if !crate::config::valid_svc_key(k) {
                    return Err("key rejected (need hex, >= 32 chars)".into());
                }
            }
            out.keys = Some(keys);
        }
    }
    match data.get("allow") {
        None => {}
        Some(v) => {
            let allow: Vec<String> = serde_json::from_value(v.clone())
                .map_err(|e| format!("`allow` malformed ({e})"))?;
            for s in &allow {
                if !crate::config::parse_svc_scope(s) {
                    return Err(format!("scope `{s}` malformed (want `collection:read|write`)"));
                }
            }
            out.allow = Some(allow);
        }
    }
    Ok(out)
}

async fn get(db: &dyn Database, id: &str) -> Option<Doc> {
    // Missing collection / driver hiccup = section absent, no WARN: a
    // fresh database would otherwise nag at every boot.
    db.get(COLL, id).await.ok().flatten()
}

/// Read the per-database policy docs (#223): every NAMED database may own
/// its own `__backend/policy` doc — that database's per-db policy (the
/// default database's doc keeps the global role). Returns the raw TOMLs
/// keyed by database name.
///
/// Fail-closed: a present-but-malformed doc is an Err (the caller
/// refuses the boot / the reload). Skipping it would silently widen that
/// database to the global policy — the #219 class of bug.
pub async fn load_per_db_policies(
    dbs: &std::collections::HashMap<String, std::sync::Arc<dyn Database>>,
) -> Result<Vec<(String, String)>, String> {
    let mut names: Vec<&String> = dbs.keys().filter(|n| n.as_str() != "default").collect();
    names.sort();
    let mut out = Vec::new();
    for n in names {
        let db = &dbs[n];
        let doc = db
            .get(COLL, "policy")
            .await
            .map_err(|e| format!("__backend/policy@{n}: read failed: {e}"))?;
        let Some(doc) = doc else { continue };
        match doc.data.get("toml").and_then(Value::as_str) {
            Some(t) if !t.trim().is_empty() => out.push((n.clone(), t.to_string())),
            _ => {
                return Err(format!(
                    "__backend/policy@{n}: doc has no non-empty `toml` string (a per-database policy doc carries the policy TOML)"
                ))
            }
        }
    }
    Ok(out)
}

/// Read the per-database `aliases` + `service` docs (#229 slice 2): every
/// NAMED database may own them. The default database's docs keep the
/// global role (they are read by [`load`]).
///
/// Fail-closed: a present-but-malformed doc is an Err (the caller refuses
/// the boot / the reload) — skipping it would silently drop that
/// database's own configuration. A doc that breaks its scope's rules (an
/// alias pinning another database, a scope that is not db-pinned) is an
/// Err too: it would bind the wrong namespace.
pub async fn load_per_db_sections(
    dbs: &std::collections::HashMap<String, std::sync::Arc<dyn Database>>,
) -> Result<Vec<(String, PerDbSections)>, String> {
    let mut names: Vec<&String> = dbs.keys().filter(|n| n.as_str() != "default").collect();
    names.sort();
    let mut out = Vec::new();
    for n in names {
        let db = &dbs[n];
        let mut sections = PerDbSections::default();
        let doc = db
            .get(COLL, "aliases")
            .await
            .map_err(|e| format!("__backend/aliases@{n}: read failed: {e}"))?;
        if let Some(doc) = doc {
            let v = doc.data.get("decl").cloned().ok_or_else(|| {
                format!("__backend/aliases@{n}: doc has no `decl` array")
            })?;
            let decls: Vec<crate::config::AliasDecl> = serde_json::from_value(v)
                .map_err(|e| format!("__backend/aliases@{n}: `decl` malformed ({e})"))?;
            validate_per_db_aliases(&decls, n)?;
            sections.aliases = Some(decls);
        }
        let doc = db
            .get(COLL, "service")
            .await
            .map_err(|e| format!("__backend/service@{n}: read failed: {e}"))?;
        if let Some(doc) = doc {
            let s = parse_service(&doc.data)
                .map_err(|e| format!("__backend/service@{n}: {e}"))?;
            validate_per_db_service(&s, n)?;
            sections.service = Some(s);
        }
        if sections.aliases.is_some() || sections.service.is_some() {
            out.push((n.clone(), sections));
        }
    }
    Ok(out)
}

/// A per-database aliases doc may not pin another database (#229 slice 2):
/// the declaration belongs to the database that stores it. `db` absent or
/// equal to the owning database is fine (the effective database is the
/// owner either way).
pub fn validate_per_db_aliases(
    decls: &[crate::config::AliasDecl],
    owner: &str,
) -> Result<(), String> {
    for d in decls {
        if let Some(db) = d.db.as_deref().filter(|s| !s.is_empty()) {
            if db != owner {
                return Err(format!(
                    "__backend/aliases@{owner}: the declaration `{}` pins the database `{db}` — a per-database aliases doc may only pin its own database (`{owner}`) or none",
                    d.pattern
                ));
            }
        }
    }
    Ok(())
}

/// A per-database service doc's scopes must be db-pinned to the owning
/// database (#229 slice 2): a bare scope (`users:read`) would silently
/// mean the DEFAULT database, and another database's scope would bind the
/// wrong namespace. Both are refused (at write time and at load).
///
/// The scopes must also be **non-empty**: a key with no scope is not a
/// scoped service key at all (the policy treats an empty scope list as an
/// ordinary identity), so it would NOT be bound to its database — the very
/// thing a per-database scope exists to guarantee. Refused, not inherited.
pub fn validate_per_db_service(s: &ServiceSection, owner: &str) -> Result<(), String> {
    let scopes = s.allow.as_deref().unwrap_or(&[]);
    if scopes.is_empty() {
        return Err(format!(
            "__backend/service@{owner}: no scopes — a per-database service key must be bound to at least one scope (`{owner}.collection:read|write`); an unbounded key would not be bound to its database"
        ));
    }
    for scope in scopes {
        if !crate::config::parse_svc_scope(scope) {
            return Err(format!(
                "__backend/service@{owner}: scope `{scope}` malformed (want `collection:read|write`)"
            ));
        }
        let coll = scope.split_once(':').map(|(c, _)| c).unwrap_or("");
        let rest = coll
            .strip_prefix(&format!("{owner}."))
            .unwrap_or_else(|| "");
        if rest.is_empty() {
            let named = crate::config::scope_db(scope).unwrap_or("(none)");
            return Err(format!(
                "__backend/service@{owner}: scope `{scope}` is not db-pinned to `{owner}` (it names `{named}`) — a per-database service doc's scopes must be `{owner}.collection:read|write` (a bare scope would silently mean the default database)"
            ));
        }
    }
    Ok(())
}

/// Compile DB alias declarations into the router table. Duplicate patterns
/// or bad targets = Err (reload 400 / boot fallback to file aliases).
pub fn compile_aliases(decls: &[crate::config::AliasDecl]) -> Result<Vec<crate::alias::Alias>, String> {
    crate::alias::compile_all(
        &decls
            .iter()
            .map(|a| (a.pattern.clone(), a.target_path.clone(), a.target_query.clone(), a.db.clone()))
            .collect::<Vec<_>>(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hakobackend_core::{AppError, QueryOptions};
    use std::collections::HashMap;

    /// In-memory db over a fixed doc map (the __backend sections).
    struct MapDb(HashMap<String, Doc>);

    #[async_trait::async_trait]
    impl Database for MapDb {
        fn capabilities(&self) -> hakobackend_core::Capabilities {
            hakobackend_core::Capabilities {
                driver: "test",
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
        async fn get(&self, _c: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.0.get(id).cloned())
        }
        async fn list(&self, _c: &str, _q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
            Ok(self.0.values().cloned().collect())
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
        async fn subscribe(
            &self,
            _c: &str,
        ) -> Result<tokio::sync::broadcast::Receiver<hakobackend_core::Change>, AppError> {
            Ok(tokio::sync::broadcast::channel(1).0.subscribe())
        }
        async fn create_index(&self, _c: &str, _s: &hakobackend_core::IndexSpec) -> Result<hakobackend_core::IndexInfo, AppError> {
            Err(AppError::BadRequest("test db".into()))
        }
        async fn list_indexes(&self, _c: &str) -> Result<Vec<hakobackend_core::IndexInfo>, AppError> {
            Ok(vec![])
        }
        async fn drop_index(&self, _c: &str, _n: &str) -> Result<(), AppError> {
            Err(AppError::BadRequest("test db".into()))
        }
    }

    fn doc(id: &str, data: serde_json::Value) -> Doc {
        Doc { id: id.into(), data: serde_json::from_value(data).unwrap() }
    }

    /// A valid service key (hex, >= 32 chars) — the file's `[service]`
    /// path refuses a weak one, so the doc path does too.
    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn loads_all_sections() {
        let mut m = HashMap::new();
        m.insert(
            "policy".into(),
            doc("policy", serde_json::json!({ "toml": "[defaults]\nread = \"public\"\n" })),
        );
        m.insert(
            "aliases".into(),
            doc("aliases", serde_json::json!({ "decl": [ { "pattern": "/api/alias/x/:id", "target_path": "/api/collections/x", "target_query": "" } ] })),
        );
        m.insert(
            "service".into(),
            doc("service", serde_json::json!({ "keys": [KEY], "allow": ["posts:read"] })),
        );
        let dbc = load(&MapDb(m)).await;
        assert_eq!(dbc.policy_toml.as_deref(), Some("[defaults]\nread = \"public\"\n"));
        assert_eq!(dbc.aliases.len(), 1);
        assert_eq!(dbc.aliases[0].pattern, "/api/alias/x/:id");
        assert_eq!(dbc.service_keys, vec![KEY.to_string()]);
        assert_eq!(dbc.service_allow, vec!["posts:read".to_string()]);
        assert!(dbc.malformed.is_empty(), "nothing malformed: {:?}", dbc.malformed);
    }

    #[tokio::test]
    async fn absent_db_is_all_sections_absent() {
        let dbc = load(&MapDb(HashMap::new())).await;
        assert!(dbc.policy_toml.is_none() && dbc.aliases.is_empty() && dbc.service_keys.is_empty());

    }

    /// A malformed section is **reported**, not silently dropped: the
    /// global scope falls back to the file with a loud WARN, a reload
    /// refuses it (400).
    #[tokio::test]
    async fn malformed_sections_are_reported_not_fatal() {
        let mut m = HashMap::new();
        m.insert("policy".into(), doc("policy", serde_json::json!({ "toml": 123 })));
        m.insert("aliases".into(), doc("aliases", serde_json::json!({ "decl": "nope" })));
        m.insert("service".into(), doc("service", serde_json::json!({ "keys": "nope" })));
        let dbc = load(&MapDb(m)).await;
        assert_eq!(dbc.malformed.len(), 3, "each section names itself: {:?}", dbc.malformed);
        assert!(dbc.malformed.iter().any(|m| m.contains("policy")));
        assert!(dbc.malformed.iter().any(|m| m.contains("aliases")));
        assert!(dbc.malformed.iter().any(|m| m.contains("service")));
        // The malformed sections carry no value (the file stays in charge).
        assert!(dbc.aliases.is_empty() && dbc.service_keys.is_empty());
    }

    /// A weak service key in the doc is refused like the file's path: a
    /// short/non-hex key would be a weak credential.
    #[tokio::test]
    async fn weak_service_key_is_malformed() {
        let mut m = HashMap::new();
        m.insert("service".into(), doc("service", serde_json::json!({ "keys": ["ab"] })));
        let dbc = load(&MapDb(m)).await;
        assert_eq!(dbc.malformed.len(), 1, "{:?}", dbc.malformed);
        assert!(dbc.malformed[0].contains("service"));
        assert!(dbc.service_keys.is_empty());
    }

    #[tokio::test]
    async fn alias_compile_and_duplicates() {
        let ok = vec![crate::config::AliasDecl { pattern: "/api/alias/x/:id".into(), target_path: "/api/collections/x".into(), target_query: String::new(), db: None }];
        assert_eq!(compile_aliases(&ok).unwrap().len(), 1);
        let dup = vec![ok[0].clone(), ok[0].clone()];
        assert!(compile_aliases(&dup).is_err());
    }

    /// Per-db policy docs (#223): every NAMED database may own its own
    /// `__backend/policy` doc; the default database's doc keeps the
    /// global role (it is not read here).
    #[tokio::test]
    async fn per_db_policy_docs_are_read_per_database() {
        let mut app1 = HashMap::new();
        app1.insert(
            "policy".into(),
            doc("policy", serde_json::json!({ "toml": "[hql]\nexecute = \"deny\"\n" })),
        );
        let dbs: std::collections::HashMap<String, std::sync::Arc<dyn Database>> = std::collections::HashMap::from([
            ("default".to_string(), std::sync::Arc::new(MapDb(HashMap::new())) as std::sync::Arc<dyn Database>),
            ("app1".to_string(), std::sync::Arc::new(MapDb(app1)) as std::sync::Arc<dyn Database>),
        ]);
        let out = load_per_db_policies(&dbs).await.unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "app1");
        assert!(out[0].1.contains("execute = \"deny\""));
    }

    /// A malformed per-db policy doc is refused loudly (#223): skipping
    /// it would silently widen that database to the global policy.
    #[tokio::test]
    async fn malformed_per_db_policy_doc_is_refused() {
        let mut app1 = HashMap::new();
        app1.insert("policy".into(), doc("policy", serde_json::json!({ "toml": 123 })));
        let dbs: std::collections::HashMap<String, std::sync::Arc<dyn Database>> = std::collections::HashMap::from([
            ("default".to_string(), std::sync::Arc::new(MapDb(HashMap::new())) as std::sync::Arc<dyn Database>),
            ("app1".to_string(), std::sync::Arc::new(MapDb(app1)) as std::sync::Arc<dyn Database>),
        ]);
        let err = load_per_db_policies(&dbs).await.unwrap_err();
        assert!(err.contains("app1") && err.contains("toml"), "must name the doc: {err}");
    }

    /// The per-db `aliases` + `service` docs (#229 slice 2): a named
    /// database owns its own scope; the default database's docs keep the
    /// global role (they are not read here).
    #[tokio::test]
    async fn per_db_sections_are_read_per_database() {
        let mut app1 = HashMap::new();
        app1.insert(
            "aliases".into(),
            doc(
                "aliases",
                serde_json::json!({ "decl": [ { "pattern": "/api/alias/a/:id", "target_path": "/api/collections/a", "target_query": "" } ] }),
            ),
        );
        app1.insert(
            "service".into(),
            doc("service", serde_json::json!({ "keys": [KEY], "allow": ["app1.users:read"] })),
        );
        let dbs: std::collections::HashMap<String, std::sync::Arc<dyn Database>> = std::collections::HashMap::from([
            ("default".to_string(), std::sync::Arc::new(MapDb(HashMap::new())) as std::sync::Arc<dyn Database>),
            ("app1".to_string(), std::sync::Arc::new(MapDb(app1)) as std::sync::Arc<dyn Database>),
        ]);
        let out = load_per_db_sections(&dbs).await.unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "app1");
        let sections = &out[0].1;
        assert_eq!(sections.aliases.as_ref().unwrap().len(), 1);
        assert_eq!(
            sections.service.as_ref().unwrap().keys.as_ref().unwrap(),
            &vec![KEY.to_string()]
        );
        assert_eq!(
            sections.service.as_ref().unwrap().allow.as_ref().unwrap(),
            &vec!["app1.users:read".to_string()]
        );
    }

    /// A malformed per-db section is refused loudly (#229 slice 2):
    /// skipping it would silently drop that database's own scope.
    #[tokio::test]
    async fn malformed_per_db_section_is_refused() {
        let mut app1 = HashMap::new();
        app1.insert("aliases".into(), doc("aliases", serde_json::json!({ "decl": "nope" })));
        let dbs: std::collections::HashMap<String, std::sync::Arc<dyn Database>> = std::collections::HashMap::from([
            ("default".to_string(), std::sync::Arc::new(MapDb(HashMap::new())) as std::sync::Arc<dyn Database>),
            ("app1".to_string(), std::sync::Arc::new(MapDb(app1)) as std::sync::Arc<dyn Database>),
        ]);
        let err = load_per_db_sections(&dbs).await.unwrap_err();
        assert!(err.contains("app1") && err.contains("aliases"), "must name the doc: {err}");
    }

    /// A per-db aliases doc may not pin another database (#229 slice 2):
    /// the declaration belongs to the database that stores it.
    #[test]
    fn per_db_aliases_may_not_pin_another_db() {
        let decl = |db: Option<&str>| crate::config::AliasDecl {
            pattern: "/api/alias/x/:id".into(),
            target_path: "/api/collections/x".into(),
            target_query: String::new(),
            db: db.map(|s| s.to_string()),
        };
        assert!(validate_per_db_aliases(&[decl(None)], "app1").is_ok());
        assert!(validate_per_db_aliases(&[decl(Some("app1"))], "app1").is_ok());
        let err = validate_per_db_aliases(&[decl(Some("app2"))], "app1").unwrap_err();
        assert!(err.contains("app1") && err.contains("app2"), "must name both: {err}");
    }

    /// A per-db service doc's scopes must be db-pinned to that database
    /// (#229 slice 2): a bare scope would silently mean the default db.
    #[test]
    fn per_db_service_scopes_must_be_db_pinned() {
        let s = |allow: &[&str]| ServiceSection {
            keys: Some(vec![KEY.to_string()]),
            allow: Some(allow.iter().map(|x| x.to_string()).collect()),
        };
        assert!(validate_per_db_service(&s(&["app1.users:read"]), "app1").is_ok());
        let bare = validate_per_db_service(&s(&["users:read"]), "app1").unwrap_err();
        assert!(bare.contains("app1"), "must name the owner: {bare}");
        let other = validate_per_db_service(&s(&["app2.users:read"]), "app1").unwrap_err();
        assert!(other.contains("app2"), "must name the other db: {other}");
        let empty = validate_per_db_service(&s(&["app1.:read"]), "app1").unwrap_err();
        assert!(empty.contains("app1"), "must name the owner: {empty}");
    }

    /// A per-db service key must be **bound**: an empty scope list is not a
    /// scoped service key at all (the policy would treat it as an ordinary
    /// identity), so it would not be bound to its database. Refused.
    #[test]
    fn per_db_service_scopes_must_not_be_empty() {
        let no_allow = ServiceSection {
            keys: Some(vec![KEY.to_string()]),
            allow: None,
        };
        let err = validate_per_db_service(&no_allow, "app1").unwrap_err();
        assert!(err.contains("app1") && err.contains("scope"), "{err}");
        let empty = ServiceSection {
            keys: Some(vec![KEY.to_string()]),
            allow: Some(vec![]),
        };
        assert!(validate_per_db_service(&empty, "app1").is_err());
    }
}
