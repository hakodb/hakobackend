//! hakobackend-auth-core: `--auth` resolution + verifier chain + declarative mapping.
//!
//! Core binds no provider except the contract (`hakobackend_core::AuthProvider`).
//! External providers are verifier-only; only `local` acts as issuer (phase C).
//! Identity mapping (uid/email fields) belongs to the user via
//! `hakobackend_policy::Identity`; contexts carry uid + provider marker only
//! (roles were removed with the tenant system).

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use hakobackend_core::{AuthContext, AuthProvider, Claims, Database};
use hakobackend_policy::Identity;

// --- `--auth` spec ---

/// Parse result of an `--auth` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSpec {
    /// No auth (today's dev behavior).
    Off,
    /// One provider / chain (`local`, `chain:github,local`).
    Named(Vec<String>),
    /// Declarative mapping file (`./custom.toml`).
    File(String),
}

impl AuthSpec {
    pub fn parse(value: &str) -> Self {
        let v = value.trim();
        if v.is_empty() || v == "off" || v == "none" {
            AuthSpec::Off
        } else if let Some(rest) = v.strip_prefix("chain:") {
            AuthSpec::Named(rest.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        } else if v.ends_with(".toml") {
            AuthSpec::File(v.to_string())
        } else {
            AuthSpec::Named(vec![v.to_string()])
        }
    }
}

// --- Declarative mapping file (`--auth ./custom.toml`) ---

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ClaimMapping {
    /// Claim in `extra` used as uid/email (default: provider default).
    pub uid_field: Option<String>,
    pub email_field: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CustomAuth {
    /// Chained providers (available builtins).
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub mapping: ClaimMapping,
    /// Per-provider mapping overrides (#171): `[provider_mappings.<name>]`
    /// tables merged over the global `mapping` per-field.
    #[serde(default)]
    pub provider_mappings: HashMap<String, ClaimMapping>,
    /// DPoP mode for the `local` chain member (off|accept|require).
    /// Typo = load error (fail-closed). Without it: env UB_LOCAL_DPOP.
    pub dpop: Option<String>,
}

impl CustomAuth {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        toml::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))
    }
}

// --- Resolver: verify → mapping (uid/email + provider marker) ---

/// Opened verifier chain (order = priority).
pub struct AuthChain {
    pub providers: Vec<Arc<dyn AuthProvider>>,
    pub mapping: ClaimMapping,
    pub provider_mappings: HashMap<String, ClaimMapping>,
}

impl AuthChain {
    /// First valid claim wins; all fail → None (anonymous).
    /// User-doc lookup key = namespaced uid (`github:123`).
    pub async fn resolve(
        &self,
        identity: &Identity,
        db: Option<&dyn Database>,
        token: &str,
    ) -> Option<AuthContext> {
        let _ = (identity, db);
        for p in &self.providers {
            if let Ok(claims) = p.verify(token).await {
                return Some(self.to_context(&claims).await);
            }
        }
        None
    }

    /// Effective mapping for one provider (#171): per-provider fields
    /// win, absent fields fall back to the global mapping.
    fn effective_mapping(&self, provider: &str) -> ClaimMapping {
        match self.provider_mappings.get(provider) {
            Some(o) => ClaimMapping {
                uid_field: o.uid_field.clone().or_else(|| self.mapping.uid_field.clone()),
                email_field: o.email_field.clone().or_else(|| self.mapping.email_field.clone()),
            },
            None => self.mapping.clone(),
        }
    }

    async fn to_context(&self, claims: &Claims) -> AuthContext {
        let mapping = self.effective_mapping(claims.provider);
        let uid = field(&claims.extra, mapping.uid_field.as_deref())
            .map(|v| ensure_namespaced(claims.provider, &v))
            .unwrap_or_else(|| ensure_namespaced(claims.provider, &claims.uid));
        let email = field(&claims.extra, mapping.email_field.as_deref()).or_else(|| claims.email.clone());
        // JWT-minted attrs ride through; reserved markers win on collision.
        let mut extra = claims.extra.clone();
        extra.remove("provider");
        extra.remove("email");
        // IdP boolean email_verified normalizes to the string claim form
        // local minting emits (#170/#171), so claim rules match uniformly.
        if let Some(serde_json::Value::Bool(b)) = extra.get("email_verified").cloned() {
            extra.insert(
                "email_verified".to_string(),
                serde_json::Value::String(b.to_string()),
            );
        }
        // Provider marker for DPoP enforcement in middleware (not for rules).
        extra.insert("provider".to_string(), serde_json::Value::String(claims.provider.into()));
        if let Some(e) = email {
            extra.insert("email".to_string(), serde_json::Value::String(e));
        }
        AuthContext { uid, extra }
    }
}

/// Namespace a uid idempotently (#119). Local tokens minted by
/// `login_external` for OAuth-provisioned users carry `sub` = the
/// already-namespaced user-doc id (`github:7`); re-prefixing on every
/// later request would flip the identity to `local:github:7` while the
/// callback/refresh contexts use `github:7`. A uid already carrying its
/// own provider prefix — or, for local tokens, any built-in provider
/// prefix (our issuer only ever stores such subs for external-provisioned
/// docs) — is kept verbatim.
fn ensure_namespaced(provider: &str, uid: &str) -> String {
    if uid.starts_with(&format!("{provider}:")) {
        return uid.to_string();
    }
    if provider == "local" && ["firebase", "github", "oidc"].iter().any(|p| uid.starts_with(&format!("{p}:"))) {
        return uid.to_string();
    }
    format!("{provider}:{uid}")
}

fn field(extra: &HashMap<String, serde_json::Value>, name: Option<&str>) -> Option<String> {
    name.and_then(|n| extra.get(n)).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Open a builtin provider. One arm per provider (mirrors `open_driver`).
/// `local` follows in phase C; unknown names are rejected with a clear message (fail-closed).
pub fn open_builtin(name: &str) -> Result<Arc<dyn AuthProvider>, String> {
    match name {
        "firebase" => hakobackend_auth_firebase::FirebaseVerifier::from_env(),
        "github" => Ok(hakobackend_auth_github::GithubVerifier::from_env()),
        "oidc" => hakobackend_auth_oidc::OidcVerifier::from_env(),
        "local" => Err("provider `local` not available (phase C: BFF session manager)".into()),
        other => Err(format!("provider `{other}` unknown (see AUTH_CONTRACT.md §6)")),
    }
}

/// Build a chain from `AuthSpec`. `local` cannot be opened without a db handle,
/// so the server injects it (built from the active driver + `[identity]`);
/// other callers (test/CLI validate) pass `None` → the `local` name is clearly rejected.
pub fn open_chain(
    spec: &AuthSpec,
    custom: Option<&CustomAuth>,
    local: Option<Arc<dyn AuthProvider>>,
) -> Result<AuthChain, String> {
    let (names, mapping, provider_mappings) = match spec {
        AuthSpec::Off => {
            return Ok(AuthChain {
                providers: vec![],
                mapping: ClaimMapping::default(),
                provider_mappings: HashMap::new(),
            })
        }
        AuthSpec::Named(names) => (names.clone(), ClaimMapping::default(), HashMap::new()),
        AuthSpec::File(_) => {
            let c = custom.ok_or("File spec requires loaded CustomAuth")?;
            (c.providers.clone(), c.mapping.clone(), c.provider_mappings.clone())
        }
    };
    if names.iter().any(|n| n == "off" || n == "none") || names.is_empty() {
        return Err("empty chain — use explicit `off` for no auth".into());
    }
    let mut providers = Vec::with_capacity(names.len());
    for n in &names {
        if n == "local" {
            providers.push(local.clone().ok_or(
                "provider `local` requires db handle — only the server can open it".to_string(),
            )?);
        } else {
            providers.push(open_builtin(n)?);
        }
    }
    Ok(AuthChain {
        providers,
        mapping,
        provider_mappings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use hakobackend_core::{AppError, Doc, QueryOptions};

    struct Fake {
        name: &'static str,
        expect: &'static str,
        uid: &'static str,
        groups: Vec<String>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl AuthProvider for Fake {
        fn name(&self) -> &'static str {
            self.name
        }
        async fn verify(&self, token: &str) -> Result<Claims, AppError> {
            if self.fail || token != self.expect {
                return Err(AppError::PermissionDenied);
            }
            Ok(Claims {
                provider: self.name,
                uid: self.uid.into(),
                email: None,
                extra: [("groups".to_string(), json!(self.groups))].into_iter().collect(),
            })
        }
    }

    fn chain() -> AuthChain {
        AuthChain {
            providers: vec![
                Arc::new(Fake { name: "github", expect: "gh-tok", uid: "123", groups: vec!["ops".into()], fail: false }),
                Arc::new(Fake { name: "local", expect: "loc-tok", uid: "abc", groups: vec![], fail: false }),
            ],
            mapping: ClaimMapping::default(),
            provider_mappings: HashMap::new(),
        }
    }

    fn identity() -> Identity {
        Identity::default()
    }

    #[tokio::test]
    async fn chain_fallback_and_namespace() {
        let c = chain();
        // First provider with a matching token wins.
        let a = c.resolve(&identity(), None, "loc-tok").await.unwrap();
        assert_eq!(a.uid, "local:abc");
        let b = c.resolve(&identity(), None, "gh-tok").await.unwrap();
        assert_eq!(b.uid, "github:123");
        // Token unknown to all → anonymous.
        assert!(c.resolve(&identity(), None, "bukan-token").await.is_none());
    }

    /// Per-provider mapping overrides (#171): provider fields win per-field,
    /// absent fields fall back to the global mapping; boolean
    /// email_verified normalizes to the string claim form.
    #[tokio::test]
    async fn per_provider_mapping_override_and_verified_normalization() {
        let mut provider_mappings: HashMap<String, ClaimMapping> = HashMap::new();
        provider_mappings.insert(
            "oidc".into(),
            ClaimMapping { uid_field: Some("sub_id".into()), email_field: Some("mail".into()) },
        );
        let c = AuthChain {
            providers: vec![],
            mapping: ClaimMapping { uid_field: Some("gid".into()), email_field: None },
            provider_mappings,
        };
        // oidc: per-provider fields win for both uid and email.
        let claims = Claims {
            provider: "oidc",
            uid: "raw-sub".into(),
            email: None,
            extra: [
                ("sub_id".to_string(), json!("x1")),
                ("mail".to_string(), json!("a@b.c")),
                ("email_verified".to_string(), json!(true)),
            ]
            .into_iter()
            .collect(),
        };
        let ctx = c.to_context(&claims).await;
        assert_eq!(ctx.uid, "oidc:x1");
        assert_eq!(ctx.extra.get("email"), Some(&json!("a@b.c")));
        assert_eq!(ctx.extra.get("email_verified"), Some(&json!("true")));
        // github (no override): global uid_field applies, email falls back to claims.email.
        let claims = Claims {
            provider: "github",
            uid: "raw".into(),
            email: Some("g@h.i".into()),
            extra: [("gid".to_string(), json!("42")), ("email_verified".to_string(), json!(false))]
                .into_iter()
                .collect(),
        };
        let ctx = c.to_context(&claims).await;
        assert_eq!(ctx.uid, "github:42");
        assert_eq!(ctx.extra.get("email"), Some(&json!("g@h.i")));
        assert_eq!(ctx.extra.get("email_verified"), Some(&json!("false")));
    }

    #[tokio::test]
    async fn external_provisioned_local_uid_not_renamespaced() {
        // #119: a local token minted by login_external carries
        // sub = "github:7" (namespaced doc id). Chain resolution must
        // keep that identity, not flip it to "local:github:7" — the
        // callback/refresh contexts already use "github:7".
        let c = AuthChain {
            providers: vec![Arc::new(Fake {
                name: "local",
                expect: "ext-tok",
                uid: "github:7",
                groups: vec![],
                fail: false,
            })],
            mapping: ClaimMapping::default(),
            provider_mappings: HashMap::new(),
        };
        let ctx = c.resolve(&identity(), None, "ext-tok").await.unwrap();
        assert_eq!(ctx.uid, "github:7");
        // Plain local uids still namespace normally.
        assert_eq!(ensure_namespaced("local", "abc"), "local:abc");
        assert_eq!(ensure_namespaced("local", "local:abc"), "local:abc");
        assert_eq!(ensure_namespaced("firebase", "abc123"), "firebase:abc123");
    }

    #[test]
    fn spec_parse() {
        assert_eq!(AuthSpec::parse("off"), AuthSpec::Off);
        assert_eq!(AuthSpec::parse(""), AuthSpec::Off);
        assert_eq!(AuthSpec::parse("local"), AuthSpec::Named(vec!["local".into()]));
        assert_eq!(
            AuthSpec::parse("chain:github,local"),
            AuthSpec::Named(vec!["github".into(), "local".into()])
        );
        assert_eq!(AuthSpec::parse("./custom.toml"), AuthSpec::File("./custom.toml".into()));
    }

    #[test]
    fn builtin_registry() {
        // github without a secret → always openable; firebase/oidc need env.
        assert_eq!(open_builtin("github").unwrap().name(), "github");
        assert!(open_builtin("local").is_err());
        assert!(open_builtin("entah").is_err());
        assert!(open_chain(&AuthSpec::Off, None, None).unwrap().providers.is_empty());
        assert!(open_chain(&AuthSpec::Named(vec!["github".into()]), None, None).unwrap().providers.len() == 1);
        // local without injection is clearly rejected (not bypassed).
        assert!(open_chain(&AuthSpec::Named(vec!["local".into()]), None, None).is_err());
    }

    #[test]
    fn custom_toml_mapping() {
        let c: CustomAuth = toml::from_str(
            r#"
            providers = ["github", "local"]
            [mapping]
            uid_field = "sub"
            "#,
        )
        .unwrap();
        assert_eq!(c.providers, vec!["github", "local"]);
        assert_eq!(c.mapping.uid_field.as_deref(), Some("sub"));
    }
}
