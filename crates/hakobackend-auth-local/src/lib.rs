//! hakobackend-auth-local: the sole issuer (phase C). Verifier + local account manager.
//!
//! Dual-token BFF pattern: short-lived access JWT + per-use rotating opaque refresh,
//! both HttpOnly (`__Host-`, Secure, SameSite=Strict). Browser JS never
//! sees tokens. Refresh reuse → revoke all user sessions (fail-closed).
//! Argon2id passwords; sessions in the internal `__sessions` collection (see SECURITY_RULES §4).
//! Env: `UB_LOCAL_JWT_SECRET` (required), `UB_LOCAL_USERS` (default `users`),
//! `UB_LOCAL_ACCESS_TTL` (secs, default 600),
//! `UB_LOCAL_REFRESH_TTL` (secs, default 30 days),
//! `UB_LOCAL_PASSWORD_MIN` (chars, default 8),
//! `UB_LOCAL_ARGON2_M_KB` (default 19456), `UB_LOCAL_ARGON2_T_COST`
//! (default 2), `UB_LOCAL_ARGON2_P_COST` (default 1).
//! The server bridges config-file keys into these when the env is absent
//! (env wins — same precedent as `UB_PUBLIC_URL`).

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use argon2::password_hash::rand_core::OsRng;
use rand::RngCore;use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use hakobackend_core::{AppError, AuthContext, AuthProvider, Claims, Database, Doc, Filter, FilterOp, QueryOptions, SessionIssuer};
use hakobackend_policy::Identity;

pub mod dpop;
pub use dpop::{DpopMode, DpopRequest};

pub const NAME: &str = "local";
/// Access JWT cookie: Path=/ so it is sent to all APIs.
pub const ACCESS_COOKIE: &str = "__Host-ub_at";
/// Opaque refresh cookie: Path=/ (`__Host-` prefix requirement; only read at
/// the refresh endpoint). Both HttpOnly + Secure + SameSite=Strict.
pub const REFRESH_COOKIE: &str = "__Host-ub_rt";
/// Internal session collection — `__` prefix, never exposed over HTTP (SECURITY_RULES §4).
pub const SESSIONS_COLLECTION: &str = "__sessions";
/// Single-use action tokens (#170): password reset + email verification.
/// Doc id = sha256(raw token); raw material only ever leaves the server
/// through an authorized caller or the delivery webhook.
pub const ACTION_TOKENS_COLLECTION: &str = "__auth_tokens";
pub const PURPOSE_RESET: &str = "reset";
pub const PURPOSE_VERIFY: &str = "verify";
pub const RESET_TOKEN_TTL_SECS: i64 = 3600;
pub const VERIFY_TOKEN_TTL_SECS: i64 = 86400;
const PASSWORD_FIELD: &str = "password_hash";
const ISSUER: &str = "universalbackend";
const AUDIENCE: &str = "ub";

#[derive(Debug, Clone)]
pub struct LocalConfig {
    pub jwt_secret: Vec<u8>,
    /// Previous signing secret (#40 rotation window): verification (and
    /// DPoP jkt decoding) accepts it; signing always uses `jwt_secret`.
    pub jwt_secret_previous: Option<Vec<u8>>,
    pub access_ttl_secs: u64,
    pub refresh_ttl_secs: u64,
    pub password_min_length: usize,
    pub argon2_m_kb: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
}

impl LocalConfig {
    /// Resolve one secret (#40): `_FILE` (path to a secret file, trimmed)
    /// wins over the plain env value; min 32 chars enforced fail-closed.
    fn resolve_secret(plain: Option<String>, file: Option<String>, label: &str) -> Result<Option<Vec<u8>>, String> {
        let raw = match file.filter(|s| !s.is_empty()) {
            Some(path) => Some(
                std::fs::read_to_string(&path)
                    .map_err(|e| format!("{label}_FILE {path}: {e}"))?
                    .trim()
                    .to_string(),
            ),
            None => plain,
        };
        match raw {
            Some(v) if v.len() >= 32 => Ok(Some(v.into_bytes())),
            Some(_) => Err(format!("{label} too short (min 32 characters)")),
            None => Ok(None),
        }
    }

    fn secret_from_env(label: &str) -> Result<Option<Vec<u8>>, String> {
        Self::resolve_secret(
            std::env::var(label).ok(),
            std::env::var(format!("{label}_FILE")).ok(),
            label,
        )
    }

    pub fn from_env() -> Result<Self, String> {
        let jwt_secret = Self::secret_from_env("UB_LOCAL_JWT_SECRET")?.ok_or(
            "auth local requires env UB_LOCAL_JWT_SECRET or UB_LOCAL_JWT_SECRET_FILE (min 32 random characters)",
        )?;
        let jwt_secret_previous = Self::secret_from_env("UB_LOCAL_JWT_SECRET_PREVIOUS")?;
        let num = |k: &str, d: u64| {
            std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
        };
        // Fail closed on absurd Argon2 tuning (a typo'd 1 TB memory cost
        // would OOM the box on the next login, not just slow it).
        let m_kb = num("UB_LOCAL_ARGON2_M_KB", 19456);
        let t_cost = num("UB_LOCAL_ARGON2_T_COST", 2);
        let p_cost = num("UB_LOCAL_ARGON2_P_COST", 1);
        if !(8..=1_048_576).contains(&m_kb) || !(1..=16).contains(&t_cost) || !(1..=16).contains(&p_cost) {
            return Err("UB_LOCAL_ARGON2_* out of range (m 8..=1048576 KB, t/p 1..=16)".into());
        }
        Ok(Self {
            jwt_secret,
            jwt_secret_previous,
            access_ttl_secs: num("UB_LOCAL_ACCESS_TTL", 600),
            refresh_ttl_secs: num("UB_LOCAL_REFRESH_TTL", 30 * 86400),
            password_min_length: num("UB_LOCAL_PASSWORD_MIN", 8) as usize,
            argon2_m_kb: m_kb as u32,
            argon2_t_cost: t_cost as u32,
            argon2_p_cost: p_cost as u32,
        })
    }
}

pub struct SessionTokens {
    pub access_jwt: String,
    pub refresh_opaque: String,
}

pub struct LocalAuth {
    cfg: LocalConfig,
    db: Arc<dyn Database>,
    identity: Identity,
    dpop_mode: std::sync::Mutex<DpopMode>,
    dpop_replay: std::sync::Mutex<dpop::ReplayCache>,
    /// Last webhook delivery per (uid, purpose) (#170 wave-3 M3 cooldown).
    webhook_last: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

impl LocalAuth {
    /// `users_collection` comes from the `[identity]` policy (user's choice).
    /// Returns the concrete type (server needs the register/login/refresh methods);
    /// coercion to `Arc<dyn AuthProvider>` for the chain lives in the server.
    pub fn build(db: Arc<dyn Database>, identity: Identity) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            cfg: LocalConfig::from_env()?,
            db,
            identity,
            dpop_mode: std::sync::Mutex::new(DpopMode::from_env()),
            dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        }))
    }

    /// Effective DPoP mode (env `UB_LOCAL_DPOP`, overridable via `dpop` in custom.toml).
    pub fn dpop_mode(&self) -> DpopMode {
        *self.dpop_mode.lock().unwrap()
    }

    pub fn set_dpop_mode(&self, mode: DpopMode) {
        *self.dpop_mode.lock().unwrap() = mode;
    }

    fn users(&self) -> &str {
        &self.identity.users_collection
    }

    /// Cookie lifetime (secs) — used by the HTTP layer when setting Set-Cookie.
    pub fn access_ttl(&self) -> u64 {
        self.cfg.access_ttl_secs
    }
    pub fn refresh_ttl(&self) -> u64 {
        self.cfg.refresh_ttl_secs
    }

    /// Test-only constructor (no env, no db): enough for pure helpers
    /// (TTL reads, cookie rendering). Panics nowhere; never use in prod.
    /// `#[cfg(any(test, feature = "test-utils"))]` so downstream crates
    /// (the server's issuance tests) can use it: unit tests always enable
    /// `cfg(test)` for their own crate, not for dependencies.
    /// Test constructor with a real database + fixed secret (server
    /// issuance tests; production never calls this).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn build_for_test(db: Arc<dyn Database>, identity: Identity) -> Arc<Self> {
        use std::sync::Mutex;
        Arc::new(Self {
            cfg: LocalConfig {
                jwt_secret: vec![7u8; 32],
                jwt_secret_previous: None,
                access_ttl_secs: 600,
                refresh_ttl_secs: 30 * 86400,
                password_min_length: 8,
                argon2_m_kb: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
            },
            db,
            identity,
            dpop_mode: Mutex::new(DpopMode::Off),
            dpop_replay: Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Test constructor with explicit signing secrets (#40 rotation tests).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn build_for_test_with_secrets(
        db: Arc<dyn Database>,
        identity: Identity,
        secret: Vec<u8>,
        previous: Option<Vec<u8>>,
    ) -> Arc<Self> {
        use std::sync::Mutex;
        Arc::new(Self {
            cfg: LocalConfig {
                jwt_secret: secret,
                jwt_secret_previous: previous,
                access_ttl_secs: 600,
                refresh_ttl_secs: 30 * 86400,
                password_min_length: 8,
                argon2_m_kb: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
            },
            db,
            identity,
            dpop_mode: Mutex::new(DpopMode::Off),
            dpop_replay: Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn build_test() -> Arc<Self> {
        use std::sync::Mutex;
        Arc::new(Self {
            cfg: LocalConfig {
                jwt_secret: vec![0u8; 32],
                jwt_secret_previous: None,
                access_ttl_secs: 600,
                refresh_ttl_secs: 30 * 86400,
                password_min_length: 8,
                argon2_m_kb: 19456,
                argon2_t_cost: 2,
                argon2_p_cost: 1,
            },
            db: Arc::new(TestDb),
            identity: Identity::default(),
            dpop_mode: Mutex::new(DpopMode::Off),
            dpop_replay: Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    async fn find_user(&self, login: &str) -> Result<Doc, AppError> {
        if let Some(d) = self.db.get(self.users(), login).await.map_err(internal)? {
            return Ok(d);
        }
        let mut q = QueryOptions::default();
        q.filters.push(Filter {
            field: "email".into(),
            op: FilterOp::Eq,
            value: serde_json::Value::String(login.into()),
        });
        q.limit = Some(2);
        let rows = self.db.list(self.users(), &q).await.map_err(internal)?;
        // Exactly 1 hit; 0/2+ = disguised as wrong credentials (anti-enumeration).
        if rows.len() == 1 {
            Ok(rows.into_iter().next().unwrap())
        } else {
            Err(AppError::PermissionDenied)
        }
    }

    async fn mint(
        &self,
        uid: &str,
        ctx_uid: &str,
        email: Option<String>,
        cnf: Option<String>,
        attrs: HashMap<String, serde_json::Value>,
    ) -> Result<(SessionTokens, String), AppError> {
        let now = now_secs();
        let access_jwt = self.mint_access(uid, email, cnf, attrs)?;
        let refresh_opaque = rand_hex(32);
        let session_id = rand_hex(16);
        let session = Doc {
            id: session_id.clone(),
            data: [
                ("uid".to_string(), serde_json::Value::String(uid.into())),
                ("ctx_uid".to_string(), serde_json::Value::String(ctx_uid.into())),
                ("refresh_hash".to_string(), serde_json::Value::String(sha_hex(&refresh_opaque))),
                ("created_at".to_string(), serde_json::Value::from(now)),
                ("expires_at".to_string(), serde_json::Value::from(now + self.cfg.refresh_ttl_secs)),
            ]
            .into_iter()
            .collect(),
        };
        self.db.insert(SESSIONS_COLLECTION, session).await.map_err(internal)?;
        Ok((SessionTokens { access_jwt, refresh_opaque }, session_id))
    }

    /// Minting attrs (#170): allowlisted doc attrs plus the string claim
    /// `email_verified="true"` when the doc carries `email_verified_at`
    /// (string so claim: rules match it uniformly; absent when unverified).
    fn mint_attrs(identity: &Identity, doc: &Doc) -> HashMap<String, serde_json::Value> {
        let mut m = Self::attrs_of(identity, doc);
        if doc.data.contains_key("email_verified_at") {
            m.insert("email_verified".to_string(), serde_json::Value::String("true".into()));
        }
        m
    }

    fn ctx_of(&self, uid: &str, doc: &Doc) -> AuthContext {
        let mut extra = Self::mint_attrs(&self.identity, doc);
        match doc.data.get("email").and_then(|v| v.as_str()) {
            Some(e) => {
                extra.insert("email".to_string(), serde_json::Value::String(e.into()));
            }
            None => {}
        }
        AuthContext { uid: uid.into(), extra }
    }

    /// Allowlisted user-doc fields copied into token claims at issuance
    /// (one read at login, zero per request). JWT stays small; sensitive
    /// fields are never included unless listed in `[identity].attrs`.
    fn attrs_of(identity: &Identity, doc: &Doc) -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        for f in &identity.attrs {
            if let Some(v) = doc.data.get(f) {
                m.insert(f.clone(), v.clone());
            }
        }
        m
    }

    /// Self-service registration: `password_hash` from the body is ALWAYS
    /// discarded (never store plaintext). Claim-bound fields (`[identity].attrs`)
    /// are ALSO stripped: profile is caller-controlled, attrs become JWT
    /// claims at login, so accepting them here = self-mint (e.g. `role=service`).
    /// Privileged fields are set later via the update path, never at signup.
    pub async fn register(
        &self,
        id: Option<String>,
        email: Option<String>,
        password: &str,
        profile: HashMap<String, serde_json::Value>,
    ) -> Result<Doc, AppError> {
        let id = id.or(email.clone()).filter(|s| !s.is_empty()).ok_or_else(|| AppError::BadRequest("id/email required".into()))?;
        // Namespace separator is reserved for provider-qualified uids
        // (`github:7`): accepting it at self-registration lets an attacker
        // squat an external identity (and any admin_uids entry for it)
        // before the victim's first external login.
        if id.contains(':') || id.chars().any(|c| c.is_whitespace() || c.is_control()) || !hakobackend_core::valid_doc_id(&id) {
            return Err(AppError::BadRequest("id contains illegal characters".into()));
        }
        if password.len() < self.cfg.password_min_length {
            return Err(AppError::BadRequest(
                format!("password must be at least {} characters", self.cfg.password_min_length).into(),
            ));
        }
        if self.db.get(self.users(), &id).await.map_err(internal)?.is_some() {
            return Err(AppError::AlreadyExists);
        }
        // Email must be unique: login accepts id-or-email and errors on
        // ambiguity, so a second account on the same email would lock the
        // victim out of email login. Fail-closed at registration.
        if let Some(e) = email.clone().filter(|s| !s.is_empty()) {
            let mut q = hakobackend_core::QueryOptions::default();
            q.filters.push(hakobackend_core::Filter {
                field: "email".into(),
                op: hakobackend_core::FilterOp::Eq,
                value: serde_json::Value::String(e),
            });
            let clash = self
                .db
                .list(self.users(), &q)
                .await
                .map_err(internal)?
                .into_iter()
                .any(|d| d.id != id);
            if clash {
                return Err(AppError::AlreadyExists);
            }
        }
        let hash = hash_password(password.to_string(), &self.cfg).await?;
        let mut data = profile;
        data.remove(PASSWORD_FIELD);
        // ponytail: one loop, not a per-field policy — claim fields are
        // server-minted, never self-assigned at signup.
        for f in &self.identity.attrs {
            data.remove(f);
        }
        data.insert(PASSWORD_FIELD.into(), serde_json::Value::String(hash));
        if let Some(e) = email {
            data.insert("email".into(), serde_json::Value::String(e));
        }
        self.db.insert(self.users(), Doc { id, data }).await.map_err(internal)
    }

    /// Privileged attribute update (#249): set/clear allowlisted
    /// `[identity].attrs` fields on an existing local user doc (the
    /// admin-promotion path; registration stays claimless). `None`
    /// clears the field so the next issuance mints no claim for it.
    /// Only allowlisted fields are writable — `password_hash` is
    /// rejected even if a deployment mislists it (a hash must never
    /// ride a token). Other doc fields (hash, email, profile) are
    /// preserved untouched. Errors: BadRequest (empty update,
    /// non-writable field), NotFound (no such user).
    pub async fn admin_set_attrs(
        &self,
        raw_id: &str,
        updates: &[(String, Option<String>)],
    ) -> Result<Doc, AppError> {
        if updates.is_empty() {
            return Err(AppError::BadRequest("no attrs to update".into()));
        }
        for (field, _) in updates {
            if field == PASSWORD_FIELD || !self.identity.attrs.contains(field) {
                return Err(AppError::BadRequest(format!(
                    "field is not an updatable identity attr: {field}"
                )));
            }
        }
        let mut doc = self
            .db
            .get(self.users(), raw_id)
            .await
            .map_err(internal)?
            .ok_or(AppError::NotFound)?;
        for (field, value) in updates {
            match value {
                Some(v) => {
                    doc.data.insert(field.clone(), serde_json::Value::String(v.clone()));
                }
                None => {
                    doc.data.remove(field);
                }
            }
        }
        self.db.set(self.users(), raw_id, doc.clone(), false).await.map_err(internal)?;
        Ok(doc)
    }

    pub async fn login(
        &self,
        login: &str,
        password: &str,
        dpop: Option<DpopRequest<'_>>,
    ) -> Result<(AuthContext, SessionTokens), AppError> {
        let doc = self.find_user(login).await?;
        let stored = doc.data.get(PASSWORD_FIELD).and_then(|v| v.as_str()).ok_or(AppError::PermissionDenied)?.to_string();
        if !verify_password(password.to_string(), stored, &self.cfg).await {
            return Err(AppError::PermissionDenied);
        }
        let email = doc.data.get("email").and_then(|v| v.as_str()).map(str::to_string);
        let ctx_uid = format!("{NAME}:{}", doc.id);
        let (tokens, _) = self.mint(&doc.id, &ctx_uid, email, self.bind_dpop(dpop)?, Self::mint_attrs(&self.identity, &doc)).await?;
        Ok((self.ctx_of(&ctx_uid, &doc), tokens))
    }

    /// Refresh rotation with a classified deny. An old token showing up
    /// again = reuse → revoke ALL user sessions. Reuse vs expiry/foreign
    /// need different operator responses, hence the outcome enum (the
    /// verdict stays allow/deny; this only labels WHICH deny for audit).
    pub async fn refresh_classified(
        &self,
        presented: &str,
        dpop: Option<DpopRequest<'_>>,
    ) -> Result<(AuthContext, SessionTokens), RefreshDeny> {
        let h = sha_hex(presented);
        if let Ok(Some(sess)) = self.session_by("refresh_hash", &h).await {
            if expired(&sess, now_secs()) {
                let _ = self.db.delete(SESSIONS_COLLECTION, &sess.id).await;
                return Err(RefreshDeny::Gone);
            }
            let uid = match sess.data.get("uid").and_then(|v| v.as_str()) {
                Some(u) => u.to_string(),
                None => return Err(RefreshDeny::Gone),
            };
            // Rotation: keep the old hash as a reuse trap.
            let new_refresh = rand_hex(32);
            let mut data = sess.data.clone();
            data.insert("prev_hash".into(), serde_json::Value::String(h));
            data.insert("refresh_hash".into(), serde_json::Value::String(sha_hex(&new_refresh)));
            if self
                .db
                .set(SESSIONS_COLLECTION, &sess.id, Doc { id: sess.id.clone(), data }, true)
                .await
                .is_err()
            {
                return Err(RefreshDeny::Gone);
            }
            let doc = match self.db.get(self.users(), &uid).await {
                Ok(Some(d)) => d,
                _ => return Err(RefreshDeny::Gone),
            };
            let email = doc.data.get("email").and_then(|v| v.as_str()).map(str::to_string);
            let cnf = match self.bind_dpop(dpop) {
                Ok(c) => c,
                Err(_) => return Err(RefreshDeny::Gone),
            };
            let access = match self.mint_access(&uid, email, cnf, Self::mint_attrs(&self.identity, &doc)) {
                Ok(a) => a,
                Err(_) => return Err(RefreshDeny::Gone),
            };
            let ctx_uid = sess.data.get("ctx_uid").and_then(|v| v.as_str()).unwrap_or(&uid).to_string();
            return Ok((self.ctx_of(&ctx_uid, &doc), SessionTokens { access_jwt: access, refresh_opaque: new_refresh }));
        }
        if let Ok(Some(sess)) = self.session_by("prev_hash", &h).await {
            let uid = sess.data.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let _ = self.revoke_user(&uid).await;
            return Err(RefreshDeny::ReuseRevoked);
        }
        Err(RefreshDeny::Gone)
    }

    /// Refresh rotation (unclassified shorthand; audit uses classified).
    /// An old token showing up again = reuse → revoke ALL user sessions.
    pub async fn refresh(
        &self,
        presented: &str,
        dpop: Option<DpopRequest<'_>>,
    ) -> Result<(AuthContext, SessionTokens), AppError> {
        self.refresh_classified(presented, dpop)
            .await
            .map_err(|_| AppError::PermissionDenied)
    }

    pub async fn logout(&self, presented: &str) -> Result<(), AppError> {
        if let Some(sess) = self.session_by("refresh_hash", &sha_hex(presented)).await? {
            self.db.delete(SESSIONS_COLLECTION, &sess.id).await.map_err(internal)?;
        }
        Ok(())
    }

    // --- Action tokens (#170): password reset + email verification.
    // The consumer owns email addresses + delivery (this server sends no
    // mail): issuance returns the raw token only to authorized callers
    // (self/admin/service) or the configured delivery webhook; confirm
    // endpoints are public, single-use, and burn on any attempt.

    /// Issue a single-use action token for a user doc id (bare, unprefixed).
    /// Returns (raw token, expiry epoch secs). Unknown purpose = 400.
    pub async fn issue_action_token(&self, uid: &str, purpose: &str) -> Result<(String, i64), AppError> {
        let ttl = match purpose {
            PURPOSE_RESET => RESET_TOKEN_TTL_SECS,
            PURPOSE_VERIFY => VERIFY_TOKEN_TTL_SECS,
            other => return Err(AppError::BadRequest(format!("unknown token purpose `{other}`"))),
        };
        let doc = self
            .db
            .get(self.users(), uid)
            .await
            .map_err(internal)?
            .ok_or(AppError::NotFound)?;
        // Single active token per (uid, purpose) (#170 wave-3 M3): burn
        // siblings at issuance so accumulation stays bounded and only the
        // newest delivered token is live.
        self.purge_sibling_tokens(uid, purpose).await;
        let raw = rand_hex(32);
        let now = now_secs();
        let exp: i64 = (now + ttl as u64) as i64;
        let email = doc.data.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let tok = Doc {
            id: sha_hex(&raw),
            data: [
                ("uid".to_string(), serde_json::Value::String(uid.to_string())),
                ("purpose".to_string(), serde_json::Value::String(purpose.to_string())),
                ("email".to_string(), serde_json::Value::String(email)),
                ("created_at".to_string(), serde_json::Value::from(now)),
                ("exp".to_string(), serde_json::Value::from(exp)),
            ]
            .into_iter()
            .collect(),
        };
        self.db.insert(ACTION_TOKENS_COLLECTION, tok).await.map_err(internal)?;
        Ok((raw, exp))
    }

    /// Webhook-delivery cooldown (#170 wave-3 M3): true (and records the
    /// attempt) only if no delivery for this (uid, purpose) went out in
    /// the last 60s — bounds anonymous-triggered webhook/mail flooding.
    pub fn try_reserve_webhook(&self, uid: &str, purpose: &str) -> bool {
        let key = format!("{uid}:{purpose}");
        let mut m = self.webhook_last.lock().unwrap();
        let now = std::time::Instant::now();
        if let Some(last) = m.get(&key) {
            if now.duration_since(*last) < std::time::Duration::from_secs(60) {
                return false;
            }
        }
        m.insert(key, now);
        true
    }

    /// Resolve a user by login identifier for reset requests: `None` on
    /// zero/ambiguous hits (anti-enumeration), internal errors propagate.
    pub async fn user_for_reset(&self, login: &str) -> Result<Option<Doc>, AppError> {
        match self.find_user(login).await {
            Ok(d) => Ok(Some(d)),
            Err(AppError::PermissionDenied) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Burn-and-check a presented token (#170 wave-3 H1): the claim runs
    /// as ONE serializable transaction (Delete records the doc in the
    /// read-set), so two concurrent presentations cannot both win on
    /// drivers whose plain delete is get-then-delete. A conflicted loser's
    /// commit fails and maps to the same uniform PermissionDenied. The
    /// delete happens on ANY presentation (purpose confusion included);
    /// purpose + expiry are then verified on the claimed doc.
    async fn consume_action_token(&self, raw: &str, purpose: &str) -> Result<Doc, AppError> {
        let id = sha_hex(raw);
        let ops = vec![hakobackend_core::TxOp {
            collection: ACTION_TOKENS_COLLECTION.to_string(),
            id: id.clone(),
            kind: hakobackend_core::TxOpKind::Delete,
            doc: None,
        }];
        let mut out = match self.db.run_transaction(ops).await {
            Ok(o) => o,
            Err(hakobackend_core::AppError::Conflict(_)) => return Err(AppError::PermissionDenied),
            Err(e) => return Err(e),
        };
        let prev = out.pop().and_then(|o| o.doc).ok_or(AppError::PermissionDenied)?;
        if prev.data.get("purpose").and_then(|v| v.as_str()) != Some(purpose) {
            return Err(AppError::PermissionDenied);
        }
        let exp = prev.data.get("exp").and_then(|v| v.as_i64()).unwrap_or(0);
        if exp <= now_secs() as i64 {
            return Err(AppError::PermissionDenied);
        }
        Ok(prev)
    }

    async fn purge_sibling_tokens(&self, uid: &str, purpose: &str) {
        let mut q = QueryOptions::default();
        q.filters.push(Filter {
            field: "uid".into(),
            op: FilterOp::Eq,
            value: serde_json::Value::String(uid.to_string()),
        });
        q.filters.push(Filter {
            field: "purpose".into(),
            op: FilterOp::Eq,
            value: serde_json::Value::String(purpose.to_string()),
        });
        if let Ok(rows) = self.db.list(ACTION_TOKENS_COLLECTION, &q).await {
            for r in rows {
                let _ = self.db.delete(ACTION_TOKENS_COLLECTION, &r.id).await;
            }
        }
    }

    async fn load_user_doc(&self, uid: &str) -> Result<Doc, AppError> {
        self.db
            .get(self.users(), uid)
            .await
            .map_err(internal)?
            .ok_or(AppError::PermissionDenied)
    }

    /// Confirm email verification (#170): stamps `email_verified_at` on
    /// the user doc (the `email_verified="true"` claim mints from it at
    /// next login/refresh) and burns sibling verify tokens.
    pub async fn confirm_email_verification(&self, raw: &str) -> Result<String, AppError> {
        let tok = self.consume_action_token(raw, PURPOSE_VERIFY).await?;
        let uid = tok.data.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let doc = self.load_user_doc(&uid).await?;
        // The verified address must be the token's snapshot (#170 wave-3
        // M2): if the doc email changed since issuance, the stamp must
        // not silently transfer to the new address.
        let snapshot = tok.data.get("email").and_then(|v| v.as_str()).unwrap_or("");
        let current = doc.data.get("email").and_then(|v| v.as_str()).unwrap_or("");
        if snapshot.is_empty() || snapshot != current {
            return Err(AppError::PermissionDenied);
        }
        let patch = Doc {
            id: uid.clone(),
            data: [("email_verified_at".to_string(), serde_json::Value::from(now_secs()))].into_iter().collect(),
        };
        self.db.set(self.users(), &uid, patch, true).await.map_err(internal)?;
        self.purge_sibling_tokens(&uid, PURPOSE_VERIFY).await;
        Ok(uid)
    }

    /// Confirm a password reset (#170): length is checked BEFORE the
    /// token burns (a typo must not consume the token); on success the
    /// hash rotates, every session is revoked, and sibling reset tokens
    /// are burned.
    pub async fn confirm_password_reset(&self, raw: &str, new_password: &str) -> Result<String, AppError> {
        if new_password.len() < self.cfg.password_min_length {
            return Err(AppError::BadRequest(
                format!("password must be at least {} characters", self.cfg.password_min_length).into(),
            ));
        }
        let tok = self.consume_action_token(raw, PURPOSE_RESET).await?;
        let uid = tok.data.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let _doc = self.load_user_doc(&uid).await?;
        let hash = hash_password(new_password.to_string(), &self.cfg).await?;
        // Single-field merge (#170 wave-3 L5): no whole-doc replace window.
        let patch = Doc {
            id: uid.clone(),
            data: [(PASSWORD_FIELD.to_string(), serde_json::Value::String(hash))].into_iter().collect(),
        };
        self.db.set(self.users(), &uid, patch, true).await.map_err(internal)?;
        self.revoke_user(&uid).await?;
        self.purge_sibling_tokens(&uid, PURPOSE_RESET).await;
        Ok(uid)
    }

    /// Login via an external provider (OAuth result): find-or-create the user document
    /// with a namespaced id (`github:7`), then issue a local session (BFF).
    /// No auto-merge by email (prevents takeover via unverified email).
    pub async fn login_external(
        &self,
        provider_uid: &str,
        email: Option<String>,
        profile: HashMap<String, serde_json::Value>,
    ) -> Result<(AuthContext, SessionTokens), AppError> {
        let doc = match self.db.get(self.users(), provider_uid).await.map_err(internal)? {
            Some(d) => d,
            None => {
                let mut data = profile;
                data.remove(PASSWORD_FIELD);
                if let Some(e) = email.clone() {
                    data.insert("email".into(), serde_json::Value::String(e));
                }
                self.db
                    .insert(self.users(), Doc { id: provider_uid.into(), data })
                    .await
                    .map_err(internal)?
            }
        };
        let email = email.or_else(|| doc.data.get("email").and_then(|v| v.as_str()).map(str::to_string));
        let (tokens, _) = self.mint(&doc.id, &doc.id, email, None, Self::mint_attrs(&self.identity, &doc)).await?;
        Ok((self.ctx_of(&doc.id, &doc), tokens))
    }

    async fn session_by(&self, field: &str, hash: &str) -> Result<Option<Doc>, AppError> {
        let mut q = QueryOptions::default();
        q.filters.push(Filter {
            field: field.into(),
            op: FilterOp::Eq,
            value: serde_json::Value::String(hash.into()),
        });
        q.limit = Some(1);
        Ok(self.db.list(SESSIONS_COLLECTION, &q).await.map_err(internal)?.into_iter().next())
    }

    async fn revoke_user(&self, uid: &str) -> Result<(), AppError> {
        let mut q = QueryOptions::default();
        q.filters.push(Filter {
            field: "uid".into(),
            op: FilterOp::Eq,
            value: serde_json::Value::String(uid.into()),
        });
        for s in self.db.list(SESSIONS_COLLECTION, &q).await.map_err(internal)? {
            self.db.delete(SESSIONS_COLLECTION, &s.id).await.map_err(internal)?;
        }
        Ok(())
    }

    fn mint_access(
        &self,
        uid: &str,
        email: Option<String>,
        cnf: Option<String>,
        attrs: HashMap<String, serde_json::Value>,
    ) -> Result<String, AppError> {
        let now = now_secs();
        let access = AccessClaims {
            sub: uid.into(),
            email,
            iss: ISSUER.into(),            aud: AUDIENCE.into(),
            exp: now + self.cfg.access_ttl_secs,
            iat: now,
            cnf: cnf.map(|jkt| Cnf { jkt }),
            attrs: if attrs.is_empty() { None } else { Some(attrs) },
        };
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &access,
            &jsonwebtoken::EncodingKey::from_secret(&self.cfg.jwt_secret),
        )
        .map_err(internal)
    }

    /// Decode an access token with full verification (#40): current
    /// secret first, previous secret (rotation window) as fallback.
    fn decode_access(&self, token: &str) -> Result<jsonwebtoken::TokenData<AccessClaims>, AppError> {
        let try_decode = |secret: &[u8]| {
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
            validation.set_audience(&[AUDIENCE]);
            validation.set_issuer(&[ISSUER]);
            jsonwebtoken::decode(token, &jsonwebtoken::DecodingKey::from_secret(secret), &validation)
        };
        match try_decode(&self.cfg.jwt_secret) {
            Ok(d) => Ok(d),
            Err(_) => match &self.cfg.jwt_secret_previous {
                Some(prev) => try_decode(prev).map_err(|_| AppError::PermissionDenied),
                None => Err(AppError::PermissionDenied),
            },
        }
    }

    /// cnf.jkt of this token (None = plain bearer). Decode ONCE with full verification.
    pub fn bound_jkt(&self, access_token: &str) -> Result<Option<String>, AppError> {
        let data = self.decode_access(access_token)?;
        Ok(data.claims.cnf.map(|c| c.jkt))
    }

    /// Enforce the DPoP proof for one resource request. Off mode = pass through directly.
    pub fn check_dpop(
        &self,
        proof: &str,
        method: &str,
        uri: &str,
        access_token: &str,
        expected_jkt: Option<&str>,
    ) -> Result<(), AppError> {
        if self.dpop_mode() == DpopMode::Off {
            return Ok(());
        }
        let v = dpop::verify_proof(proof, method, uri, Some(access_token))
            .map_err(|_| AppError::PermissionDenied)?;
        if let Some(exp) = expected_jkt {
            if !timing_safe_eq(&v.jkt, exp) {
                return Err(AppError::PermissionDenied);
            }
        }
        self.dpop_replay.lock().unwrap().check(&v.jti).map_err(|_| AppError::PermissionDenied)
    }

    /// Validate the proof at issuance (login/refresh) → jkt to bind into cnf.
    fn bind_dpop(&self, dpop: Option<DpopRequest<'_>>) -> Result<Option<String>, AppError> {
        match dpop {
            None => Ok(None),
            Some(d) => {
                let v = dpop::verify_proof(d.proof, d.method, d.uri, None)
                    .map_err(|_| AppError::PermissionDenied)?;
                self.dpop_replay.lock().unwrap().check(&v.jti).map_err(|_| AppError::PermissionDenied)?;
                Ok(Some(v.jkt))
            }
        }
    }
}

/// Test-only empty database (all ops no-op/empty). Enough for
/// constructors and pure helpers; real behavior lives in the FakeDb
/// tests below.
#[cfg(any(test, feature = "test-utils"))]
pub struct TestDb;

#[cfg(any(test, feature = "test-utils"))]
#[async_trait::async_trait]
impl Database for TestDb {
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
    async fn subscribe(&self, _c: &str) -> Result<tokio::sync::broadcast::Receiver<hakobackend_core::Change>, AppError> {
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

/// Refresh outcome for audit labeling (the verdict is always allow/deny;
/// this only tells the gateway WHICH deny happened). Reuse (attack) vs
/// expiry/foreign (routine) need different operator responses.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshDeny {
    ReuseRevoked,
    Gone,
}

#[derive(Debug, Serialize, Deserialize)]
struct Cnf {
    jkt: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AccessClaims {
    sub: String,
    email: Option<String>,
    iss: String,
    aud: String,
    exp: u64,
    iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cnf: Option<Cnf>,
    /// Allowlisted user-doc attrs (see `Identity.attrs`), surfaced to
    /// `Claims.extra` on verify for `claim:` rules. Absent = global.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attrs: Option<HashMap<String, serde_json::Value>>,
}

#[async_trait::async_trait]
impl AuthProvider for LocalAuth {
    fn name(&self) -> &'static str {
        NAME
    }

    async fn verify(&self, token: &str) -> Result<Claims, AppError> {
        let data = self.decode_access(token)?;
        Ok(Claims {
            provider: NAME,
            uid: data.claims.sub,
            email: data.claims.email,
            extra: data.claims.attrs.unwrap_or_default(),
        })
    }
}

#[async_trait::async_trait]
impl SessionIssuer for LocalAuth {
    async fn login(&self, user: &str, secret: &str) -> Result<AuthContext, AppError> {
        Ok(self.login(user, secret, None).await?.0)
    }

    async fn refresh(&self, refresh_token: &str) -> Result<AuthContext, AppError> {
        Ok(self.refresh(refresh_token, None).await?.0)
    }

    async fn logout(&self, ctx: &AuthContext) -> Result<(), AppError> {
        // Logout needs the refresh token (held by the HTTP layer); ctx alone is not enough.
        // revoke_user is used internally when reuse is detected.
        let _ = ctx;
        Err(AppError::BadRequest("logout via POST /api/auth/logout".into()))
    }
}

fn internal(_: impl std::fmt::Display) -> AppError {
    // ponytail: hide internal DB/crypto details — always a generic 500.
    AppError::Internal("auth store error".into())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn expired(sess: &Doc, now: u64) -> bool {
    sess.data.get("expires_at").and_then(|v| v.as_u64()).is_some_and(|e| e <= now)
}

fn sha_hex(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

fn rand_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Argon2id instance from config (fail-closed at startup on bad tuning —
/// `Params::new` rejects out-of-range combos; the env gate above already
/// bounds the sane range).
fn argon2_hasher(cfg: &LocalConfig) -> Result<Argon2<'static>, AppError> {
    use argon2::{Algorithm, Params, Version};
    // 0.5 Params take m/t/p plus an optional output len (None would
    // mean library default; pass 32 explicitly = the historical shape).
    let params = Params::new(
        cfg.argon2_m_kb,
        cfg.argon2_t_cost,
        cfg.argon2_p_cost,
        Some(32),
    )
    .map_err(|_| AppError::Internal("argon2 params rejected".into()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

async fn hash_password(password: String, cfg: &LocalConfig) -> Result<String, AppError> {
    // Argon2id is deliberately CPU/RAM-heavy: cap concurrent hashes
    // process-wide so a login flood can't saturate the pool (the per-IP
    // rate limit is the first line; this is the second).
    static HASH_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    let sem = HASH_SEM.get_or_init(|| tokio::sync::Semaphore::new(4));
    let _permit = sem.acquire().await.map_err(|_| AppError::Internal("hash failed".into()))?;
    let hasher = argon2_hasher(cfg)?;
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        hasher
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|_| AppError::Internal("hash failed".into()))
    })
    .await
    .map_err(|_| AppError::Internal("hash failed".into()))?
}

async fn verify_password(password: String, hash: String, cfg: &LocalConfig) -> bool {
    // Same semaphore as hashing: verification burns identical CPU.
    static VERIFY_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    let sem = VERIFY_SEM.get_or_init(|| tokio::sync::Semaphore::new(8));
    let _permit = match sem.acquire().await {
        Ok(p) => p,
        Err(_) => return false,
    };
    let Ok(hasher) = argon2_hasher(cfg) else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|p| hasher.verify_password(password.as_bytes(), &p).is_ok())
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

/// Timing-safe string compare (jkts, hashes — never `==` on secrets).
fn timing_safe_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use hakobackend_core::{Capabilities, Change, Doc};

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Minimal fake DB for auth tests (CRUD + Eq filter + limit).
    struct FakeDb {
        store: std::sync::Mutex<HashMap<String, HashMap<String, Doc>>>,
    }

    impl FakeDb {
        fn new() -> Self {
            Self {
                store: std::sync::Mutex::new(HashMap::new()),
            }
        }
        fn filtered(&self, c: &str, q: &QueryOptions) -> Vec<Doc> {
            let g = self.store.lock().unwrap();
            let mut v: Vec<Doc> = g
                .get(c)
                .map(|t| {
                    t.values()
                        .filter(|d| {
                            q.filters.iter().all(|f| match f.op {
                                FilterOp::Eq => d.data.get(&f.field) == Some(&f.value),
                                _ => false,
                            })
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if let Some(n) = q.limit {
                v.truncate(n);
            }
            v
        }
    }

    #[async_trait::async_trait]
    impl Database for FakeDb {
        fn capabilities(&self) -> Capabilities {
            Capabilities { driver: "fake", supports_watch: false, supports_transactions: false, supports_composite: false, supports_fts: false, supports_drop_index: false, supports_unique: false, supports_named_index: false, supports_native_aggregation: false, supports_vector: false, supports_soft_delete: false }
        }
        async fn ensure_collection(&self, _p: &str) -> Result<(), AppError> {
            Ok(())
        }
        async fn list_collections(&self) -> Result<Vec<String>, AppError> {
            Ok(vec![])
        }
        async fn get(&self, c: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.store.lock().unwrap().get(c).and_then(|t| t.get(id)).cloned())
        }
        async fn list(&self, c: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
            Ok(self.filtered(c, q))
        }
        async fn insert(&self, c: &str, mut doc: Doc) -> Result<Doc, AppError> {
            if doc.id.is_empty() {
                doc.id = "gen".into();
            }
            self.set(c, &doc.id.clone(), doc, false).await
        }
        async fn set(&self, c: &str, id: &str, doc: Doc, merge: bool) -> Result<Doc, AppError> {
            let mut g = self.store.lock().unwrap();
            let t = g.entry(c.into()).or_default();
            let mut data = if merge { t.get(id).map(|o| o.data.clone()).unwrap_or_default() } else { HashMap::new() };
            data.extend(doc.data);
            let out = Doc { id: id.into(), data };
            t.insert(id.into(), out.clone());
            Ok(out)
        }
        async fn delete(&self, c: &str, id: &str) -> Result<Option<Doc>, AppError> {
            Ok(self.store.lock().unwrap().get_mut(c).and_then(|t| t.remove(id)))
        }
        async fn count(&self, c: &str, q: &QueryOptions) -> Result<u64, AppError> {
            Ok(self.filtered(c, q).len() as u64)
        }
        async fn subscribe(&self, _c: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
            Ok(tokio::sync::broadcast::channel(1).0.subscribe())
        }
        async fn create_index(&self, _c: &str, _s: &hakobackend_core::IndexSpec) -> Result<hakobackend_core::IndexInfo, AppError> {
            Err(AppError::BadRequest("fake without index".into()))
        }
        async fn list_indexes(&self, _c: &str) -> Result<Vec<hakobackend_core::IndexInfo>, AppError> {
            Ok(vec![])
        }
        async fn drop_index(&self, _c: &str, _n: &str) -> Result<(), AppError> {
            Err(AppError::BadRequest("fake without index".into()))
        }
    }

    fn local(db: Arc<dyn Database>) -> Arc<LocalAuth> {
        // Process-global env — hold the lock + no await inside (same pattern as other verifiers).
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        let cfg = LocalConfig::from_env().unwrap();
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        Arc::new(LocalAuth {
            cfg,
            db,
            identity: Identity::default(),
            dpop_mode: std::sync::Mutex::new(DpopMode::Off),
            dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    #[tokio::test]
    async fn register_strips_claim_fields() {
        // attrs-bound fields are server-minted: signup cannot self-assign them.
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        let cfg = LocalConfig::from_env().unwrap();
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        drop(_g);
        let a = Arc::new(LocalAuth {
            cfg,
            db,
            identity: Identity { attrs: vec!["role".into(), "status".into()], ..Default::default() },
            dpop_mode: std::sync::Mutex::new(DpopMode::Off),
            dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        let mut profile = HashMap::new();
        profile.insert("nick".into(), serde_json::Value::String("svc".into()));
        profile.insert("role".into(), serde_json::Value::String("service".into()));
        let doc = a.register(Some("svc".into()), None, "rahasia123", profile).await.unwrap();
        assert_eq!(doc.data.get("nick").unwrap(), "svc");
        assert!(doc.data.get("role").is_none(), "self-minted claim field stored");
        let (ctx, _) = a.login("svc", "rahasia123", None).await.unwrap();
        assert!(ctx.extra.get("role").is_none(), "self-minted claim reachable");
    }

    #[tokio::test]
    async fn register_rejects_namespaced_ids() {
        // Provider-qualified ids must not be squattable via local
        // self-registration (github:7-style identity takeover).
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        for bad in ["github:421337", "firebase:abc", "oidc:xyz", "a/b", "has space"] {
            assert!(
                a.register(Some(bad.into()), None, "rahasia123", HashMap::new()).await.is_err(),
                "{bad} must be rejected"
            );
        }
        a.register(Some("budi".into()), None, "rahasia123", HashMap::new()).await.unwrap();
    }

    #[tokio::test]
    async fn register_login_verify() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        // Profile passes through as plain data (no role concept remains).
        let mut profile = HashMap::new();
        profile.insert("nick".into(), serde_json::Value::String("budi".into()));
        let doc = a.register(Some("budi".into()), Some("b@x.id".into()), "rahasia123", profile).await.unwrap();
        assert_eq!(doc.data.get("nick").unwrap(), "budi");
        assert!(doc.data.get(PASSWORD_FIELD).unwrap().as_str().unwrap().starts_with("$argon2"));
        // Duplicates rejected; short passwords rejected.
        assert!(a.register(Some("budi".into()), None, "rahasia123", HashMap::new()).await.is_err());
        assert!(a.register(Some("x".into()), None, "pendek", HashMap::new()).await.is_err());

        let (ctx, tokens) = a.login("budi", "rahasia123", None).await.unwrap();
        assert_eq!(ctx.uid, "local:budi");
        // Email login also works; wrong passwords are disguised.
        assert!(a.login("b@x.id", "rahasia123", None).await.is_ok());
        assert!(a.login("budi", "salah", None).await.is_err());
        assert!(a.login("tak-ada", "rahasia123", None).await.is_err());
        // Access JWT verified by its own provider.
        let claims = a.verify(&tokens.access_jwt).await.unwrap();
        assert_eq!(claims.uid, "budi");
    }

    #[tokio::test]
    async fn refresh_rotation_and_reuse_revoked() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        a.register(Some("siti".into()), None, "rahasia123", HashMap::new()).await.unwrap();
        let (_, t1) = a.login("siti", "rahasia123", None).await.unwrap();

        // Rotation: the new refresh is valid, the old one becomes a trap.
        let (_, t2) = a.refresh(&t1.refresh_opaque, None).await.unwrap();
        assert_ne!(t1.refresh_opaque, t2.refresh_opaque);
        assert!(a.verify(&t2.access_jwt).await.is_ok());

        // Reusing the old token = reuse → all sessions revoked + rejected.
        assert!(a.refresh(&t1.refresh_opaque, None).await.is_err());
        // The rotated token dies too (sessions already revoked).
        assert!(a.refresh(&t2.refresh_opaque, None).await.is_err());
    }

    #[tokio::test]
    async fn logout_revokes_session() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        a.register(Some("agus".into()), None, "rahasia123", HashMap::new()).await.unwrap();
        let (_, t) = a.login("agus", "rahasia123", None).await.unwrap();
        a.logout(&t.refresh_opaque).await.unwrap();
        assert!(a.refresh(&t.refresh_opaque, None).await.is_err());
    }

    #[tokio::test]
    async fn oauth_provision_idempotent() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        let mut profile = HashMap::new();
        profile.insert("login".into(), serde_json::Value::String("octocat".into()));
        let (ctx1, _) = a.login_external("github:7", None, profile).await.unwrap();
        // Namespaced uid.
        assert_eq!(ctx1.uid, "github:7");
        // Second login: the document is reused (not duplicated/overwritten).
        let (ctx2, _) = a.login_external("github:7", None, HashMap::new()).await.unwrap();
        assert_eq!(ctx2.uid, "github:7");
    }

    #[tokio::test]
    async fn attrs_minted_and_verified() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = {
            let _g = ENV_LOCK.lock().unwrap();
            std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
            let cfg = LocalConfig::from_env().unwrap();
            std::env::remove_var("UB_LOCAL_JWT_SECRET");
            Arc::new(LocalAuth {
                cfg,
                db,
                identity: Identity {
                    users_collection: "users".into(),
                    attrs: vec!["role".into(), "unit".into()],
                },
                dpop_mode: std::sync::Mutex::new(DpopMode::Off),
                dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
            })
        };
        let mut profile = HashMap::new();
        profile.insert("role".into(), serde_json::Value::String("staf".into()));
        profile.insert("secret".into(), serde_json::Value::String("x".into()));
        a.register(Some("siti".into()), None, "rahasia123", profile).await.unwrap();
        // Signup cannot self-assign claim fields (stripped); a privileged
        // update sets them afterwards — login then mints from the stored doc.
        let mut data = a.db.get("users", "siti").await.unwrap().unwrap().data;
        data.insert("role".into(), serde_json::Value::String("staf".into()));
        a.db.set("users", "siti", hakobackend_core::Doc { id: "siti".into(), data }, true).await.unwrap();
        let (ctx, tokens) = a.login("siti", "rahasia123", None).await.unwrap();
        // Direct ctx (login path) carries allowlisted attrs only.
        assert_eq!(ctx.extra.get("role").and_then(|v| v.as_str()), Some("staf"));
        assert!(ctx.extra.get("secret").is_none());
        assert!(ctx.extra.get("unit").is_none());
        // Verified token (per-request path) carries the same.
        let claims = a.verify(&tokens.access_jwt).await.unwrap();
        assert_eq!(claims.extra.get("role").and_then(|v| v.as_str()), Some("staf"));
        assert!(claims.extra.get("secret").is_none());
    }

    /// Privileged attr update (#249): allowlist-only writes, clear
    /// semantics, password_hash hard-rejected even when mislisted.
    #[tokio::test]
    async fn admin_set_attrs_allowlist_clear_and_guards() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = {
            let _g = ENV_LOCK.lock().unwrap();
            std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
            let cfg = LocalConfig::from_env().unwrap();
            std::env::remove_var("UB_LOCAL_JWT_SECRET");
            Arc::new(LocalAuth {
                cfg,
                db,
                identity: Identity {
                    users_collection: "users".into(),
                    // password_hash deliberately mislisted: still unwritable.
                    attrs: vec!["role".into(), "unit".into(), "password_hash".into()],
                },
                dpop_mode: std::sync::Mutex::new(DpopMode::Off),
                dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
                webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
            })
        };
        a.register(Some("siti".into()), None, "rahasia123", HashMap::new()).await.unwrap();
        // Set: stored, other fields (hash) preserved, next login mints it.
        let doc = a
            .admin_set_attrs("siti", &[("role".into(), Some("admin".into()))])
            .await
            .unwrap();
        assert_eq!(doc.data.get("role").and_then(|v| v.as_str()), Some("admin"));
        assert!(doc.data.contains_key("password_hash"), "hash untouched");
        let (ctx, _) = a.login("siti", "rahasia123", None).await.unwrap();
        assert_eq!(ctx.extra.get("role").and_then(|v| v.as_str()), Some("admin"));
        // Clear: field gone from the doc, next login mints no claim.
        a.admin_set_attrs("siti", &[("role".into(), None)]).await.unwrap();
        let (ctx, _) = a.login("siti", "rahasia123", None).await.unwrap();
        assert!(ctx.extra.get("role").is_none());
        // Guards.
        assert!(matches!(
            a.admin_set_attrs("siti", &[("secret".into(), Some("x".into()))]).await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            a.admin_set_attrs("siti", &[("password_hash".into(), Some("x".into()))]).await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            a.admin_set_attrs("ghost", &[("role".into(), Some("admin".into()))]).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            a.admin_set_attrs("siti", &[]).await,
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn short_secret_rejected() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "pendek");
        assert!(LocalConfig::from_env().is_err());
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        assert!(LocalConfig::from_env().is_err());
    }

    /// Static test RSA key (same pair as in firebase/oidc).
    const TEST_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDrSl/9ysN280jm\naQgcJNcPJSvJHk+dW7BNOj2fPjYBIfbfjTfnXE7i1WeEBgL/5UfhoC2MP9UeqOe7\nDoJ3DRGgMNZVrJ8P/kUGKKCrwMk1P1S0zG3xhWmSfX9u0z/Gli1eGTX9RRN7fX/+\nutyhhbtZZq4kdzg0FXA46Xnk8k9RD6qkiv+WnyR7TmuSDdJIYHeZvSDgU2OieIVj\nSGhZ5WBvjTfNw9yG7KbsOh1CNs1jLQONHNhgnZs+EDaQK1nhF7Y9nYUCu4+TWdOn\npWgt+z16EwBu1jXbwoPvEesg2/5Mrk4Km3b+sHDmOs5feQmj6veOQ3FLfTweSHVX\nyQCj4EoxAgMBAAECggEAff9zDf5B0/YN6Mz/+cpEnCiknOutaK/L5l801ozC8LJW\neHowIKYO3Gu5Jjrt6kjGyG01VvBr2SJMDaCEfuoxsR3V+UUaXL8mCVlCSRdQ6EHE\nw5jhmz99PGQWFKvtcBPFsalAfyM5fpzDKQ65zYlGvWY+BOsO3t1IHkHw84hKrzX0\nfNZS4Ppxug2PylXP9cDsUUcjMmZpTAYeWKcOprMIRMutjnJmf0e+n1ldL+643fHV\nZHuQ0NX9k7Bmm4jcy2eonWStj00Hw5M99u9XdhSjLjO2PDBrwUmbDXeQYJJ9QjfX\naneV3krMJ1+BFXKfN+MsSQMaDEn4QAf6w5oV3j12bQKBgQD+hKdpHluCN9curPw4\n1401n8W8NkrQ6eQmSHYBtW4CcTMHDdtM/xPPFRmELRe3u4l5rVygVfD0PNMW169c\nn/RXqrw6qH7L1qax+WW3f6UZat/KF8soaI55Dn3u6cJdLgdXlCadtREGcX15z2Pm\nRfeWw2iJ64eqOX42zuUXm2Zd2wKBgQDsqRAuWJiybomg37A1Yqrf+xf9Iw1HwJ11\nLfeK0Uztljdzlo5qcqPkphYrlTLchQG8sx+dMQBF+dXEI4rF1haYvVbP78NChoQo\njt2c5w7FCuWncvRSxYpzU5QUyDXWoH5KlnjQhUAS2vPRGhitrI2gRIY4v9DjqFii\nV0gVAHyD4wKBgQCWDcNdeCZfOWjF/fqd0IdSLCY59pBZZuu5nlLkYwC+s9pvuD2o\nwWH+XuQyRxuKmShN8mV/qetrM0kIWJTsuOknnmNm+dv3dU/F8dGEQ98kgxv5W9nM\nswf8WwzoBC0xHmf5vECgDhZBhDuDyz+MjYeQ/Rfu6EuNkmPVEFmEd3v8rQKBgQDH\nxA28kVyTgWr7ONZsudSzLCibrLLRFm3TM/H4Y6QkCODV2QhuIkbmAqxELbS5ICzP\nNARDk9E/QByJa9cAGC8KzwgwjZqs1Q9JjQ7UGtYEzaX9KrPCCq1LnAkrYbTQbrks\nDMf+e/wR7nBQ2U5ri3QhDLafwIp7IOdwYWyfDcINMQKBgB8ZkBiNiMngr59o2Y7/\nTF2sD5CSZmWd0SGhJivzcxlWWUVtZGpXgO0h6cAyTIAQJCNxox5IMNCnbtnVmQzV\nZeS8kwffcMXV7LBYEHgYlJo5gtBzPadXkXtKAQqT9jxZGjAziI7iKjr4U2vIcblm\n8mM8f3Z5FfbC828Q4rYaROLf\n-----END PRIVATE KEY-----\n";
    const TEST_JWK: &str = "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"60pf_crDdvNI5mkIHCTXDyUryR5PnVuwTTo9nz42ASH2340351xO4tVnhAYC_-VH4aAtjD_VHqjnuw6Cdw0RoDDWVayfD_5FBiigq8DJNT9UtMxt8YVpkn1_btM_xpYtXhk1_UUTe31__rrcoYW7WWauJHc4NBVwOOl55PJPUQ-qpIr_lp8ke05rkg3SSGB3mb0g4FNjoniFY0hoWeVgb403zcPchuym7DodQjbNYy0DjRzYYJ2bPhA2kCtZ4Re2PZ2FAruPk1nTp6VoLfs9ehMAbtY128KD7xHrINv-TK5OCpt2_rBw5jrOX3kJo-r3jkNxS308Hkh1V8kAo-BKMQ\"}";

    /// Build a manual RS256 DPoP proof (header embeds jwk — beyond the reach of
    /// jsonwebtoken::encode, so sign the RSA directly).
    fn dpop_sign(jwk_json: &str, htm: &str, htu: &str, ath: Option<&str>, jti: &str) -> String {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        use rsa::pkcs1v15::SigningKey;
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::{SignatureEncoding, Signer};
        use sha2::Sha256;
        let now = super::now_secs();
        let header = format!("{{\"typ\":\"dpop+jwt\",\"alg\":\"RS256\",\"jwk\":{jwk_json}}}");
        let payload = serde_json::json!({
            "jti": jti, "htm": htm, "htu": htu, "iat": now,
            "ath": ath,
        })
        .to_string();
        // ath: None → null; proof issuance does not use ath — drop the key.
        let payload = if ath.is_none() {
            let mut v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            v.as_object_mut().unwrap().remove("ath");
            v.to_string()
        } else {
            payload
        };
        let input = format!("{}.{}", B64.encode(header.as_bytes()), B64.encode(payload.as_bytes()));
        let key = rsa::RsaPrivateKey::from_pkcs8_pem(TEST_PRIV_PEM).unwrap();
        let sig = SigningKey::<Sha256>::new(key).sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }

    #[tokio::test]
    async fn dpop_bind_and_enforce() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        a.set_dpop_mode(DpopMode::Require);
        a.register(Some("dpop".into()), None, "rahasia123", HashMap::new()).await.unwrap();

        // Login includes an issuance proof → bound access (cnf.jkt).
        let issue = dpop_sign(TEST_JWK, "POST", "http://t/api/auth/login", None, "jti-issue-1");
        let (_, t) = a
            .login("dpop", "rahasia123", Some(DpopRequest { proof: &issue, method: "POST", uri: "http://t/api/auth/login" }))
            .await
            .unwrap();
        let jkt = a.bound_jkt(&t.access_jwt).unwrap();
        assert!(jkt.is_some());

        // Valid access: fresh proof + matching ath + matching jkt.
        let p1 = dpop_sign(TEST_JWK, "GET", "http://t/api/collections/posts", Some(&dpop::ath(&t.access_jwt)), "jti-use-1");
        assert!(a.check_dpop(&p1, "GET", "http://t/api/collections/posts", &t.access_jwt, jkt.as_deref()).is_ok());

        // Same-proof replay → rejected. Wrong htm → rejected. Wrong ath → rejected.
        assert!(a.check_dpop(&p1, "GET", "http://t/api/collections/posts", &t.access_jwt, jkt.as_deref()).is_err());
        let p2 = dpop_sign(TEST_JWK, "POST", "http://t/api/collections/posts", Some(&dpop::ath(&t.access_jwt)), "jti-use-2");
        assert!(a.check_dpop(&p2, "GET", "http://t/api/collections/posts", &t.access_jwt, jkt.as_deref()).is_err());
        let p3 = dpop_sign(TEST_JWK, "GET", "http://t/api/collections/posts", Some("salah"), "jti-use-3");
        assert!(a.check_dpop(&p3, "GET", "http://t/api/collections/posts", &t.access_jwt, jkt.as_deref()).is_err());

        // Stolen token used with another key → jkt mismatch → rejected.
        let other_jwk = "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\"AAAA\"}";
        let p4 = dpop_sign(other_jwk, "GET", "http://t/api/collections/posts", Some(&dpop::ath(&t.access_jwt)), "jti-use-4");
        // Fake n → invalid key → signature verification fails.
        assert!(a.check_dpop(&p4, "GET", "http://t/api/collections/posts", &t.access_jwt, jkt.as_deref()).is_err());

        // Plain token (no cnf) still passes the check when expected is None (accept mode).
        a.set_dpop_mode(DpopMode::Accept);
        let (_, tp) = a.login("dpop", "rahasia123", None).await.unwrap();
        assert!(a.bound_jkt(&tp.access_jwt).unwrap().is_none());
    }

    #[test]
    fn tuning_env_defaults_and_bounds() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        let cfg = LocalConfig::from_env().unwrap();
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        drop(_g);
        assert_eq!(cfg.password_min_length, 8);
        assert_eq!((cfg.argon2_m_kb, cfg.argon2_t_cost, cfg.argon2_p_cost), (19456, 2, 1));
        assert_eq!((cfg.access_ttl_secs, cfg.refresh_ttl_secs), (600, 30 * 86400));
        // Absurd tuning fails closed at load (no OOM-able config).
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        std::env::set_var("UB_LOCAL_ARGON2_M_KB", "999999999");
        assert!(LocalConfig::from_env().is_err());
        std::env::remove_var("UB_LOCAL_ARGON2_M_KB");
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
    }

    #[tokio::test]
    async fn password_min_length_enforced() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        std::env::set_var("UB_LOCAL_PASSWORD_MIN", "12");
        let cfg = LocalConfig::from_env().unwrap();
        std::env::remove_var("UB_LOCAL_PASSWORD_MIN");
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        drop(_g);
        let a = Arc::new(LocalAuth {
            cfg,
            db,
            identity: Identity::default(),
            dpop_mode: std::sync::Mutex::new(DpopMode::Off),
            dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        assert!(a.register(Some("u".into()), None, "pendek8c", HashMap::new()).await.is_err());
        a.register(Some("u".into()), None, "cukup-panjang-12", HashMap::new()).await.unwrap();
        assert!(a.login("u", "cukup-panjang-12", None).await.is_ok());
    }

    #[tokio::test]
    async fn argon2_custom_params_roundtrip() {
        // Tiny params for test speed; proves the plumbing (not the KDF).
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("UB_LOCAL_JWT_SECRET", "0123456789abcdef0123456789abcdef");
        std::env::set_var("UB_LOCAL_ARGON2_M_KB", "32");
        std::env::set_var("UB_LOCAL_ARGON2_T_COST", "1");
        std::env::set_var("UB_LOCAL_ARGON2_P_COST", "1");
        let cfg = LocalConfig::from_env().unwrap();
        std::env::remove_var("UB_LOCAL_ARGON2_M_KB");
        std::env::remove_var("UB_LOCAL_ARGON2_T_COST");
        std::env::remove_var("UB_LOCAL_ARGON2_P_COST");
        std::env::remove_var("UB_LOCAL_JWT_SECRET");
        drop(_g);
        let a = Arc::new(LocalAuth {
            cfg,
            db,
            identity: Identity::default(),
            dpop_mode: std::sync::Mutex::new(DpopMode::Off),
            dpop_replay: std::sync::Mutex::new(dpop::ReplayCache::default()),
            webhook_last: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        a.register(Some("v".into()), None, "rahasia123", HashMap::new()).await.unwrap();
        assert!(a.login("v", "rahasia123", None).await.is_ok());
        assert!(a.login("v", "salah", None).await.is_err());
    }

    /// Secret resolution (#40): `_FILE` wins over the plain value, files
    /// are trimmed, missing files and short secrets fail closed.
    #[test]
    fn resolve_secret_file_wins_and_trims() {
        let dir = std::env::temp_dir().join(format!("hakobackend_sec40_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("secret.txt");
        std::fs::write(&f, "  file-secret-at-least-32-chars-long\n").unwrap();
        let got = LocalConfig::resolve_secret(
            Some("plain-secret-also-32-chars-long-xx".into()),
            Some(f.to_string_lossy().into_owned()),
            "UB_LOCAL_JWT_SECRET",
        )
        .unwrap()
        .unwrap();
        assert_eq!(got, b"file-secret-at-least-32-chars-long");
        // Plain-only and file-only paths.
        assert_eq!(
            LocalConfig::resolve_secret(Some("plain-secret-also-32-chars-long-xx".into()), None, "X").unwrap().unwrap().len(),
            34
        );
        assert!(LocalConfig::resolve_secret(None, None, "X").unwrap().is_none());
        // Short secrets refuse; missing files refuse (never fall back silently).
        assert!(LocalConfig::resolve_secret(Some("short".into()), None, "X").is_err());
        assert!(LocalConfig::resolve_secret(None, Some("/nonexistent/sec40".into()), "X").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rotation window (#40): tokens signed with the previous secret
    /// verify (and bound_jkt decodes) on the rotated instance; signing
    /// always uses the current secret.
    #[tokio::test]
    async fn rotation_previous_secret_verifies() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let old = LocalAuth::build_for_test_with_secrets(db.clone(), Identity::default(), vec![3u8; 32], None);
        let jwt = old.mint_access("local:u1", None, Some("jkt-1".into()), HashMap::new()).unwrap();
        // Rotated instance knows the previous secret: verifies + jkt reads.
        let rotated = LocalAuth::build_for_test_with_secrets(db.clone(), Identity::default(), vec![4u8; 32], Some(vec![3u8; 32]));
        let claims = <LocalAuth as AuthProvider>::verify(&*rotated, &jwt).await.unwrap();
        assert_eq!(claims.uid, "local:u1");
        assert_eq!(rotated.bound_jkt(&jwt).unwrap(), Some("jkt-1".to_string()));
        // Without the previous secret the same token is refused.
        let strict = LocalAuth::build_for_test_with_secrets(db.clone(), Identity::default(), vec![4u8; 32], None);
        assert!(<LocalAuth as AuthProvider>::verify(&*strict, &jwt).await.is_err());
        assert!(strict.bound_jkt(&jwt).is_err());
        // New tokens sign with the CURRENT secret only.
        let jwt2 = rotated.mint_access("local:u1", None, None, HashMap::new()).unwrap();
        assert!(<LocalAuth as AuthProvider>::verify(&*old, &jwt2).await.is_err());
        assert!(<LocalAuth as AuthProvider>::verify(&*strict, &jwt2).await.is_ok());
    }

    #[tokio::test]
    async fn refresh_classified_labels_reuse_vs_gone() {
        let db: Arc<dyn Database> = Arc::new(FakeDb::new());
        let a = local(db);
        a.register(Some("w".into()), None, "rahasia123", HashMap::new()).await.unwrap();
        let (_, t1) = a.login("w", "rahasia123", None).await.unwrap();
        // Rotation ok.
        assert!(a.refresh_classified(&t1.refresh_opaque, None).await.is_ok());
        // Old token = reuse (revoked).
        assert_eq!(
            a.refresh_classified(&t1.refresh_opaque, None).await.map(|_| ()),
            Err(RefreshDeny::ReuseRevoked)
        );
        // Garbage = gone (no revocation).
        assert_eq!(
            a.refresh_classified("tidak-ada", None).await.map(|_| ()),
            Err(RefreshDeny::Gone)
        );
    }
}
