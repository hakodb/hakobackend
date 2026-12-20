# Auth Provider Contract (Addon)

Mirrors `DRIVER_CONTRACT.md`: **no auth provider is bound to
core except through this contract**. The backend is only a *verifier* for external providers;
only `local` is an *issuer* (manages sessions/tokens).

## 1. Two traits (in `hakobackend_core`)

```rust
trait AuthProvider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn verify(&self, token: &str) -> Result<Claims, AppError>;
}
// ONLY local (phase C):
trait SessionIssuer: AuthProvider {
    async fn login(&self, user: &str, secret: &str) -> Result<AuthContext, AppError>;
    async fn refresh(&self, refresh_token: &str) -> Result<AuthContext, AppError>;
    async fn logout(&self, ctx: &AuthContext) -> Result<(), AppError>;
}
```

- A failed `verify` means "not our token / invalid" → the chain tries the next
  provider. Do not error on foreign tokens that are clearly not yours.
- External providers **never** implement `SessionIssuer`: the backend does not
  issue tokens on behalf of Firebase/GitHub/OIDC.

## 2. `--auth` resolution (in `hakobackend_auth_core`)

`off`/`none`/empty → no auth (anonymous) | `local` → single provider |
`chain:github,local` → try in order, first valid claims win |
`./custom.toml` → chain + declarative mapping (§4).

Names that are not available (phases B/C) **fail fast at startup**, never bypass.

## 3. `Claims` → `AuthContext` (single resolver `AuthChain::resolve`)

1. `verify` per provider until one succeeds (all fail → anonymous).
2. Final `uid` is **namespaced** (`github:123`, `local:abc`) — no collisions
   across providers; also the user-doc lookup key.
3. Optional `uid_field`/`email_field` pull from the claim `extra`.
4. Token attrs: allowlisted user-doc fields (`[identity].attrs`, e.g.
   `["role", "department"]`) are copied into the JWT at login/refresh
   and surface in `Claims.extra` on verify — the fuel for `claim:` and
   `fields:` policy rules. One read at issuance, zero per request.
   Reserved `provider`/`email` markers always win on collision.
5. External providers (firebase/oidc/github, verifier-only) carry two
   claim sources, both feeding `claim:` rules through `Claims.extra`:

   - **IDP custom claims** (blessed, zero-backend-config): whatever the
     identity provider minted (e.g. Firebase Admin SDK custom claims
     `role`/`status`) passes through on verify. The IDP is the source
     of truth; values change when the token is re-issued (Firebase ID
     tokens ~1h, client-driven refresh).
   - **Server-side enrichment** (db-driven, preferred for dynamic
     fields): after verify, the allowlisted `[identity].attrs` fields
     are read from the caller's user doc (`[identity].users_collection`,
     keyed by the namespaced uid) and override their token counterparts
     — doc wins per field, server-minted. No doc / missing field =
     token claim stands; no auto-provisioning (create docs via the API
     as admin). A 60s TTL cache bounds this at one user-doc read per
     minute per user; doc edits apply within that window, no token
     re-issue. `local` tokens skip enrichment (the issuer already
     minted attrs; local docs are keyed by the raw login name). Reload
     flushes the cache (new allowlist). Best-effort: a db hiccup never
     fails a verified request.

   **Privileged promotion (#249):** registration strips attrs (accounts
   are born claimless), so promotion is an admin act:
   `PATCH /api/admin/users/{id}/attrs` (`admin_uids`-gated, audited as
   `admin.user.attrs` with field names only) writes allowlisted
   `[identity].attrs` fields onto the local user doc — `password_hash`
   is never writable through it, empty values clear. Local tokens pick
   the claims up at the next login/refresh (the existing minting read);
   already-issued access tokens keep their claims until expiry.

## 4. Declarative mapping file (`--auth ./custom.toml`)

```toml
providers = ["github", "local"]   # builtins to chain
[mapping]
uid_field = "sub"                 # default: provider-native uid
email_field = "email"
```

## 5. Middleware (`hakobackend-server`)

`Authorization: Bearer …` (API clients) else access cookie (browser BFF) → resolve
→ DPoP enforcement (local tokens) → `Extension<Option<AuthContext>>`.
No token / failed DPoP = anonymous; **policy rules decide**, not the middleware
(401 vs 403: 401 = a token was present but verified against no provider —
enforced in phase B; currently an unknown token = anonymous + policy speaks).

Service key (co-hosted consumer, no user identity): Bearer matching a
`[service]` key hex (sha256 + constant-time) AND socket peer loopback
(`ConnectInfo`, never XFF/Host) = server-minted `svc:loopback` context
carrying config-copied scope (`svc:scope` = `["coll:read|write"]`), skipping
resolve/DPoP/CSRF. Policy arm allows on scope hit; policy.toml untouched
(`deny/deny` stays denying for everyone else). Empty keys = off.
Rotation: add key, `POST /api/admin/reload`, drop old.

A scope names a **policy namespace**: a bare scope (`users:read`) reaches
the default database, a dotted scope (`app1.users:read`) the named one
(dots are illegal inside a collection segment, so the split is
unambiguous). A scope naming a database that is not configured can never
match — the boot log names it (#222).

**Per-database service keys** (#229 slice 2): a named database may own its
own `__backend/service` doc (the key set + the scopes). The request's
**target database** decides which sets are consulted — the global set
always, plus the target database's own set; a key in another database's
set is not even checked. A per-db doc's scopes must be **db-pinned** to
that database (`app1.users:read`): a bare scope would silently mean the
default database, and another database's scope would bind the wrong
namespace — both are refused (at write time and at load). The scopes must
also be **non-empty**: a key with no scope is not a scoped service key
(the policy treats it as an ordinary identity), so it would not be bound
to its database. A per-db key mints a **db-scoped uid**
(`svc:loopback@app1`), so it is never an admin credential (`admin_uids`
stays file-only) and it never reaches a global-scope admin route; the
global scope keeps the plain `svc:loopback` uid (unchanged). A key
present in two scopes refuses the load (one secret, two scope bindings).

## 6. DPoP (RFC 9449, `local` tokens)

A stolen token is unusable without the private key. Mode via env `UB_LOCAL_DPOP`
or `dpop` in `custom.toml` (custom wins; typo = fail-closed error):
`off` (default) | `accept` (verify when a proof is present, bearer fallback) |
`require` (no valid proof = anonymous).
Issuance binds when login/refresh include the `DPoP` header
(`cnf.jkt` in the access JWT); limits: RSA/EC only, no server nonce
(5 min iat window + jti cache), `http` htu scheme (TLS to follow).

## 7. Provider registry

| Provider | Crate | Status | Role |
|---|---|---|---|
| `local` | `hakobackend-auth-local` | ✅ phase C (the only issuer, BFF pattern) | Issuer |
| `firebase` | `hakobackend-auth-firebase` | ✅ phase B (Google JWKS, `UB_FIREBASE_PROJECT`) | Verifier |
| `github` | `hakobackend-auth-github` | ✅ phase B (token) + E (OAuth BFF: `/api/auth/github/login|callback`) | Verifier |
| `oidc` | `hakobackend-auth-oidc` | ✅ phase B (`UB_OIDC_ISSUER`, optional `UB_OIDC_AUDIENCE`) | Verifier |
| custom | `custom.toml` | ✅ phase A (mapping + chain) | Mapping |

Provider secrets/params via env (never in config files): `UB_FIREBASE_PROJECT`,
`UB_FIREBASE_JWKS_URL` (test override), `UB_GITHUB_API` (test override),
`UB_OIDC_ISSUER`, `UB_OIDC_AUDIENCE`, `UB_OIDC_JWKS_URL` (test override),
`UB_LOCAL_JWT_SECRET` (required, min 32 chars), `UB_LOCAL_USERS` (default `users`),
`UB_LOCAL_ACCESS_TTL` (seconds, default 600),
`UB_LOCAL_REFRESH_TTL` (seconds, default 30 days).
Local JWT secrets also resolve from files (#40): `UB_LOCAL_JWT_SECRET_FILE`
(and `UB_LOCAL_JWT_SECRET_PREVIOUS_FILE`) point at a secret file (trimmed,
min 32 chars) and win over the plain env values — the Docker/K8s secret-mount
shape. **Rotation:** set `UB_LOCAL_JWT_SECRET` to the new secret and
`UB_LOCAL_JWT_SECRET_PREVIOUS` to the old one, restart/reload (verification
accepts both, signing uses only the new one, DPoP jkt decoding follows the
same fallback); after at least one access-token TTL, drop `_PREVIOUS` and
restart/reload again — old tokens then refuse.


GitHub OAuth (phase E): `UB_GITHUB_CLIENT_ID` (present = feature on) +
`UB_GITHUB_CLIENT_SECRET`, `UB_PUBLIC_URL` (callback origin), optional
`UB_GITHUB_AFTER_LOGIN` (default `/`), test overrides `UB_GITHUB_API`,
`UB_GITHUB_TOKEN_URL`, `UB_GITHUB_AUTHORIZE_URL`. Pending state+PKCE in
`__oauth_pending` (single-use, 10 min). OAuth login issues a local session
(via `LocalAuth::login_external`, requires `local` in the chain); users are provisioned
without email auto-merge.

`local` endpoints (active when the chain includes it): `POST /api/auth/register`,
`/api/auth/login`, `/api/auth/refresh`, `/api/auth/logout`, `GET /api/auth/me`
(`me` returns `{uid}` plus provider/email markers).
Two `__Host-` cookies (HttpOnly+Secure+SameSite=Strict, Path=/). Documented
tradeoff: stateless access JWT (logout revokes refresh; access lives out
its TTL) — hence short TTL + refresh rotation + reuse detection.

**Action tokens (#170): password reset + email verification.** Single-use
random tokens (32-byte hex), stored only as sha256 hashes in
`__auth_tokens` (`{uid, purpose, email, exp, created_at}`; reset TTL 1h,
verify TTL 24h; any presentation burns the token). The consumer owns
email addresses and delivery — this server sends no mail:
- `POST /api/auth/verify-email/request` never returns a token to a self
  caller (that would make verification self-attested): privileged
  callers (admin, or a service key that is unscoped or carries the
  `__auth_tokens:write` scope) receive `{token, exp}` for operator-assisted
  delivery; self requests deliver only via `UB_AUTH_TOKEN_WEBHOOK`
  (cooldown-bounded, single active token per user+purpose), else they
  are acknowledged no-ops. Confirmation also requires the doc's current
  email to still equal the token's snapshot. `POST
  /api/auth/verify-email/confirm {token}` (public) stamps
  `email_verified_at` on the user doc; the verified state mints as the
  string claim `email_verified="true"` at next login/refresh (IdP
  boolean `email_verified` claims normalize to the same strings in
  `to_context`), so `claim:email_verified=true` gates uniformly.
- `POST /api/auth/password-reset/request {login}` always answers
  `{success:true}` (no enumeration). A token is issued only when a
  delivery path exists, and issuance burns sibling tokens first (one
  active token per user+purpose): admin/scoped-service/self-authenticated
  callers receive it in the response; anonymous requests deliver via the
  operator-set `UB_AUTH_TOKEN_WEBHOOK` (JSON `{purpose, uid, email,
  token}` POST, https/loopback-http only, no redirects, 60 s per-user
  cooldown, failures logged by origin only) and receive no token; with
  neither, the request is an acknowledged no-op. `POST
  /api/auth/password-reset/confirm {token, password}` sets the new hash,
  revokes all the user's sessions, deletes any provider link bound to
  this identity as its source, and burns sibling reset tokens.
  Invalid/expired/replayed tokens are a uniform 400. All linking and
  token lifecycle events are audited (`auth.link`, `auth.unlink`,
  `auth.token.issue`, `auth.token.confirm` — token material never
  logged).

## 8. Multi-provider decisions (ADR, #114 — 2026-12-13)

Simultaneous multi-provider deployments (`chain:github,firebase,oidc,local`
and equivalents) are supported. The verifier chain is genuinely
multi-provider: ordered, first-valid-token wins, uids namespaced per
provider, rebuilt live on reload. Decisions on the known gaps:

- **Chain order = trust order.** A token shape accepted by two providers
  resolves by chain position. Each verifier already validates its own
  iss/aud/JWKS from env; overlapping acceptance is an operator
  misconfiguration, not ambiguity the server can resolve for you.
- **No auto-provisioning.** External-provider attrs come from (a) IdP
  claims passed through in `extra`, and/or (b) server-side enrichment from
  the user doc keyed by namespaced uid (`[identity].users_collection`,
  allowlisted `[identity].attrs`, 60 s TTL; docs are pre-created by the
  operator/app — enrichment never creates them). `local`-issued tokens
  mint allowlisted attrs at login/refresh instead. Absent attrs fail
  closed in `claim:`/`fields:auth.*` rules by design.
- **No account linking / no email auto-merge.** The same human via two
  providers is two namespaced identities (`github:123` ≠ `local:abc`).
  `login_external` explicitly refuses to merge by email (provider emails
  are not uniformly verified; silent linking is an account-takeover
  vector). If linking is ever needed it must be explicit — performed
  while authenticated as the target account — never inferred.
- **Claim mapping is `custom.toml`-only, now per-provider capable (#171).**
  The global `[mapping]` (`uid_field`/`email_field`, string fields of
  `extra`) applies chain-wide; `[provider_mappings.<name>]` tables override
  it per-field for tokens from that provider (absent fields fall back to
  the global mapping, then provider defaults). Named built-in chains
  (`chain:a,b`) use defaults. Boolean `email_verified` IdP claims
  normalize to the strings `"true"`/`"false"` in `extra`, matching the
  form local minting emits (#170), so `claim:email_verified=true` gates
  uniformly across providers.
- **Account linking is explicit and implemented (#169).** An authenticated
  target binds another provider identity it controls:
  `POST /api/auth/link {token}` (fresh provider token; anonymous 403,
  self-link 400, already-bound-elsewhere 409, idempotent for the same
  target), `POST /api/auth/unlink {provider_uid}` (owner only),
  `GET /api/auth/links`. Links persist as `__auth_links/{provider_uid}`
  -> `{target, provider, linked_at}` in the default database; resolution
  rewrites the uid to the target (provider marker retained,
  `linked_from` added) after the token cache, so link changes take
  effect immediately, and enrichment keys off the target user doc.
  Linking never creates user docs and never merges by email.
- **Uid namespacing is idempotent (#119).** A uid already carrying a
  provider prefix is kept verbatim — required for OAuth-provisioned
  local tokens whose `sub` is the namespaced doc id (`github:7`), so the
  identity is stable across callback, refresh, and later requests.
- **DPoP is `local`-only by design.** External bearers cannot be
  sender-constrained server-side after issuance; non-local tokens pass
  the DPoP check unaffected.

## 9. Cookbook: one app, several login methods

The canonical multi-provider app (Google + GitHub + username/password):

```toml
# hakobackend.toml
auth = "chain:oidc,github,firebase,local"
```
with env `UB_OIDC_ISSUER=https://accounts.google.com`, `UB_OIDC_AUDIENCE=<google-client-id>`,
`UB_FIREBASE_PROJECT=<project>` (if Firebase is used instead of raw GIS),
`UB_LOCAL_JWT_SECRET[_FILE]=...`. Chain order is trust order: first verifier
that accepts a token wins, so keep `local` last (its tokens are the only ones
this server mints).

Client flows (all converge on `setIdentity` / `bindTokenSource` in the SDK):
- **Username/password:** `POST /api/auth/register {id, email, password}` then
  `POST /api/auth/login` (cookies, or bearer JSON with `local_token_response`).
- **Google:** GIS or Firebase in the browser obtains an ID token; present it
  as the bearer / TokenSource token (OIDC verifier checks iss/aud/JWKS).
- **GitHub:** either the app's own OAuth obtains a GitHub access token
  (verifier path), or redirect to `GET /api/auth/github/login` (server BFF:
  PKCE+state, provisions `github:<id>`, lands with a local session cookie).

Identity consequences to design around (see §8): uids are provider-namespaced
(`oidc:<sub>`, `github:123`, `local:alice`) and never auto-merged. Let the
user link explicitly while signed in:
`POST /api/auth/link {token}` with a fresh token from the second provider —
afterwards both sign-ins resolve to the primary uid, so documents keyed by
the primary uid are reachable either way (`linked_from` records the source).
Gate sensitive features on verified claims, e.g.
`create = "claim:email_verified=true"` after the §7 action-token flow
(self-service verification delivers its token via `UB_AUTH_TOKEN_WEBHOOK` to
your mailer; password resets likewise, or admin/service-assisted issuance
with the `__auth_tokens:write` scope).

Multi-database apps compose orthogonally: the same chain authenticates every
database; authorization differs through dotted policy sections or per-db
policy files (§16 of HTTP_CONTRACT / `defaults_for` in the policy crate).
