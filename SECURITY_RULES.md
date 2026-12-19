# Standard Security Rules

These rules **follow endpoint flexibility** (they apply to auto-wildcard
and declared resources alike) and are the reference for all deployments.
Implementation: `crates/hakobackend-policy` + `policy.toml` (hot-reload). Ready-made example:
`policy.standard.toml`.

## 1. Standard principles

1. **Default-deny.** No allowing rule → reject. Without `policy_file`
   (dev mode) the server is OPEN + must log WARN — never for production.
2. **Fail-closed.** Rule typo, parse failure, unknown auth → reject.
   Removed rules (`owner`, `role:*`) fail LOUD at policy load. Never fail open.
3. **Uniform auth.** Any provider (internal/firebase/oidc) only fills
   `AuthContext{uid, extra}`; rules never know which provider.
4. **No reason leakage.** Responses are always `403 Permission denied by policy`
   — never saying which rule failed (distinguishing user-exists/not-exists
   is an enumeration hole).

## 2. Resolution order (most specific wins)

```
method slot (get/list/create/update/delete)
  → alias read (get/list) / write (create/update/delete)
    → exact collection → root → [defaults] → deny
```

Example: `posts/p1/revisions` uses the `posts/p1/revisions` rules; when absent
falls back to `posts`, then defaults. There is deliberately NO last-segment
fallback: a permissive generic rule must never silently cover hierarchies
(S3 audit) — name the full path or the root.

## 3. Identity: user-owned user collection, not core

Core binds **neither** admin names **nor** the user collection. Users define
the user collection in `[identity]` in `policy.toml`:

```toml
[identity]
users_collection = "members"  # default "users"; free choice: members, accounts, …
```

Admin access = caller UID in server `admin_uids` (config/flag). No roles,
no owner checks, no tenant claims anywhere in the stack.

## 4. Standard endpoint access classes

| Class | Policy pattern | Example |
|---|---|---|
| Public-read | `read = "public"`, `write = "deny"` | `posts`, `pages`, `site_configs` |
| Authenticated-write | `create/update = "auth"` | `media`, `tags` |
| Authenticated-only | `read/write = "auth"` | `profiles`, user notifications |
| Claim-gated | `claim:role=editor`, `claim:uid=self !role` | self-edit, role writes |
| Field-validated | `fields:unit=auth.unit,score=int:0..100` | scoped + typed writes |
| Row-level read | `fields:buyer_id=auth.uid \| claim:role=staff` | per-user transactional docs (orders, applications) |
| Composed update | `claim:role=staff \| fields:buyer_id=auth.uid !status !amount` | staff edits financials, owners edit their mutable fields |
| Admin-only | `deny` + UID allowlist (`admin_uids`) | `ai_configs`, credentials |
| Internal collections | `__` prefix **not exposed** over HTTP (unless explicit) | `__users` (refresh tokens), audit |

Claim/fields cost contract: attribute match, id-match, strips, and field
conditionals evaluate on in-hand data (token claims + incoming/merged doc
on writes, the already-fetched stored doc on reads/deletes)
— no DB read is ever added by a rule. Ownership of *existing* docs needs
no read either (id-match); only true change-detection would, and strip
replaces it. `wstats allow` row must stay ~1µs class.

Composition (#243): atoms join with whitespace-delimited `&` (AND, binds
tighter) and `|` (OR); `!strip` tokens attach to the preceding atom.
Evaluation is tri-state — a `fields:` branch with no data in hand defers
to the per-doc/final-data check, so `read = "fields:<f>=auth.uid | …"`
filters rows server-side on every list-shaped surface while no-data
surfaces (schema/index/enumeration) still deny fields-bearing slots.
`auth.uid` resolves to the token uid (no user-doc mirroring needed).
EqLit values may be double-quoted (`status="Menunggu Verifikasi"`) to
carry whitespace, commas and operator characters; quoted literals are
always strings, and malformed quoting fails loud at load.
In an OR update rule, an outright branch (staff) writes everything;
strips bind only the branches that admit the caller through data.
Strip scope (#49): strips apply to the **incoming delta** only — the
writer can neither set nor delete a stripped field, but stored values
survive merge writes and are carried over on replace (which disables
the read-before-write skip when strips are configured). Strips remain
the right tool for write-only fields (`passwordConfirm`) and for
must-persist fields (`!role` in the profiles example).

Claim source caveat (issue #44): `[identity].attrs` are minted into token
claims **only by the local issuer** (at login/refresh). External /
verifier-only providers (firebase, github, oidc) never mint user-doc attrs —
`claim:` / `fields:` rules on them silently deny there (boot logs a loud
warning when attrs are set without the local provider). External-provider
deployments must mint roles as JWT custom claims instead.

## 5. Document conventions (working defaults, all replaceable)

- Per-user data separation is the deployer's data modeling (separate
  collections) or an external tenant layer — not rules.

## 6. Performance switches (all default off = legacy behavior)

```toml
[performance]
skip_read_before_write = true  # PUT skips the old-doc lookup (~115us saved)
```

- Applies to PUT only, and only where **no `owner` rule** governs the write
  (only `owner` reads the existing doc; every other rule decides on the auth
  context alone). Owner-governed writes ignore the flag (correctness first).
- Tradeoff: a PUT-overwrite resets `createdAt` (no old doc to preserve it
  from). Use PATCH merge when `createdAt` stability matters — merge always
  reads (it needs the base).
- Per-request form (no policy change): `X-Hako-Skip-RBW: 1` (or `true`).
  Advisory perf hint, never authZ: `allow()` with `None` decides identically
  for every non-`owner` rule, and `owner`-governed writes ignore it (still
  read, stranger still 403). Header (any API caller) was chosen over cookie:
  BFF cookies are browser-only, and a server-set cookie would add state for
  zero extra trust.
- Future: rule-based bypass via header/cookie intercepted at the gateway
  (so hot callers can opt out per request instead of per policy file).

## 7. Standard error codes (legacy backend parity)

| Situation | Status | Body |
|---|---|---|
| Policy reject | 403 | `Permission denied by policy` |
| Document missing | 404 | `Document not found` |
| Wrong route kind | 400 | `POST/PUT/PATCH/DELETE … must target …` |
| Duplicate | 400 | `already-exists` |
| Rate-limit / full queue | 429 | no internal details |

## 8. Auth standards (local: implemented phase C; external: verifier-only)

- Dual-token BFF pattern: 5–15 min access JWT + rotating opaque refresh on every use
  (hash in `__sessions` DB, `__Host-` cookies HttpOnly+Secure+SameSite=Strict Path=/).
- Refresh reuse (an old token showing up again) → revoke ALL user sessions + reject.
- Register drops `password_hash` from the body AND strips claim-bound fields
  (`[identity].attrs`): profile is caller-controlled, attrs become JWT claims
  at login, so accepting them = self-mint (e.g. `role=service`). Privileged
  fields are set later via the update path, never at signup.
  Wrong login/email is disguised (anti enumeration).
- Tradeoff: stateless access JWT — logout revokes refresh, access lives until
  expiry (hence short TTL). No `mock-user` bypass.
- DPoP (RFC 9449, local tokens): `off|accept|require` via `UB_LOCAL_DPOP`/`dpop`
  in custom.toml; a stolen token without the private key is unusable; replays rejected.
- `/api/admin/reload` locked behind `admin_uids` (UID allowlist).

## 9. HQL gateway (`POST /api/hql`)

The query-language endpoint runs the same policy file through the same
auth middleware (Bearer/cookie identity, host gate, global limiter,
JSON body cap); there is no panel or service identity for scripts.

- **Two-layer close.** `hql_enabled = false` in server config (or
  `--no-hql`) answers 404 for every caller regardless of policy —
  reloadable, and only the operator-controlled config can re-enable it
  (a policy editor cannot). The policy `[hql] execute` rule (absent =
  allow) gates callers before classify; only
  caller-only rule kinds load (`fields:`/`claim:uid=self`/strips reject
  loud at load, since they would silently mis-decide). Scope-bounded
  service keys never execute HQL — their `collection:read|write` scopes
  bind them to REST slots, so they cannot widen into script execution.
- **Per-database rule, global floor (#220).** The global `[hql] execute`
  rule is the floor for every database; a per-database rule may only
  tighten it (effective = global **AND** per-db, so a per-db rule never
  widens the global one, and two `claim:` rules on different fields must
  both hold). The per-db rule lives in that database's own policy file
  (`[hql] execute = ...`) or in the global file as `[db_hql."app1"]`; two
  sources for one db refuse to load (loud collision — never a silent
  override), and a named db without its own rule inherits the global one
  (no silent lockout of a new database).
- **No silent section drops (#219).** A per-db policy file may carry only
  `[collections.*]`, `[defaults]` and `[hql]`. A global-only section
  (`[identity]`, `[performance]`, `[db_defaults]`, `[db_hql]`) in a
  per-db file **refuses the load loudly** — by presence, so an empty
  section counts too. Boot refuses fail-closed; a hot reload keeps the
  current policy. A section that is accepted and then ignored would lose
  the operator's intent without a trace (and, for a permission, fail
  open).
- **In-database configuration documents — the ownership lattice (#223,
  #229).** A named database may own its own `__backend` documents: the
  `policy` doc is that database's per-db policy (the default database's doc
  is the global policy), the `aliases` doc is its alias set, the `service`
  doc its service key set. The same rules apply to a document as to a
  per-db file: only `[collections.*]`, `[defaults]` and `[hql]`, a
  global-only section refuses the load loudly, and the global policy stays
  the floor. A malformed **per-db** document refuses the boot / the reload
  (400, the old world retained) — it is **never skipped**, because
  skipping it would silently widen that database to the global source.
  One source per (scope, section): the document wins over the file of the
  same scope, and the overridden file is named in the log (never dropped in
  silence). Removing the document + a reload hands the scope back to its
  file (the rollback path). The `__backend` collection stays
  admin-only (`__` is reserved on the data plane): "the database owns its
  configuration" means the admin stores it there — it never lets an app
  owner widen its own policy.
- **A per-database service key is bounded to its database (#229).** The
  request's target database decides which key sets are consulted (the
  global set always, plus the target database's own set), a key present in
  two scopes refuses the load (one secret, two scope bindings), and a
  per-db document's scopes must be db-pinned to that database (a bare
  scope would silently mean the default database) and **non-empty** (a key
  with no scope is not a scoped service key at all, so it would not be
  bound to its database). A per-db key mints a **db-scoped uid**
  (`svc:loopback@app1`), so it is never an admin credential and never
  reaches a global-scope admin route — the "ownership ≠ self-configuration"
  invariant, enforced by the uid, not by a convention.
- **Classify before execute.** The whole script is parsed up front and
  every statement is gated by slot — List for reads (point reads
  Get-filtered per row afterwards), Create/Update/Delete for mutations —
  before any statement runs. Unknown future statement kinds fail at
  compile time (exhaustive classification), never silently ungated.
- **The gate follows the statement's shape, not its keyword (#231).** A
  `JOIN` reads **two** collections (the scanned outer side and the looked-up
  inner side), so **both** take the List gate and a denied side refuses the
  whole join (403) — a joined row is not a document, so it is never
  Get-filtered per row and the multi-collection unrestricted-Get rule
  applies (a self-join included). An `UPSERT` inserts **or** updates, so it
  takes **both** the create and the update write gate (a create-only slot
  refuses it — the conflict branch would write) and it is refused in
  read-only mode (503) like every other mutation; its document id passes
  the same charset gate as an INSERT's, and the unique-index refusal covers
  it (engine-level writes bypass the adapter's uniqueness claims).
- **Parameters cannot inject.** `$name`/`$1` bind as typed values during
  evaluation; they are never spliced into the script text and the grammar
  admits them only in value positions — never as collection or field
  names. A bound value therefore cannot redirect a statement to another
  collection or widen its gate; classification and execution parse the
  identical text with the identical parser.
- **Fail-closed refusals** mirror REST handler concerns the engine lane
  cannot reproduce: field-scoped (`fields:`) and strip-guarded write
  slots refuse (403), unique-indexed collections refuse mutations (400,
  REST shadow claims own uniqueness), read-only mode 503s mutation
  scripts, and collection/id names pass the REST charset gate (400).
  Reserved `__` collections refuse per statement; multi-collection read
  scripts require unrestricted Get on every read collection.
- **Bounds + audit.** Script ≤64 KiB, ≤100 statements, ≤10k result rows
  (loud 400 past any cap); every execution emits `hql.exec` (caller,
  counts, outcome — never parameter values). Runtime errors scrub to a
  generic 500 (details server-log only); parse/plan errors are 400.
- **Known residuals.** Read rows are Get-filtered after engine
  evaluation (expressions see full documents; only timing/error side
  channels remain — row values never cross the filter; a forbidden
  point read returns `200 []` where REST GET answers 403). HQL writes
  skip REST-handler concerns (stamps, atomics, coalescing, TTL stamping)
  and are atomic only inside `BEGIN..COMMIT`. Unbounded SELECTs pay the
  engine scan before the row cap refuses them — the same scan cost a
  REST list pays, minus serialization.

## 10. Reload safety

- The gateway owns the engine's lifecycle: **one writer per data dir**, and the
  writer is flushed at every lifecycle boundary.
- `/api/admin/reload` does **not** reopen the driver. Reopening meant a second
  writer on the same data dir (the storage engine forbids two concurrent
  writers) and the outgoing instance stayed alive behind the background tasks —
  when it was finally dropped, its `Drop` rewrote the WAL from its own **stale**
  state and every write that came after the reload was lost (#235). The reload
  applies the *configuration* to the running engine; an engine-level change
  (the driver, the data dir, the database map, the engine knobs) is reported
  under `requires_restart` and needs a restart.
- The reload still flushes the live engines: the apply step is a durability
  boundary, so recent writes (documents and `__backend` config sections) are
  persisted first.
- The **exit** is a durability boundary too (#234): the engine's write-behind
  buffer never reaches the WAL on its own, and the engine's `Drop` does not
  persist it. The shutdown drains the coalescer's pending writes and flushes
  every open database before the process ends — bounded, so a stuck flush
  cannot hold the process past the stop budget, and loud, so a failed flush is
  never mistaken for a clean exit.
- A reload re-reads every in-database policy document (the global scope
  + each database's own scope) and re-merges it with the policy files.
  Any failure — a malformed document, a global-only section in a per-db
  document, a collision — refuses the reload with **400** and the old
  world is fully retained (the documents, the policy and the file watch
  are unchanged). The file watch then follows the *active* sources: a
  scope owned by a document has no file to watch, and the overridden
  file is named in the log.
