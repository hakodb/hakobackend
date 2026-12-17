# Direction: hakobackend as a self-hosted, single-binary backend

> Canonical copy of the direction umbrella issue: https://github.com/hakodb/hakobackend/issues/186
> The issue body is re-posted in English and points here; this file is the
> reviewable copy (docs-only change, no behaviour).

Umbrella issue for the development direction of hakobackend as a general-purpose backend that its users run themselves: one process, one configuration file, data on the same machine, no mandatory external service. This document sets out its development phases and their boundaries, so that every new piece of work can be judged against this direction — not against some other product's feature list.

Document status: direction umbrella. The technical content of each feature stays alive in its own partial issue; this document only binds the order, the boundaries and the completion criteria.

## Starting point (not a promise — already installed)

- A document engine with native vector search, graph traversal, joins (keyed/hash/reference), native grouped aggregation, per-collection schemas enforced by the engine's write gate, and inter-instance synchronization through hakocluster.
- Multi-database for every driver (a separate instance per `[databases]` entry), per-database policy both through the dotted namespace in one policy file and through a policy file of its own per database, atomic reload.
- A multi-provider auth chain (`local` as the issuer, GitHub/Firebase/generic OIDC as verifiers), explicit identity linking, single-use reset/verify action tokens, scoped service-key seals, claim enrichment from user documents.
- A complete API surface: collection CRUD, batch/transaction, the full query shape (or/not/not-or/elemMatch/composite cursors), aggregates + grouped, joins, index lifecycle, schema management, patch/delete per filter, explain, graph and vector traversal, signed managed files, realtime WS/SSE, engine administration, policy-evaluation diagnostics.
- A TypeScript SDK with an equivalent surface, under the same discipline: a new server surface always lands together with its client method in a nearby cycle.

## Development phases

### Phase 1 — A mature query surface

The gateway follows the engine's capabilities as they are, without inventing a second dialect on the gateway side.

- Expose the engine's latest element-wise operators (`ArrayContainsAll`, `ArrayAll`) on the wire, in conformance and in every driver (#179), depending on the pin chain to the next engine release (#178).
- Gateway-side HQL evaluation only after HQL ships in an engine release (#180): the narrowest shape that may be considered is SELECT-only, behind the same fail-closed fence as the other diagnostic surfaces. The decision to pass through (or not) is recorded as a decision, not as an automatic continuation.
- Engine follow-ups that open gateway value (boolean expression trees in the filter layer, expression pushdown) are watched as a trigger, not worked on from the gateway side.

Done when: the latest engine operators are verified equivalent across every driver through the conformance suite, and the gateway HQL decision is recorded with its reasoning.

### Phase 2 — A read-first administration panel

An in-process web panel (its seed is hakopanel, #31), starting from the read-only side:

- A collection and document explorer (including unloaded/lazy where relevant).
- A query console: QueryOptions and — if Phase 1 produced an HQL path — an HQL console.
- A user list from the active auth chain (identity, provider, verification status, owned links).
- A viewer for the effective policy per database and the result of its diagnostic evaluation.
- A viewer for the audit log from the existing journal surface.

The limits of this phase are deliberate: no write editor for policy/configuration in the panel's first release — data is still edited through files and the existing admin endpoints; the panel only makes the state visible.

Done when: an operator can answer four questions from the panel alone — which collections exist, what the documents contain, who may access what and why, and what happened in the recent audit — without opening the database or the configuration files by hand.

### Phase 3 — Finishing auth for real-world use

- Deployment-owned email delivery as an option next to the existing webhook: SMTP configuration in the config file + built-in templates for verification and reset, secrets only through env/secret files. Without this configuration, the current flow (webhook/privileged issuance) stays exactly as it is.
- TOTP-based MFA as a design study first (per-user secret storage, recovery window, interaction with DPoP and refresh) — not worked on as a patch.
- A user administration API: list, deactivate/reactivate, force reset — all behind the same audited `admin_uids` admin gate.

Done when: an application can offer sign-up–sign-in–forgot-password–verification–MFA using only hakobackend API calls and the deployment's own configuration.

### Phase 4 — Storage and realtime maturity

Worked on only in response to measured needs of existing users:

- Storage: image transformation on serving and on upload, each resumable, each as a separate evaluation with its own measurement — not as a package.
- Realtime: a broadcast/presence study on top of the existing watch foundation, including its behaviour across a hakocluster mesh, before any implementation.

Done when: every item taken from this phase carries a recorded need figure (real file sizes, real concurrent channel counts), not an estimate.

### Phase 5 — User-owned compute (last, and most guarded)

Custom endpoints (#2) are the last phase because they are the only thing that turns hakobackend from a policy-governed backend into a model where user code runs.

- The first work is a security design: a sandbox model, the caller's identity inside the user code, resource limits, and the data surface it may touch.
- Without that design being accepted, this phase does not start — no matter how strong the pull.

Done when: user code runs isolated under a policy as strict as an ordinary API call, proven by penetration tests against its own sandbox.

## Cross-phase (applies in every phase)

- **Gateway discipline:** a new surface must pass the same fence as its predecessor — fail-closed policy slot gates for `fields:` rules, the Get limit applied to rows before projection/aggregation, segment names never escaping their slot, credentials never in URLs/logs, every identity and token transition recorded in the audit.
- **Engine first, gateway second:** a generic capability is worked on in the engine with its own issue + PR + measurement; the gateway only exposes and gates it. No gateway work precedes the availability of the engine release it depends on.
- **SDK parity kit:** server and TypeScript SDK land in nearby cycles; a surface that exists on only one side is a recorded debt, not a normal state.
- **Tested in CI as a condition:** live driver conformance (sqlite in-process; postgres/mysql through service containers), green server and SDK suites, and a release verified down to the sample consumer actually running the new binary.

## Deliberate boundaries (not negligence)

- It sits as one self-managed process: no centralized control plane, no billing, no managed multi-tenancy operations. Security between databases is the policy namespace + its instance, not a tenant wall.
- The data model stays documents-per-collection with the engine's default naming; there is no relational schema layer, no schema migration and no stored procedure language. Optional fields and missing values are normal, not errors.
- Outbound message delivery (email/notifications) belongs to the deployment: the server publishes tokens and events, the application sends them — unless Phase 3 adds an optional built-in channel on the same principle.
- Parked P3 items with a clear trigger (#157 sparse, #158 pipeline, #159 audit read surface) only move when the real consumer shape appears; this umbrella does not change their status.
- No feature-completeness chase: a feature without a user who can name it does not enter the queue.

## Non-goals

- Becoming a replacement for relational databases for workloads that were purely relational from the start.
- Providing a marketplace, application templates or a third-party plugin ecosystem at any stage of this document.
- Two-way compatibility with other systems' API surfaces: our contract is HTTP_CONTRACT, AUTH_CONTRACT and DRIVER_CONTRACT in this repository.

## Related issues

- #88 — engine capability parity epic (capabilities that already exist; this umbrella is the product surface on top of them).
- #178 pins the next engine release chain; #179 element-wise operators; #180 gateway HQL evaluation; #181 retiring the old dual-read shadow.
- #31 hakopanel (Phase 2's seed); #2 custom endpoints (Phase 5); #37 cluster admin routes; #157/#158/#159 consumer-triggered P3.
- #181 and onwards follow the discipline above: a partial issue is opened only when the phase above it becomes real.
