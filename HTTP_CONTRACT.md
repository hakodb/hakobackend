# HTTP Translation Contract (wire protocol)

The only surface SDKs/clients ever see. Whatever driver sits behind it
must produce exactly the same behavior.

## 1. Path rule: even/odd (legacy backend parity)

`/api/collections/{*path}` — even segment count = document, odd = collection
(`hakobackend_core::parse_collection_path`, parity-tested against the legacy `getPathInfo`).

### Subcollection convention (issue #45)

Slash paths are literal collections: `posts/p1/revisions` is stored as-is
(identity `stored()`), distinct from any flat `posts_revisions`. Legacy data
migrated 1:1 under flat names is invisible to slash-path clients and vice
versa — normalize at migration time, not at serve time (no silent aliasing;
no strict-mode rejection either, which would break migrated datasets that
mix both shapes during transition).

Reads on odd-segment paths try doc + dotted field descent before the
subcollection list (§18): a present same-named field beats the subcollection.
Never store a field and a subcollection under the same name.

Policy resolves exact → `*` wildcard → root first segment → `[defaults]`;
`posts/p1/revisions` is governed by `posts` rules unless a fuller pattern
exists. Multidb: the dotted `db.` prefix rides inside the first segment
literally (`akademik.posts/*/revisions` is a valid pattern).

## 2. Endpoint → policy → driver table

| HTTP | Policy slot | Trait call | Status |
|---|---|---|---|
| `GET` document / collection+`?options=` | Get / List | `get` / `list` + per-doc filter | 200 / 404 / 400 (malformed options) |
| `GET /api/collections` | List (per-collection filter, issue #47) | `list_collections` | 200 |
| `GET /api/health` | — (ungated, LB hot path: static bytes, no storage touch) | none | 200 `{"db":"hakodb","status":"ok"}` |
| `GET /api/ready` | — (ungated, LB/K8s) | driver answers | 200 `{ready:true}` / 503 |
| `GET /api/__wstats` | — (ungated diagnostics; 404 unless `UB_WSTATS=1`) | handler-stage timings, 1/16 sampling | 200 / 404 |
| `POST` collection | Create | `insert` (empty id filled by driver) | 200 / 400 (wrong route kind) |
| `PUT` document | Update | `set(merge=false)` = full replace | 200 / 400 |
| `PATCH` document | Update | shallow merge; **404 when absent** (use PUT to create) | 200 / 400 / 404 |
| `DELETE` document | Delete | `delete` (returns prev) | 200 / 400 |
| `POST /api/batch {operations[]}` | per-op (see §8) | one `run_transaction` (atomic) | 200 / 400 / 500 `{error}` |
| `POST /api/transaction {operations[]}` | per-op (see §8) | one `run_transaction` (atomic) | 200 / 400 / mapped `{error, code}` |
| `GET /api/collectionGroup/:name?options=` | List + per-doc Get | fan-out over matching collections | 200 / 400 |
| `POST /api/join/{collection} {options?, join:{collection, on_outer, on_inner?, mode?: keyed\|hash\|reference, fields?[]}}` | List (outer) + per-doc Get (both sides) | native engine lanes on hako/cluster (keyed needs an inner-field index; hash/reference need none), capped gateway reduce elsewhere; rows `[{outer:{id,…}, inner:{id,…}}]` (unmatched outer rows excluded; `limit`/`offset` slice joined rows; cursor options rejected) | 200 `[{outer, inner}]` / 400 / 403 |
| `POST /api/aggregate/{collection} {options?, group_by?, aggregations[]}` | List | native count/sum/avg/min/max + `count_distinct` (engine ≥0.26.10) where supported; `group_by` → rows `[{key, <agg>: value}]` (docs absent the group field are excluded; present `null` groups under `null`; the hako/cluster drivers serve grouped requests on the engine's general native lane (all ops + filters, hakodb ≥0.25.8; >1M groups is a loud 400); the TTL decorator deliberately gateway-reduces for expiry exactness) | 200 / 400 |
| Any method `/api/alias/...` (see §14) | TARGET's slot | redispatch to target, same driver call | target's statuses / 404 (no match) |
| Error | — | `AppError::status_code` (403/404/400/500) + `code()` | body `{error}` (`{error, code}` on writes) |

## 8. Batch + transaction (legacy server.ts:392-603 parity)

One op = `{type, collection, id, data?, options?}` (`id` required).
Type mapping: `get`→Get, `delete`→Delete, `update`→Update (errors when
absent), `set`→Create/Update by existence (honors `options.merge`),
`add`→forced merge-create; transaction maps unknown types by existence,
batch treats them as creates. Gates run per op against the existing doc
(or the incoming one for creates); collections are created only after
their gate passes. Then the whole write set applies in ONE driver
`run_transaction`: all or none, reads inside observe the batch's own
writes. Doc ids are **per-collection** everywhere, batch/tx included
(#136): the same id in two collections stages independently (no
cross-collection staging collision), an absent-read in one collection
is not shadowed by the same id existing in another, and resurrecting a
soft-deleted id after a delete in the same batch transaction behaves
like a sequential put-after-delete. Result shapes: batch → every op `{id, success}`; transaction →
`get` returns the doc (or null), writes return `{success: true}`.

## 3. Indexes (§index)

| HTTP | Policy slot | Trait call | Status |
|---|---|---|---|
| `POST /api/indexes {collection, fields[], name?, unique?, sparse?, kind?}` | Update | `create_index` | 200 `{success, index}` / 400 |
| `GET /api/indexes?collection=` | List | `list_indexes` | 200 / 400 |
| `DELETE /api/indexes?collection=&name=` | Update | `drop_index` | 200 `{success}` / 400 / 404 |
| `PUT /api/schema/{collection} {fields:[{name, kind, required?, default?}]}` | Update (fields-ruled denied) | `set_schema` (engine gate; kinds: string/int/float/bool/null/array/map/bytes/timestamp/any) | 200 `{success, schema}` / 400 / 403 / 501 (non-hako drivers) |
| `GET /api/schema/{collection}` | List | `get_schema` | 200 schema / 404 / 501 |
| `DELETE /api/schema/{collection}` | Update (fields-ruled denied) | `clear_schema` | 200 `{success}` / 501 |
| `GET /api/schemas` | List (per name) | `list_schemas` (names filtered by caller's List) | 200 `[names]` / 501 |

Schema semantics (#156, hako/cluster only): declarations constrain only named top-level fields (undeclared stay free); writes missing a `required` field or carrying a mismatched `kind` are rejected (400, batch-atomic); `default` fills **missing** fields on write and is persisted with the document (present values are never overwritten); enforcement is non-retroactive (existing documents are not re-validated); schemas persist across restarts (engine `schemas.json`).
| `POST /api/collections/<coll>/index {name, fields}` (legacy) | Update | `create_index` | 200 `{success: true}` |
| `POST /api/vector-index {collection, field, dim, metric?}` | Update | `create_vector_index` | 200 `{success, index}` / 400 |
| `POST /api/vector-search/{collection} {field, query[], k?, metric?}` | List | `vector_search` | 200 `[{id, score, doc}]` / 400 |
| `POST /api/vector-search-batch/{collection} {field, queries[][], k?, metric?}` | List | `vector_search_batch` (one hit list per query) | 200 `[[…], […]]` / 400 |
| `POST /api/vector-search-text/{collection} {field, text, k?, metric?, filters?, max_distance?}` | List | embed + `vector_search[_filtered]` (#130) | 200 `[{id, score, doc}]` / 400 (not configured) / 502 (embed service) |
| `POST /api/hybrid-search-text/{collection} {text_field, text, vec_field, k?, rrf_k?, filters?}` | List | embed + `hybrid_search[_filtered]` (#130) | 200 `[{id, score, doc}]` / 400 (not configured) / 502 (embed service) |
| `POST /api/explain/{collection} {options}` | List | `engine_explain` (driver plan report JSON) | 200 / 400 / 501 (no native explain) |
| `POST /api/hql {script, params?}` | per-statement (see §5 HQL) | `hql_classify` + `hql_execute` (hako/cluster native; others 501) | 200 `[rows]` / 400 (parse/plan/caps/names) / 403 (gate) / 501 / 503 (read-only mutations) |
| `POST /api/traverse-index {collection}` | Update | `create_traverse_index` | 200 `{success, index}` / 400 |
| `POST /api/traverse-search/{collection} {start_id, direction?, edge?, max_depth?, k?, via?, weight?}` | List | `traverse_search` | 200 `[{collection, id, depth, cost, doc}]` / 400 |
| `POST /api/edge-index {collection}` | Update | `create_edge_index` | 200 `{success, index}` / 400 |

- `kind`: `simple` (default, exactly 1 field), `composite` (>1 field, requires
  `supports_composite`), `fts` (1 field, requires `supports_fts`), `vector`
  (rejected at the generic endpoint — needs dim+metric via `/api/vector-index`),
  `traverse` (rejected at the generic endpoint — needs no field, via `/api/traverse-index`).
- Vector contract: over HTTP a vector field is a JSON array of numbers.
  `metric`: `cosine` (default) | `l2` | `inner_product`. `dim` 1..=4096,
  `k` 1..=1000 (default 10). Create accepts HNSW knobs `m`,
  `ef_construction`, `ef_search` (0 → 400, never silently clamped;
  engine-internal clamping of nonzero values still applies).
  Search accepts admission `filters` (the `?options=` filter subset —
  applied BEFORE rank truncation, so filtered results are full-k) and
  `max_distance` (exact-distance cap, lower is nearer on every metric);
  hybrid search accepts the same `filters`. Readiness:
  `GET /api/vector-index?collection=&field=` → `{collection, field, ready}`
  (poll instead of blind-retrying searches; create responses also carry
  `ready`).
  Scores are exact metric distances (lower is nearer) on every driver.
  Serving: hako = native index (ANN/exact); other drivers = gateway exact
  scan, capped at 50k docs (past the cap: 400, use the hako driver).
  Text variants (#130): when `[embed]` is configured (`url`, optional
  `dim`, `timeout_ms`; token from `UB_EMBED_TOKEN` env only), the
  `*-text` endpoints embed the query server-side via an external
  embed-srv (`GET /dim`, `POST /embed`, e.g. hakomemory-embed-srv) and
  dispatch through the identical validation/policy/lanes as the numeric
  endpoints — policy is checked before embedding. A configured `dim`
  disagreeing with the service fails boot; an unreachable service at
  boot warns and the text endpoints 502 until it responds. Wrong-dim
  or non-finite embeddings are rejected (502), never forwarded. Without
  `[embed]`, text endpoints return 400. Search-only in v1 (no
  embed-on-write).
  Drivers without native support reject create clearly (400, never silent).
- **Write order matters (hako): create the vector index BEFORE writing.**
  Pre-index docs land as plain arrays and stay unindexed (only Binary
  LE-f32 encodes index); post-index writes encode automatically. A second
  vector field on the same collection coexists.
- Graph contract: refs are native (`{"__ref__": "col/id"}` revives on
  write — no encoding step). `direction`: `outgoing` (default) |
  `incoming` | `both`; `edge`: single field or omitted (any ref field);
  `max_depth` 1..=32 (default 10); `k` 1..=1000 (default 100). Hits ride
  BFS order with per-hop `depth`. Serving: hako only (backlink index);
  other drivers reject create + search clearly (400, never silent —
  reverse hops without an index are unbounded scans).
- Graph Phase B: `POST /api/edge-index {collection}` registers an edge
  collection (tracks it + `_from`/`_to` lookup, all existing machinery).
  `traverse-search` accepts `via` (edge collection) + `weight` (numeric
  prop) for cost-ordered Dijkstra; hits carry `cost` (BFS: hops).
  Missing/non-numeric weights count 1.0, negatives clamp 0.
- Graph predicates/projections (#105): `traverse-search` (and
  `simple-paths`) accept `node_match {field,value}`, `edge_match
  {field,value}`, `edge_type {field?,value}` (field defaults `type`),
  `include_path`, `include_via` — hits then carry `path`
  (`"col/id"` chain) and `via` (edge doc per hop, `null` for inline).
  `POST /api/simple-paths/{collection}` enumerates simple paths.
  `POST /api/graph-analysis/{collection} {analysis}` with
  `components|cycle|topo_sort|degree|communities` answers from the
  spec'd adjacency (`direction/edge/via/weight` + predicates as above).
  `POST /api/subgraph` accepts `project_fields` (node docs keep only
  those fields). All hako-native; other drivers reject 400 clearly.

- `kind`: `simple` (default, exactly 1 field), `composite` (>1 field, requires
  `supports_composite`), `fts` (1 field, requires `supports_fts`).
- `unique`: honored where the driver supports it; otherwise a clear 400 (never silent).
- `sparse` (#157): only with `unique: true` (400 otherwise — sparse is inert
  for non-unique indexes in the engine). Docs where any indexed field is
  absent or null are not indexed/claimed: any number of field-less docs
  coexist, present values stay unique, and the flag round-trips in the
  index info (`sparse: true`). SQLite/Postgres implement it as a partial
  unique index; MySQL has no partial indexes but its NULL-distinct unique
  semantics already give the same observable behavior; on hako the
  shadow-registry enforcement treats absent/null as unclaimed (SQL NULL
  parity) and the flag is persisted with the unique declaration.
- `name` optional; drivers without naming (HakoDB) auto-generate deterministically
  (`field`, `composite(a+b)`, `fts(body)`).
- Drop: hako drops natively (all kinds; engine drop is idempotent, the
  gateway resolves the adapter-visible name and 404s unknown names).
  Drivers declaring `supports_drop_index: false` reject clearly (400).
- **Query coverage rule (measured, PERFORMANCE_NOTE §8): nothing is
  automatic.** `auto_provision` creates collections + only the `[[indexes]]`
  you declare; no index is ever inferred from query patterns. A filtered or
  ordered query without a matching index is a full scan + full decode
  (~10ms/2000 docs on hako; 224 rps order-only). Declare indexes for every
  field you filter or sort by: `simple` on the sort/filter field (ordered
  scans + point lookups), `composite` with the equality field(s) first and
  the sort field last (filter+order in one walk). Measured: simple index on
  the sort field took order-only 368→2096 rps, eq-filter 1076→2395 rps.
- Legacy-shim exception: a collection genuinely named `index` as the
  last segment is NOT hijacked — use the new `/api/indexes` form.

## 4. FieldValue atomics + stamps (legacy `__type__` wire, unchanged)

A value of `{"__type__": <op>, ...}` is a sentinel, resolved gateway-side
for every driver. Top-level update keys may be dot-paths (`"a.b.c"`).

| Sentinel | Create/replace | Merge (PATCH) |
|---|---|---|
| `{"__type__":"serverTimestamp"}` | ISO-8601 UTC now | set to now |
| `{"__type__":"increment","n":2}` | `2` | current + 2 (ints stay integral) |
| `{"__type__":"arrayUnion","elements":[...]}` | the elements | append missing (JSON deep-equal) |
| `{"__type__":"arrayRemove","elements":[...]}` | `[]` | remove matching (JSON deep-equal) |
| `{"__type__":"deleteField"}` | key dropped | key removed (dot-path aware) |

Nested sentinels (inside objects/arrays of plain values) resolve deep.
Every create stamps `createdAt` + `updatedAt` (user values win); every
rewrite preserves `createdAt` and refreshes `updatedAt` (ISO-8601 UTC).

## 5. Universal query (`?options=` JSON)
`filters[]` (`field`, `op`, `value`), `or_groups[]`/`not_groups[]`/`not_or_groups[]`
(groups of filters: or = any filter in any group matches; not = every
group is FALSE under three-valued evaluation — a value predicate over
an absent field is UNKNOWN and rejects the row, presence predicates
are decided on absent fields; an empty not-group excludes every row; not_or = the same three-valued
negation over OR-combined groups),
`elem_match[]` (`{field, filters}` — some array element
matches all sub-filters; `""` sub-field = the element itself), `fields[]`,
`orderBy[]`, `limit`, `offset` (new, HakoDB-style),
`startAt/startAfter/endAt/endBefore` (array bounds = composite tuple
cursors over multi-field `orderBy`, lexicographic),
`use_index`/`require_index` (engine ≥0.26.10 planner hints by index
name; honored on the hako/cluster drivers, `require_index` fails
closed where unsupported, `use_index` is a preference there).
Wire operators = legacy symbolic
(`== != > < >= <= array-contains array-contains-any in`) — word forms
(`eq gt …`) also accepted. Cursors = bound values on `orderBy[0]` (or `id`);
sort direction ignored (legacy parity); missing field + cursor = dropped.
HakoDB word/text operators are contract as of #84: `match` (whole-word,
case-insensitive), `match-prefix`, `contains` / `starts-with`
(case-sensitive), `not-in` (engine non-array quirk included), and
`array-all-eq`. SQL drivers push down the text ops exactly; `match`/
`match-prefix` are served by a capped in-memory scan (≤50k docs, loud
400 above — FTS tokenization differs from engine word matching, #120);
the hako driver serves them natively (FTS index accelerates `match`).
**Absent-field rule (#85, engine 0.25 unified-match):** a missing field
fails *every* value operator — `Ne`/`NotIn` included (previously true);
a present `null` is a value and compares normally. Inside `not_groups`
the same rule makes a value predicate over an absent field UNKNOWN,
which rejects the row (#135 adopted the engine's three-valued NOT;
presence predicates inside NOT-groups are decided on absent fields).
The remaining 0.25.x ops are contract as of #96: `between` (inclusive
`[lo, hi]`), `is-null`/`is-not-null`/`exists` (presence ops; absent is
never null), `like` (anchored SQL pattern), `ends-with`. Since hakodb
0.25.7 the presence/like/ends operators are native in the engine
(#502/#507) and the hako driver serves them on the native lane (the
pre-0.25.7 driver-side emulation was retired in the 0.25.7 bump,
PR #133). The 0.26.x element-wise ops are contract as of #179:
`array-contains-all` (array contains every listed value; empty operand
list never matches) and `array-all` (operand `{"op": "<element-op>",
"value": <rhs>}` — every element satisfies the element predicate;
non-array/empty doc arrays never match; the element op may itself be a
wire op, recursively on hako). SQL drivers push `array-contains-all`
down natively and support `array-all` for scalar/presence element ops
(`== != > >= < <= in not-in between is-null is-not-null exists
contains starts-with ends-with like`); nested array/match element ops
reject loudly (400) on SQL drivers and run natively on hako.
**NULL ordering (#613, adopted with 0.26.0):** ordering operators
compare across types by type weight (`null < bool < number < string <
array < object`), so `gt: null` matches every present non-null value,
`gte: null` every present value, `lt: null` nothing, and `lte: null`
present-nulls only — on every driver. Reference semantics:
`hakobackend_core::conformance::{doc_matches, sort_and_limit, matches_cursor}` —
native drivers translate, the rest emulate with the same helpers
(identical results).

**HQL (`POST /api/hql {script, params?}`):** the engine command language
(SELECT with point reads, expressions, aggregates/grouping, JOIN, TRAVERSE/
MATCH/NEAR/HYBRID, INSERT/UPSERT/UPDATE/DELETE, BEGIN/COMMIT/ROLLBACK)
executed in-process by the hako/cluster drivers; other drivers answer 501.
`params` is a JSON object for named `$name` bindings or an array for
positional `$1, $2, ...`.
**Two-layer close (#211):** server config `hql_enabled = false` (or
`--no-hql`; default true) answers **404** for every caller regardless of
policy — reloadable via `/api/admin/reload`, indistinguishable from an
unmounted route. The policy `[hql] execute` rule gates callers before
classify (403). The global rule is the **floor for every database**; a
per-database rule may only **tighten** it (#220): the effective permission
is global **AND** per-db, so a per-db rule never widens the global one and
two `claim:` rules on different fields must **both** hold. Absent global
rule = allow (back-compat) and a named db without its own rule inherits the
global one. The per-db rule lives in that database's own policy file
(`[databases].app1 = { data = ..., policy_file = "app1-policy.toml" }` with
`[hql] execute = ...` inside it) or in the global file as
`[db_hql."app1"]`; two sources for the same db refuse to load (loud
collision — never a silent override). Only caller-only rules
(`public|auth|deny|claim:<field>=<values>`
without strips) load — doc-bound kinds (`fields:`, `claim:uid=self`)
and strip tails reject loud at load. Scope-bounded service keys never
execute HQL (their scopes bind them to REST collection slots); unscoped
keys fall through to the rule like ordinary authenticated callers. The
script is classified with the engine parser before anything runs: read
commands take the List gate (point reads are Get-filtered per row like list
reads), INSERT/UPDATE/DELETE take their write gates, and field-scoped write
rules are refused (use REST for field-controlled writes) — as are
strip-guarded write slots (`claim:... !field`: REST silently drops the
stripped fields from writes, engine-level writes cannot be stripped here).
Mutation scripts answer 503 in read-only mode, like every REST write.
**The SQL surface (engine 0.26.4):** `SELECT` also answers the aggregate
commands (`COUNT(*)`, `SUM(x)`, …), the grouped form (`GROUP BY` with
`HAVING` over the groups) and `SELECT DISTINCT` (one row per distinct
projection). `JOIN <outer> <inner> ON <outerF> = <innerF|_id>` is the
engine's keyed join: the outer side is scanned, the inner side is looked up
by its document id or by an indexed field (the engine refuses an unindexed
inner field). `UPSERT INTO <collection> ID <id> CONFLICT <field> VALUES
{…}` inserts the document, or updates the one that holds the conflict
target's value. The gates follow the shape, not the keyword: a **JOIN reads
two collections**, so **both** sides take the List gate and a denied side
refuses the whole join (403) — a joined row is not a document, so it is never
Get-filtered per row and a multi-collection script's unrestricted-Get rule
applies. An **UPSERT writes**, so it takes **both** the create and the update
write gate (a slot that may create but not update refuses it — the conflict
branch would write) and it is refused in read-only mode (503) like every
other mutation. The upsert's document id passes the same name-charset
validation as an INSERT's, and the unique-index refusal above covers it too
(engine-level writes bypass the adapter's uniqueness claims).
Every statement's collection name and literal document id pass the same
name-charset validation as REST routes (400); parameter-bound INSERT ids
are validated when bound. Multi-collection
read scripts require unrestricted Get rules on every read collection.
Scripts are capped (64 KiB, 100 statements, 10k result rows; loud 400 past
any cap). Mutations against collections with a unique index are refused
(400): engine-level writes bypass the adapter's uniqueness claims, so REST
writes own that path — reads are unaffected. Schema violations from HQL
writes are 400, matching REST. Every execution (success, gate denial, or
error) emits an `hql.exec` audit event with caller, statement/row counts and
outcome — never parameter values. Rows are
`[{id, ...fields}]`; absent projected fields are omitted, never null-filled.
Parse/plan failures are 400; runtime failures are scrubbed 500s. A
transaction (`BEGIN` ... `COMMIT`/`ROLLBACK`) runs as one session inside the
single request — there is no cross-request HQL session on HTTP.
Parameters bind as typed values at evaluation — they are never spliced
into the script text — and can only occupy value positions (never
collection or field names), so a bound value cannot change what a
statement targets; classification and execution parse the same text with
the same parser, and every statement is gated before anything runs.
Post-filtering never changes the engine plan: the engine filters, orders
and limits as written (indexes and `LIMIT` push down), and the gateway
re-checks each returned row against Get in memory — per-row rule
evaluation over returned rows, no extra reads — skipped entirely (rows
pass through uncopied) when Get admits every document for the caller.
The check sees the projected row; every current rule kind decides on the
caller and the document id only, so projection cannot change the outcome
(expressions still evaluate inside the engine over full documents —
timing/error side channels of evaluation-before-filtering remain, see
SECURITY_RULES). HQL writes run at the engine layer: they keep engine
schema enforcement but skip REST-handler concerns (gateway stamps,
atomics sentinels, field strips, coalescing, TTL stamping) — use REST
when those matter. Without an explicit `BEGIN`, a multi-statement script
is not atomic across statements.

**Collection listing** reports leaf collection names: a nested collection
appears by its full path (e.g. `posts/<id>/revisions`), and a collection
whose documents are still pending in memory is listed too.

## 6. Auth & admin

`Authorization: Bearer …` else `__Host-ub_at` cookie → `Extension<Option<AuthContext>>`.
No token / failed verification = anonymous (policy speaks; 401 vs 403 see AUTH_CONTRACT).
`/api/admin/reload` is locked behind `admin_uids` (UID allowlist).
User administration (#249, Phase 3 of #186; same gate, local provider only):
`PATCH /api/admin/users/{id}/attrs {"<identity.attrs field>": "<string>"}` —
sets/clears allowlisted attrs on a local user doc (`{id}` raw local id or
`local:`-prefixed uid; empty string/null clears; values must be strings).
Non-allowlisted fields (incl. `password_hash`, always), empty bodies and
non-string values 400; missing user 404; non-admin 403. The response echoes
the applied attrs; every call audits `admin.user.attrs` (actor, target,
field NAMES only — never values). Claims land at the target's next
login/refresh. Registration stays claimless; the offline direct-DB edit
remains the break-glass path.
Engine admin (#100, same gate, `?db=` supported): `GET /api/admin/engine/stats`,
`GET /api/admin/engine/effective-config`, `GET /api/admin/engine/indexes-ready`,
`GET /api/admin/collection-stats?collection=`,
`POST /api/admin/collection/drop|rename|reset {collection[, new]}`,
`POST /api/admin/backup {dest}` (dest must sit **outside** the data dir —
backup copies the whole root tree), `POST /api/admin/compact {collection?}`,
`POST /api/admin/vacuum {collection}`, `POST /api/admin/flush`.
`POST /api/admin/flush` persists the driver's write-behind buffer (the WAL +
the segments) — the durability boundary the reload and the shutdown also
use. For the cluster driver it fans out to **every** member (the replicas
buffer their own writes, and the socket tailer only ships flushed bytes).
Drivers without engine-admin support answer 501 on every one.
Audit read (#159, same gate): `GET /api/admin/audit?ev=&actor=&limit=` —
newest-first window (max 1000, default 100) over the bounded in-memory
ring (10k entries) that mirrors the journald audit stream: entries
admitted by `audit_level` (off|auth|all) are stored exactly as emitted,
`[{ts, ev, ...fields}]`. Filters: `ev` exact event string, `actor`
matches the entry's login/uid/admin field. Non-numeric `limit` = 400.
Cluster admin (#37, same gate, `?db=` supported; hakocluster driver only,
others 501): `GET /api/admin/cluster/info` →
`{members, writer_index, epoch, read_counts[], peer_count}` (`peer_count` =
live socket peerings — 0 means the mesh is not actually connected;
`epoch` is an in-process promotion counter for humans, **not** a fencing
token), `GET /api/admin/cluster/health` → `[{index, lag_versions, healthy}]`
(drives the lag-guard recomputation before answering; the server also
ticks it every 30s for hakocluster databases so ejection works unattended),
`POST /api/admin/cluster/promote {index}` → `{epoch}` (serialised in the
driver; out-of-range/tailer index = 400).
`POST /api/admin/policy/eval` (#35, same gate) is a pure, read-only policy
diagnostic — no driver access: body `{collection, method, uid?, claims?, doc?, data?}`
(`doc` = `{"id": ..., ...fields}`, `data` = new-data payload for the fields gate)
answers `{collection, policy, method, allowed, rule_is_fields, strip_fields, fields_allowed}`
(`fields_allowed` is `null` when neither `data` nor `doc` is given).
In-database config sections (#68, same gate): `GET|PUT|DELETE
/api/admin/backend/{section}` with `section` = `policy` | `aliases` |
`service`. The `__backend` collection is reserved on the data plane (`__`
prefix → 403), so these docs are managed here only; writes are validated
at write time and applied by `POST /api/admin/reload` (the answer says
`{"stored": …, "apply": "POST /api/admin/reload"}`). The default database
holds the global scope; `?db=<name>` addresses a **named** database's own
scope — every section has one (#223 for `policy`, #229 slice 2 for
`aliases` + `service`; an unknown name = 404). A per-db policy doc is
validated like a per-db policy file: only `[collections.*]`, `[defaults]`
and `[hql]`, a global-only section is 400. A per-db aliases doc may not
pin another database; a per-db service doc's scopes must be db-pinned to
that database. The full lattice (which source wins per scope and
section, the loud naming of an overridden file, the rollback path) is in
§16.
`/api/admin/config` (issue #34) is gated the same way and returns the
*resolved* config (file + flags + env precedence), secrets redacted:

```json
{
  "config_path": "/etc/hakobackend/hakobackend.toml",
  "source": "file+flags",
  "config": { "driver": "hako", "max_batch_ops": 1000, "...": "..." },
  "secrets": {
    "service_keys": 2,
    "file_sign_secret": "[set]",
    "local_jwt_secret": "[unset]"
  }
}
```

Reload answers JSON instead of plain text:

```json
{
  "ok": true,
  "message": "reload ok: driver=hako data=./data auth=off",
  "applied": ["max_batch_ops", "read_only"],
  "requires_restart": ["admin_uids"],
  "watched": ["/etc/hakobackend/hakobackend.toml", "/etc/hakobackend/policy.toml"]
}
```

`applied` / `requires_restart` come from diffing the config the running
state was built from against the newly resolved one; a key reload cannot
touch stays in `requires_restart` on every later reload until a real
restart. `watched` lists paths whose *content* is re-read even when the
path did not change (the policy file is re-read by mtime; the config and
auth files on reload). Failure semantics are unchanged: fail-closed, old
config retained, `400` with an error string.

**The reload does not reopen the driver.** The running engine keeps the
write: a second instance on the same data dir is a second writer (the
storage engine forbids it), and the outgoing instance stays alive behind
the background tasks — when it is finally dropped, its `Drop` rewrites the
WAL from its own **stale** state, so every write that came after the
reload was lost (#235). So the engine-identity keys (`driver`, `data`,
`databases`, `sync_serve`, `sync_peer`, `ttl_sweep_secs`,
`cluster_tailer`, `engine`, `cluster`) are reported under
`requires_restart`: **an engine-level change needs a restart**, and the
reload says so instead of pretending it applied it. Everything else (the
policy, the aliases, the service keys, the limits, the auth chain, the
indexes, the realtime caps, the scalar knobs) rides the reload as before.

The reload still **flushes** the live engines: the apply step is a
durability boundary, so writes accepted before the reload are persisted
(documents and `__backend` config sections alike). A driver that cannot
flush (SQL engines commit on their own) is a no-op; a flush failure is
logged and the reload continues.

The **exit** is a durability boundary too (#234): the engine's
write-behind buffer never reaches the WAL on its own, and the engine's
`Drop` does not persist it — a document written just before a graceful
stop was gone after the next boot. So the shutdown drains the coalescer's
pending writes and flushes every open database before the process ends
(bounded: a stuck flush is logged and the exit continues — the operator
has to know the last writes may be lost). A driver without a write-behind
buffer (SQL engines commit on their own) is a no-op, with no noise.

`/api/auth/*` see AUTH_CONTRACT (local BFF, GitHub OAuth, DPoP).

## 7. Realtime (WS + SSE)

Three lanes feed the same per-subscription snapshot pipeline (first
event wins, lanes converge idempotently — no duplicates):

- **Bus (fastest):** every committed gateway write emits after commit
  (legacy `triggerLocalChange` pattern — zero DB cost). External or
  foreign writes are invisible here by design. Covers single writes,
  batch/transaction ops, user creates (auth), and coalescer flushes
  (full doc, never partial bodies).
- **Driver push:** hako watch, one per
  collection shared by all watchers; lagged receivers resync.
- **Poll (always on):** one `list` per collection per 2 s tick shared by
  all polling watchers; catches external writes and heals anything the
  faster lanes missed. Candidate-removes are verified with a targeted
  `get` (a stale tick can no longer resurrect-then-drop), and a failed
  `get` keeps the entry (transient driver errors no longer wipe
  snapshots).

- `GET /ws` (upgrade): `subscribe{key, collection, options?, group?, token?}`,
  `unsubscribe{key}`, `ping`, `auth{token}` messages; `ready{key}`,
  `change{key, kind: add|change|remove, doc}`, `error{key?, message}`, `pong` replies.
  100 subs/connection cap; messages >1 MB close the connection.
- `GET /api/stream/<collection>?options=&group=&token=` → `text/event-stream`
  (`event: change`, 15 s keep-alive). Bearer/cookie token preferred;
  `?token=` fallback (lands in the URL — TLS only).
- Delivery semantics = snapshot + full filter/cursor (legacy changeHandler parity);
  `List` gate at subscribe, `Get` per document. No initial burst (clients GET first).
- Realtime guards: snapshot capped at 5.000 docs (400 with a narrow-with-filters
  hint past it); deliveries capped at 200/sub/sec (overflow resyncs, never queues).
- Watch drivers (HakoDB) = push with lagged resync; others = shared poller
  (one list per collection per 2 s tick no matter the watcher count;
  single-instance; Redis fan-out for multi-instance to follow). Groups: `/name` suffix or `_name`.

## 8. TLS
`--tls-cert/--tls-key` (PEM, both required) → rustls + HSTS
(`max-age=31536000; includeSubDomains`). DPoP `htu` scheme + `Secure` cookies
follow automatically. Neither = plain http. Port/listen changes need a restart
(reload covers DB/auth/policy/limits/indexes, not sockets).

## 9. Performance posture

- JSON responses are gzip-compressed, except the live streams (`/api/stream`,
  `/ws` — compression would buffer flushes and add event latency).
- Ctrl+C / SIGTERM drains in-flight requests before sockets close
  (TLS and plain paths alike); subscriptions abort with their tasks.

## 10. Single user (no tenants)

One backend serves one namespace: collection names pass through unchanged.
Policy is one global file evaluated on those names for CRUD,
batch/transaction, indexes, aggregates, collection groups, and WS/SSE
subscriptions. Multi-tenancy (if ever needed) lives OUTSIDE this backend.

- Internal `__*` collections are never addressable over HTTP, even
  under an open policy. The `__` prefix is the server's reserved
  namespace (issue #11): user collections MUST NOT use it. The charset
  gate legally allows the name, so enforcement is a 403 ("reserved __
  prefix") on every verb — names created out-of-band (legacy imports,
  direct driver access) stay unreachable by design, not by accident.
- Admin endpoints (`/api/admin/*`) require a UID in `admin_uids`
  (config/flag, repeatable) — UIDs, not roles.

## 12. Auth model (single-user)

- Callers are anonymous or carry a verified token (`AuthContext.uid`,
  e.g. `local:root`). Policy rules: `public` (anyone), `auth` (any
  authenticated caller), `deny` (nobody).
- Admin: `is_admin` = caller UID in `admin_uids`. No roles, no owner
  checks, no tenant claims anywhere in the stack.

## 13. Browser portal (removed)

The server-rendered portal was deleted with the tenant system. The
JSON API is the only interface; policy is managed via file +
`/api/admin/reload`.

## 11. TTL + unique + coalescing

- **TTL**: a numeric `__ttl_at` (microsecond epoch, same clock as `_time`)
  marks expiry. Expired docs read as missing everywhere (`get`/`list`/
  `count`/subscriptions); a 5-minute sweeper deletes them (emitting normal
  `Remove` events), 100 per collection per pass. Docs without the field
  are immortal — zero behavior change.
- **Unique**: `create_index` with `unique:true` (simple single-field).
  SQL drivers enforce natively (constraint → `already-exists`); hako
  enforces via shadow `__uniq_{coll}` docs inside the same serializable
  tx (concurrent duplicates cannot both commit). Missing values exempt.
  Creation backfills (#192): documents predating the index are claimed
  at creation time, and historical duplicates reject creation loudly
  (400) on every driver instead of leaving enforcement blind.
- **Coalescing** (opt-in `--coalesce-writes`): eligible PATCH bodies
  (plain top-level keys, no `__type__` sentinels) merge per doc over a
  100 ms window; one stored write per window, GETs overlay pending
  bodies. Atomic PATCHes bypass. Acks happen at merge time; flush
  failures log + retry (10×), SIGKILL can lose one window.
  Full evaluation (exactness argument, measurements, limits):
  `COALESCING_NOTE.md`.

## 14. Path aliases (`/api/alias/...`, issue #5)

Owner-declared rewrites for regular endpoints (no scripts): an alias
maps one client shape onto one target path + query, e.g.
`/api/alias/students/:sid/:pin` → `/api/collections/students` with an
`options={...}` envelope substituting `{sid}`/`{pin}`. Declared in
`[[aliases]]` (config file, hot-reloaded like policy).

- Match: exact segments + `:param` captures only (no regex). Query
  templates substitute `{name}` captures; the request's own query MERGES
  (request wins on collision). First declaration wins.
- The rewritten request re-enters routing, so auth, policy, limits and
  realtime see the TARGET exactly like a direct call (policy evaluates
  the target — one rule surface). Bodies byte-identical to direct.
- Load-time guards (fail-closed, refuse to boot): pattern must start
  with `/api/alias/`; target must stay under `/api/` and must not chain
  into `/api/alias/`; every `{name}` must resolve to a capture;
  duplicates refused. Realtime lanes (`/ws`, `/api/stream/*`) and the
  auth/admin lanes (`/api/auth/*`, `/api/admin/*`) cannot be targets
  (redispatches run without the strict auth limiter and long-lived
  subscriptions cannot survive a redispatch).
- Per-db entries (#165, multidb §16): an optional `db = "app1"` on a
  declaration scopes it to requests resolved to that database (absent
  `?db=` counts as `default`); db-less entries match any db, and the
  same pattern may repeat per db (duplicates refused per
  `(pattern, db)`). Entry selection is orthogonal to a `db=` pin in
  `target_query`, which stays alias-wins + singular at merge time —
  so one pattern can resolve to different targets per database, and
  `{db}` captures can feed the pin (`db={db}`).
- No match = empty 404 (same as an unknown route).

## 15. Managed files (`/api/files/...`, issue #11)

Byte files on a local volume + metadata docs in the addressed user
collection (no hidden collections, no driver changes). Off without
`file_dir` (uploads 503). One file per doc-id + field (default field
`file`); metadata is an ordinary doc, so policy slots, indexes and
aliases apply unchanged.

- `POST /api/files/{coll}/{id}[/{field}]` — single replace (multipart,
  one `file` part). `POST /api/files/{coll}` — batch (repeated `file`
  parts, auto ids, per-file array back; `file_max_batch`, default 1).
  Upload = Create (new id) or Update (existing) on that collection.
- `GET /api/files/{coll}/{id}[/{field}]` — bytes (Get slot) with ETag
  (content sha), `Accept-Ranges` + single-range 206, 304 on match.
  Metadata needs no new path: `GET /api/collections/{coll}/{id}`.
- `DELETE` — metadata only (Delete slot); bytes reclaimed by the
  sweeper (no refcounting). Emptied docs are deleted whole.
- Signed URLs: `GET ...?sign=<1..=3600>` mints
  `{url, exp}` (needs Get, same as downloading); `?exp=&sig=` consumes
  anonymously (HMAC-SHA256, `file_sign_secret` / `UB_FILE_SIGN_SECRET`;
  off without a secret). TLS-only warning applies, same as the SSE
  `?token=` fallback.
- Guards: per-file cap (`file_max_mb`, default = `body_limit_mb`,
  which hard-ceilings regardless); declared MIME must be allowlisted
  (default images + pdf) AND magic bytes must agree where known;
  `read_only` 503s writes; binary content-types never gzip.
- Crash ordering is pending-meta → bytes → ready-meta; non-ready reads
  404. The sweeper (same interval as TTL) reaps temp files, stale
  pendings and unreferenced bytes (mtime-guarded against in-flight
  uploads). Metadata-without-bytes 404s loudly (repair signal).

## 16. Multidatabase (`?db=`, issue #13)

One backend serves N named databases. `data` is always `default`;
`[databases]` adds extras (name → driver `data`). Absent = single-db,
today's behavior exactly.

- Uniform channel: `?db=` on every route, all verbs (bodies never
  carry db). Absent = `default`. `POST /api/batch?db=akademik` keeps
  today's body shape; cross-db batches are structurally impossible.
- Every driver opens each `[databases]` entry as its own instance
  (own hako dir, sqlite file, DSN, or cluster): `hako`/`sqlite` are
  no longer single-db only (#164). Unknown name on multi-db is 404;
  explicit non-default on a single-db deployment is 400 (teaches the
  rule, never a silent default).
- Policy namespace is dotted (`akademik.mahasiswa`); `default` stays
  bare (existing files keep working). Dots are illegal in collection
  segments, so no subcollection collision. In TOML, quote dotted
  keys: `[collections."akademik.mahasiswa"]`. A `[databases]` entry may
  instead be a table with its own `policy_file` (#172):
  `app2 = { data = "...", policy_file = "./app2.toml" }` — that file's
  collections resolve under the `app2.` namespace (own file wins
  collisions with global dotted sections, loudly logged) and its
  `[defaults]` govern that namespace. A per-db file carries **only**
  `[collections.*]`, `[defaults]` and `[hql]`; the global-only sections
  (`[identity]`, `[performance]`, `[db_defaults]`, `[db_hql]`) are
  **refused loudly** there (#219) instead of being dropped in silence —
  an empty section counts too (presence, not value). That file may also
  carry the HQL execute
  permission for its own database (`[hql] execute = ...`, #220); the
  global file's `[hql]` stays the floor for every database, and the
  global file may declare per-db rules as `[db_hql."app2"]` — two
  sources for one db refuse to load (loud collision). All files
  hot-reload together; a configured file that fails to load refuses boot
  (fail-closed), and with per-db
  files but no global file the default namespace is deny-default,
  never dev-open.
- **In-database configuration documents — the ownership lattice** (#223,
  #229): the `__backend` collection holds one document per **section** per
  **scope**. The scope is the deployment (the **default** database) or one
  named database; the section is `policy`, `aliases` or `service`.

  | scope \ section | `policy` | `aliases` | `service` |
  |---|---|---|---|
  | **global** (the default db) | the default db's `__backend/policy` doc, else the global policy file | the default db's `__backend/aliases` doc, else the file's `[[aliases]]` | the default db's `__backend/service` doc, else the file's `[service]` |
  | **db `<name>`** | that db's `__backend/policy` doc, else its `policy_file` | that db's `__backend/aliases` doc (no file counterpart) | that db's `__backend/service` doc (no file counterpart) |

  One source per (scope, section): the **document wins over the file**, and
  the overridden file is **named in the boot / reload log** (never dropped
  in silence — #219's lesson). The file stays the **bootstrap / rollback**
  source: removing the document + a reload hands the scope back to its
  file.
  - **`policy`**: the default db's doc is the **global** policy (it wins
    over the global policy file — #68); a named database's own doc is
    **that database's** per-db policy — the in-database counterpart of the
    per-db `policy_file`, carrying the same sections (`[collections.*]`,
    `[defaults]`, `[hql]`) and the same rules (a global-only section is
    refused loudly; the global policy stays the floor; a collision with the
    global policy's `[db_hql."app2"]` refuses to load).
  - **`aliases`**: the global set and every per-db set are compiled into
    **one** table, so a duplicate `(pattern, db)` refuses the load
    loudly. The **more specific scope wins** the match (a per-db alias
    shadows a global alias with the same pattern *for that database
    only*). A per-db declaration must not pin another database (`db`
    absent or equal to the owning database); its effective database is
    the **owner**, so a per-db scope never serves another database. The
    global scope keeps the file's semantics (`db` absent → any database).
  - **`service`**: the global key set plus the per-db key sets are merged;
    the request's **target database** decides which sets are consulted (the
    global set always, plus the target database's own set — a key in
    another database's set is not even checked). A key present in two
    scopes refuses the load (one secret, two scope bindings). A per-db
    service doc's scopes must be **db-pinned** to that database
    (`app1.users:read`): a bare scope (`users:read`) would silently mean
    the default database, and another database's scope would bind the
    wrong namespace — both are refused. The scopes must also be
    **non-empty**: a key with no scope is not a scoped service key at all
    (the policy would treat it as an ordinary identity), so it would not
    be bound to its database. A per-db service key is **never an admin
    credential**: it mints a db-scoped uid (`svc:loopback@app1`), so it
    never passes the admin allowlist (`admin_uids` stays file-only) and it
    never reaches a global-scope admin route. The global scope keeps the
    plain `svc:loopback` uid (unchanged) and the file's per-field
    fallback (#68: an absent or empty field leaves the file's value in
    place).

  The admin API owns every scope: `GET|PUT|DELETE
  /api/admin/backend/{policy,aliases,service}?db=<name>` — admin-only,
  validated at write time (the same gate the load applies, so a bad
  document is refused where it is written). Absent `?db=` = the global
  scope; `?db=<name>` = that database's scope; an unknown name = 404.
  A malformed **per-db** document refuses the boot / the reload with 400 —
  it is never skipped (skipping it would silently drop that database's own
  scope). A malformed **global** document is named loudly and the file's
  value stays in charge at boot; a **reload** refuses it with 400 (the old
  world is retained).
- `db` and `?options=` are siblings (envelope stays query-shaping
  only). Alias merge is per-key: `db` = alias-wins (pinned db cannot
  be escaped via the request query), `options` = request-wins.
  Cursors are db-scoped by contract.
- Service-key scopes are database-qualified: a bare scope (`users:read`)
  reaches the default database, a dotted scope (`app1.users:read`) the
  named one. A scope naming a database that is not configured is dead
  config — the boot log names it (#222).
- Realtime lanes partition by database (dotted bus names); WS
  subscribe takes a per-message `db`, SSE reads URL `?db=`.
- Files: metadata lives in the addressed db's collection; bytes are
  content-addressed and shared; the sweeper unions all databases.
- Unknown-db auto-create: SQL drivers (operator pre-creates or a
  follow-up CREATEDB convenience). Each named database opens an
  independent driver instance from its own path — for `hakocluster`
  that means a separate cluster per entry (own comma-separated dirs,
  own `<first-dir>.sync` socket dir); there is no shared cluster
  registry, and reload re-opens all entries.
- Sync flags (`sync_serve`/`sync_peer`, see §20) are single-database
  only: combining them with `[databases]` refuses at boot (#164) —
  peering is one serve path/peers set per process, and instances must
  never share it. Extras never receive sync flags at open.

## 17. Archive moves + lazy residency (issue #21 A)

Hako-driver only; every other driver answers 400 (`driver has no …
support`). `?db=` applies (dotted policy namespace, same as §16).

- `POST /api/relocate {src, dst, ids[]}` → `{moved[], missing[]}`.
  Timestamp-preserving put at dst first, fresh tombstone at src;
  retry with the same ids is idempotent. Policy per id: src needs
  Get+Delete, dst needs Create. Refusals are 400 (same-side,
  engine excluded/local-only/lazy-unloaded sides, unload of
  non-lazy, ids over the batch cap) or 403 (`__` prefix, policy
  deny). Engine-excluded sides can never launder data onto the mesh
  (see hakodb `relocate_refuses_excluded_sides`).
- `POST /api/collections/load {collection}` → `{ok}`. Opens +
  replays + backfills a (usually lazy archive) collection; no-op
  when already loaded. Get gate.
- `POST /api/collections/unload {collection}` → `{ok}`. Flushes
  and evicts one lazy collection (refuses non-lazy with 400).
  Get gate. Data stays on disk; next touch reloads.
- `GET /api/collections/unloaded` → `[names]`. Archive-group
  collections present but not loaded. Names only, ungated like
  the collection list. Static paths win over
  `/api/collections/{*path}`, so alias targets reach these
  exactly like direct calls.

## 18. Projection (issue #21 B)

Field reads without fetching whole docs. Two shapes, one rule:
authorize on the full doc, disclose the subset.

- Field-path GET: `.../coll/id/field` (and deeper
  `.../f1/f2/...` dotted descent, arrays are values, never
  traversed) returns the raw JSON value. Odd-segment paths (3+)
  try doc + descent first, shallowest even doc-boundary first; a
  resolving field wins. Even-segment paths keep exact-doc
  priority and retry as field descent only on miss (nested
  projection under subcollection docs). Anything unresolved
  falls back to legacy behavior (collection list or 404) — so
  the only behavior change is the rare both-present case, where
  a present field beats a same-named subcollection list.
- List projection: `?options={"fields":["a","b.c"]}` strips
  each row after policy filtering (top-level retain, dotted
  paths rebuild their nesting, missing fields omitted,
  `[]` = full doc, `id` envelope always present). Server-side
  on all drivers alike; engine `select` pushdown stays a
  follow-up (it would change what policy field-conds see).
- ETag rides the whole-doc version (projection is a pure
  function of versioned bytes). The coalescer overlay applies
  before projecting, so read-your-write holds inside the
  window.

## 19. Document references (issue #21 addendum 2)

A field holding `{"__ref__":"coll/id"}` is a typed Reference,
not a map: the hako driver decodes the marker on write (top
level and nested, filter values alike), reads surface the
marker, and Eq filters match marker-against-marker. Following
is client-side by default (GET the marker path, then GET the target;
field-path GET returns the marker as-is). Malformed markers
(no slash, empty side) stay plain maps. `__blob__` markers
are never client-mintable over HTTP (offsets are
server-minted during extraction); they pass through as maps.

Optional server-side follow (#107): `?expand=field1,field2` on document
and list GETs embeds a sibling `{field}__doc` holding the target doc
for each named top-level ref field (depth 1; marker untouched). Missing
targets and Get-denied targets omit the sibling — never leak. Without
`expand`, responses are byte-identical to before (no DOM cost paid).

## 20. Backend socket sync (`sync_serve` / `sync_peer`)

The `hako` driver can peer with sibling backend processes over unix
sockets (engine `socket_sync`): snapshots on connect, live tail after.
Flags (CLI or config file, repeatable `sync_peer`):

- `sync_serve = "/run/hakobackend/hako.sock"` — serve this instance's
  database for peers (absent = no serving). Parent dirs are created.
- `sync_peer = ["/run/other/hako.sock", …]` — dial out; retries run in
  the background until peered, so boot order doesn't matter and peer
  restarts self-heal. One dial direction suffices (traffic is
  bidirectional per connection).

Rules: hako-driver only (`hakocluster` refuses both flags — it meshes
itself; SQL drivers refuse them — they need `hako`); unix-only
(fail-closed at startup elsewhere); single-database topology (flags are
global across `[databases]`, see §16); reload swaps peering (stop-then-
replace, no duplicate dial tasks). No serve + no peers = no-op.
`sync_peer_count` surfaces live peering per database for ops.
