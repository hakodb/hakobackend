# Database Driver Contract (Addon/Plugin)

Motto: **1 backend, many databases.** No database is bound to
universalbackend — including HakoDB. Every database is an *addon* following
this contract.

## 1. What an addon contains

```text
crates/hakobackend-db-<name>/
  Cargo.toml        # plain crate; free choice of driver deps (sqlx, rethink client, …)
  driver.toml       # manifest (see §2)
  src/lib.rs        # struct implementing hakobackend_core::Database + capabilities()
```

Full example: `crates/hakobackend-db-hako/` (+ the `driver.toml` inside it).

## 2. `driver.toml` manifest

```toml
[driver]
name = "postgres"        # = Capabilities::driver, = database.driver value in hakobackend.toml
version = "0.1.0"
description = "…"

[capabilities]
watch = false            # no push → core falls back to polling
transactions = true

[config]
# document the fields read from database.path / env
path = "postgres://user:pass@host/db"
```

## 3. Behavior contract (`hakobackend_core::Database`)

| Method | Standard rule |
|---|---|
| `capabilities()` | `driver` must match the manifest; be honest about `watch`/`transactions` |
| `insert` without id | driver **must** fill in a unique id (contract, not core) |
| `set` merge=false | **replace the whole body** (old fields disappear) |
| `set` merge=true | **shallow top-level merge** (read-merge-write where the engine lacks it) |
| `delete` | return the **pre-delete** document (`None` when absent) |
| `get` missing document | `Ok(None)`, not an error |
| `list` filter/order/limit | **identical** semantics (§5) on every driver |
| `subscribe` | return a receiver; where the engine has no push, return an empty channel and set `watch=false` so core polls |
| `run_transaction` | **atomic**: all ops apply or none do; reads inside observe the batch's own writes; `Put.must_exist` on a missing doc aborts with `NotFound` |

## 4. Mandatory conformance

Every addon runs the shared suite from its own tests:

```rust
#[tokio::test]
async fn conformance() {
    let db = MyDriver::open("…").unwrap();
    hakobackend_core::conformance::run_conformance_suite(&db).await;
}
```

The suite covers: CRUD roundtrip, all 9 filter operators, order+limit, count,
replace/merge semantics, delete-returns-prev, subscribe. **Fail = not yet
registrable.**

Honest status (2026-12-13, #115): `hakobackend-db-hako` marks its test
`#[ignore]` because it needs a full HakoDB build — run on release builds, not
on every edit. The sqlite suite runs in-process (`:memory:`) under `cargo test`.
The postgres/mysql/rethinkdb suites need live servers and are `#[ignore]`d
locally; Tier 2 support for postgres/mysql is contingent on those suites
running in CI against service containers (tracked in #115) — until then they
are supported-but-not-continuously-verified.

## 5. Standard query semantics (single source of truth)

`hakobackend_core::conformance::doc_matches` + `sort_and_limit` are the reference
filter/order/limit implementations (ported from the legacy backend's `query.ts:matchesFilter`).
Drivers **with** native JSON filtering (HakoDB, Postgres `jsonb`) translate
operators into their query language; drivers **without** it use these helpers
(fetch → filter in memory). Results are exactly the same on every driver.

Operator contract = 9 legacy symbolic ops (`== != > < >= <= array-contains
array-contains-any in`) + word aliases + cursors (`startAt/startAfter/endAt/endBefore`)
+ `offset`, plus the word/text group (#84): `match`, `match-prefix`,
`contains`, `starts-with`, `not-in`, `array-all-eq` — engine semantics live
in `conformance::filter_matches`. Drivers that cannot push an op down
faithfully must reject it loudly (400), never approximate: SQL drivers
implement the text ops natively; `match`/`match-prefix` cannot push
down (dialect FTS tokenization differs from the engine's whitespace
split) and are served by a **capped** in-memory scan instead (#120,
≤ `MAX_RAM_SCAN_DOCS`, loud 400 above the cap).
Absent-field rule (#85): missing field fails every value op (`Ne`
included); present `null` compares as a value. Pushdowns must not
reintroduce `OR IS NULL` shortcuts for `Ne`/`NotIn`.
0.25.x ops (#96): `between`, `is-null`, `is-not-null`, `exists`, `like`,
`ends-with` are contract. The pinned hakodb 0.25.6 engine only natively
has `between` of these — the hako adapter emulates the other five
driver-side via `conformance::doc_matches` (partition in its `list`) and
must switch them to the native `Operator` arms when the engine releases
them. SQL drivers push all six down natively.

## 6. Registration (the only core touchpoint)

1. Add the crate to the workspace (`crates/*` are members automatically).
2. Add 1 arm in `open_driver()` (`crates/hakobackend-server/src/main.rs`).
3. Add 1 row to the Registry table (§7) + a `database.path` example.

That is all. Handlers, policy, and realtime never know which driver is in use.

## 7. Driver registry & tiers (#115 decision, 2026-12-13)

Support is tiered. The full differentiator surface (native vector/graph/
hybrid, soft-delete+restore, socket sync, native aggregation, explain) is
**Tier 1 only**. Lower tiers promise the core contract (CRUD, query
semantics §5, transactions where claimed, count, indexes per capability
flags) and reject Tier-1-only surface explicitly (501/400), never silently.

- **Tier 1 — flagship:** `hako`, `hakocluster`. Full contract; all feature
  investment lands here first.
- **Tier 2 — supported (core):** `sqlite` (zero-setup dev driver; conformance
  runs in-process), `postgres`, `mysql` ("bring your existing DB": real
  transactions, native count, composite/unique/named indexes). Vector
  search is the capped exact-scan emulation (≤50k docs), `match` is the
  capped RAM-scan emulation (#120) — no ANN/graph/hybrid investment.
  postgres/mysql Tier 2 status is contingent on live-DB conformance running
  in CI (#115); without it they are best-effort.
- **Tier 3 — deprecated:** `rethinkdb`. No composite/unique/FTS indexes,
  emulated non-atomic transactions, separate ReQL implementation to
  maintain. Marked deprecated here; removal at the next breaking release
  unless a user objects. Bug fixes of convenience only.

| Driver | Crate | Tier | Watch | Transactions |
|---|---|---|---|---|
| `hako` | `hakobackend-db-hako` | 1 (default, embedded) | yes | yes |
| `hakocluster` | `hakobackend-db-hakocluster` | 1 (N-instance dispatcher, see below) | yes (via writer) | yes (via writer) |
| `sqlite` | `hakobackend-db-sqlite` | 2 (via sqlx, file/`:memory:`) | polling | yes |
| `postgres` | `hakobackend-db-postgres` | 2 (via sqlx, pool, JSONB; live-CI contingent) | polling | yes |
| `mysql` | `hakobackend-db-mysql` | 2 (via sqlx, pool, JSON; live-CI contingent) | polling | yes |
| `rethinkdb` | `hakobackend-db-rethinkdb` | 3 deprecated (#115) | changefeed push (dedicated session per table) | emulated (validate+apply+rollback; not atomic under concurrent conflicting writes) |
| `mongodb` | `hakobackend-db-mongo` | 🔜 next phase (official `mongodb` crate, async) | change stream | yes |

### `hakocluster` driver notes

`data` is comma-separated Hako dirs (`"a.ub,b.ub"`); one dir is a
degenerate single that works everywhere including non-unix. N > 1 needs
unix — socket peering fails closed there, same rule as the engine.
Capabilities (watch/transactions) delegate to the designated writer, so
the row above mirrors hako; exact reads (counts/aggregates/metadata)
route to the writer while point reads and queries may trail the socket
tail interval. The cluster socket dir is a sibling `<first-dir>.sync`
(never inside a data dir — Hako would list it as a phantom collection).
`sync_serve`/`sync_peer` flags are refused with this driver (it meshes
itself); use them only with `hako`. The N+1 tailer is configured via
`[cluster.tailer_mesh]` / `[cluster.tailer_cloud]` (default database
only, file-only, boot-time) — see `hakobackend.example.toml`.

### Next phase: MongoDB

Unlike RethinkDB, MongoDB has a mature official crate (`mongodb`,
async-native, change streams for watch). Same pattern as Postgres:
collection = native collection (no flattening — MongoDB is already hierarchical),
document = BSON↔JSON, string `_id` mapped to `id`, 9-operator filters →
MQL equivalents (`$eq`, `$gt`, `$in`, `$elemMatch`/`$all` for arrays),
native order/limit/offset/cursor, indexes via `create_index` (single/compound/
`text`), FTS via text index (`supports_fts: true`), `__ub_indexes` registry
in the same DB. Light estimate since the contract + suite already exist.
