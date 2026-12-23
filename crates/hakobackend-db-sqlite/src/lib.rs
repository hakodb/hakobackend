//! hakobackend-db-sqlite: SQLite addon via sqlx (file or :memory:).
//!
//! Postgres-pattern diffusion: generic JSON table per collection (flat name),
//! subcollections + `_collectionPath`, index registry `__ub_indexes`.
//! Dialect: `json_extract`, `?` placeholders, FTS5 external-content + triggers.

use std::collections::{HashMap, HashSet};
use hakobackend_core::{AppError, Capabilities, Change, Database, Direction, Doc, Filter, FilterOp, IndexInfo, IndexKind, IndexSpec, QueryOptions};

const PATH_FIELD: &str = "_collectionPath";

pub struct SqliteDb {
    pool: sqlx::SqlitePool,
    verified: tokio::sync::Mutex<HashSet<String>>,
}

impl SqliteDb {
    pub async fn open(path: &str) -> Result<Self, AppError> {
        use sqlx::sqlite::SqliteConnectOptions;
        use std::str::FromStr;
        let opts = SqliteConnectOptions::from_str(if path.is_empty() { ":memory:" } else { path })
            .map_err(|_| AppError::BadRequest("invalid sqlite DSN".into()))?
            .create_if_missing(true)
            // Concurrent writers otherwise hit SQLITE_BUSY (surfaced as
            // 500s under load): wait instead, plus WAL so readers never
            // block writers. Found by the pre-release load run.
            .busy_timeout(std::time::Duration::from_secs(10))
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .synchronous(sqlite_synchronous())
            // Doc-DB tuning (all safe, all measured-neutral-or-better):
            // temp sorts/index builds never touch disk, reads may mmap,
            // WAL cannot bloat past 32MB (checkpoint truncates).
            .pragma("temp_store", "MEMORY")
            .pragma("mmap_size", "67108864")
            .pragma("journal_size_limit", "33554432");
        // :memory: = 1 connection (each pool connection owns its own DB!).
        // ponytail: file DBs get headroom over typical bench concurrency —
        // max 5 starved an 8-worker bench (checkout queueing inside every
        // exec span). sqlite/WAL reads never block each other; writers
        // serialize inside sqlite itself (busy_timeout), not the pool.
        let max = if path.is_empty() || path == ":memory:" { 1 } else { 16 };
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(max)
            .connect_with(opts)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        let db = Self { pool, verified: tokio::sync::Mutex::new(HashSet::new()) };
        db.ensure_registry().await?;
        Ok(db)
    }

    async fn ensure_registry(&self) -> Result<(), AppError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS \"__ub_indexes\" (collection TEXT NOT NULL, name TEXT NOT NULL, fields TEXT NOT NULL, \"unique\" INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, ddl TEXT NOT NULL DEFAULT '', sparse INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (collection, name))",
        )
        .execute(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?;
        // Tolerant migration: legacy tables without the ddl column.
        let sql: String = sqlx::query("SELECT sql FROM sqlite_master WHERE name = '__ub_indexes'")
            .fetch_one(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))
            .map(|r| {
                use sqlx::Row;
                r.get("sql")
            })?;
        if !sql.contains("ddl") {
            sqlx::query("ALTER TABLE \"__ub_indexes\" ADD COLUMN ddl TEXT NOT NULL DEFAULT ''")
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        if !sql.contains("sparse") {
            sqlx::query("ALTER TABLE \"__ub_indexes\" ADD COLUMN sparse INTEGER NOT NULL DEFAULT 0")
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        Ok(())
    }

    async fn ensure_table(&self, table: &str) -> Result<(), AppError> {
        {
            let g = self.verified.lock().await;
            if g.contains(table) {
                return Ok(());
            }
        }
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS {table} (id TEXT PRIMARY KEY, data TEXT NOT NULL DEFAULT '{{}}')",
            table = qi(table)
        ))
        .execute(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?;
        self.verified.lock().await.insert(table.to_string());
        Ok(())
    }
}

// --- Pure SQL helpers (unit-tested without a DB) ---

fn qi(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Durability knob (HakoDB Interval philosophy, opt-in): `FULL` fsyncs
/// every commit; `NORMAL` acks immediately and lets the OS flush on its
/// own schedule — same guarantee class as HakoDB `Interval` (never
/// corrupt under WAL, but a power loss can drop the last commits).
/// Env `SQLITE_SYNCHRONOUS=normal`, default `full`. Unknown values fail
/// closed at boot (a typo must not silently weaken durability).
fn sqlite_synchronous() -> sqlx::sqlite::SqliteSynchronous {
    parse_synchronous(&std::env::var("SQLITE_SYNCHRONOUS").unwrap_or_default())
}

fn parse_synchronous(raw: &str) -> sqlx::sqlite::SqliteSynchronous {
    match raw.to_lowercase().as_str() {
        "" | "full" => sqlx::sqlite::SqliteSynchronous::Full,
        "normal" => sqlx::sqlite::SqliteSynchronous::Normal,
        other => panic!("[hakobackend-db-sqlite] SQLITE_SYNCHRONOUS `{other}` unknown (full|normal)"),
    }
}

/// JSON path: "a.b" → `json_extract(data, '$."a"."b"')`.
fn jpath(field: &str) -> String {
    // Delegates to jpath_str: single-quote doubling is REQUIRED here —
    // the old inline version escaped only `"` inside a single-quoted SQL
    // literal, letting a field name containing `'` break out (SQLi).
    format!("json_extract(data, {})", jpath_str(field))
}

/// Bare path string for `json_each(data, '<path>')`: segments backslash-
/// escaped per JSON-path syntax. Single-quote doubling applies to the INNER
/// path only — never to the wrapping delimiters (double-escaping them
/// corrupts the literal into `'$."tags"'` with stray quotes).
fn jpath_str(field: &str) -> String {
    let segs: Vec<String> = field
        .split('.')
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    let inner = format!("$.{}", segs.join(".")).replace('\'', "''");
    format!("'{inner}'")
}

/// Bound param: number→REAL, string→TEXT, bool→INTEGER, null→special IS NULL.
enum P {
    F(f64),
    T(String),
    I(i64),
}

fn to_param(v: &serde_json::Value) -> Option<P> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(P::I(*b as i64)),
        serde_json::Value::Number(n) => Some(P::F(n.as_f64().unwrap_or(0.0))),
        serde_json::Value::String(s) => Some(P::T(s.clone())),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => None,
    }
}

/// SQL-LIKE pattern → GLOB pattern (#96): `%`→`*`, `_`→`?`, `\` escapes
/// the next char literally; GLOB metachars in literals are bracketed.
fn like_to_glob(pattern: &str) -> String {
    let lit = |c: char, out: &mut String| match c {
        '*' | '?' | '[' => out.push_str(&format!("[{c}]")),
        c => out.push(c),
    };
    let mut out = String::new();
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        match c {
            '%' => out.push('*'),
            '_' => out.push('?'),
            '\\' => lit(it.next().unwrap_or('\\'), &mut out),
            c => lit(c, &mut out),
        }
    }
    out
}

fn push_filter(sql: &mut String, f: &Filter, params: &mut Vec<P>) -> Result<(), AppError> {
    let col = jpath(&f.field);
    match f.op {
        FilterOp::Eq => match to_param(&f.value) {
            Some(p) => {
                sql.push_str(&format!("{col} = ?"));
                params.push(p);
            }
            // Eq null/object: NULL is never == ; objects/arrays lack comparison support.
            None if f.value.is_null() => sql.push_str(&format!("{col} IS NULL")),
            None => sql.push_str("FALSE"),
        },
        // Absent field fails Ne too (#85: engine 0.25 unified-match) — a
        // plain <> excludes SQL NULL (absent and present-null alike; the
        // present-null nuance is unobservable in sqlite's typed extract).
        FilterOp::Ne => match to_param(&f.value) {
            Some(p) => {
                sql.push_str(&format!("{col} <> ?"));
                params.push(p);
            }
            None => sql.push_str(&format!("{col} IS NOT NULL")),
        },
        FilterOp::Gt => {
            if f.value.is_null() {
                // #613 type-weight rule: Null is the lowest weight, so
                // gt/gte/lte against null decide on presence alone.
                let path = jpath_str(&f.field);
                sql.push_str(&format!("(json_type(data, {p}) IS NOT NULL AND json_type(data, {p}) <> 'null')", p = path));
            } else {
                let Some(p) = to_param(&f.value) else {
                    return Err(AppError::BadRequest("comparison needs a scalar".into()));
                };
                sql.push_str(&format!("{col} > ?"));
                params.push(p);
            }
        }
        FilterOp::Gte => {
            if f.value.is_null() {
                // #613 type-weight rule: Null is the lowest weight, so
                // gt/gte/lte against null decide on presence alone.
                let path = jpath_str(&f.field);
                sql.push_str(&format!("json_type(data, {p}) IS NOT NULL", p = path));
            } else {
                let Some(p) = to_param(&f.value) else {
                    return Err(AppError::BadRequest("comparison needs a scalar".into()));
                };
                sql.push_str(&format!("{col} >= ?"));
                params.push(p);
            }
        }
        FilterOp::Lt => {
            if f.value.is_null() {
                // #613 type-weight rule: Null is the lowest weight, so
                // gt/gte/lte against null decide on presence alone.
                let path = jpath_str(&f.field);
                sql.push_str("FALSE");
            } else {
                let Some(p) = to_param(&f.value) else {
                    return Err(AppError::BadRequest("comparison needs a scalar".into()));
                };
                sql.push_str(&format!("{col} < ?"));
                params.push(p);
            }
        }
        FilterOp::Lte => {
            if f.value.is_null() {
                // #613 type-weight rule: Null is the lowest weight, so
                // gt/gte/lte against null decide on presence alone.
                let path = jpath_str(&f.field);
                sql.push_str(&format!("json_type(data, {p}) = 'null'", p = path));
            } else {
                let Some(p) = to_param(&f.value) else {
                    return Err(AppError::BadRequest("comparison needs a scalar".into()));
                };
                sql.push_str(&format!("{col} <= ?"));
                params.push(p);
            }
        }
        FilterOp::In => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("in needs an array".into()))?;
            let mut parts = Vec::new();
            for v in arr {
                match to_param(v) {
                    Some(p) => {
                        parts.push(format!("{col} = ?"));
                        params.push(p);
                    }
                    None => parts.push(format!("{col} IS NULL")),
                }
            }
            if parts.is_empty() {
                sql.push_str("FALSE");
            } else {
                sql.push_str(&format!("({})", parts.join(" OR ")));
            }
        }
        // json_each: uniform across all scalar types (no string assumption).
        FilterOp::ArrayContains => {
            let Some(p) = to_param(&f.value) else {
                return Err(AppError::BadRequest("array-contains needs a scalar".into()));
            };
            sql.push_str(&format!("EXISTS (SELECT 1 FROM json_each(data, {}) WHERE value = ?)", jpath_str(&f.field)));
            params.push(p);
        }
        FilterOp::ArrayContainsAny => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-any needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let mut parts = Vec::new();
            for v in arr {
                let Some(p) = to_param(v) else {
                    return Err(AppError::BadRequest("array-contains-any needs scalars".into()));
                };
                parts.push(format!("EXISTS (SELECT 1 FROM json_each(data, {}) WHERE value = ?)", jpath_str(&f.field)));
                params.push(p);
            }
            sql.push_str(&format!("({})", parts.join(" OR ")));
        }
        // #84/#85: engine NotIn — absent field fails closed; present
        // values match everything for non-array/empty operands (presence
        // via json_type, which separates present-null from absent).
        FilterOp::NotIn => match f.value.as_array() {
            None => sql.push_str(&format!("json_type(data, {}) IS NOT NULL", jpath_str(&f.field))),
            Some(arr) if arr.is_empty() => sql.push_str(&format!("json_type(data, {}) IS NOT NULL", jpath_str(&f.field))),
            Some(arr) => {
                let mut parts = Vec::new();
                for v in arr {
                    match to_param(v) {
                        Some(p) => {
                            parts.push(format!("{col} <> ?"));
                            params.push(p);
                        }
                        None => parts.push(format!("{col} IS NOT NULL")),
                    }
                }
                sql.push_str(&format!("({})", parts.join(" AND ")));
            }
        },
        // #84: case-sensitive substring/prefix on JSON text; instr/substr
        // are byte-accurate (unlike LIKE's ASCII case folding) and the
        // typeof guard keeps non-string doc values from ever matching.
        FilterOp::Contains => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("contains needs a string".into()));
            };
            sql.push_str(&format!("(typeof({col}) = 'text' AND instr({col}, ?) > 0)"));
            params.push(P::T(s.to_string()));
        }
        FilterOp::StartsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("starts-with needs a string".into()));
            };
            sql.push_str(&format!("(typeof({col}) = 'text' AND substr({col}, 1, length(?)) = ?)"));
            params.push(P::T(s.to_string()));
            params.push(P::T(s.to_string()));
        }
        // #612 mirror of ArrayContainsAny with AND; empty list fails
        // closed (engine rule), matching the Any arm's FALSE.
        FilterOp::ArrayContainsAll => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-all needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let mut parts = Vec::new();
            for v in arr {
                let Some(p) = to_param(v) else {
                    return Err(AppError::BadRequest("array-contains-all needs scalars".into()));
                };
                parts.push(format!("EXISTS (SELECT 1 FROM json_each(data, {}) WHERE value = ?)", jpath_str(&f.field)));
                params.push(p);
            }
            sql.push_str(&format!("({})", parts.join(" AND ")));
        }
        // #612: every element satisfies the predicate. Element ops are
        // the scalar/presence subset over json_each's `value`; nested
        // array/match element predicates reject loudly (hako native).
        FilterOp::ArrayAll => {
            let obj = f.value.as_object().ok_or_else(|| {
                AppError::BadRequest("array-all needs {\"op\": \"<element-op>\", \"value\": <rhs>}".into())
            })?;
            let elem_op_s = obj.get("op").and_then(|o| o.as_str()).ok_or_else(|| {
                AppError::BadRequest("array-all predicate needs an \"op\" string".into())
            })?;
            let elem_op = hakobackend_core::FilterOp::parse(elem_op_s).ok_or_else(|| {
                AppError::BadRequest(format!("array-all element op \"{elem_op_s}\" unknown"))
            })?;
            let rhs = obj.get("value").ok_or_else(|| {
                AppError::BadRequest("array-all predicate needs a \"value\"".into())
            })?;
            let scalar_err = || AppError::BadRequest("array-all element comparison needs a scalar".into());
            let pred: String = match elem_op {
                FilterOp::Eq => {
                    if rhs.is_null() {
                        "value IS NULL".to_string()
                    } else {
                        match to_param(rhs) {
                            Some(p) => { params.push(p); "value = ?".to_string() }
                            None => "0".to_string(),
                        }
                    }
                }
                FilterOp::Ne => {
                    if rhs.is_null() {
                        "value IS NOT NULL".to_string()
                    } else {
                        match to_param(rhs) {
                            Some(p) => { params.push(p); "value <> ?".to_string() }
                            None => "1".to_string(),
                        }
                    }
                }
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                    let sym = match elem_op {
                        FilterOp::Gt => ">",
                        FilterOp::Gte => ">=",
                        FilterOp::Lt => "<",
                        _ => "<=",
                    };
                    if rhs.is_null() {
                        // #613 weight rules, element is always present.
                        match elem_op {
                            FilterOp::Gt => "value IS NOT NULL".to_string(),
                            FilterOp::Gte => "1".to_string(),
                            FilterOp::Lt => "0".to_string(),
                            _ => "value IS NULL".to_string(),
                        }
                    } else {
                        let p = to_param(rhs).ok_or_else(scalar_err)?;
                        params.push(p);
                        format!("value {sym} ?")
                    }
                }
                FilterOp::In => {
                    let arr = rhs.as_array().ok_or_else(|| AppError::BadRequest("array-all element in needs an array".into()))?;
                    if arr.is_empty() {
                        "0".to_string()
                    } else {
                        let mut parts = Vec::new();
                        for v in arr {
                            if v.is_null() {
                                parts.push("value IS NULL".to_string());
                            } else {
                                let p = to_param(v).ok_or_else(scalar_err)?;
                                parts.push("value = ?".to_string());
                                params.push(p);
                            }
                        }
                        format!("({})", parts.join(" OR "))
                    }
                }
                FilterOp::NotIn => match rhs.as_array().map(|v| v.as_slice()) {
                    None | Some([]) => "1".to_string(),
                    Some(arr) => {
                        let mut parts = Vec::new();
                        for v in arr {
                            if v.is_null() {
                                parts.push("value IS NOT NULL".to_string());
                            } else {
                                let p = to_param(v).ok_or_else(scalar_err)?;
                                parts.push("value <> ?".to_string());
                                params.push(p);
                            }
                        }
                        format!("({})", parts.join(" AND "))
                    }
                },
                FilterOp::Between => {
                    let bounds = rhs.as_array().filter(|b| b.len() == 2)
                        .ok_or_else(|| AppError::BadRequest("array-all element between needs [lo, hi]".into()))?;
                    let mut parts: Vec<String> = Vec::new();
                    if bounds[0].is_null() {
                        parts.push("1".to_string());
                    } else {
                        let lo = to_param(&bounds[0]).ok_or_else(scalar_err)?;
                        parts.push("value >= ?".to_string());
                        params.push(lo);
                    }
                    if bounds[1].is_null() {
                        parts.push("value IS NULL".to_string());
                    } else {
                        let hi = to_param(&bounds[1]).ok_or_else(scalar_err)?;
                        parts.push("value <= ?".to_string());
                        params.push(hi);
                    }
                    format!("({})", parts.join(" AND "))
                }
                FilterOp::IsNull => "value IS NULL".to_string(),
                FilterOp::IsNotNull | FilterOp::Exists => {
                    if elem_op == FilterOp::Exists { "1".to_string() } else { "value IS NOT NULL".to_string() }
                }
                FilterOp::Contains => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element contains needs a string".into()));
                    };
                    params.push(P::T(s.to_string()));
                    "(typeof(value) = 'text' AND instr(value, ?) > 0)".to_string()
                }
                FilterOp::StartsWith => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element starts-with needs a string".into()));
                    };
                    params.push(P::T(s.to_string()));
                    params.push(P::T(s.to_string()));
                    "(typeof(value) = 'text' AND substr(value, 1, length(?)) = ?)".to_string()
                }
                FilterOp::EndsWith => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element ends-with needs a string".into()));
                    };
                    params.push(P::T(s.to_string()));
                    params.push(P::T(s.to_string()));
                    "(typeof(value) = 'text' AND substr(value, -length(?)) = ?)".to_string()
                }
                FilterOp::Like => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element like needs a string pattern".into()));
                    };
                    params.push(P::T(like_to_glob(s)));
                    "(typeof(value) = 'text' AND value GLOB ?)".to_string()
                }
                other => {
                    return Err(AppError::BadRequest(format!(
                        "array-all element op {} needs the hako driver (nested element predicates unsupported on sqlite)",
                        other.as_wire()
                    )));
                }
            };
            let path = jpath_str(&f.field);
            sql.push_str(&format!(
                "(EXISTS (SELECT 1 FROM json_each(data, {path})) AND NOT EXISTS (SELECT 1 FROM json_each(data, {path}) WHERE NOT ({pred})))"
            ));
        }
        // #84: every element equal; empty/non-array never matches.
        FilterOp::ArrayAllEq => {
            let path = jpath_str(&f.field);
            match to_param(&f.value) {
                Some(p) => {
                    sql.push_str(&format!(
                        "(EXISTS (SELECT 1 FROM json_each(data, {path})) AND NOT EXISTS (SELECT 1 FROM json_each(data, {path}) WHERE value IS NULL OR value <> ?))"
                    ));
                    params.push(p);
                }
                None if f.value.is_null() => {
                    sql.push_str(&format!(
                        "(EXISTS (SELECT 1 FROM json_each(data, {path})) AND NOT EXISTS (SELECT 1 FROM json_each(data, {path}) WHERE value IS NOT NULL))"
                    ));
                }
                None => return Err(AppError::BadRequest("array-all-eq needs a scalar".into())),
            }
        }
        // #96: 0.25.x ops. Between = inclusive bounds; presence via
        // json_type (separates absent from present-null); ends-with via
        // negative substr (byte-accurate, case-sensitive).
        FilterOp::Between => {
            let bounds = f.value.as_array().filter(|b| b.len() == 2)
                .ok_or_else(|| AppError::BadRequest("between needs [lo, hi]".into()))?;
            // #613: null bounds compare by type weight (lo: present;
            // hi: present-null only) instead of rejecting scalars.
            let path = jpath_str(&f.field);
            let mut parts: Vec<String> = Vec::new();
            if bounds[0].is_null() {
                parts.push(format!("json_type(data, {path}) IS NOT NULL"));
            } else {
                let lo = to_param(&bounds[0]).ok_or_else(|| AppError::BadRequest("between bounds need scalars".into()))?;
                parts.push(format!("{col} >= ?"));
                params.push(lo);
            }
            if bounds[1].is_null() {
                parts.push(format!("json_type(data, {path}) = 'null'"));
            } else {
                let hi = to_param(&bounds[1]).ok_or_else(|| AppError::BadRequest("between bounds need scalars".into()))?;
                parts.push(format!("{col} <= ?"));
                params.push(hi);
            }
            sql.push_str(&format!("({})", parts.join(" AND ")));
        }
        FilterOp::IsNull => {
            sql.push_str(&format!("json_type(data, {}) = 'null'", jpath_str(&f.field)));
        }
        FilterOp::IsNotNull => {
            let path = jpath_str(&f.field);
            sql.push_str(&format!("(json_type(data, {path}) IS NOT NULL AND json_type(data, {path}) <> 'null')"));
        }
        FilterOp::Exists => {
            sql.push_str(&format!("json_type(data, {}) IS NOT NULL", jpath_str(&f.field)));
        }
        FilterOp::EndsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("ends-with needs a string".into()));
            };
            sql.push_str(&format!("(typeof({col}) = 'text' AND substr({col}, -length(?)) = ?)"));
            params.push(P::T(s.to_string()));
            params.push(P::T(s.to_string()));
        }
        FilterOp::Like => {
            let Some(p) = f.value.as_str() else {
                return Err(AppError::BadRequest("like needs a string pattern".into()));
            };
            sql.push_str(&format!("(typeof({col}) = 'text' AND {col} GLOB ?)"));
            params.push(P::T(like_to_glob(p)));
        }
        // Word-match tokenization differs (dialect FTS token rules)
        // from the engine's lowercase whitespace split — refuse loudly.
        // list/count divert match queries to the capped RAM lane (#120)
        // before build_where; this stays as defense for any other caller.
        FilterOp::Match | FilterOp::MatchPrefix => {
            return Err(AppError::BadRequest(
                "match/match-prefix need the hako driver (native word matching); sqlite FTS tokenization differs".into(),
            ));
        }
    }
    Ok(())
}

fn build_where(collection: &str, q: &QueryOptions) -> Result<(String, Vec<P>), AppError> {
    let mut filters = Vec::new();
    let mut params = Vec::new();
    if collection.contains('/') {
        filters.push(format!("json_extract(data, '$.\"{PATH_FIELD}\"') = ?"));
        params.push(P::T(collection.into()));
    }
    for f in &q.filters {
        let mut frag = String::new();
        push_filter(&mut frag, f, &mut params)?;
        filters.push(frag);
    }
    push_cursor(&mut filters, q, &mut params);
    let where_ = if filters.is_empty() { String::new() } else { format!(" WHERE {}", filters.join(" AND ")) };
    Ok((where_, params))
}

/// Cursor fragment: typed bounds like filters (REAL/TEXT/INTEGER).
/// Null/object bounds → FALSE (incomparable = drop everything, contract parity).
fn push_cursor(filters: &mut Vec<String>, q: &QueryOptions, params: &mut Vec<P>) {
    let field = hakobackend_core::conformance::cursor_field(q);
    let mut bound = |op: &str, v: &serde_json::Value| {
        if field == "id" {
            match v.as_str() {
                Some(s) => {
                    filters.push(format!("id {op} ?"));
                    params.push(P::T(s.into()));
                }
                None => filters.push("FALSE".into()),
            }
            return;
        }
        match to_param(v) {
            Some(p) => {
                filters.push(format!("{} {op} ?", jpath(field)));
                params.push(p);
            }
            None => filters.push("FALSE".into()),
        }
    };
    if let Some(v) = &q.start_at {
        bound(">=", v);
    }
    if let Some(v) = &q.start_after {
        bound(">", v);
    }
    if let Some(v) = &q.end_at {
        bound("<=", v);
    }
    if let Some(v) = &q.end_before {
        bound("<", v);
    }
}

/// LIMIT/OFFSET for SQLite: OFFSET needs LIMIT (use -1 = unbounded).
/// ponytail: bound (not interpolated) so the SQL text is static per shape
/// and hits sqlx's per-connection statement cache. Interpolated LIMIT/OFFSET
/// made every distinct page a cache miss (prepare per query).
fn build_page(q: &QueryOptions, params: &mut Vec<P>) -> String {
    match (q.limit, q.offset) {
        (Some(n), Some(o)) => {
            params.push(P::I(n as i64));
            params.push(P::I(o as i64));
            " LIMIT ? OFFSET ?".to_string()
        }
        (Some(n), None) => {
            params.push(P::I(n as i64));
            " LIMIT ?".to_string()
        }
        (None, Some(o)) => {
            params.push(P::I(o as i64));
            " LIMIT -1 OFFSET ?".to_string()
        }
        (None, None) => String::new(),
    }
}

fn build_order(q: &QueryOptions) -> String {
    if q.order_by.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = q
        .order_by
        .iter()
        .map(|o| {
            // `id` lives in its own column (never inside the JSON body):
            // ordering by the JSON path would sort NULLs (insertion order).
            let col = if o.field == "id" { "id".to_string() } else { jpath(&o.field) };
            format!(
                "{} {}",
                col,
                match o.direction {
                    Direction::Asc => "ASC",
                    Direction::Desc => "DESC",
                }
            )
        })
        .collect();
    format!(" ORDER BY {}", parts.join(", "))
}

fn to_doc(id: String, mut data: HashMap<String, serde_json::Value>) -> Doc {
    data.remove(PATH_FIELD);
    Doc { id, data }
}

fn inject_path(data: &mut HashMap<String, serde_json::Value>, collection: &str) {
    if collection.contains('/') {
        data.insert(PATH_FIELD.into(), serde_json::Value::String(collection.into()));
    }
}

fn parse_data(text: &str) -> HashMap<String, serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .map(|m| m.into_iter().collect())
        .unwrap_or_default()
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("sq{nanos:x}{:x}", std::process::id())
}

/// Unique-violation mapping: concurrent same-value writes race past any
/// read-check, so the DB constraint is the arbiter — translate it back.
fn constraint_err(e: sqlx::Error) -> AppError {
    if e.to_string().contains("UNIQUE constraint failed") {
        AppError::AlreadyExists
    } else {
        AppError::Internal("db error".into())
    }
}

fn safe_index_name(table: &str, spec: &IndexSpec) -> String {
    // FTS tables use the internal `__fts_` prefix to stay hidden from list_collections.
    let base = spec.name.clone().unwrap_or_else(|| match spec.kind {
        IndexKind::Simple => format!("idx_{}_{}", table, spec.fields.join("_")),
        IndexKind::Composite => format!("idx_{}_{}", table, spec.fields.join("_")),
        // One FTS table per field (deterministic name, internal prefix to stay hidden).
        IndexKind::FullText => format!("__fts_{}_{}", table, spec.fields.join("_")),
        // Unreachable via the validated path (validate_spec rejects Vector
        // before DDL); total for the compiler.
        IndexKind::Vector => format!("vec_{}_{}", table, spec.fields.join("_")),
        // Same unreachable rule as Vector (validate_spec rejects first).
        IndexKind::Traverse => format!("trav_{}_{}", table, spec.fields.join("_")),
    });
    base.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

macro_rules! bind_params {
    ($q:ident, $params:expr) => {
        for p in $params {
            $q = match p {
                P::F(f) => $q.bind(f),
                P::T(s) => $q.bind(s),
                P::I(i) => $q.bind(i),
            };
        }
    };
}

impl SqliteDb {
    /// Transactional variants: same SQL as the pool methods, but every
    /// statement runs on `&mut Transaction` (reborrowed per statement).
    /// Tables are ensured by the caller, never here.
    async fn get_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("SELECT id, data FROM {} WHERE id = ?1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        let row: Option<(String, String)> = q
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?
            .map(|r| {
                use sqlx::Row;
                (r.get::<String, _>("id"), r.get::<String, _>("data"))
            });
        Ok(row.map(|(id, text)| to_doc(id, parse_data(&text))))
    }

    async fn insert_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        collection: &str,
        mut doc: Doc,
    ) -> Result<Doc, AppError> {
        if doc.id.is_empty() {
            doc.id = uuid_like();
        }
        let table = hakobackend_core::flat_table_name(collection);
        inject_path(&mut doc.data, collection);
        let text = serde_json::Value::Object(doc.data.clone().into_iter().collect()).to_string();
        let r = sqlx::query(&format!("INSERT INTO {} (id, data) VALUES (?1, ?2) ON CONFLICT (id) DO NOTHING", qi(&table)))
            .bind(&doc.id)
            .bind(&text)
            .execute(&mut **tx)
            .await
            .map_err(constraint_err)?;
        if r.rows_affected() == 0 {
            return Err(AppError::AlreadyExists);
        }
        doc.data.remove(PATH_FIELD);
        Ok(doc)
    }

    /// Returns the written doc plus whether it existed before this op.
    async fn set_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        collection: &str,
        id: &str,
        body: std::collections::HashMap<String, serde_json::Value>,
        merge: bool,
        must_exist: bool,
    ) -> Result<(Doc, bool), AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        let old = Self::get_tx(&mut *tx, collection, id).await?;
        if must_exist && old.is_none() {
            return Err(AppError::NotFound);
        }
        let existed = old.is_some();
        let mut data = if merge { old.map(|d| d.data).unwrap_or_default() } else { Default::default() };
        data.extend(body);
        inject_path(&mut data, collection);
        let text = serde_json::Value::Object(data.clone().into_iter().collect()).to_string();
        if merge {
            let mut sql = format!("UPDATE {} SET data = ?1 WHERE id = ?2", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?3"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            let r = q.execute(&mut **tx).await.map_err(constraint_err)?;
            if r.rows_affected() == 0 {
                let doc = Self::insert_tx(&mut *tx, collection, Doc { id: id.into(), data }).await?;
                return Ok((doc, existed));
            }
        } else {
            sqlx::query(&format!(
                "INSERT INTO {} (id, data) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET data = excluded.data",
                qi(&table)
            ))
            .bind(id)
            .bind(&text)
            .execute(&mut **tx)
            .await
            .map_err(constraint_err)?;
        }
        data.remove(PATH_FIELD);
        Ok((Doc { id: id.into(), data }, existed))
    }

    async fn delete_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let prev = Self::get_tx(&mut *tx, collection, id).await?;
        if prev.is_none() {
            return Ok(None);
        }
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("DELETE FROM {} WHERE id = ?1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        q.execute(&mut **tx).await.map_err(|_| AppError::Internal("db error".into()))?;
        Ok(prev)
    }
}

#[async_trait::async_trait]
impl Database for SqliteDb {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            driver: "sqlite",
            supports_watch: false,
            supports_transactions: true,
            supports_composite: true,
            supports_fts: true,
            supports_drop_index: true,
            supports_unique: true,
            supports_named_index: true,
            supports_native_aggregation: false,
            supports_vector: false,
            supports_soft_delete: false,
        }
    }

    async fn ensure_collection(&self, path: &str) -> Result<(), AppError> {
        self.ensure_table(&hakobackend_core::flat_table_name(path)).await
    }

    async fn list_collections(&self) -> Result<Vec<String>, AppError> {
        // Internal `__*` collections (sessions, registry, FTS tables) are not exposed over HTTP.
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let mut sql = format!("SELECT id, data FROM {} WHERE id = ?1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        let row: Option<(String, String)> = q
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?
            .map(|r| {
                use sqlx::Row;
                (r.get::<String, _>("id"), r.get::<String, _>("data"))
            });
        Ok(row.map(|(id, text)| to_doc(id, parse_data(&text))))
    }

    async fn list(&self, collection: &str, q: &QueryOptions) -> Result<Vec<Doc>, AppError> {
        // Index hints (#257): SQL planners have no named-index hints;
        // require_index fails closed instead of silently ignoring.
        if q.require_index.is_some() {
            return Err(AppError::Unsupported(
                "require_index hints are not supported on this driver".into(),
            ));
        }
        // Complex shape (#104): or/not/elemMatch + composite cursors ride
        // conformance filtering (SQL bounds are single-field only).
        // match/match-prefix (#120): dialect FTS tokenization differs from
        // engine word matching, so they ride the same conformance lane —
        // but behind a hard cap: above MAX_RAM_SCAN_DOCS the scan rejects
        // loudly instead of fetch-all-ing an unbounded collection.
        if q.has_complex() || q.has_composite_cursor() || q.has_match() {
            // Cap every RAM-lane trigger (#120 match + complex/cursor):
            // fetch-all without a bound is a client-triggerable OOM.
            {
                let total = self.count(collection, &QueryOptions::default()).await?;
                hakobackend_core::check_ram_scan_cap(total)?;
            }
            let all = self.list(collection, &QueryOptions::default()).await?;
            let docs: Vec<Doc> = all.into_iter().filter(|d| hakobackend_core::conformance::doc_matches_options(d, q)).collect();
            return Ok(hakobackend_core::conformance::sort_and_limit(docs, q));
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let (where_, mut params) = build_where(collection, q)?;
        let mut sql = format!("SELECT id, data FROM {}{}", qi(&table), where_);
        sql.push_str(&build_order(q));
        sql.push_str(&build_page(q, &mut params));
        let mut query = sqlx::query(&sql);
        bind_params!(query, params);
        let rows = query.fetch_all(&self.pool).await.map_err(|_| AppError::Internal("db error".into()))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                use sqlx::Row;
                let id: String = r.get("id");
                let text: String = r.get("data");
                to_doc(id, parse_data(&text))
            })
            .collect())
    }

    async fn insert(&self, collection: &str, mut doc: Doc) -> Result<Doc, AppError> {
        if doc.id.is_empty() {
            doc.id = uuid_like();
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        inject_path(&mut doc.data, collection);
        let text = serde_json::Value::Object(doc.data.clone().into_iter().collect()).to_string();
        let r = sqlx::query(&format!("INSERT INTO {} (id, data) VALUES (?1, ?2) ON CONFLICT (id) DO NOTHING", qi(&table)))
            .bind(&doc.id)
            .bind(&text)
            .execute(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        if r.rows_affected() == 0 {
            return Err(AppError::AlreadyExists);
        }
        doc.data.remove(PATH_FIELD);
        Ok(doc)
    }

    async fn set(&self, collection: &str, id: &str, mut doc: Doc, merge: bool) -> Result<Doc, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        inject_path(&mut doc.data, collection);
        if merge {
            // Shallow top-level merge in Rust (json_patch = deep-merge, wrong semantics).
            let mut base = self
                .get(collection, id)
                .await?
                .map(|old| old.data)
                .unwrap_or_default();
            base.extend(doc.data);
            doc.data = base;
        }
        let text = serde_json::Value::Object(doc.data.clone().into_iter().collect()).to_string();
        if merge {
            let mut sql = format!("UPDATE {} SET data = ?1 WHERE id = ?2", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?3"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            let r = q.execute(&self.pool).await.map_err(|_| AppError::Internal("db error".into()))?;
            if r.rows_affected() == 0 {
                return self.insert(collection, Doc { id: id.into(), data: doc.data }).await;
            }
        } else {
            let text = serde_json::Value::Object(doc.data.clone().into_iter().collect()).to_string();
            sqlx::query(&format!(
                "INSERT INTO {} (id, data) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET data = excluded.data",
                qi(&table)
            ))
            .bind(id)
            .bind(&text)
            .execute(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        }
        doc.data.remove(PATH_FIELD);
        Ok(Doc { id: id.into(), data: doc.data })
    }

    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let prev = self.get(collection, id).await?;
        if prev.is_none() {
            return Ok(None);
        }
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("DELETE FROM {} WHERE id = ?1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND json_extract(data, '$.\"{PATH_FIELD}\"') = ?2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        q.execute(&self.pool).await.map_err(|_| AppError::Internal("db error".into()))?;
        Ok(prev)
    }

    async fn run_transaction(&self, ops: Vec<hakobackend_core::TxOp>) -> Result<Vec<hakobackend_core::TxOut>, AppError> {
        use hakobackend_core::{TxOpKind, TxOut};
        // Tables first (DDL outside the tx; sqlite allows it inside, but one
        // code path for all three SQL drivers beats per-driver cleverness).
        for op in &ops {
            self.ensure_table(&hakobackend_core::flat_table_name(&op.collection)).await?;
        }
        let mut tx = self.pool.begin().await.map_err(|_| AppError::Internal("db error".into()))?;
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            match op.kind {
                TxOpKind::Read => {
                    let doc = Self::get_tx(&mut tx, &op.collection, &op.id).await?;
                    out.push(TxOut { existed: doc.is_some(), doc });
                }
                TxOpKind::Put { merge, must_exist } => {
                    let body = op.doc.map(|d| d.data).unwrap_or_default();
                    let (doc, existed) =
                        Self::set_tx(&mut tx, &op.collection, &op.id, body, merge, must_exist).await?;
                    out.push(TxOut { existed, doc: Some(doc) });
                }
                TxOpKind::Delete => {
                    let old = Self::delete_tx(&mut tx, &op.collection, &op.id).await?;
                    out.push(TxOut { existed: old.is_some(), doc: old });
                }
            }
        }
        tx.commit().await.map_err(|_| AppError::Internal("db error".into()))?;
        Ok(out)
    }


    async fn count(&self, collection: &str, q: &QueryOptions) -> Result<u64, AppError> {
        // match/match-prefix (#120): no dialect pushdown — count via the
        // capped RAM-scan lane (list re-checks the cap; total pre-check
        // here keeps the error identical when called directly).
        if q.has_match() {
            let total = self.count(collection, &QueryOptions::default()).await?;
            hakobackend_core::check_ram_scan_cap(total)?;
            return Ok(self.list(collection, q).await?.len() as u64);
        }
        if q.has_complex() || q.has_composite_cursor() {
            return Ok(self.list(collection, q).await?.len() as u64);
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let (where_, params) = build_where(collection, q)?;
        let sql = format!("SELECT COUNT(*) as c FROM {}{}", qi(&table), where_);
        let mut query = sqlx::query(&sql);
        bind_params!(query, params);
        let row = query.fetch_one(&self.pool).await.map_err(|_| AppError::Internal("db error".into()))?;
        use sqlx::Row;
        Ok(row.get::<i64, _>("c") as u64)
    }

    async fn subscribe(&self, _collection: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        Ok(tokio::sync::broadcast::channel(256).0.subscribe())
    }

    async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError> {
        hakobackend_core::conformance::validate_spec(self.capabilities(), spec)?;
        if spec.unique && spec.kind == IndexKind::FullText {
            return Err(AppError::BadRequest("fts cannot be unique".into()));
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        // Logical name (contract, deterministic across drivers) vs physical (DDL per table).
        let logical = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(spec));
        let physical = safe_index_name(&table, spec);
        let unique = if spec.unique { "UNIQUE " } else { "" };
        match spec.kind {
            IndexKind::Simple | IndexKind::Composite => {
                let exprs: Vec<String> = spec.fields.iter().map(|f| jpath(f)).collect();
                // Sparse unique (#157): partial index over present values only.
                let predicate = if spec.sparse {
                    format!(" WHERE {}", exprs.iter().map(|e| format!("{e} IS NOT NULL")).collect::<Vec<_>>().join(" AND "))
                } else {
                    String::new()
                };
                sqlx::query(&format!(
                    "CREATE {unique}INDEX IF NOT EXISTS {name} ON {table} ({exprs}){predicate}",
                    name = qi(&physical),
                    table = qi(&table),
                    exprs = exprs.join(", ")
                ))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
            }
            IndexKind::FullText => {
                // FTS5 external-content: 1 field; triggers keep it in sync.
                let f = &spec.fields[0];
                let path = format!("$.\"{}\"", f.replace('"', "\"\""));
                sqlx::query(&format!("CREATE VIRTUAL TABLE IF NOT EXISTS {name} USING fts5(content, content={table}, content_rowid=\"rowid\")", name = qi(&physical), table = qi(&table)))
                    .execute(&self.pool)
                    .await
                    .map_err(|_| AppError::Internal("db error (fts5 needs an fts-enabled sqlite build)".into()))?;
                for (trg, when, body) in [
                    ("ai", "AFTER INSERT", format!("INSERT INTO {name}(rowid, content) VALUES (new.rowid, json_extract(new.data, '{path}'))", name = qi(&physical))),
                    ("ad", "AFTER DELETE", format!("INSERT INTO {name}({name}, rowid, content) VALUES ('delete', old.rowid, json_extract(old.data, '{path}'))", name = qi(&physical))),
                    ("au", "AFTER UPDATE", format!("INSERT INTO {name}({name}, rowid, content) VALUES ('delete', old.rowid, json_extract(old.data, '{path}')); INSERT INTO {name}(rowid, content) VALUES (new.rowid, json_extract(new.data, '{path}'))", name = qi(&physical))),
                ] {
                    let tname = format!("{physical}_{trg}");
                    sqlx::query(&format!(
                        "CREATE TRIGGER IF NOT EXISTS {tname} {when} ON {table} BEGIN {body}; END",
                        tname = qi(&tname),
                        table = qi(&table)
                    ))
                    .execute(&self.pool)
                    .await
                    .map_err(|_| AppError::Internal("db error".into()))?;
                }
            }
            IndexKind::Vector => {
                return Err(AppError::BadRequest("vector indexes need dim+metric: use POST /api/vector-index".into()));
            }
            IndexKind::Traverse => {
                return Err(AppError::BadRequest("traverse tracking needs no field: use POST /api/traverse-index".into()));
            }
        }
        let fields_json = serde_json::Value::Array(spec.fields.iter().map(|f| serde_json::Value::String(f.clone())).collect())
            .to_string();
        let kind = match spec.kind {
            IndexKind::Simple => "simple",
            IndexKind::Composite => "composite",
            IndexKind::FullText => "fts",
            IndexKind::Vector => "vector",
            IndexKind::Traverse => "traverse",
        };
        sqlx::query("INSERT INTO \"__ub_indexes\" (collection, name, fields, \"unique\", kind, ddl, sparse) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT (collection, name) DO UPDATE SET fields = excluded.fields, \"unique\" = excluded.\"unique\", kind = excluded.kind, ddl = excluded.ddl, sparse = excluded.sparse")
            .bind(collection)
            .bind(&logical)
            .bind(&fields_json)
            .bind(if spec.unique { 1 } else { 0 })
            .bind(kind)
            .bind(&physical)
            .bind(if spec.sparse { 1 } else { 0 })
            .execute(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        Ok(IndexInfo { name: logical, fields: spec.fields.clone(), unique: spec.unique, sparse: spec.sparse, kind: spec.kind })
    }

    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
        self.ensure_registry().await?;
        let rows = sqlx::query("SELECT name, fields, \"unique\", kind, sparse FROM \"__ub_indexes\" WHERE collection = ?1")
            .bind(collection)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        use sqlx::Row;
        Ok(rows
            .into_iter()
            .map(|r| {
                let kind = match r.get::<String, _>("kind").as_str() {
                    "composite" => IndexKind::Composite,
                    "fts" => IndexKind::FullText,
                    _ => IndexKind::Simple,
                };
                let fields: Vec<String> = serde_json::from_str::<serde_json::Value>(&r.get::<String, _>("fields"))
                    .ok()
                    .and_then(|v| v.as_array().cloned())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                IndexInfo { name: r.get("name"), fields, unique: r.get::<i64, _>("unique") != 0, sparse: r.get::<i64, _>("sparse") != 0, kind }
            })
            .collect())
    }

    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        self.ensure_registry().await?;
        let row: Option<(String, String)> = sqlx::query("SELECT kind, ddl FROM \"__ub_indexes\" WHERE collection = ?1 AND name = ?2")
            .bind(collection)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?
            .map(|r| {
                use sqlx::Row;
                (r.get("kind"), r.get("ddl"))
            });
        let (kind, ddl) = match row {
            Some((k, d)) if !d.is_empty() => (k, d),
            _ => return Err(AppError::NotFound),
        };
        if kind == "fts" {
            for t in ["ai", "ad", "au"] {
                sqlx::query(&format!("DROP TRIGGER IF EXISTS {}", qi(&format!("{ddl}_{t}"))))
                    .execute(&self.pool)
                    .await
                    .map_err(|_| AppError::Internal("db error".into()))?;
            }
            sqlx::query(&format!("DROP TABLE IF EXISTS {}", qi(&ddl)))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        } else {
            sqlx::query(&format!("DROP INDEX IF EXISTS {}", qi(&ddl)))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        sqlx::query("DELETE FROM \"__ub_indexes\" WHERE collection = ?1 AND name = ?2")
            .bind(collection)
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpath_str_quotes_once() {
        // Delimiters stay single; hostile content is escaped inside.
        assert_eq!(jpath_str("tags"), "'$.\"tags\"'");
        assert_eq!(jpath_str("a.b"), "'$.\"a\".\"b\"'");
        assert_eq!(jpath_str("o'clock"), "'$.\"o''clock\"'");
        assert_eq!(jpath_str("a\\b\"c"), "'$.\"a\\\\b\\\"c\"'");
    }

    #[test]
    fn synchronous_parse() {
        use sqlx::sqlite::SqliteSynchronous;
        assert!(matches!(parse_synchronous(""), SqliteSynchronous::Full));
        assert!(matches!(parse_synchronous("FULL"), SqliteSynchronous::Full));
        assert!(matches!(parse_synchronous("normal"), SqliteSynchronous::Normal));
    }

    fn filter(field: &str, op: FilterOp, value: serde_json::Value) -> Filter {
        Filter { field: field.into(), op, value }
    }

    fn frag_err(f: &Filter) -> bool {
        let mut sql = String::new();
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut params).is_err()
    }

    fn frag(f: &Filter) -> (String, Vec<String>) {
        let mut sql = String::new();
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut params).unwrap();
        let dbg: Vec<String> = params
            .iter()
            .map(|p| match p {
                P::F(x) => format!("F({x})"),
                P::T(s) => format!("T({s})"),
                P::I(i) => format!("I({i})"),
            })
            .collect();
        (sql, dbg)
    }

    #[test]
    fn filter_sqlite_parity() {
        // Numbers bind REAL (30 = 30.0), strings TEXT, bools INTEGER.
        let (s, p) = frag(&filter("age", FilterOp::Eq, serde_json::json!(30)));
        assert_eq!(s, "json_extract(data, '$.\"age\"') = ?");
        assert_eq!(p, vec!["F(30)"]);
        let (s, p) = frag(&filter("aktif", FilterOp::Eq, serde_json::json!(true)));
        assert_eq!(p, vec!["I(1)"]);
        assert!(s.ends_with("= ?"));
        // Ne over a missing field = false (#85 unified-match): plain <>.
        let (s, _) = frag(&filter("x", FilterOp::Ne, serde_json::json!(1)));
        assert!(s.contains("<>") && !s.contains("OR"));
        // Eq null → IS NULL; array-contains via uniform json_each.
        let (s, _) = frag(&filter("x", FilterOp::Eq, serde_json::json!(null)));
        assert!(s.contains("IS NULL"));
        let (s, p) = frag(&filter("tags", FilterOp::ArrayContains, serde_json::json!("a")));
        assert!(s.starts_with("EXISTS") && p == vec!["T(a)"]);
        let (s, p) = frag(&filter("n", FilterOp::In, serde_json::json!([1, "x"])));
        assert!(s.contains(" OR "));
        assert_eq!(p, vec!["F(1)", "T(x)"]);
        // #84 word/text ops: typeof-guarded, byte-accurate; match refuses.
        let (s, p) = frag(&filter("title", FilterOp::Contains, serde_json::json!("ell")));
        assert!(s.contains("typeof") && s.contains("instr") && p == vec!["T(ell)"]);
        let (s, p) = frag(&filter("title", FilterOp::StartsWith, serde_json::json!("He")));
        assert!(s.contains("substr") && p == vec!["T(He)", "T(He)"]);
        let (s, _) = frag(&filter("n", FilterOp::NotIn, serde_json::json!([1, 2])));
        assert!(s.contains("AND") && s.contains("<>") && !s.contains("IS NULL"));
        let (s, _) = frag(&filter("n", FilterOp::NotIn, serde_json::json!(5)));
        assert!(s.contains("json_type") && s.contains("IS NOT NULL"), "{s}");
        let (s, p) = frag(&filter("tags", FilterOp::ArrayAllEq, serde_json::json!("x")));
        assert!(s.contains("NOT EXISTS") && p == vec!["T(x)"]);
        assert!(frag_err(&filter("title", FilterOp::Match, serde_json::json!("x"))));
        assert!(frag_err(&filter("title", FilterOp::Contains, serde_json::json!(5))));
    }

    #[test]
    fn identifier_quoted() {
        assert_eq!(qi("a\"b"), "\"a\"\"b\"");
        assert_eq!(jpath("a.b"), "json_extract(data, '$.\"a\".\"b\"')");
    }

    /// Statement-cache eligibility: page values ride as bound params, so
    /// every page of the same shape shares one prepared statement.
    /// Interpolated LIMIT/OFFSET made each page a cache miss (prepare
    /// per query).
    #[test]
    fn page_sql_static_across_pages() {
        use hakobackend_core::QueryOptions;
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        let q1 = QueryOptions { limit: Some(10), offset: Some(0), ..Default::default() };
        let q2 = QueryOptions { limit: Some(10), offset: Some(20), ..Default::default() };
        assert_eq!(build_page(&q1, &mut p1), " LIMIT ? OFFSET ?");
        assert_eq!(build_page(&q2, &mut p2), " LIMIT ? OFFSET ?");
        assert!(matches!(&p1[..], [P::I(10), P::I(0)]));
        assert!(matches!(&p2[..], [P::I(10), P::I(20)]));
        let mut p3 = Vec::new();
        let q3 = QueryOptions { limit: Some(5), offset: None, ..Default::default() };
        assert_eq!(build_page(&q3, &mut p3), " LIMIT ?");
        assert!(matches!(&p3[..], [P::I(5)]));
        let mut p4 = Vec::new();
        let q4 = QueryOptions { limit: None, offset: Some(7), ..Default::default() };
        assert_eq!(build_page(&q4, &mut p4), " LIMIT -1 OFFSET ?");
        assert!(matches!(&p4[..], [P::I(7)]));
        let mut p5 = Vec::new();
        assert_eq!(build_page(&QueryOptions::default(), &mut p5), "");
        assert!(p5.is_empty());
    }

    /// Bound pages return the right rows (params actually bind).
    #[tokio::test]
    async fn paged_list_binds() {
        use hakobackend_core::{Database as _, QueryOptions};
        let db = SqliteDb::open(":memory:").await.unwrap();
        for i in 0..5 {
            let id = format!("d{i}");
            let mut data = std::collections::HashMap::new();
            data.insert("v".to_string(), serde_json::json!(i));
            db.set("t", &id, hakobackend_core::Doc { id: id.clone(), data }, false).await.unwrap();
        }
        let q = QueryOptions { limit: Some(2), offset: Some(2), ..Default::default() };
        let ids: Vec<_> = db.list("t", &q).await.unwrap().into_iter().map(|d| d.id).collect();
        assert_eq!(ids.len(), 2, "bound LIMIT/OFFSET page the rows");
    }

    /// Regression: order by id follows the id column, never the JSON body
    /// (bodies carry no id — the JSON path sorts NULLs = insertion order).
    #[tokio::test]
    async fn order_by_id_uses_column() {
        use hakobackend_core::{Database as _, Direction, OrderBy, QueryOptions};
        let db = SqliteDb::open(":memory:").await.unwrap();
        for id in ["c", "a", "b"] {
            let mut data = std::collections::HashMap::new();
            data.insert("v".to_string(), serde_json::json!(1));
            db.set("t", id, hakobackend_core::Doc { id: id.into(), data }, false).await.unwrap();
        }
        let mut q = QueryOptions::default();
        q.order_by.push(OrderBy { field: "id".into(), direction: Direction::Asc });
        let ids: Vec<_> = db.list("t", &q).await.unwrap().into_iter().map(|d| d.id).collect();
        assert_eq!(ids, vec!["a", "b", "c"], "order by id follows id order");
    }

    /// #120: plain match/match-prefix serve via the capped RAM lane on
    /// sqlite (previously a hard 400, while match+complex shapes worked).
    #[tokio::test]
    async fn match_plain_query_uses_capped_ram_lane() {
        use hakobackend_core::{Database as _, QueryOptions};
        let db = SqliteDb::open(":memory:").await.unwrap();
        let doc = |id: &str, body: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("body".to_string(), serde_json::json!(body))].into_iter().collect(),
        };
        db.set("posts", "d1", doc("d1", "the quick brown fox"), false).await.unwrap();
        db.set("posts", "d2", doc("d2", "lazy dog sleeps"), false).await.unwrap();
        db.set("posts", "d3", doc("d3", "QUICK hare runs"), false).await.unwrap();
        let mut q = QueryOptions::default();
        q.filters.push(filter("body", hakobackend_core::FilterOp::Match, serde_json::json!("quick")));
        let mut ids: Vec<_> = db.list("posts", &q).await.unwrap().into_iter().map(|d| d.id).collect();
        ids.sort();
        assert_eq!(ids, vec!["d1", "d3"], "plain match: whole-word, case-insensitive");
        assert_eq!(db.count("posts", &q).await.unwrap(), 2, "count rides the same lane");
        let mut q2 = QueryOptions::default();
        q2.filters.push(filter("body", hakobackend_core::FilterOp::MatchPrefix, serde_json::json!("qui")));
        let mut ids2: Vec<_> = db.list("posts", &q2).await.unwrap().into_iter().map(|d| d.id).collect();
        ids2.sort();
        assert_eq!(ids2, vec!["d1", "d3"], "plain match-prefix");
    }

    /// Full conformance needs live sqlite (file/:memory:) — runs without a server.
    #[tokio::test]
    async fn conformance_sqlite_memory() {
        let db =
SqliteDb::open(":memory:").await.unwrap();
        hakobackend_core::conformance::run_conformance_suite(&db).await;
        hakobackend_core::conformance::run_index_suite(&db).await;
    }

    /// Native UNIQUE index: the DB constraint (not a read-check) arbitrates
    /// concurrent duplicates; the driver maps it back to AlreadyExists.
    #[tokio::test]
    async fn unique_native_conflict() {
        use hakobackend_core::{Database as _, IndexKind, IndexSpec};
        let db = SqliteDb::open(":memory:").await.unwrap();
        db.create_index(
            "users",
            &IndexSpec { name: None, fields: vec!["email".into()], unique: true, sparse: false, kind: IndexKind::Simple },
        )
        .await
        .unwrap();
        let d = |id: &str, email: &str| hakobackend_core::Doc {
            id: id.into(),
            data: [("email".to_string(), serde_json::json!(email))].into_iter().collect(),
        };
        db.set("users", "u1", d("u1", "a@x.id"), false).await.unwrap();
        let dup = db
            .run_transaction(vec![hakobackend_core::TxOp {
                collection: "users".into(),
                id: "u2".into(),
                kind: hakobackend_core::TxOpKind::Put { merge: false, must_exist: false },
                doc: Some(d("u2", "a@x.id")),
            }])
            .await;
        assert!(matches!(dup, Err(hakobackend_core::AppError::AlreadyExists)));
    }
}