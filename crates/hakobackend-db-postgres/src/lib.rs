//! hakobackend-db-postgres: PostgreSQL addon via sqlx (native async, pool).
//!
//! Generic JSON table pattern (ported from the legacy `sql.ts` backend):
//! one table per collection (flat name) — `id TEXT PK, data JSONB`.
//! Subcollections flattened + `_collectionPath` in JSON (stripped on read).

use std::collections::{HashMap, HashSet};
use hakobackend_core::{AppError, Capabilities, Change, Database, Direction, Doc, Filter, FilterOp, IndexInfo, IndexKind, IndexSpec, QueryOptions};

const PATH_FIELD: &str = "_collectionPath";

pub struct PgDb {
    pool: sqlx::PgPool,
    verified: tokio::sync::Mutex<HashSet<String>>,
}

impl PgDb {
    pub async fn open(dsn: &str) -> Result<Self, AppError> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(10)
            .connect(dsn)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        let db = Self { pool, verified: tokio::sync::Mutex::new(HashSet::new()) };
        db.ensure_registry().await?;
        Ok(db)
    }

    async fn ensure_registry(&self) -> Result<(), AppError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS \"__ub_indexes\" (collection TEXT NOT NULL, name TEXT NOT NULL, fields JSONB NOT NULL, \"unique\" BOOLEAN NOT NULL DEFAULT FALSE, kind TEXT NOT NULL, ddl TEXT NOT NULL DEFAULT '', sparse BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (collection, name))",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        // Tolerant migration: legacy tables without the ddl column.
        sqlx::query("ALTER TABLE \"__ub_indexes\" ADD COLUMN IF NOT EXISTS ddl TEXT NOT NULL DEFAULT ''")
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        sqlx::query("ALTER TABLE \"__ub_indexes\" ADD COLUMN IF NOT EXISTS sparse BOOLEAN NOT NULL DEFAULT FALSE")
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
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
            "CREATE TABLE IF NOT EXISTS {table} (id TEXT PRIMARY KEY, data JSONB NOT NULL DEFAULT '{{}}', \"createdAt\" TIMESTAMPTZ DEFAULT now(), \"updatedAt\" TIMESTAMPTZ DEFAULT now())",
            table = qi(table)
        ))
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        self.verified.lock().await.insert(table.to_string());
        Ok(())
    }
}

// --- Pure SQL helpers (unit-tested without a DB) ---

/// Quote an identifier (injection-proof via double-quoting).
fn qi(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// JSON access: "a.b" → `(data#>'{a,b}')` (jsonb comparison, type-strict).
fn jpath(field: &str) -> String {
    // Single quotes MUST double: the path sits inside a SQL string
    // literal ('{...}') — an unescaped ' in a field name breaks out.
    let segs: Vec<String> = field.split('.').map(|s| format!("\"{}\"", s.replace('\'', "''").replace('"', "\"\""))).collect();
    format!("(data#>'{{{}}}')", segs.join(","))
}

fn push_filter(sql: &mut String, f: &Filter, n: &mut i32, params: &mut Vec<serde_json::Value>) -> Result<(), AppError> {
    let col = jpath(&f.field);
    let mut ph = || {
        *n += 1;
        format!("${}", *n)
    };
    match f.op {
        FilterOp::Eq => {
            sql.push_str(&format!("{col} = {}", ph()));
            params.push(f.value.clone());
        }
        FilterOp::Ne => {
            sql.push_str(&format!("{col} <> {}", ph()));
            params.push(f.value.clone());
        }
        FilterOp::Gt => {
            if f.value.is_null() {
                // #613 type-weight rule (jsonb present-null is exact here).
                sql.push_str(&format!("({col} IS NOT NULL AND {col} <> 'null'::jsonb)"));
            } else {
                sql.push_str(&format!("{col} > {}", ph()));
                params.push(f.value.clone());
            }
        }
        FilterOp::Gte => {
            if f.value.is_null() {
                // #613 type-weight rule (jsonb present-null is exact here).
                sql.push_str(&format!("{col} IS NOT NULL"));
            } else {
                sql.push_str(&format!("{col} >= {}", ph()));
                params.push(f.value.clone());
            }
        }
        FilterOp::Lt => {
            if f.value.is_null() {
                // #613 type-weight rule (jsonb present-null is exact here).
                sql.push_str("FALSE");
            } else {
                sql.push_str(&format!("{col} < {}", ph()));
                params.push(f.value.clone());
            }
        }
        FilterOp::Lte => {
            if f.value.is_null() {
                // #613 type-weight rule (jsonb present-null is exact here).
                sql.push_str(&format!("{col} = 'null'::jsonb"));
            } else {
                sql.push_str(&format!("{col} <= {}", ph()));
                params.push(f.value.clone());
            }
        }
        FilterOp::In => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("in needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let list: Vec<String> = arr.iter().map(|_| ph()).collect();
            sql.push_str(&format!("{col} IN ({})", list.join(",")));
            params.extend(arr.iter().cloned());
        }
        FilterOp::ArrayContains => {
            sql.push_str(&format!("{col} @> {}", ph()));
            params.push(f.value.clone());
        }
        FilterOp::ArrayContainsAny => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-any needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            // Uniform OR @> (no string assumption like ?|) — always exact.
            let parts: Vec<String> = arr.iter().map(|_| format!("{col} @> {}", ph())).collect();
            sql.push_str(&format!("({})", parts.join(" OR ")));
            params.extend(arr.iter().cloned());
        }
        // #84/#85: engine NotIn — absent field (SQL NULL here) fails
        // closed; present values match everything for non-array/empty
        // operands (jsonb present-null is not SQL NULL, so the presence
        // guard stays exact on postgres).
        FilterOp::NotIn => match f.value.as_array() {
            None => sql.push_str(&format!("{col} IS NOT NULL")),
            Some(arr) if arr.is_empty() => sql.push_str(&format!("{col} IS NOT NULL")),
            Some(arr) => {
                let mut parts = Vec::new();
                for v in arr {
                    if v.is_null() {
                        parts.push(format!("{col} IS NOT NULL"));
                    } else {
                        parts.push(format!("{col} <> {}", ph()));
                        params.push(v.clone());
                    }
                }
                sql.push_str(&format!("({})", parts.join(" AND ")));
            }
        },
        // #84: case-sensitive LIKE on the JSON text extraction, guarded by
        // jsonb_typeof so non-string doc values never match; the needle's
        // LIKE metachars are escaped in Rust before binding. Params bind
        // as jsonb (Value), so the pattern is unquoted via #>> '{}' —
        // same treatment as the path-scope param in build_where (#115
        // live-CI fix: bare $n here made PG parse the pattern as JSON).
        FilterOp::Contains => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("contains needs a string".into()));
            };
            let textcol = col.replacen("#>", "#>>", 1);
            let esc = s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            sql.push_str(&format!(
                "(jsonb_typeof({col}) = 'string' AND {textcol} LIKE '%' || ({} #>> '{{}}') || '%' ESCAPE '\\')",
                ph()
            ));
            params.push(serde_json::Value::String(esc));
        }
        FilterOp::StartsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("starts-with needs a string".into()));
            };
            let textcol = col.replacen("#>", "#>>", 1);
            let esc = s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            sql.push_str(&format!(
                "(jsonb_typeof({col}) = 'string' AND {textcol} LIKE ({} #>> '{{}}') || '%' ESCAPE '\\')",
                ph()
            ));
            params.push(serde_json::Value::String(esc));
        }
        // #612 mirror of ArrayContainsAny with AND; empty list fails
        // closed (engine rule).
        FilterOp::ArrayContainsAll => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-all needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let parts: Vec<String> = arr.iter().map(|_| format!("{col} @> {}", ph())).collect();
            sql.push_str(&format!("({})", parts.join(" AND ")));
            params.extend(arr.iter().cloned());
        }
        // #612: every element satisfies the predicate over
        // jsonb_array_elements (alias e). Scalar/presence element ops
        // only; nested array/match predicates reject loudly.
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
            let pred: String = match elem_op {
                FilterOp::Eq => {
                    let s = format!("e = {}", ph());
                    params.push(rhs.clone());
                    s
                }
                FilterOp::Ne => {
                    let s = format!("e <> {}", ph());
                    params.push(rhs.clone());
                    s
                }
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                    if rhs.is_null() {
                        // #613 weight rules; element e is always present.
                        match elem_op {
                            FilterOp::Gt => "e <> 'null'::jsonb".to_string(),
                            FilterOp::Gte => "TRUE".to_string(),
                            FilterOp::Lt => "FALSE".to_string(),
                            _ => "e = 'null'::jsonb".to_string(),
                        }
                    } else {
                        let sym = match elem_op {
                            FilterOp::Gt => ">",
                            FilterOp::Gte => ">=",
                            FilterOp::Lt => "<",
                            _ => "<=",
                        };
                        let s = format!("e {sym} {}", ph());
                        params.push(rhs.clone());
                        s
                    }
                }
                FilterOp::In => {
                    let arr = rhs.as_array().ok_or_else(|| AppError::BadRequest("array-all element in needs an array".into()))?;
                    if arr.is_empty() {
                        "FALSE".to_string()
                    } else {
                        let list: Vec<String> = arr.iter().map(|_| ph()).collect();
                        params.extend(arr.iter().cloned());
                        format!("e IN ({})", list.join(","))
                    }
                }
                FilterOp::NotIn => match rhs.as_array() {
                    None => "TRUE".to_string(),
                    Some(arr) if arr.is_empty() => "TRUE".to_string(),
                    Some(arr) => {
                        let mut parts = Vec::new();
                        for v in arr {
                            parts.push(format!("e <> {}", ph()));
                            params.push(v.clone());
                        }
                        format!("({})", parts.join(" AND "))
                    }
                },
                FilterOp::Between => {
                    let bounds = rhs.as_array().filter(|b| b.len() == 2)
                        .ok_or_else(|| AppError::BadRequest("array-all element between needs [lo, hi]".into()))?;
                    if bounds.iter().any(|b| b.is_array() || b.is_object()) {
                        return Err(AppError::BadRequest("array-all element between bounds need scalars".into()));
                    }
                    let mut parts: Vec<String> = Vec::new();
                    if bounds[0].is_null() {
                        parts.push("TRUE".to_string());
                    } else {
                        parts.push(format!("e >= {}", ph()));
                        params.push(bounds[0].clone());
                    }
                    if bounds[1].is_null() {
                        parts.push("e = 'null'::jsonb".to_string());
                    } else {
                        parts.push(format!("e <= {}", ph()));
                        params.push(bounds[1].clone());
                    }
                    format!("({})", parts.join(" AND "))
                }
                FilterOp::IsNull => "e = 'null'::jsonb".to_string(),
                FilterOp::IsNotNull => "e <> 'null'::jsonb".to_string(),
                FilterOp::Exists => "TRUE".to_string(),
                FilterOp::Contains | FilterOp::StartsWith | FilterOp::EndsWith => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element text op needs a string".into()));
                    };
                    let esc = s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
                    let like = match elem_op {
                        FilterOp::Contains => format!("'%' || ({} #>> '{{}}') || '%'", ph()),
                        FilterOp::StartsWith => format!("({} #>> '{{}}') || '%'", ph()),
                        _ => format!("'%' || ({} #>> '{{}}')", ph()),
                    };
                    params.push(serde_json::Value::String(esc));
                    format!("(jsonb_typeof(e) = 'string' AND e #>> '{{}}' LIKE {like} ESCAPE '\\')")
                }
                FilterOp::Like => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element like needs a string pattern".into()));
                    };
                    let p = ph();
                    params.push(serde_json::Value::String(s.to_string()));
                    format!("(jsonb_typeof(e) = 'string' AND e #>> '{{}}' LIKE ({p} #>> '{{}}') ESCAPE '\\')")
                }
                other => {
                    return Err(AppError::BadRequest(format!(
                        "array-all element op {} needs the hako driver (nested element predicates unsupported on postgres)",
                        other.as_wire()
                    )));
                }
            };
            // CASE (not AND) guards jsonb_array_length: PG does not
            // guarantee AND evaluation order, and length() on a scalar
            // raises 22023 instead of yielding false.
            sql.push_str(&format!(
                "(CASE WHEN jsonb_typeof({col}) IS DISTINCT FROM 'array' THEN FALSE WHEN jsonb_array_length({col}) = 0 THEN FALSE ELSE NOT EXISTS (SELECT 1 FROM jsonb_array_elements({col}) e WHERE NOT ({pred})) END)"
            ));
        }
        // #84: every element equal (IS DISTINCT FROM is null-safe);
        // empty/non-array never matches.
        FilterOp::ArrayAllEq => {
            // CASE guards jsonb_array_length (see ArrayAll above).
            sql.push_str(&format!(
                "(CASE WHEN jsonb_typeof({col}) IS DISTINCT FROM 'array' THEN FALSE WHEN jsonb_array_length({col}) = 0 THEN FALSE ELSE NOT EXISTS (SELECT 1 FROM jsonb_array_elements({col}) e WHERE e IS DISTINCT FROM {}) END)",
                ph()
            ));
            params.push(f.value.clone());
        }
        // #96: 0.25.x ops. Presence is exact on jsonb (present-null is
        // not SQL NULL); LIKE is the native dialect (case-sensitive).
        FilterOp::Between => {
            let bounds = f.value.as_array().filter(|b| b.len() == 2)
                .ok_or_else(|| AppError::BadRequest("between needs [lo, hi]".into()))?;
            if bounds.iter().any(|b| b.is_array() || b.is_object()) {
                return Err(AppError::BadRequest("between bounds need scalars".into()));
            }
            // #613: null bounds compare by type weight.
            let mut parts: Vec<String> = Vec::new();
            if bounds[0].is_null() {
                parts.push(format!("{col} IS NOT NULL"));
            } else {
                parts.push(format!("{col} >= {}", ph()));
                params.push(bounds[0].clone());
            }
            if bounds[1].is_null() {
                parts.push(format!("{col} = 'null'::jsonb"));
            } else {
                parts.push(format!("{col} <= {}", ph()));
                params.push(bounds[1].clone());
            }
            sql.push_str(&format!("({})", parts.join(" AND ")));
        }
        FilterOp::IsNull => sql.push_str(&format!("{col} = 'null'::jsonb")),
        FilterOp::IsNotNull => sql.push_str(&format!("({col} IS NOT NULL AND {col} <> 'null'::jsonb)")),
        FilterOp::Exists => sql.push_str(&format!("{col} IS NOT NULL")),
        FilterOp::EndsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("ends-with needs a string".into()));
            };
            let textcol = col.replacen("#>", "#>>", 1);
            let esc = s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            sql.push_str(&format!(
                "(jsonb_typeof({col}) = 'string' AND {textcol} LIKE '%' || ({} #>> '{{}}') ESCAPE '\\')",
                ph()
            ));
            params.push(serde_json::Value::String(esc));
        }
        FilterOp::Like => {
            let Some(p) = f.value.as_str() else {
                return Err(AppError::BadRequest("like needs a string pattern".into()));
            };
            let textcol = col.replacen("#>", "#>>", 1);
            sql.push_str(&format!(
                "(jsonb_typeof({col}) = 'string' AND {textcol} LIKE ({} #>> '{{}}') ESCAPE '\\')",
                ph()
            ));
            params.push(serde_json::Value::String(p.to_string()));
        }
        // Word-match tokenization differs (dialect FTS token rules)
        // from the engine's lowercase whitespace split — refuse loudly.
        // list/count divert match queries to the capped RAM lane (#120)
        // before build_where; this stays as defense for any other caller.
        FilterOp::Match | FilterOp::MatchPrefix => {
            return Err(AppError::BadRequest(
                "match/match-prefix need the hako driver (native word matching); postgres FTS tokenization differs".into(),
            ));
        }
    }
    Ok(())
}

/// Cursor fragment: bound on the reference field (order_by[0] or id) — contract parity.
/// `id` is a column; everything else is JSON (serde_json params bound directly as jsonb).
/// NULL drops automatically (jsonb NULL → row gone).
fn push_cursor(filters: &mut Vec<String>, q: &QueryOptions, n: &mut i32, params: &mut Vec<serde_json::Value>) {
    let field = hakobackend_core::conformance::cursor_field(q);
    let col = if field == "id" { "id".to_string() } else { jpath(field) };
    let mut bound = |op: &str, v: &serde_json::Value| {
        *n += 1;
        filters.push(format!("{col} {op} ${}", *n));
        params.push(v.clone());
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

/// Build the WHERE clause (+jsonb params): path scope + filters + cursor.
fn build_where(collection: &str, q: &QueryOptions) -> Result<(String, Vec<serde_json::Value>), AppError> {
    let mut filters = Vec::new();
    let mut params = Vec::new();
    let mut n = 0i32;
    if collection.contains('/') {
        n += 1;
        // #>> yields TEXT but params bind as jsonb: unquote the param too,
        // else `text = jsonb` is undefined (42883). All other sites bind
        // Rust strings (TEXT) and are unaffected.
        filters.push(format!("(data#>>'{{{PATH_FIELD}}}') = (${n} #>> '{{}}')"));
        params.push(serde_json::Value::String(collection.into()));
    }
    for f in &q.filters {
        let mut frag = String::new();
        push_filter(&mut frag, f, &mut n, &mut params)?;
        filters.push(frag);
    }
    push_cursor(&mut filters, q, &mut n, &mut params);
    let where_ = if filters.is_empty() { String::new() } else { format!(" WHERE {}", filters.join(" AND ")) };
    Ok((where_, params))
}

/// Page clause with bound LIMIT/OFFSET (`next` continues the $n sequence
/// from build_where). Static text per shape → per-connection prepared
/// statement cache hits; interpolated values made every page a miss.
/// Page values bind as integers AFTER the jsonb WHERE params (LIMIT
/// takes bigint, never jsonb — 42804 otherwise).
fn build_page(next: &mut i32, q: &QueryOptions, params: &mut Vec<i64>) -> String {
    let mut sql = String::new();
    if let Some(o) = q.offset {
        sql.push_str(&format!(" OFFSET ${next}"));
        params.push(o as i64);
        *next += 1;
    }
    if let Some(n) = q.limit {
        sql.push_str(&format!(" LIMIT ${next}"));
        params.push(n as i64);
        *next += 1;
    }
    sql
}

fn build_order(q: &QueryOptions) -> String {
    if q.order_by.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = q
        .order_by
        .iter()
        .map(|o| {
            // `id` is a real column (never inside the JSON body).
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

/// Scrub connection details (DSN/password must never leak into responses).
fn safe_db_err(e: sqlx::Error) -> String {
    match e.as_database_error() {
        Some(d) => format!("db error {}", d.code().map(|c| c.to_string()).unwrap_or_default()),
        None => "db error".into(),
    }
}

fn is_conflict(e: &sqlx::Error) -> bool {
    e.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505")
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

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("pg{nanos:x}{:x}", std::process::id())
}

    /// Unique-violation mapping: concurrent same-value writes race past any
    /// read-check, so the DB constraint is the arbiter — translate it back.
    fn constraint_err(e: sqlx::Error) -> AppError {
    let conflict = matches!(e, sqlx::Error::Database(ref d) if d.code().as_deref() == Some("23505"));
    if conflict {
        AppError::AlreadyExists
    } else {
        AppError::Internal(safe_db_err(e))
    }
}

/// Safe index name (<=60 chars, alnum+underscore).
fn safe_index_name(table: &str, spec: &IndexSpec) -> String {
    let base = spec.name.clone().unwrap_or_else(|| match spec.kind {
        IndexKind::Simple => format!("idx_{}_{}", table, spec.fields.join("_")),
        IndexKind::Composite => format!("idx_{}_{}", table, spec.fields.join("_")),
        IndexKind::FullText => format!("fts_{}_{}", table, spec.fields.join("_")),
        // Unreachable via the validated path (validate_spec rejects Vector
        // before DDL); total for the compiler.
        IndexKind::Vector => format!("vec_{}_{}", table, spec.fields.join("_")),
        // Same unreachable rule as Vector (validate_spec rejects first).
        IndexKind::Traverse => format!("trav_{}_{}", table, spec.fields.join("_")),
    });
    let clean: String = base.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    clean.chars().take(60).collect()
}

impl PgDb {
    /// Transactional variants: same SQL as the pool methods, but every
    /// statement runs on `&mut Transaction` (reborrowed per statement).
    /// Tables are ensured by the caller, never here.
    async fn get_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("SELECT id, data FROM {} WHERE id = $1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        let row: Option<(String, serde_json::Value)> = q
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?
            .map(|r| {
                use sqlx::Row;
                (r.get::<String, _>("id"), r.get::<serde_json::Value, _>("data"))
            });
        Ok(row.map(|(id, v)| {
            let data = v.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
            to_doc(id, data)
        }))
    }

    async fn insert_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        collection: &str,
        mut doc: Doc,
    ) -> Result<Doc, AppError> {
        if doc.id.is_empty() {
            doc.id = uuid_like();
        }
        let table = hakobackend_core::flat_table_name(collection);
        inject_path(&mut doc.data, collection);
        let data = serde_json::Value::Object(doc.data.clone().into_iter().collect());
        let r = sqlx::query(&format!("INSERT INTO {} (id, data) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING", qi(&table)))
            .bind(&doc.id)
            .bind(&data)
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
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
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
        let data = serde_json::Value::Object(data.clone().into_iter().collect());
        if merge {
            let mut sql = format!(
                "UPDATE {} SET data = data || $1, \"updatedAt\" = now() WHERE id = $2",
                qi(&table)
            );
            let mut q = sqlx::query(&sql).bind(&data).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $3"));
                q = sqlx::query(&sql).bind(&data).bind(id).bind(collection);
            }
            let r = q.execute(&mut **tx).await.map_err(constraint_err)?;
            if r.rows_affected() == 0 {
                let data: std::collections::HashMap<String, serde_json::Value> = data.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
                let doc = Self::insert_tx(&mut *tx, collection, Doc { id: id.into(), data }).await?;
                return Ok((doc, existed));
            }
        } else {
            sqlx::query(&format!(
                "INSERT INTO {} (id, data) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, \"updatedAt\" = now()",
                qi(&table)
            ))
            .bind(id)
            .bind(&data)
            .execute(&mut **tx)
            .await
            .map_err(constraint_err)?;
        }
        let mut data: std::collections::HashMap<String, serde_json::Value> = data.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
        data.remove(PATH_FIELD);
        Ok((Doc { id: id.into(), data }, existed))
    }

    async fn delete_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let prev = Self::get_tx(&mut *tx, collection, id).await?;
        if prev.is_none() {
            return Ok(None);
        }
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("DELETE FROM {} WHERE id = $1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $2 RETURNING data"));
        } else {
            sql.push_str(" RETURNING data");
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        q.fetch_optional(&mut **tx)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        Ok(prev)
    }
}

#[async_trait::async_trait]
impl Database for PgDb {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            driver: "postgres",
            supports_watch: false, // polled by core (LISTEN/NOTIFY to follow)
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
        // Internal `__*` collections (registry, sessions) are not exposed over HTTP.
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT LIKE '\\_%' ESCAPE '\\'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let mut sql = format!("SELECT id, data FROM {} WHERE id = $1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $2"));
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        let row: Option<(String, serde_json::Value)> = q
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?
            .map(|r| {
                use sqlx::Row;
                (r.get::<String, _>("id"), r.get::<serde_json::Value, _>("data"))
            });
        Ok(row.map(|(id, v)| {
            let data = v.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
            to_doc(id, data)
        }))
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
        let (where_, params) = build_where(collection, q)?;
        let mut sql = format!("SELECT id, data FROM {}{}", qi(&table), where_);
        sql.push_str(&build_order(q));
        let mut next = params.len() as i32 + 1;
        let mut page_params = Vec::new();
        sql.push_str(&build_page(&mut next, q, &mut page_params));
        let mut query = sqlx::query(&sql);
        for p in params {
            query = query.bind(p);
        }
        for p in page_params {
            query = query.bind(p);
        }
        let rows = query.fetch_all(&self.pool).await.map_err(|e| AppError::Internal(safe_db_err(e)))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                use sqlx::Row;
                let id: String = r.get("id");
                let v: serde_json::Value = r.get("data");
                let data = v.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
                to_doc(id, data)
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
        let data = serde_json::Value::Object(doc.data.clone().into_iter().collect());
        let r = sqlx::query(&format!("INSERT INTO {} (id, data) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING", qi(&table)))
            .bind(&doc.id)
            .bind(&data)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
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
        let data = serde_json::Value::Object(doc.data.clone().into_iter().collect());
        if merge {
            let mut sql = format!(
                "UPDATE {} SET data = data || $1, \"updatedAt\" = now() WHERE id = $2",
                qi(&table)
            );
            let mut q = sqlx::query(&sql).bind(&data).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $3"));
                q = sqlx::query(&sql).bind(&data).bind(id).bind(collection);
            }
            let r = q.execute(&self.pool).await.map_err(|e| AppError::Internal(safe_db_err(e)))?;
            if r.rows_affected() == 0 {
                return self.insert(collection, Doc { id: id.into(), data: doc.data }).await;
            }
        } else {
            sqlx::query(&format!(
                "INSERT INTO {} (id, data) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, \"updatedAt\" = now()",
                qi(&table)
            ))
            .bind(id)
            .bind(&data)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        }
        doc.data.remove(PATH_FIELD);
        Ok(Doc { id: id.into(), data: doc.data })
    }

    async fn delete(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let mut sql = format!("DELETE FROM {} WHERE id = $1", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND (data#>>'{{{PATH_FIELD}}}') = $2 RETURNING data"));
        } else {
            sql.push_str(" RETURNING data");
        }
        let mut q = sqlx::query(&sql).bind(id);
        if collection.contains('/') {
            q = q.bind(collection);
        }
        let row: Option<serde_json::Value> = q
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?
            .map(|r| {
                use sqlx::Row;
                r.get("data")
            });
        Ok(row.map(|v| {
            let data = v.as_object().map(|m| m.clone().into_iter().collect()).unwrap_or_default();
            to_doc(id.into(), data)
        }))
    }

    async fn run_transaction(&self, ops: Vec<hakobackend_core::TxOp>) -> Result<Vec<hakobackend_core::TxOut>, AppError> {
        use hakobackend_core::{TxOpKind, TxOut};
        for op in &ops {
            self.ensure_table(&hakobackend_core::flat_table_name(&op.collection)).await?;
        }
        let mut tx = self.pool.begin().await.map_err(|e| AppError::Internal(safe_db_err(e)))?;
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
        tx.commit().await.map_err(|e| AppError::Internal(safe_db_err(e)))?;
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
        for p in params {
            query = query.bind(p);
        }
        let row = query.fetch_one(&self.pool).await.map_err(|e| AppError::Internal(safe_db_err(e)))?;
        use sqlx::Row;
        Ok(row.get::<i64, _>("c") as u64)
    }

    async fn subscribe(&self, _collection: &str) -> Result<tokio::sync::broadcast::Receiver<Change>, AppError> {
        // ponytail: polled by core until LISTEN/NOTIFY lands.
        Ok(tokio::sync::broadcast::channel(256).0.subscribe())
    }

    async fn create_index(&self, collection: &str, spec: &IndexSpec) -> Result<IndexInfo, AppError> {
        hakobackend_core::conformance::validate_spec(self.capabilities(), spec)?;
        if spec.unique && spec.kind == IndexKind::FullText {
            return Err(AppError::BadRequest("fts cannot be unique".into()));
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        // Logical name (contract) vs physical (DDL per table).
        let logical = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(spec));
        let physical = safe_index_name(&table, spec);
        let unique = if spec.unique { "UNIQUE " } else { "" };
        // Sparse unique (#157): partial index over present values only.
        let sparse_pred = |fields: &[String]| -> String {
            if spec.sparse {
                format!(" WHERE {}", fields.iter().map(|f| format!("(data#>'{{{}}}') IS NOT NULL", f.replace('\'', "''"))).collect::<Vec<_>>().join(" AND "))
            } else {
                String::new()
            }
        };
        let ddl = match spec.kind {
            IndexKind::Simple => {
                let f = &spec.fields[0];
                format!("CREATE {unique}INDEX IF NOT EXISTS {name} ON {table} ((data#>'{{{f}}}')){pred}", name = qi(&physical), table = qi(&table), f = f.replace('\'', "''"), pred = sparse_pred(&spec.fields[..1]))
            }
            IndexKind::Composite => {
                let exprs: Vec<String> =
                    spec.fields.iter().map(|f| format!("(data#>'{{{}}}')", f.replace('\'', "''"))).collect();
                format!("CREATE {unique}INDEX IF NOT EXISTS {name} ON {table} ({exprs}){pred}", name = qi(&physical), table = qi(&table), exprs = exprs.join(", "), pred = sparse_pred(&spec.fields))
            }
            IndexKind::FullText => {
                let f = &spec.fields[0];
                format!(
                    "CREATE INDEX IF NOT EXISTS {name} ON {table} USING gin (to_tsvector('simple', data#>>'{{{f}}}'))",
                    name = qi(&physical),
                    table = qi(&table),
                    f = f.replace('\'', "''")
                )
            }
            IndexKind::Vector => {
                return Err(AppError::BadRequest("vector indexes need dim+metric: use POST /api/vector-index".into()));
            }
            IndexKind::Traverse => {
                return Err(AppError::BadRequest("traverse tracking needs no field: use POST /api/traverse-index".into()));
            }
        };
        sqlx::query(&ddl).execute(&self.pool).await.map_err(|e| {
            if is_conflict(&e) {
                AppError::AlreadyExists
            } else {
                AppError::Internal(safe_db_err(e))
            }
        })?;
        let fields_json = serde_json::Value::Array(spec.fields.iter().map(|f| serde_json::Value::String(f.clone())).collect());
        let kind = match spec.kind {
            IndexKind::Simple => "simple",
            IndexKind::Composite => "composite",
            IndexKind::FullText => "fts",
            IndexKind::Vector => "vector",
            IndexKind::Traverse => "traverse",
        };
        sqlx::query("INSERT INTO \"__ub_indexes\" (collection, name, fields, \"unique\", kind, ddl, sparse) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (collection, name) DO UPDATE SET fields = EXCLUDED.fields, \"unique\" = EXCLUDED.\"unique\", kind = EXCLUDED.kind, ddl = EXCLUDED.ddl, sparse = EXCLUDED.sparse")
            .bind(collection)
            .bind(&logical)
            .bind(&fields_json)
            .bind(spec.unique)
            .bind(kind)
            .bind(&physical)
            .bind(spec.sparse)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        Ok(IndexInfo { name: logical, fields: spec.fields.clone(), unique: spec.unique, sparse: spec.sparse, kind: spec.kind })
    }

    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>, AppError> {
        self.ensure_registry().await?;
        let rows = sqlx::query("SELECT name, fields, \"unique\", kind, sparse FROM \"__ub_indexes\" WHERE collection = $1")
            .bind(collection)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        use sqlx::Row;
        Ok(rows
            .into_iter()
            .map(|r| {
                let kind = match r.get::<String, _>("kind").as_str() {
                    "composite" => IndexKind::Composite,
                    "fts" => IndexKind::FullText,
                    _ => IndexKind::Simple,
                };
                let fields: Vec<String> = r
                    .get::<serde_json::Value, _>("fields")
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                IndexInfo { name: r.get("name"), fields, unique: r.get("unique"), sparse: r.get("sparse"), kind }
            })
            .collect())
    }

    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        self.ensure_registry().await?;
        let ddl: Option<String> = sqlx::query("SELECT ddl FROM \"__ub_indexes\" WHERE collection = $1 AND name = $2")
            .bind(collection)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?
            .map(|r| {
                use sqlx::Row;
                r.get("ddl")
            });
        let ddl = match ddl {
            Some(d) if !d.is_empty() => d,
            _ => return Err(AppError::NotFound),
        };
        sqlx::query(&format!("DROP INDEX IF EXISTS {}", qi(&ddl)))
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        sqlx::query("DELETE FROM \"__ub_indexes\" WHERE collection = $1 AND name = $2")
            .bind(collection)
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(safe_db_err(e)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(field: &str, op: FilterOp, value: serde_json::Value) -> Filter {
        Filter { field: field.into(), op, value }
    }

    fn frag(f: &Filter) -> (String, Vec<serde_json::Value>) {
        let mut sql = String::new();
        let mut n = 0;
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut n, &mut params).unwrap();
        (sql, params)
    }

    fn frag_err(f: &Filter) -> bool {
        let mut sql = String::new();
        let mut n = 0;
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut n, &mut params).is_err()
    }

    /// `id` orders by the real column (never the JSON body, which has none).
    #[test]
    fn build_order_id_uses_column() {
        use hakobackend_core::{Direction, OrderBy, QueryOptions};
        let mut q = QueryOptions::default();
        q.order_by.push(OrderBy { field: "id".into(), direction: Direction::Asc });
        assert!(build_order(&q).contains("id ASC"));
        let mut q = QueryOptions::default();
        q.order_by.push(OrderBy { field: "id".into(), direction: Direction::Desc });
        q.order_by.push(OrderBy { field: "age".into(), direction: Direction::Asc });
        let s = build_order(&q);
        assert!(s.contains("id DESC"), "{s}");
        assert!(s.contains("data#>'"), "{s}");
    }

    /// Page values ride as bound params ($n continues the WHERE sequence),
    /// so every page of the same shape shares one prepared statement.
    /// Page params bind as integers (LIMIT takes bigint, not jsonb).
    #[test]
    fn page_placeholders_static() {
        use hakobackend_core::QueryOptions;
        let mut p1: Vec<i64> = Vec::new();
        let mut n1 = 1;
        let q1 = QueryOptions { limit: Some(10), offset: Some(0), ..Default::default() };
        assert_eq!(build_page(&mut n1, &q1, &mut p1), " OFFSET $1 LIMIT $2");
        assert_eq!(p1, vec![0, 10]);
        // Different page, same text (cache hit); numbering follows params.
        let mut p2: Vec<i64> = Vec::new();
        let mut n2 = 2;
        let q2 = QueryOptions { limit: Some(10), offset: Some(20), ..Default::default() };
        assert_eq!(build_page(&mut n2, &q2, &mut p2), " OFFSET $2 LIMIT $3");
        assert_eq!(p2, vec![20, 10]);
    }

    #[test]
    fn filter_sql_parity() {
        // jsonb type-strict: numbers stay numbers ($n = jsonb), not text.
        let (s, p) = frag(&filter("age", FilterOp::Eq, serde_json::json!(30)));
        assert_eq!(s, "(data#>'{\"age\"}') = $1");
        assert_eq!(p, vec![serde_json::json!(30)]);
        // Nested dot-notation → the #> operator.
        let (s, _) = frag(&filter("a.b", FilterOp::Gt, serde_json::json!(1)));
        assert_eq!(s, "(data#>'{\"a\",\"b\"}') > $1");
        // In expands one placeholder per element.
        let (s, p) = frag(&filter("age", FilterOp::In, serde_json::json!([1, 2])));
        assert_eq!(s, "(data#>'{\"age\"}') IN ($1,$2)");
        assert_eq!(p.len(), 2);
        // Array-contains via @> (uniform, no string assumption).
        let (s, _) = frag(&filter("tags", FilterOp::ArrayContains, serde_json::json!("x")));
        assert_eq!(s, "(data#>'{\"tags\"}') @> $1");
        let (s, p) = frag(&filter("tags", FilterOp::ArrayContainsAny, serde_json::json!(["x", "y"])));
        assert!(s.starts_with('(') && s.contains(" OR "));
        assert_eq!(p.len(), 2);
        // #84 word/text ops: typeof-guarded LIKE on #>> text, escaped needle.
        let (s, p) = frag(&filter("title", FilterOp::Contains, serde_json::json!("a%b")));
        assert!(s.contains("jsonb_typeof") && s.contains("#>>") && s.contains("LIKE '%' || ($1 #>> '{}') || '%' ESCAPE '\\'"));
        assert_eq!(p, vec![serde_json::json!("a\\%b")]);
        let (s, _) = frag(&filter("title", FilterOp::StartsWith, serde_json::json!("He")));
        assert!(s.contains("LIKE ($1 #>> '{}') || '%'"));
        let (s, _) = frag(&filter("n", FilterOp::NotIn, serde_json::json!([1, 2])));
        assert!(s.contains("AND") && s.contains("<>") && !s.contains("IS NULL"));
        let (s, _) = frag(&filter("tags", FilterOp::ArrayAllEq, serde_json::json!("x")));
        assert!(s.contains("IS DISTINCT FROM"));
        assert!(frag_err(&filter("title", FilterOp::Match, serde_json::json!("x"))));
        assert!(frag_err(&filter("title", FilterOp::Contains, serde_json::json!(5))));
    }

    #[test]
    fn where_scope_and_cursor() {
        let mut q = QueryOptions::default();
        let (w, p) = build_where("posts/1/revisions", &q).unwrap();
        assert!(w.contains(PATH_FIELD) && p.len() == 1);
        let (w2, _) = build_where("posts", &q).unwrap();
        assert!(w2.is_empty());
        // Cursor: bound on order_by[0], NULL drops automatically (no IS NULL patch).
        q.order_by.push(hakobackend_core::OrderBy { field: "age".into(), direction: hakobackend_core::Direction::Asc });
        q.start_after = Some(serde_json::json!(25));
        q.end_at = Some(serde_json::json!(35));
        let (w3, p3) = build_where("posts", &q).unwrap();
        assert!(w3.contains('>') && w3.contains("<=") && p3.len() == 2);
        // id reference = column (not JSON).
        let mut qi = QueryOptions::default();
        qi.start_at = Some(serde_json::json!("abc"));
        let (w4, _) = build_where("posts", &qi).unwrap();
        assert!(w4.contains("id >="));
    }

    #[test]
    fn identifier_quoted() {
        assert_eq!(qi("weird\"name"), "\"weird\"\"name\"");
        assert_eq!(jpath("a.b"), "(data#>'{\"a\",\"b\"}')");
    }

    /// Full conformance needs live Postgres — via env UB_PG_DSN, ignored by default.
    #[tokio::test]
    async fn conformance_pg() {
        // Live-server suite (#115): runs wherever UB_PG_DSN is set (ci-quick
        // service containers); plain `cargo test` without a DSN skips.
        let Ok(dsn) = std::env::var("UB_PG_DSN") else {
            eprintln!("skipping conformance_pg: UB_PG_DSN not set");
            return;
        };
        let db = PgDb::open(&dsn).await.unwrap();
        hakobackend_core::conformance::run_conformance_suite(&db).await;
        hakobackend_core::conformance::run_index_suite(&db).await;
    }
}
