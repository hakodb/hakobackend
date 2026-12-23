//! hakobackend-db-mysql: MySQL/MariaDB addon via sqlx (pool).
//!
//! Postgres-pattern diffusion: generic JSON table per collection (flat name).
//! Dialect: `JSON_EXTRACT(data, path) = CAST(? AS JSON)` comparison
//! (type-strict across numbers/strings/bools — contract parity).
//! FTS via generated STORED columns + FULLTEXT (managed by the driver, `__fts_` prefix).

use std::collections::{HashMap, HashSet};
use hakobackend_core::{AppError, Capabilities, Change, Database, Direction, Doc, Filter, FilterOp, IndexInfo, IndexKind, IndexSpec, QueryOptions};

const PATH_FIELD: &str = "_collectionPath";

pub struct MysqlDb {
    pool: sqlx::MySqlPool,
    verified: tokio::sync::Mutex<HashSet<String>>,
}

impl MysqlDb {
    pub async fn open(dsn: &str) -> Result<Self, AppError> {
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(10)
            .connect(dsn)
            .await
            .map_err(|_| AppError::Internal("db error".into()))?;
        let db = Self { pool, verified: tokio::sync::Mutex::new(HashSet::new()) };
        db.ensure_registry().await?;
        Ok(db)
    }

    async fn ensure_registry(&self) -> Result<(), AppError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS `__ub_indexes` (collection VARCHAR(255) NOT NULL, name VARCHAR(191) NOT NULL, fields TEXT NOT NULL, `unique` BOOLEAN NOT NULL DEFAULT FALSE, kind VARCHAR(16) NOT NULL, ddl VARCHAR(191) NOT NULL DEFAULT '', sparse BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (collection(191), name))",
        )
        .execute(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?;
        // Tolerant migration: legacy tables without the ddl column.
        let has: Option<String> = sqlx::query(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '__ub_indexes' AND COLUMN_NAME = 'ddl'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?
        .map(|r| {
            use sqlx::Row;
            r.get("COLUMN_NAME")
        });
        if has.is_none() {
            sqlx::query("ALTER TABLE `__ub_indexes` ADD COLUMN ddl VARCHAR(191) NOT NULL DEFAULT ''")
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        // Sparse column (#157): recorded for reporting; MySQL has no
        // partial indexes, but its unique NULL-distinct semantics give
        // the same observable behavior (absent => JSON_EXTRACT NULL).
        let has_sparse: Option<String> = sqlx::query(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '__ub_indexes' AND COLUMN_NAME = 'sparse'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?
        .map(|r| {
            use sqlx::Row;
            r.get("COLUMN_NAME")
        });
        if has_sparse.is_none() {
            sqlx::query("ALTER TABLE `__ub_indexes` ADD COLUMN sparse BOOLEAN NOT NULL DEFAULT FALSE")
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        Ok(())
    }

    /// Find an index by logical name (used for idempotent create).
    async fn find_index(&self, collection: &str, name: &str) -> Result<Option<IndexInfo>, AppError> {
        self.ensure_registry().await?;
        let row: Option<(String, String, i8, String, i8)> =
            sqlx::query("SELECT name, fields, `unique`, kind, sparse FROM `__ub_indexes` WHERE collection = ? AND name = ?")
                .bind(collection)
                .bind(name)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?
                .map(|r| {
                    use sqlx::Row;
                    (r.get("name"), r.get("fields"), r.get("unique"), r.get("kind"), r.get("sparse"))
                });
        Ok(row.map(|(name, fields_json, unique, kind_s, sparse)| {
            let kind = match kind_s.as_str() {
                "composite" => IndexKind::Composite,
                "fts" => IndexKind::FullText,
                _ => IndexKind::Simple,
            };
            let fields: Vec<String> = serde_json::from_str::<serde_json::Value>(&fields_json)
                .ok()
                .and_then(|v| v.as_array().cloned())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            IndexInfo { name, fields, unique: unique != 0, sparse: sparse != 0, kind }
        }))
    }

    async fn ensure_table(&self, table: &str) -> Result<(), AppError> {
        {
            let g = self.verified.lock().await;
            if g.contains(table) {
                return Ok(());
            }
        }
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS {table} (id VARCHAR(255) PRIMARY KEY, data JSON NOT NULL, createdAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP)",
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
    format!("`{}`", name.replace('`', "``"))
}

/// JSON path: "a.b" → `$."a"."b"`. Backslashes escaped first so a
/// hostile field can't smuggle path escapes (`\"` collapsing).
fn jpath(field: &str) -> String {
    let segs: Vec<String> = field
        .split('.')
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    format!("$.{}", segs.join("."))
}

/// Extraction: `JSON_EXTRACT(data, '$."a"."b"')`.
fn jcol(field: &str) -> String {
    format!("JSON_EXTRACT(data, '{}')", jpath(field).replace('\'', "''"))
}

/// Value as JSON text for `CAST(? AS JSON)` (type-strict comparison).
fn json_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => None,
        _ => Some(v.to_string()),
    }
}

fn push_filter(sql: &mut String, f: &Filter, params: &mut Vec<String>) -> Result<(), AppError> {
    let col = jcol(&f.field);
    let cmp = |sql: &mut String, op: &str, v: &serde_json::Value, params: &mut Vec<String>| {
        sql.push_str(&format!("{col} {op} CAST(? AS JSON)"));
        params.push(v.to_string());
    };
    match f.op {
        FilterOp::Eq => match json_text(&f.value) {
            Some(_) => cmp(sql, "=", &f.value, params),
            // Eq null/object: NULL is never == ; objects/arrays lack comparison support.
            None if f.value.is_null() => sql.push_str(&format!("{col} IS NULL")),
            None => sql.push_str("FALSE"),
        },
        // Absent field fails Ne (#85: engine 0.25 unified-match) — plain
        // <> excludes SQL NULL (absent; present-null nuance unobservable
        // through JSON_EXTRACT's SQL NULL).
        FilterOp::Ne => match json_text(&f.value) {
            Some(_) => {
                sql.push_str(&format!("{col} <> CAST(? AS JSON)"));
                params.push(f.value.to_string());
            }
            None => sql.push_str(&format!("{col} IS NOT NULL")),
        },
        FilterOp::Gt => {
            if f.value.is_null() {
                // #613 type-weight rule: null bound decides on presence.
                if "Gt" == "Lt" {
                    sql.push_str("FALSE");
                } else {
                    sql.push_str(&format!("(JSON_CONTAINS_PATH(data, 'one', '{path}') AND {col} <> CAST('null' AS JSON))", path = jpath(&f.field).replace('\'', "''")));
                }
            } else {
                json_text(&f.value).ok_or_else(|| AppError::BadRequest("comparison needs a scalar".into()))?;
                cmp(sql, ">", &f.value, params);
            }
        }
        FilterOp::Gte => {
            if f.value.is_null() {
                // #613 type-weight rule: null bound decides on presence.
                if "Gte" == "Lt" {
                    sql.push_str("FALSE");
                } else {
                    sql.push_str(&format!("JSON_CONTAINS_PATH(data, 'one', '{path}')", path = jpath(&f.field).replace('\'', "''")));
                }
            } else {
                json_text(&f.value).ok_or_else(|| AppError::BadRequest("comparison needs a scalar".into()))?;
                cmp(sql, ">=", &f.value, params);
            }
        }
        FilterOp::Lt => {
            if f.value.is_null() {
                // #613 type-weight rule: null bound decides on presence.
                sql.push_str("FALSE");
            } else {
                json_text(&f.value).ok_or_else(|| AppError::BadRequest("comparison needs a scalar".into()))?;
                cmp(sql, "<", &f.value, params);
            }
        }
        FilterOp::Lte => {
            if f.value.is_null() {
                // #613 type-weight rule: null bound decides on presence.
                sql.push_str(&format!("{col} = CAST('null' AS JSON)"));
            } else {
                json_text(&f.value).ok_or_else(|| AppError::BadRequest("comparison needs a scalar".into()))?;
                cmp(sql, "<=", &f.value, params);
            }
        }
        FilterOp::In => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("in needs an array".into()))?;
            let mut parts = Vec::new();
            for v in arr {
                match json_text(v) {
                    Some(_) => {
                        parts.push(format!("{col} = CAST(? AS JSON)"));
                        params.push(v.to_string());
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
        // Uniform JSON_CONTAINS (no string assumption).
        FilterOp::ArrayContains => {
            json_text(&f.value).ok_or_else(|| AppError::BadRequest("array-contains needs a scalar".into()))?;
            sql.push_str(&format!("JSON_CONTAINS({col}, CAST(? AS JSON))"));
            params.push(f.value.to_string());
        }
        FilterOp::ArrayContainsAny => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-any needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let mut parts = Vec::new();
            for v in arr {
                json_text(v).ok_or_else(|| AppError::BadRequest("array-contains-any needs scalars".into()))?;
                parts.push(format!("JSON_CONTAINS({col}, CAST(? AS JSON))"));
                params.push(v.to_string());
            }
            sql.push_str(&format!("({})", parts.join(" OR ")));
        }
        // #612 mirror of ArrayContainsAny with AND; empty list fails
        // closed (engine rule).
        FilterOp::ArrayContainsAll => {
            let arr = f.value.as_array().ok_or_else(|| AppError::BadRequest("array-contains-all needs an array".into()))?;
            if arr.is_empty() {
                sql.push_str("FALSE");
                return Ok(());
            }
            let mut parts = Vec::new();
            for v in arr {
                json_text(v).ok_or_else(|| AppError::BadRequest("array-contains-all needs scalars".into()))?;
                parts.push(format!("JSON_CONTAINS({col}, CAST(? AS JSON))"));
                params.push(v.to_string());
            }
            sql.push_str(&format!("({})", parts.join(" AND ")));
        }
        // #84/#85: engine NotIn — absent fails closed; present values
        // match everything for non-array/empty operands (presence via
        // JSON_CONTAINS_PATH, which separates present-null from absent).
        FilterOp::NotIn => match f.value.as_array() {
            None => sql.push_str(&format!("JSON_CONTAINS_PATH(data, 'one', '{}')", jpath(&f.field).replace('\'', "''"))),
            Some(arr) if arr.is_empty() => sql.push_str(&format!("JSON_CONTAINS_PATH(data, 'one', '{}')", jpath(&f.field).replace('\'', "''"))),
            Some(arr) => {
                let mut parts = Vec::new();
                for v in arr {
                    match json_text(v) {
                        Some(_) => {
                            parts.push(format!("{col} <> CAST(? AS JSON)"));
                            params.push(v.to_string());
                        }
                        None => parts.push(format!("{col} IS NOT NULL")),
                    }
                }
                sql.push_str(&format!("({})", parts.join(" AND ")));
            }
        },
        // #84: LOCATE under BINARY is byte-accurate (collation-proof,
        // case-sensitive); JSON_TYPE guard keeps non-strings out.
        FilterOp::Contains => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("contains needs a string".into()));
            };
            sql.push_str(&format!(
                "(JSON_TYPE({col}) = 'STRING' AND LOCATE(BINARY ?, BINARY JSON_UNQUOTE({col})) > 0)"
            ));
            params.push(s.to_string());
        }
        FilterOp::StartsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("starts-with needs a string".into()));
            };
            sql.push_str(&format!(
                "(JSON_TYPE({col}) = 'STRING' AND LEFT(JSON_UNQUOTE({col}), CHAR_LENGTH(?)) = BINARY ?)"
            ));
            params.push(s.to_string());
            params.push(s.to_string());
        }
        // #612: every element satisfies the predicate over JSON_TABLE
        // rows (alias t.v). Scalar/presence element ops only; nested
        // array/match predicates reject loudly.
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
                        "t.v = CAST('null' AS JSON)".to_string()
                    } else {
                        match json_text(rhs) {
                            Some(_) => {
                                params.push(rhs.to_string());
                                "t.v = CAST(? AS JSON)".to_string()
                            }
                            None => "0".to_string(),
                        }
                    }
                }
                FilterOp::Ne => {
                    if rhs.is_null() {
                        "t.v <> CAST('null' AS JSON)".to_string()
                    } else {
                        match json_text(rhs) {
                            Some(_) => {
                                params.push(rhs.to_string());
                                "t.v <> CAST(? AS JSON)".to_string()
                            }
                            None => "1".to_string(),
                        }
                    }
                }
                FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte => {
                    if rhs.is_null() {
                        // #613 weight rules; element t.v is always present.
                        match elem_op {
                            FilterOp::Gt => "t.v <> CAST('null' AS JSON)".to_string(),
                            FilterOp::Gte => "1".to_string(),
                            FilterOp::Lt => "0".to_string(),
                            _ => "t.v = CAST('null' AS JSON)".to_string(),
                        }
                    } else {
                        json_text(rhs).ok_or_else(scalar_err)?;
                        let sym = match elem_op {
                            FilterOp::Gt => ">",
                            FilterOp::Gte => ">=",
                            FilterOp::Lt => "<",
                            _ => "<=",
                        };
                        params.push(rhs.to_string());
                        format!("t.v {sym} CAST(? AS JSON)")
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
                                parts.push("t.v = CAST('null' AS JSON)".to_string());
                            } else {
                                match json_text(v) {
                                    Some(_) => {
                                        parts.push("t.v = CAST(? AS JSON)".to_string());
                                        params.push(v.to_string());
                                    }
                                    None => parts.push("0".to_string()),
                                }
                            }
                        }
                        format!("({})", parts.join(" OR "))
                    }
                }
                FilterOp::NotIn => match rhs.as_array() {
                    None => "1".to_string(),
                    Some(arr) if arr.is_empty() => "1".to_string(),
                    Some(arr) => {
                        let mut parts = Vec::new();
                        for v in arr {
                            if v.is_null() {
                                parts.push("t.v <> CAST('null' AS JSON)".to_string());
                            } else {
                                match json_text(v) {
                                    Some(_) => {
                                        parts.push("t.v <> CAST(? AS JSON)".to_string());
                                        params.push(v.to_string());
                                    }
                                    None => parts.push("1".to_string()),
                                }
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
                        json_text(&bounds[0]).ok_or_else(scalar_err)?;
                        parts.push("t.v >= CAST(? AS JSON)".to_string());
                        params.push(bounds[0].to_string());
                    }
                    if bounds[1].is_null() {
                        parts.push("t.v = CAST('null' AS JSON)".to_string());
                    } else {
                        json_text(&bounds[1]).ok_or_else(scalar_err)?;
                        parts.push("t.v <= CAST(? AS JSON)".to_string());
                        params.push(bounds[1].to_string());
                    }
                    format!("({})", parts.join(" AND "))
                }
                FilterOp::IsNull => "t.v = CAST('null' AS JSON)".to_string(),
                FilterOp::IsNotNull => "t.v <> CAST('null' AS JSON)".to_string(),
                FilterOp::Exists => "1".to_string(),
                FilterOp::Contains => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element contains needs a string".into()));
                    };
                    params.push(s.to_string());
                    "(JSON_TYPE(t.v) = 'STRING' AND LOCATE(BINARY ?, BINARY JSON_UNQUOTE(t.v)) > 0)".to_string()
                }
                FilterOp::StartsWith => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element starts-with needs a string".into()));
                    };
                    params.push(s.to_string());
                    params.push(s.to_string());
                    "(JSON_TYPE(t.v) = 'STRING' AND LEFT(JSON_UNQUOTE(t.v), CHAR_LENGTH(?)) = BINARY ?)".to_string()
                }
                FilterOp::EndsWith => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element ends-with needs a string".into()));
                    };
                    params.push(s.to_string());
                    params.push(s.to_string());
                    "(JSON_TYPE(t.v) = 'STRING' AND RIGHT(JSON_UNQUOTE(t.v), CHAR_LENGTH(?)) = BINARY ?)".to_string()
                }
                FilterOp::Like => {
                    let Some(s) = rhs.as_str() else {
                        return Err(AppError::BadRequest("array-all element like needs a string pattern".into()));
                    };
                    params.push(s.to_string());
                    "(JSON_TYPE(t.v) = 'STRING' AND JSON_UNQUOTE(t.v) LIKE BINARY ?)".to_string()
                }
                other => {
                    return Err(AppError::BadRequest(format!(
                        "array-all element op {} needs the hako driver (nested element predicates unsupported on mysql)",
                        other.as_wire()
                    )));
                }
            };
            sql.push_str(&format!(
                "(JSON_TYPE({col}) = 'ARRAY' AND JSON_LENGTH({col}) > 0 AND NOT EXISTS (SELECT 1 FROM JSON_TABLE({col}, '$[*]' COLUMNS (v JSON PATH '$')) t WHERE NOT ({pred})))"
            ));
        }
        // #84: every element equal; empty/non-array never matches.
        // JSON_TABLE expands the array (MySQL 8 / MariaDB 10.6+).
        FilterOp::ArrayAllEq => {
            if f.value.is_null() {
                sql.push_str(&format!(
                    "(JSON_TYPE({col}) = 'ARRAY' AND JSON_LENGTH({col}) > 0 AND NOT EXISTS (SELECT 1 FROM JSON_TABLE({col}, '$[*]' COLUMNS (v JSON PATH '$')) t WHERE t.v IS NOT NULL))"
                ));
            } else {
                json_text(&f.value).ok_or_else(|| AppError::BadRequest("array-all-eq needs a scalar".into()))?;
                sql.push_str(&format!(
                    "(JSON_TYPE({col}) = 'ARRAY' AND JSON_LENGTH({col}) > 0 AND NOT EXISTS (SELECT 1 FROM JSON_TABLE({col}, '$[*]' COLUMNS (v JSON PATH '$')) t WHERE t.v IS NULL OR t.v <> CAST(? AS JSON)))"
                ));
                params.push(f.value.to_string());
            }
        }
        // #96: 0.25.x ops. Presence via JSON_CONTAINS_PATH (separates
        // present-null from absent); LIKE BINARY / RIGHT+BEFORE are
        // byte-accurate under any collation.
        FilterOp::Between => {
            let bounds = f.value.as_array().filter(|b| b.len() == 2)
                .ok_or_else(|| AppError::BadRequest("between needs [lo, hi]".into()))?;
            // #613: null bounds compare by type weight.
            let mut parts: Vec<String> = Vec::new();
            if bounds[0].is_null() {
                parts.push(format!("JSON_CONTAINS_PATH(data, 'one', '{}')", jpath(&f.field).replace('\'', "''")));
            } else {
                json_text(&bounds[0]).ok_or_else(|| AppError::BadRequest("between bounds need scalars".into()))?;
                parts.push(format!("{col} >= CAST(? AS JSON)"));
                params.push(bounds[0].to_string());
            }
            if bounds[1].is_null() {
                parts.push(format!("{col} = CAST('null' AS JSON)"));
            } else {
                json_text(&bounds[1]).ok_or_else(|| AppError::BadRequest("between bounds need scalars".into()))?;
                parts.push(format!("{col} <= CAST(? AS JSON)"));
                params.push(bounds[1].to_string());
            }
            sql.push_str(&format!("({})", parts.join(" AND ")));
        }
        FilterOp::IsNull => sql.push_str(&format!("{col} = CAST('null' AS JSON)")),
        FilterOp::IsNotNull => sql.push_str(&format!("({col} IS NOT NULL AND {col} <> CAST('null' AS JSON))")),
        FilterOp::Exists => {
            sql.push_str(&format!("JSON_CONTAINS_PATH(data, 'one', '{}')", jpath(&f.field).replace('\'', "''")));
        }
        FilterOp::EndsWith => {
            let Some(s) = f.value.as_str() else {
                return Err(AppError::BadRequest("ends-with needs a string".into()));
            };
            sql.push_str(&format!(
                "(JSON_TYPE({col}) = 'STRING' AND RIGHT(JSON_UNQUOTE({col}), CHAR_LENGTH(?)) = BINARY ?)"
            ));
            params.push(s.to_string());
            params.push(s.to_string());
        }
        FilterOp::Like => {
            let Some(p) = f.value.as_str() else {
                return Err(AppError::BadRequest("like needs a string pattern".into()));
            };
            sql.push_str(&format!(
                "(JSON_TYPE({col}) = 'STRING' AND JSON_UNQUOTE({col}) LIKE BINARY ?)"
            ));
            params.push(p.to_string());
        }
        // Word-match tokenization differs (dialect FTS token rules)
        // from the engine's lowercase whitespace split — refuse loudly.
        // list/count divert match queries to the capped RAM lane (#120)
        // before build_where; this stays as defense for any other caller.
        FilterOp::Match | FilterOp::MatchPrefix => {
            return Err(AppError::BadRequest(
                "match/match-prefix need the hako driver (native word matching); mysql FULLTEXT tokenization differs".into(),
            ));
        }
    }
    Ok(())
}

fn build_where(collection: &str, q: &QueryOptions) -> Result<(String, Vec<String>), AppError> {
    let mut filters = Vec::new();
    let mut params = Vec::new();
    if collection.contains('/') {
        filters.push(format!("JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
        params.push(collection.to_string());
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

/// Cursor fragment: `col OP CAST(? AS JSON)` (type-strict, contract parity).
/// Null/object bounds → FALSE. `id` = a plain text column.
fn push_cursor(filters: &mut Vec<String>, q: &QueryOptions, params: &mut Vec<String>) {
    let field = hakobackend_core::conformance::cursor_field(q);
    let mut bound = |op: &str, v: &serde_json::Value| {
        if field == "id" {
            match v.as_str() {
                Some(s) => {
                    filters.push(format!("id {op} ?"));
                    params.push(s.to_string());
                }
                None => filters.push("FALSE".into()),
            }
            return;
        }
        match json_text(v) {
            Some(_) => {
                filters.push(format!("{} {op} CAST(? AS JSON)", jcol(field)));
                params.push(v.to_string());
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

/// LIMIT/OFFSET for MySQL: without count use 2^64-1 (unbounded).
/// ponytail: bound (not interpolated) so the SQL text is static per shape
/// and hits the per-connection prepared-statement cache (same fix as the
/// sqlite driver). The 2^64-1 literal stays inline — only the varying
/// values ride as params.
fn build_page(q: &QueryOptions, params: &mut Vec<String>) -> String {
    match (q.limit, q.offset) {
        (Some(n), Some(o)) => {
            params.push(n.to_string());
            params.push(o.to_string());
            " LIMIT ? OFFSET ?".to_string()
        }
        (Some(n), None) => {
            params.push(n.to_string());
            " LIMIT ?".to_string()
        }
        (None, Some(o)) => {
            params.push(o.to_string());
            " LIMIT 18446744073709551615 OFFSET ?".to_string()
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
            // `id` is a real column (never inside the JSON body).
            let col = if o.field == "id" { "id".to_string() } else { jcol(&o.field) };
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
    format!("my{nanos:x}{:x}", std::process::id())
}

/// Safe physical name (<=60 chars). FTS uses a `__fts_*` generated column per index.
fn safe_index_name(table: &str, spec: &IndexSpec) -> String {
    let base = spec.name.clone().unwrap_or_else(|| match spec.kind {
        IndexKind::Simple => format!("idx_{}_{}", table, spec.fields.join("_")),
        IndexKind::Composite => format!("idx_{}_{}", table, spec.fields.join("_")),
        IndexKind::FullText => format!("ft_{}_{}", table, spec.fields.join("_")),
        // Unreachable via the validated path (validate_spec rejects Vector
        // before DDL); total for the compiler.
        IndexKind::Vector => format!("vec_{}_{}", table, spec.fields.join("_")),
        IndexKind::Traverse => format!("trav_{}_{}", table, spec.fields.join("_")),
    });
    base.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(60).collect::<String>()
}

fn fts_column(physical: &str) -> String {
    format!("__fts_{physical}")
}

/// Unique-violation mapping: concurrent same-value writes race past any
/// read-check, so the DB constraint is the arbiter — translate it back.
fn constraint_err(e: sqlx::Error) -> AppError {
    let conflict = matches!(e, sqlx::Error::Database(ref d) if d.code().as_deref() == Some("1062"));
    if conflict {
        AppError::AlreadyExists
    } else {
        AppError::Internal("db error".into())
    }
}

impl MysqlDb {
    async fn get_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("SELECT id, CAST(data AS CHAR) as data FROM {} WHERE id = ?", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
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
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
        collection: &str,
        mut doc: Doc,
    ) -> Result<Doc, AppError> {
        if doc.id.is_empty() {
            doc.id = uuid_like();
        }
        let table = hakobackend_core::flat_table_name(collection);
        inject_path(&mut doc.data, collection);
        let text = serde_json::Value::Object(doc.data.clone().into_iter().collect()).to_string();
        let r = sqlx::query(&format!("INSERT IGNORE INTO {} (id, data) VALUES (?, ?)", qi(&table)))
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
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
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
            let mut sql = format!("UPDATE {} SET data = ? WHERE id = ?", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            let r = q.execute(&mut **tx).await.map_err(constraint_err)?;
            if r.rows_affected() == 0 {
                let doc = Self::insert_tx(&mut *tx, collection, Doc { id: id.into(), data }).await?;
                return Ok((doc, existed));
            }
        } else if existed {
            // Overwrite own row: UPDATE so a unique-index conflict with
            // ANOTHER doc surfaces as 1062 (ON DUPLICATE KEY UPDATE would
            // silently rewrite the conflicting doc's data instead).
            let mut sql = format!("UPDATE {} SET data = ? WHERE id = ?", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            q.execute(&mut **tx).await.map_err(constraint_err)?;
        } else {
            sqlx::query(&format!("INSERT INTO {} (id, data) VALUES (?, ?)", qi(&table)))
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
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
        collection: &str,
        id: &str,
    ) -> Result<Option<Doc>, AppError> {
        let prev = Self::get_tx(&mut *tx, collection, id).await?;
        if prev.is_none() {
            return Ok(None);
        }
        let table = hakobackend_core::flat_table_name(collection);
        let mut sql = format!("DELETE FROM {} WHERE id = ?", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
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
impl Database for MysqlDb {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            driver: "mysql",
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
        // Internal `__*` collections are not exposed over HTTP.
        // CAST: INFORMATION_SCHEMA returns TABLE_NAME as VARBINARY, which
        // sqlx will not decode into String (ColumnDecode) — force CHAR.
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT CAST(TABLE_NAME AS CHAR) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME NOT LIKE '!_%' ESCAPE '!'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| AppError::Internal("db error".into()))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    async fn get(&self, collection: &str, id: &str) -> Result<Option<Doc>, AppError> {
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let mut sql = format!("SELECT id, CAST(data AS CHAR) as data FROM {} WHERE id = ?", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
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
        let mut sql = format!("SELECT id, CAST(data AS CHAR) as data FROM {}{}", qi(&table), where_);
        sql.push_str(&build_order(q));
        sql.push_str(&build_page(q, &mut params));
        let mut query = sqlx::query(&sql);
        for p in params {
            query = query.bind(p);
        }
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
        let r = sqlx::query(&format!("INSERT IGNORE INTO {} (id, data) VALUES (?, ?)", qi(&table)))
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
            // Shallow merge in Rust (exact contract semantics).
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
            let mut sql = format!("UPDATE {} SET data = ? WHERE id = ?", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            let r = q.execute(&self.pool).await.map_err(constraint_err)?;
            if r.rows_affected() == 0 {
                return self.insert(collection, Doc { id: id.into(), data: doc.data }).await;
            }
        } else if self.get(collection, id).await?.is_some() {
            // Own-row overwrite via UPDATE (see set_tx): keeps unique
            // conflicts with other docs surfacing as constraint errors.
            let mut sql = format!("UPDATE {} SET data = ? WHERE id = ?", qi(&table));
            let mut q = sqlx::query(&sql).bind(&text).bind(id);
            if collection.contains('/') {
                sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
                q = sqlx::query(&sql).bind(&text).bind(id).bind(collection);
            }
            q.execute(&self.pool).await.map_err(constraint_err)?;
        } else {
            sqlx::query(&format!("INSERT INTO {} (id, data) VALUES (?, ?)", qi(&table)))
                .bind(id)
                .bind(&text)
                .execute(&self.pool)
                .await
                .map_err(constraint_err)?;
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
        let mut sql = format!("DELETE FROM {} WHERE id = ?", qi(&table));
        if collection.contains('/') {
            sql.push_str(&format!(" AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.\"{PATH_FIELD}\"')) = ?"));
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
        for p in params {
            query = query.bind(p);
        }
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
        // Idempotent: a logical name that already exists → return the stored info (no DDL rerun).
        let logical_want = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(spec));
        if let Some(info) = self.find_index(collection, &logical_want).await? {
            return Ok(info);
        }
        let table = hakobackend_core::flat_table_name(collection);
        self.ensure_table(&table).await?;
        let logical = spec.name.clone().unwrap_or_else(|| hakobackend_core::conformance::auto_index_name(spec));
        let physical = safe_index_name(&table, spec);
        let unique = if spec.unique { "UNIQUE " } else { "" };
        match spec.kind {
            IndexKind::Simple | IndexKind::Composite => {
                // Functional key CAST CHAR(255) to fit the index length limit.
                sqlx::query(&format!(
                    "CREATE {unique}INDEX {name} ON {table} ({exprs})",
                    name = qi(&physical),
                    table = qi(&table),
                    exprs = spec
                        .fields
                        .iter()
                        .map(|f| format!("(CAST(JSON_UNQUOTE(JSON_EXTRACT(data, '{}')) AS CHAR(255)))", jpath(f).replace('\'', "''")))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
            }
            IndexKind::FullText => {
                // FULLTEXT needs a STORED generated column (managed by the driver, internal prefix).
                let f = &spec.fields[0];
                let col = fts_column(&physical);
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN {col} TEXT GENERATED ALWAYS AS (JSON_UNQUOTE(JSON_EXTRACT(data, '{path}'))) STORED",
                    table = qi(&table),
                    col = qi(&col),
                    path = jpath(f).replace('\'', "''")
                ))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error (generated columns need MySQL 5.7+/MariaDB 10.2+)".into()))?;
                sqlx::query(&format!("CREATE FULLTEXT INDEX {name} ON {table} ({col})", name = qi(&physical), table = qi(&table), col = qi(&col)))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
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
        sqlx::query("INSERT INTO `__ub_indexes` (collection, name, fields, `unique`, kind, ddl, sparse) VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE fields = VALUES(fields), `unique` = VALUES(`unique`), kind = VALUES(kind), ddl = VALUES(ddl), sparse = VALUES(sparse)")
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
        let rows = sqlx::query("SELECT name, fields, `unique`, kind, sparse FROM `__ub_indexes` WHERE collection = ?")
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
                IndexInfo { name: r.get("name"), fields, unique: r.get::<i8, _>("unique") != 0, sparse: r.get::<i8, _>("sparse") != 0, kind }
            })
            .collect())
    }

    async fn drop_index(&self, collection: &str, name: &str) -> Result<(), AppError> {
        self.ensure_registry().await?;
        let row: Option<(String, String)> = sqlx::query("SELECT kind, ddl FROM `__ub_indexes` WHERE collection = ? AND name = ?")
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
            // Drop the index first, then its generated column.
            sqlx::query(&format!("ALTER TABLE {} DROP INDEX {}", qi(&hakobackend_core::flat_table_name(collection)), qi(&ddl)))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
            sqlx::query(&format!("ALTER TABLE {} DROP COLUMN {}", qi(&hakobackend_core::flat_table_name(collection)), qi(&fts_column(&ddl))))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        } else {
            sqlx::query(&format!("DROP INDEX {} ON {}", qi(&ddl), qi(&hakobackend_core::flat_table_name(collection))))
                .execute(&self.pool)
                .await
                .map_err(|_| AppError::Internal("db error".into()))?;
        }
        sqlx::query("DELETE FROM `__ub_indexes` WHERE collection = ? AND name = ?")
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

    fn filter(field: &str, op: FilterOp, value: serde_json::Value) -> Filter {
        Filter { field: field.into(), op, value }
    }

    fn frag(f: &Filter) -> (String, Vec<String>) {
        let mut sql = String::new();
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut params).unwrap();
        (sql, params)
    }

    fn frag_err(f: &Filter) -> bool {
        let mut sql = String::new();
        let mut params = Vec::new();
        push_filter(&mut sql, f, &mut params).is_err()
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
        assert!(s.contains("JSON_EXTRACT"), "{s}");
    }

    #[test]
    fn filter_mysql_parity() {
        // JSON vs CAST(? AS JSON) comparison: type-strict across types.
        let (s, p) = frag(&filter("age", FilterOp::Eq, serde_json::json!(30)));
        assert_eq!(s, "JSON_EXTRACT(data, '$.\"age\"') = CAST(? AS JSON)");
        assert_eq!(p, vec!["30"]);
        // Strings stay JSON strings ("x" with quotes).
        let (s, p) = frag(&filter("n", FilterOp::Eq, serde_json::json!("x")));
        assert_eq!(p, vec!["\"x\""]);
        assert!(s.contains("CAST(? AS JSON)"));
        // Ne over a missing field = false (#85 unified-match).
        let (s, _) = frag(&filter("x", FilterOp::Ne, serde_json::json!(1)));
        assert!(s.contains("<>") && !s.contains("OR"));
        // Array-contains via uniform JSON_CONTAINS.
        let (s, p) = frag(&filter("tags", FilterOp::ArrayContains, serde_json::json!("a")));
        assert_eq!(s, "JSON_CONTAINS(JSON_EXTRACT(data, '$.\"tags\"'), CAST(? AS JSON))");
        assert_eq!(p, vec!["\"a\""]);
        // Bools take the CAST path too (false → "false").
        let (s, p) = frag(&filter("b", FilterOp::Gt, serde_json::json!(false)));
        assert!(s.contains(">"));
        assert_eq!(p, vec!["false"]);
        // #84 word/text ops: JSON_TYPE-guarded, BINARY-accurate.
        let (s, p) = frag(&filter("title", FilterOp::Contains, serde_json::json!("ell")));
        assert!(s.contains("JSON_TYPE") && s.contains("LOCATE(BINARY ?") && p == vec!["ell"]);
        let (s, p) = frag(&filter("title", FilterOp::StartsWith, serde_json::json!("He")));
        assert!(s.contains("LEFT(") && p == vec!["He", "He"]);
        let (s, _) = frag(&filter("n", FilterOp::NotIn, serde_json::json!([1, 2])));
        assert!(s.contains("AND") && s.contains("<>") && !s.contains("IS NULL"));
        let (s, _) = frag(&filter("tags", FilterOp::ArrayAllEq, serde_json::json!("x")));
        assert!(s.contains("JSON_TABLE"));
        assert!(frag_err(&filter("title", FilterOp::Match, serde_json::json!("x"))));
        assert!(frag_err(&filter("title", FilterOp::Contains, serde_json::json!(5))));
    }

    #[test]
    fn identifier_quoted() {
        assert_eq!(qi("a`b"), "`a``b`");
        assert_eq!(jpath("a.b"), "$.\"a\".\"b\"");
    }

    /// Page values ride as bound params, so every page of the same shape
    /// shares one prepared statement (was: interpolated = prepare/query).
    #[test]
    fn page_sql_static_across_pages() {
        use hakobackend_core::QueryOptions;
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        let q1 = QueryOptions { limit: Some(10), offset: Some(0), ..Default::default() };
        let q2 = QueryOptions { limit: Some(10), offset: Some(20), ..Default::default() };
        assert_eq!(build_page(&q1, &mut p1), " LIMIT ? OFFSET ?");
        assert_eq!(build_page(&q2, &mut p2), " LIMIT ? OFFSET ?");
        assert_eq!(p1, vec!["10", "0"]);
        assert_eq!(p2, vec!["10", "20"]);
        let mut p3 = Vec::new();
        let q3 = QueryOptions { limit: None, offset: Some(7), ..Default::default() };
        assert_eq!(build_page(&q3, &mut p3), " LIMIT 18446744073709551615 OFFSET ?");
        assert_eq!(p3, vec!["7"]);
    }

    /// Full conformance needs live MySQL/MariaDB — via env UB_MYSQL_DSN, ignored by default.
    #[tokio::test]
    async fn conformance_mysql() {
        // Live-server suite (#115): runs wherever UB_MYSQL_DSN is set (ci-quick
        // service containers); plain `cargo test` without a DSN skips.
        let Ok(dsn) = std::env::var("UB_MYSQL_DSN") else {
            eprintln!("skipping conformance_mysql: UB_MYSQL_DSN not set");
            return;
        };
        let db = MysqlDb::open(&dsn).await.unwrap();
        hakobackend_core::conformance::run_conformance_suite(&db).await;
        hakobackend_core::conformance::run_index_suite(&db).await;
    }
}
