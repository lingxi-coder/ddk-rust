use super::{
    DbResult,
    limits::{TOO_LARGE, blob},
    params::parameter,
    rows::Rows,
};
use crate::state::State;
use data_graph_actions::SqlConfig;
use futures::TryStreamExt;
use serde_json::{Value, json};
use sqlx::{Column, Row, TypeInfo, ValueRef};

const FAILED: &str = "SQL execution failed";
const TYPE: &str = "unsupported SQL type; cast to text or a supported scalar";

pub(super) fn validate(s: &SqlConfig) -> DbResult<()> {
    if !matches!(s.operation.as_str(), "query" | "execute")
        || s.query.trim().is_empty()
        || s.query.contains("{{")
    {
        return Err("expected query or execute with static SQL; use params for state");
    }
    Ok(())
}

// Use concrete drivers: Any would erase driver-specific result metadata.
macro_rules! run_sql {
    ($name:ident,$db:ty,$null:expr,$persistent:expr) => {
        pub(crate) async fn $name(
            pool: &sqlx::Pool<$db>,
            s: &SqlConfig,
            state: &State,
        ) -> DbResult<Value> {
            // The statement is fixed by the workflow author. State only reaches bind().
            let mut query = sqlx::query::<$db>(sqlx::AssertSqlSafe(s.query.as_str()))
                .persistent($persistent);
            for param in &s.params {
                query = match parameter(param, state)? {
                    Value::Null => query.bind($null),
                    Value::Bool(b) => query.bind(*b),
                    Value::Number(n) if n.is_i64() => query.bind(n.as_i64().unwrap()),
                    Value::Number(n) if n.is_f64() => query.bind(n.as_f64().unwrap()),
                    Value::String(v) => query.bind(v.as_str()),
                    _ => return Err("SQL parameters must be scalars within supported ranges"),
                };
            }
            if s.operation == "execute" {
                let result = query.execute(pool).await.map_err(|_| FAILED)?;
                let id = insert_id(s, &result);
                let mut output = json!({"affectedRows":result.rows_affected()});
                if let Some(id) = id {
                    output["insertId"] = id;
                }
                return Ok(output);
            }
            let mut stream = query.fetch(pool);
            let mut rows = Rows::default();
            while let Some(row) = stream.try_next().await.map_err(|_| FAILED)? {
                rows.push(|mut remaining| {
                    let mut record = serde_json::Map::new();
                    for (i, col) in row.columns().iter().enumerate() {
                        let raw = row.try_get_raw(i).map_err(|_| TYPE)?;
                        let ty = raw.type_info();
                        macro_rules! read {
                            ($t:ty) => {
                                Value::from(row.try_get::<$t, _>(i).map_err(|_| TYPE)?)
                            };
                        }
                        let value = if raw.is_null() {
                            Value::Null
                        } else {
                            match ty.name() {
                                "BOOL" | "BOOLEAN" => read!(bool),
                                "INT2" => read!(i16),
                                "INT4" => read!(i32),
                                "SMALLINT" | "TINYINT" | "MEDIUMINT" | "INT" | "BIGINT" | "INT8"
                                | "INTEGER" => read!(i64),
                                "FLOAT" | "FLOAT4" => read!(f32),
                                "DOUBLE" | "FLOAT8" | "REAL" => read!(f64),
                                "TEXT" | "VARCHAR" | "CHAR" | "BPCHAR" | "NAME" | "ENUM" => {
                                    let text = row.try_get::<&str, _>(i).map_err(|_| TYPE)?;
                                    remaining = remaining.checked_sub(text.len())
                                        .ok_or(TOO_LARGE)?;
                                    Value::String(text.to_owned())
                                }
                                "BYTEA" | "BLOB" | "VARBINARY" | "BINARY" => {
                                    let bytes = row.try_get::<&[u8], _>(i).map_err(|_| TYPE)?;
                                    blob(bytes, &mut remaining)?
                                }
                                _ => extra(&row, i, ty.name())?,
                            }
                        };
                        if record.insert(col.name().into(), value).is_some() {
                            return Err("duplicate SQL column; use aliases");
                        }
                    }
                    Ok(Value::Object(record))
                })?;
            }
            rows.finish(json!({}))
        }
    }
}
#[cfg(feature = "action-db-sqlite")]
mod lite {
    use super::*;
    fn extra(_: &sqlx::sqlite::SqliteRow, _: usize, _: &str) -> DbResult<Value> {
        Err(TYPE)
    }
    fn insert_id(s: &SqlConfig, r: &sqlx::sqlite::SqliteQueryResult) -> Option<Value> {
        // last_insert_rowid can refer to a prior insert after an UPSERT update.
        (r.rows_affected() > 0
            && is_insert(&s.query)
            && !s.query.to_ascii_lowercase().contains("conflict"))
        .then(|| json!(r.last_insert_rowid()))
    }
    run_sql!(sqlite, sqlx::Sqlite, None::<String>, true);
}
#[cfg(feature = "action-db-sqlite")]
fn is_insert(query: &str) -> bool {
    query
        .split_whitespace()
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("insert") || s.eq_ignore_ascii_case("replace"))
}

#[cfg(any(feature = "action-db-postgres", feature = "action-db-mysql"))]
macro_rules! extra_types {
    ($row:ty, $($kind:literal => $t:ty),* $(,)?) => {
        fn extra(row: &$row, i: usize, ty: &str) -> DbResult<Value> {
            match ty {
                "JSON" | "JSONB" => row.try_get::<Value, _>(i).map_err(|_| TYPE),
                "DATE" => Ok(json!(row.try_get::<chrono::NaiveDate, _>(i).map_err(|_| TYPE)?)),
                "TIME" => Ok(json!(row.try_get::<chrono::NaiveTime, _>(i).map_err(|_| TYPE)?)),
                $($kind => Ok(json!(row.try_get::<$t, _>(i).map_err(|_| TYPE)?)),)*
                _ => Err(TYPE),
            }
        }
    }
}
#[cfg(feature = "action-db-postgres")]
mod pg {
    use super::*;
    extra_types!(
        sqlx::postgres::PgRow,
        "TIMESTAMP" => chrono::NaiveDateTime,
        "TIMESTAMPTZ" => chrono::DateTime<chrono::Utc>,
    );
    fn insert_id(_: &SqlConfig, _: &sqlx::postgres::PgQueryResult) -> Option<Value> {
        None
    }

    // OID zero lets PostgreSQL infer NULL's type from its target column.
    struct Null;
    impl sqlx::Type<sqlx::Postgres> for Null {
        fn type_info() -> sqlx::postgres::PgTypeInfo {
            sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
        }
    }
    impl sqlx::Encode<'_, sqlx::Postgres> for Null {
        fn encode_by_ref(
            &self,
            _: &mut sqlx::postgres::PgArgumentBuffer,
        ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
            Ok(sqlx::encode::IsNull::Yes)
        }
    }
    // The same SQL may infer different PostgreSQL parameter types across calls.
    run_sql!(postgres, sqlx::Postgres, Null, false);
}
#[cfg(feature = "action-db-mysql")]
mod my {
    use super::*;
    extra_types!(
        sqlx::mysql::MySqlRow,
        "DATETIME" => chrono::NaiveDateTime,
        "TIMESTAMP" => chrono::DateTime<chrono::Utc>,
        "BIGINT UNSIGNED" => u64,
        "INT UNSIGNED" => u64,
        "SMALLINT UNSIGNED" => u64,
        "TINYINT UNSIGNED" => u64,
        "MEDIUMINT UNSIGNED" => u64,
    );
    fn insert_id(_: &SqlConfig, r: &sqlx::mysql::MySqlQueryResult) -> Option<Value> {
        (r.last_insert_id() != 0).then(|| json!(r.last_insert_id()))
    }
    run_sql!(mysql, sqlx::MySql, None::<String>, true);
}
#[cfg(feature = "action-db-sqlite")]
pub(super) use lite::sqlite;
#[cfg(feature = "action-db-mysql")]
pub(super) use my::mysql;
#[cfg(feature = "action-db-postgres")]
pub(super) use pg::postgres;
