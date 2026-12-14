use super::{DatabaseRegistry, DbResult, params::resolve, rows::Rows};
use crate::state::State;
use data_graph_actions::{ServiceNodeConfig, SqlConfig};
use futures::TryStreamExt;
use scylla::{
    client::session::Session,
    frame::response::result::{ColumnType, NativeType as N},
    value::{CqlTimestamp, CqlValue as C, Row},
};
use serde_json::{Value, json};
use std::sync::Arc;

const TYPE: &str = "unsupported or incompatible CQL type";
fn bind(v: Value, ty: &ColumnType<'_>) -> DbResult<Option<C>> {
    if v.is_null() {
        return Ok(None);
    }
    let ColumnType::Native(t) = ty else { return Err(TYPE) };
    let int = || v.as_i64().ok_or(TYPE);
    let text = || v.as_str().ok_or(TYPE);
    Ok(Some(match t {
        N::Ascii => C::Ascii(text()?.into()),
        N::Text => C::Text(text()?.into()),
        N::Boolean => C::Boolean(v.as_bool().ok_or(TYPE)?),
        N::Int => C::Int(int()?.try_into().map_err(|_| TYPE)?),
        N::BigInt => C::BigInt(int()?),
        N::SmallInt => C::SmallInt(int()?.try_into().map_err(|_| TYPE)?),
        N::TinyInt => C::TinyInt(int()?.try_into().map_err(|_| TYPE)?),
        N::Double => C::Double(v.as_f64().ok_or(TYPE)?),
        N::Float => C::Float(v.as_f64().ok_or(TYPE)? as f32),
        N::Timestamp => C::Timestamp(CqlTimestamp(int()?)),
        N::Uuid => C::Uuid(text()?.parse().map_err(|_| TYPE)?),
        N::Inet => C::Inet(text()?.parse().map_err(|_| TYPE)?),
        N::Blob => C::Blob(serde_json::from_value(v).map_err(|_| TYPE)?),
        _ => return Err(TYPE),
    }))
}

pub(super) fn decode(v: &C, remaining: &mut usize) -> DbResult<Value> {
    Ok(match v {
        C::Text(x) | C::Ascii(x) => json!(x),
        C::Boolean(x) => json!(x),
        C::Int(x) => json!(x),
        C::BigInt(x) => json!(x),
        C::SmallInt(x) => json!(x),
        C::TinyInt(x) => json!(x),
        C::Double(x) => json!(x),
        C::Float(x) => json!(x),
        C::Uuid(x) => json!(x),
        C::Inet(x) => json!(x),
        C::Blob(x) => super::blob(x, remaining)?,
        C::Counter(x) => json!(x.0),
        C::Timestamp(x) => json!(x.0),
        C::List(items) | C::Set(items) => {
            items.iter().map(|v| decode(v, remaining)).collect::<DbResult<Value>>()?
        }
        _ => return Err(TYPE),
    })
}

use scylla::statement::prepared::PreparedStatement;
use tokio::sync::{Mutex, OnceCell};
type StatementKey = (Option<Arc<String>>, String);
type StatementCell = Arc<OnceCell<PreparedStatement>>;

#[derive(Default)]
pub(super) struct StatementCaches {
    by_name: Mutex<std::collections::HashMap<String, Arc<StatementCache>>>,
}
#[derive(Default)]
struct StatementCache {
    statements: Mutex<std::collections::VecDeque<(StatementKey, StatementCell)>>,
}
impl StatementCache {
    async fn prepared(&self, session: &Session, query: &str) -> DbResult<PreparedStatement> {
        let key = (session.get_keyspace(), query.to_owned());
        let cell = {
            // Only hold the LRU lock while looking up the per-statement initializer.
            let mut cache = self.statements.lock().await;
            let entry = match cache.iter().position(|(k, _)| k == &key) {
                Some(i) => cache.remove(i).unwrap(),
                None => {
                    if cache.len() >= 128 {
                        cache.pop_front();
                    }
                    (key, StatementCell::default())
                }
            };
            let cell = entry.1.clone();
            cache.push_back(entry);
            cell
        };
        cell.get_or_try_init(|| session.prepare(query))
            .await
            .cloned()
            .map_err(|_| "CQL prepare failed")
    }
}

impl DatabaseRegistry {
    /// The host owns session topology, authentication and TLS.
    #[must_use]
    pub fn register_scylla(mut self, name: impl Into<String>, session: Arc<Session>) -> Self {
        let name = name.into();
        self.clear_url(&name);
        // Never reuse statements prepared by a previous session of the same name.
        self.statements = Default::default();
        self.resources = self.resources.insert_arc(name, session);
        self
    }

    pub(super) fn validate_cql(&self, c: &ServiceNodeConfig<SqlConfig>) -> DbResult<()> {
        let s = &c.request;
        if !self.resources.contains::<Session>(&c.connection.credential_ref) {
            return Err("unknown Scylla session");
        }
        if !matches!(s.operation.as_str(), "query" | "execute")
            || s.query.trim().is_empty()
            || s.query.contains("{{")
        {
            return Err("expected static CQL with bound parameters");
        }
        Ok(())
    }

    pub(super) async fn run_cql(
        &self,
        c: &ServiceNodeConfig<SqlConfig>,
        state: &State,
    ) -> DbResult<Value> {
        self.validate_cql(c)?;
        let name = &c.connection.credential_ref;
        let session = self
            .resources
            .resolve::<Session>(name)
            .await
            .map_err(|_| "Scylla connection failed")?;
        let cache = self.statements.by_name.lock().await.entry(name.clone()).or_default().clone();
        let s = &c.request;
        let prepared = cache.prepared(&session, &s.query).await?;
        let specs = prepared.get_variable_col_specs();
        if specs.len() != s.params.len() {
            return Err("wrong CQL parameter count");
        }
        let params = s
            .params
            .iter()
            .zip(specs.iter())
            .map(|(v, col)| bind(resolve(v, state)?, col.typ()))
            .collect::<DbResult<Vec<_>>>()?;
        let pager =
            session.execute_iter(prepared, params).await.map_err(|_| "CQL execution failed")?;
        let mut stream = pager.rows_stream::<Row>().map_err(|_| TYPE)?;
        let mut rows = Rows::default();
        while let Some(row) = stream.try_next().await.map_err(|_| "CQL read failed")? {
            let mut remaining = rows.remaining();
            let mut record = serde_json::Map::new();
            for (col, v) in stream.column_specs().iter().zip(row.columns) {
                if record
                    .insert(
                        col.name().into(),
                        v.as_ref()
                            .map(|v| decode(v, &mut remaining))
                            .transpose()?
                            .unwrap_or(Value::Null),
                    )
                    .is_some()
                {
                    return Err("duplicate CQL column name");
                }
            }
            rows.push(Value::Object(record))?;
        }
        rows.finish(if s.operation == "execute" { json!({"acknowledged":true}) } else { json!({}) })
    }
}
