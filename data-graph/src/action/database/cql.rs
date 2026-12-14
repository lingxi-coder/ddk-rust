use super::{
    DatabaseRegistry, DbResult,
    limits::{MAX_ROWS, blob},
    params::{parameter, resolve},
    rows::Rows,
};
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
        N::Ascii => match v {
            Value::String(s) => C::Ascii(s),
            _ => return Err(TYPE),
        },
        N::Text => match v {
            Value::String(s) => C::Text(s),
            _ => return Err(TYPE),
        },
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
        C::Blob(x) => blob(x, remaining)?,
        C::Counter(x) => json!(x.0),
        C::Timestamp(x) => json!(x.0),
        C::List(items) | C::Set(items) => {
            items.iter().map(|v| decode(v, remaining)).collect::<DbResult<Value>>()?
        }
        _ => return Err(TYPE),
    })
}

use scylla::statement::prepared::PreparedStatement;
use std::sync::Mutex;
use tokio::sync::OnceCell;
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
impl StatementCaches {
    fn get(&self, name: &str) -> Arc<StatementCache> {
        let mut caches = self.by_name.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(cache) = caches.get(name) {
            return cache.clone();
        }
        caches.entry(name.to_owned()).or_default().clone()
    }

    // A new grant in two sibling scopes can have the same name and different sessions.
    pub(super) fn invalidate(caches: &mut Arc<Self>, name: &str) {
        let mut entries = caches.by_name.lock().unwrap_or_else(|err| err.into_inner());
        // Fork even for a cold slot. An older snapshot can still initialize it later.
        if Arc::strong_count(caches) == 1 {
            entries.remove(name);
            return;
        }
        let mut next = entries.clone();
        drop(entries);
        next.remove(name);
        *caches = Arc::new(Self { by_name: Mutex::new(next) });
    }
}

impl StatementCache {
    fn slot(&self, keyspace: Option<Arc<String>>, query: &str) -> StatementCell {
        let mut cache = self.statements.lock().unwrap_or_else(|err| err.into_inner());
        let entry = match cache.iter().rposition(|((ks, q), _)| ks == &keyspace && q == query) {
            Some(i) if i + 1 == cache.len() => return cache[i].1.clone(),
            Some(i) => cache.remove(i).unwrap(),
            None => {
                if cache.len() >= 128 {
                    cache.pop_front();
                }
                ((keyspace, query.to_owned()), StatementCell::default())
            }
        };
        let cell = entry.1.clone();
        cache.push_back(entry);
        cell
    }

    async fn prepared(&self, session: &Session, query: &str) -> DbResult<PreparedStatement> {
        // Only the per-statement initializer is held across a network await.
        let cell = self.slot(session.get_keyspace(), query);
        cell.get_or_try_init(|| async {
            let mut statement = session.prepare(query).await.map_err(|_| "CQL prepare failed")?;
            statement.set_page_size((MAX_ROWS + 1) as i32);
            Ok(statement)
        })
        .await
        .cloned()
    }
}

impl DatabaseRegistry {
    /// The host owns session topology, authentication and TLS.
    #[must_use]
    pub fn register_scylla(mut self, name: impl Into<String>, session: Arc<Session>) -> Self {
        let name = name.into();
        self.clear_registration(&name);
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
        let cache = self.statements.get(name);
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
            .map(|(v, col)| {
                let parameter = if matches!(col.typ(), ColumnType::Native(N::Blob)) {
                    resolve(v, state)?
                } else {
                    let value = parameter(v, state)?;
                    if value.is_array() || value.is_object() {
                        return Err(TYPE);
                    }
                    value.clone()
                };
                bind(parameter, col.typ())
            })
            .collect::<DbResult<Vec<_>>>()?;
        let pager =
            session.execute_iter(prepared, params).await.map_err(|_| "CQL execution failed")?;
        let mut stream = pager.rows_stream::<Row>().map_err(|_| TYPE)?;
        let mut rows = Rows::default();
        while let Some(row) = stream.try_next().await.map_err(|_| "CQL read failed")? {
            rows.push(|mut remaining| {
                let mut record = serde_json::Map::new();
                for (col, v) in stream.column_specs().iter().zip(row.columns) {
                    if record
                        .insert(
                            col.name().into(),
                            match v {
                                Some(C::Ascii(s) | C::Text(s)) => Value::String(s),
                                Some(v) => decode(&v, &mut remaining)?,
                                None => Value::Null,
                            },
                        )
                        .is_some()
                    {
                        return Err("duplicate CQL column name");
                    }
                }
                Ok(Value::Object(record))
            })?;
        }
        rows.finish(if s.operation == "execute" { json!({"acknowledged":true}) } else { json!({}) })
    }
}

#[test]
fn statement_cache_is_scoped_and_evicts_least_recently_used() {
    let original = Arc::new(StatementCaches::default());
    let a = original.get("a");
    let b = original.get("b");
    let first = a.slot(None, "query");
    let second = a.slot(None, "second");
    for i in 0..126 {
        a.slot(None, &i.to_string());
    }
    assert!(Arc::ptr_eq(&first, &a.slot(None, "query")));
    assert!(!Arc::ptr_eq(&first, &a.slot(Some(Arc::new("ks".into())), "query")));
    assert!(!Arc::ptr_eq(&second, &a.slot(None, "second")));
    let mut cold = original.clone();
    StatementCaches::invalidate(&mut cold, "cold");
    assert!(!Arc::ptr_eq(&original.get("cold"), &cold.get("cold")));
    let mut replaced = original.clone();
    StatementCaches::invalidate(&mut replaced, "a");
    assert!(!Arc::ptr_eq(&a, &replaced.get("a")));
    assert!(Arc::ptr_eq(&b, &replaced.get("b")));
    assert!(Arc::ptr_eq(&a, &original.get("a")));
}
