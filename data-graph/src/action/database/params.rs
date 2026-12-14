//! State binding and per-subscription filter validation.
use super::DbResult;
use crate::state::State;
use data_graph_actions::get_nested_value;
use serde_json::Value;

#[cfg(any(
    feature = "action-db-scylla",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-redis"
))]
pub(super) fn resolve(value: &Value, state: &State) -> DbResult<Value> {
    substitute(value, state, |_| true)
}

/// A whole payload from state is already resolved. Borrow it even for a large batch.
#[cfg(any(feature = "action-db-firebase", feature = "action-db-supabase"))]
pub(super) fn payload<'a>(
    value: &'a Value,
    state: &'a State,
) -> DbResult<std::borrow::Cow<'a, Value>> {
    use std::borrow::Cow;
    match value {
        Value::Object(_) | Value::Array(_) => resolve(value, state).map(Cow::Owned),
        _ => parameter(value, state).map(Cow::Borrowed),
    }
}

/// Filters are conjunctions of fixed field names and non-null scalar operands.
/// Reject invalid operands instead of accidentally opening a wider subscription.
#[cfg(any(
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-scylla"
))]
pub(super) fn watch_filter(
    filter: Option<&Value>,
    valid_key: fn(&str) -> bool,
) -> DbResult<Option<&serde_json::Map<String, Value>>> {
    let Some(filter) = filter else { return Ok(None) };
    let fields = filter
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or("expected a nonempty subscription filter object")?;
    if fields.iter().any(|(key, v)| {
        !valid_key(key) || !matches!(v, Value::String(_) | Value::Bool(_) | Value::Number(_))
    }) {
        return Err("expected fixed filter fields with scalar operands");
    }
    Ok(Some(fields))
}

#[cfg(any(
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-scylla"
))]
pub(super) fn resolve_watch_filter(
    fields: Option<&serde_json::Map<String, Value>>,
    state: &State,
) -> DbResult<Vec<(String, Value)>> {
    fields
        .into_iter()
        .flatten()
        .map(|(key, value)| {
            let v = parameter(value, state)?;
            if !matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)) {
                return Err("invalid database parameter");
            }
            Ok((key.clone(), v.clone()))
        })
        .collect()
}

/// Only a whole template can bind state. Values fetched from state are always literal.
fn reference<'a>(s: &str, state: &'a State) -> DbResult<Option<&'a Value>> {
    if !s.contains("{{") {
        return Ok(None);
    }
    let path = s
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .ok_or("expected a whole state reference")?;
    get_nested_value(state, path).map(Some).ok_or("missing database parameter")
}

#[cfg(any(feature = "action-db-redis", feature = "action-db-firestore"))]
pub(super) fn text<'a>(s: &'a str, state: &'a State) -> DbResult<&'a str> {
    match reference(s, state)? {
        Some(v) => v.as_str().ok_or("expected a string database parameter"),
        None => Ok(s),
    }
}

/// Borrow a single parameter without rebuilding a nested value to reject its type.
#[cfg(any(
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-scylla",
    feature = "action-db-supabase",
    feature = "action-db-firebase",
    feature = "action-db-firestore"
))]
pub(super) fn parameter<'a>(value: &'a Value, state: &'a State) -> DbResult<&'a Value> {
    match value {
        Value::String(s) => Ok(reference(s, state)?.unwrap_or(value)),
        _ => Ok(value),
    }
}

#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-redis",
    feature = "action-db-scylla",
    feature = "action-db-supabase",
    feature = "action-db-firebase",
    feature = "action-db-firestore"
))]
pub(super) fn substitute(
    value: &Value,
    state: &State,
    allowed: fn(&Value) -> bool,
) -> DbResult<Value> {
    match value {
        Value::String(s) => match reference(s, state)? {
            Some(v) if !allowed(v) => Err("invalid database parameter"),
            Some(v) => Ok(v.clone()),
            None => Ok(value.clone()),
        },
        Value::Array(a) => a.iter().map(|v| substitute(v, state, allowed)).collect(),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| Ok((k.clone(), substitute(v, state, allowed)?)))
            .collect::<DbResult<serde_json::Map<_, _>>>()
            .map(Value::Object),
        _ => Ok(value.clone()),
    }
}
