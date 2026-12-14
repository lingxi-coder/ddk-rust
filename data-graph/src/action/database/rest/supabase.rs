//! PostgREST validation, writes and exact-count pagination.
use super::{
    BAD, DbResult, Endpoint, MAX_ROWS, Method, RESPONSE, Rows, State, TOO_LARGE, Value, checked,
    identifier, json, read_response, request_response, send,
};
use crate::action::database::params::{parameter, payload};
use data_graph_actions::SupabaseConfig;

pub(super) fn validate(r: &SupabaseConfig) -> DbResult<()> {
    if !identifier(&r.table) || r.filter.as_ref().is_some_and(|v| !v.is_object()) {
        return Err(BAD);
    }
    if (r.page_size.is_some() || r.offset.is_some() || r.order_by.is_some())
        && (r.operation != "select"
            || !r.order_by.as_deref().is_some_and(identifier)
            || r.page_size.is_some_and(|n| !(1..=MAX_ROWS).contains(&n)))
    {
        return Err("pagination requires select, a unique orderBy column and pageSize 1..1000");
    }
    let filtered = r.filter.as_ref().and_then(Value::as_object).is_some_and(|o| !o.is_empty());
    if matches!(r.operation.as_str(), "insert" | "upsert")
        && r.data.as_ref().and_then(Value::as_array).is_some_and(|rows| rows.len() > MAX_ROWS)
    {
        return Err(TOO_LARGE);
    }
    match r.operation.as_str() {
        "select" => (),
        "insert" | "upsert" if r.data.is_some() && !filtered => (),
        "update" if r.data.is_some() && filtered => (),
        "delete" if filtered => (),
        _ => {
            return Err("invalid Supabase operation; update and delete require a filter");
        }
    }
    Ok(())
}

impl Endpoint {
    pub(super) async fn supabase(&self, c: &SupabaseConfig, state: &State) -> DbResult<Value> {
        let method = match c.operation.as_str() {
            "select" => Method::GET,
            "insert" | "upsert" => Method::POST,
            "update" => Method::PATCH,
            "delete" => Method::DELETE,
            _ => return Err(BAD),
        };
        let mut req = self.request(method, &c.table)?;
        if let Some(filter) = &c.filter {
            for (key, v) in filter.as_object().ok_or(BAD)? {
                if !identifier(key)
                    || matches!(
                        key.as_str(),
                        "or" | "and"
                            | "select"
                            | "limit"
                            | "offset"
                            | "order"
                            | "on_conflict"
                            | "columns"
                    )
                {
                    return Err(BAD);
                }
                let val = match parameter(v, state)? {
                    Value::Null => "is.null".to_owned(),
                    Value::String(s) => format!("eq.{s}"),
                    v @ (Value::Bool(_) | Value::Number(_)) => format!("eq.{v}"),
                    _ => return Err(BAD),
                };
                req = req.query(&[(key, val)]);
            }
        }
        if matches!(c.operation.as_str(), "insert" | "upsert" | "update") {
            let data = payload(c.data.as_ref().ok_or(BAD)?, state)?;
            if data.as_array().is_some_and(|rows| rows.len() > MAX_ROWS) {
                return Err(TOO_LARGE);
            }
            let batch = c.operation != "update"
                && data.as_array().is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_object));
            if !(data.is_object() || batch) {
                return Err(BAD);
            }
            req = req.json(&data);
        }
        if c.operation == "select" {
            let offset = match &c.offset {
                Some(v) => parameter(v, state)?.as_u64().ok_or(BAD)?,
                None => 0,
            };
            let limit = c.page_size.unwrap_or(MAX_ROWS);
            req = req.query(&[("limit", limit as u64), ("offset", offset)]);
            if let Some(key) = &c.order_by {
                req = req.query(&[("order", format!("{key}.asc"))]);
            }
            let response = request_response(req.header("Prefer", "count=exact")).await?;
            let range = response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let value = read_response(response, false).await?;
            return page(value, range.as_deref(), offset, c.order_by.is_some(), limit);
        }
        let prefer = if c.operation == "upsert" {
            "resolution=merge-duplicates,return=representation"
        } else {
            "return=representation"
        };
        let value = send(req.header("Prefer", prefer), false).await?;
        let Value::Array(values) = value else { return Err(RESPONSE) };
        let mut rows = Rows::default();
        for v in values {
            rows.push(|_| Ok(v))?;
        }
        rows.finish(json!({}))
    }
}

fn page(
    value: Value,
    range: Option<&str>,
    offset: u64,
    ordered: bool,
    limit: usize,
) -> DbResult<Value> {
    let rows = value.as_array().ok_or(RESPONSE)?;
    let n = rows.len();
    if n > limit {
        return Err(TOO_LARGE);
    }
    let (span, count) =
        range.and_then(|r| r.split_once('/')).ok_or("missing Supabase Content-Range")?;
    let total = count.parse::<u64>().map_err(|_| "unknown Supabase total; exact count required")?;
    let next = offset.checked_add(n as u64).ok_or(RESPONSE)?;
    if next > total
        || (n == 0 && (span != "*" || offset < total))
        || (n != 0 && span != format!("{offset}-{}", next - 1))
    {
        return Err(RESPONSE);
    }
    if next < total && !ordered {
        return Err("Supabase result truncated; set orderBy and follow nextOffset");
    }
    let mut out = json!({"rowCount":n,"totalCount":total,"nextOffset":(next<total).then_some(next),"complete":next==total});
    out["rows"] = value;
    checked(out)
}

#[test]
fn page_uses_actual_server_range_and_rejects_ambiguous_results() {
    let rows = json!([1, 2]);
    assert!(page(rows.clone(), Some("0-1/5"), 0, false, 100).is_err());
    for range in [None, Some("0-1/*"), Some("1-2/5"), Some("0-0/5")] {
        assert!(page(rows.clone(), range, 0, true, 100).is_err());
    }
    let first = page(rows, Some("0-1/5"), 0, true, 100).unwrap();
    assert_eq!(first["nextOffset"], 2);
    assert_eq!(first["complete"], false);
    let last = page(json!([5]), Some("4-4/5"), 4, true, 100).unwrap();
    assert!(last["nextOffset"].is_null());
    assert_eq!(last["complete"], true);
    assert!(page(json!([]), Some("*/0"), 0, false, 100).is_ok());
}

#[tokio::test]
async fn oversized_batches_are_rejected_before_sending() {
    let db = super::DatabaseRegistry::new()
        .register_supabase("db", "http://127.0.0.1:1", "test", None)
        .unwrap();
    let ep = db.resources.peek::<Endpoint>("db").unwrap();
    let state = State::from([("batch".into(), Value::Array(vec![json!({}); MAX_ROWS + 1]))]);
    for operation in ["insert", "upsert"] {
        let mut c = SupabaseConfig {
            table: "items".into(),
            operation: operation.into(),
            data: Some(json!("{{batch}}")),
            filter: None,
            order_by: None,
            page_size: None,
            offset: None,
        };
        validate(&c).unwrap();
        assert_eq!(ep.supabase(&c, &state).await, Err(TOO_LARGE));
        c.data = Some(state["batch"].clone());
        assert_eq!(validate(&c), Err(TOO_LARGE));
        c.data.as_mut().unwrap().as_array_mut().unwrap().pop();
        assert!(validate(&c).is_ok());
    }
}
