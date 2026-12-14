//! Firestore REST CRUD and typed JSON conversion.
use super::{
    BAD, DbResult, Endpoint, MAX_ROWS, Map, Method, RESPONSE, Rows, State, Value, checked, json,
    path, send, wrap,
};
use crate::action::database::params::{resolve, text};
use data_graph_actions::FirestoreConfig;

pub(super) fn validate(r: &FirestoreConfig) -> DbResult<()> {
    let n = path(&r.path)?.len();
    match r.operation.as_str() {
        "list" if !n.is_multiple_of(2) => (),
        "get" | "delete" if n.is_multiple_of(2) => (),
        "set" | "update" | "create" if n.is_multiple_of(2) && r.document.is_some() => (),
        _ => return Err("expected a Firestore document path or a collection for list"),
    }
    Ok(())
}

impl Endpoint {
    pub(super) async fn firestore(&self, c: &FirestoreConfig, state: &State) -> DbResult<Value> {
        let op = c.operation.as_str();
        let method = match op {
            "get" | "list" => Method::GET,
            "delete" => Method::DELETE,
            _ => Method::PATCH,
        };
        let mut request = self.request(method, &c.path)?;
        if op == "list" {
            request = request.query(&[("pageSize", MAX_ROWS)]);
            if let Some(t) = &c.page_token {
                let token = text(t, state)?;
                request = request.query(&[("pageToken", token)]);
            }
            let Value::Object(mut result) = send(request, false).await? else {
                return Err(RESPONSE);
            };
            let mut rows = Rows::default();
            if let Some(docs) = result.remove("documents") {
                let Value::Array(docs) = docs else { return Err(RESPONSE) };
                for doc in docs {
                    rows.push(|_| document(doc))?;
                }
            }
            return rows.finish(wrap(
                "nextPageToken",
                result.remove("nextPageToken").unwrap_or(Value::Null),
            ));
        }
        if matches!(op, "create" | "set" | "update") {
            let obj = resolve(c.document.as_ref().ok_or(BAD)?, state)?;
            let Value::Object(fields) = obj else { return Err(BAD) };
            if op == "update" {
                if fields.is_empty() {
                    return Err(BAD);
                }
                for field in fields.keys() {
                    let escaped = field.replace('\\', "\\\\").replace('`', "\\`");
                    request = request.query(&[("updateMask.fieldPaths", format!("`{escaped}`"))]);
                }
            }
            if op != "set" {
                request = request.query(&[("currentDocument.exists", op == "update")]);
            }
            request = request.json(&wrap("fields", encode_fields(fields)?));
        }
        let result = send(request, op == "get").await?;
        if op == "delete" {
            return Ok(json!({"acknowledged":true}));
        }
        if result.is_null() {
            return Ok(json!({"value":null}));
        }
        checked(document(result)?)
    }
}

// Consume the owned JSON trees. Field names, string payloads and container
// allocations can move from the wire representation into the result.
fn encode_fields(mut fields: Map<String, Value>) -> DbResult<Value> {
    for v in fields.values_mut() {
        *v = encode(v.take())?;
    }
    Ok(Value::Object(fields))
}

fn encode(v: Value) -> DbResult<Value> {
    Ok(match v {
        Value::Null => wrap("nullValue", v),
        Value::Bool(_) => wrap("booleanValue", v),
        Value::String(_) => wrap("stringValue", v),
        Value::Number(ref n) if n.is_i64() => wrap("integerValue", Value::String(n.to_string())),
        Value::Number(ref n) if n.is_f64() => wrap("doubleValue", v),
        Value::Array(mut items) => {
            for item in &mut items {
                *item = encode(item.take())?;
            }
            wrap("arrayValue", wrap("values", Value::Array(items)))
        }
        Value::Object(o) => wrap("mapValue", wrap("fields", encode_fields(o)?)),
        _ => return Err(BAD),
    })
}

fn decode_fields(mut v: Value) -> DbResult<Value> {
    let Some(fields) = v.get_mut("fields") else { return Ok(json!({})) };
    for field in fields.as_object_mut().ok_or(RESPONSE)?.values_mut() {
        *field = decode(field.take())?;
    }
    Ok(fields.take())
}

fn decode(v: Value) -> DbResult<Value> {
    let Value::Object(tag) = v else { return Err(RESPONSE) };
    let (kind, mut x) = tag.into_iter().next().ok_or(RESPONSE)?;
    match kind.as_str() {
        "nullValue" => Ok(Value::Null),
        "integerValue" => {
            Ok(Value::from(x.as_str().ok_or(RESPONSE)?.parse::<i64>().map_err(|_| RESPONSE)?))
        }
        "arrayValue" => {
            let Some(items) = x.get_mut("values") else { return Ok(json!([])) };
            for item in items.as_array_mut().ok_or(RESPONSE)? {
                *item = decode(item.take())?;
            }
            Ok(items.take())
        }
        "mapValue" => decode_fields(x),
        "stringValue" | "booleanValue" | "doubleValue" | "bytesValue" | "timestampValue"
        | "referenceValue" | "geoPointValue" => Ok(x),
        _ => Err(RESPONSE),
    }
}

fn document(v: Value) -> DbResult<Value> {
    let name = v["name"].as_str().ok_or(RESPONSE)?;
    let mut doc = json!({"id":name.rsplit('/').next()});
    doc["value"] = decode_fields(v)?;
    Ok(doc)
}

#[test]
fn nested_fields_round_trip_and_move_text() {
    let data = json!({"a":[null, -4, true, 1.25, {"s":"text"}], "b":{}});
    let mut input = data.clone();
    let ptr = input["a"][4]["s"].as_str().unwrap().as_ptr();
    let wire = encode(input.take()).unwrap();
    assert_eq!(wire["mapValue"]["fields"]["a"]["arrayValue"]["values"][1]["integerValue"], "-4");
    let out = decode(wire).unwrap();
    assert_eq!(out, data);
    assert_eq!(out["a"][4]["s"].as_str().unwrap().as_ptr(), ptr);
    assert!(decode(json!({"arrayValue":{"values":1}})).is_err());
    assert_eq!(decode(json!({"mapValue":{}})).unwrap(), json!({}));
}
