use super::{
    DbResult, TOO_LARGE,
    params::{MAX_ROWS, resolve},
};
use crate::state::State;
use data_graph_actions::RedisConfig;
use fred::prelude::*;
use serde_json::{Value as Json, json};
use std::collections::HashMap;

fn failed(_: fred::error::Error) -> &'static str {
    "Redis operation failed"
}

pub(super) async fn run(client: &Client, r: &RedisConfig, state: &State) -> DbResult<Json> {
    let text = |v: &str| match resolve(&json!(v), state)? {
        Json::String(s) if !s.is_empty() => Ok(s),
        _ => Err("expected a non-empty Redis key or field"),
    };
    let key = text(&r.key)?;
    let field = || text(r.field.as_deref().ok_or("missing field")?);
    let value = || -> DbResult<String> {
        Ok(match resolve(r.value.as_ref().ok_or("missing value")?, state)? {
            Json::String(s) => s,
            v => v.to_string(),
        })
    };
    let ttl = r.ttl.map(|v| v as i64);
    let result = match r.command.to_ascii_uppercase().as_str() {
        "GET" => json!(client.get::<Option<String>, _>(key).await.map_err(failed)?),
        "SET" => {
            client
                .set::<(), _, _>(key, value()?, ttl.map(Expiration::EX), None, false)
                .await
                .map_err(failed)?;
            json!(true)
        }
        "DEL" => json!(client.del::<i64, _>(key).await.map_err(failed)?),
        "EXISTS" => json!(client.exists::<bool, _>(key).await.map_err(failed)?),
        "INCR" => json!(client.incr::<i64, _>(key).await.map_err(failed)?),
        "EXPIRE" => json!(
            client.expire::<bool, _>(key, ttl.ok_or("missing ttl")?, None).await.map_err(failed)?
        ),
        "HGET" => json!(client.hget::<Option<String>, _, _>(key, field()?).await.map_err(failed)?),
        "HSET" => json!(client.hset::<i64, _, _>(key, (field()?, value()?)).await.map_err(failed)?),
        "HDEL" => json!(client.hdel::<i64, _, _>(key, field()?).await.map_err(failed)?),
        "HGETALL" => {
            // Atomic preflight avoids downloading an oversized hash or racing a writer.
            const READ: &str = r#"
                if redis.call('HLEN', KEYS[1]) > tonumber(ARGV[1]) then return false end
                local remaining = tonumber(ARGV[2])
                for _, field in ipairs(redis.call('HKEYS', KEYS[1])) do
                    remaining = remaining - #field - redis.call('HSTRLEN', KEYS[1], field)
                    if remaining < 0 then return false end
                end
                return redis.call('HGETALL', KEYS[1])
            "#;
            let reply: fred::types::Value = client
                .eval(READ, vec![key], vec![MAX_ROWS as i64, super::MAX_BYTES as i64])
                .await
                .map_err(failed)?;
            if reply.is_null() {
                return Err(TOO_LARGE);
            }
            let fields: HashMap<String, String> = reply.convert().map_err(failed)?;
            Json::Object(fields.into_iter().map(|(k, v)| (k, Json::String(v))).collect())
        }
        _ => return Err("unsupported Redis command"),
    };
    Ok(Json::Object(serde_json::Map::from_iter([("value".into(), result)])))
}
