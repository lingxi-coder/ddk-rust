use super::{
    DbResult,
    limits::{MAX_BYTES, MAX_ROWS, TOO_LARGE, checked},
    params::resolve,
};
use crate::state::State;
use data_graph_actions::RedisConfig;
use fred::prelude::*;
use serde_json::{Value as Json, json};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

// The slot's factory owns the router for the lifetime of all registry snapshots.
// Connect before waiting so cancellation drops the guard even during the handshake.
struct Router(fred::types::ConnectHandle);

impl Drop for Router {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn register(
    resources: crate::ResourceRegistry,
    name: String,
    url: Arc<str>,
) -> crate::ResourceRegistry {
    let owner = Arc::new(OnceLock::new());
    resources.insert_lazy(name, move || {
        let url = url.clone();
        let owner = owner.clone();
        async move {
            let client = Client::new(Config::from_url(&url).map_err(|_| ())?, None, None, None);
            let mut router = Router(client.connect());
            tokio::select! {
                result = client.wait_for_connect() => result.map_err(|_| ())?,
                _ = &mut router.0 => return Err(()),
            }
            owner.set(router).map_err(|_| ())?;
            Ok(client)
        }
    })
}

fn failed(_: fred::error::Error) -> &'static str {
    "Redis operation failed"
}

pub(super) fn validate(r: &RedisConfig) -> DbResult<()> {
    let cmd = r.command.to_ascii_uppercase();
    if r.key.is_empty()
        || r.ttl.is_some_and(|n| {
            n == 0 || n > i64::MAX as u64 || !matches!(cmd.as_str(), "SET" | "EXPIRE")
        })
    {
        return Err("invalid Redis key or TTL");
    }
    let field = r.field.as_ref().is_some_and(|s| !s.is_empty());
    match cmd.as_str() {
        "GET" | "DEL" | "EXISTS" | "INCR" | "HGETALL" => (),
        "SET" if r.value.is_some() => (),
        "EXPIRE" if r.ttl.is_some() => (),
        "HGET" | "HDEL" if field => (),
        "HSET" if field && r.value.is_some() => (),
        _ => return Err("invalid Redis command or missing value, field or TTL"),
    }
    Ok(())
}

pub(super) async fn run(client: &Client, r: &RedisConfig, state: &State) -> DbResult<Json> {
    let text = |v: &str| {
        let s = super::params::text(v, state)?;
        if s.is_empty() {
            return Err("expected a non-empty Redis key or field");
        }
        Ok(s.to_owned())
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
        "GET" => Json::from(client.get::<Option<String>, _>(key).await.map_err(failed)?),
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
        "HGET" => {
            Json::from(client.hget::<Option<String>, _, _>(key, field()?).await.map_err(failed)?)
        }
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
                .eval(READ, vec![key], vec![MAX_ROWS as i64, MAX_BYTES as i64])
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
    checked(Json::Object(serde_json::Map::from_iter([("value".into(), result)])))
}

#[tokio::test]
async fn cancelling_initialization_closes_the_router_and_allows_retry() {
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("redis://{}", server.local_addr().unwrap());
    let registry = register(crate::ResourceRegistry::new(), "db".into(), url.into());
    timeout(Duration::from_secs(5), async {
        for _ in 0..2 {
            let resources = registry.clone();
            let task = tokio::spawn(async move { resources.resolve::<Client>("db").await });
            let mut socket = server.accept().await.unwrap().0;
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            task.abort();
            assert!(task.await.is_err());
            while socket.read(&mut buf).await.unwrap_or_default() != 0 {}
        }
        assert_eq!(registry.stats("db").unwrap().initializations, 2);
    })
    .await
    .unwrap();
}
