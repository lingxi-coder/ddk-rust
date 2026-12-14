//! Consume Scylla's CDC log using stream generations, not repeated base table queries.
use super::{
    DatabaseRegistry, DatabaseStream, DbResult, MAX_BYTES, QueuedEvent,
    cql::decode,
    encoded_size,
    params::{resolve, resolve_watch_filter, watch_filter},
    queue_budget,
};
use crate::state::State;
use data_graph_actions::ScyllaWatchConfig;
use scylla_cdc::{
    consumer::{CDCRow, Consumer, ConsumerFactory},
    log_reader::CDCLogReaderBuilder,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;

#[derive(Clone)]
struct Sink {
    events: mpsc::Sender<QueuedEvent>,
    budget: Arc<tokio::sync::Semaphore>,
    // Only consumers of this reader share its resolved filter and queue.
    filter: Arc<[(String, Value)]>,
}

fn identifier(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[async_trait::async_trait]
impl ConsumerFactory for Sink {
    async fn new_consumer(&self) -> Box<dyn Consumer> {
        Box::new(self.clone())
    }
}

#[async_trait::async_trait]
impl Consumer for Sink {
    async fn consume_cdc(&mut self, row: CDCRow<'_>) -> anyhow::Result<()> {
        // CDC is a delta. An omitted field cannot be inferred from an older
        // event or from a current base-table read. Prefer primary key filters.
        for (column, expected) in self.filter.iter() {
            if !row.column_exists(column) {
                return Err(anyhow::anyhow!("unknown CDC filter column"));
            }
            let Some(actual) = row.get_value(column) else { return Ok(()) };
            // These types can never match a scalar. Avoid expanding a large
            // binary value or collection merely to discard the event.
            use scylla::value::CqlValue;
            if matches!(actual, CqlValue::Blob(_) | CqlValue::List(_) | CqlValue::Set(_)) {
                return Ok(());
            }
            let mut budget = MAX_BYTES;
            if decode(actual, &mut budget).map_err(anyhow::Error::msg)? != *expected {
                return Ok(());
            }
        }
        let mut remaining = MAX_BYTES;
        let mut values = serde_json::Map::new();
        let mut deleted = Vec::new();
        for key in row.get_non_cdc_column_names() {
            if let Some(v) = row.get_value(key) {
                values.insert(key.into(), decode(v, &mut remaining).map_err(anyhow::Error::msg)?);
            }
            if row.column_deletable(key) && row.is_value_deleted(key) {
                deleted.push(key);
            }
        }
        let (sec, nanos) = row
            .time
            .get_timestamp()
            .ok_or_else(|| anyhow::anyhow!("missing CDC timestamp"))?
            .to_unix();
        let mut event = json!({"operationType":row.operation.to_string(),"streamId":row.stream_id.to_string(),
            "timeUuid":row.time,"timeMs":sec*1000+u64::from(nanos)/1_000_000,"batchSeqNo":row.batch_seq_no,
            "endOfBatch":row.end_of_batch,"ttl":row.ttl,"isExpiration":row.is_expiration,
            "deletedColumns":deleted});
        event["values"] = Value::Object(values);
        let size = encoded_size(&event).map_err(anyhow::Error::msg)?;
        let permit = self.budget.clone().acquire_many_owned(size as u32).await?;
        self.events.send((event, permit)).await.map_err(|_| anyhow::anyhow!("subscription closed"))
    }
}

impl DatabaseRegistry {
    pub(super) fn validate_scylla_watch(&self, name: &str, c: &ScyllaWatchConfig) -> DbResult<()> {
        if !self.resources.contains::<scylla::client::session::Session>(name) {
            return Err("unknown Scylla session");
        }
        if !identifier(&c.keyspace) || !identifier(&c.table) {
            return Err("expected lowercase Scylla keyspace and table");
        }
        watch_filter(c.filter.as_ref(), identifier)?;
        Ok(())
    }

    /// Follow a CDC-enabled table from now or a supplied Unix millisecond timestamp.
    pub async fn watch_scylla(
        &self,
        name: &str,
        c: &ScyllaWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.start_subscription(self.open_scylla(name, c, state), "Scylla subscription timed out")
            .await
    }

    async fn open_scylla(
        &self,
        name: &str,
        c: &ScyllaWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.validate_scylla_watch(name, c)?;
        let filter = resolve_watch_filter(c.filter.as_ref(), identifier, state)?;
        let (tx, mut rx) = mpsc::channel(16);
        let mut builder = CDCLogReaderBuilder::new()
            .session(
                self.resources
                    .resolve::<scylla::client::session::Session>(name)
                    .await
                    .map_err(|_| "Scylla connection failed")?,
            )
            .keyspace(&c.keyspace)
            .table_name(&c.table)
            .consumer_factory(Arc::new(Sink {
                events: tx,
                budget: queue_budget(),
                filter: filter.into(),
            }))
            .safety_interval(Duration::from_secs(2))
            .sleep_interval(Duration::from_millis(500));
        if let Some(start) = &c.start_time_ms {
            let start = resolve(start, state)?;
            if !start.is_null() {
                let ms = start
                    .as_u64()
                    .filter(|v| *v <= i64::MAX as u64)
                    .ok_or("invalid CDC start time")?;
                builder = builder.start_timestamp(Duration::from_millis(ms));
            }
        }
        let (reader, mut completion) =
            builder.build().await.map_err(|_| "cannot open Scylla CDC log")?;
        // Keep the remote handle alive only while the subscriber exists.
        Ok(Box::pin(async_stream::try_stream! {
            let _reader = reader;
            loop {
                let item = tokio::select! {
                    result = &mut completion => result.map_err(|_| "Scylla CDC read failed").map(|_| None),
                    value = rx.recv() => value.map(Some).ok_or("Scylla CDC channel closed"),
                }?;
                let Some((value, permit)) = item else { break };
                drop(permit);
                yield value;
            }
        }))
    }
}
