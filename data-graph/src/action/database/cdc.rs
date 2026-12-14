//! Consume Scylla's CDC log using stream generations, not repeated base table queries.
use super::{
    DatabaseRegistry, DatabaseStream, DbResult,
    cql::decode,
    limits::{MAX_BYTES, QueuedEvent, encoded_size, queue_budget},
    params::{parameter, resolve_watch_filter, watch_filter},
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
            if let CqlValue::Text(text) | CqlValue::Ascii(text) = actual {
                if expected.as_str() != Some(text) {
                    return Ok(());
                }
                continue;
            }
            let mut budget = MAX_BYTES;
            if decode(actual, &mut budget).map_err(anyhow::Error::msg)? != *expected {
                return Ok(());
            }
        }
        // Reserve space before expanding any row. All workers for this listener
        // share the same budget, including events currently being converted.
        let slot =
            self.events.reserve().await.map_err(|_| anyhow::anyhow!("subscription closed"))?;
        let mut permit = self.budget.clone().acquire_many_owned(MAX_BYTES as u32).await?;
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
        let used = permit.split(size).ok_or_else(|| anyhow::anyhow!("invalid CDC event size"))?;
        slot.send((event, used));
        Ok(())
    }
}

impl DatabaseRegistry {
    pub(super) fn validate_scylla_watch<'a>(
        &self,
        name: &str,
        c: &'a ScyllaWatchConfig,
    ) -> DbResult<Option<&'a serde_json::Map<String, Value>>> {
        if !self.resources.contains::<scylla::client::session::Session>(name) {
            return Err("unknown Scylla session");
        }
        if !identifier(&c.keyspace) || !identifier(&c.table) {
            return Err("expected lowercase Scylla keyspace and table");
        }
        watch_filter(c.filter.as_ref(), identifier)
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
        let fields = self.validate_scylla_watch(name, c)?;
        let filter = resolve_watch_filter(fields, state)?;
        let (tx, rx) = mpsc::channel(16);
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
            let start = parameter(start, state)?;
            if !start.is_null() {
                let ms = start
                    .as_u64()
                    .filter(|v| *v <= i64::MAX as u64)
                    .ok_or("invalid CDC start time")?;
                builder = builder.start_timestamp(Duration::from_millis(ms));
            }
        }
        let (reader, completion) =
            builder.build().await.map_err(|_| "cannot open Scylla CDC log")?;
        Ok(changes(rx, reader, completion))
    }
}

// The worker owns the factory and all senders. Closing the channel therefore
// precedes completion. Deliver queued events before reporting the worker result.
fn changes(
    rx: mpsc::Receiver<QueuedEvent>,
    reader: impl Send + 'static,
    completion: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
) -> DatabaseStream {
    Box::pin(futures::stream::try_unfold(
        (rx, reader, completion),
        |(mut rx, reader, completion)| async move {
            if let Some((event, permit)) = rx.recv().await {
                drop(permit);
                return Ok(Some((event, (rx, reader, completion))));
            }
            completion.await.map_err(|_| "Scylla CDC read failed")?;
            Ok(None)
        },
    ))
}

#[tokio::test]
async fn worker_completion_drains_accepted_events_and_releases_reader() {
    use futures::StreamExt;
    for success in [true, false] {
        let (tx, rx) = mpsc::channel(2);
        let budget = queue_budget();
        for i in 0..2 {
            tx.send((json!(i), budget.clone().acquire_owned().await.unwrap())).await.unwrap();
        }
        drop(tx);
        let reader = Arc::new(());
        let mut stream = changes(rx, reader.clone(), async move {
            if success { Ok(()) } else { Err(anyhow::anyhow!("private error")) }
        });
        for i in 0..2 {
            assert_eq!(stream.next().await, Some(Ok(json!(i))));
        }
        assert_eq!(stream.next().await, (!success).then_some(Err("Scylla CDC read failed")));
        assert_eq!(Arc::strong_count(&reader), 1);
        assert_eq!(budget.available_permits(), 2 * MAX_BYTES);
    }
}
