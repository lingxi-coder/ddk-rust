# Data Graph

Data Graph is a Rust workspace for stateful workflows. Keep the sibling `../ddk-core` crate available for typed host resources. It runs ordinary Rust nodes over JSON state with reducers, conditional routing, parallel branches, subgraphs, streaming, and durable resume. It requires Rust 1.95 and uses Edition 2024.

## Quick start

Add the library to a consuming Cargo project.

```toml
[dependencies]
data-graph = { path = "../data-graph" }
tokio = { version = "1", features = ["macros", "rt"] }
```

```rust
use data_graph::prelude::*;

#[tokio::main(flavor = "current_thread")]
async fn main() -> data_graph::Result<()> {
    let graph = DataGraph::builder("normalize")
        .channels(&["input", "output"])
        .node_fn("normalize", |ctx| async move {
            let input = ctx.get("input").and_then(Value::as_str).unwrap_or_default();
            Ok(NodeOutput::new().with_update("output", input.trim()))
        })
        .edge(START, "normalize")
        .edge("normalize", END)
        .build()?;

    let input = State::from([("input".into(), json!("  graph  "))]);
    let result = graph.invoke(input, ExecutionConfig::new("example")).await?;
    assert_eq!(result["output"], json!("graph"));
    Ok(())
}
```

Use [the crate API](src/lib.rs) to build or stream graphs. [The static interrupt example](examples/static_interrupt_approval.rs) shows how to checkpoint and resume the same thread.

## Cargo features

| Feature | Capability |
|---|---|
| Default | Graph execution and in-memory checkpoints |
| `sqlite` | SQLite checkpoints and a durable node action ledger |
| `postgres`, `redis`, `mongodb`, `neo4j`, `firestore` | Shared checkpointers |
| `delta-checkpoint`, `time-travel` | Incremental checkpoint storage, history, and forks |
| `node-cache`, `redis-cache` | In-memory and Redis node caches |
| `functional` | The re-exported `#[entrypoint]` and `#[task]` macros, typed reducers, and durable task execution |
| `yaml` | YAML and JSON definitions, validation with source locations, and [the JSON Schema](schemas/workflow.schema.json) |
| `action-db` | Database registry and node types. Enable individual drivers below or `action-db-full` for all nine databases |
| `action-full` | Built-in data actions, file operations, triggers, and network actions |
| `full` | SQLite, declarative workflows, and built-in actions |

The YAML and JSON format builds registered function nodes, set nodes, actions, and interrupts. The [sample workflow](tests/workflows/refund_desk.yaml) refers to a function named `classify_request`. Register the function with `WorkflowRegistry::function` and call `WorkflowDefinition::build` or `build_graph`. The host can also pass a checkpointer through the registry.

File actions use the upstream root policy. Network actions retain the upstream public-address checks, DNS checks, and redirect policy. Email actions and JavaScript or TypeScript execution report an unsupported node at graph compilation.

## Shared clients and graph scopes

Create a `ResourceRegistry` in the host and clone it into each graph. All unchanged names share their original typed slots. A graph can add or replace a name on its own clone. Keep separate scopes for different tenants and expose only resources the workflow may use. There is no process-global registry.

```rust
use data_graph::{ResourceRegistry, action::database::DatabaseRegistry};

let app = ResourceRegistry::new()
    .insert("main", postgres_pool)
    .insert("mongo", mongo_client.database("inventory"))
    .insert("cache", redis_client);
let scope = app.clone().insert("label", String::from("inventory"));
let db = DatabaseRegistry::from_resources(scope.clone());
```

- For a Rust graph, pass the scope to `DataGraph::builder(name).with_resources(scope)` or `compiled.with_resources(scope)`. Pass `&db` and the credential name to the existing database node constructors. When starting from a DSN registry, use `db.resources().clone()` as the graph scope.
- For YAML, use `WorkflowRegistry::new().with_resources(scope)` to bind typed clients by `credentialRef`. Use `with_databases(db)` to preserve the registry's timeout and inline URL settings as well. Each method selects the full scope, so the last call wins. Supported client types are SQLx SqlitePool, PgPool and MySqlPool, MongoDB Database, initialized Fred Client and Scylla Session. For an existing Arc use `insert_arc`. Register Firebase, Firestore and Supabase with the service methods below so credentials and transport configuration stay together.
- Inside a function node, `ctx.resources.get::<sqlx::PgPool>("main")?` returns an Arc for a ready client. For a lazy client use `ctx.resources.resolve::<sqlx::PgPool>("main").await?`. Dynamic children inherit the same scope. Separately compiled subgraphs use their own configured scopes. Resources stay out of JSON state, traces of that state and checkpoints. Reattach the host scope when rebuilding a graph.
- Use `app.stats("main")` for acquisitions, reuses, factory attempts, failures and cumulative cold resolution time. Divide reuses by successful acquisitions for the reuse fraction. `db.pool_stats("main")` samples SQL pool size and idle connections. These metrics do not measure individual SQL query latency or time waiting for a physical connection.

The [shared client example](examples/shared_resources.rs) runs two nodes twice using one lazily initialized SQLite pool.

```sh
cargo run --locked --features action-db-sqlite --example shared_resources
```

## Database nodes

Choose the driver features independently of the checkpoint store. The default build has no database dependency. The [Rust example](examples/database_nodes.rs) and [YAML workflow](examples/database_nodes.yaml) run the same five nodes. The [service workflow](examples/database_services.yaml) shows the additional REST, CQL and MongoDB Change Stream nodes.

| Rust node | Workflow action type | Cargo feature | Operations |
|---|---|---|---|
| `SqliteNode` | `sqlite` | `action-db-sqlite` | SQL query and execute with `?` |
| `PostgresNode` | `postgres` or `postgresql` | `action-db-postgres` | SQL query and execute with `$1`, `$2`, … |
| `MysqlNode` | `mysql` | `action-db-mysql` | SQL query and execute with `?` |
| `MongoDbNode` | `mongodb` | `action-db-mongodb` | find, findOne, count, insertOne, updateOne, deleteOne, watch |
| `RedisNode` | `redis` | `action-db-redis` | GET, SET, DEL, EXISTS, INCR, EXPIRE, HGET, HSET, HDEL, HGETALL |
| `FirebaseNode` | `firebase` | `action-db-firebase` | Firebase Realtime Database get, set, update, push, delete |
| `FirestoreNode` | `firestore` | `action-db-firestore` | get, list, create, set, update, delete |
| `SupabaseNode` | `supabase` | `action-db-supabase` | PostgREST select, insert, upsert, update, delete |
| `ScyllaNode` | `scylla` | `action-db-scylla` | Prepared CQL query and execute with `?` |
| `MongoWatchNode` | `mongo_watch` | `action-db-mongodb` | Wait for a matching collection change, optionally with resumeAfter |
| `FirebaseWatchNode` | `firebase_watch` | `action-db-firebase` | Listen to a Firebase Realtime Database path or filtered children |
| `FirestoreWatchNode` | `firestore_watch` | `action-db-firestore` | Listen to a document or collection |
| `SupabaseWatchNode` | `supabase_watch` | `action-db-supabase` | Supabase Realtime Postgres Changes |
| `ScyllaWatchNode` | `scylla_watch` | `action-db-scylla` | Consume a Scylla CDC log |

For a local workflow, enable `yaml,action-db-sqlite`. Register a connection in the host and pass the registry to `WorkflowDefinition::build`. Clones share lazily initialized pools. SQLite uses a single connection per registration and creates a missing file.

```rust
use data_graph::{action::database::DatabaseRegistry, actions::DatabaseType, definition::WorkflowRegistry};

let db = DatabaseRegistry::new().register("app", DatabaseType::Sqlite, "sqlite::memory:");
let registry = WorkflowRegistry::new().with_databases(db);
```

```yaml
version: 1
name: lookup
nodes:
  lookup:
    action:
      type: sqlite
      connection: {credentialRef: app}
      sql:
        query: "SELECT ? AS id"
        params: ["{{user.id}}"]
    output_key: result
edges:
  - [START, lookup, END]
```

For the five original drivers, YAML and JSON also accept `type: database` with `connection.databaseType` (use `postgresql` for PostgreSQL). Rust callers with an existing action config can use `ActionNodeExecutor::with_databases`. The graph rejects missing drivers, unknown references and mismatched operations before execution. Connection failures occur on first use. Inline `connectionString` is disabled unless the host calls `allow_registered_urls()`, which admits only exact registered URLs. Keep secrets out of workflow definitions.

- Supply whole `{{state.path}}` references for parameters. Missing paths fail. SQL binds null, booleans, signed integers, floats and strings. SQLite and MySQL reuse prepared statements through the connection cache. PostgreSQL prepares per call because the inferred parameter types may change between runs. Keep SQL static and use unique column aliases. Cast unsupported result types to text. Use `sql.operation: execute` for DDL, inserts, updates, deletes and native upserts. For PostgreSQL generated keys use `query` with `RETURNING`.
- SQL queries and MongoDB reads return `rows` and `rowCount`. Writes return `affectedRows` and an `insertId` when available. MongoDB updates include `matchedRows`. Use a MongoDB URL with a database name. Specify a filter for updateOne and deleteOne. Only fixed workflow objects may introduce MongoDB operators.
- MongoDB count and Redis commands return `value`. Redis GET and HGET return strings or null. For a Redis DSN, keep a registry snapshot alive while using the native client. Dropping the last snapshot stops its connection task. A host-injected Fred client stays under host control. Non-string Redis values are stored as JSON text. TTLs are positive seconds for SET and EXPIRE. The bounded HGETALL uses a fixed Lua script. Grant EVAL, HLEN, HKEYS, HSTRLEN and HGETALL for that operation. It checks field count and raw size atomically before returning values. The final JSON limit also accounts for escaping.
- Results over 1,000 rows or hash fields, or 4 MiB serialized, fail the node. Limit results in the database too. A single field or Redis response can be larger before validation.
- Grant access only to trusted workflow authors. The host selects the connection and the workflow controls SQL, including file access through SQLite statements. Use least-privilege accounts. Nodes bypass the graph result cache. The default timeout is 30 seconds with no automatic node retries. Timeout or cancellation cannot undo a write already accepted by the database. Only opt into retries for idempotent operations.

To exercise the first five nodes, set `DDK_POSTGRES_URL`, `DDK_MYSQL_URL`, `DDK_MONGODB_URL` and `DDK_REDIS_URL` to dedicated test instances. The example reads data. The integration tests also create and remove records and SQL tables.

```sh
cargo run --locked --features action-db-sqlite,action-db-postgres,action-db-mysql,action-db-mongodb,action-db-redis,yaml --example database_nodes
cargo test --locked --all-features --test integration action_database_tests -- --include-ignored --skip service_ --skip realtime_
```

### Service connections

The host registers credentials and sessions. REST roots must use HTTPS except for loopback emulators. Redirects are disabled except for Firebase streaming requests, which accept HTTP 307 on the same origin or between HTTPS Firebase database hosts with the same path. Tokens are supplied by the host at registration time. Replace the registry and rebuild the workflow when credentials rotate. Never store credentials in graph state.

```rust
let db = DatabaseRegistry::new()
    .register_firebase("live", "https://PROJECT-default-rtdb.firebaseio.com", Some(id_token))?
    .register_firestore("docs", "https://firestore.googleapis.com/v1/projects/PROJECT/databases/(default)/documents", Some(bearer_token))?
    .register_supabase("api", "https://PROJECT.supabase.co/rest/v1", api_key, Some(user_jwt))?
    .register_scylla("cluster", std::sync::Arc::new(session))
    .register("mongo", DatabaseType::Mongodb, mongo_url);
```

Use the node's `connection.credentialRef` to select a registration. The four new service actions take their request fields directly on the action. Each Rust constructor accepts the node ID, registry reference, connection name, typed request and output key.

- `FirebaseConfig` uses a fixed `path` and optional JSON `value`. Reads return `value` and push returns `insertId`. Use delete to remove a path.
- `FirestoreConfig` uses a fixed document path and JSON `document`. Create requires a missing document. Set replaces the document. Update changes only the supplied top-level fields of an existing document. Get returns `id` and `value` or a null value on a missing document. List takes a collection path and optional `pageToken`, returning rows and `nextPageToken`.
- `SupabaseConfig` uses a fixed `table`, optional equality `filter` object and JSON `data`. Update and delete require a nonempty filter. Insert and upsert accept batches of up to 1,000 rows. Larger arrays fail before the request is sent. Writes request returned rows, so the caller needs read permission for those rows. Use a publishable API key and the intended user's JWT for user-scoped access.
- Supabase select requires an exact Content-Range total. It returns `rowCount`, `rows`, `totalCount`, `complete` and `nextOffset`. To page, set `orderBy` to a unique, stable column such as `id`, optionally set `pageSize` (1–1,000) and start at `offset: 0`. Feed the returned `nextOffset` into the next call, e.g. `offset: "{{page.nextOffset}}"`, until `complete` is true. The server may return fewer rows than requested. A truncated response without an order or a response with unknown total fails explicitly. Exact counts may be costly on large tables.
- `ScyllaNode` accepts `SqlConfig` with CQL in `query`. The host supplies a configured Scylla Rust driver session, including topology, TLS and authentication. Bind scalar parameters, UUIDs as strings, timestamps as milliseconds and blobs as byte arrays. Execute returns `acknowledged` and any returned rows. Check the returned `[applied]` column for conditional writes.

### MongoDB realtime

Use a replica set or sharded cluster. The `watch` operation on `MongoDbNode` waits for one collection change. For resumable workflows use `MongoWatchNode` and `MongoWatchConfig`. The filter matches change event fields such as `operationType` and `documentKey._id`. Updates request a full-document lookup by default. Use `deltaOnly: true` on either watch form for `updateDescription` without the extra lookup. Avoid filters that depend on the full document in that mode. The find and findOne operations accept a MongoDB `projection` object. Find requests at most 1,001 documents to detect overflow. Deletes carry the document key. The default node timeout is 30 seconds. A null cursor starts a new subscription.

```yaml
action:
  type: mongo_watch
  connection: {credentialRef: mongo}
  collection: items
  filter: {operationType: {$in: [insert, update, replace, delete]}}
  resumeAfter: "{{cursor}}"
  execution: {timeout: 60000}
```

For a long-lived listener, open the stream once and drop it to stop. Persist the opaque `resumeToken` after successfully handling each event. Pass it as `resume_after` when reconnecting. Consumers should tolerate replay. Expired tokens fail explicitly.

```rust
use futures::TryStreamExt;
let request = MongoWatchConfig {
    delta_only: false,
    collection: "items".into(), filter: None, resume_after: saved_token,
};
let mut events = db.watch_mongodb("mongo", &request, &State::new()).await?;
while let Some(event) = events.try_next().await? {
    handle_event(&event).await?;
    save_cursor(&event["resumeToken"]).await?;
}
```

The service tests use dedicated instances. Set `DDK_FIREBASE_URL` and `DDK_FIRESTORE_URL` to emulator roots as above, `DDK_SUPABASE_URL` to local PostgREST with `items(id text primary key, title text)`, `DDK_SCYLLA_ADDR` to the single test node's IP and port with a `ddk` keyspace, and `DDK_MONGODB_URL` to a replica set URL including a database name.

```sh
cargo test --locked --all-features --test integration action_database_tests::service_ -- --include-ignored
```

### Realtime subscription lifetimes

Every watch call owns a separate subscription, including two calls with identical filters. Each resolves state references once when it opens. Changing the state later does not retarget an existing stream. Drop a stream to stop it, or open its replacement first to avoid a gap. Store resume tokens and replay positions separately per consumer, credentials, target and resolved filter. A new filter starts with its own baseline.

| Backend | Shared per registration | Owned by each subscription | Example filter |
|---|---|---|---|
| MongoDB | Client pool | Change Stream cursor, pipeline and resume token | `{"fullDocument.tenant":"{{tenantId}}"}` |
| Firebase RTDB | REST client and connection pool | SSE response, filter and matching children | `{tenant: "{{tenantId}}"}` |
| Firestore | gRPC channel | Listen RPC, query, snapshot members and resume token | `{tenant: "{{tenantId}}", active: true}` |
| Supabase | WebSocket and heartbeat | Phoenix topic, binding and event queue | `"tenant=eq.{{tenantId}}"` |
| Scylla | Session | CDC reader, start time, filter and event queue | `{tenant: "{{tenantId}}"}` |

Firestore collection and Scylla filters are optional nonempty objects. All fields must equal the specified scalar values (string, number or boolean). An unresolved or null operand fails setup. Omit `filter` for an unrestricted subscription. In Rust, add `filter: None` to existing `FirestoreWatchConfig` and `ScyllaWatchConfig` literals.

- Firestore evaluates the query on the server. Use simple field paths such as `profile.owner`. A document leaving the query can generate a `remove` event without exposing its new contents. A fixed document path does not accept a collection filter.
- Scylla checks the columns present in each CDC delta before enqueueing it. Prefer primary key filters. If an update omits a filtered column, the delta does not match. Each reader still reads its own log, so extra subscriptions add read load. Apply permissions separately from filtering.

All five drivers apply a 20-second deadline to subscription setup. Override it with `DatabaseRegistry::with_subscription_timeout(Duration)`. The deadline does not limit an established stream. Firestore listeners on a registered endpoint share a gRPC channel. Each Supabase or Scylla subscription queues at most 16 events and 8 MiB of encoded data. Supabase reports overflow after draining buffered events. Scylla reserves queue capacity before decoding each matching row and drains accepted events before reporting a reader failure. Scylla caches up to 128 prepared statements per registered session, keyed by keyspace and CQL. Keep the session keyspace stable while requests are in flight.

Each watch node waits for one event or batch under the normal node timeout and cancellation policy. The [parallel example](examples/database_realtime.yaml) waits for all four branches. Supply `tenantId` for the three tenant filters, index `tenant` under the Firebase `presence` path and set `firestoreCursor` and `startMs` to null for a new subscription. For continuous consumption keep the stream open and use `futures::TryStreamExt::try_next`. Dropping it stops the subscription. Reopen after an error according to the backend's recovery semantics.

- **Firestore** uses the existing documents root and bearer token with gRPC Listen. A fixed `path` names one document or a collection. By default only subsequent changes are emitted. Set `includeInitial: true` to include existing documents. Each batch contains `changes` (operationType, path, id, value) and a base64 `resumeToken`. Save it only after handling the complete batch and supply it as `resumeAfter` for the same target. If the server resets a resumed target, the next batch has `reset: true` and replaces the previous view, including when empty. A reset during an uncommitted batch also returns a replacement snapshot. If a resumed listener receives a membership check without a local baseline, it returns an explicit rebuild error. Clear the cursor, listen with `includeInitial: true` and replace the previous view, including clearing it if the target is empty. Use targets with at most 1,000 documents.
- **Supabase** uses the project's Realtime WebSocket endpoint and the registered API key and optional JWT. See [Supabase subscription lifetimes](#supabase-subscription-lifetimes) for sharing and cancellation. Enable the table in the `supabase_realtime` publication and grant read access. Provide `table`, optional `schema` (default public), `event` (*, INSERT, UPDATE or DELETE), and an optional Postgres Changes `filter`. The stream returns the server's data object with `type`, `record` and `old_record`. It does not replay offline changes. After disconnect or queue overflow, resubscribe first, buffer events, read all pages and reconcile by primary key and version. Offset pagination across concurrent writes is not a transactional snapshot. Repeat reconciliation if the source changes during the scan, or use a server-side consistent snapshot when required. For standalone deployments use `register_supabase_realtime` with the HTTP(S) upgrade URL ending in `/socket/websocket`.
- **ScyllaDB** requires CDC enabled on the base table. Supply lowercase `keyspace` and `table`. The CDC reader starts at subscription time or `startTimeMs` (Unix milliseconds), reads log windows with a two-second safety interval and checks for new windows every 500 ms. It returns raw CDC changes with operationType, values, deletedColumns, timeMs and batch metadata. The records are deltas. For recovery within log retention, replay from an overlapping earlier timestamp and deduplicate by `streamId`, `timeUuid` and `batchSeqNo`. The latest observed timestamp is not a global checkpoint across shards.

```rust
use futures::TryStreamExt;
let request = FirestoreWatchConfig {
    path: "users".into(), include_initial: true, resume_after: saved_cursor,
    filter: Some(serde_json::json!({"tenant":"{{tenantId}}"})),
};
let mut batches = db.watch_firestore("docs", &request, &state).await?;
while let Some(batch) = batches.try_next().await? {
    apply_batch(&batch["changes"], batch["reset"] == true).await?;
    save_cursor(&batch["resumeToken"]).await?;
}
```

`watch_supabase` and `watch_scylla` have the same arguments with `SupabaseWatchConfig` and `ScyllaWatchConfig`. Credentials are host-owned. Re-register refreshed tokens before reopening streams.

For dedicated test services set `DDK_MONGODB_URL` (replica set), `DDK_FIREBASE_URL` (RTDB emulator with `owner` indexed at `/ddk/$id`), `DDK_FIRESTORE_URL`, `DDK_SCYLLA_ADDR` (single node with the ddk keyspace), `DDK_REALTIME_URL`, `DDK_REALTIME_KEY`, and `DDK_REALTIME_PG_URL`. The last URL is the write connection for a published `public.items(id text primary key, title text)` table. Run `cargo test --locked --all-features --test integration action_database_tests::realtime_ -- --include-ignored`.

### Firebase Realtime Database subscriptions

`FirebaseWatchNode` and `watch_firebase` use the same `register_firebase` client as CRUD. Each call opens a separate [Server-Sent Events stream](https://firebase.google.com/docs/database/rest/retrieve-data#streaming_from_the_rest_api), even for identical paths and filters. Setup waits for the first snapshot. By default consumers receive only changes after that snapshot. Set `includeInitial: true` to receive it as the first event, including an empty snapshot.

Each listener waits up to 90 seconds for the next HTTP chunk. Heartbeats restart the wait. To change this for one consumer, use `db.clone().with_firebase_idle_timeout(duration)`. The clone keeps the shared client. Use `Duration::ZERO` to disable the idle limit. The separate setup deadline and workflow node timeout still apply. A terminal error releases that listener before it is reported. Handshake errors distinguish rate limiting (429), server failures (5xx), rejected queries and denied access.

```rust
use futures::TryStreamExt;
let watch = FirebaseWatchConfig {
    path: "presence".into(), include_initial: true,
    filter: Some(serde_json::json!({"tenant":"{{tenantId}}"})),
};
let mut events = db.watch_firebase("live", &watch, &state).await?;
while let Some(event) = events.try_next().await? {
    handle_event(&event).await?;
}
```

Use one equality condition on a fixed child path such as `profile/owner`, `$key` (string) or `$value`. A whole state reference resolves once to a non-null scalar. Firebase receives `orderBy` and `equalTo`. Configure the corresponding `.indexOn` in your database rules for child or value queries. A rejected query fails the subscription. Enforce access with Firebase Security Rules.

Events contain `operationType`, `path`, `data` and `initial`. Without a filter, apply each `put` as a replacement and each `patch` as a merge at the relative path. A filtered stream maintains its own matching children, bounded to 1,000 entries and 4 MiB. At `/`, a `put` replaces the filtered view and a `patch` lists changed children by key. A child leaving the filter becomes `null` without exposing its new contents. After a disconnect or token change, reopen with `includeInitial: true` and replace the view. There is no replay cursor.

### Supabase subscription lifetimes

Only the WebSocket and heartbeat are shared within one registration. Every `watch_supabase` call creates a separate Phoenix topic, even if all filters are identical. The stream owns that subscription. Dropping it, timing out during setup, or overflowing its event queue ends only that topic. Dropping the last listener releases the socket. A socket failure ends all listeners on it. The next call opens a fresh connection. Registering a new endpoint or JWT creates an independent transport.

A filter like `owner_id=eq.{{user.id}}` resolves the operand once from each invocation's state. A missing or null value fails the call. Changing state later does not retarget a live stream. To change filters, open a new subscription and drop the old stream. Two simultaneous calls with user IDs 7 and 9 have separate server bindings and event queues.

```yaml
type: supabase_watch
connection: {credentialRef: api}
table: items
event: UPDATE
filter: "owner_id=eq.{{user.id}}"
```

The client verifies the join acknowledgement against the requested schema, table, operation and resolved filter. It routes events by topic and binding ID and checks the schema, table and operation again. The server evaluates row predicates. Use database permissions to authorize access and review [Supabase's DELETE and replica identity rules](https://supabase.com/docs/guides/realtime/postgres-changes#receive-old-records) before subscribing to deletions. Inspect `db.supabase_stats("api")` for active connections, total opens and subscriptions.

## Host approval and node deduplication

Mark a node with `GovernedNode` and supply an `ActionLedger` in `ExecutionConfig::with_action_ledger`. The graph must also have a checkpointer. For resume across process restarts, use SQLite or another durable ledger supplied by the host, and keep its checkpointer and thread IDs consistent. Use unique thread IDs for independent workflows.

Use `GovernedNode::with_approval()` and `ExecutionConfig::with_approval` to delegate the approval decision to a host that implements `NodeApproval`. A pending decision produces a `GraphApprovalPause`. The host can pass an answer with `ExecutionConfig::with_resume_value`. An answer reaches the approval handler only when it matches the pending request. The approved node sees the ledger key through `NodeContext::operation_id()`.

The ledger claims a call before execution. The upstream effect log lets a fork with the same lineage, node occurrence, and arguments reuse the writes and routing. A call whose outcome was never recorded stops with `graph.outcome_unknown` and its operation key. This preserves upstream replay behavior.

## Nodes that pause and continue

A resumed node runs from its start again. A node with work it must not repeat, such as an agent's tool calls, calls `NodeContext::keep_for_resume` with what it needs to continue before it returns its interrupt, and reads it back with `NodeContext::pause_state` once the graph is resumed. The value is saved in the pause's checkpoint, so the graph needs a checkpointer.

`ExecutionConfig::with_caller` gives a run what it acts for, such as the conversation that started it. Every node reads it back with `ExecutionConfig::caller`, the nodes of a subgraph included. It is never saved, so a resumed run is given its caller again.

A run's checkpoints stay after it is over, to look back at it or to fork it. `CompiledGraph::delete_thread` deletes them, together with those of the subgraphs it ran.

[ddk-agent](../ddk-agent) builds on both to run agents as graph nodes and graphs as an agent's tools. [lingxi-graph](../lingxi-graph) adds conversations, queues and a shared store.

## Upstream source

This project incorporates code from [Zavora Technologies Ltd's ADK-Rust at fa30cd6e](https://github.com/zavora-ai/adk-rust/tree/fa30cd6e3ff788f26bfee27dc318189d9487b2df), under [Apache-2.0](LICENSE). Local commit `b32b5ba` contains the byte-for-byte import of the three upstream crates, their tests, and the workspace manifests. Modified source files carry a notice.

| Upstream | Data Graph |
|---|---|
| `adk-graph/src` | `src/`, with the direct graph wrapper and builder from `agent.rs` now in `src/data_graph.rs` |
| `adk-action` | `crates/data-graph-actions` |
| `adk-rust-macros/src/lib.rs` | `crates/data-graph-macros/src/lib.rs`, with the functional workflow macros |
| `adk-core/src/egress` | `src/egress`, with the address policy and HTTP client |
| `adk-core/src/action_ledger.rs`, `context.rs`, `tool.rs` | `src/action_ledger.rs`, with ledger types, argument digests, and effect classification |
| `adk-session/src/sqlite_action_ledger.rs` | `src/action_ledger/sqlite.rs` |
| `adk-graph/tests` | `tests/`, including the upstream storage conformance suite |

The checkpointers retain upstream storage identifiers and graph checkpoint metadata. The SQLite action ledger uses its own `data_graph_action_ledger` table.

## Tests

Run `cargo test --workspace --locked` for the default configuration and `cargo test --workspace --all-features --locked` for all features. To include the service-dependent conformance tests, supply `DATABASE_URL`, `REDIS_URL`, `MONGODB_URL`, `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, and `FIRESTORE_EMULATOR_HOST` for dedicated test databases, then run `cargo test --all-features --locked --test integration -- --include-ignored`.
