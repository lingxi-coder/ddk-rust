# Data Graph

Data Graph is an independent Rust workspace for stateful workflows. It runs ordinary Rust nodes over JSON state with reducers, conditional routing, parallel branches, subgraphs, streaming, and durable resume. It requires Rust 1.95 and uses Edition 2024.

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
| `action-full` | Built-in data actions, file operations, triggers, and network actions |
| `full` | SQLite, declarative workflows, and built-in actions |

The YAML and JSON format builds registered function nodes, set nodes, actions, and interrupts. The [sample workflow](tests/workflows/refund_desk.yaml) refers to a function named `classify_request`. Register the function with `WorkflowRegistry::function` and call `WorkflowDefinition::build` or `build_graph`. The host can also pass a checkpointer through the registry.

File actions use the upstream root policy. Network actions retain the upstream public-address checks, DNS checks, and redirect policy. Database actions, email actions, and JavaScript or TypeScript execution report an unsupported node at graph compilation as in the upstream release.

## Host approval and node deduplication

Mark a node with `GovernedNode` and supply an `ActionLedger` in `ExecutionConfig::with_action_ledger`. The graph must also have a checkpointer. For resume across process restarts, use SQLite or another durable ledger supplied by the host, and keep its checkpointer and thread IDs consistent. Use unique thread IDs for independent workflows.

Use `GovernedNode::with_approval()` and `ExecutionConfig::with_approval` to delegate the approval decision to a host that implements `NodeApproval`. A pending decision produces a `GraphApprovalPause`. The host can pass an answer with `ExecutionConfig::with_resume_value`. An answer reaches the approval handler only when it matches the pending request. The approved node sees the ledger key through `NodeContext::operation_id()`.

The ledger claims a call before execution. The upstream effect log lets a fork with the same lineage, node occurrence, and arguments reuse the writes and routing. A call whose outcome was never recorded stops with `graph.outcome_unknown` and its operation key. This preserves upstream replay behavior.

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
