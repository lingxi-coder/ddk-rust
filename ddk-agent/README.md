# DDK Agent

`ddk-agent` 把一个由宿主配置的 Harness Runtime 会话封装为 Rust Agent。调用方可以等待一轮结果，也可以边运行边读取文本、工具调用及结果。启用 `graph` feature 后，可以将 Agent 注册为 Data Graph 节点。

构建时使用与 `ddk-rust` 同级的 `harness-runtime` checkout，宿主和 DDK 共用该 checkout 的 SDK 类型。

## 与 ADK-Rust 的对应关系

| ADK-Rust | DDK |
| --- | --- |
| `Agent` 定义名称、描述和事件流接口 | `Agent::builder()` 设置名称和描述，`invoke()` / `stream()` 执行一轮 |
| `LlmAgent` 驱动模型、工具和后续推理 | `harness_runtime::SessionHandle::run()` |
| `Runner` 管理会话和事件 | 宿主配置 Harness，DDK 按轮次接收宿主输出 |
| `SequentialAgent`、`ParallelAgent`、`LoopAgent` | 在 Data Graph 中连接 `AgentNode` 来编排顺序、并行和循环 |

实现参照 [ADK 的 Agent 接口](https://github.com/zavora-ai/adk-rust/blob/main/adk-core/src/agent.rs)、[模型 Agent](https://github.com/zavora-ai/adk-rust/blob/main/adk-agent/src/llm_agent.rs)和[工作流实现](https://github.com/zavora-ai/adk-rust/blob/main/adk-agent/src/workflow/mod.rs)的职责划分。模型、指令、工具、权限、历史和持久化沿用宿主的 Harness 配置。

## 嵌入宿主

将 `ddk-agent` 作为 path dependency 引入。宿主使用与本 crate 相同的 Harness Runtime Git revision，以共享 SDK 类型。下面的桌面用法假设宿主已构造 `config` 和 `permissions`，并给自己的 Harness 依赖启用了 `desktop` feature。嵌入式 Tokio runtime 可用 `harness_runtime::RUNTIME_THREAD_STACK_SIZE` 设置线程栈。

```rust
use ddk_agent::{Agent, CancellationToken, RunInput};

let agent = Agent::builder("reviewer")
    .description("Review a submitted draft")
    .build(|output| harness_runtime::desktop::build_harness(config, output, permissions))
    .await?;

let input = RunInput {
    prompt: "Review this draft".into(),
    ..RunInput::default()
};
let turn = agent.invoke(input, CancellationToken::new()).await?;
println!("{:?}: {:?}", turn.outcome, turn.reply);
```

`Agent::stream(input, cancel)` 在第一次轮询时启动同一个执行路径，产生 `AgentEvent::Output` 和最后的 `AgentEvent::Finished`，或以错误结束。文本事件可用于预览，最终回复来自该轮已确认的 assistant 消息，并遵循 Harness 的显示覆盖。流有界，调用方应持续消费。取消令牌和关闭流都会请求 Harness 取消该轮。

为每个 Agent 装配独立的 Harness，将构建回调收到的输出对象装入宿主。实际提交由 Agent 管理，同一会话依次运行，各 Agent 可以并行。宿主结束使用时调用 `Agent::shutdown()`，检查返回的 `ShutdownReport`。

## 接入 Data Graph

在宿主依赖中启用 `ddk-agent` 的 `graph` feature。以下示例把 prompt 字符串交给已装配的 Agent，再将回复写到 `reply` channel。

```rust
use data_graph::{DataGraph, END, ExecutionConfig, START, State};
use ddk_agent::AgentNode;
use std::sync::Arc;

let graph = DataGraph::builder("review")
    .channels(&["prompt", "reply"])
    .node(AgentNode::new("reviewer", Arc::new(agent), "prompt", "reply"))
    .edge(START, "reviewer")
    .edge("reviewer", END)
    .build()?;

let input = State::from([("prompt".into(), "Review this draft".into())]);
let state = graph.invoke(input, ExecutionConfig::new("review-1")).await?;
```

工作流线程 ID 用于图检查点，Harness 会话 ID 用于对话历史。恢复检查点时由宿主挂载原会话。AgentNode 是有状态节点，直接注册到图中执行，跳过普通节点缓存和自动重试。需要恢复带副作用的调用时，请配置持久化 checkpointer 和 action ledger，并将 AgentNode 声明为 governed node。超时后结果未知时，ledger 保留原操作标识，宿主可据此检查效果。模型和工具进度会刷新空闲超时，工具审批仍由 Harness 宿主处理。

同一 Agent 一次执行一个回合，最多另排队八个。流式读取可能合并相邻文本，工具和完成事件保留顺序。流取消或缓冲超限会请求当前回合取消。

## 测试

在此目录用 Rust 1.95 运行 `cargo test --locked` 和 `cargo test --locked --all-features`。测试通过 Harness 的真实 SDK 组装带脚本的会话，覆盖输入传递、流事件、取消、最终回复归属，以及两个 Agent 在图中的串联。

## Ollama 浏览器示例

启动本机 Ollama 并准备标准模板的 `qwen3:4b`，然后在本目录运行以下命令。示例随可见文本增量更新回复，文件工具仅访问本次运行的样例目录。

```sh
fixture_dir=$(mktemp -d)
DDK_OLLAMA_API_KEY=ollama cargo run --locked --manifest-path examples/ollama/Cargo.toml -- "$fixture_dir"
```

在浏览器打开 [本地示例](http://127.0.0.1:18393/)。可用 `DDK_OLLAMA_URL`、`DDK_OLLAMA_MODEL` 和 `DDK_OLLAMA_PORT` 指定本机服务、支持结构化思考输出的模型和页面端口。
