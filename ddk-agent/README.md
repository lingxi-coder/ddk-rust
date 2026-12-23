# DDK Agent

`ddk-agent` 是 DDK 的 agent 循环：模型调用工具和子 agent，直到给出答案。启用 `graph` feature 后，agent 可以作为 [Data Graph](../data-graph) 的一步，图也可以作为 agent 的工具。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-agent)，沿用 [Apache-2.0](LICENSE) 许可。改动过的文件在第一行注明。`src/graph` 是 DDK 自己的部分。

## Agent

| 类型 | 用途 |
| --- | --- |
| `LlmAgent` | 由模型驱动，带工具、技能、子 agent 和回调 |
| `CustomAgent` | 用一个函数写成的 agent |
| `SequentialAgent`、`ParallelAgent`、`LoopAgent`、`ConditionalAgent` | 简单组合，复杂流程用 Data Graph |

```rust,no_run
use ddk_agent::{LlmAgent, LlmAgentBuilder};
use ddk_core::{Llm, Result};
use std::sync::Arc;

fn reviewer(model: Arc<dyn Llm>) -> Result<LlmAgent> {
    LlmAgentBuilder::new("reviewer")
        .description("Reviews a submitted draft.")
        .model(model)
        .instruction("Review the draft and list its problems.")
        .build()
}
```

模型见 [ddk-model](../ddk-model)，工具见 [ddk-tool](../ddk-tool)。agent 由 [ddk-runner](../ddk-runner) 的 `Runner` 在会话中运行。带会话管理的完整入口是 [lingxi-graph](../lingxi-graph)。

## 接入 Data Graph

```rust,no_run
use data_graph::{DataGraph, END, START};
use ddk_agent::{AgentNode, GraphTool};
use ddk_core::Agent;
use serde_json::json;
use std::sync::Arc;

fn review_tool(reviewer: Arc<dyn Agent>) -> data_graph::Result<GraphTool> {
    let review = DataGraph::builder("review")
        .description("Reviews a draft.")
        .channels(&["draft", "report"])
        .node(AgentNode::new("reviewer", reviewer, "draft", "report"))
        .edge(START, "reviewer")
        .edge("reviewer", END)
        .build()?;
    let draft = json!({
        "type": "object",
        "properties": { "draft": { "type": "string" } },
        "required": ["draft"]
    });
    GraphTool::new(review, draft)?.with_output(["report"])
}
```

- 图内 agent 沿用调用者的 `RunConfig`：钩子、工具策略、审批、预算和调用记录都一致。
- 工具调用需要确认、受治理节点等待批准，或节点用 interrupt 提问时，图把状态存进检查点后停下，`GraphTool` 的这次调用随之挂起。得到决定后从停下的位置继续，执行过的工具调用不会重做。这样的图需要 checkpointer。
- 一次调用结束后，它的检查点随即删除。挂起的调用保留检查点，直到得到决定并执行完。
- 宿主也可以不经过 agent 直接运行图，用 `GraphCaller` 说明这次运行代表谁。
- `AgentNode` 是有状态节点，超时或失败后不会自动重跑。每次执行都是一段独立的对话，要跨次记住的内容放在图的状态里。`AgentNode::chat` 把整段对话放在一个列表 channel 里，多个 agent 可以共用。
- 对话快要超出模型的上下文时，agent 先写摘要再继续，做法见 [ddk-compaction](../ddk-compaction)。channel 里仍保留全部消息，摘要附在 agent 的下一条消息上，同一节点的 agent 以后接着这份摘要读，不必重新总结。被总结的消息有改动时，这份摘要作废。其他 agent 读到的仍是全部消息。

### 用户的消息

图里的节点通过 channel 交流，人也一样。人在终端或界面上说的话进入这次运行唯一的消息队列，由节点取出并写进 channel：

```text
终端、界面 ──> 运行的消息队列 ──> UserNode ──> messages channel <──> AgentNode
                      └────────── agent 工作时 ─────────────────────────┘
```

- `UserNode` 是人在图里的位置。图走到它时，它取走最紧急的消息；没有消息时图停下来提问，答复就是消息。
- `AgentNode::chat` 和设置了 `with_messages` 的 `AgentNode` 在 agent 工作时取消息。其他 `AgentNode` 里的 agent 以及它们调用的图都不取。
- 队列由 `Runner::steer_with` 填入。宿主直接运行图时，把自己的 `SteeringInbox` 交给 `GraphCaller::with_messages`，见 [terminal.rs](../lingxi-graph/examples/terminal.rs)。

| `MessagePriority` | agent 正在工作时 |
| --- | --- |
| `Now` | 打断它，它带着这条消息开始新的一轮。已经说出的部分保留，被打断的工具调用标明可能已经生效 |
| `Next` | 下一次请求模型之前读到。如果正在回答，答完接着处理 |
| `Later` | 不打扰它，留给 `UserNode` 或下一轮 |

## 与上游的差异

- 没有搬过来的部分：护栏、团队协作、CodeAct、编码工具，以及由定时器和文件变化触发的 agent。检查输入输出可以用 `ddk_core::InvocationHooks`，限制工具用 `ToolPolicy`。
- 模型重复使用同一个调用 ID，或者没有给出 ID 时，agent 换成或补上新的 ID，每个调用都会执行并得到自己的结果。上游把 ID 相同的第二个调用当作已经执行过。
- 历史按 LingXi 的方式压缩（[ddk-compaction](../ddk-compaction)）：何时压缩、摘要的提示词和保留哪些内容都与上游不同。压缩之后，工具集可以用 `Toolset::after_compaction` 补上 agent 还需要的内容，例如读过的文件和已加载的技能。
- 模型因请求过长而拒绝时，压缩历史后再试，连续最多三次，上游只试一次。
- `SequentialAgent`、`LoopAgent` 的各步共用一份历史摘要，下一轮也从它开始。上游每一步各自重新总结。
- 用户在运行期间发来的消息，每次请求模型之前和回答之后都会读，也可以立刻打断或留到最后。上游只在工具执行完之后读，图里的 agent 读不到。
- 图内 agent 的工具调用记录按所在位置区分。否则外层和内层恰好使用相同的调用 ID 时，内层调用会被误认为已经执行过。

## 功能开关

| Feature | 作用 |
| --- | --- |
| `graph` | `AgentNode`、`UserNode`、`GraphTool`、`GraphCaller` |
| `skills` | 把匹配的 [ddk-skill](../ddk-skill) 技能写进提示词 |
| `skills-progressive-disclosure` | 技能由 agent 按需加载 |
| `enhanced-plugins` | 直接在 agent 上挂 [ddk-plugin](../ddk-plugin) 插件 |
| `record-payloads` | 允许在追踪里记录消息内容 |

## 测试

```sh
cargo test --features graph
```
