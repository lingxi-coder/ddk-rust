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
- `AgentNode` 是有状态节点，超时或失败后不会自动重跑。每次执行都是一段独立的对话，要跨次记住的内容放在图的状态里。

## 与上游的差异

- 没有搬过来的部分：护栏、团队协作、CodeAct、编码工具，以及由定时器和文件变化触发的 agent。检查输入输出可以用 `ddk_core::InvocationHooks`，限制工具用 `ToolPolicy`。
- 模型重复使用同一个调用 ID，或者没有给出 ID 时，agent 换成或补上新的 ID，每个调用都会执行并得到自己的结果。上游把 ID 相同的第二个调用当作已经执行过。
- 模型因请求过长而拒绝时，压缩历史后再试，连续最多三次，上游只试一次。需要总结的内容本身过长时分段总结。
- 图内 agent 的工具调用记录按所在位置区分。否则外层和内层恰好使用相同的调用 ID 时，内层调用会被误认为已经执行过。

## 功能开关

| Feature | 作用 |
| --- | --- |
| `graph` | `AgentNode`、`GraphTool`、`GraphCaller` |
| `skills` | 把匹配的 [ddk-skill](../ddk-skill) 技能写进提示词 |
| `skills-progressive-disclosure` | 技能由 agent 按需加载 |
| `enhanced-plugins` | 直接在 agent 上挂 [ddk-plugin](../ddk-plugin) 插件 |
| `record-payloads` | 允许在追踪里记录消息内容 |

## 测试

```sh
cargo test --features graph
```
