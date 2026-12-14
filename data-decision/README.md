# Data Decision

`DecisionNode` 通过宿主已有的 `DecisionService` 对证据作判断。LingXi 宿主可以传入给内置 Decision 工具使用的同一个服务实例，沿用当前配置的供应商和模型。将 `data-decision` 作为本地依赖引入即可使用。

```rust
use data_decision::{DecisionNode, decision_api::DecisionService};
use data_graph::{DataGraph, END, START};
use std::sync::Arc;

fn review_graph(service: Arc<dyn DecisionService>) -> data_graph::Result<DataGraph> {
    DataGraph::builder("review")
        .channels(&["evidence", "decision"])
        .node(DecisionNode::new("judge", service, "evidence", "decision"))
        .edge(START, "judge")
        .edge("judge", END)
        .build()
}
```

把下面的对象写入 `evidence` channel。`state` 接受文本或 JSON。`questions` 使用现有的 `binary`、`choice`、`score` 问题类型。也可以通过 `images` 传入显式的内联 PNG 或 JPEG。

```json
{
  "state": { "report": "The submission is missing a test result." },
  "questions": {
    "review": {
      "type": "choice",
      "instructions": "Which queue should review this report?",
      "options": { "normal": "Standard review", "follow_up": "Request missing evidence" }
    }
  }
}
```

`decision` channel 收到完整的 `decision_api::Response`。例如，条件边可以读取 `decision.answers.review.option`。模型拒答在对应答案的 `type` 中保留为 `refused`。置信度阈值、拒答分支和审批由工作流宿主决定。

节点默认等待 30 秒，可通过 `with_timeout` 调整。取消图执行会取消本次 Decision 请求。配置图检查点、action ledger 和宿主审批处理器后，可通过 `GovernedNode` 在向服务发送证据前请求审批。
