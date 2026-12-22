# DDK Decision

`DecisionNode` 就一份证据回答若干有类型的问题，并给出概率，图的条件边可以据此分支。它取代原来的 `data-decision`，基于 [llm-client](https://github.com/lingxi-coder/llm-client)，不再引用 `harness-runtime`。

```rust,no_run
use data_graph::{DataGraph, END, START};
use ddk_decision::client::transport::HttpTransport;
use ddk_decision::{DecisionNode, DecisionProtocol, RemoteDecisions};
use std::sync::Arc;

fn review() -> Result<DataGraph, Box<dyn std::error::Error>> {
    let service = RemoteDecisions::new(
        Arc::new(HttpTransport::new()?),
        DecisionProtocol::OpenAiDecisions,
        "https://api.openai.com/v1/decisions",
        "decision-model",
    )
    .with_credential(std::env::var("OPENAI_API_KEY")?);
    Ok(DataGraph::builder("review")
        .channels(&["evidence", "decision"])
        .node(DecisionNode::new("judge", Arc::new(service), "evidence", "decision"))
        .edge(START, "judge")
        .edge("judge", END)
        .build()?)
}
```

`RemoteDecisions` 支持 OpenAI Decisions 和 TypeSafe System One 两种接口。其他来源实现 `DecisionService` 即可。

把下面的对象写入 `evidence` channel。`state` 接受文本或 JSON，`questions` 支持 `binary`、`choice`、`score` 三种类型，`images` 可以附带内联的 PNG 或 JPEG。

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

`decision` channel 收到全部回答，例如条件边可以读取 `answers.review.option`。模型拒答时，对应答案的 `type` 是 `refused`。置信度阈值、拒答后怎么走、是否需要批准，都由工作流决定。

节点默认等待 30 秒，用 `with_timeout` 调整。取消图会取消请求。请求只发送一次，失败后不会自动重发，因为供应商可能已经计费。

如果只是想让普通聊天模型从几个选项里选一个，用 `ddk_core::Decider`。

## 测试

```sh
cargo test
```

[tests/live.rs](tests/live.rs) 让真实模型经 System One 接口作判断，并决定图走哪条分支。默认跳过，需要一个提供 `/v1/systemone` 的服务：

```sh
LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit \
  cargo test --test live -- --ignored
```
