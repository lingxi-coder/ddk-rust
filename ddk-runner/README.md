# DDK Runner

`ddk-runner` 的 `Runner` 在已保存的会话中运行 agent：读取历史、保存事件、应用运行规则，并处理中断和恢复。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-runner)，沿用 [Apache-2.0](LICENSE) 许可。改动过的文件在第一行注明。

大多数宿主直接使用 [lingxi-graph](../lingxi-graph)，它在 `Runner` 之上提供会话排队、停止和等待人处理。

```rust,no_run
use ddk_core::{Agent, Content};
use ddk_runner::Runner;
use ddk_session::SessionService;
use futures::StreamExt;
use std::sync::Arc;

async fn run(agent: Arc<dyn Agent>, sessions: Arc<dyn SessionService>) -> ddk_core::Result<()> {
    let runner = Runner::builder()
        .app_name("my_app")
        .agent(agent)
        .session_service(sessions)
        .build()?;
    let message = Content::new("user").with_text("Hello");
    let mut events = runner.run_str("ana", "monday", message).await?;
    while let Some(event) = events.next().await {
        println!("{:?}", event?.content());
    }
    Ok(())
}
```

会话要先用 `SessionService::create` 创建。

运行期间，`Runner::steer_with` 把用户的新消息交给它，优先级决定什么时候读：`Now` 立刻打断，`Next` 在下一次请求模型之前，`Later` 留到回答之后。运行结束时还没有被读到的消息原样退回，由宿主作为下一轮发送。`Runner::interrupt` 打断运行，已经说出的部分和每个未完成调用的结果都留在会话里。

对话快要超出模型的上下文长度时，agent 用 [ddk-compaction](../ddk-compaction) 把历史换成摘要，摘要作为一个事件存进会话。`Runner::compact` 立刻写摘要，可以说明要保留什么。`RunnerConfig::intra_compaction_config` 和 `RunConfig::intra_compaction` 调整或关闭自动压缩。

| Feature | 作用 |
| --- | --- |
| `plugins`（默认） | [ddk-plugin](../ddk-plugin) 插件 |
| `skills` | 按消息选择 [ddk-skill](../ddk-skill) 技能并写进提示词 |
| `context-compaction` | 用自己的策略（`compaction::CompactionStrategy`）压缩历史，代替摘要 |

没有搬过来的部分：产物服务和自带沙箱的 `SandboxRunner`。沙箱见 [ddk-sandbox](../ddk-sandbox)。

## 测试

```sh
cargo test --all-features
```
