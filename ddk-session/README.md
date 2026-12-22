# DDK Session

`ddk-session` 保存 agent 的会话和状态，以及运行时需要持久化的记录：工具调用、待确认事项、花费和审计日志。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-session)，沿用 [Apache-2.0](LICENSE) 许可。改动过的文件在第一行注明。

| Feature | 后端 |
| --- | --- |
| 无 | `InMemorySessionService` |
| `sqlite`（别名 `database`） | `SqliteSessionService` 和配套的各种记录 |
| `postgres` | `PostgresSessionService` 和配套的各种记录，带 TLS |

```rust
use ddk_session::{CreateRequest, InMemorySessionService, SessionService};

async fn open() -> ddk_core::Result<()> {
    let sessions = InMemorySessionService::new();
    let session = sessions
        .create(CreateRequest {
            app_name: "my_app".into(),
            user_id: "ana".into(),
            session_id: Some("monday".into()),
            state: Default::default(),
        })
        .await?;
    assert_eq!(session.id(), "monday");
    Ok(())
}
```

状态键的前缀决定范围：`user:` 由该用户的所有会话共享，`app:` 由整个应用共享，`temp:` 不保存。

没有搬过来的部分：Redis、MongoDB、Neo4j、Firestore、Vertex AI 后端和加密会话。PostgreSQL 的测试需要数据库，默认跳过。

## 测试

```sh
cargo test --features sqlite
```
