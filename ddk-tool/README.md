# DDK Tool

`ddk-tool` 提供 agent 的工具：Rust 函数、把其他 agent 当工具、工具集组合，以及 MCP 客户端。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-tool)，沿用 [Apache-2.0](LICENSE) 许可。改动过的文件在第一行注明。

| 类型 | 用途 |
| --- | --- |
| `FunctionTool`、`StatefulTool` | 把异步函数变成工具，参数按 JSON Schema 检查 |
| `AgentTool` | 把另一个 agent 当作工具 |
| `McpToolset` | 一个 MCP 服务器的工具 |
| `McpServerManager` | 一份 `mcpServers` 配置里的全部服务器 |
| `FilteredToolset`、`MergedToolset`、`PrefixedToolset` | 筛选、合并工具集，或给工具名加前缀 |
| `ExitLoopTool` | 结束 `LoopAgent` 的循环 |

```rust
use ddk_tool::FunctionTool;
use serde_json::json;

let clock = FunctionTool::new("clock", "Tells the time.", |_ctx, _args| async {
    Ok(json!("noon"))
});
```

## MCP 服务器

```json
{
  "mcpServers": {
    "files": { "command": "workspace-mcp", "args": ["--stdio"], "env": { "LEVEL": "${LEVEL:-info}" } },
    "issues": {
      "type": "http",
      "url": "https://mcp.example.com/v1",
      "headers": { "Authorization": "Bearer ${ISSUES_TOKEN}" }
    }
  }
}
```

`McpServerManager::from_json_file(路径)` 读取配置，`start_all()` 逐个启动并返回每个服务器的结果，一个失败不影响其他。管理器本身就是工具集，直接交给 agent 的 `toolset`。不同服务器的工具重名时，会加上服务器名区分。

`${名称}` 和 `${名称:-默认值}` 在启动服务器时替换为环境变量，因此 `save_json_file` 保存的仍是变量名，不会写出密钥。用完后调用 `shutdown()` 关闭服务器。

## 与上游的差异

- `McpServerManager` 增加了 HTTP 服务器和环境变量，上游只支持本地命令。
- 没有搬过来的部分：`#[tool]` 宏、供应商托管工具、代码执行、记忆与产物工具、Slack、BigQuery、Spanner，以及 MCP 服务端和 sampling。
- `rmcp` 固定在 3.10。换成 3.16 时有两个测试失败。

## 功能开关

| Feature | 作用 |
| --- | --- |
| `mcp` | MCP 客户端和本地服务器 |
| `http-transport` | 通过 HTTP 连接的 MCP 服务器，包含 `mcp` |
| `mcp-apps` | MCP 服务器提供的界面，包含 `mcp` |

## 测试

```sh
cargo test --all-features
```
