# DDK Plugin

`ddk-plugin` 把一组回调打包成插件，在用户消息、事件、agent、模型和工具调用以及历史压缩的前后运行，对 `Runner` 里的所有 agent 生效。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-plugin)，沿用 [Apache-2.0](LICENSE) 许可。改动过的文件在第一行注明。

```rust
use ddk_plugin::{Plugin, PluginConfig, PluginManager};

let log = Plugin::new(PluginConfig {
    name: "log".to_string(),
    before_run: Some(Box::new(|_ctx| {
        Box::pin(async move {
            println!("a run starts");
            Ok(None)
        })
    })),
    ..Default::default()
});
let plugins = PluginManager::new(vec![log]);
```

通过 `Runner::builder().plugin_manager(..)` 使用。只需要拦截 agent、模型、工具调用和压缩时，实现 `ddk_core::InvocationHooks` 更直接，它也会作用于图内的 agent。

## 测试

```sh
cargo test
```
