# DDK Model

`ddk-model` 把 [llm-client](https://github.com/lingxi-coder/llm-client) 接入 DDK 的 `Llm` 接口，供 [ddk-agent](../ddk-agent) 使用。llm-client 负责供应商目录、凭据和各家协议，`LlmClientModel` 补上 agent 循环需要的重试，并在多轮工具调用之间保留模型的推理签名。

```rust
use ddk_model::LlmClientModel;
use ddk_model::client::LlmClientBuilder;
use ddk_model::client::protocol::Region;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 密钥取自环境变量 ANTHROPIC_API_KEY
    let mut builder = LlmClientBuilder::new(&[])?.with_region(Region::International);
    builder.add_builtin_profile("anthropic")?;
    let model = LlmClientModel::new(builder.build()?, "claude-sonnet-5-6")?;
    Ok(())
}
```

- 区域必须指定。国内供应商使用 `Region::ChinaMainland`，例如 `add_builtin_profile("qwen")`。
- 本机的 OpenAI 兼容服务用 `LlmClientModel::openai_compatible("http://127.0.0.1:11434/v1", "qwen3:4b")` 接入，不需要密钥。
- 目录里没有的模型，例如本机模型，用 `with_context_window` 说明上下文长度，agent 会在超出之前压缩历史。不说明时按 10 万 token 处理，被服务拒绝后再压缩。Ollama 不会拒绝，而是丢掉较早的消息，所以必须说明。
- 其他自建服务用自定义 `ProviderProfile`。走 Anthropic 协议时，模型要在 `metadata.applicationOutputTokens` 写明输出上限。
- 限流、过载、超时和断线会重试，默认 3 次，用 `with_retry` 调整。一旦已经收到部分回答就不再重发。
- 服务没有给出工具调用 ID 时自动补上。
- Anthropic 模型默认标记 5 分钟的提示词缓存，用 `with_prompt_cache` 调整。

## 思考

各家供应商控制思考的方式不同，有的给档位，有的给 token 预算，有的只能开关或不能关。每个模型支持哪些，由 llm-client 的目录给出。

```rust
use ddk_model::LlmClientModel;
use ddk_model::client::reasoning::ReasoningSelection;

fn main() -> ddk_core::Result<()> {
    let model = LlmClientModel::openai_compatible("http://127.0.0.1:11434/v1", "qwen3:4b")?
        .with_reasoning(ReasoningSelection::Disabled)?;
    Ok(())
}
```

- `with_reasoning` 设定模型平时怎样思考，模型不支持时立即报错。不设定则由供应商决定。
- 单次请求可以用 `GenerateContentConfig::effort` 指定档位，优先于上面的设定。模型没有这个档位时忽略它，不会换成相近的档位。
- 本机模型这类没有任何说明的，按所用协议的标准写法发送，是否生效取决于服务。
- 思考内容和签名原样送回给写下它们的模型。较新的 Claude 模型会把思考绑定到它之前的全部内容，所以同一会话里应保持指令和工具不变。改动后的第一次调用会被拒绝，此时 `LlmClientModel` 去掉以前的思考再发一次，并记录一条警告日志。
- OpenAI 和 xAI 的推理模型以 `store: false` 调用，加密的推理内容保存在自己的会话里，不依赖供应商的留存期限。

## 测试用模型

`ScriptedLlm` 和 `MockLlm` 按脚本回答，供测试使用，改编自 [ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-model)，沿用 [Apache-2.0](LICENSE) 许可。关闭默认的 `llm-client` feature 时只保留它们。

## 测试

```sh
cargo test
```

[tests/live.rs](tests/live.rs) 用真实模型检查三种协议：Chat Completions、Anthropic Messages 和 OpenAI Responses。每种都会让模型思考、调用工具、按给定格式回答，并读取图片和 PDF。默认跳过，需要一个同时支持这些协议的服务：

```sh
LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit \
  cargo test --test live -- --ignored --test-threads=1
```
