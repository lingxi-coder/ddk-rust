# DDK Compaction

`ddk-compaction` 把 LingXi 的对话压缩原样带给 DDK 的 agent：对话快要超出模型能读入的长度时，由 agent 自己的模型写一份摘要，agent 从摘要继续。摘要的提示词、保留哪些内容、何时放弃，都由复制来的引擎决定，见[引擎的来源](#引擎的来源)。

[ddk-runner](../ddk-runner) 默认使用它，不需要设置。没有 runner 的 agent 自己放进 `RunConfig::history_compactor`：

```rust
use std::sync::Arc;
use ddk_compaction::Compactor;
use ddk_core::{IntraCompactionConfig, RunConfig};

let compactor = Compactor::new(IntraCompactionConfig::default());
let config = RunConfig { history_compactor: Some(Arc::new(compactor)), ..Default::default() };
```

## 什么时候压缩

- **每次请求模型之前。** 对话的长度以服务商上一次报告的 token 数为准，之后新增的内容按 LingXi 的方法估算。上限比模型能读入的少 13,000 token，能读入的不足 130,000 时少十分之一。例如能读入 1,000,000 时在 987,000 压缩，能读入 73,713 时在 66,342 压缩。Anthropic 自己提供的 Claude 模型按 Claude Code 的规则更早压缩，例如长度为 1,000,000 的 Opus 5.5 在 367,000。LingXi 的这张表只写到 5.5，表里没有的 Opus 5.6 和 Sonnet 5.6 在 967,000。模型的长度来自 `Llm::context_limits`，什么都不知道时上限是 100,000。
- **服务商因为过长拒绝请求之后。** 压缩后再发，还是太长就再压缩，最多三次。
- **有人要求时。** `Runner::compact` 或 [lingxi-graph](../lingxi-graph) 的 `Session::compact` 立刻写摘要，可以说明要保留什么，关闭自动压缩之后也能用。

`IntraCompactionConfig::at_tokens(n)` 让压缩更早发生，`disabled()` 关闭自动压缩，`in_background(0.7)` 在上限的 70% 就开始写摘要，同时 agent 继续工作。

## 压缩之后还有什么

| 情况 | 原样保留 |
|---|---|
| 自动压缩，上限由模型的长度决定 | 没有。摘要代替整段对话，包括还没有回答的消息 |
| 自动压缩，不知道模型的长度，或者上限另有规定（较新的 Claude 模型、`LINGXI_AUTO_COMPACT_WINDOW`） | 模型的最后一次回答和它的工具结果，连同思考 |
| 请求被拒绝，或有人要求 | 同上。服务商说明只超出一部分时，会多留几轮 |
| 对话比模型一次能读入的还长 | 同上。有一轮单独也放不进时，只留下还没有回答的消息 |

等待人决定的调用和它后面的内容始终保留。摘要后面还会补上 agent 接下来需要的东西：

- 最近改动过的、agent 读过的文件，最多 5 个，每个最多 5,000 token。由 [ddk-builtin-tools](../ddk-builtin-tools) 提供，更长的文件只提醒读过。
- 已加载技能的说明，每个最多 5,000 token，合计最多 25,000。由 [ddk-skill](../ddk-skill) 提供。
- 钩子要说的话。钩子还可以给摘要增加要求，或者阻止压缩，见 `InvocationHooks` 和 [ddk-plugin](../ddk-plugin)。

其他工具集实现 `Toolset::after_compaction` 就能补上自己的内容。

摘要作为一个事件存进会话，以后的运行从它开始。原来的消息仍在会话里。

## 失败时

- 自动压缩失败不影响 agent，对话照原样继续。连续失败三次后不再尝试。
- 压缩之后不到三轮又满了，这样连续三次，就以 `Autocompact is thrashing` 结束，因为有一项内容本身太大。
- 请求被拒绝而摘要也写不出来时，返回服务商的错误，后面附上写不出来的原因。
- 有人要求却没有摘要时，返回原因，例如 `Not enough messages to compact.`。

失败次数记在内存里，进程重启或会话停用一小时后重新计算。

## 环境变量

沿用 LingXi 的名称。常用的有：

| 变量 | 作用 |
|---|---|
| `DISABLE_AUTO_COMPACT`、`DISABLE_COMPACT` | 设为 `1` 关闭自动压缩 |
| `LINGXI_AUTO_COMPACT_WINDOW` | 最多使用模型的这么多 token，100,000 到 1,000,000 |
| `LINGXI_AUTOCOMPACT_PCT_OVERRIDE` | 到达模型长度的百分之几时压缩，只能更早 |
| `LINGXI_DISABLE_1M_CONTEXT` | 设为 `1` 时，Anthropic 的 Claude 模型不使用 1,000,000 的长度 |

## 与 LingXi 的差别

- 对话比模型一次能读入的还长时，从最早的部分开始分几次总结，不丢内容；有一轮单独也放不进时，让模型分段读完再总结。换成小得多的模型继续，或者一个工具结果太大，就会这样。LingXi 改用对话里出现过的更大的模型写摘要，没有这样的模型时去掉最早的几轮并在摘要里说明，还是放不进就放弃。
- 不知道模型的长度时在 100,000 token 压缩。LingXi 等服务商拒绝。
- LingXi 默认关闭的部分没有接上：空闲时自动压缩（宿主可以自己调用 `Runner::compact`）、按时间清理旧的工具结果、会话记忆、`LINGXI_CONTEXT_COLLAPSE` 和 `LINGXI_CONTEXT_HINT`。
- 依赖 LingXi 界面和会话的部分也没有接上：剩余长度的提示、超出硬上限时不让发送、`/rewind` 里只总结一部分对话，以及摘要后补上目标、计划文件和对话记录文件的位置。

## 引擎的来源

`crates` 复制自 LingXi `harness-runtime` 的 `ce82fc4ed853434ff36a5aa5941eca9894b2d061`。`crates/SOURCES` 列出每个文件和它的校验值：

- `=`：与来源逐字节相同，共 51 个。压缩本身（`crates/compaction`）的 37 个源文件和测试全部在其中。
- `-`：有改动，共 37 个，第一行写着改了什么。都是清单和公用文件，只留下压缩用到的部分，有几个类型因此更简单。
- `+`：为 DDK 写的，共 2 个，代替整个模块里压缩只用到一小部分的文件。

测试 `sources` 检查文件与清单是否一致。来源有修复时，`=` 的文件直接覆盖，`-` 的文件用 `diff` 对比后同步：

```sh
diff -r <harness-runtime>/crates crates
```

`src` 把引擎接到 DDK 上。其中的步骤和顺序来自 LingXi 的编排器，它与 LingXi 的会话、界面和设置连在一起，所以没有复制，而是对照着写成：`compactor.rs` 对应 `orchestrator/src/conversation/compaction.rs` 和 `turn_loop/api_recovery.rs`，`budget.rs` 对应 `provider_adapter.rs`。

## 测试

```sh
cargo test                  # 接到 DDK 上的部分
cargo test --workspace      # 连同引擎
```

agent 压缩对话的完整过程在 [ddk-agent](../ddk-agent) 的 `tests/lingxi_compaction_tests.rs` 和 `tests/auto_compaction_tests.rs` 里。
