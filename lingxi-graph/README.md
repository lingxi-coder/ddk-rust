# LingXi Graph

`lingxi-graph` 让一个 orchestrator agent 与人对话，并把 [Data Graph](../data-graph) 的图当作工具来编排工作。图的每一步可以是普通 Rust 节点，也可以是 agent。任何一步需要人确认时，整张图停下来等待，进程重启后仍能从原处继续。

它与 LingXi 是两套独立的系统，不引用 `harness-runtime`。模型调用基于 [llm-client](../ddk-model)，agent 循环改编自 ADK-Rust（见 [ddk-agent](../ddk-agent)）。

## 在终端试用

```sh
# 本机的 OpenAI 兼容服务，例如 Ollama，最后是启动它时设定的上下文长度
cargo run --example chat -- http://127.0.0.1:11434/v1 qwen3:4b 32768
# llm-client 内置的供应商，密钥放在环境变量里
DEEPSEEK_API_KEY=... cargo run --example chat -- deepseek deepseek-flash
# 换成 LingXi 的文件、命令和网页工具
cargo run --features builtin-tools --example chat -- http://127.0.0.1:11434/v1 qwen3:4b 32768
```

[chat.rs](examples/chat.rs) 带一张写诗的图、沙箱里的 shell 和当前目录的技能，执行 shell 命令前会询问 y/N。对话保存在当前目录的 `chat.db`，再次运行会接着聊。agent 工作时可以继续输入，它在下一步之前就会读到。`/now …` 打断正在做的事，`/later …` 留到做完之后。`/compact` 立刻把较长的对话换成摘要，后面可以写明摘要要注意什么。

[terminal.rs](examples/terminal.rs) 只有一张图，没有 orchestrator：终端和 agent 各是一个节点，通过 `messages` channel 对话。

```sh
cargo run --example terminal -- http://127.0.0.1:11434/v1 qwen3:4b
```

## 组成

| 部分 | 作用 |
| --- | --- |
| `Orchestrator` | 持有一个 agent，以及对它和图内所有 agent 都生效的规则 |
| `Session` | 一个会话，由用户和 ID 区分，有自己的历史 |
| `Turn`、`Outcome` | 一轮对话的事件流，以及它的结果：回复、等待人处理的事项、是否被停止 |
| `Store` | 需要保存的内容：会话、待确认事项、工具调用记录、图的检查点 |
| `GraphTool` | 把一张图变成 agent 的工具 |
| `AgentNode` | 把一个 agent 变成图的一步 |
| `UserNode` | 把人变成图的一步：取走接下来说的话，没有就停下来等 |

## 用法

```rust,no_run
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{Agent, Llm, RunConfig};
use lingxi_graph::data_graph::{DataGraph, END, START};
use lingxi_graph::{Orchestrator, Store};
use serde_json::json;
use std::sync::Arc;

async fn run(
    model: Arc<dyn Llm>,
    writer: Arc<dyn Agent>,
    editor: Arc<dyn Agent>,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open("conversations.db").await?;

    let article = DataGraph::builder("write_article")
        .description("Writes an article about a topic.")
        .channels(&["topic", "draft", "article"])
        .node(AgentNode::new("write", writer, "topic", "draft"))
        .node(AgentNode::new("edit", editor, "draft", "article"))
        .edge(START, "write")
        .edge("write", "edit")
        .edge("edit", END)
        .checkpointer_arc(store.checkpointer())
        .build()?;
    let topic = json!({
        "type": "object",
        "properties": { "topic": { "type": "string" } },
        "required": ["topic"]
    });

    let assistant = LlmAgentBuilder::new("assistant")
        .model(model)
        .instruction("Help the person with their articles.")
        .tool(Arc::new(GraphTool::new(article, topic)?.with_output(["article"])?))
        .build()?;

    let rules = RunConfig::default();
    let orchestrator = Orchestrator::new("articles", Arc::new(assistant), store, rules)?;
    let session = orchestrator.session("ana", "monday").await?;
    let outcome = session.send("写一篇关于茶的文章")?.finish().await?;
    println!("{}", outcome.reply.unwrap_or_default());
    orchestrator.shutdown().await;
    Ok(())
}
```

模型的创建方式见 [ddk-model](../ddk-model)。`Turn` 是事件流，逐条读取可以边生成边显示，`finish()` 只等结果。

## 工具、MCP、技能和沙箱

这些属于某一个 agent，在构建它时加入。orchestrator 和图内的 agent 用法相同。

```rust,no_run
use lingxi_graph::agent::LlmAgentBuilder;
use lingxi_graph::sandbox::{Sandbox, ShellTool};
use lingxi_graph::tool::{FunctionTool, McpServerManager};
use serde_json::json;
use std::sync::Arc;

async fn equip(agent: LlmAgentBuilder) -> Result<LlmAgentBuilder, Box<dyn std::error::Error>> {
    let clock = FunctionTool::new("clock", "Tells the time.", |_ctx, _args| async {
        Ok(json!("noon"))
    });

    // `mcpServers` 格式的配置：本地命令或 HTTP 地址，可以写 ${环境变量}
    let servers = Arc::new(McpServerManager::from_json_file(".mcp.json")?);
    for (name, started) in servers.start_all().await {
        if let Err(error) = started {
            eprintln!("{name}: {error}");
        }
    }

    // 只能写这个目录，读不到常见的凭据文件，也不能联网
    let sandbox = Sandbox::start(Sandbox::workspace_policy("/work/project")).await?;
    let shell = ShellTool::new(Arc::new(sandbox), "/work/project");

    Ok(agent
        .tool(Arc::new(clock))
        .toolset(servers)
        .tool(Arc::new(shell))
        // `.skills` 和 `.claude/skills` 里的 SKILL.md，由 agent 按需加载
        .toolset(lingxi_graph::skills("/work/project")?))
}
```

MCP 服务器由宿主启动，也由宿主用 `McpServerManager::shutdown()` 关闭。技能里的 `allowed-tools` 不会给 agent 增加工具。沙箱支持 macOS 和 Linux，无法执行策略时拒绝启动，细节见 [ddk-sandbox](../ddk-sandbox)。

### LingXi 的基础工具

打开功能 `builtin-tools` 后，agent 可以使用 LingXi 的文件、命令、网页和任务工具，例如 `Read`、`Edit`、`Grep`、`Bash` 和 `WebFetch`：

```rust,ignore
use lingxi_graph::builtin_tools::BuiltinTools;

let tools = BuiltinTools::builder("/work/project").allow("Bash(cargo test *)").build()?;
let coder = LlmAgentBuilder::new("coder").model(model).toolset(Arc::new(tools.clone()));
```

- orchestrator 和图内 agent 可以共用一套，各自有自己的工作目录和已读文件记录。
- 规则没有允许的改动会先问人，与下文[等待人处理](#等待人处理)的方式相同。
- 命令可以在后台运行。会话空闲时，`tools.next_news(session.identity())` 等到有命令结束，返回要告诉 agent 的话，用 `Session::send` 发给它。
- 删除会话之前，用 `tools.close_session(session.identity())` 停掉它的后台命令。

权限规则、沙箱和其他设置见 [ddk-builtin-tools](../ddk-builtin-tools)。

## 钩子和审批

规则写在 `RunConfig` 里，对 orchestrator 和图内所有 agent 都生效。钩子是实现 `InvocationHooks` 的 Rust 代码，可以在 agent、模型和工具调用的前后运行，也可以改写或跳过一次调用。LingXi 的 `settings.json` 命令钩子不会被读取。

```rust,no_run
use lingxi_graph::core::{
    CallbackContext, Content, DeclarativePolicy, InvocationHooks, Result, RunConfig, async_trait,
};
use std::sync::Arc;

#[derive(Debug)]
struct Log;

#[async_trait]
impl InvocationHooks for Log {
    async fn after_tool(&self, ctx: Arc<dyn CallbackContext>) -> Result<Option<Content>> {
        println!("{} 调用了 {}", ctx.agent_name(), ctx.tool_name().unwrap_or_default());
        Ok(None)
    }
}

fn rules() -> RunConfig {
    // 按顺序匹配，没有匹配到的工具一律拒绝
    let policy = DeclarativePolicy::builder()
        .require_approval("shell", "runs a command")
        .allow("*")
        .build();
    RunConfig::builder().invocation_hook(Arc::new(Log)).tool_policy(Arc::new(policy)).build()
}
```

## 等待人处理

需要确认的工具调用，以及图用 `NodeOutput::interrupt` 提出的问题，都会列在 `Outcome::waiting` 里。这一轮随即结束，会话可以继续聊，等待的事项一直保留。

```rust,no_run
use lingxi_graph::core::ToolApproval;
use lingxi_graph::{Session, answer};

async fn decide(session: &Session) -> lingxi_graph::core::Result<()> {
    let mut decisions = Vec::new();
    for call in session.waiting().await? {
        let decision = match call.request.args.get("question") {
            Some(question) => {
                println!("{question}");
                answer("yes")
            }
            // 也可以 `deny()`，或用 `with_edited_args(..)` 改掉参数再执行
            None => ToolApproval::approve(),
        };
        decisions.push((call.fingerprint, decision));
    }
    session.decide(decisions).await?.finish().await?;
    Ok(())
}
```

图必须用 `store.checkpointer()` 构建才能等待。继续执行时，图从停下的那一步接着走，已经执行过的工具调用不会重做。

## 执行中的消息

一轮还没结束时，人可以接着说。`send` 的消息总是单独一轮，排在后面。`send_with` 把消息交给正在进行的工作，优先级决定什么时候读：

| `MessagePriority` | 什么时候读 |
| --- | --- |
| `Now` | 立刻。图里接收消息的 agent 被打断，带着这条消息继续。没有这样的 agent 时，这一轮停止，消息开始下一轮 |
| `Next` | 正在工作的 agent 下一次请求模型之前。如果它正在回答，答完接着处理 |
| `Later` | 这一轮结束之后，作为下一轮。图先走到 `UserNode` 时由它读 |

```rust,no_run
use lingxi_graph::MessagePriority::{Next, Now};
use lingxi_graph::Session;
use lingxi_graph::core::Content;

async fn talk(session: &Session) -> lingxi_graph::core::Result<()> {
    let say = |text: &str| Content::new("user").with_text(text);
    let report = session.send("写一份季度报告")?;
    // 正在写的 agent 继续写，并按这条消息调整
    let hint = session.send_with(say("用英文写"), Next)?;
    assert!(hint.finish().await?.joined);
    // 报告到此为止，先回答这个问题
    let answer = session.send_with(say("停，第一页写了什么？"), Now)?;
    assert!(report.finish().await?.stopped);
    println!("{}", answer.finish().await?.reply.unwrap_or_default());
    Ok(())
}
```

一轮只有一个消息队列，agent 没有各自的收件箱。图里由节点从队列取出消息并写进 channel，之后的节点像读其他状态一样读到它：

- `AgentNode::chat` 和设置了 `with_messages` 的 `AgentNode` 在 agent 工作时取消息。其他 `AgentNode` 里的 agent 不取，消息留给 orchestrator。
- `UserNode` 是人在图里的位置，例如终端或界面。图走到它时取走最紧急的消息，没有消息就提问，和其他问题一样列在 `Outcome::waiting` 里。

没有被读到的消息在这一轮之后自动开始下一轮，同样紧急的几条合成一轮。消息并入别的轮次时，它的 `Outcome::joined` 为真，回复在那一轮里。

## 行为约定

- 同一会话的轮次依次执行，紧急的在前：`Now` 的消息、`decide` 的决定、`Next` 的消息，最后是 `Later` 的消息和 `send`。每一级最多排 8 个，超出时返回 `session.busy`。不同会话并行执行。
- `Session::stop()` 或丢弃 `Turn` 会停止这一轮，已经说出的部分留在历史里。消息还没有被读到时，丢弃它的 `Turn` 会收回这条消息。读取事件的快慢不影响执行。
- 会话快要超出模型的上下文长度时，由 agent 自己的模型写一份摘要，agent 从摘要继续，原来的消息仍在会话里。做法与 LingXi 相同，见 [ddk-compaction](../ddk-compaction)。`Session::compact` 立刻写摘要，相当于 LingXi 的 `/compact`。
- 图里用 `AgentNode::chat` 进行的对话也会这样处理，摘要保存在 channel 里。本机模型的长度用 `LlmClientModel::with_context_window` 说明，原因见 [ddk-model](../ddk-model)。
- `Orchestrator::delete` 删除一个会话和属于它的一切：历史、等待处理的事项、已经做出但还没用上的决定、工具调用记录和图的检查点。正在执行的一轮先停止。之后用同一个名字打开的是新会话。
- `Store::sessions()` 用来列出、归档或导出会话，请求类型在 `lingxi_graph::sessions` 里。
- 进程中途退出后重新打开会话，没有结果的工具调用不会自动重做，agent 会得知结果未知。已经批准但被打断的调用重新等待确认。还没有被读到的消息只在内存里，不会恢复。
- 改动 agent 的指令或工具后，原有会话可以继续，但较新的 Claude 模型会失去此前的思考。细节见 [ddk-model](../ddk-model#思考)。
- 一个数据库文件同一时间只能由一个 `Store` 使用，在其他进程或本进程里再次打开会得到 `store.in_use`。`Orchestrator::shutdown` 之后可以重新打开。
- 图执行完，它的检查点随即删除。等待人处理的图保留检查点，直到处理完。

## 功能开关

默认启用 `sqlite`（`Store::open`）、`mcp`、`skills`、`sandbox`。`builtin-tools` 带来 LingXi 的基础工具，它的代码较多，需要时再打开。

## 测试

```sh
cargo test --all-features
```

[tests/live.rs](tests/live.rs) 用真实模型走完整的对话：重启后续聊、停止后继续、执行中插话和打断、图内 agent 并行、图向人提问，以及 orchestrator 和图内 agent 各自用技能、MCP、函数和沙箱 shell 办完一件事。默认跳过，需要一个 OpenAI 兼容的模型服务：

```sh
LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit \
  cargo test --test live -- --ignored --test-threads=1
```

[tests/capabilities.rs](tests/capabilities.rs) 让 orchestrator 和图内 agent 各自使用 MCP、技能、普通工具和沙箱 shell，并检查钩子与审批对两者一致。[tests/conversation.rs](tests/conversation.rs) 覆盖排队、执行中的消息、停止、删除、重启恢复和等待人处理。[tests/thinking.rs](tests/thinking.rs) 用一个会校验思考签名的模拟模型，检查改动指令、压缩历史和循环执行之后对话仍能继续。[tests/builtin_tools.rs](tests/builtin_tools.rs) 让 orchestrator 和图内 agent 使用 LingXi 的基础工具。
