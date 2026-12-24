# DDK Builtin Tools

`ddk-builtin-tools` 把 LingXi 的文件、Shell、网页和任务工具原样带给 DDK 的 agent：同样的工具名、说明、参数、权限规则，结果的写法也相同。代码复制自 LingXi，见[引擎的来源](#引擎的来源)。支持 macOS 和 Linux。

```rust,no_run
use std::sync::Arc;
use ddk_agent::LlmAgentBuilder;
use ddk_builtin_tools::{BuiltinTools, PermissionMode};

fn build(model: Arc<dyn ddk_core::Llm>) -> ddk_core::Result<()> {
    let tools = BuiltinTools::builder("/work/project")
        .permission_mode(PermissionMode::AcceptEdits)
        .allow("Bash(cargo test *)")
        .deny("Read(./secrets/**)")
        .build()?;
    let coder = LlmAgentBuilder::new("coder").model(model).toolset(Arc::new(tools)).build()?;
    Ok(())
}
```

`BuiltinTools` 是一个 `Toolset`，几个 agent 可以共用一个。[lingxi-graph](../lingxi-graph) 打开功能 `builtin-tools` 后，它就是 `lingxi_graph::builtin_tools::BuiltinTools`，orchestrator 和图内 agent 的用法相同。

它会在 agent 的指令后面加上 LingXi 的环境说明：工作目录、是不是 Git 仓库、Shell 和系统版本，所以指令里不用再写。对话压缩成摘要之后，它把最近改动过的、agent 读过的文件重新交给 agent，见 [ddk-compaction](../ddk-compaction)。

## 工具

| 类别 | 名称 |
|---|---|
| 文件 | `Read` `Write` `Edit` `NotebookEdit` `Glob` `Grep` |
| 命令 | `Bash` `PowerShell` `Monitor` `REPL` |
| 网页 | `WebFetch` `WebSearch` |
| 任务 | `TaskCreate` `TaskGet` `TaskList` `TaskUpdate` `TaskStop` `TaskOutput` `TodoWrite` |

默认给哪些工具由 LingXi 的规则决定：

- `Monitor`、`REPL` 和 `TodoWrite` 默认不给，`PowerShell` 要装有 `pwsh`，`WebSearch` 要先设置搜索服务。
- `tools([...])` 只给列出的工具，默认不给的也可以点名；`without([...])` 去掉几个。
- `model("...")` 告诉工具使用者是哪个模型。LingXi 对较新的 Claude 模型用更短的说明，也不给任务列表。

`Read` 能读图片、PDF 和 Jupyter 笔记本，按页读 PDF 需要 `pdftoppm`。`Glob` 和 `Grep` 自带搜索引擎，不需要安装 `rg`。

`WebFetch` 默认把网页转成 Markdown 交给 agent。设置 `small_model(...)` 后，由这个模型先读网页并回答问题，agent 只看到回答。

`WebSearch` 用 `web_search(...)` 给的服务。供应商自带搜索的 `LlmClientModel` 可以直接用，别的服务实现 `WebSearch` 这个 trait。

## 权限

读取目录内的文件和只读命令直接执行。其余调用先看规则，再看模式：

| 模式 | 没有规则时 |
|---|---|
| `Default` | 问人 |
| `AcceptEdits` | 目录内的文件可以改，但 `.git`、`.vscode`、`.bashrc` 这类受保护的文件和其余调用一样问人 |
| `DontAsk` | 拒绝 |
| `BypassPermissions` | 直接执行，只适合容器这类坏了也无妨的环境 |

规则的写法与 LingXi 的设置相同，例如 `Bash(npm run test *)`、`Edit(src/**)`、`WebFetch(domain:docs.rs)`。`deny` 优先于其他规则和模式。`add_dir(...)` 再加一个目录，里面的文件按目录内处理。

`Read(...)` 和 `Edit(...)` 的 `deny` 规则也管 Shell 命令里写明的文件，`cd` 之后同样有效。命令没有写明的文件不在此列：`grep -r key .` 仍会读到 `secrets` 里的内容。要连它们一起挡住，请打开[沙箱](#沙箱)，由操作系统拒绝读取。

问人用 DDK 的工具确认：调用先挂起，带着决定再次运行后继续。人改过的参数会生效，拒绝时写的理由会告诉模型。

## 沙箱

默认不用沙箱，命令以宿主的身份运行，也能看到宿主进程的环境变量，包括 API key。环境变量 `LINGXI_SUBPROCESS_ENV_SCRUB=1` 会去掉其中一部分常见的密钥。

```rust,ignore
.sandbox(json!({"enabled": true, "network": {"allowedDomains": ["crates.io"]}}))
```

`sandbox(...)` 接受 LingXi 设置里 `sandbox` 那一段。沙箱里的命令仍然要确认；加上 `"autoAllowBashIfSandboxed": true` 后不再确认。主机不能使用沙箱时只记一条警告，加上 `"failIfUnavailable": true` 则 `build()` 报错。Linux 需要 `bubblewrap`、`socat` 和 `ripgrep`。

## 后台命令

`Bash` 和 `PowerShell` 可以把命令放到后台。命令超过时限，或者这一轮被停止时，还在运行的命令也会转到后台。以 `sleep` 或 `Start-Sleep` 开头的命令例外，它超过时限后停止。

命令结束后，agent 在下一次模型调用之前得到通知。被别的 agent 调用的 agent 可能已经结束，这时通知交给调用它的 agent，前提是它也有这些工具。

没有运行时，由应用等待：

```rust,ignore
let news = tools.next_news(&session).await; // 有命令结束时返回
runner.run(user, session_id, Content::new("user").with_text(news.join("\n"))).await?;
```

后台命令会一直运行到自己结束。删除会话时调用 `close_session`，应用退出前调用 `close` 或 `Runner::close`，它们会停掉还在运行的命令。

## 每个 agent 自己的状态

每个 agent 在每段对话里有自己的 Shell 目录和已读文件记录：

- `cd` 之后，这个 agent 后面的命令都在新目录里运行，不论用 `Bash` 还是 `PowerShell`。其他 agent 不受影响。
- 被其他 agent 调用的 agent，每次调用都从头开始。
- 图里的对话节点跨步骤保留，提示词节点每次从头开始。
- 改文件之前要先读过它，文件在读过之后变了就要重新读。
- 等待确认的调用在批准后回到原来的目录执行，进程重启后也一样。只读了一部分的文件，重启后要重新读。

同一会话的 agent 共用后台命令和任务列表。自己运行图的宿主用 `GraphCaller::with_session` 说明会话；没有调用方时，用图的线程名。

## 文件放在哪里

- 过长的结果和任务列表：`~/.ddk`，可以用 `DDK_CONFIG_DIR` 改。
- 后台命令的输出和 Shell 的临时文件：`/tmp/claude-<uid>`，`/tmp` 可以用 `LINGXI_TMPDIR` 改。工具的说明里写着这个目录，所以没有改名。

其他环境变量沿用 LingXi 的名称，例如 `LINGXI_ENABLE_TASKS`、`LINGXI_DISABLE_BACKGROUND_TASKS`。LingXi 的设置文件不会被读取。

## 与 LingXi 的差别

- `WebFetch` 默认不询问 Anthropic 某个网站能不能访问。那项服务会得知每个网站的域名，连不上它时什么网页都打不开。`check_domains()` 恢复 LingXi 的做法。
- 沙箱设置里有拼错的名称时报错。LingXi 会忽略它，命令就不受限制了。
- 没有带过来的提醒：读过的文件被别人改了，任务列表很久没有更新。
- 没有带过来的工具：计划、子 agent、技能、MCP、定时任务、LSP、worktree、多媒体和电脑操作。DDK 有自己的子 agent、技能和 MCP。

## 引擎的来源

`crates`、`third_party`、`docs` 和 `scripts` 复制自 LingXi `harness-runtime` 的 `e6c44cf7548cf6489a2dd1bf77891d24e67c86fb`。`crates/SOURCES` 列出每个文件和它的校验值：

- `=`：与来源逐字节相同，共 458 个。四个工具 crate（`tools/file`、`tools/shell`、`tools/web`、`tools/task`）全部在其中，只有测试 `web_fetch_test.rs` 换了目录名。
- `-`：有改动，共 151 个，第一行写着改了什么。绝大多数是模块清单和公用文件，去掉了这些工具用不到的部分，留下的代码不变。其余是把产品目录 `.lingxi` 换成 `.ddk`，以及一处 TLS 设置：写明使用哪个加密库，否则宿主带来第二个时程序会崩溃。

`Grep` 用 `third_party/icu_collator` 给结果排序，这个库 LingXi 改过。它的 ICU 测试数据没有带过来，一共 47 万行，只有库自己的 3 个测试读取它们，这 3 个测试也去掉了。带着数据运行时，它们全部通过。

测试 `sources` 检查文件与清单是否一致。来源有修复时，`=` 的文件直接覆盖，`-` 的文件用 `diff` 对比后同步：

```sh
diff -r <harness-runtime>/crates crates
```

沙箱用的是 [ddk-sandbox](../ddk-sandbox) 里的同一份引擎。

## 测试

```sh
cargo test                                        # 适配层
cargo test --workspace --all-features             # 连同复制来的引擎
```

用真实模型测试：

```sh
export LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit
cargo test --test live -- --ignored
```
