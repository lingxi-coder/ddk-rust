# DDK Sandbox

`ddk-sandbox` 在操作系统沙箱里执行 agent 的 shell 命令。macOS 使用 Seatbelt，Linux 使用 `bubblewrap` 和 seccomp。主机无法执行策略时 `Sandbox::start` 直接报错，命令不会在沙箱外运行。Windows 暂不支持。

```rust,no_run
use ddk_sandbox::{Sandbox, SandboxError, ShellCommand};

async fn test() -> Result<(), SandboxError> {
    let mut policy = Sandbox::workspace_policy("/work/project");
    policy.network.allowed_domains.push("crates.io".into());
    let sandbox = Sandbox::start(policy).await?;
    let output = sandbox.run(ShellCommand::new("cargo test", "/work/project")).await?;
    println!("{:?}: {}", output.exit_code, output.stdout);
    Ok(())
}
```

`Sandbox::workspace_policy(目录)` 只允许写这个目录和临时目录，读不到常见的凭据文件，也没有网络。命令只能看到少数几个宿主环境变量，API key 之类不会传进去。命令默认最多运行 2 分钟，结束时它留在后台的进程一并终止。

`ShellTool` 把它包装成 agent 的工具，名称是 `shell`。命令失败时，模型会看到退出码和错误输出。要让人先确认命令，在运行规则里对 `shell` 设置 `require_approval`。

Linux 需要安装 `bubblewrap`、`socat` 和 `ripgrep`。

## 引擎的来源

`crates/sandbox-runtime` 和 `crates/apply-seccomp` 复制自 LingXi `harness-runtime` 的 `3b85e29dc3b8da32281a880ce80cc6a2de47f14e`。除清单外，只有产品名称不同，集中在 `sandbox-runtime/src/product.rs`。来源有修复时，对比两边目录即可同步：

```sh
diff -r <harness-runtime>/crates/sandbox-runtime crates/sandbox-runtime
```

## 测试

```sh
cargo test --workspace --all-features
```

没有安装 `rg` 的机器上，引擎有 4 个 Linux 参数测试会失败（`linux::tests::wrap_*`）。
