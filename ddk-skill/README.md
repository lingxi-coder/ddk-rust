# DDK Skill

`ddk-skill` 读取 `SKILL.md` 技能，并交给 agent 使用。

改编自 [Zavora Technologies Ltd 的 ADK-Rust 77ec8a22](https://github.com/zavora-ai/adk-rust/tree/77ec8a22821de38e989e16f2337ce9a817421200/adk-skill)，沿用 Apache-2.0 许可。改动过的文件在第一行注明。

`load_skill_index(目录)` 在 `.skills` 和 `.claude/skills` 里查找技能，每个技能是一个目录，内有带 `name` 和 `description` 的 `SKILL.md`。

有两种用法：

- **按需加载**（feature `progressive-disclosure`）：`SkillToolset` 给 agent 三个工具，`list_skills` 查看列表，`load_skill` 读取说明，`load_skill_resource` 读取技能目录下 `references/`、`assets/`、`scripts/` 里的文件。[lingxi-graph](../lingxi-graph) 的 `skills(目录)` 用的就是它。
- **自动注入**：`SkillInjector` 按用户消息挑选技能，把说明写进提示词。

技能只提供说明，不会执行 `scripts/` 里的文件。

按需加载的说明是对话的一部分，会随较早的内容一起换成摘要。这时 `SkillToolset` 把已加载技能的说明补在摘要后面，每个最多 5,000 token，合计最多 25,000，见 [ddk-compaction](../ddk-compaction)。

## 与上游的差异

- 技能名写错、缺少参数，或没有先加载就读取资源时，模型能看到具体原因并改正。上游只给它一个错误码。
- 没有搬过来的部分：Vertex AI 技能仓库。

## 测试

```sh
cargo test --all-features
```
