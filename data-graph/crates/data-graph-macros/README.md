# Data Graph macros

The `#[entrypoint]` and `#[task]` procedural macros support durable Rust workflows. Enable the `functional` feature on `data-graph` to import both macros. An entrypoint named `handle_request` generates `HandleRequestEntrypoint`. Inside it, a task named `load_data` is called through the generated `__task_load_data` function.

This crate was adapted from ADK-Rust's `adk-rust-macros` at `fa30cd6e`. See the [project README](../../README.md#upstream-source) and [Apache-2.0 license](LICENSE).
