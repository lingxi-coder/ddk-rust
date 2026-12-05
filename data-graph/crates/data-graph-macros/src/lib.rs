// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Functional workflow macros.
use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{FnArg, ItemFn, parse_macro_input};
// ─── Functional API Macros ─────────────────────────────────────────────────────

/// Attribute macro that generates a workflow struct from an async function.
///
/// The annotated function becomes the workflow body. The macro generates:
/// - A PascalCase struct (e.g., `my_workflow` → `MyWorkflowEntrypoint`)
/// - A `new()` constructor accepting `Arc<dyn Checkpointer>`
/// - An `invoke()` method that creates/restores `TaskContext`, validates state,
///   creates checkpoints, calls the function, and persists the final checkpoint
///
/// # Requirements
///
/// - The function **must** be `async`
/// - The function **must** accept `&mut TaskContext` as its sole parameter
/// - The function **must** return `Result<Value>` (or equivalent)
///
/// # Example
///
/// ```rust,ignore
/// use data_graph::functional::TaskContext;
/// use data_graph::error::Result;
/// use serde_json::Value;
///
/// #[entrypoint]
/// async fn my_workflow(ctx: &mut TaskContext) -> Result<Value> {
///     let data = step_a(ctx, "input").await?;
///     let result = step_b(ctx, data).await?;
///     Ok(result)
/// }
///
/// // Generates: pub struct MyWorkflowEntrypoint { ... }
/// // with MyWorkflowEntrypoint::new(checkpointer) and invoke(initial_state, config)
/// ```
#[proc_macro_attribute]
pub fn entrypoint(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input_fn = parse_macro_input!(item as ItemFn);

    // Validate: must be async
    if input_fn.sig.asyncness.is_none() {
        return syn::Error::new_spanned(
            input_fn.sig.fn_token,
            "#[entrypoint] functions must be async",
        )
        .to_compile_error()
        .into();
    }

    // Validate: must accept &mut TaskContext
    let has_task_context = input_fn.sig.inputs.iter().any(|arg| {
        if let FnArg::Typed(pat_type) = arg {
            let full_str = quote!(#pat_type).to_string();
            full_str.contains("TaskContext")
        } else {
            false
        }
    });

    if !has_task_context {
        return syn::Error::new_spanned(
            &input_fn.sig,
            "#[entrypoint] functions must accept `&mut TaskContext` as a parameter",
        )
        .to_compile_error()
        .into();
    }

    let fn_name = &input_fn.sig.ident;
    let fn_vis = &input_fn.vis;
    let fn_name_str = fn_name.to_string();

    // Generate PascalCase struct name: my_workflow → MyWorkflowEntrypoint
    let struct_name = format_ident!(
        "{}Entrypoint",
        fn_name_str
            .split('_')
            .map(|seg| {
                let mut chars = seg.chars();
                match chars.next() {
                    None => String::new(),
                    Some(c) => c.to_uppercase().to_string() + chars.as_str(),
                }
            })
            .collect::<String>()
    );

    let output = quote! {
        // Preserve the original function for direct testing
        #input_fn

        /// Auto-generated workflow struct for [`#fn_name`].
        ///
        /// Created by the `#[entrypoint]` macro. Provides `new()` and `invoke()`
        /// methods for executing the workflow with automatic checkpointing.
        #fn_vis struct #struct_name {
            checkpointer: std::sync::Arc<dyn ::data_graph::checkpoint::Checkpointer>,
        }

        impl #struct_name {
            /// Create a new workflow with the given checkpointer.
            pub fn new(checkpointer: std::sync::Arc<dyn ::data_graph::checkpoint::Checkpointer>) -> Self {
                Self { checkpointer }
            }

            /// Invoke the workflow with an initial state and execution configuration.
            ///
            /// This method:
            /// 1. Restores state and the execution log from the checkpoint
            ///    `execution_config.resume_from` names, or starts from
            ///    `initial_state` when it is unset
            /// 2. Hands `execution_config.resume_values` to the `TaskContext`,
            ///    so an interrupt whose key is present returns its value
            /// 3. Validates state against the configured schema
            /// 4. Creates a checkpoint before execution, carrying the execution log
            /// 5. Calls the annotated workflow function
            /// 6. Persists the final checkpoint
            /// 7. Returns the final workflow state
            ///
            /// Every checkpoint the run writes carries the execution log, so a
            /// run resumed from any of them replays the tasks that completed
            /// before it, however many times the workflow is resumed.
            ///
            /// # Errors
            ///
            /// Returns `GraphError::CheckpointError` when `resume_from` names a
            /// checkpoint this thread does not have, `GraphError::Cancelled` when
            /// `execution_config.cancellation_token` is cancelled, and the
            /// workflow's own error when it fails or suspends at an interrupt.
            pub async fn invoke(
                &self,
                initial_state: ::data_graph::state::State,
                execution_config: ::data_graph::node::ExecutionConfig,
            ) -> ::data_graph::error::Result<::data_graph::state::State> {
                use ::data_graph::functional::ExecutionLog;
                use ::data_graph::state::Checkpoint;
                use ::data_graph::stream::StreamEvent;

                let thread_id = execution_config.thread_id.clone();

                let (state, execution_log) = ::data_graph::functional::__private::load_resume_point(
                    self.checkpointer.as_ref(),
                    &execution_config,
                )
                .await?
                .unwrap_or_else(|| (initial_state, ExecutionLog::new()));

                // Create broadcast channel for stream events
                let (event_tx, _) = ::data_graph::functional::__private::tokio::sync::broadcast::channel::<StreamEvent>(256);
                // The caller's token, so the caller can cancel the run.
                let cancel_token =
                    execution_config.cancellation_token.clone().unwrap_or_default();
                let pre_step = execution_log.current_step();
                let pre_log = ::data_graph::functional::__private::serde_json::to_value(&execution_log)?;
                let execution_log = std::sync::Arc::new(::data_graph::functional::__private::tokio::sync::RwLock::new(execution_log));

                // Create TaskContext
                let mut ctx = ::data_graph::functional::TaskContext::new(
                    thread_id.clone(),
                    state,
                    self.checkpointer.clone(),
                    event_tx.clone(),
                    execution_log.clone(),
                    cancel_token.clone(),
                    None,
                )
                .with_resume_values(execution_config.resume_values)
                .with_resumed_from(execution_config.resume_from.clone());

                // Validate initial state against schema (if configured)
                ctx.validate_state().map_err(|e| ::data_graph::error::GraphError::Other(e.to_string()))?;

                // The pre-execution checkpoint becomes the thread's latest. Without
                // the log, a crash before the next task completes would resume
                // with an empty log and run every completed task again.
                let pre_checkpoint = Checkpoint::new(
                    &thread_id,
                    ctx.state().clone(),
                    pre_step,
                    vec![],
                )
                .with_metadata("phase", ::data_graph::functional::__private::serde_json::Value::String("pre_execution".to_string()))
                .with_metadata("execution_log", pre_log);
                ctx.save_checkpoint(pre_checkpoint).await?;

                // Emit workflow start event
                let _ = event_tx.send(StreamEvent::node_start(#fn_name_str, 0));

                // Call the workflow function. A cancellation abandons it where it
                // is: the task running then is not recorded, so it runs again when
                // the thread resumes from its latest checkpoint.
                let start = std::time::Instant::now();
                let result = ::data_graph::functional::__private::until_cancelled(
                    &cancel_token,
                    #fn_name(&mut ctx),
                )
                .await;

                let duration = start.elapsed().as_millis() as u64;

                match result {
                    Ok(_value) => {
                        // Persist final checkpoint
                        let step = execution_log.read().await.current_step();
                        let final_checkpoint = Checkpoint::new(
                            &thread_id,
                            ctx.state().clone(),
                            step,
                            vec![],
                        )
                        .with_metadata("phase", ::data_graph::functional::__private::serde_json::Value::String("completed".to_string()))
                        .with_metadata(
                            "execution_log",
                            ::data_graph::functional::__private::serde_json::to_value(&*execution_log.read().await)
                                .unwrap_or(::data_graph::functional::__private::serde_json::Value::Null),
                        );
                        ctx.save_checkpoint(final_checkpoint).await?;

                        // Emit workflow end event
                        let _ = event_tx.send(StreamEvent::node_end(#fn_name_str, step, duration));

                        Ok(ctx.state().clone())
                    }
                    // A cancelled run writes nothing more: the thread's latest
                    // checkpoint is the one the last completed task wrote.
                    Err(::data_graph::error::GraphError::Cancelled) => {
                        let _ = event_tx.send(StreamEvent::error("workflow cancelled", Some(#fn_name_str)));
                        Err(::data_graph::error::GraphError::Cancelled)
                    }
                    Err(e) => {
                        // Persist failure checkpoint
                        let step = execution_log.read().await.current_step();
                        let fail_checkpoint = Checkpoint::new(
                            &thread_id,
                            ctx.state().clone(),
                            step,
                            vec![],
                        )
                        .with_metadata("phase", ::data_graph::functional::__private::serde_json::Value::String("failed".to_string()))
                        .with_metadata("error", ::data_graph::functional::__private::serde_json::Value::String(e.to_string()))
                        .with_metadata(
                            "execution_log",
                            ::data_graph::functional::__private::serde_json::to_value(&*execution_log.read().await)
                                .unwrap_or(::data_graph::functional::__private::serde_json::Value::Null),
                        );
                        let _ = ctx.save_checkpoint(fail_checkpoint).await;

                        // Emit error event
                        let _ = event_tx.send(StreamEvent::error(&e.to_string(), Some(#fn_name_str)));

                        Err(e)
                    }
                }
            }
        }
    };

    output.into()
}

/// Attribute macro that generates a task wrapper with checkpointing, retry, and streaming.
///
/// The annotated function becomes the inner task body. The macro generates a wrapper
/// function (prefixed with `__task_`) that:
/// - Checks `ExecutionLog` for cached results (resume-skip path)
/// - Emits `StreamEvent::node_start` and `StreamEvent::node_end` events
/// - Implements retry logic when `retry(max_attempts, backoff)` is specified
/// - Calls `record_completion()` on success
/// - Calls `record_failure()` after all retries are exhausted
///
/// # Requirements
///
/// - The function **must** be `async`
/// - The function **must** accept `&mut TaskContext` as its first argument
/// - Every parameter **must** be a plain identifier (`mut` is allowed)
///
/// # Call identity
///
/// Each call is recorded in the `ExecutionLog` under its own key,
/// `{task}#{ordinal}:{arg_hash}`: the ordinal counts this task's calls within
/// the run, and the hash covers every argument that implements `Serialize`
/// (`:{arg_hash}` is omitted when none does). A task called in a loop therefore
/// records one result per call, and a resumed run replays each call's own
/// result. A replayed call whose arguments differ from the recorded call at the
/// same position runs again. See `data_graph::functional::task_call_id`.
///
/// # Attributes
///
/// - `retry(max_attempts = N, backoff = "Xs")` — retry on failure, sleeping
///   `backoff × attempt` between tries, so the delay grows linearly: `Xs`, `2Xs`,
///   `3Xs`. For exponential growth, a cap, or jitter, attach an
///   `data_graph::retry::RetryPolicy` to a graph node instead. A suspension at an
///   interrupt and a cancellation are not failures: they end the task at once,
///   without a retry, and are not recorded as failures
/// - `rerun_on_resume` — always re-execute on workflow resume, skip cached results
/// - `rerun_on_resume = true` / `rerun_on_resume = false` — explicit boolean form
///
/// # Examples
///
/// ```rust,ignore
/// use data_graph::functional::TaskContext;
/// use data_graph::error::Result;
/// use serde_json::Value;
///
/// #[task(retry(max_attempts = 3, backoff = "1s"))]
/// async fn step_a(ctx: &mut TaskContext, input: &str) -> Result<Value> {
///     Ok(serde_json::json!({"processed": input}))
/// }
///
/// #[task(rerun_on_resume)]
/// async fn step_b(ctx: &mut TaskContext) -> Result<Value> {
///     // This task always re-executes on resume, never uses cached results
///     Ok(serde_json::json!({"timestamp": chrono::Utc::now().to_rfc3339()}))
/// }
///
/// #[task(rerun_on_resume, retry(max_attempts = 2, backoff = "2s"))]
/// async fn step_c(ctx: &mut TaskContext) -> Result<Value> {
///     // Combined: re-executes on resume with retry logic
///     Ok(serde_json::json!({"status": "ok"}))
/// }
///
/// // Generates: async fn __task_step_a(ctx: &mut TaskContext, input: &str) -> Result<Value>
/// // which wraps step_a with checkpoint/retry/streaming logic.
/// ```
#[proc_macro_attribute]
pub fn task(attr: TokenStream, item: TokenStream) -> TokenStream {
    let input_fn = parse_macro_input!(item as ItemFn);

    // Validate: must be async
    if input_fn.sig.asyncness.is_none() {
        return syn::Error::new_spanned(input_fn.sig.fn_token, "#[task] functions must be async")
            .to_compile_error()
            .into();
    }

    // Validate: first argument must be &mut TaskContext
    let has_task_context_first = input_fn
        .sig
        .inputs
        .first()
        .map(|arg| {
            if let FnArg::Typed(pat_type) = arg {
                let full_str = quote!(#pat_type).to_string();
                full_str.contains("TaskContext")
            } else {
                false
            }
        })
        .unwrap_or(false);

    if !has_task_context_first {
        return syn::Error::new_spanned(
            &input_fn.sig,
            "#[task] functions must accept `&mut TaskContext` as the first argument",
        )
        .to_compile_error()
        .into();
    }

    // Parse retry attributes from #[task(retry(max_attempts = N, backoff = "Xs"))]
    let task_attrs = parse_task_attrs(attr);

    let fn_name = &input_fn.sig.ident;
    let fn_vis = &input_fn.vis;
    let fn_name_str = fn_name.to_string();
    let wrapper_name = format_ident!("__task_{}", fn_name);

    // Collect function parameters (all of them for the wrapper signature)
    let params = &input_fn.sig.inputs;
    let return_type = &input_fn.sig.output;

    // The wrapper refers to every parameter by name, so each must be a plain
    // identifier; `mut` and `ref` are allowed since the name is what matters.
    let mut param_idents = Vec::new();
    for arg in &input_fn.sig.inputs {
        match arg {
            FnArg::Typed(pat_type) => match pat_type.pat.as_ref() {
                syn::Pat::Ident(pat_ident) => param_idents.push(pat_ident.ident.clone()),
                other => {
                    return syn::Error::new_spanned(
                        other,
                        "#[task] parameters must be plain identifiers, such as `item: Item`, so \
                         the generated wrapper can forward them",
                    )
                    .to_compile_error()
                    .into();
                }
            },
            FnArg::Receiver(receiver) => {
                return syn::Error::new_spanned(
                    receiver,
                    "#[task] functions must be free functions, not methods",
                )
                .to_compile_error()
                .into();
            }
        }
    }
    let (ctx_ident, forward_args) = param_idents.split_first().expect("validated above");

    // Build the call expression
    let call_expr = if forward_args.is_empty() {
        quote! { #fn_name(#ctx_ident).await }
    } else {
        quote! { #fn_name(#ctx_ident, #(#forward_args),*).await }
    };

    // The execution-log key: the task's call ordinal in this run plus a hash of
    // every argument that implements `Serialize`; see `data_graph::functional::task_call_id`.
    let task_id_expr = if forward_args.is_empty() {
        quote! { #ctx_ident.next_task_call_id(#fn_name_str, &[]) }
    } else {
        quote! {
            {
                #[allow(unused_imports)]
                use ::data_graph::functional::__private::{
                    OpaqueTaskArg as _, SerializableTaskArg as _,
                };
                let __data_graph_task_args = [
                    #((&::data_graph::functional::__private::TaskArg(&#forward_args)).task_arg_value()),*
                ];
                #ctx_ident.next_task_call_id(#fn_name_str, &__data_graph_task_args)
            }
        }
    };

    // A suspension or a cancellation stops the task without failing it: it is not
    // retried, and the execution log does not record it as a failure, so the
    // resumed run calls the task again.
    let halts = quote! {
        {
            #[allow(unused_imports)]
            use ::data_graph::functional::__private::{
                HaltingTaskError as _, OpaqueTaskError as _,
            };
            (&::data_graph::functional::__private::TaskError(&e)).halts_task()
        }
    };

    // Generate retry logic or single-attempt logic
    let execution_body = if let Some(retry_config) = &task_attrs.retry {
        let max_attempts = retry_config.max_attempts;
        let backoff_secs = retry_config.backoff_secs;
        quote! {
            let mut __data_graph_attempts: u32 = 0;
            let __data_graph_max_attempts: u32 = #max_attempts;
            let __data_graph_backoff = std::time::Duration::from_secs(#backoff_secs);

            let __data_graph_result = loop {
                __data_graph_attempts += 1;
                match #call_expr {
                    Ok(value) => break Ok(value),
                    Err(e) if #halts => break Err(e),
                    Err(_) if __data_graph_attempts < __data_graph_max_attempts => {
                        ::data_graph::functional::__private::tokio::time::sleep(__data_graph_backoff * __data_graph_attempts).await;
                        continue;
                    }
                    Err(e) => {
                        #ctx_ident.record_failure(__data_graph_task_id, &e.to_string()).await?;
                        #ctx_ident.emit(::data_graph::stream::StreamEvent::error(
                            &e.to_string(),
                            Some(__data_graph_task_id),
                        ));
                        break Err(e);
                    }
                }
            };
        }
    } else {
        quote! {
            let __data_graph_result = match #call_expr {
                Ok(value) => Ok(value),
                Err(e) if #halts => Err(e),
                Err(e) => {
                    #ctx_ident.record_failure(__data_graph_task_id, &e.to_string()).await?;
                    #ctx_ident.emit(::data_graph::stream::StreamEvent::error(
                        &e.to_string(),
                        Some(__data_graph_task_id),
                    ));
                    Err(e)
                }
            };
        }
    };

    // Generate cache-check code based on rerun_on_resume flag
    let cache_check = if task_attrs.rerun_on_resume {
        // rerun_on_resume = true: skip cache check, always execute
        quote! {}
    } else {
        // Default: check ExecutionLog for cached results (resume-skip path)
        quote! {
            // Check if already completed (resume path)
            if let Some(cached_result) = #ctx_ident.get_cached_result(__data_graph_task_id).await {
                return Ok(cached_result);
            }
        }
    };

    let output = quote! {
        // Preserve the original function for direct testing
        #input_fn

        /// Auto-generated task wrapper for [`#fn_name`].
        ///
        /// Wraps the original function with:
        /// - Resume-skip logic (checks `ExecutionLog` for cached results)
        /// - `StreamEvent::node_start` / `StreamEvent::node_end` emission
        /// - Retry logic (if configured)
        /// - `record_completion()` on success
        /// - `record_failure()` after all retries exhausted
        ///
        /// Each call is logged under its own key, built from the call's ordinal
        /// and its arguments; see `data_graph::functional::task_call_id`.
        #fn_vis async fn #wrapper_name(#params) #return_type {
            let __data_graph_task_key: String = #task_id_expr;
            let __data_graph_task_id: &str = &__data_graph_task_key;

            #cache_check

            // Emit task start event
            let __data_graph_step = #ctx_ident.current_step().await;
            #ctx_ident.emit(::data_graph::stream::StreamEvent::node_start(__data_graph_task_id, __data_graph_step));

            let __data_graph_start = std::time::Instant::now();

            #execution_body

            if let Ok(ref value) = __data_graph_result {
                // Record completion and checkpoint
                #ctx_ident.record_completion(__data_graph_task_id, value).await?;
                let duration = __data_graph_start.elapsed().as_millis() as u64;
                let step = #ctx_ident.current_step().await;
                #ctx_ident.emit(::data_graph::stream::StreamEvent::node_end(__data_graph_task_id, step, duration));
            }

            __data_graph_result
        }
    };

    output.into()
}

// ─── Task Attribute Parsing ────────────────────────────────────────────────────

/// Parsed retry configuration from `#[task(retry(max_attempts = N, backoff = "Xs"))]`.
struct RetryConfig {
    max_attempts: u32,
    backoff_secs: u64,
}

/// Parsed attributes from `#[task(...)]`.
struct TaskAttrs {
    retry: Option<RetryConfig>,
    rerun_on_resume: bool,
}

/// Parse task attributes from the attribute token stream.
///
/// Supports:
/// - `#[task]` — no retry, no rerun
/// - `#[task(retry(max_attempts = 3, backoff = "1s"))]` — with retry
/// - `#[task(rerun_on_resume)]` — always re-execute on resume (skip cache)
/// - `#[task(rerun_on_resume = true)]` — explicit boolean form
/// - `#[task(rerun_on_resume, retry(max_attempts = 3, backoff = "1s"))]` — combined
fn parse_task_attrs(attr: TokenStream) -> TaskAttrs {
    if attr.is_empty() {
        return TaskAttrs { retry: None, rerun_on_resume: false };
    }

    // Parse the attribute as a Meta list
    let attr_meta: syn::Result<syn::Meta> = syn::parse(attr.clone());
    if let Ok(syn::Meta::List(meta_list)) = attr_meta
        && meta_list.path.is_ident("retry")
        && let Some(retry) = parse_retry_from_meta_list(&meta_list)
    {
        return TaskAttrs { retry: Some(retry), rerun_on_resume: false };
    }

    // Try parsing as just the inner content of task(...)
    // e.g., the attr stream is: `retry(max_attempts = 3, backoff = "1s")`
    // or: `rerun_on_resume`
    // or: `rerun_on_resume, retry(max_attempts = 3, backoff = "1s")`
    let attr2: proc_macro2::TokenStream = attr.into();
    let parsed: syn::Result<TaskAttrContent> = syn::parse2(attr2);
    if let Ok(content) = parsed {
        return TaskAttrs { retry: content.retry, rerun_on_resume: content.rerun_on_resume };
    }

    TaskAttrs { retry: None, rerun_on_resume: false }
}

/// Inner content parsed from `#[task(retry(...), rerun_on_resume)]`.
struct TaskAttrContent {
    retry: Option<RetryConfig>,
    rerun_on_resume: bool,
}

impl syn::parse::Parse for TaskAttrContent {
    fn parse(input: syn::parse::ParseStream) -> syn::Result<Self> {
        let mut retry = None;
        let mut rerun_on_resume = false;

        // Parse comma-separated items: identifiers, name-value pairs, or calls like retry(...)
        while !input.is_empty() {
            let ident: syn::Ident = input.parse()?;

            if ident == "retry" {
                let content;
                syn::parenthesized!(content in input);

                let mut max_attempts: u32 = 3;
                let mut backoff_secs: u64 = 1;

                let pairs = syn::punctuated::Punctuated::<syn::MetaNameValue, syn::Token![,]>::parse_terminated(&content)?;

                for pair in pairs {
                    if pair.path.is_ident("max_attempts")
                        && let syn::Expr::Lit(expr_lit) = &pair.value
                        && let syn::Lit::Int(lit_int) = &expr_lit.lit
                    {
                        max_attempts = lit_int.base10_parse().unwrap_or(3);
                    } else if pair.path.is_ident("backoff")
                        && let syn::Expr::Lit(expr_lit) = &pair.value
                        && let syn::Lit::Str(lit_str) = &expr_lit.lit
                    {
                        backoff_secs = parse_duration_str(&lit_str.value());
                    }
                }

                retry = Some(RetryConfig { max_attempts, backoff_secs });
            } else if ident == "rerun_on_resume" {
                // Accept both `rerun_on_resume` (flag, implies true)
                // and `rerun_on_resume = true` / `rerun_on_resume = false`
                if input.peek(syn::Token![=]) {
                    let _eq: syn::Token![=] = input.parse()?;
                    let lit: syn::LitBool = input.parse()?;
                    rerun_on_resume = lit.value;
                } else {
                    rerun_on_resume = true;
                }
            } else {
                return Err(syn::Error::new_spanned(
                    ident,
                    "unknown task attribute; expected `retry(...)` or `rerun_on_resume`",
                ));
            }

            // Consume optional trailing comma
            if input.peek(syn::Token![,]) {
                let _comma: syn::Token![,] = input.parse()?;
            }
        }

        Ok(TaskAttrContent { retry, rerun_on_resume })
    }
}

/// Parse retry config from a `Meta::List` (e.g., `retry(max_attempts = 3, backoff = "1s")`).
fn parse_retry_from_meta_list(meta_list: &syn::MetaList) -> Option<RetryConfig> {
    let mut max_attempts: u32 = 3;
    let mut backoff_secs: u64 = 1;

    let pairs: syn::Result<syn::punctuated::Punctuated<syn::MetaNameValue, syn::Token![,]>> =
        meta_list.parse_args_with(syn::punctuated::Punctuated::parse_terminated);

    if let Ok(pairs) = pairs {
        for pair in pairs {
            if pair.path.is_ident("max_attempts")
                && let syn::Expr::Lit(expr_lit) = &pair.value
                && let syn::Lit::Int(lit_int) = &expr_lit.lit
            {
                max_attempts = lit_int.base10_parse().unwrap_or(3);
            } else if pair.path.is_ident("backoff")
                && let syn::Expr::Lit(expr_lit) = &pair.value
                && let syn::Lit::Str(lit_str) = &expr_lit.lit
            {
                backoff_secs = parse_duration_str(&lit_str.value());
            }
        }
        Some(RetryConfig { max_attempts, backoff_secs })
    } else {
        None
    }
}

/// Parse a duration string like "1s", "500ms", "2s" into seconds.
/// Defaults to 1 second if parsing fails.
fn parse_duration_str(s: &str) -> u64 {
    let s = s.trim();
    // Check "ms" suffix first (before "s" since "ms" ends with 's')
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.parse::<u64>().ok().map(|v| v / 1000).unwrap_or(1);
    }
    if let Some(secs) = s.strip_suffix('s') {
        return secs.parse::<u64>().unwrap_or(1);
    }
    // Try parsing as plain number (assume seconds)
    s.parse::<u64>().unwrap_or(1)
}
