//! What plugins have to say before and after a summary takes the place of older history.
use std::sync::{Arc, Mutex};

use ddk_core::{
    AdkError, Artifacts, BeforeCompactionResult, CallbackContext, CompactionTrigger, Content,
    InvocationHooks, ReadonlyContext, Result, async_trait,
};
use ddk_plugin::{Plugin, PluginBuilder, PluginManager};

struct Ctx(Content);

#[async_trait]
impl ReadonlyContext for Ctx {
    fn invocation_id(&self) -> &str {
        "turn"
    }
    fn agent_name(&self) -> &str {
        "assistant"
    }
    fn user_id(&self) -> &str {
        "ana"
    }
    fn app_name(&self) -> &str {
        "shop"
    }
    fn session_id(&self) -> &str {
        "s1"
    }
    fn branch(&self) -> &str {
        ""
    }
    fn user_content(&self) -> &Content {
        &self.0
    }
}

#[async_trait]
impl CallbackContext for Ctx {
    fn artifacts(&self) -> Option<Arc<dyn Artifacts>> {
        None
    }
}

fn ctx() -> Arc<dyn CallbackContext> {
    Arc::new(Ctx(Content::new("user")))
}

/// What the plugins were told: why, and what a person asked for or the summary says.
type Told = Arc<Mutex<Vec<(CompactionTrigger, Option<String>)>>>;

/// A plugin that answers with `before`, and with `after` once there is a summary.
fn plugin(
    told: &Told,
    before: fn() -> Result<BeforeCompactionResult>,
    after: fn() -> Result<Option<String>>,
) -> Plugin {
    let (first, second) = (told.clone(), told.clone());
    PluginBuilder::new("one of them")
        .before_compaction(Box::new(move |_ctx, trigger, instructions| {
            first.lock().unwrap().push((trigger, instructions));
            Box::pin(async move { before() })
        }))
        .after_compaction(Box::new(move |_ctx, trigger, summary| {
            second.lock().unwrap().push((trigger, Some(summary)));
            Box::pin(async move { after() })
        }))
        .build()
}

fn adds(text: &str) -> Result<BeforeCompactionResult> {
    Ok(BeforeCompactionResult::Continue(Some(text.to_owned())))
}

#[tokio::test]
async fn plugins_add_to_the_instructions_and_to_what_the_model_reads() {
    let told = Told::default();
    let plugins = PluginManager::new(vec![
        plugin(&told, || adds("Keep the prices."), || Ok(Some("The shop is open.".into()))),
        plugin(&told, || Err(AdkError::agent("broken")), || Err(AdkError::agent("broken"))),
        PluginBuilder::new("silent").build(),
        plugin(&told, || adds("Keep the names."), || Ok(Some("It is Monday.".into()))),
        plugin(&told, || Ok(BeforeCompactionResult::Continue(None)), || Ok(None)),
    ]);

    let trigger = CompactionTrigger::Requested;
    let before = plugins.before_compaction(ctx(), trigger, Some("Briefly.")).await.unwrap();
    let added = "Keep the prices.\n\nKeep the names.".to_owned();
    assert_eq!(before, BeforeCompactionResult::Continue(Some(added)));
    let after = plugins.after_compaction(ctx(), trigger, "They talked.").await.unwrap();
    assert_eq!(after.as_deref(), Some("The shop is open.\n\nIt is Monday."));

    let said = |text: &str| (trigger, Some(text.to_owned()));
    let expected = [vec![said("Briefly."); 4], vec![said("They talked."); 4]].concat();
    assert_eq!(*told.lock().unwrap(), expected);
}

#[tokio::test]
async fn a_plugin_can_prevent_a_compaction() {
    let told = Told::default();
    let plugins = PluginManager::new(vec![
        plugin(&told, || adds("Keep the prices."), || Ok(None)),
        plugin(&told, || Ok(BeforeCompactionResult::Block("not now".into())), || Ok(None)),
        plugin(&told, || adds("Keep the names."), || Ok(None)),
    ]);
    let trigger = CompactionTrigger::BeforeModelCall;
    let before = plugins.before_compaction(ctx(), trigger, None).await.unwrap();
    assert_eq!(before, BeforeCompactionResult::Block("not now".into()));
    assert_eq!(*told.lock().unwrap(), [(trigger, None), (trigger, None)]);
}

#[tokio::test]
async fn plugins_without_these_callbacks_change_nothing() {
    let plugins = PluginManager::new(vec![PluginBuilder::new("silent").build()]);
    let trigger = CompactionTrigger::BeforeModelCall;
    let before = plugins.before_compaction(ctx(), trigger, Some("Briefly.")).await.unwrap();
    assert_eq!(before, BeforeCompactionResult::Continue(None));
    assert_eq!(plugins.after_compaction(ctx(), trigger, "They talked.").await.unwrap(), None);
}
