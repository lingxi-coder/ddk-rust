// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Builder and direct execution API for stateful data graphs.

use crate::checkpoint::Checkpointer;
use crate::deferred::DeferredNodeConfig;
use crate::edge::{END, Edge, EdgeTarget, START};
use crate::error::Result;
use crate::graph::{CompiledGraph, StateGraph};
use crate::node::{ExecutionConfig, FunctionNode, Node, NodeContext, NodeOutput};
use crate::state::{State, StateSchema};
use crate::stream::{StreamEvent, StreamMode};
use crate::timeout::TimeoutPolicy;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
/// A named, compiled data workflow.
pub struct DataGraph {
    name: String,
    description: String,
    graph: Arc<CompiledGraph>,
}
impl DataGraph {
    /// Create a new DataGraph builder
    pub fn builder(name: &str) -> DataGraphBuilder {
        DataGraphBuilder::new(name)
    }

    /// Create directly from a compiled graph
    pub fn from_graph(name: &str, graph: CompiledGraph) -> Self {
        Self { name: name.to_string(), description: String::new(), graph: Arc::new(graph) }
    }

    /// Build a `DataGraph` from a `WorkflowSchema`.
    ///
    /// Delegates to `schema.build_graph()` to construct the graph from the
    /// workflow schema's action nodes, edges, and conditions.
    #[cfg(feature = "action")]
    pub fn from_workflow_schema(
        name: &str,
        schema: &crate::workflow::WorkflowSchema,
    ) -> Result<Self> {
        schema.build_graph(name)
    }

    /// Sets the description of a named workflow.
    #[cfg(feature = "yaml")]
    pub(crate) fn with_description(mut self, description: &str) -> Self {
        self.description = description.to_string();
        self
    }

    /// Get the underlying compiled graph
    pub fn graph(&self) -> &CompiledGraph {
        &self.graph
    }

    /// Execute the graph and return its final state.
    pub async fn invoke(&self, input: State, config: ExecutionConfig) -> Result<State> {
        self.graph.invoke(input, config).await
    }

    /// Stream execution
    pub fn stream(
        &self,
        input: State,
        config: ExecutionConfig,
        mode: StreamMode,
    ) -> impl futures::Stream<Item = Result<StreamEvent>> + '_ {
        self.graph.stream(input, config, mode)
    }

    /// The workflow name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The workflow description.
    pub fn description(&self) -> &str {
        &self.description
    }
}
/// Builder for DataGraph
pub struct DataGraphBuilder {
    resources: crate::ResourceRegistry,
    name: String,
    description: String,
    schema: StateSchema,
    nodes: Vec<Arc<dyn Node>>,
    edges: Vec<Edge>,
    checkpointer: Option<Arc<dyn Checkpointer>>,
    interrupt_before: Vec<String>,
    interrupt_after: Vec<String>,
    recursion_limit: usize,
    max_concurrency: Option<usize>,

    timeout_policies: HashMap<String, TimeoutPolicy>,
    default_timeout: Option<TimeoutPolicy>,
    deferred_configs: HashMap<String, DeferredNodeConfig>,
    governed_nodes: HashMap<String, crate::governed::GovernedNode>,
    #[cfg(feature = "node-cache")]
    cache_policies: HashMap<String, crate::cache::NodeCachePolicy>,
}

impl DataGraphBuilder {
    /// Bind host resources to every run of this graph.
    #[must_use]
    pub fn with_resources(mut self, resources: crate::ResourceRegistry) -> Self {
        self.resources = resources;
        self
    }

    /// Create a new builder
    pub fn new(name: &str) -> Self {
        Self {
            resources: Default::default(),
            name: name.to_string(),
            description: String::new(),
            schema: StateSchema::simple(&["input", "output"]),
            nodes: vec![],
            edges: vec![],
            checkpointer: None,
            interrupt_before: vec![],
            interrupt_after: vec![],
            recursion_limit: 100,
            max_concurrency: None,

            timeout_policies: HashMap::new(),
            default_timeout: None,
            deferred_configs: HashMap::new(),
            governed_nodes: HashMap::new(),
            #[cfg(feature = "node-cache")]
            cache_policies: HashMap::new(),
        }
    }

    /// Set description
    pub fn description(mut self, desc: &str) -> Self {
        self.description = desc.to_string();
        self
    }

    /// Set state schema
    pub fn state_schema(mut self, schema: StateSchema) -> Self {
        self.schema = schema;
        self
    }

    /// Add channels to state schema
    pub fn channels(mut self, channels: &[&str]) -> Self {
        self.schema = StateSchema::simple(channels);
        self
    }

    /// Add a node
    pub fn node<N: Node + 'static>(mut self, node: N) -> Self {
        self.nodes.push(Arc::new(node));
        self
    }

    /// Add a function as a node
    pub fn node_fn<F, Fut>(mut self, name: &str, func: F) -> Self
    where
        F: Fn(NodeContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<NodeOutput>> + Send + 'static,
    {
        self.nodes.push(Arc::new(FunctionNode::new(name, func)));
        self
    }

    /// Add a direct edge
    pub fn edge(mut self, source: &str, target: &str) -> Self {
        let target =
            if target == END { EdgeTarget::End } else { EdgeTarget::Node(target.to_string()) };

        if source == START {
            let entry_idx = self.edges.iter().position(|e| matches!(e, Edge::Entry { .. }));
            match entry_idx {
                Some(idx) => {
                    if let Edge::Entry { targets } = &mut self.edges[idx]
                        && let EdgeTarget::Node(node) = &target
                        && !targets.contains(node)
                    {
                        targets.push(node.clone());
                    }
                }
                None => {
                    if let EdgeTarget::Node(node) = target {
                        self.edges.push(Edge::Entry { targets: vec![node] });
                    }
                }
            }
        } else {
            self.edges.push(Edge::Direct { source: source.to_string(), target });
        }

        self
    }

    /// Add a conditional edge
    pub fn conditional_edge<F, I>(mut self, source: &str, router: F, targets: I) -> Self
    where
        F: Fn(&State) -> String + Send + Sync + 'static,
        I: IntoIterator<Item = (&'static str, &'static str)>,
    {
        let targets_map: HashMap<String, EdgeTarget> = targets
            .into_iter()
            .map(|(k, v)| {
                let target =
                    if v == END { EdgeTarget::End } else { EdgeTarget::Node(v.to_string()) };
                (k.to_string(), target)
            })
            .collect();

        self.edges.push(Edge::Conditional {
            source: source.to_string(),
            router: Arc::new(router),
            targets: targets_map,
        });

        self
    }

    /// Set checkpointer
    pub fn checkpointer<C: Checkpointer + 'static>(mut self, checkpointer: C) -> Self {
        self.checkpointer = Some(Arc::new(checkpointer));
        self
    }

    /// Set checkpointer with Arc
    pub fn checkpointer_arc(mut self, checkpointer: Arc<dyn Checkpointer>) -> Self {
        self.checkpointer = Some(checkpointer);
        self
    }

    /// Set nodes to interrupt before
    pub fn interrupt_before(mut self, nodes: &[&str]) -> Self {
        self.interrupt_before = nodes.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Set nodes to interrupt after
    pub fn interrupt_after(mut self, nodes: &[&str]) -> Self {
        self.interrupt_after = nodes.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Cap how many nodes execute concurrently within one super-step.
    ///
    /// See [`CompiledGraph::with_max_concurrency`](crate::graph::CompiledGraph::with_max_concurrency).
    pub fn max_concurrency(mut self, limit: usize) -> Self {
        self.max_concurrency = Some(limit.max(1));
        self
    }

    /// Sets how many super-steps each turn may take; 100 when unset.
    ///
    /// See [`CompiledGraph::with_recursion_limit`](crate::graph::CompiledGraph::with_recursion_limit).
    pub fn recursion_limit(mut self, limit: usize) -> Self {
        self.recursion_limit = limit;
        self
    }

    /// Set a timeout policy for a specific node.
    ///
    /// The policy is applied when the named node executes, enforcing
    /// wall-clock and/or idle timeouts with the configured recovery action.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use std::time::Duration;
    /// use data_graph::timeout::{TimeoutPolicy, OnTimeout};
    ///
    /// let graph = DataGraph::builder("my_graph")
    ///     .node_timeout("slow_node", TimeoutPolicy {
    ///         run_timeout: Some(Duration::from_secs(10)),
    ///         idle_timeout: None,
    ///         on_timeout: OnTimeout::Fail,
    ///     })
    ///     .build()?;
    /// ```
    pub fn node_timeout(mut self, node_name: &str, policy: TimeoutPolicy) -> Self {
        self.timeout_policies.insert(node_name.to_string(), policy);
        self
    }

    /// Set a default timeout policy applied to all nodes without an explicit override.
    ///
    /// Nodes that have a per-node policy set via [`node_timeout`](Self::node_timeout)
    /// will use their specific policy instead of this default.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use std::time::Duration;
    /// use data_graph::timeout::{TimeoutPolicy, OnTimeout};
    ///
    /// let graph = DataGraph::builder("my_graph")
    ///     .default_timeout(TimeoutPolicy {
    ///         run_timeout: Some(Duration::from_secs(30)),
    ///         idle_timeout: Some(Duration::from_secs(5)),
    ///         on_timeout: OnTimeout::Skip,
    ///     })
    ///     .build()?;
    /// ```
    pub fn default_timeout(mut self, policy: TimeoutPolicy) -> Self {
        self.default_timeout = Some(policy);
        self
    }

    /// Add a deferred (fan-in barrier) node to the graph.
    ///
    /// A deferred node waits for all upstream parallel paths to complete before
    /// executing. The provided function is wrapped as a [`FunctionNode`] and the
    /// [`DeferredNodeConfig`] controls how upstream outputs are merged and how
    /// long the node waits for all paths.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the deferred node.
    /// * `func` - The async function to execute once all upstream paths complete.
    /// * `config` - Configuration controlling merge strategy and fan-in timeout.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use std::time::Duration;
    /// use data_graph::deferred::{DeferredNodeConfig, MergeStrategy};
    /// use data_graph::node::NodeOutput;
    ///
    /// let graph = DataGraph::builder("scatter_gather")
    ///     .deferred_node("aggregator", |_ctx| async {
    ///         Ok(NodeOutput::new().with_update("status", serde_json::json!("merged")))
    ///     }, DeferredNodeConfig {
    ///         merge_strategy: MergeStrategy::Collect,
    ///         fan_in_timeout: Some(Duration::from_secs(30)),
    ///     })
    ///     .build()?;
    /// ```
    /// Configure fan-in for a node already added with [`node`](Self::node).
    ///
    /// [`deferred_node`](Self::deferred_node) both adds and configures a node, so
    /// a custom `Node` added through `node` had no way to set a merge strategy or
    /// a fan-in timeout.
    ///
    /// A node reached by more than one unconditional edge is deferred
    /// automatically; this overrides that default.
    pub fn mark_deferred(mut self, name: &str, config: DeferredNodeConfig) -> Self {
        self.deferred_configs.insert(name.to_string(), config);
        self
    }

    pub fn deferred_node<F, Fut>(mut self, name: &str, func: F, config: DeferredNodeConfig) -> Self
    where
        F: Fn(NodeContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<NodeOutput>> + Send + 'static,
    {
        self.nodes.push(Arc::new(FunctionNode::new(name, func)));
        self.deferred_configs.insert(name.to_string(), config);
        self
    }

    /// Puts a node's calls on the governed path (spec 3.3 §12).
    ///
    /// See [`CompiledGraph::with_governed_node`](crate::graph::CompiledGraph::with_governed_node)
    /// and the [`governed`](crate::governed) module.
    ///
    /// # Example
    ///
    /// ```
    /// use data_graph::data_graph::DataGraph;
    /// use data_graph::edge::{END, START};
    /// use data_graph::governed::GovernedNode;
    /// use data_graph::node::NodeOutput;
    ///
    /// let graph = DataGraph::builder("invoice-run")
    ///     .channels(&["charge"])
    ///     .node_fn("pay", |_ctx| async { Ok(NodeOutput::new()) })
    ///     .edge(START, "pay")
    ///     .edge("pay", END)
    ///     .governed_node("pay", GovernedNode::new().with_approval().spending_money())
    ///     .build()?;
    /// assert!(graph.graph().shape().nodes[0].governed.is_some());
    /// # Ok::<(), data_graph::GraphError>(())
    /// ```
    pub fn governed_node(mut self, name: &str, governed: crate::governed::GovernedNode) -> Self {
        self.governed_nodes.insert(name.to_string(), governed);
        self
    }

    /// Set a cache policy for a specific node.
    ///
    /// When a node has a cache policy, its execution results are cached keyed
    /// by a blake3 hash of the node name and input state. Subsequent executions
    /// with identical inputs return the cached result without re-executing the
    /// node.
    ///
    /// # Arguments
    ///
    /// * `name` — the name of the node to cache
    /// * `policy` — the cache policy specifying backend and TTL
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use std::time::Duration;
    /// use data_graph::cache::{CacheBackend, NodeCachePolicy};
    ///
    /// let graph = DataGraph::builder("cached_graph")
    ///     .node_cache("expensive_node", NodeCachePolicy {
    ///         backend: CacheBackend::InMemory { max_entries: 128 },
    ///         ttl: Some(Duration::from_secs(300)),
    ///     })
    ///     .build()?;
    /// ```
    /// Stateful nodes bypass ordinary result caching.
    #[cfg(feature = "node-cache")]
    pub fn node_cache(mut self, name: &str, policy: crate::cache::NodeCachePolicy) -> Self {
        self.cache_policies.insert(name.to_string(), policy);
        self
    }

    /// Add an action node to the graph.
    ///
    /// Wraps the `ActionNodeConfig` in an `ActionNodeExecutor` and registers it
    /// as a node. If the config is a `SwitchNodeConfig`, conditional edges are
    /// also auto-registered from the switch conditions.
    #[cfg(feature = "action")]
    pub fn action_node(mut self, config: data_graph_actions::ActionNodeConfig) -> Self {
        use crate::action::ActionNodeExecutor;

        // If this is a Switch node, register conditional edges
        if let data_graph_actions::ActionNodeConfig::Switch(ref switch_config) = config {
            let conditions = switch_config.conditions.clone();
            let eval_mode = switch_config.evaluation_mode.clone();
            let default_branch = switch_config.default_branch.clone();
            let source = config.standard().id.clone();

            let mut targets_map: HashMap<String, EdgeTarget> = HashMap::new();
            for condition in &conditions {
                targets_map.insert(
                    condition.output_port.clone(),
                    EdgeTarget::Node(condition.output_port.clone()),
                );
            }
            if let Some(ref default) = default_branch {
                let target = if default == END {
                    EdgeTarget::End
                } else {
                    EdgeTarget::Node(default.clone())
                };
                targets_map.insert(default.clone(), target);
            }
            targets_map.insert(END.to_string(), EdgeTarget::End);

            let router = Arc::new(move |state: &State| -> String {
                match crate::action::switch::evaluate_switch_conditions(
                    &conditions,
                    state,
                    &eval_mode,
                    default_branch.as_deref(),
                ) {
                    Ok(ports) => ports.into_iter().next().unwrap_or_else(|| END.to_string()),
                    Err(_) => END.to_string(),
                }
            });

            self.edges.push(Edge::Conditional { source, router, targets: targets_map });
        }

        let executor = ActionNodeExecutor::new(config);
        self.nodes.push(Arc::new(executor));
        self
    }

    /// Build the DataGraph
    pub fn build(self) -> Result<DataGraph> {
        // Build the graph
        let mut graph = StateGraph::new(self.schema);

        // Add nodes
        for node in self.nodes {
            graph.nodes.insert(node.name().to_string(), node);
        }

        // Add edges
        graph.edges = self.edges;

        // Explicit fan-in configurations go in before compiling, so a node with
        // several incoming edges and no configuration is still deferred.
        graph.deferred_configs = self.deferred_configs;

        // Compile
        let mut compiled = graph.compile()?.with_resources(self.resources);

        // Configure
        if let Some(cp) = self.checkpointer {
            compiled.checkpointer = Some(cp);
        }
        compiled.interrupt_before = self.interrupt_before.into_iter().collect();
        compiled.interrupt_after = self.interrupt_after.into_iter().collect();
        compiled.recursion_limit = self.recursion_limit;
        compiled.max_concurrency = self.max_concurrency;
        compiled.timeout_policies = self.timeout_policies;
        compiled.default_timeout = self.default_timeout;
        compiled.governed_nodes = self.governed_nodes;
        compiled.check_governed_nodes()?;

        #[cfg(feature = "node-cache")]
        {
            let mut cache_policies = self.cache_policies;
            cache_policies
                .retain(|name, _| compiled.nodes.get(name).is_some_and(|node| !node.is_stateful()));
            compiled.node_caches = cache_policies
                .iter()
                .map(|(name, policy)| {
                    (name.clone(), Arc::new(crate::cache::NodeCache::from_policy(policy)))
                })
                .collect();
            compiled.cache_policies = cache_policies;
        }

        Ok(DataGraph { name: self.name, description: self.description, graph: Arc::new(compiled) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_data_graph_builder() {
        let graph = DataGraph::builder("test")
            .description("Test graph")
            .channels(&["value"])
            .node_fn("set", |_ctx| async { Ok(NodeOutput::new().with_update("value", json!(42))) })
            .edge(START, "set")
            .edge("set", END)
            .build()
            .unwrap();

        assert_eq!(graph.name(), "test");
        assert_eq!(graph.description(), "Test graph");

        // Test direct invocation
        let result = graph.invoke(State::new(), ExecutionConfig::new("test")).await.unwrap();

        assert_eq!(result.get("value"), Some(&json!(42)));
    }
}
