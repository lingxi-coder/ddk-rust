//! Host-owned clients shared across tasks, graphs and runs.
//!
//! A registry is an immutable snapshot. Clone it for another consumer or add
//! overrides to a clone for a narrower scope. Unchanged slots retain their
//! identity, including in-flight initialization. No process-global state.
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use futures::future::BoxFuture;
use tokio::sync::OnceCell;

type Shared = Arc<dyn Any + Send + Sync>;
type Factory = dyn Fn() -> BoxFuture<'static, Result<Shared, ResourceError>> + Send + Sync;

/// Lookup failures never include client debug output or driver credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResourceError {
    /// No registration under this name.
    #[error("resource not registered")]
    Missing,
    /// The registered concrete type differs from the requested one.
    #[error("resource type mismatch")]
    TypeMismatch,
    /// A synchronous lookup encountered a lazy resource that is not ready.
    #[error("resource is not initialized; use resolve")]
    NotReady,
    /// A factory failed. A subsequent resolution can retry.
    #[error("resource initialization failed")]
    InitializationFailed,
}

/// Registration-level counters shared across all clones of one slot.
/// Durations include waiting behind another caller's initialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceStats {
    /// Whether a client is currently available.
    pub ready: bool,
    /// Factory executions, including failed or cancelled attempts.
    pub initializations: u64,
    /// Factory attempts that returned an error.
    pub failures: u64,
    /// Successful lookups, including the initializing caller.
    pub acquisitions: u64,
    /// Successful lookups that did not run the factory.
    pub reuses: u64,
    /// Total time spent resolving cold slots, including the initializing call.
    pub wait_time: Duration,
}

struct Slot {
    kind: TypeId,
    value: OnceCell<Shared>,
    factory: Option<Box<Factory>>,
    initializations: AtomicU64,
    failures: AtomicU64,
    acquisitions: AtomicU64,
    reuses: AtomicU64,
    wait_ns: AtomicU64,
}

impl Slot {
    fn new<T: Any>(value: OnceCell<Shared>, factory: Option<Box<Factory>>) -> Self {
        Self {
            kind: TypeId::of::<T>(),
            value,
            factory,
            initializations: Default::default(),
            failures: Default::default(),
            acquisitions: Default::default(),
            reuses: Default::default(),
            wait_ns: Default::default(),
        }
    }

    fn acquire<T: Any + Send + Sync>(&self, reused: bool) -> Result<Arc<T>, ResourceError> {
        let value = self.value.get().ok_or(ResourceError::NotReady)?;
        let typed = value.clone().downcast().map_err(|_| ResourceError::TypeMismatch)?;
        self.acquisitions.fetch_add(1, Relaxed);
        if reused {
            self.reuses.fetch_add(1, Relaxed);
        }
        Ok(typed)
    }
}

/// Named, typed application resources. Drop the last registry and client
/// handles to release a resource. Applications control which names to expose.
///
/// ```
/// use ddk_core::ResourceRegistry;
/// let app = ResourceRegistry::new().insert("limit", 10usize);
/// let graph = app.clone().insert("limit", 2usize);
/// assert_eq!(*graph.get::<usize>("limit").unwrap(), 2);
/// assert_eq!(*app.get::<usize>("limit").unwrap(), 10);
/// ```
#[derive(Clone, Default)]
pub struct ResourceRegistry {
    slots: Arc<HashMap<String, Arc<Slot>>>,
}

impl ResourceRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    fn put(mut self, name: impl Into<String>, slot: Slot) -> Self {
        Arc::make_mut(&mut self.slots).insert(name.into(), Arc::new(slot));
        self
    }

    /// Create a scope without a grant. Old snapshots and outstanding handles stay valid.
    #[must_use]
    pub fn without(mut self, name: &str) -> Self {
        if self.slots.contains_key(name) {
            Arc::make_mut(&mut self.slots).remove(name);
        }
        self
    }

    /// Register a ready client. Replacing a name leaves prior snapshots intact.
    #[must_use]
    pub fn insert<T: Any + Send + Sync>(self, name: impl Into<String>, value: T) -> Self {
        self.insert_arc(name, Arc::new(value))
    }

    /// Keep the identity of an existing shared client. Look it up as T.
    #[must_use]
    pub fn insert_arc<T: Any + Send + Sync>(self, name: impl Into<String>, value: Arc<T>) -> Self {
        self.put(name, Slot::new::<T>(OnceCell::new_with(Some(value)), None))
    }

    /// Register a fallible asynchronous factory. At most one attempt runs at
    /// a time per slot. Failure or cancellation releases the slot for retry.
    /// Do not recursively resolve the same slot from its factory.
    #[must_use]
    pub fn insert_lazy<T, F, Fut, E>(self, name: impl Into<String>, factory: F) -> Self
    where
        T: Any + Send + Sync,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
    {
        let init = move || -> BoxFuture<'static, Result<Shared, ResourceError>> {
            let future = factory();
            Box::pin(async move {
                future
                    .await
                    .map(|value| Arc::new(value) as Shared)
                    .map_err(|_| ResourceError::InitializationFailed)
            })
        };
        self.put(name, Slot::new::<T>(OnceCell::new(), Some(Box::new(init))))
    }

    fn slot<T: Any>(&self, name: &str) -> Result<&Slot, ResourceError> {
        let slot = self.slots.get(name).ok_or(ResourceError::Missing)?;
        if slot.kind != TypeId::of::<T>() {
            return Err(ResourceError::TypeMismatch);
        }
        Ok(slot)
    }

    /// Check the registration without initializing it or affecting counters.
    pub fn contains<T: Any>(&self, name: &str) -> bool {
        self.slot::<T>(name).is_ok()
    }

    /// Borrow a ready value for validation or instrumentation without counting an acquisition.
    pub fn peek<T: Any + Send + Sync>(&self, name: &str) -> Option<&T> {
        self.slot::<T>(name).ok()?.value.get()?.downcast_ref()
    }

    /// Access an eager or previously resolved resource without waiting.
    pub fn get<T: Any + Send + Sync>(&self, name: &str) -> Result<Arc<T>, ResourceError> {
        self.slot::<T>(name)?.acquire(true)
    }

    /// Resolve a typed resource, sharing initialization with concurrent callers.
    pub async fn resolve<T: Any + Send + Sync>(&self, name: &str) -> Result<Arc<T>, ResourceError> {
        let slot = self.slot::<T>(name)?;
        if slot.value.initialized() {
            return slot.acquire(true);
        }
        let start = Instant::now();
        let mut initialized_here = false;
        let result = slot
            .value
            .get_or_try_init(|| async {
                initialized_here = true;
                slot.initializations.fetch_add(1, Relaxed);
                let factory = slot.factory.as_ref().ok_or(ResourceError::NotReady)?;
                factory().await.inspect_err(|_| {
                    slot.failures.fetch_add(1, Relaxed);
                })
            })
            .await;
        slot.wait_ns.fetch_add(start.elapsed().as_nanos().min(u64::MAX as u128) as u64, Relaxed);
        result?;
        slot.acquire(!initialized_here)
    }

    /// Snapshot counters for one registration. Does not initialize the resource.
    pub fn stats(&self, name: &str) -> Option<ResourceStats> {
        let slot = self.slots.get(name)?;
        Some(ResourceStats {
            ready: slot.value.initialized(),
            initializations: slot.initializations.load(Relaxed),
            failures: slot.failures.load(Relaxed),
            acquisitions: slot.acquisitions.load(Relaxed),
            reuses: slot.reuses.load(Relaxed),
            wait_time: Duration::from_nanos(slot.wait_ns.load(Relaxed)),
        })
    }
}
