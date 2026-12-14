use ddk_core::{ResourceError, ResourceRegistry};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};

#[tokio::test]
async fn concurrent_scopes_resolve_one_instance() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let app = ResourceRegistry::new().insert_lazy("db", move || {
        counter.fetch_add(1, SeqCst);
        async {
            tokio::task::yield_now().await;
            Ok::<_, ()>(String::from("shared"))
        }
    });
    let graph = app.clone().insert("other", 5u32);
    assert_eq!(app.get::<String>("db").unwrap_err(), ResourceError::NotReady);
    assert_eq!(app.resolve::<usize>("db").await.unwrap_err(), ResourceError::TypeMismatch);
    assert_eq!(calls.load(SeqCst), 0);
    let tasks = (0..64).map(|i| {
        let registry = if i % 2 == 0 { app.clone() } else { graph.clone() };
        tokio::spawn(async move { registry.resolve::<String>("db").await.unwrap() })
    });
    let handles = futures::future::join_all(tasks).await;
    let first = handles[0].as_ref().unwrap();
    assert!(handles.iter().all(|t| Arc::ptr_eq(first, t.as_ref().unwrap())));
    assert_eq!(calls.load(SeqCst), 1);
    let stats = app.stats("db").unwrap();
    assert_eq!((stats.initializations, stats.acquisitions, stats.reuses), (1, 64, 63));
    assert!(stats.ready);
    assert_eq!(app.get::<u32>("other").unwrap_err(), ResourceError::Missing);
}

#[tokio::test]
async fn failed_or_cancelled_factory_can_be_retried() {
    let calls = AtomicUsize::new(0);
    let db = ResourceRegistry::new().insert_lazy("db", move || {
        let i = calls.fetch_add(1, SeqCst);
        async move {
            match i {
                0 => Err("dsn:secret"),
                1 => std::future::pending().await,
                _ => Ok(42u32),
            }
        }
    });
    assert_eq!(db.resolve::<u32>("db").await.unwrap_err(), ResourceError::InitializationFailed);
    {
        let pending = db.resolve::<u32>("db");
        futures::pin_mut!(pending);
        assert!(futures::poll!(pending).is_pending());
    }
    assert_eq!(*db.resolve::<u32>("db").await.unwrap(), 42);
    let stats = db.stats("db").unwrap();
    assert_eq!((stats.initializations, stats.failures), (3, 1));
}

#[test]
fn graph_override_releases_only_its_own_resource() {
    let handle = Arc::new(String::from("graph"));
    let weak = Arc::downgrade(&handle);
    let app = ResourceRegistry::new().insert("name", String::from("app"));
    let graph = app.clone().insert_arc("name", handle);
    let value = graph.get::<String>("name").unwrap();
    let restricted = graph.without("name");
    assert!(!restricted.contains::<String>("name"));
    assert!(weak.upgrade().is_some());
    drop(value);
    assert!(weak.upgrade().is_none());
    assert_eq!(&*app.get::<String>("name").unwrap(), "app");
}
