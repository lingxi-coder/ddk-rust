//! Native coverage for settings' shallow parents and recursive policy drop-ins.

use futures::StreamExt;
use lingxi_core::host::{FileEvent, FileEventKind, FileSystem, FileWatchScope};
use platform_posix::PosixFileSystem;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

async fn next_for(
    stream: &mut Pin<Box<dyn futures_core::Stream<Item = FileEvent> + Send>>,
    path: &Path,
) -> FileEvent {
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let event = stream.next().await.expect("native watch must remain open");
            assert!(
                !event
                    .path
                    .components()
                    .any(|part| part.as_os_str() == "transcripts"),
                "unrelated descendants must not enter the scoped stream: {event:?}"
            );
            if event.path == path {
                return event;
            }
        }
    })
    .await
    .expect("selected path must produce a settled event")
}

#[tokio::test]
async fn scoped_watch_detects_atomic_settings_save_and_later_file_creation() {
    let temp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temp.path()).unwrap();
    let settings = root.join("settings.json");
    let local = root.join("settings.local.json");
    std::fs::write(&settings, "{}").unwrap();
    std::fs::create_dir_all(root.join("transcripts/nested")).unwrap();
    let fs = PosixFileSystem::new(root.clone());
    let mut stream = fs
        .watch_scoped(
            root.to_str().unwrap(),
            FileWatchScope {
                files: vec![settings.clone(), local.clone()],
                recursive_dirs: Vec::new(),
            },
        )
        .await
        .unwrap();
    // Let FSEvents attach its CFRunLoop source before the first mutation.
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::write(root.join("transcripts/nested/session.jsonl"), "ignored").unwrap();
    let staged = root.join("settings.json.tmp");
    std::fs::write(&staged, "{\"model\":\"updated\"}").unwrap();
    std::fs::rename(staged, &settings).unwrap();
    assert_eq!(
        next_for(&mut stream, &settings).await.kind,
        FileEventKind::Modified
    );
    std::fs::write(&local, "{}").unwrap();
    assert_eq!(
        next_for(&mut stream, &local).await.kind,
        FileEventKind::Created
    );
}

#[tokio::test]
async fn scoped_watch_arms_later_policy_dropins_and_observes_nested_atomic_save() {
    let temp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temp.path()).unwrap();
    let dropins = root.join("managed-settings.d");
    let managed = root.join("managed-settings.json");
    let fs = PosixFileSystem::new(root.clone());
    let mut stream = fs
        .watch_scoped(
            root.to_str().unwrap(),
            FileWatchScope {
                files: vec![managed.clone()],
                recursive_dirs: vec![dropins.clone()],
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::write(&managed, "{}").unwrap();
    assert_eq!(
        next_for(&mut stream, &managed).await.kind,
        FileEventKind::Created
    );
    let staged = root.join("staged-policies");
    std::fs::create_dir_all(staged.join("nested")).unwrap();
    std::fs::write(staged.join("nested/safety.json"), "{}").unwrap();
    std::fs::rename(staged, &dropins).unwrap();
    let policy = dropins.join("nested/safety.json");
    assert_eq!(
        next_for(&mut stream, &policy).await.kind,
        FileEventKind::Created
    );

    // Receiving that event proves the recursive registration preceded the
    // populated-directory reconciliation. Subsequent nested saves must work.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let staged_policy = dropins.join("nested/safety.json.tmp");
    std::fs::write(&staged_policy, "{\"disableAutoMode\":\"disable\"}").unwrap();
    std::fs::rename(staged_policy, &policy).unwrap();
    assert_eq!(
        next_for(&mut stream, &policy).await.kind,
        FileEventKind::Modified
    );
    let later = dropins.join("nested/later.json");
    std::fs::write(&later, "{}").unwrap();
    assert_eq!(
        next_for(&mut stream, &later).await.kind,
        FileEventKind::Created
    );
}
