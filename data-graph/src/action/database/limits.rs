//! Driver-independent result and queue limits, measured in encoded JSON bytes.
use super::DbResult;
use serde_json::Value;
#[cfg(any(feature = "action-db-scylla", feature = "action-db-supabase"))]
use std::sync::Arc;

pub(super) const MAX_ROWS: usize = 1000;
pub(super) const MAX_BYTES: usize = 4 * 1024 * 1024;
pub(super) const TOO_LARGE: &str = "database result exceeds 1000 rows or 4 MiB";

// Count encoded bytes without allocating a second copy of a result.
pub(super) fn encoded_size<T: serde::Serialize + ?Sized>(value: &T) -> DbResult<usize> {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            if self.0 > MAX_BYTES {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| TOO_LARGE)?;
    Ok(counter.0)
}

#[cfg(any(
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-scylla"
))]
pub(super) fn blob(bytes: &[u8], remaining: &mut usize) -> DbResult<Value> {
    if bytes.len() > remaining.saturating_sub(1) / 2 {
        return Err(TOO_LARGE);
    }
    let mut size = if bytes.is_empty() { 2 } else { 1 };
    for &byte in bytes {
        size += 2 + usize::from(byte >= 10) + usize::from(byte >= 100);
        if size > *remaining {
            return Err(TOO_LARGE);
        }
    }
    *remaining = remaining.checked_sub(size).ok_or(TOO_LARGE)?;
    Ok(Value::Array(bytes.iter().copied().map(Value::from).collect()))
}

#[cfg(any(feature = "action-db-scylla", feature = "action-db-supabase"))]
pub(super) type QueuedEvent = (Value, tokio::sync::OwnedSemaphorePermit);
#[cfg(any(feature = "action-db-scylla", feature = "action-db-supabase"))]
pub(super) fn queue_budget() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(2 * MAX_BYTES))
}

#[cfg(any(
    feature = "action-db-redis",
    feature = "action-db-mongodb",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase"
))]
pub(super) fn checked(value: Value) -> DbResult<Value> {
    encoded_size(&value)?;
    Ok(value)
}

#[cfg(all(test, feature = "action-db-sqlite"))]
#[test]
fn binary_budget_accounts_for_digits_and_separators() {
    let mut remaining = 12;
    assert_eq!(blob(&[0, 10, 255], &mut remaining).unwrap(), serde_json::json!([0, 10, 255]));
    assert_eq!(remaining, 2);
    assert_eq!(blob(&[0], &mut remaining), Err(TOO_LARGE));
    assert!(blob(&[], &mut remaining).is_ok());
    assert_eq!(remaining, 0);
    assert_eq!(encoded_size(&Value::String("x".repeat(MAX_BYTES - 2))), Ok(MAX_BYTES));
    assert_eq!(encoded_size(&Value::String("x".repeat(MAX_BYTES - 1))), Err(TOO_LARGE));
}
