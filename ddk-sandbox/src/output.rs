//! Bounded capture of a command's output.

use std::collections::VecDeque;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Reads a stream to its end but keeps only its start and its end, where a command prints what
/// it is doing and why it failed.
pub(crate) struct Capture<R> {
    source: R,
    half: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    dropped: usize,
}

impl<R: AsyncRead + Unpin> Capture<R> {
    pub(crate) fn new(source: R, limit: usize) -> Self {
        Self { source, half: limit / 2, head: Vec::new(), tail: VecDeque::new(), dropped: 0 }
    }

    /// Reads until the stream closes. What was read before this future is dropped is kept.
    pub(crate) async fn drain(&mut self) {
        let mut chunk = [0; 8192];
        while let Ok(read @ 1..) = self.source.read(&mut chunk).await {
            let (head, tail) =
                chunk[..read].split_at(read.min(self.half.saturating_sub(self.head.len())));
            self.head.extend_from_slice(head);
            self.tail.extend(tail);
            let excess = self.tail.len().saturating_sub(self.half);
            self.tail.drain(..excess);
            self.dropped += excess;
        }
    }

    /// The captured text and whether some of it was left out.
    pub(crate) fn finish(self) -> (String, bool) {
        let tail = Vec::from(self.tail);
        if self.dropped == 0 {
            let whole = [self.head, tail].concat();
            return (String::from_utf8_lossy(&whole).into_owned(), false);
        }
        let text = format!(
            "{}\n[{} bytes left out]\n{}",
            String::from_utf8_lossy(&self.head),
            self.dropped,
            String::from_utf8_lossy(&tail)
        );
        (text, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn captured(input: &[u8], limit: usize) -> (String, bool) {
        let mut capture = Capture::new(input, limit);
        capture.drain().await;
        capture.finish()
    }

    #[tokio::test]
    async fn short_output_is_kept_whole() {
        assert_eq!(captured(b"", 10).await, (String::new(), false));
        assert_eq!(captured(b"0123456789", 10).await, ("0123456789".into(), false));
        // A character across the boundary of the two halves stays whole.
        assert_eq!(captured("1234é678".as_bytes(), 10).await, ("1234é678".into(), false));
    }

    #[tokio::test]
    async fn long_output_keeps_both_ends() {
        let (text, truncated) = captured(b"start-0123456789-end", 8).await;
        assert!(truncated);
        assert_eq!(text, "star\n[12 bytes left out]\n-end");
        let long = vec![b'x'; 100_000];
        assert_eq!(captured(&long, 100).await.0.matches('x').count(), 100);
    }
}
