use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::Notify;

const QUEUE_DEPTH: usize = 3;
const KEYFRAME_INTERVAL: Duration = Duration::from_millis(250);

pub(super) struct EncodedFrame {
    pub pts_us: u64,
    pub bytes: Bytes,
}

pub(super) struct VideoQueue {
    stream: Mutex<EncoderStream>,
    available: Notify,
}

struct EncoderStream {
    frames: VecDeque<EncodedFrame>,
    needs_idr: bool,
    last_request: Option<Instant>,
}

impl VideoQueue {
    pub(super) fn new() -> Self {
        Self {
            stream: Mutex::new(EncoderStream {
                frames: VecDeque::with_capacity(QUEUE_DEPTH),
                needs_idr: true,
                last_request: None,
            }),
            available: Notify::new(),
        }
    }

    pub(super) fn next_idr(&self) {
        let mut stream = self.stream.lock().unwrap();
        stream.frames.clear();
        stream.needs_idr = true;
    }

    fn keyframe_due(stream: &mut EncoderStream) -> bool {
        let now = Instant::now();
        if stream.needs_idr
            && stream
                .last_request
                .is_none_or(|last| now - last >= KEYFRAME_INTERVAL)
        {
            stream.last_request = Some(now);
            return true;
        }
        false
    }

    pub(super) fn take_keyframe_request(&self) -> bool {
        Self::keyframe_due(&mut self.stream.lock().unwrap())
    }

    /// The graph already normalized the access unit and attached its IDR flag.
    pub(super) fn accept(&self, bytes: Bytes, pts_us: u64, idr: bool) -> bool {
        let mut stream = self.stream.lock().unwrap();
        if stream.frames.len() == QUEUE_DEPTH {
            stream.frames.clear();
            stream.needs_idr = true;
        }
        if idr || !stream.needs_idr {
            stream.needs_idr = false;
            stream.frames.push_back(EncodedFrame { pts_us, bytes });
            self.available.notify_one();
            return false;
        }
        Self::keyframe_due(&mut stream)
    }

    pub(super) async fn receive(&self) -> EncodedFrame {
        loop {
            if let Some(frame) = self.stream.lock().unwrap().frames.pop_front() {
                return frame;
            }
            self.available.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn overload_discards_dependencies_and_accepts_the_next_idr() {
        let queue = VideoQueue::new();
        let data = Bytes::from_static(&[0, 0, 0, 1, 0x65]);
        assert!(queue.accept(data.clone(), 1, false));
        assert!(!queue.accept(data.clone(), 2, true));
        for pts in 3..=QUEUE_DEPTH as u64 + 2 {
            queue.accept(data.clone(), pts, false);
        }
        assert!(queue.stream.lock().unwrap().frames.is_empty());
        assert!(queue.stream.lock().unwrap().needs_idr);
        queue.accept(data, 12, true);
        assert_eq!(queue.receive().await.pts_us, 12);
    }
}
