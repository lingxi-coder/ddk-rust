use std::sync::Mutex;

use data_media_codec::h264::AnnexB;
use tokio::sync::mpsc::{self, error::TrySendError};

const QUEUE_DEPTH: usize = 3;

pub(super) struct EncodedFrame {
    pub pts_us: i64,
    pub bytes: Vec<u8>,
}

pub(super) struct VideoQueue {
    frames: mpsc::Sender<EncodedFrame>,
    stream: Mutex<EncoderStream>,
}

struct EncoderStream {
    annex_b: AnnexB,
    needs_idr: bool,
}

impl VideoQueue {
    pub(super) fn new() -> (Self, mpsc::Receiver<EncodedFrame>) {
        let (frames, receiver) = mpsc::channel(QUEUE_DEPTH);
        let queue = Self {
            frames,
            stream: Mutex::new(EncoderStream {
                annex_b: AnnexB::default(),
                needs_idr: true,
            }),
        };
        (queue, receiver)
    }

    /// Return true when the encoder should provide a fresh keyframe.
    pub(super) fn accept(&self, data: &[u8], pts_us: i64, config_only: bool) -> bool {
        let mut stream = self.stream.lock().unwrap();
        if config_only {
            stream.annex_b.update_parameter_sets(data);
            return false;
        }
        let slot = match self.frames.try_reserve() {
            Ok(slot) => slot,
            Err(TrySendError::Full(())) => {
                // A dropped IDR may carry new decoder configuration. Keep it
                // even though the access unit cannot be queued.
                stream.annex_b.update_parameter_sets(data);
                stream.needs_idr = true;
                return true;
            }
            Err(TrySendError::Closed(())) => return false,
        };
        let needs_idr = stream.needs_idr;
        let Some(frame) = stream.annex_b.access_unit(data, needs_idr) else {
            return needs_idr;
        };
        if frame.idr {
            stream.needs_idr = false;
        }
        slot.send(EncodedFrame {
            pts_us,
            bytes: frame.bytes,
        });
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_an_idr_and_keeps_new_configuration_after_queue_loss() {
        let (queue, mut frames) = VideoQueue::new();
        let initial_config = [0, 0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 1];
        let idr = [0, 0, 1, 0x65, 3];
        let delta = [0, 0, 1, 0x61, 4];
        assert!(!queue.accept(&initial_config, 0, true));
        assert!(queue.accept(&delta, 1, false));
        assert!(!queue.accept(&idr, 2, false));
        for pts in 3..=QUEUE_DEPTH as i64 + 1 {
            assert!(!queue.accept(&delta, pts, false));
        }
        let dropped_idr = [0, 0, 0, 1, 0x67, 2, 0, 0, 1, 0x68, 2, 0, 0, 1, 0x65, 3];
        assert!(queue.accept(&dropped_idr, 10, false));
        for _ in 0..QUEUE_DEPTH {
            frames.try_recv().unwrap();
        }
        assert!(queue.accept(&delta, 11, false));
        assert!(frames.try_recv().is_err());
        assert!(!queue.accept(&idr, 12, false));
        let recovered = frames.try_recv().unwrap();
        assert_eq!(recovered.pts_us, 12);
        assert_eq!(
            recovered.bytes,
            [
                0, 0, 0, 1, 0x67, 2, 0, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3
            ]
        );
    }
}
