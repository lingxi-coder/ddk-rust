use crate::{CancellationToken, OutputEvent};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

const EVENT_LIMIT: usize = 32;
const CONTROL_RESERVE: usize = 8;
const TEXT_UNIT_LIMIT: usize = 256 * 1024;

enum Pending {
    Text(Vec<u16>),
    Event(Box<OutputEvent>),
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<Pending>,
    text_units: usize,
    closed: bool,
    overloaded: bool,
}

/// A single-reader queue. The producer never waits for the reader.
pub(crate) struct TurnEvents {
    queue: Mutex<Queue>,
    ready: Notify,
    cancel: CancellationToken,
}

impl TurnEvents {
    pub(crate) fn new(cancel: CancellationToken) -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            ready: Notify::new(),
            cancel,
        }
    }

    pub(crate) fn text(&self, units: impl Iterator<Item = u16>) {
        let mut units = units.peekable();
        if units.peek().is_none() {
            return;
        }
        self.push(|queue| {
            let append = matches!(queue.pending.back(), Some(Pending::Text(_)));
            if !append {
                if queue.pending.len() >= EVENT_LIMIT - CONTROL_RESERVE {
                    return false;
                }
                queue.pending.push_back(Pending::Text(Vec::new()));
            }
            let remaining = TEXT_UNIT_LIMIT - queue.text_units;
            let Some(Pending::Text(text)) = queue.pending.back_mut() else {
                unreachable!("text entry was just selected or appended")
            };
            let old_len = text.len();
            text.extend(units.take(remaining + 1));
            let added = text.len() - old_len;
            if added > remaining {
                text.truncate(old_len);
                if !append {
                    queue.pending.pop_back();
                }
                return false;
            }
            queue.text_units += added;
            true
        });
    }

    pub(crate) fn event(&self, make: impl FnOnce() -> OutputEvent) {
        self.push(|queue| {
            if queue.pending.len() == EVENT_LIMIT {
                return false;
            }
            queue.pending.push_back(Pending::Event(Box::new(make())));
            true
        });
    }

    fn push(&self, push: impl FnOnce(&mut Queue) -> bool) {
        let mut queue = self.queue.lock().unwrap();
        if queue.closed || queue.overloaded || self.cancel.is_cancelled() {
            return;
        }
        let accepted = push(&mut queue);
        queue.overloaded = !accepted;
        drop(queue);
        if !accepted {
            self.cancel.cancel();
        }
        self.ready.notify_one();
    }

    pub(crate) async fn recv(&self) -> Option<Box<OutputEvent>> {
        loop {
            let notified = self.ready.notified();
            let pending = {
                let mut queue = self.queue.lock().unwrap();
                match queue.pending.pop_front() {
                    Some(pending) => {
                        if let Pending::Text(units) = &pending {
                            queue.text_units -= units.len();
                        }
                        Some(pending)
                    }
                    None if queue.closed => return None,
                    None => None,
                }
            };
            match pending {
                Some(Pending::Event(event)) => return Some(event),
                Some(Pending::Text(units)) => {
                    let text =
                        Utf16JsonProjection::root_string(String::from_utf16_lossy(&units), units)
                            .expect("the display text was decoded from these exact units");
                    return Some(Box::new(OutputEvent::Text { text }));
                }
                None => notified.await,
            }
        }
    }

    pub(crate) fn overloaded(&self) -> bool {
        self.queue.lock().unwrap().overloaded
    }

    fn close(&self) {
        self.queue.lock().unwrap().closed = true;
        self.ready.notify_one();
    }
}

/// Close the reader when the worker returns or unwinds.
pub(crate) struct EventProducer(pub(crate) Arc<TurnEvents>);

impl Drop for EventProducer {
    fn drop(&mut self) {
        self.0.close();
    }
}
