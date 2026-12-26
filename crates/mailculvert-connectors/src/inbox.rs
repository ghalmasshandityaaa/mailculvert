//! Messages that a client library or a caller pushes, until the runner takes them.

use std::sync::Arc;

use tokio::sync::{Mutex, mpsc, watch};
use tokio_util::sync::CancellationToken;

/// What waits, or how much may.
#[derive(Clone, Copy, Default)]
pub(crate) struct Load {
    pub items: usize,
    pub bytes: u64,
}

pub(crate) struct Sender<T> {
    sender: mpsc::UnboundedSender<(T, u64)>,
    queued: Arc<watch::Sender<Load>>,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            queued: Arc::clone(&self.queued),
        }
    }
}

impl<T> Sender<T> {
    /// For what the source itself limits, such as unacknowledged messages. `false` once the inbox is gone.
    pub fn send(&self, item: T, bytes: u64) -> bool {
        self.queued.send_modify(|queued| {
            queued.items += 1;
            queued.bytes += bytes;
        });
        self.sender.send((item, bytes)).is_ok()
    }

    /// For what nothing limits. `false` when too much waits already, and the item is dropped. An item that is
    /// larger than the limit passes when it is the only one, so that it can be refused with a reason.
    pub fn offer(&self, item: T, bytes: u64, limit: Load) -> bool {
        let queued = *self.queued.borrow();
        let fits = queued.items == 0 || queued.bytes.saturating_add(bytes) <= limit.bytes;
        queued.items < limit.items && fits && self.send(item, bytes)
    }

    /// Returns when fewer bytes than this wait.
    #[cfg(feature = "mqtt")]
    pub async fn room(&self, bytes: u64) {
        let mut queued = self.queued.subscribe();
        // The sender is `self`, so this cannot fail.
        let _ = queued.wait_for(|queued| queued.bytes < bytes).await;
    }
}

pub(crate) struct Inbox<T> {
    receiver: Mutex<mpsc::UnboundedReceiver<(T, u64)>>,
    queued: Arc<watch::Sender<Load>>,
}

impl<T> Inbox<T> {
    pub fn new() -> (Sender<T>, Self) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let queued = Arc::new(watch::Sender::new(Load::default()));
        let inbox = Self {
            receiver: Mutex::new(receiver),
            queued: Arc::clone(&queued),
        };
        (Sender { sender, queued }, inbox)
    }

    /// Waits for one item and takes up to `max` of those that are there. Empty once `stop` is cancelled,
    /// `None` once `broken` is and nothing waits any more: what arrived before the break is still worked on.
    pub async fn take(
        &self,
        max: usize,
        stop: &CancellationToken,
        broken: &CancellationToken,
    ) -> Option<Vec<T>> {
        let mut receiver = self.receiver.lock().await;
        let first = tokio::select! {
            biased;
            () = stop.cancelled() => return Some(Vec::new()),
            first = receiver.recv() => first,
            () = broken.cancelled() => None,
        };
        let (first, mut bytes) = first?;
        let mut items = vec![first];
        while items.len() < max
            && let Ok((item, more)) = receiver.try_recv()
        {
            items.push(item);
            bytes += more;
        }
        self.queued.send_modify(|queued| {
            queued.items -= items.len();
            queued.bytes -= bytes;
        });
        Some(items)
    }

    /// How many items wait.
    pub fn len(&self) -> usize {
        self.queued.borrow().items
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn what_nobody_takes_is_limited_by_number_and_by_size() {
        let never = CancellationToken::new();
        let (sender, inbox) = Inbox::new();
        let limit = Load {
            items: 3,
            bytes: 10,
        };
        assert!(sender.offer("alone", 50, limit));
        assert!(!sender.offer("next to it", 1, limit));
        assert_eq!(inbox.take(9, &never, &never).await.unwrap(), ["alone"]);
        for item in ["a", "b", "c"] {
            assert!(sender.offer(item, 3, limit));
        }
        assert!(!sender.offer("one too many", 1, limit));
        assert_eq!(inbox.take(2, &never, &never).await.unwrap(), ["a", "b"]);
        assert!(!sender.offer("too large", 8, limit));
        assert!(sender.offer("d", 7, limit));
        assert_eq!(inbox.len(), 2);
    }
}
