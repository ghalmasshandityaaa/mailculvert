//! Idle connections of one client.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};

use tokio::time::{Instant, sleep_until};

use super::{Connection, Origin};

/// Shorter than any common server's own limit, so that the server rarely closes first.
pub(super) const MAX_IDLE: Duration = Duration::from_secs(20);
pub(super) const MAX_PER_ORIGIN: usize = 4;

#[derive(Default)]
struct Idle {
    /// The most recently used last.
    connections: Vec<(Origin, Connection, Instant)>,
    has_reaper: bool,
}

#[derive(Default)]
pub(super) struct Pool(Mutex<Idle>);

impl Pool {
    fn idle(&self) -> MutexGuard<'_, Idle> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last used connection to this origin that is still open, as far as is known now.
    pub fn take(&self, origin: &Origin) -> Option<Connection> {
        let mut idle = self.idle();
        loop {
            let at = idle.connections.iter().rposition(|(o, ..)| o == origin)?;
            let (_, connection, since) = idle.connections.remove(at);
            if since.elapsed() < MAX_IDLE && connection.sender.is_ready() {
                return Some(connection);
            }
        }
    }

    pub fn put(self: &Arc<Self>, origin: Origin, connection: Connection) {
        let mut idle = self.idle();
        let same = idle.connections.iter().filter(|(o, ..)| *o == origin);
        if same.count() >= MAX_PER_ORIGIN {
            return;
        }
        idle.connections.push((origin, connection, Instant::now()));
        if !std::mem::replace(&mut idle.has_reaper, true) {
            tokio::spawn(reap(Arc::downgrade(self)));
        }
    }
}

/// Closes connections that nobody used for a while. Ends when none are left.
async fn reap(pool: Weak<Pool>) {
    loop {
        let next = {
            let Some(pool) = pool.upgrade() else { return };
            let mut idle = pool.idle();
            idle.connections
                .retain(|(_, _, since)| since.elapsed() < MAX_IDLE);
            let next = idle.connections.first().map(|(_, _, since)| *since);
            idle.has_reaper = next.is_some();
            next
        };
        let Some(since) = next else { return };
        sleep_until(since + MAX_IDLE).await;
    }
}
