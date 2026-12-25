//! Idle connections of one account.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};

use mailculvert_app::ports::TestStep;
use rustls::pki_types::ServerName;
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, sleep_until},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::{
    Login, SmtpAccount,
    connection::{Connection, Failure},
    connector::Connector,
};
use crate::base64;

/// Well under the five minutes after which a server may close (RFC 5321 section 4.5.3.2.7).
const MAX_IDLE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Idle {
    /// The most recently used last.
    connections: Vec<(Connection, Instant)>,
    has_reaper: bool,
}

pub(crate) struct Pool {
    account: SmtpAccount,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    connector: Arc<dyn Connector>,
    secrets: Vec<Zeroizing<String>>,
    /// One per connection in use. Idle ones never exceed what was in use at some time.
    permits: Semaphore,
    idle: Mutex<Idle>,
}

impl Pool {
    pub fn new(
        account: SmtpAccount,
        tls: Option<(TlsConnector, ServerName<'static>)>,
        connector: Arc<dyn Connector>,
    ) -> Self {
        let mut secrets = Vec::new();
        if let Some(
            Login::Password {
                username,
                password: secret,
            }
            | Login::OAuth2 {
                username,
                token: secret,
            },
        ) = &account.login
        {
            for text in [secret.as_str(), username] {
                secrets.push(Zeroizing::new(base64::encode(text.as_bytes())));
                secrets.push(Zeroizing::new(text.to_owned()));
            }
        }
        Self {
            permits: Semaphore::new(account.max_connections.get()),
            account,
            tls,
            connector,
            secrets,
            idle: Mutex::default(),
        }
    }

    pub fn secrets(&self) -> &[Zeroizing<String>] {
        &self.secrets
    }

    /// Waits until fewer than the allowed number of messages are on their way.
    pub async fn permit(&self) -> Option<SemaphorePermit<'_>> {
        // An error means closed, and nobody closes it.
        self.permits.acquire().await.ok()
    }

    pub async fn connect(&self, steps: &mut Vec<TestStep>) -> Result<Connection, Failure> {
        Connection::open(&self.account, self.tls.as_ref(), &*self.connector, steps).await
    }

    fn idle(&self) -> MutexGuard<'_, Idle> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An idle connection on which the server has been silent, as it should.
    pub async fn take_idle(&self) -> Option<Connection> {
        loop {
            let (mut connection, since) = self.idle().connections.pop()?;
            if since.elapsed() < MAX_IDLE && connection.is_quiet().await {
                return Some(connection);
            }
        }
    }

    /// Keeps the connection for the next message, unless it is in a state that nobody can know.
    pub fn put_back(self: &Arc<Self>, connection: Connection) {
        if !connection.is_reusable() {
            return;
        }
        let mut idle = self.idle();
        idle.connections.push((connection, Instant::now()));
        if !std::mem::replace(&mut idle.has_reaper, true) {
            tokio::spawn(reap(Arc::downgrade(self)));
        }
    }
}

/// Says goodbye to connections that nobody used for a while. Ends when none are left.
async fn reap(pool: Weak<Pool>) {
    loop {
        let (expired, next) = {
            let Some(pool) = pool.upgrade() else { return };
            let mut idle = pool.idle();
            let used = idle
                .connections
                .partition_point(|(_, since)| since.elapsed() >= MAX_IDLE);
            let expired: Vec<_> = idle.connections.drain(..used).collect();
            let next = idle.connections.first().map(|(_, since)| *since + MAX_IDLE);
            idle.has_reaper = next.is_some();
            (expired, next)
        };
        for (connection, _) in expired {
            connection.quit().await;
        }
        let Some(next) = next else { return };
        sleep_until(next).await;
    }
}
