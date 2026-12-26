//! Follows the settings in the database, so that a change in the dashboard counts in every gateway.

use std::{sync::Arc, time::Duration};

use mailculvert_app::settings::{LiveSettings, SettingsStore as _, Startup};
use mailculvert_domain::settings::Settings;
use mailculvert_smtp::server::{Server, ServerConfig};
use mailculvert_store::Store;
use tokio::sync::Notify;

use crate::{
    Fatal,
    logging::Logs,
    smtp::{Dispatch, SignIn, Sink},
};

const POLL: Duration = Duration::from_secs(2);

/// What a gateway starts with.
pub async fn load(store: &Store, startup: &Startup, logs: &Logs) -> Result<Followed, Fatal> {
    let stored = store.settings().await;
    let stored = stored.map_err(|error| Fatal::caused("the settings cannot be read", error))?;
    let settings = startup.apply(stored.settings);
    logs.keep(settings.retention.log_days);
    Ok(Followed {
        version: stored.version,
        live: settings.into(),
        changed: Arc::default(),
    })
}

/// Clones share it.
#[derive(Clone)]
pub struct Followed {
    version: i64,
    pub live: LiveSettings,
    /// Called after every change, for the clean-up.
    pub changed: Arc<Notify>,
}

/// For sessions that begin after it.
pub fn configure(server: &mut ServerConfig, settings: &Settings) {
    let (smtp, seconds) = (&settings.smtp, |n: u32| Duration::from_secs(n.into()));
    server.max_message_size = settings.delivery.max_message_bytes;
    server.max_sessions = smtp.max_sessions as usize;
    server.max_sessions_per_address = smtp.max_sessions_per_address as usize;
    server.sign_in_timeout = seconds(smtp.sign_in_timeout_seconds);
    server.command_timeout = seconds(smtp.command_timeout_seconds);
    server.data_timeout = seconds(smtp.data_timeout_seconds);
    server.message_timeout = seconds(smtp.message_timeout_seconds);
}

impl Followed {
    pub async fn follow(
        mut self,
        store: Store,
        startup: Startup,
        logs: Logs,
        server: Arc<Server<SignIn, Sink>>,
        dispatcher: Arc<Dispatch>,
    ) -> Result<(), Fatal> {
        loop {
            tokio::time::sleep(POLL).await;
            let stored = match store.settings().await {
                Ok(stored) if stored.version != self.version => stored,
                Ok(_) => continue,
                // The old ones go on. Everything else complains about the database too.
                Err(error) => {
                    tracing::warn!(event = "settings.not_read", %error);
                    continue;
                }
            };
            self.version = stored.version;
            let settings = startup.apply(stored.settings);
            logs.keep(settings.retention.log_days);
            server.configure(|config| configure(config, &settings));
            self.live.set(settings);
            // It may have more workers now.
            dispatcher.wake();
            self.changed.notify_one();
            tracing::info!(event = "settings.followed", version = stored.version);
        }
    }
}
