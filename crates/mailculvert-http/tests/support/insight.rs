//! Stands in for DNS, stored bodies, providers and the running process.

use std::{path::PathBuf, sync::Arc, time::Duration};

use bytes::Bytes;
use mailculvert_app::{
    events::WebhookEvent,
    insight::{Diagnosis, DomainCheck, EventCall, Insights, LogBuffer, MessageBodies, Parts},
    operate::StoredMessage,
    ports::{BoxFuture, PayloadReader, StoreError},
    storage::Address,
};
use mailculvert_domain::{quota::Provider, submission::DomainName};
use mailculvert_http::{EventReceiver, Rejection};
use mailculvert_metrics::{
    Application, BacklogLimit, Databases, Gauges, Meter, Metrics, MetricsAccess, MetricsParts,
    MetricsStore, MoveTarget, OpenError, Retention, Zone,
};
use mailculvert_store::{Db, Store};
use mailculvert_testkit::{SeededEntropy, TestClock, fixture};
use tokio_util::sync::CancellationToken;

use super::PassingProviders;

/// Every message is this one.
pub const MESSAGE: &str = "From: app@example.com\r\nSubject: canary-1\r\nMIME-Version: 1.0\r\n\
    Content-Type: text/html\r\n\r\n<p onclick=x>Hi</p><script>alert(1)</script><img src=https://x.example/a>";

struct Bodies;

struct Body(Option<Bytes>);

impl PayloadReader for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async { Ok(self.0.take()) })
    }
}

impl MessageBodies for Bodies {
    fn open<'a>(
        &'a self,
        _: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async {
            let body: Box<dyn PayloadReader> = Box::new(Body(Some(MESSAGE.into())));
            Ok(body)
        })
    }
}

struct Dns;

impl Diagnosis for Dns {
    fn diagnose<'a>(
        &'a self,
        _: &'a DomainName,
        _: &'a [String],
        _: &'a [Provider],
    ) -> BoxFuture<'a, DomainCheck> {
        Box::pin(async { DomainCheck::default() })
    }
}

/// Takes calls that say `genuine`.
pub struct Receiver;

impl EventReceiver for Receiver {
    fn receive<'a>(
        &'a self,
        _: &'a EventCall,
        _: &'a axum::http::HeaderMap,
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<WebhookEvent>, Rejection>> {
        Box::pin(async move {
            match body {
                b"genuine" => Ok(Vec::new()),
                b"later" => Err(Rejection::Unavailable),
                _ => Err(Rejection::Refused("not_authentic")),
            }
        })
    }
}

pub fn insights(
    store: &Store,
    logs: Arc<LogBuffer>,
    changes: mailculvert_app::admin::Changes,
) -> Insights {
    let shared = || Arc::new(store.clone());
    Insights::new(Parts {
        store: shared(),
        accounts: shared(),
        operations: shared(),
        events: shared(),
        bodies: Arc::new(Bodies),
        diagnosis: Arc::new(Dns),
        logs,
        entropy: Arc::new(SeededEntropy::new(11)),
        changes,
    })
}

struct Idle;

impl Gauges for Idle {
    fn read(&self) -> BoxFuture<'_, Application> {
        Box::pin(async { Application::default() })
    }
}

struct Files(PathBuf);

impl Databases for Files {
    fn prepare<'a>(
        &'a self,
        _: &'a MoveTarget,
        zone: &'a Zone,
    ) -> BoxFuture<'a, Result<(MetricsStore, Address), OpenError>> {
        Box::pin(async move {
            let store = open(self.0.join("other-metrics.db"), zone.clone(), 13).await;
            Ok((store, Address::Sqlite))
        })
    }
}

async fn open(path: PathBuf, zone: Zone, seed: u64) -> MetricsStore {
    let db = Db::sqlite(&path).await.unwrap();
    let entropy = SeededEntropy::new(seed);
    let store = MetricsStore::open(db, &zone, &entropy, fixture::START);
    store.await.unwrap()
}

/// Metrics with their consumer, connected.
pub async fn metrics(
    store: &Store,
    directory: PathBuf,
    clock: Arc<TestClock>,
    stopping: CancellationToken,
) -> MetricsAccess {
    let shared = || Arc::new(store.clone());
    let metrics = Arc::new(Metrics::new(
        shared(),
        clock.clone(),
        Retention::default(),
        BacklogLimit::default(),
    ));
    let (running, path) = (metrics.clone(), directory.join("metrics.db"));
    tokio::spawn(async move {
        let open = move |_| {
            let path = path.clone();
            let opened: BoxFuture<'static, _> =
                Box::pin(async move { Ok(open(path, Zone::utc(), 12).await) });
            opened
        };
        running.run(open, stopping).await;
    });
    while metrics.store().is_none() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let parts = MetricsParts {
        metrics,
        outbox: shared(),
        places: shared(),
        databases: Arc::new(Files(directory.clone())),
        accounts: shared(),
        providers: Arc::new(PassingProviders),
        gauges: Arc::new(Idle),
        zone: Zone::utc(),
        clock,
        entropy: Arc::new(SeededEntropy::new(14)),
    };
    MetricsAccess::new(parts, Meter::new(directory, fixture::START))
}
