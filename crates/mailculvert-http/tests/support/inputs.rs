//! Sources and alerts of a site: the real use cases over the real store, with connectors that only pretend.

use std::sync::{Arc, Mutex, atomic::AtomicBool};

use mailculvert_alerts::{
    About, AlertStore as _, Alerts, Change, Channel, ChannelKind, ConditionKind, Configuration,
    ConfigurationChange, EventKind, GatewayMail, GatewayMessage, Incident, IncidentEvent,
    IncidentState, Outbound, Severity, Subject,
};
use mailculvert_app::{
    outcomes::{Call, OutcomeMail, OutcomeSender, Outcomes, Undelivered},
    ports::{BoxFuture, TestStatus, TestStep},
    sources::{
        AdmittedWebhook, InputSetChange, Quarantined, SourceHealth, SourceJournal as _,
        SourceKinds, SourceRecord, SourceStore as _, Sources, StoredSource, WebhookAnswer,
        WebhookRequest, Webhooks,
    },
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::*,
    submission::MessageClass,
};
use mailculvert_providers::egress::Egress;
use mailculvert_store::Store;
use mailculvert_testkit::{SeededEntropy, TestClock, fixture};
use serde_json::{Value, json};

use super::{Site, fixture_entry, random, workspace};

/// What the fake endpoint reads at most. More than the call of a provider may have.
pub const MAX_BODY: usize = 2 * 1024 * 1024;

struct Pretending;

impl SourceKinds for Pretending {
    fn test(&self, _: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>> {
        Box::pin(async {
            Ok(vec![TestStep {
                name: "connect",
                status: TestStatus::Passed,
                detail: "Connected.".to_owned(),
                duration: std::time::Duration::from_millis(3),
            }])
        })
    }

    fn health(&self) -> Vec<SourceHealth> {
        Vec::new()
    }

    fn refresh(&self) {}
}

impl Webhooks for Pretending {
    fn max_body(&self) -> u64 {
        MAX_BODY as u64
    }

    /// Only the sources 1, 2 and 3 are there.
    fn admit(
        &self,
        source: SourceId,
    ) -> BoxFuture<'_, Result<Box<dyn AdmittedWebhook>, WebhookAnswer>> {
        let known = [1, 2, 3].map(source_id).contains(&source);
        Box::pin(async move {
            known
                .then(|| Box::new(Pretending) as Box<dyn AdmittedWebhook>)
                .ok_or(WebhookAnswer::Unauthorized)
        })
    }
}

impl AdmittedWebhook for Pretending {
    /// The signature says what to answer.
    fn receive(self: Box<Self>, request: WebhookRequest) -> BoxFuture<'static, WebhookAnswer> {
        Box::pin(async move {
            match request.signature.as_deref() {
                Some("good") => WebhookAnswer::Accepted,
                Some("away") => WebhookAnswer::Unavailable,
                Some("refused") => WebhookAnswer::Refused(ErrorCode::SenderNotAuthorized),
                _ => WebhookAnswer::Unauthorized,
            }
        })
    }
}

impl GatewayMail for Pretending {
    fn submit<'a>(&'a self, _: GatewayMessage<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

/// What targets got: the calls, and the text of the mail.
#[derive(Default)]
pub struct Told {
    pub calls: Mutex<Vec<Value>>,
    pub mail: Mutex<Vec<String>>,
}

impl OutcomeSender for Told {
    /// `refused` in the URL says what the application does.
    fn call<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<(), Undelivered>> {
        let body = serde_json::from_slice(&call.body).unwrap();
        self.calls.lock().unwrap().push(body);
        let refuses = call.url.contains("refused");
        Box::pin(async move {
            let refused = Undelivered {
                text: "The application answered 500.".to_owned(),
                wait: None,
            };
            if refuses { Err(refused) } else { Ok(()) }
        })
    }

    fn mail<'a>(&'a self, mail: OutcomeMail<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        self.mail.lock().unwrap().push(mail.text);
        Box::pin(async { Ok(()) })
    }
}

pub struct Inputs {
    pub sources: Sources,
    pub webhooks: Arc<dyn Webhooks>,
    pub alerts: Arc<Alerts>,
    pub outcomes: Arc<Outcomes>,
    pub told: Arc<Told>,
    pub rest: Arc<AtomicBool>,
}

pub fn inputs(store: &Store, clock: Arc<TestClock>) -> Inputs {
    let shared = || Arc::new(store.clone());
    let hello = "mx.example.com".parse().unwrap();
    let outbound = Outbound::new(Egress::from_system().unwrap(), hello, Arc::new(Pretending));
    let entropy = Arc::new(SeededEntropy::new(12));
    let told = Arc::new(Told::default());
    let outcomes = Outcomes::new(
        shared(),
        Arc::clone(&told) as _,
        clock.clone(),
        Arc::new(SeededEntropy::new(13)),
    );
    Inputs {
        outcomes: Arc::new(outcomes),
        told,
        sources: Sources::new(
            shared(),
            shared(),
            Arc::new(Pretending),
            Arc::new(SeededEntropy::new(11)),
        ),
        webhooks: Arc::new(Pretending),
        alerts: Arc::new(Alerts::new(shared(), outbound.unwrap(), clock, entropy)),
        rest: Arc::new(AtomicBool::new(true)),
    }
}

pub fn source_id(n: u8) -> SourceId {
    SourceId::new(fixture::START, [n; 10])
}

pub fn channel_id(n: u8) -> AlertChannelId {
    AlertChannelId::new(fixture::START, [n; 10])
}

pub fn incident_id(n: u8) -> IncidentId {
    IncidentId::new(fixture::START, [n; 10])
}

impl Site {
    /// A source with a refused message, an alert channel and an open incident for tenant `n`, all named
    /// `canary-<n>`. Each call raises the versions of inputs and alerts by one.
    pub async fn connect(&self, n: u8) {
        let tenant = fixture::tenant(n);
        let name = format!("canary-{n}");
        let mut set = self.store.inputs().await.unwrap();
        let replaces = set.version;
        set.version += 1;
        set.sources.push(SourceRecord {
            id: source_id(n),
            tenant,
            kind: "rabbitmq".to_owned(),
            name: name.clone().try_into().unwrap(),
            settings:
                json!({ "host": "mq.example.com", "port": 5671, "tls": "verify", "username": "app",
                "virtual_host": "/", "queue": format!("mail-{n}") })
                .as_object()
                .unwrap()
                .clone(),
            secrets_set: vec!["password".to_owned()],
            senders: vec!["@example.com".parse().unwrap()],
            null_sender: false,
            classes: [MessageClass::Transactional].into(),
            max_size: 1000,
            max_recipients: 10,
            concurrency: 1,
            prefetch: 1,
            rate_per_second: None,
            enabled: true,
            paused: false,
            version: 1,
        });
        let password = Secret::new("secret-of-the-broker".to_owned());
        let change = InputSetChange {
            replaces,
            set,
            secrets: vec![(source_id(n), vec![("password", password)])],
        };
        let saved = self.store.save_inputs(change, vec![fixture_entry()]).await;
        saved.unwrap();
        let refused = Quarantined {
            source: source_id(n),
            tenant,
            position: Some(format!("canary-position-{n}").parse().unwrap()),
            code: ErrorCode::ValidationFailed,
            reason: "The subject is not valid.",
            size: 5,
            at: fixture::START,
        };
        self.store.quarantine(refused).await.unwrap();

        let old = self.store.configuration().await.unwrap();
        let mut configuration = Configuration {
            version: old.version + 1,
            ..old
        };
        configuration.channels.push(Channel {
            id: channel_id(n),
            scope: workspace(n),
            kind: ChannelKind::Gateway,
            name: name.clone().try_into().unwrap(),
            settings: json!({
                "workspace_id": tenant.workspace, "project_id": tenant.project,
                "environment": "production", "from": "alerts@example.com",
            })
            .as_object()
            .unwrap()
            .clone(),
            secrets_set: Vec::new(),
        });
        let change = ConfigurationChange {
            replaces: configuration.version - 1,
            configuration,
            secrets: Vec::new(),
        };
        let saved = self
            .store
            .save_configuration(change, vec![fixture_entry()])
            .await;
        saved.unwrap();
        self.incident(n, workspace(n), &name).await;
    }

    /// An open incident about an account in `scope`, which was told in the dashboard.
    pub async fn incident(&self, n: u8, scope: mailculvert_domain::permission::Scope, name: &str) {
        let incident = Incident {
            id: incident_id(n),
            rule: AlertRuleId::new(fixture::START, [n; 10]),
            rule_name: name.to_owned(),
            condition: ConditionKind::AccountUnhealthy,
            severity: Severity::Warning,
            about: About {
                subject: Subject::Account(fixture::account_id(n)),
                scope,
                shared_with: Vec::new(),
                name: name.to_owned(),
            },
            detail: "unhealthy".to_owned(),
            state: IncidentState::Open,
            opened_at: fixture::START,
            announced_at: Some(fixture::START),
            reminded_at: None,
            escalated_at: None,
            acknowledged_at: None,
            resolved_at: None,
            muted: false,
        };
        let opened = IncidentEvent {
            id: EventId::new(fixture::START, random()),
            incident: incident.id,
            at: fixture::START,
            kind: EventKind::Opened,
            actor: None,
            note: None,
            group: Some(EventId::new(fixture::START, random())),
            in_app: true,
        };
        let active = self.store.active(None).await.unwrap();
        let change = Change {
            replaces: active.and_then(|active| active.revision),
            becomes: EventId::new(fixture::START, random()),
            incidents: vec![incident],
            events: vec![opened],
            deliveries: Vec::new(),
            hours: Vec::new(),
        };
        self.store.save(change, None).await.unwrap();
    }
}
