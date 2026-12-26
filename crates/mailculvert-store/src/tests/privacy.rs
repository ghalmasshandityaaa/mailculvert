//! Settings, what retention removes by them, the erasure of a person, and the import of a configuration.

use std::sync::Arc;

use mailculvert_app::{
    admin::AdminStore as _,
    configuration::{ConfigurationControl, ConfigurationFile, PlannedAction, PlannedKind},
    identity::{Refusal, Session, right},
    insight::InsightStore as _,
    operate::{Engine, Reason, Simulation, SimulationError},
    personal_data::{Elsewhere, ErasureOptions, FoundKind, PersonalData},
    ports::{AcceptRequest, Accepted, BoxFuture, DispatchStore as _},
    settings::{
        EffectKind, NewSettings, SettingsChange, SettingsControl, SettingsStore as _, Startup,
    },
};
use mailculvert_domain::{
    id::*,
    permission::{BuiltinRole, Scope},
    routing::Decision,
    settings::Settings,
    state::{JobState, RecipientOutcome},
    submission::*,
    time::Timestamp,
};
use serde_json::{Value, json};

use super::{
    canary::search,
    dispatch::release,
    operations::session,
    port::{Base, base},
    support::{Backend, NOW, Site, SystemEntropy, add_site, at, entry, exec, request, site},
};
use crate::{AuditCheck, Store, dialect::args};

const DAY: i64 = 86_400;

fn reason() -> Reason {
    Reason::parse("test").unwrap()
}

async fn save(store: &Store, change: impl FnOnce(&mut Settings)) {
    let before = store.settings().await.unwrap();
    let mut settings = before.settings;
    change(&mut settings);
    assert_eq!(settings.problems(), []);
    let new = NewSettings {
        based_on: before.version,
        settings,
        changed_by: "console".to_owned(),
        reason: reason(),
        now: NOW,
    };
    let saved = store.save_settings(new, entry("settings.change"));
    saved.await.unwrap();
}

/// Sends every waiting message of the site, which ends at this second.
async fn finish(site: &Site, second: i64) {
    for job in site.claim(at(second - 2), 100).await {
        let started = site.start(&job, at(second - 1)).await;
        let committing = site
            .store
            .mark_committing(job.lease, started.attempt, at(second - 1));
        committing.await.unwrap();
        let outcomes = vec![RecipientOutcome::Accepted; started.recipients.len()];
        let settled = site
            .store
            .settle_attempt(started.settlement(&outcomes, at(second)));
        settled.await.unwrap();
        let ended = release(job.lease, JobState::Done, at(second), at(second));
        site.store.release(ended).await.unwrap();
    }
}

async fn purge(store: &Store, now: Timestamp) -> u64 {
    let mut purged = 0;
    loop {
        match store.purge_expired(now, 100).await.unwrap() {
            0 => return purged,
            count => purged += count,
        }
    }
}

async fn ids(site: &Site, table: &str) -> Vec<String> {
    let rows = site
        .rows(format!("SELECT id FROM {table} ORDER BY id"), &[])
        .await;
    rows.iter()
        .map(|row| row.text("id").unwrap().to_owned())
        .collect()
}

// History ---------------------------------------------------------------------------------

pub async fn old_messages_go_unless_something_needs_them(backend: &Backend) {
    let site = site(backend).await;
    let old = site.submit(2).await;
    let repeated = {
        // Its key is good for as long as the record says.
        let mut parts = site.parts(1);
        parts.idempotency_key = Some("key".parse().unwrap());
        let mut request = request(parts);
        request.idempotency_expires_at = at(200 * DAY);
        let id = request.message_id;
        site.accept(request).await;
        id
    };
    let original = site.submit(1).await;
    finish(&site, 10).await;
    let recent = site.submit(1).await;
    finish(&site, 60 * DAY).await;
    let waiting = site.submit(1).await;
    // As a replay that waits: another message with the body of the original.
    let share = "UPDATE messages SET payload_id = (SELECT p FROM (SELECT payload_id AS p FROM messages WHERE id = ?) x)
                 WHERE id = ?";
    site.run(share, &args![original, waiting]).await;
    site.run(
        "UPDATE jobs SET state = 'held' WHERE message_id = ?",
        &args![waiting],
    )
    .await;

    purge(&site.store, at(89 * DAY)).await;
    assert_eq!(site.count("messages").await, 5, "nothing is 90 days old");
    purge(&site.store, at(91 * DAY)).await;
    let mut left = [repeated, waiting, recent].map(|id| id.to_string());
    left.sort();
    assert_eq!(ids(&site, "messages").await, left);
    for (table, column) in [
        ("recipients", "message_id"),
        ("attempts", "message_id"),
        ("jobs", "message_id"),
        ("message_events", "message_id"),
        ("message_authors", "message_id"),
    ] {
        let gone = format!("{table} WHERE {column} = '{old}' OR {column} = '{original}'");
        assert_eq!(site.count(&gone).await, 0, "{table}");
    }
    assert_eq!(site.count("submissions").await, 3);
    let bodies = "payloads WHERE body_enc IS NOT NULL";
    assert_eq!(site.count(bodies).await, 1, "the held message needs it");

    purge(&site.store, at(300 * DAY)).await;
    assert_eq!(ids(&site, "messages").await, [waiting.to_string()]);
    site.assert_quota_sums().await;
}

pub async fn two_gateways_remove_the_same_history(backend: &Backend) {
    let site = site(backend).await;
    for _ in 0..60 {
        site.submit(3).await;
    }
    finish(&site, 10).await;
    let waiting = site.submit(1).await;
    let now = at(91 * DAY);
    let accept = async {
        for _ in 0..10 {
            site.submit(1).await;
        }
    };
    let ((), _, _) = tokio::join!(accept, purge(&site.store, now), purge(&site.store, now));
    purge(&site.store, now).await;
    assert_eq!(site.count("messages").await, 11);
    assert_eq!(site.count("payloads").await, 11);
    assert_eq!(site.count("attempt_recipients").await, 0);
    assert_eq!(site.job(waiting).await.0, "queued");
}

pub async fn a_shorter_retention_deletes_what_its_preview_counted(backend: &Backend) {
    let site = site(backend).await;
    for age in [80, 50, 20, 5] {
        site.submit(1).await;
        finish(&site, (100 - age) * DAY).await;
    }
    let now = at(100 * DAY);
    let sign_in = "INSERT INTO login_events (id, at, method, succeeded, source_ip)
                   VALUES (?, ?, 'password', 0, '192.0.2.1')";
    for age in [80, 8, 1] {
        let time = at((100 - age) * DAY);
        let id = EventId::new(time, [1; 10]);
        site.run(sign_in, &args![id, time]).await;
    }
    purge(&site.store, now).await;
    assert_eq!(site.count("messages").await, 4);

    let mut shorter = Settings::default();
    shorter.retention.body_days = 10;
    shorter.retention.history_days = 30;
    shorter.retention.sign_in_days = 7;
    let effects = site.store.effects(&shorter, now).await.unwrap();
    let effect = |kind| {
        let effect = effects.iter().find(|effect| effect.kind == kind);
        effect.map_or(0, |effect| effect.count)
    };
    let counts = async || {
        [
            site.count("payloads WHERE body_enc IS NOT NULL").await,
            site.count("messages").await,
            site.count("login_events").await,
        ]
    };
    let before = counts().await;
    save(&site.store, |settings| *settings = shorter.clone()).await;
    purge(&site.store, now).await;
    let after = counts().await;
    let deleted = [0, 1, 2].map(|i| u64::try_from(before[i] - after[i]).unwrap());
    let promised = [
        effect(EffectKind::BodiesDeleted),
        effect(EffectKind::MessagesDeleted),
        effect(EffectKind::SignInsDeleted),
    ];
    assert_eq!(deleted, promised);
    assert_eq!(
        deleted,
        [1, 2, 2],
        "the bodies of the first two went before"
    );
    assert_eq!(site.store.effects(&shorter, now).await.unwrap(), []);
}

pub async fn one_of_two_changes_of_the_settings_wins(backend: &Backend) {
    let site = site(backend).await;
    let change = |days| {
        let mut settings = Settings::default();
        settings.retention.body_days = days;
        let new = NewSettings {
            based_on: 0,
            settings,
            changed_by: "console".to_owned(),
            reason: reason(),
            now: NOW,
        };
        site.store.save_settings(new, entry("settings.change"))
    };
    let (one, other) = tokio::join!(change(5), change(6));
    assert_eq!(u8::from(one.is_ok()) + u8::from(other.is_ok()), 1);
    let stored = site.store.settings().await.unwrap();
    assert_eq!(stored.version, 1);
    let audited = "audit_entries WHERE action = 'settings.change'";
    assert_eq!(site.count(audited).await, 1);
}

// Audit trail -----------------------------------------------------------------------------

pub async fn the_audit_trail_holds_after_its_beginning_went(backend: &Backend) {
    let site = site(backend).await;
    let record = async |day: i64, count: usize| {
        let entries = (0..count).map(|_| {
            let mut entry = entry("old");
            entry.at = at(day * DAY);
            entry
        });
        site.store.record(entries.collect()).await.unwrap();
    };
    let intact = async |entries: i64| {
        let expected = AuditCheck::Intact {
            entries: entries.unsigned_abs(),
        };
        assert_eq!(site.store.verify_audit().await.unwrap(), expected);
    };
    record(1, 1200).await;
    record(700, 3).await;
    // An older entry behind a newer one stays until its turn comes.
    record(2, 1).await;
    let all = site.count("audit_entries").await;
    intact(all).await;
    purge(&site.store, at(740 * DAY)).await;
    assert_eq!(site.count("audit_entries").await, 4);
    intact(4).await;
    let check = site.store.check_chain(at(740 * DAY)).await.unwrap();
    assert_eq!(check.removed_until, Some(at(DAY)));
    record(741, 1).await;
    intact(5).await;

    // Whoever removes entries by hand cannot make the start fit.
    let start = &site.rows("SELECT seq FROM audit_start", &[]).await[0];
    let start = start.int("seq").unwrap();
    for (forge, repair) in [
        (
            "UPDATE audit_start SET seq = seq + 1",
            "UPDATE audit_start SET seq = seq - 1",
        ),
        (
            "UPDATE audit_start SET removed_until = removed_until + 1",
            "UPDATE audit_start SET removed_until = removed_until - 1",
        ),
    ] {
        site.run(forge, &[]).await;
        let found = site.store.verify_audit().await.unwrap();
        assert!(matches!(found, AuditCheck::Broken { .. }), "{forge}");
        assert!(site.store.purge_expired(at(5000 * DAY), 100).await.is_err());
        site.run(repair, &[]).await;
        intact(5).await;
    }

    // The last one always stays, so that the next one has something to go on from.
    purge(&site.store, at(5000 * DAY)).await;
    assert_eq!(site.count("audit_entries").await, 1);
    record(5001, 2).await;
    intact(3).await;
    site.run("DELETE FROM audit_entries WHERE seq = ?", &args![start + 5])
        .await;
    let found = site.store.verify_audit().await.unwrap();
    assert!(matches!(found, AuditCheck::Broken { .. }));
}

pub async fn a_walk_during_the_removal_is_no_false_alarm(backend: &Backend) {
    let site = site(backend).await;
    for day in 0..6 {
        let entries = (0..400).map(|_| {
            let mut entry = entry("old");
            entry.at = at(day * DAY);
            entry
        });
        site.store.record(entries.collect()).await.unwrap();
    }
    let walks = async {
        for _ in 0..12 {
            let found = site.store.verify_audit().await.unwrap();
            assert!(matches!(found, AuditCheck::Intact { .. }), "{found:?}");
        }
    };
    let removal = async {
        for day in 0..6 {
            purge(&site.store, at((731 + day) * DAY)).await;
        }
    };
    tokio::join!(walks, removal);
    assert_eq!(site.count("audit_entries").await, 1);
}

// Erasure ---------------------------------------------------------------------------------

struct Office {
    base: Base,
    site: Site,
    admin: Session,
    data: PersonalData,
}

async fn office(backend: &Backend) -> Office {
    let base = base(backend).await;
    let site = add_site(&base.store).await;
    let admin = session(&base, 1, BuiltinRole::SuperAdmin, Scope::Instance).await;
    Office {
        data: PersonalData::new(Arc::new(base.store.clone()), Arc::new(SystemEntropy)),
        base,
        site,
        admin,
    }
}

const PERSON: &str = "Dewi.Canary@person.example";

impl Office {
    fn scope(&self) -> Scope {
        Scope::Workspace {
            workspace: self.site.tenant.workspace,
        }
    }

    fn request(&self, sender: &str, recipients: &[&str]) -> AcceptRequest {
        let addresses: Vec<EmailAddress> = recipients
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        let parts = SubmissionParts {
            sender: sender.to_owned().try_into().unwrap(),
            recipients: addresses.try_into().unwrap(),
            ..self.site.parts(1)
        };
        let mut request = request(parts);
        request.external_message_id = Some(format!("<{sender}.1@client.example>"));
        let names = |text: &&str| text.eq_ignore_ascii_case(PERSON);
        let is_own = recipients.iter().chain([&sender]).any(names);
        request.external_request_id = is_own.then(|| PERSON.to_owned());
        request
    }

    async fn submit(&self, sender: &str, recipients: &[&str]) -> MessageId {
        let request = self.request(sender, recipients);
        let id = request.message_id;
        let accepted = self.site.accept(request).await;
        assert!(matches!(accepted, Accepted::Created { .. }), "{accepted:?}");
        id
    }

    async fn erase(&self, options: ErasureOptions) -> mailculvert_app::personal_data::Erasure {
        let scope = self.scope();
        let proof = self
            .admin
            .caller
            .authorize(right::PersonalDataManage, scope)
            .unwrap();
        let erased = self.data.erase(&proof, PERSON, options, reason());
        erased.await.unwrap()
    }
}

pub async fn an_erased_person_is_nowhere(backend: &Backend) {
    let office = office(backend).await;
    let site = &office.site;
    let sql = r#"UPDATE credentials SET allowed_senders = '["@sender.example","@person.example"]'"#;
    site.run(sql, &[]).await;
    let lower = PERSON.to_ascii_lowercase();
    let other = "other@person.example";
    let received = office.submit("app@sender.example", &[other, PERSON]).await;
    let sent = office.submit(PERSON, &[other]).await;
    let untouched = office.submit("app@sender.example", &[other]).await;
    finish(site, 10).await;
    let waiting = office.submit("app@sender.example", &[&lower]).await;
    site.suppress(&PERSON.parse().unwrap()).await;
    let scope = office.scope();
    let caller = &office.admin.caller;
    let proof = caller.authorize(right::PersonalDataManage, scope).unwrap();

    let found = office.data.find(&proof, &lower).await.unwrap();
    let count = |kind| {
        let found = found.found.iter().find(|found| found.kind == kind);
        found.map_or(0, |found| found.count)
    };
    assert_eq!(count(FoundKind::MessagesReceived), 2);
    assert_eq!(count(FoundKind::MessagesSent), 1);
    assert_eq!(count(FoundKind::MessageContents), 3);
    assert_eq!(count(FoundKind::Suppressions), 1);
    assert_eq!((found.waiting.messages, found.waiting.with_others), (1, 0));
    assert_eq!(found.elsewhere, Vec::<Elsewhere>::new());

    let mut export = office.data.export(&proof, PERSON).await.unwrap();
    assert_eq!(export.suppressions.len(), 1);
    let page = export.next_page().await.unwrap();
    assert_eq!(page.len(), 3);
    assert!(!format!("{page:?}").contains("other@"));
    assert_eq!(page.iter().filter(|m| m.is_author).count(), 1);
    assert!(export.next_page().await.unwrap().is_empty());

    let keep = ErasureOptions {
        cancel_waiting: false,
        do_not_mail: true,
    };
    let erased = office.erase(keep).await;
    assert!(erased.complete);
    assert_eq!((erased.messages, erased.waiting), (2, 1));
    assert_eq!(erased.suppressions, 1);
    // The message that waits still knows where it goes.
    let id = &site
        .rows(
            "SELECT id FROM recipients WHERE message_id = ?",
            &args![waiting],
        )
        .await[0];
    let address = site.address(id.parse("id").unwrap()).await;
    assert_eq!(address.as_str(), lower);
    let bodies = "payloads WHERE body_enc IS NOT NULL";
    assert_eq!(site.count(bodies).await, 2, "of {waiting} and {untouched}");
    // Another one is refused.
    let request = office.request("app@sender.example", &[&lower]);
    let refused = site.accept(request).await;
    assert!(matches!(refused, Accepted::Suppressed), "{refused:?}");

    // The rest goes once it has ended. Nothing in the files tells of the person then, except what refuses mail.
    let cancel = ErasureOptions {
        cancel_waiting: true,
        do_not_mail: false,
    };
    let erased = office.erase(cancel).await;
    assert_eq!((erased.cancelled, erased.waiting), (1, 0));
    assert_eq!(erased.messages, 1);
    assert_eq!(site.count("messages").await, 4, "the counts stay");
    let sql = "SELECT * FROM messages WHERE id = ?";
    for id in [received, sent, waiting] {
        let row = &site.rows(sql, &args![id]).await[0];
        let submission = site.store.open_envelope(row, id).unwrap();
        let text = serde_json::to_string(&submission).unwrap().to_lowercase();
        assert!(!text.contains("canary"), "{text}");
        assert!(text.contains("erased"), "{text}");
    }
    // Its other recipient is somebody else.
    let row = &site.rows(sql, &args![received]).await[0];
    let submission = site.store.open_envelope(row, received).unwrap();
    let recipients = submission.parts().recipients.as_slice();
    assert_eq!(recipients[0].as_str(), other);
    let mut again = office.data.export(&proof, PERSON).await.unwrap();
    assert!(again.next_page().await.unwrap().is_empty());

    if let Some(directory) = files(backend) {
        let mac = crate::cipher::address_mac(
            &office.base.keyring,
            site.tenant.workspace,
            &PERSON.parse().unwrap(),
        );
        let searched = [PERSON, lower.as_str(), mac.as_str(), "sender.example"];
        let found = search(directory, &searched);
        assert_eq!(found[..3], [0, 0, 0]);
        assert!(found[3] > 0, "the search can find something");
    }
    let audited = "audit_entries WHERE after_value LIKE '%anary%' OR before_value LIKE '%anary%'
                   OR resource LIKE '%anary%'";
    assert_eq!(site.count(audited).await, 0);
    assert!(matches!(
        site.store.verify_audit().await.unwrap(),
        AuditCheck::Intact { .. }
    ));
}

fn files(backend: &Backend) -> Option<&std::path::Path> {
    #[allow(
        irrefutable_let_patterns,
        reason = "there are others with the feature `containers`"
    )]
    if let Backend::Sqlite(directory) = backend {
        Some(directory.path())
    } else {
        None
    }
}

// Import ----------------------------------------------------------------------------------

struct Idle;

impl Engine for Idle {
    fn announce(&self, _: Option<Timestamp>) {}

    fn simulate(&self, _: Simulation) -> BoxFuture<'_, Result<Vec<Decision>, SimulationError>> {
        unreachable!("an import simulates nothing")
    }
}

pub async fn a_configuration_moves_as_a_whole_or_not_at_all(backend: &Backend) {
    let from = office(backend).await;
    let to = office(backend).await;
    let control = |office: &Office| {
        let store = Arc::new(office.base.store.clone());
        ConfigurationControl::new(store, Arc::new(Idle), Arc::new(SystemEntropy))
    };
    // They are found by name, and here the names of the fixture are identifiers.
    for (office, name) in [(&from, "staging"), (&to, "production")] {
        let sql = "UPDATE projects SET name = 'Shop'";
        exec(&office.base.store, sql, &[]).await;
        exec(
            &office.base.store,
            "UPDATE routing_policies SET name = ?",
            &args![name],
        )
        .await;
    }
    let sql = r#"UPDATE accounts SET name = 'Relay',
                   settings = '{"host":"smtp.example","port":587,"tls":"starttls","username":"app"}'"#;
    exec(&from.base.store, sql, &[]).await;
    save(&from.base.store, |settings| {
        settings.retention.body_days = 7
    })
    .await;
    let owner = mailculvert_domain::quota::LimitOwner::Account(from.site.account);
    let (unit, period) = (
        mailculvert_domain::quota::Unit::Messages,
        mailculvert_domain::quota::Period::Hour,
    );
    super::support::add_limit(&from.base.store, owner, unit, 100, period).await;

    let (own, theirs) = (&from.admin.caller, &to.admin.caller);
    let own = own
        .authorize(right::SettingsManage, Scope::Instance)
        .unwrap();
    let theirs = theirs
        .authorize(right::SettingsManage, Scope::Instance)
        .unwrap();
    let file = control(&from).export(&own).await.unwrap();
    let file = serde_json::to_value(file).unwrap();
    let text = file.to_string();
    assert!(!text.contains("correct horse"), "no secret");
    let parse = |file: &Value| serde_json::from_value::<ConfigurationFile>(file.clone()).unwrap();

    let importing = control(&to);
    let state = async || {
        let mut state = Vec::new();
        for table in [
            "accounts",
            "routing_policies",
            "routing_policy_versions",
            "quota_limits",
            "setting_versions",
            "audit_entries",
        ] {
            state.push(to.site.count(table).await);
        }
        state
    };
    let before = state().await;
    // One wrong entry in every part, and all are named.
    let mut wrong = file.clone();
    wrong["settings"]["retention"]["body_days"] = json!(0);
    wrong["policies"][0]["document"]["pools"] = json!([]);
    wrong["limits"][0]["cap"] = json!(0);
    let refused = importing.preview(&theirs, parse(&wrong)).await;
    let Err(Refusal::Invalid(errors)) = refused else {
        panic!("not refused: {refused:?}");
    };
    let paths: Vec<_> = errors.iter().map(|error| error.path.as_str()).collect();
    assert!(paths.contains(&"settings.retention.body_days"), "{paths:?}");
    assert!(paths.contains(&"limits[0]"), "{paths:?}");
    // A policy is checked last, in the transaction that has written everything before it.
    let mut wrong = file.clone();
    wrong["policies"][0]["document"]["pools"] = json!([]);
    let plan = importing.preview(&theirs, parse(&wrong)).await;
    let Err(Refusal::Invalid(errors)) = plan else {
        panic!("not refused: {plan:?}");
    };
    assert!(errors[0].path.starts_with("policies[0].document."));
    assert_eq!(state().await, before);

    let plan = importing.preview(&theirs, parse(&file)).await.unwrap();
    assert_eq!(state().await, before, "a preview changes nothing");
    let made = |kind| {
        let items = plan.items.iter().filter(|item| item.kind == kind);
        items.map(|item| item.action).collect::<Vec<_>>()
    };
    assert_eq!(made(PlannedKind::Settings), [PlannedAction::Change]);
    assert_eq!(made(PlannedKind::Account), [PlannedAction::Create]);
    assert_eq!(made(PlannedKind::Policy), [PlannedAction::Create]);
    assert_eq!(made(PlannedKind::Limit), [PlannedAction::Create]);
    let stale = importing.import(&theirs, parse(&wrong), &plan.fingerprint, reason());
    assert!(matches!(stale.await, Err(Refusal::Stale)));
    let done = importing.import(&theirs, parse(&file), &plan.fingerprint, reason());
    done.await.unwrap();
    let after = state().await;
    let added: Vec<_> = after.iter().zip(&before).map(|(a, b)| a - b).collect();
    assert_eq!(added, [1, 1, 1, 1, 1, 5]);
    let stored = to.base.store.settings().await.unwrap();
    assert_eq!(stored.settings.retention.body_days, 7);
    let draft = "accounts WHERE state = 'draft' AND secret_enc IS NULL AND name = 'Relay'";
    assert_eq!(to.site.count(draft).await, 1);
    // The same file again has nothing left to do.
    let again = importing.preview(&theirs, parse(&file)).await.unwrap();
    let is_kept =
        |item: &mailculvert_app::configuration::Planned| item.action == PlannedAction::Keep;
    assert!(again.items.iter().all(is_kept), "{again:?}");
}

pub async fn going_back_is_a_new_version(backend: &Backend) {
    let office = office(backend).await;
    let store = Arc::new(office.base.store.clone());
    let control = SettingsControl::new(store, Startup::default(), Arc::new(SystemEntropy));
    let caller = &office.admin.caller;
    let proof = caller
        .authorize(right::SettingsManage, Scope::Instance)
        .unwrap();
    let values = |value: Value| SettingsChange::Values(value.as_object().unwrap().clone());
    let shorter = || values(json!({ "retention": { "body_days": 7 } }));
    let changed = control
        .change(&proof, 0, shorter(), reason())
        .await
        .unwrap();
    assert_eq!(changed.version, 1);
    let stale = control.change(&proof, 0, shorter(), reason()).await;
    assert!(matches!(stale, Err(Refusal::Stale)));
    let back = control.change(&proof, 1, SettingsChange::Version(0), reason());
    let back = back.await.unwrap();
    assert_eq!((back.version, back.settings), (2, Settings::default()));
    let versions = control.versions(&proof, None, 10).await.unwrap();
    assert_eq!(versions.len(), 2);
    let paths: Vec<_> = versions
        .iter()
        .map(|(_, differences)| differences[0].path.as_str())
        .collect();
    assert_eq!(paths, ["retention.body_days", "retention.body_days"]);
}
