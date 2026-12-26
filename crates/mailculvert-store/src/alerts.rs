//! Configuration, incidents and notices of the alerting. `mailculvert_alerts::MemoryAlertStore` is the reference
//! for what each method means.

use std::collections::{BTreeMap, BTreeSet};

use mailculvert_alerts::{
    About, ActiveState, AlertStore, Change, Configuration, ConfigurationChange, Delivery,
    Destination, Hour, InAppNotice, Incident, IncidentCursor, IncidentEvent, IncidentFilter,
    Member, Revision, SendingServer, Viewer,
};
use mailculvert_app::{
    admin::{Changing, Reading},
    identity::{Actor, AuditEntry, without_second_factor},
    ports::StoreError,
    sources::StoredSecrets,
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{AlertChannelId, EventId, IncidentId, InstanceId, WorkspaceId},
    permission::{Permission, Scope, ScopeColumns},
    submission::EmailAddress,
    time::Timestamp,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    Store,
    admin::json,
    audit::{actor_parts, audited},
    cipher::{DAMAGED, address_mac},
    db::{End, transact},
    dialect::{Arg, Dialect, Row, Tx, args, marks},
    directory::grants_within,
    error::Fault,
    identity::{USER, second_factor_rule},
    scope::Place,
    signed,
};

/// The one row of `alert_settings`.
const SETTINGS: &str = "alerts";
const INCIDENT: Place = Place {
    workspace: "i.workspace_id",
    project: "i.project_id",
    environment: "i.environment",
    resource: |_| Some("i.resource_id = ?"),
};
const DELIVERY: Place = Place {
    workspace: "d.workspace_id",
    project: "d.project_id",
    environment: "d.environment",
    resource: |_| None,
};
/// Everything that [`mailculvert_alerts::Subject::permission`] can ask for.
const PERMISSIONS: [Permission; 5] = [
    Permission::MessageRead,
    Permission::MetricsRead,
    Permission::ProviderRead,
    Permission::QuotaRead,
    Permission::RouteRead,
];

/// What a type without its own text form is called in JSON.
fn code<T: Serialize>(value: T) -> Result<String, Fault> {
    match serde_json::to_value(value) {
        Ok(Value::String(code)) => Ok(code),
        _ => Err(Fault::corrupt("code")),
    }
}

fn read_code<T: DeserializeOwned>(row: &Row, column: &'static str) -> Result<T, Fault> {
    let code = Value::String(row.text(column)?.to_owned());
    serde_json::from_value(code).map_err(|_| Fault::corrupt(column))
}

fn scope(row: &Row, resource: Option<&'static str>) -> Result<Scope, Fault> {
    let columns = ScopeColumns {
        workspace: row.opt_parse("workspace_id")?,
        project: row.opt_parse("project_id")?,
        environment: row.opt_parse("environment")?,
        resource: resource
            .map(|column| row.opt_parse(column))
            .transpose()?
            .flatten(),
    };
    columns
        .try_into()
        .map_err(|_| Fault::corrupt("alert scope"))
}

const fn context<'a>(
    table: &'static str,
    column: &'static str,
    row: &'a (dyn std::fmt::Display + 'a),
) -> FieldContext<'a> {
    FieldContext {
        table,
        column,
        row,
        tenant: Tenant::Instance,
    }
}

/// Adds rows, or replaces those with the same `id`, which is the first column.
async fn put<const N: usize>(
    tx: &mut Tx,
    table: &'static str,
    columns: [&'static str; N],
    rows: &[[Arg<'_>; N]],
) -> Result<(), Fault> {
    let replace = tx.dialect().replace_rows(&columns[..1], &columns[1..]);
    for chunk in rows.chunks(100) {
        let values = vec![format!("({})", marks(N)); chunk.len()].join(", ");
        let sql = format!(
            "INSERT INTO {table} ({}) VALUES {values} {replace}",
            columns.join(", ")
        );
        tx.execute(sql, chunk.as_flattened()).await?;
    }
    Ok(())
}

/// The incidents `i` that somebody may see, as `Viewer::view` decides.
fn visible(viewer: &Viewer, arguments: &mut Vec<Arg<'_>>) -> String {
    let mut any = Vec::new();
    for permission in PERMISSIONS {
        let holding = viewer
            .0
            .iter()
            .filter(|(_, held)| held.contains(permission));
        let scopes: Vec<Scope> = holding.map(|(scope, _)| *scope).collect();
        if scopes.is_empty() {
            continue;
        }
        arguments.push(permission.as_str().into());
        let mut condition = INCIDENT.within(&scopes, arguments);
        let users = scopes.iter().map(|scope| ScopeColumns::from(*scope));
        let users: BTreeSet<_> = users.filter_map(|columns| columns.workspace).collect();
        if !users.is_empty() {
            condition += &format!(
                " OR EXISTS (SELECT 1 FROM alert_incident_shares s WHERE s.incident_id = i.id
                    AND s.workspace_id IN ({}))",
                marks(users.len())
            );
            arguments.extend(users.into_iter().map(Arg::from));
        }
        any.push(format!("(i.permission = ? AND ({condition}))"));
    }
    if any.is_empty() {
        "1 = 0".to_owned()
    } else {
        format!("({})", any.join(" OR "))
    }
}

/// `rows` have every column of `alert_incidents`.
async fn read_incidents(tx: &mut Tx, rows: &[Row]) -> Result<Vec<Incident>, Fault> {
    let mut incidents = rows
        .iter()
        .map(|row| {
            Ok(Incident {
                id: row.parse("id")?,
                rule: row.parse("rule_id")?,
                rule_name: row.text("rule_name")?.to_owned(),
                condition: read_code(row, "condition_kind")?,
                severity: read_code(row, "severity")?,
                about: About {
                    subject: row.json("subject")?,
                    scope: scope(row, Some("resource_id"))?,
                    shared_with: Vec::new(),
                    name: row.text("name")?.to_owned(),
                },
                detail: row.text("detail")?.to_owned(),
                state: read_code(row, "state")?,
                opened_at: row.time("opened_at")?,
                announced_at: row.opt_time("announced_at")?,
                reminded_at: row.opt_time("reminded_at")?,
                escalated_at: row.opt_time("escalated_at")?,
                acknowledged_at: row.opt_time("acknowledged_at")?,
                resolved_at: row.opt_time("resolved_at")?,
                muted: row.flag("muted")?,
            })
        })
        .collect::<Result<Vec<_>, Fault>>()?;
    for chunk in incidents.chunks_mut(500) {
        let ids: Vec<Arg<'_>> = chunk.iter().map(|incident| incident.id.into()).collect();
        let sql = format!(
            "SELECT incident_id, workspace_id FROM alert_incident_shares WHERE incident_id IN ({})
             ORDER BY incident_id, workspace_id",
            marks(ids.len())
        );
        let mut shares: BTreeMap<IncidentId, Vec<WorkspaceId>> = BTreeMap::new();
        for row in tx.rows(sql, &ids).await? {
            let users = shares.entry(row.parse("incident_id")?).or_default();
            users.push(row.parse("workspace_id")?);
        }
        for incident in chunk {
            incident.about.shared_with = shares.remove(&incident.id).unwrap_or_default();
        }
    }
    Ok(incidents)
}

fn read_event(row: &Row) -> Result<IncidentEvent, Fault> {
    let actor = match row.opt_text("actor")? {
        None => None,
        Some("console") => Some(Actor::Console),
        Some(_) => row.opt_parse("actor")?.map(Actor::Principal),
    };
    Ok(IncidentEvent {
        id: row.parse("id")?,
        incident: row.parse("incident_id")?,
        at: row.time("at")?,
        kind: row.json("kind")?,
        actor,
        note: row.opt_text("note")?.map(str::to_owned),
        group: row.opt_parse("group_id")?,
        in_app: row.flag("in_app")?,
    })
}

async fn write_incidents(tx: &mut Tx, incidents: &[Incident]) -> Result<(), Fault> {
    let rows = incidents.iter().map(|incident| {
        let place = ScopeColumns::from(incident.about.scope);
        Ok(args![
            incident.id,
            incident.rule,
            incident.rule_name.as_str(),
            code(incident.condition)?,
            code(incident.severity)?,
            json(&incident.about.subject)?,
            incident.about.subject.permission().as_str(),
            place.workspace,
            place.project,
            place.environment.map(|environment| environment.as_str()),
            place.resource.map(|resource| resource.to_string()),
            incident.about.name.as_str(),
            incident.detail.as_str(),
            code(incident.state)?,
            incident.opened_at,
            incident.announced_at,
            incident.reminded_at,
            incident.escalated_at,
            incident.acknowledged_at,
            incident.resolved_at,
            incident.muted,
        ])
    });
    let rows = rows.collect::<Result<Vec<_>, Fault>>()?;
    let columns = [
        "id",
        "rule_id",
        "rule_name",
        "condition_kind",
        "severity",
        "subject",
        "permission",
        "workspace_id",
        "project_id",
        "environment",
        "resource_id",
        "name",
        "detail",
        "state",
        "opened_at",
        "announced_at",
        "reminded_at",
        "escalated_at",
        "acknowledged_at",
        "resolved_at",
        "muted",
    ];
    put(tx, "alert_incidents", columns, &rows).await?;
    for incident in incidents {
        let old = "DELETE FROM alert_incident_shares WHERE incident_id = ?";
        tx.execute(old, &args![incident.id]).await?;
        let users: BTreeSet<_> = incident.about.shared_with.iter().copied().collect();
        let users: Vec<_> = users
            .into_iter()
            .map(|user| args![incident.id, user])
            .collect();
        tx.insert("alert_incident_shares (incident_id, workspace_id)", &users)
            .await?;
    }
    Ok(())
}

impl Store {
    fn seal_alert(
        &self,
        table: &'static str,
        column: &'static str,
        row: &dyn std::fmt::Display,
        plain: &[u8],
    ) -> Result<Vec<u8>, Fault> {
        Ok(self
            .keyring
            .seal_field(&context(table, column, row), plain)?)
    }

    fn seal_address(
        &self,
        table: &'static str,
        row: &dyn std::fmt::Display,
        to: &Destination,
    ) -> Result<Option<Vec<u8>>, Fault> {
        let address = to.address.as_ref();
        let seal = |address: &EmailAddress| {
            self.seal_alert(table, "address_enc", row, address.as_str().as_bytes())
        };
        address.map(seal).transpose()
    }

    /// `row` has the columns `id`, `channel_id` and `address_enc`.
    fn open_destination(&self, table: &'static str, row: &Row) -> Result<Destination, Fault> {
        let id = row.text("id")?;
        let open = |sealed| {
            let plain = self
                .keyring
                .open_field(&context(table, "address_enc", &id), sealed)?;
            let text = std::str::from_utf8(plain.expose()).map_err(|_| DAMAGED)?;
            text.parse::<EmailAddress>().map_err(|_| DAMAGED)
        };
        Ok(Destination {
            channel: row.parse("channel_id")?,
            address: row.opt_bytes("address_enc")?.map(open).transpose()?,
        })
    }

    /// The same for the same place, and nothing that tells an address.
    fn hour_id(&self, to: &Destination) -> String {
        // Any fixed one: a destination belongs to no workspace.
        let nobody = WorkspaceId::new(Timestamp::from_micros(0), [0; 10]);
        match &to.address {
            Some(address) => {
                let mac = address_mac(&self.keyring, nobody, address);
                format!("{}/{mac}", to.channel)
            }
            None => to.channel.to_string(),
        }
    }

    async fn load_alert_configuration(&self) -> Result<Configuration, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT version, document_enc FROM alert_settings WHERE id = ?";
        let row = tx.row(sql, &args![SETTINGS]).await?;
        let row = row.ok_or(Fault::corrupt("alert_settings"))?;
        let version = row.int("version")?;
        let Some(sealed) = row.opt_bytes("document_enc")? else {
            return Ok(Configuration::default());
        };
        let context = context("alert_settings", "document_enc", &SETTINGS);
        let plain = self.keyring.open_field(&context, sealed)?;
        let document: Configuration =
            serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)?;
        Ok(Configuration {
            version,
            ..document
        })
    }

    async fn load_channel_secrets(
        &self,
        version: i64,
    ) -> Result<Option<Vec<(AlertChannelId, StoredSecrets)>>, Fault> {
        let mut tx = self.db.read().await?;
        // One statement, so that version and secrets belong together.
        let sql = "SELECT s.version, c.id, c.secret_enc FROM alert_settings s
                   LEFT JOIN alert_channel_secrets c ON 1 = 1 WHERE s.id = ?";
        let mut found = Vec::new();
        for row in tx.rows(sql, &args![SETTINGS]).await? {
            if row.int("version")? != version {
                return Ok(None);
            }
            let (Some(id), Some(sealed)) = (
                row.opt_parse::<AlertChannelId>("id")?,
                row.opt_bytes("secret_enc")?,
            ) else {
                continue;
            };
            let context = context("alert_channel_secrets", "secret_enc", &id);
            let plain = self.keyring.open_field(&context, sealed)?;
            let fields: BTreeMap<String, String> =
                serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)?;
            let fields = fields.into_iter();
            let fields = fields.map(|(name, text)| (name, Secret::new(text)));
            found.push((id, fields.collect()));
        }
        Ok(Some(found))
    }

    async fn replace_alert_configuration(
        &self,
        change: &ConfigurationChange,
        audit: &[AuditEntry],
    ) -> Result<(), Fault> {
        let new = &change.configuration;
        let document = Secret::new(serde_json::to_vec(new).map_err(|_| DAMAGED)?);
        let (table, column) = ("alert_settings", "document_enc");
        let document = self.seal_alert(table, column, &SETTINGS, document.expose())?;
        let mut secrets = Vec::with_capacity(change.secrets.len());
        for (id, fields) in &change.secrets {
            let fields: BTreeMap<&str, &str> = fields
                .iter()
                .map(|(name, secret)| (*name, secret.expose().as_str()))
                .collect();
            let plain = Secret::new(serde_json::to_vec(&fields).map_err(|_| DAMAGED)?);
            let table = "alert_channel_secrets";
            let sealed = self.seal_alert(table, "secret_enc", id, plain.expose())?;
            secrets.push((*id, sealed));
        }
        audited!(self, audit, |tx| {
            let next = "UPDATE alert_settings SET version = ?, document_enc = ? WHERE id = ? AND version = ?";
            let values = args![new.version, &document, SETTINGS, change.replaces];
            if tx.execute(next, &values).await? == 0 {
                return Err(Fault::Stale);
            }
            let rows: Vec<_> = secrets
                .iter()
                .map(|(id, sealed)| args![*id, sealed])
                .collect();
            put(tx, "alert_channel_secrets", ["id", "secret_enc"], &rows).await?;
            for row in tx.rows("SELECT id FROM alert_channel_secrets", &[]).await? {
                let id: AlertChannelId = row.parse("id")?;
                if !new.channels.iter().any(|channel| channel.id == id) {
                    let sql = "DELETE FROM alert_channel_secrets WHERE id = ?";
                    tx.execute(sql, &args![id]).await?;
                }
            }
            End::Commit(())
        })
    }

    async fn load_alert_members(&self) -> Result<Vec<Member>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = format!("SELECT {USER} FROM users u WHERE u.disabled_at IS NULL ORDER BY u.id");
        let users = tx.rows(sql, &[]).await?;
        let required = second_factor_rule(&mut tx).await?;
        let ids = users.iter().map(|row| Ok(row.text("user_id")?.to_owned()));
        let ids = ids.collect::<Result<Vec<_>, Fault>>()?;
        let mut grants = grants_within(&mut tx, "user", ids, &[Scope::Instance]).await?;
        let mut members = Vec::with_capacity(grants.len());
        for user in &users {
            let Some(grants) = grants.remove(user.text("user_id")?) else {
                continue;
            };
            let grants = grants.into_iter().map(|record| record.grant).collect();
            // The same rights as after a sign-in.
            let grants = match user.flag("second_factor")? {
                true => grants,
                false => without_second_factor(grants, &required),
            };
            if grants.is_empty() {
                continue;
            }
            // Whoever signs in with something that no mail can reach gets none.
            if let Ok(address) = user.text("email")?.parse() {
                members.push(Member {
                    user: user.parse("user_id")?,
                    address,
                    grants,
                });
            }
        }
        Ok(members)
    }

    async fn load_sending_servers(&self) -> Result<Vec<SendingServer>, Fault> {
        let mut tx = self.db.read().await?;
        let rows = tx
            .rows("SELECT settings FROM accounts ORDER BY id", &[])
            .await?;
        let mut servers = Vec::new();
        for row in &rows {
            let settings: Value = row.json("settings")?;
            let text = |name| {
                settings
                    .get(name)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            };
            if let Some(host) = text("host") {
                servers.push(SendingServer {
                    host,
                    username: text("username"),
                });
            }
        }
        Ok(servers)
    }

    fn read_delivery(&self, row: &Row) -> Result<Delivery, Fault> {
        let reader = row.opt_text("reader")?;
        let reader = reader.map(serde_json::from_str).transpose();
        Ok(Delivery {
            id: row.parse("id")?,
            group: row.opt_parse("group_id")?,
            scope: scope(row, None)?,
            to: self.open_destination("alert_deliveries", row)?,
            reader: reader.map_err(|_| Fault::corrupt("reader"))?,
            notice: row.json("notice")?,
            state: read_code(row, "state")?,
            created_at: row.time("created_at")?,
            attempts: row.number("attempts")?,
            next_at: row.time("next_at")?,
            claimed_until: row.opt_time("claimed_until")?,
            trouble: row.opt_text("trouble")?.map(str::to_owned),
        })
    }

    async fn load_active(&self, known: Option<Revision>) -> Result<Option<ActiveState>, Fault> {
        let mut tx = self.db.read().await?;
        // Read first: a change that comes in between makes the rows newer than the revision, and then the next
        // save is refused as stale.
        let sql = "SELECT revision FROM alert_settings WHERE id = ?";
        let row = tx.row(sql, &args![SETTINGS]).await?;
        let row = row.ok_or(Fault::corrupt("alert_settings"))?;
        let revision = row.opt_parse("revision")?;
        if known.is_some() && known == revision {
            return Ok(None);
        }
        let sql = "SELECT i.* FROM alert_incidents i WHERE i.state IN ('open', 'acknowledged') ORDER BY i.id";
        let rows = tx.rows(sql, &[]).await?;
        let incidents = read_incidents(&mut tx, &rows).await?;
        let sql = "SELECT d.* FROM alert_deliveries d WHERE d.state = 'pending' ORDER BY d.created_at, d.id";
        let deliveries = tx.rows(sql, &[]).await?;
        let deliveries = deliveries.iter().map(|row| self.read_delivery(row));
        let hours = tx
            .rows("SELECT * FROM alert_hours ORDER BY id", &[])
            .await?;
        let hours = hours.iter().map(|row| {
            Ok(Hour {
                to: self.open_destination("alert_hours", row)?,
                started_at: row.time("started_at")?,
                sent: row.number("sent")?,
                withheld: row.number("withheld")?,
            })
        });
        Ok(Some(ActiveState {
            revision,
            incidents,
            deliveries: deliveries.collect::<Result<_, Fault>>()?,
            hours: hours.collect::<Result<_, Fault>>()?,
        }))
    }

    async fn write_change(&self, tx: &mut Tx, change: &Change) -> Result<End<()>, Fault> {
        let next = "UPDATE alert_settings SET revision = ?
                    WHERE id = ? AND COALESCE(revision, '') = COALESCE(?, '')";
        let values = args![change.becomes, SETTINGS, change.replaces];
        if tx.execute(next, &values).await? == 0 {
            let sql = "SELECT revision FROM alert_settings WHERE id = ?";
            let row = tx.row(sql, &args![SETTINGS]).await?;
            let current = row.map(|row| row.opt_parse("revision")).transpose()?;
            // Done before, and only the reply was lost.
            if current.flatten() == Some(change.becomes) {
                return Ok(End::Rollback(()));
            }
            return Err(Fault::Stale);
        }
        write_incidents(tx, &change.incidents).await?;
        let events = change.events.iter().map(|event| {
            Ok(args![
                event.id,
                event.incident,
                event.at,
                json(&event.kind)?,
                event.actor.map(|actor| actor_parts(actor).1),
                event.note.as_deref(),
                event.group,
                event.in_app,
            ])
        });
        let events = events.collect::<Result<Vec<_>, Fault>>()?;
        tx.insert(
            "alert_events (id, incident_id, at, kind, actor, note, group_id, in_app)",
            &events,
        )
        .await?;
        self.write_deliveries(tx, &change.deliveries).await?;
        self.write_hours(tx, &change.hours).await?;
        Ok(End::Commit(()))
    }

    async fn write_deliveries(&self, tx: &mut Tx, deliveries: &[Delivery]) -> Result<(), Fault> {
        let mut sealed = Vec::with_capacity(deliveries.len());
        for delivery in deliveries {
            sealed.push(self.seal_address("alert_deliveries", &delivery.id, &delivery.to)?);
        }
        let rows = deliveries.iter().zip(&sealed).map(|(delivery, address)| {
            let place = ScopeColumns::from(delivery.scope);
            // Rules and channels belong to an environment at the narrowest.
            if place.resource.is_some() {
                return Err(Fault::corrupt("scope of a notice"));
            }
            Ok(args![
                delivery.id,
                delivery.group,
                place.workspace,
                place.project,
                place.environment.map(|environment| environment.as_str()),
                delivery.to.channel,
                address.as_ref(),
                delivery.reader.as_ref().map(json).transpose()?,
                json(&delivery.notice)?,
                code(delivery.state)?,
                delivery.created_at,
                i64::from(delivery.attempts),
                delivery.next_at,
                delivery.claimed_until,
                delivery.trouble.as_deref(),
            ])
        });
        let rows = rows.collect::<Result<Vec<_>, Fault>>()?;
        let columns = [
            "id",
            "group_id",
            "workspace_id",
            "project_id",
            "environment",
            "channel_id",
            "address_enc",
            "reader",
            "notice",
            "state",
            "created_at",
            "attempts",
            "next_at",
            "claimed_until",
            "trouble",
        ];
        put(tx, "alert_deliveries", columns, &rows).await
    }

    async fn write_hours(&self, tx: &mut Tx, hours: &[Hour]) -> Result<(), Fault> {
        for hour in hours {
            let id = self.hour_id(&hour.to);
            if hour.sent == 0 {
                let sql = "DELETE FROM alert_hours WHERE id = ?";
                tx.execute(sql, &args![id]).await?;
                continue;
            }
            let address = self.seal_address("alert_hours", &id, &hour.to)?;
            let row = args![
                &id,
                hour.to.channel,
                address.as_ref(),
                hour.started_at,
                i64::from(hour.sent),
                signed(hour.withheld)?,
            ];
            let columns = [
                "id",
                "channel_id",
                "address_enc",
                "started_at",
                "sent",
                "withheld",
            ];
            put(tx, "alert_hours", columns, &[row]).await?;
        }
        Ok(())
    }

    async fn load_incidents(
        &self,
        viewer: &Viewer,
        filter: IncidentFilter,
        after: Option<IncidentCursor>,
        limit: u32,
    ) -> Result<Vec<Incident>, Fault> {
        let mut arguments = Vec::new();
        let mut condition = visible(viewer, &mut arguments);
        if let Some(state) = filter.state {
            condition += " AND i.state = ?";
            arguments.push(code(state)?.into());
        }
        if let Some(severity) = filter.severity {
            condition += " AND i.severity = ?";
            arguments.push(code(severity)?.into());
        }
        if let Some(after) = after {
            condition += " AND (i.opened_at < ? OR (i.opened_at = ? AND i.id < ?))";
            arguments.extend(args![after.opened_at, after.opened_at, after.id]);
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT i.* FROM alert_incidents i WHERE {condition} ORDER BY i.opened_at DESC, i.id DESC LIMIT ?"
        );
        let mut tx = self.db.read().await?;
        let rows = tx.rows(sql, &arguments).await?;
        read_incidents(&mut tx, &rows).await
    }

    async fn load_incident(
        &self,
        viewer: &Viewer,
        id: IncidentId,
    ) -> Result<Option<Incident>, Fault> {
        let mut arguments = args![id].to_vec();
        let visible = visible(viewer, &mut arguments);
        let sql = format!("SELECT i.* FROM alert_incidents i WHERE i.id = ? AND {visible}");
        let mut tx = self.db.read().await?;
        let rows = tx.rows(sql, &arguments).await?;
        Ok(read_incidents(&mut tx, &rows).await?.pop())
    }

    async fn load_history(&self, id: IncidentId) -> Result<Vec<IncidentEvent>, Fault> {
        let sql = "SELECT * FROM alert_events WHERE incident_id = ? ORDER BY at, id";
        let rows = self.db.read().await?.rows(sql, &args![id]).await?;
        rows.iter().map(read_event).collect()
    }

    async fn load_deliveries(
        &self,
        scopes: &[Scope],
        groups: &[EventId],
    ) -> Result<Vec<Delivery>, Fault> {
        let mut tx = self.db.read().await?;
        let mut found = Vec::new();
        for groups in groups.chunks(500) {
            let mut arguments: Vec<Arg<'_>> = groups.iter().map(|id| Arg::from(*id)).collect();
            let within = DELIVERY.within(scopes, &mut arguments);
            let sql = format!(
                "SELECT d.* FROM alert_deliveries d WHERE d.group_id IN ({}) AND {within} ORDER BY d.id",
                marks(groups.len())
            );
            for row in tx.rows(sql, &arguments).await? {
                found.push(self.read_delivery(&row)?);
            }
        }
        found.sort_by_key(|delivery| delivery.id);
        Ok(found)
    }

    async fn load_in_app(
        &self,
        viewer: &Viewer,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Result<Vec<InAppNotice>, Fault> {
        let mut arguments = Vec::new();
        let mut condition = visible(viewer, &mut arguments);
        if let Some((at, group)) = after {
            condition += " AND (e.at < ? OR (e.at = ? AND e.group_id < ?))";
            arguments.extend(args![at, at, group]);
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT e.at, e.group_id, COUNT(*) AS n, MIN(e.id) AS example
             FROM alert_events e JOIN alert_incidents i ON i.id = e.incident_id
             WHERE e.in_app = 1 AND e.group_id IS NOT NULL AND {condition}
             GROUP BY e.at, e.group_id ORDER BY e.at DESC, e.group_id DESC LIMIT ?"
        );
        let mut tx = self.db.read().await?;
        let groups = tx.rows(sql, &arguments).await?;
        let mut notices = Vec::with_capacity(groups.len());
        for group in &groups {
            let sql = "SELECT * FROM alert_events WHERE id = ?";
            let event = tx.row(sql, &args![group.text("example")?]).await?;
            let event = read_event(&event.ok_or(Fault::corrupt("alert_events"))?)?;
            let sql = "SELECT i.* FROM alert_incidents i WHERE i.id = ?";
            let rows = tx.rows(sql, &args![event.incident]).await?;
            let example = read_incidents(&mut tx, &rows).await?.pop();
            let example = example.ok_or(Fault::corrupt("alert_incidents"))?;
            notices.push(InAppNotice {
                group: group.parse("group_id")?,
                at: event.at,
                kind: event.kind,
                rule: example.rule,
                count: group.number("n")?,
                example,
            });
        }
        Ok(notices)
    }

    /// Steps of incidents at or after `since`, oldest first, with what each incident is about: for live
    /// updates, whoever took the step.
    pub async fn incident_changes(
        &self,
        since: Timestamp,
        limit: u32,
    ) -> Result<Vec<(EventId, Timestamp, IncidentId, About)>, StoreError> {
        let load = async {
            let mut tx = self.db.read().await?;
            let sql = "SELECT id, at, incident_id FROM alert_events WHERE at >= ? ORDER BY at, id LIMIT ?";
            let events = tx.rows(sql, &args![since, i64::from(limit)]).await?;
            let mut found = Vec::with_capacity(events.len());
            for event in &events {
                let incident: IncidentId = event.parse("incident_id")?;
                let sql = "SELECT i.* FROM alert_incidents i WHERE i.id = ?";
                let rows = tx.rows(sql, &args![incident]).await?;
                let read = read_incidents(&mut tx, &rows).await?.pop();
                let about = read.ok_or(Fault::corrupt("alert_incidents"))?.about;
                found.push((event.parse("id")?, event.time("at")?, incident, about));
            }
            Ok::<_, Fault>(found)
        };
        Ok(load.await?)
    }

    /// Leaves what this instance alone can see, and returns what the others left at `since` or later. SQLite
    /// has one instance, so nothing is written there.
    pub async fn share_observations<T: Serialize + DeserializeOwned + Sync>(
        &self,
        instance: InstanceId,
        own: &T,
        since: Timestamp,
        now: Timestamp,
    ) -> Result<Vec<T>, StoreError> {
        if self.db.dialect() == Dialect::Sqlite {
            return Ok(Vec::new());
        }
        let share = async {
            let document = json(own)?;
            transact!(self.db, |tx| {
                let sql = "DELETE FROM alert_observations WHERE at < ?";
                tx.execute(sql, &args![since]).await?;
                let row = args![instance, now, &document];
                put(tx, "alert_observations", ["id", "at", "document"], &[row]).await?;
                Ok(End::Commit(()))
            })?;
            let sql = "SELECT document FROM alert_observations WHERE id <> ? AND at >= ?";
            let mut tx = self.db.read().await?;
            let rows = tx.rows(sql, &args![instance, since]).await?;
            rows.iter().map(|row| row.json("document")).collect()
        };
        let shared: Result<Vec<T>, Fault> = share.await;
        Ok(shared?)
    }
}

impl AlertStore for Store {
    fn configuration(&self) -> Reading<'_, Configuration> {
        Box::pin(async { Ok(self.load_alert_configuration().await?) })
    }

    fn channel_secrets(
        &self,
        version: i64,
    ) -> Reading<'_, Option<Vec<(AlertChannelId, StoredSecrets)>>> {
        Box::pin(async move { Ok(self.load_channel_secrets(version).await?) })
    }

    fn save_configuration(
        &self,
        change: ConfigurationChange,
        audit: Vec<AuditEntry>,
    ) -> Changing<'_, ()> {
        Box::pin(async move { Ok(self.replace_alert_configuration(&change, &audit).await?) })
    }

    fn members(&self) -> Reading<'_, Vec<Member>> {
        Box::pin(async { Ok(self.load_alert_members().await?) })
    }

    fn sending_servers(&self) -> Reading<'_, Vec<SendingServer>> {
        Box::pin(async { Ok(self.load_sending_servers().await?) })
    }

    fn active(&self, known: Option<Revision>) -> Reading<'_, Option<ActiveState>> {
        Box::pin(async move { Ok(self.load_active(known).await?) })
    }

    /// Without an entry it leaves the audit trail alone, so that a broken one can still be told about.
    fn save(&self, change: Change, audit: Option<AuditEntry>) -> Changing<'_, ()> {
        Box::pin(async move {
            let saved: Result<(), Fault> = match &audit {
                Some(entry) => audited!(self, std::slice::from_ref(entry), |tx| {
                    self.write_change(tx, &change).await?
                }),
                None => transact!(self.db, |tx| self.write_change(tx, &change).await),
            };
            Ok(saved?)
        })
    }

    fn incidents<'a>(
        &'a self,
        viewer: &'a Viewer,
        filter: IncidentFilter,
        after: Option<IncidentCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<Incident>> {
        Box::pin(async move { Ok(self.load_incidents(viewer, filter, after, limit).await?) })
    }

    fn incident<'a>(&'a self, viewer: &'a Viewer, id: IncidentId) -> Reading<'a, Option<Incident>> {
        Box::pin(async move { Ok(self.load_incident(viewer, id).await?) })
    }

    fn history(&self, id: IncidentId) -> Reading<'_, Vec<IncidentEvent>> {
        Box::pin(async move { Ok(self.load_history(id).await?) })
    }

    fn deliveries<'a>(
        &'a self,
        scopes: &'a [Scope],
        groups: &'a [EventId],
    ) -> Reading<'a, Vec<Delivery>> {
        Box::pin(async move { Ok(self.load_deliveries(scopes, groups).await?) })
    }

    fn in_app<'a>(
        &'a self,
        viewer: &'a Viewer,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Vec<InAppNotice>> {
        Box::pin(async move { Ok(self.load_in_app(viewer, after, limit).await?) })
    }

    fn record(&self, audit: AuditEntry) -> Reading<'_, ()> {
        Box::pin(async move {
            let recorded: Result<(), Fault> =
                audited!(self, std::slice::from_ref(&audit), |_tx| End::Commit(()));
            Ok(recorded?)
        })
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_alerts::{DeliveryState, IncidentState, Subject};

    use super::*;

    #[test]
    fn states_are_stored_under_the_codes_that_the_sql_names() {
        let codes = [IncidentState::Open, IncidentState::Acknowledged].map(|s| code(s).unwrap());
        assert_eq!(codes, ["open", "acknowledged"]);
        assert_eq!(code(DeliveryState::Pending).unwrap(), "pending");
        for subject in [Subject::Disk, Subject::Storage, Subject::Backup] {
            assert!(PERMISSIONS.contains(&subject.permission()));
        }
    }
}
