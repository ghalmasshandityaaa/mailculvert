//! The configuration as a file, to take it from one installation to another, such as from staging to production.
//!
//! In it: the settings, the provider accounts without their secrets, the routing policies and the limits.
//! Workspaces, projects and credentials are found by their names and have to exist. Not in it: sources, alerts,
//! members, suppressions, quota groups, who may use a shared account, and which project uses which policy. So an
//! import sends nothing another way by itself, except where a policy of the same name is in use already.

use std::{collections::BTreeMap, sync::Arc};

use aws_lc_rs::digest::{SHA256, digest};
use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, AuditId, CredentialId, LimitId, PolicyId, ProjectId, WorkspaceId},
    permission::Scope,
    quota::{Limit, LimitOwner, Period, Purpose, Unit},
    routing::PolicyDocument,
    rules::{Name, Problems},
    settings::Settings,
    time::Timestamp,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::{
    admin::{
        ALLOW_INTERNAL, Account, AccountSender, Changing, NewAccount, ProviderManifest, Reading,
        SecretSettings, parse_senders,
    },
    identity::{AuditEntry, FieldError, Proof, RECENT, Refusal, random, right},
    operate::{
        Difference, Engine, LimitChange, LimitRecord, LimitStore, NewPolicy, NewVersion,
        PolicyRecord, Reason, difference, invalid_policy,
    },
    ports::Entropy,
    settings::{Effect, NewSettings, SettingsStore, StoredSettings, check, compare, summary},
};

const FORMAT: u32 = 1;
/// Accounts, policies and limits together.
const MAX_ENTRIES: usize = 2000;
const MAX_CONCURRENCY: u32 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedKind {
    Workspace,
    Project,
    Credential,
    Account,
}

/// What an identifier stands for. Identifiers differ between installations, and names are what they share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Named {
    pub kind: NamedKind,
    pub name: String,
    /// The identifier of the project or workspace around it. An account that the instance shares has none.
    pub inside: Option<String>,
}

pub type Names = BTreeMap<String, Named>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationFile {
    pub format: u32,
    pub exported_at: Timestamp,
    pub names: Names,
    pub settings: Value,
    pub accounts: Vec<Value>,
    pub policies: Vec<Value>,
    pub limits: Vec<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountEntry {
    id: String,
    provider: String,
    settings: Map<String, Value>,
    senders: Vec<String>,
    max_concurrency: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyEntry {
    workspace: WorkspaceId,
    name: Name,
    document: PolicyDocument,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitEntry {
    owner: LimitOwner,
    purpose: Purpose,
    unit: Unit,
    cap: u64,
    period: Period,
    #[serde(default)]
    kept_free: u64,
    #[serde(default)]
    follows_provider: bool,
}

#[derive(Debug)]
pub struct StoredConfiguration {
    pub settings: StoredSettings,
    /// Everything that is not archived or revoked.
    pub names: Names,
    pub accounts: Vec<Account>,
    /// With the active version.
    pub policies: Vec<(PolicyRecord, PolicyDocument)>,
    pub limits: Vec<LimitRecord>,
}

#[derive(Clone, Debug)]
pub enum PolicyImport {
    New(NewPolicy),
    Version(NewVersion),
}

#[derive(Clone, Debug)]
pub enum LimitImport {
    New(LimitRecord),
    Change(LimitChange),
}

#[derive(Default)]
pub struct Import {
    pub settings: Option<NewSettings>,
    pub accounts: Vec<NewAccount>,
    /// Each with its place in the file.
    pub policies: Vec<(usize, PolicyImport)>,
    pub limits: Vec<LimitImport>,
    pub audit: Vec<AuditEntry>,
}

/// A policy that does not pass its check, by its place in the file.
#[derive(Debug)]
pub struct RejectedPolicy {
    pub index: usize,
    pub problems: Problems,
}

pub trait ConfigurationStore: SettingsStore + LimitStore {
    /// All of one moment.
    fn configuration(&self) -> Reading<'_, StoredConfiguration>;
    /// One transaction for all of it, or nothing. Without `apply` it does the same and takes it back.
    fn import(&self, import: Import, apply: bool) -> Changing<'_, Result<(), RejectedPolicy>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedKind {
    Settings,
    Account,
    Policy,
    Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedAction {
    Create,
    Change,
    /// It is there already. An account of the same name stays as it is, also when it differs.
    Keep,
}

#[derive(Clone, Debug)]
pub struct Planned {
    pub kind: PlannedKind,
    pub action: PlannedAction,
    /// Such as `Shop / Production`.
    pub name: String,
    pub differences: Vec<Difference>,
}

#[derive(Debug)]
pub struct ImportPlan {
    pub items: Vec<Planned>,
    /// What the settings do to what is there.
    pub effects: Vec<Effect>,
    /// Stands for the file and for what it meets here. An import names the one of its preview.
    pub fingerprint: String,
}

pub struct ConfigurationControl {
    store: Arc<dyn ConfigurationStore>,
    engine: Arc<dyn Engine>,
    entropy: Arc<dyn Entropy>,
}

type Allowed<'a> = Proof<'a, right::SettingsManage>;

/// Each part of the file has a right of its own.
fn authorize(proof: &Allowed<'_>) -> Result<(), Refusal> {
    let caller = proof.caller();
    caller.verified_within(RECENT)?;
    caller.authorize(right::ProviderManage, Scope::Instance)?;
    caller.authorize(right::RouteManage, Scope::Instance)?;
    caller.authorize(right::QuotaManage, Scope::Instance)?;
    Ok(())
}

fn value<T: Serialize>(entry: T) -> Result<Value, Refusal> {
    serde_json::to_value(entry).map_err(|_| ErrorCode::Internal.into())
}

/// Calls `visit` with every text in the value.
fn texts(value: &mut Value, visit: &mut impl FnMut(&mut String)) {
    match value {
        Value::String(text) => visit(text),
        Value::Array(values) => values.iter_mut().for_each(|value| texts(value, visit)),
        Value::Object(fields) => fields.values_mut().for_each(|value| texts(value, visit)),
        _ => {}
    }
}

fn is_reference(text: &str) -> bool {
    text.parse::<WorkspaceId>().is_ok()
        || text.parse::<ProjectId>().is_ok()
        || text.parse::<CredentialId>().is_ok()
        || text.parse::<AccountId>().is_ok()
}

/// From the outside in. `None` when a name is missing.
fn path(names: &Names, id: &str) -> Option<Vec<(NamedKind, String)>> {
    let mut path = Vec::new();
    let mut next = Some(id);
    while let Some(id) = next {
        let named = names.get(id)?;
        path.push((named.kind, named.name.clone()));
        next = named.inside.as_deref();
        if path.len() > 3 {
            return None;
        }
    }
    path.reverse();
    Some(path)
}

fn spoken(path: &[(NamedKind, String)]) -> String {
    let names: Vec<_> = path.iter().map(|(_, name)| name.as_str()).collect();
    names.join(" / ")
}

/// Reads one file against what is here.
struct Reader<'a> {
    names: &'a Names,
    /// Of this installation, by path.
    here: BTreeMap<Vec<(NamedKind, String)>, String>,
    /// The same thing in the file and here.
    known: BTreeMap<String, String>,
    errors: Vec<FieldError>,
}

impl Reader<'_> {
    fn name(&self, id: &str) -> String {
        path(self.names, id).map_or_else(String::new, |path| spoken(&path))
    }

    /// The entry with the identifiers of this installation. `None` with an error.
    fn read<T: DeserializeOwned>(&mut self, at: &str, mut entry: Value) -> Option<T> {
        let mut missing = None;
        texts(&mut entry, &mut |text| {
            if !is_reference(text) {
                return;
            }
            let path = path(self.names, text);
            let found = path.as_ref().and_then(|path| self.here.get(path));
            match self.known.get(text).or(found) {
                Some(id) => text.clone_from(id),
                None => missing = Some(path),
            }
        });
        if let Some(path) = missing {
            let message = match path {
                Some(path) => format!("This needs \"{}\", which is not here.", spoken(&path)),
                None => "This refers to something that the file does not name.".to_owned(),
            };
            self.errors
                .push(FieldError::new(at.to_owned(), "unknown_reference", message));
            return None;
        }
        let entry = serde_json::from_value(entry).ok();
        if entry.is_none() {
            let message = "This entry does not have the expected form.";
            self.errors
                .push(FieldError::new(at.to_owned(), "invalid", message));
        }
        entry
    }

    fn within(&mut self, at: &str, errors: Vec<FieldError>) {
        self.errors
            .extend(errors.into_iter().map(|error| FieldError {
                path: format!("{at}.{}", error.path),
                ..error
            }));
    }
}

/// What an import does, before anything is written.
struct Draft {
    import: Import,
    plan: ImportPlan,
}

impl ConfigurationControl {
    pub fn new(
        store: Arc<dyn ConfigurationStore>,
        engine: Arc<dyn Engine>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            engine,
            entropy,
        }
    }

    fn audit(
        &self,
        proof: &Allowed<'_>,
        scope: Scope,
        (action, resource): (&'static str, String),
        change: (Option<Value>, Option<Value>),
    ) -> AuditEntry {
        AuditEntry::by(
            proof.caller(),
            &*self.entropy,
            scope,
            action,
            resource,
            change,
        )
    }

    pub async fn export(&self, proof: &Allowed<'_>) -> Result<ConfigurationFile, Refusal> {
        authorize(proof)?;
        let stored = self.store.configuration().await?;
        let accounts = stored.accounts.into_iter().map(|account| {
            let mut settings = match account.settings {
                Value::Object(settings) => settings,
                _ => Map::new(),
            };
            // Somebody has to accept that again where it counts.
            settings.remove(ALLOW_INTERNAL);
            // Those that the provider fixes are not a choice.
            let manifest = ProviderManifest::find(account.provider.as_str());
            settings.retain(|name, _| manifest.is_none_or(|manifest| !manifest.fixes(name)));
            let senders = account.senders.iter();
            value(AccountEntry {
                id: account.id.to_string(),
                provider: account.provider.as_str().to_owned(),
                settings,
                senders: senders
                    .map(|(own, _)| String::from(own.pattern.clone()))
                    .collect(),
                max_concurrency: account.max_concurrency,
            })
        });
        let policies = stored.policies.into_iter().map(|(policy, document)| {
            value(PolicyEntry {
                workspace: policy.workspace,
                name: Name::try_from(policy.name).map_err(|_| ErrorCode::Internal)?,
                document,
            })
        });
        // A quota group is an agreement with a provider about accounts that the other side has not.
        let limits = stored.limits.into_iter();
        let limits = limits.filter(|r| !matches!(r.limit.owner(), LimitOwner::QuotaGroup(_)));
        // Money is spent in one installation, so no budget is for another.
        let limits = limits.filter(|r| r.purpose != Purpose::Budget);
        let limits = limits.map(|record| {
            value(LimitEntry {
                owner: record.limit.owner().clone(),
                purpose: record.purpose,
                unit: record.limit.unit(),
                cap: record.limit.cap(),
                period: record.limit.period().clone(),
                kept_free: record.limit.kept_free(),
                follows_provider: record.follows_provider,
            })
        });
        let mut file = ConfigurationFile {
            format: FORMAT,
            exported_at: proof.caller().now(),
            names: Names::new(),
            settings: value(stored.settings.settings)?,
            accounts: accounts.collect::<Result<_, _>>()?,
            policies: policies.collect::<Result<_, _>>()?,
            limits: limits.collect::<Result<_, _>>()?,
        };
        // Only names that something in the file needs.
        let entries = file.accounts.iter_mut().chain(&mut file.policies);
        for entry in entries.chain(&mut file.limits) {
            texts(entry, &mut |text| {
                let mut next = Some(text.clone());
                while let Some(id) = next.take() {
                    if let Some(named) = stored.names.get(&id) {
                        next.clone_from(&named.inside);
                        file.names.insert(id, named.clone());
                    }
                }
            });
        }
        let id = AuditId::new(proof.caller().now(), random(&*self.entropy));
        let what = ("configuration.export", format!("export/{id}"));
        let audit = self.audit(proof, Scope::Instance, what, (None, None));
        let nothing = Import {
            audit: vec![audit],
            ..Import::default()
        };
        self.store.import(nothing, true).await?.map_err(rejected)?;
        Ok(file)
    }

    /// Everything that is wrong with the file is named, and nothing is changed.
    pub async fn preview(
        &self,
        proof: &Allowed<'_>,
        file: ConfigurationFile,
    ) -> Result<ImportPlan, Refusal> {
        authorize(proof)?;
        let reason = Reason::parse("Preview")?;
        let draft = self.draft(proof, file, &reason).await?;
        self.store
            .import(draft.import, false)
            .await?
            .map_err(rejected)?;
        Ok(draft.plan)
    }

    /// `fingerprint` is the one of the preview: `Stale` when the file or the installation is another one now.
    pub async fn import(
        &self,
        proof: &Allowed<'_>,
        file: ConfigurationFile,
        fingerprint: &str,
        reason: Reason,
    ) -> Result<ImportPlan, Refusal> {
        authorize(proof)?;
        let mut draft = self.draft(proof, file, &reason).await?;
        if draft.plan.fingerprint != fingerprint {
            return Err(Refusal::Stale);
        }
        let count = |action| {
            let items = draft.plan.items.iter();
            items.filter(|item| item.action == action).count()
        };
        let after = json!({ "created": count(PlannedAction::Create),
            "changed": count(PlannedAction::Change), "reason": reason });
        let id = AuditId::new(proof.caller().now(), random(&*self.entropy));
        let what = ("configuration.import", format!("import/{id}"));
        let whole = self.audit(proof, Scope::Instance, what, (None, Some(after)));
        draft.import.audit.push(whole);
        self.store
            .import(draft.import, true)
            .await?
            .map_err(rejected)?;
        tracing::info!(event = "configuration.imported");
        self.engine.announce(None);
        Ok(draft.plan)
    }

    async fn draft(
        &self,
        proof: &Allowed<'_>,
        file: ConfigurationFile,
        reason: &Reason,
    ) -> Result<Draft, Refusal> {
        let refuse = |path, message| {
            let error = FieldError::new(path, "invalid", message);
            Err(Refusal::Invalid(vec![error]))
        };
        if file.format != FORMAT {
            return refuse("format", "This gateway reads files of format 1.");
        }
        if file.accounts.len() + file.policies.len() + file.limits.len() > MAX_ENTRIES {
            return refuse("format", "A file has at most 2000 entries.");
        }
        let caller = proof.caller();
        let (now, stored) = (caller.now(), self.store.configuration().await?);
        // Whatever the plan was made for: the file, and the state that it is applied to.
        let state = json!([
            file,
            stored.settings.version,
            stored.accounts.iter().map(|a| a.id).collect::<Vec<_>>(),
            stored
                .policies
                .iter()
                .map(|(p, _)| (p.id, p.edit))
                .collect::<Vec<_>>(),
            stored
                .limits
                .iter()
                .map(|l| (l.limit.id(), l.version))
                .collect::<Vec<_>>(),
        ]);
        let hash = digest(&SHA256, state.to_string().as_bytes());
        let fingerprint = hash.as_ref().iter().take(16);
        let fingerprint = fingerprint.map(|byte| format!("{byte:02x}")).collect();
        let mut here = BTreeMap::new();
        for id in stored.names.keys() {
            if let Some(path) = path(&stored.names, id) {
                // The oldest of two with one name.
                here.entry(path).or_insert_with(|| id.clone());
            }
        }
        let mut read = Reader {
            names: &file.names,
            here,
            known: BTreeMap::new(),
            errors: Vec::new(),
        };
        let mut import = Import::default();
        let mut items = Vec::new();
        let mut effects = Vec::new();

        match serde_json::from_value::<Settings>(file.settings) {
            Err(_) => read.errors.push(FieldError::new(
                "settings",
                "invalid",
                "These are not the settings of a gateway of this version.",
            )),
            Ok(settings) => {
                let old = &stored.settings;
                let errors = check(&*self.store, &settings, &old.settings).await?;
                read.within("settings", errors);
                let differences = compare(&old.settings, &settings);
                let is_same = differences.is_empty();
                if !is_same {
                    let what = ("settings.change", format!("settings/{}", old.version + 1));
                    let change = summary(&differences, reason);
                    import
                        .audit
                        .push(self.audit(proof, Scope::Instance, what, change));
                    effects = self.store.effects(&settings, now).await?;
                    import.settings = Some(NewSettings {
                        based_on: old.version,
                        settings,
                        changed_by: caller.principal().to_string(),
                        reason: reason.clone(),
                        now,
                    });
                }
                items.push(Planned {
                    kind: PlannedKind::Settings,
                    action: if is_same {
                        PlannedAction::Keep
                    } else {
                        PlannedAction::Change
                    },
                    name: String::new(),
                    differences,
                });
            }
        }
        // Accounts first: the others refer to them.
        let mut new_accounts = BTreeMap::new();
        for (index, entry) in file.accounts.into_iter().enumerate() {
            let at = format!("accounts[{index}]");
            let Some((item, new)) = self.account(&mut read, &at, entry, now) else {
                continue;
            };
            if let Some(new) = new {
                let scope = new
                    .workspace
                    .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace });
                let after =
                    json!({ "provider": new.provider, "name": new.name, "secrets_set": [] });
                let what = ("account.create", new.id.to_string());
                import
                    .audit
                    .push(self.audit(proof, scope, what, (None, Some(after))));
                new_accounts.insert(new.id, scope);
                import.accounts.push(new);
            }
            items.push(item);
        }
        for (index, entry) in file.policies.into_iter().enumerate() {
            let at = format!("policies[{index}]");
            let Some(entry) = read.read::<PolicyEntry>(&at, entry) else {
                continue;
            };
            let own = |(policy, _): &&(PolicyRecord, PolicyDocument)| {
                policy.workspace == entry.workspace && policy.name == entry.name.as_str()
            };
            let scope = Scope::Workspace {
                workspace: entry.workspace,
            };
            let name = entry.name.as_str().to_owned();
            let (action, differences) = match stored.policies.iter().find(own) {
                Some((old, document)) => {
                    let differences = difference(&value(document)?, &value(&entry.document)?);
                    if differences.is_empty() {
                        (PlannedAction::Keep, differences)
                    } else {
                        let before = json!({ "active_version": old.active_version });
                        let after = json!({ "active_version": old.latest_version + 1 });
                        let what = ("policy.save", old.id.to_string());
                        let change = (Some(before), Some(after));
                        import.audit.push(self.audit(proof, scope, what, change));
                        let new = NewVersion {
                            scope,
                            id: old.id,
                            edit: old.edit,
                            name: None,
                            document: entry.document,
                            created_by: caller.principal().to_string(),
                            now,
                        };
                        import.policies.push((index, PolicyImport::Version(new)));
                        (PlannedAction::Change, differences)
                    }
                }
                None => {
                    let new = NewPolicy {
                        id: PolicyId::new(now, random(&*self.entropy)),
                        workspace: entry.workspace,
                        name: entry.name,
                        document: entry.document,
                        created_by: caller.principal().to_string(),
                        now,
                    };
                    let after = json!({ "name": new.name, "version": 1 });
                    let what = ("policy.create", new.id.to_string());
                    import
                        .audit
                        .push(self.audit(proof, scope, what, (None, Some(after))));
                    import.policies.push((index, PolicyImport::New(new)));
                    (PlannedAction::Create, Vec::new())
                }
            };
            items.push(Planned {
                kind: PlannedKind::Policy,
                action,
                name,
                differences,
            });
        }
        for (index, entry) in file.limits.into_iter().enumerate() {
            let at = format!("limits[{index}]");
            let name = entry["owner"]["id"]
                .as_str()
                .map_or_else(String::new, |id| {
                    let name = read.name(id);
                    // A provider is its own name.
                    if name.is_empty() { id.to_owned() } else { name }
                });
            let Some(entry) = read.read::<LimitEntry>(&at, entry) else {
                continue;
            };
            let known = match &entry.owner {
                LimitOwner::Account(id) if new_accounts.contains_key(id) => {
                    new_accounts.get(id).copied()
                }
                LimitOwner::Provider(provider) => {
                    ProviderManifest::find(provider.as_str()).map(|_| Scope::Instance)
                }
                LimitOwner::QuotaGroup(_) => None,
                owner => self.store.owner_scope(owner).await?,
            };
            let Some(scope) = known else {
                let message = "The owner of this limit is not here.";
                let at = format!("{at}.owner");
                read.errors
                    .push(FieldError::new(at, "unknown_reference", message));
                continue;
            };
            let same = |old: &&LimitRecord| {
                let limit = &old.limit;
                (limit.owner(), limit.unit(), limit.period())
                    == (&entry.owner, entry.unit, &entry.period)
                    && old.purpose == entry.purpose
            };
            let old = stored.limits.iter().find(same);
            let id = old.map_or_else(
                || LimitId::new(now, random(&*self.entropy)),
                |old| old.limit.id(),
            );
            let is_allowance = entry.purpose == Purpose::FreeAllowance;
            let fits = entry.purpose != Purpose::Budget
                && (!is_allowance
                    || (entry.owner.is_vendor_side() && entry.unit == Unit::Messages));
            let limit = Limit::new(id, entry.owner, entry.unit, entry.cap, entry.period);
            let limit = limit.and_then(|limit| limit.keeping(entry.kept_free));
            let follows_provider = entry.follows_provider;
            let limit = limit.ok().filter(|limit| {
                let follows = !follows_provider || limit.follows_vendor();
                fits && follows && limit.period().window(now).is_ok()
            });
            let Some(limit) = limit else {
                let message = "This is not a valid limit.";
                read.errors.push(FieldError::new(at, "invalid", message));
                continue;
            };
            let terms = |limit: &Limit, follows_provider: bool| json!({ "cap": limit.cap(), "kept_free": limit.kept_free(), "follows_provider": follows_provider });
            let wanted = terms(&limit, follows_provider);
            let mut after = wanted.clone();
            after["owner"] = json!(limit.owner());
            after["purpose"] = json!(entry.purpose);
            after["unit"] = json!(limit.unit());
            after["period"] = json!(limit.period());
            let (action, differences) = match old {
                Some(old) if terms(&old.limit, old.follows_provider) == wanted => {
                    (PlannedAction::Keep, Vec::new())
                }
                Some(old) => {
                    let before = terms(&old.limit, old.follows_provider);
                    let differences = difference(&before, &wanted);
                    let what = ("limit.change", id.to_string());
                    let change = (Some(before), Some(after));
                    import.audit.push(self.audit(proof, scope, what, change));
                    import.limits.push(LimitImport::Change(LimitChange {
                        scope,
                        id,
                        version: old.version,
                        cap: limit.cap(),
                        period: limit.period().clone(),
                        kept_free: limit.kept_free(),
                        follows_provider,
                        now,
                    }));
                    (PlannedAction::Change, differences)
                }
                None => {
                    let what = ("limit.create", id.to_string());
                    let change = (None, Some(after));
                    import.audit.push(self.audit(proof, scope, what, change));
                    import.limits.push(LimitImport::New(LimitRecord {
                        limit,
                        purpose: entry.purpose,
                        scope,
                        follows_provider,
                        version: 1,
                    }));
                    (PlannedAction::Create, Vec::new())
                }
            };
            items.push(Planned {
                kind: PlannedKind::Limit,
                action,
                name,
                differences,
            });
        }
        if !read.errors.is_empty() {
            return Err(Refusal::Invalid(read.errors));
        }
        Ok(Draft {
            import,
            plan: ImportPlan {
                items,
                effects,
                fingerprint,
            },
        })
    }

    /// An account that is here already, or a draft without secrets. `None` with an error.
    fn account(
        &self,
        read: &mut Reader<'_>,
        at: &str,
        mut entry: Value,
        now: Timestamp,
    ) -> Option<(Planned, Option<NewAccount>)> {
        let id = entry["id"].as_str().unwrap_or_default().to_owned();
        let place = path(read.names, &id).filter(|_| {
            let named = read.names.get(&id);
            named.is_some_and(|named| named.kind == NamedKind::Account)
        });
        let Some(place) = place else {
            let message = "The file does not name this account.";
            let at = format!("{at}.id");
            read.errors
                .push(FieldError::new(at, "unknown_reference", message));
            return None;
        };
        let mut planned = Planned {
            kind: PlannedKind::Account,
            action: PlannedAction::Keep,
            name: spoken(&place),
            differences: Vec::new(),
        };
        if let Some(own) = read.here.get(&place) {
            read.known.insert(id, own.clone());
            return Some((planned, None));
        }
        planned.action = PlannedAction::Create;
        let (name, around) = place.split_last()?;
        let workspace = match around {
            [] => None,
            around => {
                let Some(found) = read.here.get(around) else {
                    let message = format!("There is no workspace \"{}\" here.", spoken(around));
                    read.errors
                        .push(FieldError::new(at.to_owned(), "unknown_reference", message));
                    return None;
                };
                Some(found.parse().ok()?)
            }
        };
        let new_id = AccountId::new(now, random(&*self.entropy));
        // Before the entry is read, which looks up its own identifier too.
        read.known.insert(id, new_id.to_string());
        entry["id"] = Value::from(new_id.to_string());
        read.known.insert(new_id.to_string(), new_id.to_string());
        let entry: AccountEntry = read.read(at, entry)?;
        let mut errors = Vec::new();
        let Some(manifest) = ProviderManifest::find(&entry.provider) else {
            let message = "This provider is not supported.";
            let at = format!("{at}.provider");
            read.errors.push(FieldError::new(at, "unknown", message));
            return None;
        };
        let (settings, _) = manifest.check(&entry.settings, Vec::new(), &mut errors);
        // They are never in a file. The account stays a draft until somebody gives them.
        errors.retain(|error| !error.path.starts_with("secrets."));
        let senders = parse_senders("senders", &entry.senders, &mut errors);
        if !(1..=MAX_CONCURRENCY).contains(&entry.max_concurrency) {
            let message = "This is a number from 1 to 500.";
            errors.push(FieldError::new("max_concurrency", "invalid", message));
        }
        let name = Name::try_from(name.1.clone()).ok();
        if name.is_none() {
            errors.push(FieldError::new("name", "invalid", "This is not a name."));
        }
        let is_valid = errors.is_empty();
        read.within(at, errors);
        let senders = senders.into_iter().map(|pattern| AccountSender {
            pattern,
            method: "declared",
            verified_at: Some(now),
        });
        let new = NewAccount {
            id: new_id,
            workspace,
            provider: manifest.kind.parse().ok()?,
            kind: manifest.account_kind(),
            name: name?,
            settings: Value::Object(settings),
            secrets: SecretSettings::new(),
            senders: senders.collect(),
            max_concurrency: entry.max_concurrency,
            created_at: now,
        };
        is_valid.then_some((planned, Some(new)))
    }
}

fn rejected(rejected: RejectedPolicy) -> Refusal {
    match invalid_policy(rejected.problems) {
        Refusal::Invalid(errors) => {
            let place = format!("policies[{}].document", rejected.index);
            let errors = errors.into_iter().map(|error| FieldError {
                path: format!("{place}.{}", error.path),
                ..error
            });
            Refusal::Invalid(errors.collect())
        }
        other => other,
    }
}
