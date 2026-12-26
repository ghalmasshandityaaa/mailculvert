//! What alert rules look at, as far as the database knows it. The process adds what only it can see.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use mailculvert_alerts::{
    About, AccountFact, BudgetFact, CredentialFact, DeadLetterFact, QueueFact, QuotaFact, Snapshot,
    Subject, UnknownFact,
};
use mailculvert_app::{
    operate::{BudgetStore as _, BudgetUse, LimitStore as _},
    ports::StoreError,
};
use mailculvert_domain::{
    id::{AccountId, LimitId, ProjectId, QuotaGroupId, WorkspaceId},
    permission::{Resource, Scope},
    quota::{Forecast, LimitOwner, Provider, Purpose},
    state::{AccountHealth, AccountState, BreakerState},
    submission::{MessageClass, TenantScope},
    time::Timestamp,
};

use crate::{
    Store,
    dialect::{Row, Tx, args},
    dispatch::{NEVER, tenant},
    error::Fault,
};

const HOUR: Duration = Duration::from_secs(3600);
const PAGE: u32 = 500;

pub struct AlertFacts {
    /// Without what the process adds. The accounts are listed as healthy.
    pub snapshot: Snapshot,
    /// Environments that send mail, or would if an application tried.
    pub sending: Vec<(TenantScope, About)>,
}

struct Account {
    id: AccountId,
    workspace: Option<WorkspaceId>,
    provider: Provider,
    group: Option<QuotaGroupId>,
    name: String,
    state: AccountState,
    /// Workspaces whose mail may use it although it belongs to the instance.
    shared_with: Vec<WorkspaceId>,
}

/// What operators call things.
struct Names {
    projects: BTreeMap<ProjectId, String>,
    workspaces: BTreeMap<String, String>,
    others: BTreeMap<String, String>,
}

impl Names {
    async fn load(tx: &mut Tx) -> Result<Self, Fault> {
        async fn all(tx: &mut Tx, sql: &'static str) -> Result<BTreeMap<String, String>, Fault> {
            let rows = tx.rows(sql, &[]).await?;
            let name = |row: &Row| Ok((row.text("id")?.to_owned(), row.text("name")?.to_owned()));
            rows.iter().map(name).collect()
        }
        let projects = all(tx, "SELECT id, name FROM projects").await?.into_iter();
        let projects = projects.map(|(id, name)| Ok((id.parse()?, name)));
        let projects: Result<_, mailculvert_domain::id::InvalidId> = projects.collect();
        // Only those that a limit can belong to.
        let others = "SELECT id, name FROM quota_groups UNION ALL
                      SELECT c.id, c.name FROM credentials c
                      WHERE EXISTS (SELECT 1 FROM quota_limits l WHERE l.owner_kind = 'credential' AND l.owner_id = c.id)";
        Ok(Self {
            projects: projects.map_err(|_| Fault::corrupt("project"))?,
            workspaces: all(tx, "SELECT id, name FROM workspaces").await?,
            others: all(tx, others).await?,
        })
    }

    fn environment(&self, tenant: TenantScope) -> String {
        let project = self.projects.get(&tenant.project);
        format!(
            "{}, {}",
            project.map_or("?", String::as_str),
            tenant.environment
        )
    }

    fn about_environment(&self, tenant: TenantScope) -> About {
        About {
            subject: Subject::Environment(tenant),
            scope: Scope::Environment(tenant),
            shared_with: Vec::new(),
            name: self.environment(tenant),
        }
    }
}

async fn load_accounts(tx: &mut Tx) -> Result<Vec<Account>, Fault> {
    let sql = "SELECT id FROM workspaces WHERE archived_at IS NULL ORDER BY id";
    let everybody = tx.rows(sql, &[]).await?;
    let everybody = everybody.iter().map(|row| row.parse("id"));
    let everybody = everybody.collect::<Result<Vec<WorkspaceId>, _>>()?;
    let sql = "SELECT account_id, workspace_id FROM account_access ORDER BY workspace_id";
    let mut access: BTreeMap<AccountId, Vec<WorkspaceId>> = BTreeMap::new();
    for row in tx.rows(sql, &[]).await? {
        let users = access.entry(row.parse("account_id")?).or_default();
        users.push(row.parse("workspace_id")?);
    }
    let sql = "SELECT id, workspace_id, provider, quota_group_id, name, state, shared_with_all
               FROM accounts WHERE archived_at IS NULL ORDER BY id";
    let rows = tx.rows(sql, &[]).await?;
    rows.iter()
        .map(|row| {
            let id = row.parse("id")?;
            let workspace: Option<WorkspaceId> = row.opt_parse("workspace_id")?;
            Ok(Account {
                id,
                workspace,
                provider: row.parse("provider")?,
                group: row.opt_parse("quota_group_id")?,
                name: row.text("name")?.to_owned(),
                state: row.parse("state")?,
                shared_with: match workspace {
                    Some(_) => Vec::new(),
                    None if row.flag("shared_with_all")? => everybody.clone(),
                    None => access.remove(&id).unwrap_or_default(),
                },
            })
        })
        .collect()
}

/// Name and users of what a limit belongs to.
fn owner(owner: &LimitOwner, names: &Names, accounts: &[Account]) -> (String, Vec<WorkspaceId>) {
    let users = |uses: &dyn Fn(&Account) -> bool| {
        let users = accounts.iter().filter(|account| uses(account));
        let users = users.flat_map(|a| a.workspace.iter().chain(&a.shared_with));
        users
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let named = |names: &BTreeMap<String, String>| names.get(&owner.id()).cloned();
    let (name, users) = match owner {
        LimitOwner::Account(id) => {
            let account = accounts.iter().find(|account| account.id == *id);
            let shared_with = account.map(|account| account.shared_with.clone());
            (
                account.map(|account| account.name.clone()),
                shared_with.unwrap_or_default(),
            )
        }
        LimitOwner::Provider(code) => (
            Some(code.as_str().to_owned()),
            users(&|account| account.provider == *code),
        ),
        LimitOwner::QuotaGroup(id) => (
            named(&names.others),
            users(&|account| account.group == Some(*id)),
        ),
        LimitOwner::Workspace(_) => (named(&names.workspaces), Vec::new()),
        LimitOwner::Project(id) => (names.projects.get(id).cloned(), Vec::new()),
        LimitOwner::Credential(_) => (named(&names.others), Vec::new()),
    };
    (name.unwrap_or_else(|| owner.kind().to_owned()), users)
}

/// Rows with an environment and a number `n`.
async fn counted<T>(
    tx: &mut Tx,
    names: &Names,
    sql: &'static str,
    at: Timestamp,
    fact: impl Fn(About, u64) -> T,
) -> Result<Vec<T>, Fault> {
    let rows = tx.rows(sql, &args![at]).await?;
    rows.iter()
        .map(|row| {
            let about = names.about_environment(tenant(row)?);
            Ok(fact(about, row.number("n")?))
        })
        .collect()
}

async fn load_queues(tx: &mut Tx, names: &Names, now: Timestamp) -> Result<Vec<QueueFact>, Fault> {
    // `ready_at` and not `run_at`: a message that waits for its next try has waited since it could go.
    let sql = "SELECT j.workspace_id, j.project_id, j.environment, j.class, COUNT(*) AS n, MIN(j.ready_at) AS oldest_at
               FROM jobs j WHERE j.state IN ('scheduled', 'queued', 'deferred', 'leased') AND j.ready_at <= ?
                 AND NOT EXISTS (SELECT 1 FROM queue_pauses p WHERE p.lane IN ('', j.lane) AND p.class IN ('', j.class))
               GROUP BY j.workspace_id, j.project_id, j.environment, j.class";
    let rows = tx.rows(sql, &args![now]).await?;
    rows.iter()
        .map(|row| {
            let (tenant, class): (_, MessageClass) = (tenant(row)?, row.parse("class")?);
            Ok(QueueFact {
                about: About {
                    subject: Subject::Queue { tenant, class },
                    scope: Scope::Environment(tenant),
                    shared_with: Vec::new(),
                    name: names.environment(tenant),
                },
                class,
                messages: row.number("n")?,
                oldest_at: row.time("oldest_at")?,
            })
        })
        .collect()
}

async fn load_credentials(tx: &mut Tx) -> Result<Vec<CredentialFact>, Fault> {
    let sql = "SELECT id, workspace_id, project_id, environment, name, expires_at FROM credentials
               WHERE revoked_at IS NULL AND expires_at IS NOT NULL ORDER BY id";
    let rows = tx.rows(sql, &[]).await?;
    rows.iter()
        .map(|row| {
            let (id, tenant) = (row.parse("id")?, tenant(row)?);
            Ok(CredentialFact {
                about: About {
                    subject: Subject::Credential(id),
                    scope: Scope::Resource {
                        tenant,
                        resource: Resource::Credential(id),
                    },
                    shared_with: Vec::new(),
                    name: row.text("name")?.to_owned(),
                },
                expires_at: row.opt_time("expires_at")?,
                refused: false,
            })
        })
        .collect()
}

/// Also those that ended, until somebody revokes them.
async fn load_tokens(tx: &mut Tx) -> Result<Vec<CredentialFact>, Fault> {
    let sql = "SELECT t.id, t.name, a.name AS account, a.workspace_id, t.expires_at
               FROM service_account_tokens t JOIN service_accounts a ON a.id = t.service_account_id
               WHERE a.disabled_at IS NULL AND t.revoked_at IS NULL ORDER BY t.id";
    let rows = tx.rows(sql, &[]).await?;
    rows.iter()
        .map(|row| {
            let workspace = row.opt_parse("workspace_id")?;
            Ok(CredentialFact {
                about: About {
                    subject: Subject::ServiceToken(row.parse("id")?),
                    scope: workspace
                        .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace }),
                    shared_with: Vec::new(),
                    name: format!("{}, {}", row.text("account")?, row.text("name")?),
                },
                expires_at: row.opt_time("expires_at")?,
                refused: false,
            })
        })
        .collect()
}

impl Store {
    pub async fn alert_facts(&self, now: Timestamp) -> Result<AlertFacts, StoreError> {
        let quotas = self.alert_limits(now).await?;
        let mut budgets = Vec::new();
        loop {
            let after = budgets.last().map(|b: &BudgetUse| b.record.limit.id());
            let page = self.budgets(&[Scope::Instance], after, PAGE, now).await?;
            let is_last = page.len() < PAGE as usize;
            budgets.extend(page);
            if is_last {
                break;
            }
        }
        Ok(self.load_facts(quotas, budgets, now).await?)
    }

    /// Limits that are enforced: owner, scope, unit, cap, what is left and when it runs out.
    async fn alert_limits(
        &self,
        now: Timestamp,
    ) -> Result<Vec<mailculvert_app::operate::LimitUse>, StoreError> {
        let mut found = Vec::new();
        let mut after: Option<LimitId> = None;
        loop {
            let page = self.limits(&[Scope::Instance], after, PAGE, now).await?;
            let is_last = page.len() < PAGE as usize;
            after = page.last().map(|limit| limit.record.limit.id());
            let caps = page
                .into_iter()
                .filter(|limit| limit.record.purpose == Purpose::Cap);
            found.extend(caps);
            if is_last {
                return Ok(found);
            }
        }
    }

    async fn load_facts(
        &self,
        limits: Vec<mailculvert_app::operate::LimitUse>,
        budgets: Vec<BudgetUse>,
        now: Timestamp,
    ) -> Result<AlertFacts, Fault> {
        let mut tx = self.db.read().await?;
        let tx = &mut tx;
        let names = Names::load(tx).await?;
        let accounts = load_accounts(tx).await?;
        let quotas = limits.into_iter().map(|limit| {
            let (record, own) = (&limit.record, &limit.record.limit);
            let (name, shared_with) = owner(own.owner(), &names, &accounts);
            QuotaFact {
                about: About {
                    subject: Subject::Limit(own.id()),
                    scope: record.scope,
                    shared_with,
                    name: format!("{name}, {} {}", own.cap(), own.unit()),
                },
                remaining: own.remaining(limit.usage),
                cap: own.cap(),
                runs_out_at: match limit.forecast {
                    Some(Forecast::ExhaustedAt(at)) => Some(at),
                    _ => None,
                },
            }
        });
        let quotas = quotas.collect();
        let budgets = budgets.into_iter().map(|budget| {
            let limit = &budget.record.limit;
            let (name, _) = owner(limit.owner(), &names, &accounts);
            let currency = limit.terms().map(|terms| terms.currency.to_string());
            BudgetFact {
                about: About {
                    subject: Subject::Budget(limit.id()),
                    scope: budget.record.scope,
                    // Who only uses a shared account does not see what it costs.
                    shared_with: Vec::new(),
                    // Without the amount, which not everybody in the scope may see.
                    name: format!("{name}, {} a month", currency.unwrap_or_default()),
                },
                spent: budget.usage.consumed,
                budget: limit.cap(),
            }
        });
        let budgets = budgets.collect();
        let sending_accounts = accounts
            .iter()
            .filter(|account| account.state.takes_new_mail());
        let account_facts = sending_accounts.map(|account| AccountFact {
            about: About {
                subject: Subject::Account(account.id),
                scope: account
                    .workspace
                    .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace }),
                shared_with: account.shared_with.clone(),
                name: account.name.clone(),
            },
            health: AccountHealth::Healthy,
            breaker: BreakerState::Closed,
        });
        let queues = load_queues(tx, &names, now).await?;
        // One that is held for an exact repetition has a time, and nobody has to decide about it.
        let held = "SELECT workspace_id, project_id, environment, COUNT(*) AS n FROM jobs
                    WHERE state = 'held' AND run_at = ? GROUP BY workspace_id, project_id, environment";
        let unknown = |about, waiting| UnknownFact { about, waiting };
        let unknown = counted(tx, &names, held, NEVER, unknown).await?;
        let hour = i64::try_from(HOUR.as_micros()).unwrap_or(i64::MAX);
        let since = Timestamp::from_micros(now.as_micros().saturating_sub(hour));
        let dead = "SELECT workspace_id, project_id, environment, COUNT(*) AS n FROM messages
                    WHERE dead_at >= ? GROUP BY workspace_id, project_id, environment";
        let new = |about, added_in_last_hour| DeadLetterFact {
            about,
            added_in_last_hour,
        };
        let dead = counted(tx, &names, dead, since, new).await?;
        let mut credentials = load_credentials(tx).await?;
        credentials.extend(load_tokens(tx).await?);
        let sending = "SELECT x.workspace_id, x.project_id, x.environment FROM (
                         SELECT workspace_id, project_id, environment FROM credentials
                         WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
                         UNION SELECT workspace_id, project_id, environment FROM sources
                         WHERE enabled = 1 AND removed_at IS NULL) x
                       JOIN projects p ON p.id = x.project_id JOIN workspaces w ON w.id = p.workspace_id
                       WHERE p.archived_at IS NULL AND w.archived_at IS NULL";
        let sending = tx.rows(sending, &args![now]).await?;
        let sending = sending.iter().map(|row| {
            let tenant = tenant(row)?;
            Ok((tenant, names.about_environment(tenant)))
        });
        Ok(AlertFacts {
            sending: sending.collect::<Result<_, Fault>>()?,
            snapshot: Snapshot {
                storage_available: true,
                quotas: Some(quotas),
                queues: Some(queues),
                accounts: Some(account_facts.collect()),
                unknown_outcomes: Some(unknown),
                dead_letters: Some(dead),
                credentials: Some(credentials),
                budgets: Some(budgets),
                ..Snapshot::default()
            },
        })
    }
}
