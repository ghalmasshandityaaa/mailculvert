//! Asking for a route without sending anything. The dispatcher answers, with the code that routes live
//! mail and with what it knows about its accounts at this moment.

use std::collections::BTreeSet;

use mailculvert_domain::{
    error::ErrorCode,
    id::{CredentialId, MessageId, PolicyId},
    permission::Scope,
    routing::{AttachedFile, Decision, Feature, Policy, PolicyDocument, Request},
    submission::{EmailAddress, EnvelopeSender, MessageClass, Recipients, TenantScope},
    time::Timestamp,
};

use super::{Operations, StoredMessage, policies::invalid_policy};
use crate::{
    identity::{FieldError, Proof, Reach, Refusal, random, right, storage},
    ports::{BoxFuture, StoreError},
};

const MAX_RECIPIENTS: usize = 1000;

#[derive(Debug, thiserror::Error)]
pub enum SimulationError {
    #[error("the project environment has no policy")]
    NoPolicy,
    #[error("the body is deleted or damaged")]
    PayloadUnreadable,
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug)]
pub enum SimulatedMessage {
    /// As the next attempt would see it. Once nothing is left to send, as if it were new.
    Stored(Box<StoredMessage>),
    New(Box<Request>),
}

#[derive(Debug)]
pub struct Simulation {
    /// Instead of the one that is bound to the project environment.
    pub policy: Option<Policy>,
    pub message: SimulatedMessage,
    /// Equal seeds give equal decisions.
    pub seed: u64,
}

/// What the use cases ask of the dispatcher.
pub trait Engine: Send + Sync + 'static {
    /// There is a job that is due at this time, or now.
    fn announce(&self, due: Option<Timestamp>);
    /// One decision for each group of recipients that share a rule. Reads the store and changes nothing,
    /// neither there nor in the dispatcher.
    fn simulate(
        &self,
        simulation: Simulation,
    ) -> BoxFuture<'_, Result<Vec<Decision>, SimulationError>>;
}

/// A message that does not exist, as the client sent it.
#[derive(Clone, Debug)]
pub struct Hypothetical {
    /// Empty for the null sender.
    pub sender: String,
    /// The address in the `From` field, if it is another one than the sender.
    pub from: Option<String>,
    pub recipients: Vec<String>,
    /// More recipients, whom the header does not name.
    pub hidden: Vec<String>,
    /// Names of attached files.
    pub attachments: Vec<String>,
    pub class: MessageClass,
    pub size: u64,
    pub credential: Option<CredentialId>,
    /// Submitted as MIME, which not every provider takes.
    pub raw_mime: bool,
    pub eight_bit: bool,
}

#[derive(Clone, Debug)]
pub enum SimulationMessage {
    /// The proof must be for the environment that the message lies in.
    Stored(MessageId),
    New(Hypothetical),
}

#[derive(Debug)]
pub enum RouteChoice {
    Bound,
    /// The active version when none is named.
    Policy(PolicyId, Option<u32>),
    /// Not saved. Checked like a policy that is.
    Draft(Box<PolicyDocument>),
}

#[derive(Debug)]
pub struct SimulationResult {
    pub is_draft: bool,
    pub decisions: Vec<Decision>,
}

impl Operations {
    /// `messages` is needed only for a stored message. The answer names no address.
    pub async fn simulate(
        &self,
        proof: Proof<'_, right::RouteRead>,
        policies: &Reach<'_, right::RouteRead>,
        messages: Option<&Reach<'_, right::MessageRead>>,
        route: RouteChoice,
        message: SimulationMessage,
    ) -> Result<SimulationResult, Refusal> {
        let Scope::Environment(tenant) = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        let caller = proof.caller();
        let is_draft = matches!(route, RouteChoice::Draft(_));
        let policy = match route {
            RouteChoice::Bound => None,
            RouteChoice::Policy(id, version) => {
                let policy = self.store.policy_version(policies.scopes(), id, version);
                let policy = policy.await?.ok_or(ErrorCode::NotFound)?;
                Some(policy)
            }
            RouteChoice::Draft(document) => {
                let id = PolicyId::new(caller.now(), random(&*self.entropy));
                let draft = document.into_draft(id, std::num::NonZeroU32::MIN);
                let places = vec![tenant.environment];
                let checked = self.store.check_policy(tenant.workspace, draft, places);
                Some(checked.await?.map_err(invalid_policy)?)
            }
        };
        let message = match message {
            SimulationMessage::New(message) => {
                SimulatedMessage::New(Box::new(request(tenant, message)?))
            }
            SimulationMessage::Stored(id) => {
                let reach = messages.ok_or(ErrorCode::NotFound)?;
                let found = self.store.stored_message(reach.scopes(), id, caller.now());
                let found = found.await?.ok_or(ErrorCode::NotFound)?;
                if found.submission.parts().tenant != tenant {
                    return Err(ErrorCode::NotFound.into());
                }
                SimulatedMessage::Stored(Box::new(found))
            }
        };
        let simulation = Simulation {
            policy,
            message,
            seed: u64::from_ne_bytes(random(&*self.entropy)),
        };
        let decisions = self.engine.simulate(simulation).await;
        let decisions = decisions.map_err(|error| match error {
            SimulationError::NoPolicy => Refusal::Invalid(vec![FieldError::new(
                "environment",
                "no_policy",
                "This project environment has no routing policy.",
            )]),
            SimulationError::PayloadUnreadable => Refusal::Invalid(vec![FieldError::new(
                "message_id",
                "payload_unreadable",
                "The body of this message is deleted or damaged.",
            )]),
            SimulationError::Store(error) => storage(error).into(),
        })?;
        Ok(SimulationResult {
            is_draft,
            decisions,
        })
    }

    /// The environment of a stored message, whose routes the caller must be allowed to read.
    pub async fn environment_of(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        id: MessageId,
    ) -> Result<TenantScope, Refusal> {
        let place = self.store.place(reach.scopes(), id).await?;
        Ok(place.ok_or(ErrorCode::NotFound)?.tenant)
    }
}

fn request(tenant: TenantScope, message: Hypothetical) -> Result<Request, Refusal> {
    let mut errors = Vec::new();
    let mut invalid = |path: String| {
        let message = "This is not a valid email address.";
        errors.push(FieldError::new(path, "invalid", message));
    };
    let sender = if message.sender.is_empty() {
        Some(EnvelopeSender::Null)
    } else {
        let address = message.sender.parse().map(EnvelopeSender::Mailbox);
        address.map_err(|_| invalid("sender".to_owned())).ok()
    };
    let author = match (&message.from, &sender) {
        (Some(from), _) => from.parse().map_err(|_| invalid("from".to_owned())).ok(),
        (None, Some(EnvelopeSender::Mailbox(sender))) => Some(sender.clone()),
        // The null sender stands in no header.
        (None, Some(EnvelopeSender::Null)) => {
            invalid("from".to_owned());
            None
        }
        (None, None) => None,
    };
    let mut recipients: Vec<EmailAddress> = Vec::with_capacity(message.recipients.len());
    for (list, texts) in [
        ("recipients", &message.recipients),
        ("hidden", &message.hidden),
    ] {
        for (i, text) in texts.iter().enumerate() {
            match text.parse() {
                Ok(address) => recipients.push(address),
                Err(_) => invalid(format!("{list}[{i}]")),
            }
        }
    }
    let named = recipients[..recipients.len().min(message.recipients.len())].to_vec();
    let mut files = Vec::with_capacity(message.attachments.len());
    for (i, name) in message.attachments.iter().enumerate() {
        match name.parse() {
            Ok(name) => files.push(AttachedFile {
                name,
                is_shown: false,
                is_empty: false,
            }),
            Err(_) => {
                let text = "This is not a valid file name.";
                errors.push(FieldError::new(
                    format!("attachments[{i}]"),
                    "invalid",
                    text,
                ));
            }
        }
    }
    let count = message.recipients.len() + message.hidden.len();
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        let text = "Give 1 to 1000 recipients.";
        errors.push(FieldError::new("recipients", "invalid", text));
    }
    let recipients = Recipients::try_from(recipients);
    let (Some(sender), Some(author), Ok(recipients), true) =
        (sender, author, recipients, errors.is_empty())
    else {
        return Err(Refusal::Invalid(errors));
    };
    let needs = [
        (message.raw_mime, Feature::RawMime),
        (message.raw_mime && message.eight_bit, Feature::EightBitMime),
    ];
    let needs = needs.into_iter().filter(|(needed, _)| *needed);
    Ok(Request {
        tenant,
        credential: message.credential,
        class: message.class,
        sender,
        authors: vec![author],
        message_recipients: u32::try_from(recipients.as_slice().len()).unwrap_or(u32::MAX),
        recipients,
        size: message.size,
        needs: needs.map(|(_, feature)| feature).collect::<BTreeSet<_>>(),
        named,
        files,
        attempts: Vec::new(),
    })
}
