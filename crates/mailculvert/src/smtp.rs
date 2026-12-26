//! Connects the SMTP server to the credential check and the submit facade.

use std::{sync::Arc, time::Duration};

use mailculvert_app::{
    admin::{Changes, Credential, CredentialAccess, CredentialKind, Subject},
    dispatch::Dispatcher,
    ports::{Clock, Entropy},
    settings::LiveSettings,
    submit::{Draft, Envelope, SubmitError, Submitted, Submitter},
};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::RequestId,
    permission::Scope,
    submission::{DeliveryMode, EmailAddress, EnvelopeSender, MessageClass, Origin},
};
use mailculvert_providers::providers::ProviderRegistry;
use mailculvert_smtp::server::{
    Authenticator, BodySummary, Completion, Credentials, Identity, SessionInfo, SubmissionSink,
    Transaction,
};
use mailculvert_spool::Spool;
use mailculvert_store::Store;

pub type Dispatch = Dispatcher<Store, Spool, Arc<ProviderRegistry>>;

pub struct SignIn(pub CredentialAccess);

impl Authenticator for SignIn {
    async fn authenticate(&self, given: Credentials<'_>) -> Result<Identity, DomainError> {
        let (kind, username) = (CredentialKind::Smtp, Some(given.username));
        let checked = self.0.check(kind, username, given.password, given.client);
        Ok(identity(checked.await?))
    }
}

fn identity(credential: Credential) -> Identity {
    Identity {
        credential: credential.id,
        tenant: credential.tenant,
        senders: credential.allowed_senders,
        allows_null_sender: credential.null_sender,
        classes: credential.allowed_classes,
        // Checked together with the secret.
        networks: None,
        max_message_size: None,
        max_recipients: None,
        mode: credential.delivery_mode,
        trace_client: false,
        trace_credential: false,
    }
}

/// For a message that does not name its class. Mail of a credential that may not send `transactional` goes out
/// under the most urgent class that it may use.
fn class_of(allowed: &[MessageClass]) -> Option<MessageClass> {
    let usual = MessageClass::Transactional;
    if allowed.contains(&usual) {
        Some(usual)
    } else {
        allowed.iter().min().copied()
    }
}

pub struct Sink {
    pub dispatcher: Arc<Dispatch>,
    pub changes: Changes,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub settings: LiveSettings,
    pub max_recipients: u32,
    pub synchronous_timeout: Duration,
}

impl SubmissionSink for Sink {
    type Transaction = Submission;

    async fn begin(
        &self,
        session: &SessionInfo,
        sender: EnvelopeSender,
        _declared_size: Option<u64>,
    ) -> Result<Submission, DomainError> {
        let identity = &session.identity;
        let submitter = Submitter {
            tenant: identity.tenant,
            origin: Origin::Smtp {
                credential: identity.credential,
            },
            senders: identity.senders.clone(),
            null_sender: identity.allows_null_sender,
            classes: identity.classes.iter().copied().collect(),
            max_size: self.settings.get().delivery.max_message_bytes,
            max_recipients: self.max_recipients,
        };
        let mut random = [0; 10];
        self.entropy.fill(&mut random);
        let is_synchronous = identity.mode == DeliveryMode::Synchronous;
        let envelope = Envelope {
            request_id: RequestId::new(self.clock.now(), random),
            external_request_id: None,
            smtp_session_id: Some(session.id),
            client: Some(session.client),
            sender,
            recipients: Vec::new(),
            // The header of the message can name one.
            class: None,
            usual_class: class_of(&identity.classes).ok_or(ErrorCode::PermissionDenied)?,
            send_at: None,
            expires_at: None,
            idempotency_key: None,
            synchronous: is_synchronous.then_some(self.synchronous_timeout),
        };
        Ok(Submission {
            dispatcher: Arc::clone(&self.dispatcher),
            changes: self.changes.clone(),
            scope: Scope::Environment(identity.tenant),
            stage: Stage::Envelope(Box::new((submitter, envelope))),
        })
    }
}

enum Stage {
    Envelope(Box<(Submitter, Envelope)>),
    Body(Box<Draft<Store, Spool, Arc<ProviderRegistry>>>),
    /// The body could not be started.
    Failed,
}

pub struct Submission {
    dispatcher: Arc<Dispatch>,
    changes: Changes,
    scope: Scope,
    stage: Stage,
}

/// The session keeps the order, so this cannot happen.
fn out_of_order() -> DomainError {
    tracing::error!(event = "smtp.transaction_out_of_order");
    ErrorCode::Internal.into()
}

impl Transaction for Submission {
    /// Suppression is decided by the dispatcher, which records it in the timeline.
    async fn recipient(&mut self, address: EmailAddress) -> Result<(), DomainError> {
        let Stage::Envelope(open) = &mut self.stage else {
            return Err(out_of_order());
        };
        open.1.recipients.push(address);
        Ok(())
    }

    async fn begin_body(&mut self, received: &str) -> Result<(), DomainError> {
        let Stage::Envelope(open) = std::mem::replace(&mut self.stage, Stage::Failed) else {
            return Err(out_of_order());
        };
        let (submitter, envelope) = *open;
        let draft = self
            .dispatcher
            .submit(submitter, envelope, received.as_bytes());
        self.stage = Stage::Body(Box::new(draft.await.map_err(SubmitError::error)?));
        Ok(())
    }

    async fn write(&mut self, chunk: &[u8]) -> Result<(), DomainError> {
        let Stage::Body(draft) = &mut self.stage else {
            return Err(out_of_order());
        };
        draft.write(chunk).await
    }

    async fn finish(self, body: BodySummary) -> Result<Completion, DomainError> {
        let Stage::Body(draft) = self.stage else {
            return Err(out_of_order());
        };
        // An unconfirmed message gets a temporary error: a client has no key to repeat it safely, and a
        // possible duplicate is better than a lost message.
        let submitted = draft.finish(body.scan).await;
        match submitted.map_err(SubmitError::error)? {
            Submitted::Created {
                message, delivery, ..
            } => {
                self.changes.publish(self.scope, Subject::Message(message));
                // The states already say whether anything is or may be under way, which decides the reply.
                Ok(match delivery {
                    None => Completion::Stored(message),
                    Some(delivery) => Completion::Attempted {
                        id: message,
                        recipients: delivery
                            .recipients
                            .into_iter()
                            .map(|recipient| (recipient.state, recipient.reply))
                            .collect(),
                    },
                })
            }
            Submitted::Existing { message, .. } => Ok(Completion::Stored(message)),
            Submitted::Conflict => Err(ErrorCode::IdempotencyConflict.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_over_smtp_gets_a_class_that_its_credential_allows() {
        use MessageClass as C;
        assert_eq!(
            class_of(&[C::Otp, C::Transactional]),
            Some(C::Transactional)
        );
        assert_eq!(class_of(&[C::Reset, C::Otp]), Some(C::Otp));
        assert_eq!(class_of(&[]), None);
    }
}
