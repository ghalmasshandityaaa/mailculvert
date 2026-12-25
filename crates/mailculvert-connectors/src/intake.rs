//! The submit facade without its type parameters.

use std::sync::Arc;

use mailculvert_app::{
    dispatch::Dispatcher,
    ports::{BoxFuture, DispatchStore, PayloadStore, SubmissionStore},
    runtime::Providers,
    submit::{Envelope, Structured, SubmitError, Submitted, Submitter},
};

pub enum Content<'a> {
    Structured(Structured<'a>),
    Mime {
        /// Complete header lines, stored in front of the body.
        trace: &'a str,
        body: &'a [u8],
        message_id: Option<String>,
    },
}

/// Accepts a message durably. It commits the receipt of the source position with the message, and returns
/// `Existing` for a position that it has accepted before.
pub trait Intake: Send + Sync + 'static {
    fn submit<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        content: Content<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>>;
}

impl<S, P, A> Intake for Arc<Dispatcher<S, P, A>>
where
    S: SubmissionStore + DispatchStore,
    P: PayloadStore,
    A: Providers,
{
    fn submit<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        content: Content<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>> {
        Box::pin(async move {
            match content {
                Content::Structured(message) => {
                    self.submit_structured(submitter, envelope, message).await
                }
                Content::Mime {
                    trace,
                    body,
                    message_id,
                } => {
                    // Inherent, not this trait's.
                    let dispatcher: &Arc<Dispatcher<S, P, A>> = self;
                    let draft =
                        Dispatcher::submit(dispatcher, submitter, envelope, trace.as_bytes());
                    let mut draft = draft.await?;
                    draft.write(body).await?;
                    draft.finish(message_id).await
                }
            }
        })
    }
}
