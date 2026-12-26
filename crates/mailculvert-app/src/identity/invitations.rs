//! Invitations. The link is shown once to whoever invites, because the gateway may not be able to send mail
//! yet.

use std::time::Duration;

use mailculvert_crypto::{ParsedToken, Secret, TokenKind};
use mailculvert_domain::{
    error::ErrorCode,
    id::{GrantId, InvitationId, UserId},
    submission::EmailAddress,
    time::Timestamp,
};
use serde_json::json;

use super::{
    Directory, FieldError, NewUser, Proof, RECENT, Reach, Refusal, Session, SignedIn, Visit,
    crypto,
    directory::{Admission, Admitted, Invitation, NewInvitation, RoleRef, describe, lowercase},
    members::check_end,
    random, right,
    sessions::hashing,
    setup::{check_name, check_password},
};

const LIFETIME: Duration = Duration::from_secs(7 * 86_400);

#[derive(Clone, Debug)]
pub struct InvitationDraft {
    pub email: String,
    pub role: RoleRef,
    /// Of the grant, not of the invitation.
    pub grant_expires_at: Option<Timestamp>,
}

/// The only place where the link ever appears.
#[derive(Debug)]
pub struct Invited {
    pub invitation: Invitation,
    pub link: Secret<String>,
}

fn refused() -> Refusal {
    Refusal::Invalid(vec![FieldError::new(
        "token",
        "invalid",
        "The invitation is wrong, used or expired. Ask for a new one.",
    )])
}

impl Directory {
    pub async fn invitations(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        after: Option<InvitationId>,
        limit: u32,
    ) -> Result<Vec<Invitation>, Refusal> {
        let now = reach.caller().now();
        let found = self.store.invitations(reach.scopes(), now, after, limit);
        Ok(found.await?)
    }

    /// The scope of the proof is where the invited person gets the role.
    pub async fn invite(
        &self,
        proof: Proof<'_, right::MemberManage>,
        draft: InvitationDraft,
    ) -> Result<Invited, Refusal> {
        let (caller, scope, now) = (proof.caller(), proof.scope(), proof.caller().now());
        caller.verified_within(RECENT)?;
        check_end("grant_expires_at", draft.grant_expires_at, now)?;
        let email = draft.email.trim().parse::<EmailAddress>().map_err(|_| {
            let message = "This is not a valid email address.";
            Refusal::Invalid(vec![FieldError::new("email", "invalid", message)])
        })?;
        let issued = self
            .identity
            .keyring
            .issue_token(TokenKind::Invitation)
            .map_err(crypto)?;
        let invitation = Invitation {
            id: InvitationId::new(now, random(&*self.identity.entropy)),
            email: lowercase(&email),
            role: draft.role,
            scope,
            grant_expires_at: draft.grant_expires_at,
            invited_by: caller.principal(),
            created_at: now,
            expires_at: now.plus(LIFETIME),
        };
        let change = (
            None,
            Some(describe(draft.role, scope, draft.grant_expires_at)),
        );
        let id = invitation.id.to_string();
        let audit = self.audit(caller, scope, "invitation.create", id, change);
        let new = NewInvitation {
            invitation: invitation.clone(),
            lookup: issued.lookup,
            verifier: issued.verifier,
        };
        self.store.create_invitation(new, audit).await?;
        tracing::info!(event = "invitation.created", invitation = %invitation.id);
        // After the number sign, a browser keeps it to itself: no server log and no referrer has it.
        let mut link = self.origin.clone();
        link.set_path("/invitation");
        link.set_fragment(Some(issued.token.expose()));
        Ok(Invited {
            invitation,
            link: Secret::new(link.into()),
        })
    }

    pub async fn revoke_invitation(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        id: InvitationId,
    ) -> Result<(), Refusal> {
        let caller = reach.caller();
        for scope in reach.scopes() {
            let action = "invitation.revoke";
            let audit = self.audit(caller, *scope, action, id.to_string(), (None, None));
            match self.store.revoke_invitation(*scope, id, audit).await {
                Err(crate::admin::ChangeError::NotFound) => {}
                other => return Ok(other?),
            }
        }
        Err(ErrorCode::NotFound.into())
    }

    /// The invitation for a genuine token that can still be accepted.
    pub(super) async fn open_invitation(
        &self,
        token: &str,
        now: Timestamp,
    ) -> Result<Option<Invitation>, Refusal> {
        let Some(parsed) = ParsedToken::parse(token.trim()) else {
            return Ok(None);
        };
        if parsed.kind() != TokenKind::Invitation {
            return Ok(None);
        }
        let found = self.store.invitation_by_lookup(parsed.lookup()).await?;
        let genuine = found.filter(|(invitation, verifier)| {
            self.identity.keyring.verify_token(&parsed, verifier) && now < invitation.expires_at
        });
        Ok(genuine.map(|(invitation, _)| invitation))
    }

    /// For somebody without an account here. The address is that of the invitation.
    pub async fn accept_invitation(
        &self,
        token: &Secret<String>,
        display_name: String,
        password: Secret<String>,
        visit: &Visit,
    ) -> Result<SignedIn, Refusal> {
        let mut errors = Vec::new();
        let display_name = check_name(display_name, &mut errors);
        check_password("password", &password, &mut errors);
        let (Some(display_name), true) = (display_name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let identity = &self.identity;
        let now = identity.clock.now();
        let invitation = self.open_invitation(token.expose(), now).await?;
        let invitation = invitation.ok_or_else(refused)?;
        if !self.store.security().await?.password_sign_in {
            return Err(Refusal::Blocked(
                "Passwords are turned off here. Sign in with a provider to accept the invitation.",
            ));
        }
        if self.store.is_known(&invitation.email).await? {
            return Err(Refusal::Blocked(
                "There is an account with this address. Sign in to it to accept the invitation.",
            ));
        }
        let hash = identity.passwords.hash(password).await.map_err(hashing)?;
        let user = UserId::new(now, random(&*identity.entropy));
        let new = NewUser {
            id: user,
            email: invitation.email.clone(),
            display_name,
            password_hash: Some(hash),
        };
        let (session, cookie) = identity.new_session(user, visit, now, false)?;
        let mut audit = identity.session_audit("invitation.accept", session.id, user, visit, now);
        audit.scope = invitation.scope;
        audit.resource = invitation.id.to_string();
        let admission = Admission {
            user: Admitted::New(new),
            invitation: Some((invitation.id, GrantId::new(now, random(&*identity.entropy)))),
            link: None,
            derived: None,
            challenge: None,
            session: Some((
                session,
                identity.login(visit, Some(user), "invitation", true, now),
            )),
            replaces: None,
            audit: vec![audit],
        };
        if !self.store.admit(admission).await? {
            return Err(refused());
        }
        tracing::info!(event = "invitation.accepted", invitation = %invitation.id, user = %user);
        let session = identity.authenticate(cookie.expose(), visit).await?;
        Ok(SignedIn { cookie, session })
    }

    /// For somebody who is signed in with the address that was invited.
    pub async fn join(&self, session: &Session, token: &Secret<String>) -> Result<(), Refusal> {
        session.is_complete()?;
        let now = session.caller.now();
        let invitation = self.open_invitation(token.expose(), now).await?;
        let own = invitation.filter(|invitation| invitation.email == session.user.email);
        let invitation = own.ok_or_else(refused)?;
        let mut audit = self.own_audit(session, "invitation.accept", invitation.id.to_string());
        audit.scope = invitation.scope;
        audit.after = Some(json!({ "user": session.user.id }));
        let grant = GrantId::new(now, random(&*self.identity.entropy));
        let admission = Admission {
            user: Admitted::Known(session.user.id),
            invitation: Some((invitation.id, grant)),
            link: None,
            derived: None,
            challenge: None,
            session: None,
            replaces: None,
            audit: vec![audit],
        };
        if !self.store.admit(admission).await? {
            return Err(refused());
        }
        self.changes.access_changed();
        Ok(())
    }
}
