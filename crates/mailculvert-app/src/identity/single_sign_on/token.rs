//! ID tokens (OpenID Connect Core, section 3.1.3.7).

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{Jwk, JwkSet, PublicKeyUse},
};
use mailculvert_domain::{submission::EmailAddress, time::Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::identity::directory::IdentityProvider;

/// Only signatures that need the provider's private key. With the others, anybody who knows the public
/// key or the client secret could write a token.
const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];
/// For clocks that differ.
const LEEWAY_SECONDS: i64 = 60;

pub struct Person {
    pub subject: String,
    /// Only if the provider says that it has checked the address.
    pub verified_email: Option<EmailAddress>,
    pub name: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    nonce: Option<String>,
    aud: Value,
    azp: Option<String>,
    email: Option<String>,
    email_verified: Option<Value>,
    name: Option<String>,
    #[serde(flatten)]
    others: Map<String, Value>,
}

/// The published key that the token says it was signed with.
pub fn key<'a>(token: &str, keys: &'a JwkSet) -> Option<&'a Jwk> {
    let header = jsonwebtoken::decode_header(token).ok()?;
    let mut signing = keys.keys.iter().filter(|key| {
        let usage = key.common.public_key_use.as_ref();
        usage.is_none_or(|usage| *usage == PublicKeyUse::Signature)
    });
    match header.kid {
        Some(kid) => signing.find(|key| key.common.key_id.as_ref() == Some(&kid)),
        // Without a name there must be no choice.
        None => signing.next().filter(|_| signing.next().is_none()),
    }
}

/// The error names the check that failed, for the log.
pub fn verify(
    token: &str,
    keys: &JwkSet,
    provider: &IdentityProvider,
    nonce: &str,
    now: Timestamp,
) -> Result<Person, &'static str> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| "malformed")?;
    if !ALGORITHMS.contains(&header.alg) {
        return Err("algorithm");
    }
    let key = key(token, keys).ok_or("key")?;
    let declared = key
        .common
        .key_algorithm
        .map(|algorithm| algorithm.to_string());
    if declared.is_some_and(|declared| declared != format!("{:?}", header.alg)) {
        return Err("algorithm");
    }
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[&provider.issuer]);
    validation.set_audience(&[&provider.client_id]);
    validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
    // The library reads the system's clock. Below, time comes from ours.
    validation.validate_exp = false;
    let key = DecodingKey::from_jwk(key).map_err(|_| "key")?;
    let claims = jsonwebtoken::decode::<Claims>(token, &key, &validation);
    let claims = claims.map_err(|error| match error.kind() {
        jsonwebtoken::errors::ErrorKind::InvalidSignature => "signature",
        jsonwebtoken::errors::ErrorKind::InvalidIssuer => "issuer",
        jsonwebtoken::errors::ErrorKind::InvalidAudience => "audience",
        jsonwebtoken::errors::ErrorKind::InvalidAlgorithm => "algorithm",
        _ => "malformed",
    })?;
    let mut claims = claims.claims;

    // A token for several audiences must have been issued to us.
    let is_shared = claims.aud.as_array().is_some_and(|all| all.len() > 1);
    match &claims.azp {
        Some(party) if *party != provider.client_id => return Err("audience"),
        None if is_shared => return Err("audience"),
        _ => {}
    }
    let now = now.as_micros() / 1_000_000;
    if now >= claims.exp.saturating_add(LEEWAY_SECONDS) {
        return Err("expired");
    }
    let starts = claims.nbf.map_or(claims.iat, |start| start.max(claims.iat));
    if starts > now.saturating_add(LEEWAY_SECONDS) {
        return Err("not yet valid");
    }
    if claims.nonce.as_deref() != Some(nonce) {
        return Err("nonce");
    }
    if claims.sub.is_empty() {
        return Err("subject");
    }
    // Some providers write the boolean as text.
    let is_verified = match &claims.email_verified {
        Some(Value::Bool(verified)) => *verified,
        Some(Value::String(verified)) => verified == "true",
        _ => false,
    };
    let email = claims.email.filter(|_| is_verified);
    let groups = match claims.others.remove(&provider.groups_claim) {
        Some(Value::Array(groups)) => groups
            .into_iter()
            .filter_map(|group| match group {
                Value::String(group) => Some(group),
                _ => None,
            })
            .collect(),
        Some(Value::String(group)) => vec![group],
        _ => Vec::new(),
    };
    Ok(Person {
        subject: claims.sub,
        verified_email: email.and_then(|email| email.parse().ok()),
        name: claims.name,
        groups,
    })
}
