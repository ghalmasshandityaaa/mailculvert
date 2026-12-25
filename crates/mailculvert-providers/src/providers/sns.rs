//! Amazon SNS over HTTPS.
//!
//! <https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html>

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use aws_lc_rs::signature::{
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use mailculvert_domain::time::Timestamp;
use mailculvert_smtp::base64;
use rustls::{
    pki_types::{CertificateDer, pem::PemObject},
    server::ParsedCertificate,
};
use serde::Deserialize;
use url::Url;

use super::webhook::{Events, WebhookRefusal, time};
use crate::http::{HeaderMap, HttpClient, HttpRequest, Method};

/// SNS documents none. It gives up after an hour of retries at most.
const MAX_AGE: Duration = Duration::from_secs(2 * 3600);
const MAX_AHEAD: Duration = Duration::from_secs(5 * 60);
/// AWS uses one certificate per region at a time.
const MAX_CERTIFICATES: usize = 16;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    #[serde(rename = "Type")]
    kind: String,
    message_id: String,
    topic_arn: String,
    subject: Option<String>,
    message: String,
    timestamp: String,
    signature_version: String,
    signature: String,
    #[serde(rename = "SigningCertURL")]
    signing_cert_url: String,
    token: Option<String>,
    #[serde(rename = "SubscribeURL")]
    subscribe_url: Option<String>,
}

impl Envelope {
    /// `None` for a type that does not exist, or one without a field that it must have.
    fn signed_text(&self) -> Option<String> {
        let mut fields = vec![("Message", &self.message), ("MessageId", &self.message_id)];
        match self.kind.as_str() {
            "Notification" => fields.extend(self.subject.as_ref().map(|s| ("Subject", s))),
            "SubscriptionConfirmation" | "UnsubscribeConfirmation" => {
                fields.push(("SubscribeURL", self.subscribe_url.as_ref()?));
            }
            _ => return None,
        }
        fields.push(("Timestamp", &self.timestamp));
        if self.kind != "Notification" {
            fields.push(("Token", self.token.as_ref()?));
        }
        fields.push(("TopicArn", &self.topic_arn));
        fields.push(("Type", &self.kind));
        Some(
            fields
                .iter()
                .map(|(name, value)| format!("{name}\n{value}\n"))
                .collect(),
        )
    }

    fn is_signed_with(&self, public_key: &[u8]) -> bool {
        let (Some(text), Some(signature)) = (
            self.signed_text(),
            base64::decode(self.signature.as_bytes()),
        ) else {
            return false;
        };
        let algorithm = match self.signature_version.as_str() {
            // Still the default of a topic.
            "1" => &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            "2" => &RSA_PKCS1_2048_8192_SHA256,
            _ => return false,
        };
        let key = UnparsedPublicKey::new(algorithm, public_key);
        key.verify(text.as_bytes(), &signature).is_ok()
    }
}

/// `arn:aws:sns:{region}:{account}:{name}`, also in the partitions `aws-cn` and `aws-us-gov`.
fn region_of(topic_arn: &str) -> Option<&str> {
    let mut parts = topic_arn.split(':');
    let is_topic = parts.next() == Some("arn")
        && parts
            .next()
            .is_some_and(|partition| partition.starts_with("aws"))
        && parts.next() == Some("sns");
    let region = parts.next()?;
    let is_name = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let is_complete = parts.clone().count() == 2 && parts.all(|part| !part.is_empty());
    let is_valid = is_topic && is_complete && !region.is_empty() && region.bytes().all(is_name);
    is_valid.then_some(region)
}

/// The topics in a setting, separated by commas or spaces. `None` if one is not a topic.
pub fn topics(setting: &str) -> Option<Vec<&str>> {
    let separate = |c: char| c == ',' || c.is_whitespace();
    let topics = setting.split(separate).filter(|topic| !topic.is_empty());
    topics
        .map(|topic| region_of(topic).map(|_| topic))
        .collect()
}

/// Only the SNS service itself, in the region of the topic. Everything else could be made by
/// whoever sends the call.
fn sns_url(text: &str, region: &str) -> Option<Url> {
    let url: Url = text.parse().ok()?;
    let host = url.host_str()?;
    let is_sns = host == format!("sns.{region}.amazonaws.com")
        || host == format!("sns.{region}.amazonaws.com.cn");
    let is_plain = url.username().is_empty() && url.password().is_none() && url.port().is_none();
    (url.scheme() == "https" && is_sns && is_plain).then_some(url)
}

pub struct Sns {
    client: HttpClient,
    /// The public key from each certificate, by URL.
    keys: Mutex<HashMap<String, Vec<u8>>>,
    /// Calls that need a certificate wait for each other, so that a flood fetches one at a time.
    fetching: tokio::sync::Mutex<()>,
}

impl Sns {
    pub fn new(client: HttpClient) -> Self {
        Self {
            client,
            keys: Mutex::default(),
            fetching: tokio::sync::Mutex::default(),
        }
    }

    /// Checks a call. A notification goes to `read`; a subscription to a listed topic is confirmed.
    pub async fn receive(
        &self,
        body: &[u8],
        topics: &[&str],
        now: Timestamp,
        read: fn(&str, &str) -> Events,
    ) -> Events {
        let envelope: Envelope =
            serde_json::from_slice(body).map_err(|_| WebhookRefusal::Malformed)?;
        // Before anything is fetched.
        if !topics.contains(&envelope.topic_arn.as_str()) {
            return Err(WebhookRefusal::NotAuthentic);
        }
        let region = region_of(&envelope.topic_arn).ok_or(WebhookRefusal::NotAuthentic)?;
        let certificate = sns_url(&envelope.signing_cert_url, region)
            .filter(|url| url.path().ends_with(".pem") && url.query().is_none())
            .ok_or(WebhookRefusal::NotAuthentic)?;
        let sent = time(&envelope.timestamp).ok_or(WebhookRefusal::Malformed)?;
        if now.since(sent) > MAX_AGE || sent.since(now) > MAX_AHEAD {
            return Err(WebhookRefusal::Stale);
        }
        if !envelope.is_signed_with(&self.key(certificate).await?) {
            return Err(WebhookRefusal::NotAuthentic);
        }
        match (envelope.kind.as_str(), &envelope.subscribe_url) {
            ("Notification", _) => read(&envelope.message_id, &envelope.message),
            ("SubscriptionConfirmation", Some(url)) => {
                let url = sns_url(url, region).ok_or(WebhookRefusal::NotAuthentic)?;
                self.get(url).await?;
                tracing::info!(event = "webhook.sns_subscribed");
                Ok(Vec::new())
            }
            _ => Ok(Vec::new()),
        }
    }

    fn known(&self, url: &Url) -> Option<Vec<u8>> {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.get(url.as_str()).cloned()
    }

    /// The certificate comes from the SNS host over TLS, which is what makes it trustworthy. Its
    /// own chain is not checked: AWS does not promise that the file holds the intermediates.
    async fn key(&self, url: Url) -> Result<Vec<u8>, WebhookRefusal> {
        if let Some(key) = self.known(&url) {
            return Ok(key);
        }
        let _turn = self.fetching.lock().await;
        if let Some(key) = self.known(&url) {
            return Ok(key);
        }
        let name = url.to_string();
        let file = self.get(url).await?;
        let certificate = CertificateDer::from_pem_slice(&file).ok();
        let key = certificate.and_then(|der| {
            let parsed = ParsedCertificate::try_from(&der).ok()?;
            Some(parsed.subject_public_key_info().to_vec())
        });
        let key = key.ok_or(WebhookRefusal::Unavailable)?;
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if keys.len() >= MAX_CERTIFICATES {
            keys.clear();
        }
        keys.insert(name, key.clone());
        Ok(key)
    }

    async fn get(&self, url: Url) -> Result<bytes::Bytes, WebhookRefusal> {
        let request = HttpRequest {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let response = self.client.fetch(request).await;
        let response = response.map_err(|_| WebhookRefusal::Unavailable)?;
        if !response.status.is_success() {
            return Err(WebhookRefusal::Unavailable);
        }
        response
            .body()
            .await
            .map_err(|_| WebhookRefusal::Unavailable)
    }
}
