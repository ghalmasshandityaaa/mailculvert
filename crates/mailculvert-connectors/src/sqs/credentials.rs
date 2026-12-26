//! What signs the requests: an access key, or the role of the container that the gateway runs in.
//!
//! The usual lookup of AWS ends at the metadata address of the machine, whose role may be allowed far more than
//! the gateway should be. This one knows two places and no other: the token of a service account, which STS
//! exchanges for credentials, and the address that ECS and EKS put into the environment of a container. That
//! one is link-local as well, so it is asked only after an instance administrator has approved the role.

use bytes::Bytes;
use mailculvert_crypto::Secret;
use mailculvert_domain::time::Timestamp;
use mailculvert_providers::{
    http::{HeaderMap, HeaderValue, HttpClient, HttpError, HttpRequest, Method, StatusCode},
    providers::aws::Credentials,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::source::{Outcome, SourceError};

/// New credentials are fetched while the old ones are still good for this long.
const MARGIN_SECONDS: i64 = 300;
const CONTAINER: &str = "http://169.254.170.2";
const CONTAINER_HOSTS: [&str; 2] = ["169.254.170.2", "169.254.170.23"];

const FAILED: SourceError =
    SourceError::Failed("the credentials of the container's role cannot be fetched");

pub enum SignIn {
    Keys {
        id: String,
        secret: Secret<String>,
    },
    Role {
        /// Leads to the credentials of the container too.
        http: HttpClient,
        current: Mutex<Option<Temporary>>,
    },
}

#[derive(Clone)]
pub struct Temporary {
    id: String,
    secret: Zeroizing<String>,
    token: Zeroizing<String>,
    expires: jiff::Timestamp,
}

/// Where the environment says that the role is.
#[derive(Debug, PartialEq, Eq)]
enum Place {
    /// Role, and the file with the token of the service account.
    WebIdentity(String, String),
    Container {
        url: String,
        token_file: Option<String>,
        token: Option<String>,
    },
}

impl SignIn {
    /// With the session token, if there is one.
    pub async fn get(
        &self,
        region: &str,
        now: Timestamp,
    ) -> Outcome<(Credentials, Option<Zeroizing<String>>)> {
        let credentials = |id: &String, secret: Zeroizing<String>| Credentials {
            access_key_id: id.clone(),
            secret_access_key: secret,
            region: region.to_owned(),
            service: "sqs",
        };
        match self {
            Self::Keys { id, secret } => Ok((
                credentials(id, Zeroizing::new(secret.expose().clone())),
                None,
            )),
            Self::Role { http, current } => {
                let mut current = current.lock().await;
                let now = now.as_micros() / 1_000_000;
                let is_good = |known: &Temporary| known.expires.as_second() - now > MARGIN_SECONDS;
                let known = match current.take().filter(is_good) {
                    Some(known) => known,
                    None => {
                        let place = Place::find(|name| std::env::var(name).ok())?;
                        place.fetch(http, region).await?
                    }
                };
                let result = (
                    credentials(&known.id, known.secret.clone()),
                    Some(known.token.clone()),
                );
                *current = Some(known);
                Ok(result)
            }
        }
    }
}

impl Place {
    fn find(environment: impl Fn(&str) -> Option<String>) -> Outcome<Self> {
        let get = |name| environment(name).filter(|value| !value.is_empty());
        if let (Some(role), Some(file)) = (get("AWS_ROLE_ARN"), get("AWS_WEB_IDENTITY_TOKEN_FILE"))
        {
            return Ok(Self::WebIdentity(role, file));
        }
        let relative = get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
        let relative = relative.filter(|path| path.starts_with('/'));
        let url = relative.map(|path| format!("{CONTAINER}{path}"));
        let url = url.or_else(|| get("AWS_CONTAINER_CREDENTIALS_FULL_URI"));
        let url = url.ok_or(SourceError::Failed(
            "the gateway's container has no role; the role of the machine is never used",
        ))?;
        let parsed = Url::parse(&url).ok();
        let is_known = parsed.is_some_and(|url| {
            let host = url.host_str().unwrap_or_default();
            url.scheme() == "http"
                && url.port_or_known_default() == Some(80)
                && CONTAINER_HOSTS.contains(&host)
        });
        if !is_known {
            return Err(SourceError::Failed(
                "the environment names an address for credentials that is not that of ECS or EKS",
            ));
        }
        Ok(Self::Container {
            url,
            token_file: get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
            token: get("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
        })
    }

    async fn fetch(self, http: &HttpClient, region: &str) -> Outcome<Temporary> {
        // EKS replaces the files, so they are read each time.
        let read = async |file: String| {
            let text = tokio::fs::read_to_string(file).await;
            let text = text.map_err(|_| {
                SourceError::Failed("the token of the container's role cannot be read")
            })?;
            Outcome::Ok(Zeroizing::new(text.trim().to_owned()))
        };
        match self {
            Self::WebIdentity(role, file) => {
                let token = read(file).await?;
                let suffix = match region.starts_with("cn-") {
                    true => "amazonaws.com.cn",
                    false => "amazonaws.com",
                };
                let form = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("Action", "AssumeRoleWithWebIdentity")
                    .append_pair("Version", "2011-06-15")
                    .append_pair("RoleArn", &role)
                    .append_pair("RoleSessionName", "mailculvert")
                    .append_pair("WebIdentityToken", &token)
                    .finish();
                let mut request =
                    request(Method::POST, &format!("https://sts.{region}.{suffix}/"))?;
                let form_type = HeaderValue::from_static("application/x-www-form-urlencoded");
                request.headers.insert("content-type", form_type);
                request.body = Bytes::from(form);
                from_xml(&fetch(http, request).await?).ok_or(FAILED)
            }
            Self::Container {
                url,
                token_file,
                token,
            } => {
                let mut request = request(Method::GET, &url)?;
                let token = match token_file {
                    Some(file) => Some(read(file).await?),
                    None => token.map(Zeroizing::new),
                };
                if let Some(token) = token {
                    let mut value: HeaderValue = token.parse().map_err(|_| FAILED)?;
                    value.set_sensitive(true);
                    request.headers.insert("authorization", value);
                }
                from_json(&fetch(http, request).await?).ok_or(FAILED)
            }
        }
    }
}

fn request(method: Method, url: &str) -> Outcome<HttpRequest> {
    Ok(HttpRequest {
        method,
        url: Url::parse(url).map_err(|_| FAILED)?,
        headers: HeaderMap::new(),
        body: Bytes::new(),
    })
}

async fn fetch(http: &HttpClient, request: HttpRequest) -> Outcome<Bytes> {
    let response = http.fetch(request).await.map_err(|error| match error {
        HttpError::Egress(error) => error.into(),
        _ => FAILED,
    })?;
    if response.status != StatusCode::OK {
        return Err(FAILED);
    }
    response.body().await.map_err(|_| FAILED)
}

fn from_json(body: &[u8]) -> Option<Temporary> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Answer {
        access_key_id: String,
        secret_access_key: Zeroizing<String>,
        token: Zeroizing<String>,
        expiration: String,
    }
    let answer: Answer = serde_json::from_slice(body).ok()?;
    Some(Temporary {
        id: answer.access_key_id,
        secret: answer.secret_access_key,
        token: answer.token,
        expires: answer.expiration.parse().ok()?,
    })
}

/// None of these values can contain a character that XML escapes.
fn from_xml(body: &[u8]) -> Option<Temporary> {
    let text = std::str::from_utf8(body).ok()?;
    let value = |name: &str| {
        let (_, rest) = text.split_once(&format!("<{name}>"))?;
        Some(rest.split_once("</")?.0.trim().to_owned())
    };
    Some(Temporary {
        id: value("AccessKeyId")?,
        secret: value("SecretAccessKey")?.into(),
        token: value("SessionToken")?.into(),
        expires: value("Expiration")?.parse().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(environment: &[(&str, &str)]) -> Outcome<Place> {
        Place::find(|name| {
            let mut known = environment.iter();
            let found = known.find(|(known, _)| *known == name);
            found.map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn only_the_role_of_the_container_is_found() {
        let token = ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token");
        let container = ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/x");
        // The one that needs no metadata address comes first.
        let found = find(&[("AWS_ROLE_ARN", "arn"), token, container]).unwrap();
        assert_eq!(
            found,
            Place::WebIdentity("arn".to_owned(), "/token".to_owned())
        );
        let url = |found| match found {
            Ok(Place::Container { url, .. }) => Some(url),
            _ => None,
        };
        let ecs = "http://169.254.170.2/v2/x";
        assert_eq!(url(find(&[container])).as_deref(), Some(ecs));
        let full = |url| find(&[("AWS_CONTAINER_CREDENTIALS_FULL_URI", url)]);
        let eks = "http://169.254.170.23/v1/credentials";
        assert_eq!(url(full(eks)).as_deref(), Some(eks));
        for bad in [
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "http://169.254.170.2:8080/",
            "http://localhost/",
            "https://example.com/",
            "",
        ] {
            assert!(full(bad).is_err(), "{bad}");
        }
        let trick = ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "@10.0.0.1/");
        assert!(find(&[trick]).is_err());
        assert!(find(&[]).is_err());
    }

    #[test]
    fn reads_both_forms_of_the_answer() {
        let json =
            br#"{"RoleArn":"arn","AccessKeyId":"ASIA1","SecretAccessKey":"s/+=","Token":"t==",
            "Expiration":"2026-12-25T06:03:31Z"}"#;
        let xml =
            b"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
            <SessionToken>t==</SessionToken><SecretAccessKey>s/+=</SecretAccessKey>
            <Expiration>2026-12-25T06:03:31Z</Expiration><AccessKeyId>ASIA1</AccessKeyId>
            </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>";
        for found in [from_json(json), from_xml(xml)] {
            let found = found.unwrap();
            assert_eq!(found.id, "ASIA1");
            assert_eq!((&**found.secret, &**found.token), ("s/+=", "t=="));
            assert_eq!(found.expires.to_string(), "2026-12-25T06:03:31Z");
        }
        assert!(from_json(b"{}").is_none() && from_xml(b"<Error/>").is_none());
    }
}
