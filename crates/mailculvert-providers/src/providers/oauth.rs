//! Access tokens of one account.

use std::{sync::Arc, time::Duration};

use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use mailculvert_app::ports::Clock;
use mailculvert_domain::time::Timestamp;
use serde::Deserialize;
use tokio::sync::Mutex;
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

use super::{AccountSource, SecretUpdate};
use crate::http::{HeaderMap, HttpClient, HttpRequest, Method};

/// A token is renewed this long before it expires, or at half its life if that is shorter.
const MARGIN: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Somebody has to connect the account again.
    #[error("the provider refuses the credentials of this account")]
    Refused,
    #[error("the provider issued no access token this time")]
    Unavailable,
}

pub type Form = Vec<(&'static str, Zeroizing<String>)>;

/// How the token endpoint is asked.
pub enum Grant {
    /// The refresh token, and the fields besides `grant_type` and `refresh_token`.
    Refresh(Zeroizing<String>, Form),
    /// Client credentials, or an assertion that is signed anew each time.
    Direct(Box<dyn Fn(Timestamp) -> Form + Send + Sync>),
}

/// Where the account is stored, so that a rotated refresh token outlives this process.
pub struct Origin {
    pub accounts: Arc<dyn AccountSource>,
    /// The account, its version and the secret field that holds the refresh token.
    pub update: SecretUpdate,
}

struct Access {
    token: Zeroizing<String>,
    renew_at: Timestamp,
    expires_at: Timestamp,
}

struct State {
    grant: Grant,
    access: Option<Access>,
    /// The refresh token in `grant` is newer than the stored one.
    is_unsaved: bool,
}

pub struct TokenCache {
    client: HttpClient,
    clock: Arc<dyn Clock>,
    endpoint: Url,
    origin: Origin,
    state: Arc<Mutex<State>>,
}

#[derive(Deserialize)]
struct Issued {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct Declined {
    error: String,
}

impl TokenCache {
    pub fn new(
        client: HttpClient,
        clock: Arc<dyn Clock>,
        endpoint: Url,
        grant: Grant,
        origin: Origin,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            clock,
            endpoint,
            origin,
            state: Arc::new(Mutex::new(State {
                grant,
                access: None,
                is_unsaved: false,
            })),
        })
    }

    /// A valid token. Callers that come during a refresh wait for its result.
    pub async fn token(self: &Arc<Self>) -> Result<Zeroizing<String>, TokenError> {
        let mut state = Arc::clone(&self.state).lock_owned().await;
        if let Some(access) = &state.access
            && self.clock.now() < access.renew_at
            && !state.is_unsaved
        {
            return Ok(access.token.clone());
        }
        // In a task of its own: a caller that gives up must not lose a refresh token that the
        // provider has just replaced.
        let cache = Arc::clone(self);
        let refresh = tokio::spawn(async move { cache.renew(&mut state).await });
        refresh.await.unwrap_or(Err(TokenError::Unavailable))
    }

    /// The provider refused the token before its time.
    pub async fn discard(&self) {
        self.state.lock().await.access = None;
    }

    async fn renew(&self, state: &mut State) -> Result<Zeroizing<String>, TokenError> {
        if state.is_unsaved {
            self.save(state).await;
        }
        let now = self.clock.now();
        if let Some(access) = &state.access
            && now < access.renew_at
        {
            return Ok(access.token.clone());
        }
        let issued = match self.ask(&state.grant, now).await {
            Ok(issued) => issued,
            Err(TokenError::Unavailable) => {
                // The old token may still do.
                let valid = state
                    .access
                    .as_ref()
                    .filter(|access| now < access.expires_at);
                return valid
                    .map(|a| a.token.clone())
                    .ok_or(TokenError::Unavailable);
            }
            Err(TokenError::Refused) => {
                state.access = None;
                return Err(TokenError::Refused);
            }
        };
        let token = Zeroizing::new(issued.access_token);
        let life = Duration::from_secs(issued.expires_in.unwrap_or(0));
        state.access = Some(Access {
            token: token.clone(),
            renew_at: now.plus(life.saturating_sub(MARGIN).max(life / 2)),
            expires_at: now.plus(life),
        });
        if let Grant::Refresh(current, _) = &mut state.grant
            && let Some(rotated) = issued.refresh_token.map(Zeroizing::new)
            && rotated != *current
        {
            *current = rotated;
            state.is_unsaved = true;
            self.save(state).await;
        }
        Ok(token)
    }

    /// Until it succeeds, every further use tries again. Mail goes on meanwhile.
    async fn save(&self, state: &mut State) {
        let Grant::Refresh(token, _) = &state.grant else {
            return;
        };
        let update = self.origin.update;
        match self
            .origin
            .accounts
            .save_secret(update, token.clone())
            .await
        {
            Ok(()) => state.is_unsaved = false,
            Err(error) => {
                tracing::error!(event = "account.refresh_token_not_saved", account = %update.account, %error);
            }
        }
    }

    async fn ask(&self, grant: &Grant, now: Timestamp) -> Result<Issued, TokenError> {
        let body = match grant {
            Grant::Refresh(token, form) => {
                let fixed = [
                    ("grant_type", "refresh_token"),
                    ("refresh_token", token.as_str()),
                ];
                encode(
                    fixed
                        .into_iter()
                        .chain(form.iter().map(|(n, v)| (*n, v.as_str()))),
                )
            }
            Grant::Direct(form) => encode(form(now).iter().map(|(n, v)| (*n, v.as_str()))),
        };
        let request = HttpRequest {
            method: Method::POST,
            url: self.endpoint.clone(),
            headers: HeaderMap::from_iter([
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                ),
                (ACCEPT, HeaderValue::from_static("application/json")),
            ]),
            body: body.into(),
        };
        let response = self.client.fetch(request).await;
        let response = response.map_err(|_| TokenError::Unavailable)?;
        let status = response.status;
        let body = response.body().await.map_err(|_| TokenError::Unavailable)?;
        if status.is_success() {
            return serde_json::from_slice(&body).map_err(|_| TokenError::Unavailable);
        }
        // RFC 6749 section 5.2. Google also answers `admin_policy_enforced`, Microsoft
        // `interaction_required`; both need a person.
        let declined = serde_json::from_slice::<Declined>(&body).ok();
        let is_refused = declined.is_some_and(|declined| {
            !matches!(
                declined.error.as_str(),
                "temporarily_unavailable" | "server_error" | "slow_down"
            )
        });
        if status.is_client_error() && status.as_u16() != 429 && is_refused {
            Err(TokenError::Refused)
        } else {
            Err(TokenError::Unavailable)
        }
    }
}

fn encode<'a>(form: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish()
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    };

    use mailculvert_testkit::TestClock;
    use serde_json::json;

    use super::*;
    use crate::{
        http::HttpLimits,
        providers::conformance::{Logs, NOW, One, account_id, answer, stored},
        testing::{Do, Server, World},
    };

    struct Setup {
        cache: Arc<TokenCache>,
        clock: Arc<TestClock>,
        server: Arc<Server>,
        saved: Arc<StdMutex<Vec<String>>>,
    }

    /// The token endpoint gives the answers in order, and repeats the last.
    async fn setup(grant: Grant, failures: usize, answers: &[(u16, &str)]) -> Setup {
        let world = World::new(&[("login.example", "8.8.8.8")]);
        let answers: Vec<_> = answers.iter().map(|(s, b)| (*s, (*b).to_owned())).collect();
        let count = AtomicUsize::new(0);
        let reply = move |_: &str| -> Do {
            let turn = count.fetch_add(1, Ordering::SeqCst).min(answers.len() - 1);
            answer(answers[turn].0, "", &answers[turn].1)
        };
        let server = world.serve("8.8.8.8", reply).await;
        let limits = HttpLimits {
            time: Duration::from_secs(5),
            body: 10_000,
        };
        let authorities = vec![world.authority.clone()];
        let client = HttpClient::new(world.script.egress(), authorities, limits).unwrap();
        let clock = Arc::new(TestClock::new(NOW));
        let accounts = One::new(stored("smtp", json!({}), &[]));
        accounts.failures.store(failures, Ordering::SeqCst);
        let saved = Arc::clone(&accounts.saved);
        let origin = Origin {
            accounts: Arc::new(accounts),
            update: SecretUpdate {
                account: account_id(),
                version: 1,
                field: "refresh_token",
            },
        };
        let endpoint = "https://login.example/token".parse().unwrap();
        let cache = TokenCache::new(client, Arc::clone(&clock) as _, endpoint, grant, origin);
        Setup {
            cache,
            clock,
            server,
            saved,
        }
    }

    fn refresh() -> Grant {
        let secret = Zeroizing::new("canary-client&secret".to_owned());
        Grant::Refresh(
            "canary-r1".to_owned().into(),
            vec![("client_secret", secret)],
        )
    }

    fn issued(token: &str, seconds: u64) -> String {
        json!({ "access_token": token, "expires_in": seconds, "token_type": "Bearer" }).to_string()
    }

    async fn token(setup: &Setup) -> Result<String, TokenError> {
        setup.cache.token().await.map(|token| token.to_string())
    }

    #[tokio::test]
    async fn one_refresh_serves_everybody_until_shortly_before_the_end() {
        let answers = [issued("t1", 3600), issued("t2", 3600)];
        let answers = answers.each_ref().map(|body| (200, body.as_str()));
        let setup = setup(refresh(), 0, &answers).await;
        let calls: Vec<_> = (0..20)
            .map(|_| {
                let cache = Arc::clone(&setup.cache);
                tokio::spawn(async move { cache.token().await.unwrap().to_string() })
            })
            .collect();
        for call in calls {
            assert_eq!(call.await.unwrap(), "t1");
        }
        assert_eq!(setup.server.requests().len(), 1);
        let request = setup.server.requests().remove(0);
        let form = "grant_type=refresh_token&refresh_token=canary-r1\
            &client_secret=canary-client%26secret";
        assert!(request.ends_with(form), "{request}");
        setup.clock.jump(Duration::from_secs(3600 - 301));
        assert_eq!(token(&setup).await.unwrap(), "t1");
        setup.clock.jump(Duration::from_secs(2));
        assert_eq!(token(&setup).await.unwrap(), "t2");
        setup.cache.discard().await;
        token(&setup).await.unwrap();
        assert_eq!(setup.server.requests().len(), 3);
        assert!(
            setup.saved.lock().unwrap().is_empty(),
            "nothing was rotated"
        );
    }

    #[tokio::test]
    async fn a_token_with_a_short_life_is_used_for_half_of_it() {
        let setup = setup(refresh(), 0, &[(200, &issued("t", 60))]).await;
        token(&setup).await.unwrap();
        setup.clock.jump(Duration::from_secs(29));
        token(&setup).await.unwrap();
        assert_eq!(setup.server.requests().len(), 1);
        setup.clock.jump(Duration::from_secs(2));
        token(&setup).await.unwrap();
        assert_eq!(setup.server.requests().len(), 2);
    }

    #[tokio::test]
    async fn a_rotated_refresh_token_is_saved_and_used() {
        let logs = Logs::capture();
        let rotated =
            r#"{"access_token":"canary-t1","expires_in":3600,"refresh_token":"canary-r2"}"#;
        // Saving fails twice; the token is used meanwhile, and saved with the third use.
        let setup = setup(
            refresh(),
            2,
            &[(200, rotated), (200, &issued("canary-t2", 3600))],
        )
        .await;
        for saved in [
            &[][..],
            &[],
            &["canary-r2".to_owned()],
            &["canary-r2".to_owned()],
        ] {
            assert_eq!(token(&setup).await.unwrap(), "canary-t1");
            assert_eq!(*setup.saved.lock().unwrap(), saved);
        }
        assert_eq!(setup.server.requests().len(), 1);
        setup.clock.jump(Duration::from_secs(3500));
        assert_eq!(token(&setup).await.unwrap(), "canary-t2");
        assert!(setup.server.requests()[1].contains("refresh_token=canary-r2&"));
        let logs = logs.text();
        assert!(logs.contains("account.refresh_token_not_saved"));
        assert!(!logs.contains("canary"), "{logs}");
    }

    #[tokio::test]
    async fn a_caller_that_gives_up_does_not_lose_the_rotated_token() {
        let rotated = r#"{"access_token":"t1","expires_in":3600,"refresh_token":"r2"}"#;
        let setup = setup(refresh(), 0, &[(200, rotated)]).await;
        {
            let mut call = std::pin::pin!(setup.cache.token());
            // Until the provider has rotated the token and its answer is on the way.
            while setup.server.requests().is_empty() {
                tokio::select! {
                    biased;
                    _ = &mut call => panic!("it was quicker than this test"),
                    () = tokio::task::yield_now() => {}
                }
            }
        }
        assert_eq!(token(&setup).await.unwrap(), "t1");
        assert_eq!(setup.server.requests().len(), 1);
        assert_eq!(*setup.saved.lock().unwrap(), ["r2"]);
    }

    #[tokio::test]
    async fn a_revoked_token_is_told_from_an_outage() {
        for (status, body, expected) in [
            // RFC 6749 section 5.2; Google and Microsoft use the same.
            (400, r#"{"error":"invalid_grant"}"#, TokenError::Refused),
            (401, r#"{"error":"invalid_client"}"#, TokenError::Refused),
            (
                400,
                r#"{"error":"admin_policy_enforced"}"#,
                TokenError::Refused,
            ),
            (
                400,
                r#"{"error":"temporarily_unavailable"}"#,
                TokenError::Unavailable,
            ),
            (400, "<html>", TokenError::Unavailable),
            (429, r#"{"error":"rate"}"#, TokenError::Unavailable),
            (503, r#"{"error":"server_error"}"#, TokenError::Unavailable),
            (200, "{}", TokenError::Unavailable),
        ] {
            let first = issued("t1", 3600);
            let setup = setup(refresh(), 0, &[(200, &first), (status, body)]).await;
            assert_eq!(token(&setup).await.unwrap(), "t1");
            // Due for renewal, and still valid for a minute.
            setup.clock.jump(Duration::from_secs(3540));
            let still_valid = match expected {
                TokenError::Refused => Err(TokenError::Refused),
                TokenError::Unavailable => Ok("t1".to_owned()),
            };
            assert_eq!(token(&setup).await, still_valid, "{status} {body}");
            setup.clock.jump(Duration::from_secs(61));
            assert_eq!(token(&setup).await, Err(expected), "{status} {body}");
        }
    }

    #[tokio::test]
    async fn an_assertion_is_made_anew_for_each_refresh() {
        let grant = Grant::Direct(Box::new(|now| {
            vec![("assertion", Zeroizing::new(now.as_micros().to_string()))]
        }));
        let setup = setup(grant, 0, &[(200, &issued("t", 3600))]).await;
        token(&setup).await.unwrap();
        setup.clock.jump(Duration::from_secs(3600));
        token(&setup).await.unwrap();
        let requests = setup.server.requests();
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0], requests[1]);
    }
}
