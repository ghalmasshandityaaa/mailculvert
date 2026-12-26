//! An OpenID Connect provider that does what the test says, also what no honest provider would.
#![allow(
    clippy::expect_used,
    reason = "clippy.toml allows it in test functions, but not in the tools that they use"
)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use mailculvert_app::{
    identity::{Web, WebError, WebRequest, WebResponse},
    ports::{BoxFuture, Clock},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

use crate::{factor::base64url, lock};

pub const CLIENT: &str = "mailculvert";
pub const CLIENT_SECRET: &str = "canary client:secret";

/// What is wrong with the next ID tokens.
#[derive(Clone, Debug)]
pub enum Forgery {
    Claim(&'static str, Value),
    /// Signed with a key that the provider never published, under the name of one that it did.
    OtherKey,
    /// `alg: none`, and no signature.
    Unsigned,
    /// Signed with the published key as if it were a shared secret.
    PublicKeyAsSecret,
    /// Signed with the client secret, which the client knows too.
    ClientSecret,
}

struct Key {
    id: String,
    private: EncodingKey,
    public: Jwk,
}

impl Key {
    fn new(id: usize) -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING);
        let pair = pair.and_then(|pair| pair.to_pkcs8v1());
        let pair = pair.expect("no randomness");
        let private = EncodingKey::from_ec_der(pair.as_ref());
        let public = Jwk::from_encoding_key(&private, Algorithm::ES256);
        let mut public = public.expect("no key");
        let id = format!("key-{id}");
        public.common.key_id = Some(id.clone());
        Self {
            id,
            private,
            public,
        }
    }
}

struct Pending {
    query: HashMap<String, String>,
    claims: Value,
}

struct State {
    key: Key,
    keys_made: usize,
    pending: HashMap<String, Pending>,
    forgery: Option<Forgery>,
    requests: Vec<String>,
    names_itself: bool,
    is_down: bool,
}

pub struct ScriptedIdp {
    pub issuer: String,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

/// What the provider sends the browser back with.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The last part of the address that it leads to: which provider that address is for.
    pub provider: String,
    pub state: String,
    pub code: String,
    /// `iss`, once [`ScriptedIdp::name_itself`] was called.
    pub issuer: Option<String>,
}

fn reply(status: u16, body: &Value) -> WebResponse {
    WebResponse {
        status,
        body: body.to_string().into_bytes(),
    }
}

impl ScriptedIdp {
    pub fn new(issuer: &str, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            issuer: issuer.to_owned(),
            clock,
            state: Mutex::new(State {
                key: Key::new(0),
                keys_made: 1,
                pending: HashMap::new(),
                forgery: None,
                requests: Vec::new(),
                names_itself: false,
                is_down: false,
            }),
        })
    }

    pub fn forge(&self, forgery: Option<Forgery>) {
        lock(&self.state).forgery = forgery;
    }

    /// From now on announces and does what RFC 9207 says.
    pub fn name_itself(&self) {
        lock(&self.state).names_itself = true;
    }

    /// While it is down, it still notes what it is asked for.
    pub fn set_down(&self, is_down: bool) {
        lock(&self.state).is_down = is_down;
    }

    /// From now on signs with a new key, and publishes only that.
    pub fn rotate_key(&self) {
        let mut state = lock(&self.state);
        state.key = Key::new(state.keys_made);
        state.keys_made += 1;
    }

    /// The paths that were asked for.
    pub fn requests(&self) -> Vec<String> {
        lock(&self.state).requests.clone()
    }

    /// Somebody follows the link and signs in at the provider, as the person whom the claims describe.
    ///
    /// # Panics
    /// When the link does not ask for a code with PKCE, state and nonce.
    pub fn sign_in(&self, link: &Url, claims: Value) -> Answer {
        let query: HashMap<_, _> = link.query_pairs().into_owned().collect();
        assert!(link.as_str().starts_with(&self.issuer), "{link}");
        for (name, value) in [
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("code_challenge_method", "S256"),
        ] {
            assert_eq!(query.get(name).map(String::as_str), Some(value), "{name}");
        }
        assert!(query["nonce"].len() >= 32 && query["state"].len() >= 32);
        let mut state = lock(&self.state);
        let code = format!("canary-code-{}", state.pending.len());
        let back = &query["redirect_uri"];
        let answer = Answer {
            provider: back.rsplit('/').next().unwrap_or_default().to_owned(),
            state: query["state"].clone(),
            code: code.clone(),
            issuer: state.names_itself.then(|| self.issuer.clone()),
        };
        state.pending.insert(code, Pending { query, claims });
        answer
    }

    fn token(&self, state: &State, pending: &Pending) -> String {
        let now = self.clock.now().as_micros() / 1_000_000;
        let mut claims = json!({ "iss": self.issuer, "aud": CLIENT, "iat": now, "exp": now + 300,
            "nonce": pending.query["nonce"] });
        let mut set = |more: &Value| {
            for (name, value) in more.as_object().into_iter().flatten() {
                claims[name] = value.clone();
            }
        };
        set(&pending.claims);
        if let Some(Forgery::Claim(name, value)) = &state.forgery {
            set(&json!({ *name: value }));
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(state.key.id.clone());
        let symmetric = |secret: &[u8]| {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some(state.key.id.clone());
            let key = EncodingKey::from_secret(secret);
            encode(&header, &claims, &key.expect("no secret"))
        };
        let token = match &state.forgery {
            Some(Forgery::OtherKey) => encode(&header, &claims, &Key::new(99).private),
            Some(Forgery::PublicKeyAsSecret) => {
                symmetric(json!(state.key.public).to_string().as_bytes())
            }
            Some(Forgery::ClientSecret) => symmetric(CLIENT_SECRET.as_bytes()),
            Some(Forgery::Unsigned) => {
                let header = json!({ "alg": "none", "typ": "JWT", "kid": state.key.id });
                let part = |value: &Value| base64url(value.to_string().as_bytes());
                return format!("{}.{}.", part(&header), part(&claims));
            }
            _ => encode(&header, &claims, &state.key.private),
        };
        token.expect("the token cannot be signed")
    }

    /// A code works once, for the client that asked and that knows the verifier.
    fn exchange(&self, form: &str, authorization: Option<&str>) -> WebResponse {
        let form: HashMap<_, _> = url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        let mut state = lock(&self.state);
        let pending = state.pending.remove(&field("code"));
        // `canary client:secret` with form encoding, then in base64.
        let is_client =
            authorization == Some("Basic bWFpbGN1bHZlcnQ6Y2FuYXJ5K2NsaWVudCUzQXNlY3JldA==");
        let Some(pending) = pending.filter(|pending| {
            let digest = digest(&SHA256, field("code_verifier").as_bytes());
            is_client
                && field("grant_type") == "authorization_code"
                && field("redirect_uri") == pending.query["redirect_uri"]
                && base64url(digest.as_ref()) == pending.query["code_challenge"]
        }) else {
            return reply(400, &json!({ "error": "invalid_grant" }));
        };
        let token = self.token(&state, &pending);
        reply(
            200,
            &json!({ "access_token": "unused", "token_type": "Bearer", "id_token": token }),
        )
    }

    fn answer(&self, path: &str, form: Option<&str>, authorization: Option<&str>) -> WebResponse {
        let names_itself = {
            let mut state = lock(&self.state);
            state.requests.push(path.to_owned());
            if state.is_down {
                return reply(503, &json!({}));
            }
            state.names_itself
        };
        let issuer = &self.issuer;
        match path {
            "/.well-known/openid-configuration" => reply(
                200,
                &json!({ "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/keys"),
                    "authorization_response_iss_parameter_supported": names_itself }),
            ),
            "/keys" => reply(200, &json!({ "keys": [lock(&self.state).key.public] })),
            "/token" => self.exchange(form.unwrap_or_default(), authorization),
            _ => reply(404, &json!({})),
        }
    }

    /// Answers over real HTTP, one request per connection, until the task is dropped.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let (head, body) = loop {
                let mut chunk = [0; 4096];
                let Ok(count @ 1..) = stream.read(&mut chunk).await else {
                    break (String::new(), String::new());
                };
                request.extend(&chunk[..count]);
                let text = String::from_utf8_lossy(&request).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let head = head.to_owned();
                let length = header(&head, "content-length").and_then(|n| n.parse().ok());
                if body.len() >= length.unwrap_or(0) {
                    break (head, body.to_owned());
                }
            };
            let path = head.split(' ').nth(1).unwrap_or_default();
            let answer = self.answer(path, Some(&body), header(&head, "authorization"));
            let start = format!(
                "HTTP/1.1 {} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                answer.status,
                answer.body.len()
            );
            let _ = stream.write_all(start.as_bytes()).await;
            let _ = stream.write_all(&answer.body).await;
        }
    }
}

fn header<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    let mut lines = head.lines().filter_map(|line| line.split_once(": "));
    lines.find_map(|(name, value)| name.eq_ignore_ascii_case(wanted).then_some(value))
}

impl Web for ScriptedIdp {
    fn fetch(&self, request: WebRequest) -> BoxFuture<'_, Result<WebResponse, WebError>> {
        Box::pin(async move {
            if !request.url.as_str().starts_with(&self.issuer) {
                return Err(WebError("nobody is there".to_owned()));
            }
            let form = request.form.as_ref().map(|form| form.expose().as_str());
            let authorization = request.authorization.as_ref();
            let authorization = authorization.map(|value| value.expose().as_str());
            Ok(self.answer(request.url.path(), form, authorization))
        })
    }
}
