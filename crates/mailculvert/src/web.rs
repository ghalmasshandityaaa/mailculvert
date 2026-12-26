//! The way to identity providers, through the egress policy.

use std::time::Duration;

use mailculvert_app::{
    identity::{Web, WebError, WebRequest, WebResponse},
    ports::BoxFuture,
};
use mailculvert_providers::{
    egress::Egress,
    http::{HeaderMap, HttpClient, HttpLimits, HttpRequest, Method},
};

const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(8),
    body: 512 * 1024,
};

pub struct IdentityWeb(pub Egress);

impl IdentityWeb {
    async fn exchange(&self, request: WebRequest) -> Result<WebResponse, WebError> {
        let unusable = |what: &str| WebError(what.to_owned());
        let mut egress = self.0.clone();
        if request.allow_internal {
            let host = request.url.host_str().unwrap_or_default();
            let port = request.url.port_or_known_default();
            let port = port.ok_or_else(|| unusable("the address has no port"))?;
            let allowed = egress.allowing(host, port);
            egress = allowed.map_err(|error| WebError(error.to_string()))?;
        }
        // Sign-ins are rare, and each request has a policy of its own, so nothing is kept between them.
        let client = HttpClient::new(egress, Vec::new(), LIMITS);
        let client = client.map_err(|error| WebError(error.to_string()))?;

        let mut headers = HeaderMap::new();
        let mut add = |name: &'static str, value: &str| {
            let value = value
                .parse()
                .map_err(|_| unusable("a header is not valid"))?;
            headers.insert(name, value);
            Ok::<_, WebError>(())
        };
        add("accept", "application/json")?;
        if let Some(authorization) = &request.authorization {
            add("authorization", authorization.expose())?;
        }
        let (method, body) = match &request.form {
            None => (Method::GET, String::new()),
            Some(form) => {
                add("content-type", "application/x-www-form-urlencoded")?;
                (Method::POST, form.expose().clone())
            }
        };
        let request = HttpRequest {
            method,
            url: request.url,
            headers,
            body: body.into(),
        };
        let response = client.fetch(request).await;
        let response = response.map_err(|error| WebError(error.to_string()))?;
        let status = response.status.as_u16();
        let body = response.body().await;
        Ok(WebResponse {
            status,
            body: body.map_err(|error| WebError(error.to_string()))?.to_vec(),
        })
    }
}

impl Web for IdentityWeb {
    fn fetch(&self, request: WebRequest) -> BoxFuture<'_, Result<WebResponse, WebError>> {
        Box::pin(self.exchange(request))
    }
}
