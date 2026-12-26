//! Certificates from an authority, with the real program and Pebble, the test server of Let's Encrypt.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::{
    fs,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use reqwest::{Client, Method, StatusCode, redirect::Policy};
use serde_json::{Value, json};
use support::{
    ADMIN, Api, Gateway, Installation, PASSWORD, Smtp, authority, eventually, free_port, within,
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{Host, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, mpsc},
};
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};

const NAME: &str = "mail.example.test";
const CONTACT: &str = "canary-contact@example.com";
const PATIENCE: Duration = Duration::from_secs(90);

/// What the authority reaches as port 80 of the name. It asks every gateway and expects the same answer.
struct Port80 {
    port: u16,
    gateways: Arc<Mutex<Vec<SocketAddr>>>,
    /// One for every question, after it was answered.
    asked: mpsc::UnboundedReceiver<()>,
    /// How many answers may go to the authority.
    passes: Arc<Semaphore>,
}

impl Port80 {
    async fn open(passes: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tell, asked) = mpsc::unbounded_channel();
        let gateways: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
        let passes = Arc::new(Semaphore::new(passes));
        let this = Self {
            port,
            gateways: Arc::clone(&gateways),
            asked,
            passes: Arc::clone(&passes),
        };
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (gateways, tell) = (Arc::clone(&gateways), tell.clone());
                let passes = Arc::clone(&passes);
                tokio::spawn(async move {
                    let mut head = vec![0; 4096];
                    let length = stream.read(&mut head).await.unwrap();
                    let head = String::from_utf8_lossy(&head[..length]).into_owned();
                    let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
                    // The authority asks several times, also while a gateway starts again.
                    let mut answers = Vec::new();
                    for _ in 0..200 {
                        let all = gateways.lock().unwrap().clone();
                        answers.clear();
                        for gateway in &all {
                            let reply = reqwest::get(format!("http://{gateway}{path}"));
                            if let Ok(reply) = reply.await
                                && let Ok(answer) = reply.text().await
                            {
                                answers.push(answer);
                            }
                        }
                        if answers.len() == all.len() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    answers.dedup();
                    assert!(answers.len() < 2, "the gateways do not agree");
                    let answer = answers.pop().unwrap_or_else(|| "another server".to_owned());
                    let _ = tell.send(());
                    passes.acquire().await.unwrap().forget();
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", answer.len());
                    let reply = format!("{head}\r\nConnection: close\r\n\r\n{answer}");
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        this
    }

    fn lead_to(&self, gateways: &[&Gateway]) {
        *self.gateways.lock().unwrap() = gateways.iter().map(|gateway| gateway.http).collect();
    }
}

/// Settings and certificate of a Pebble that may start later.
struct Authority {
    port: u16,
    management: u16,
    files: [String; 3],
}

impl Authority {
    fn new() -> Self {
        Self {
            port: free_port(),
            management: free_port(),
            files: authority(),
        }
    }

    /// On the network of the host, so that it reaches listeners of the test.
    async fn start(&self, port_80: &Port80) -> ContainerAsync<GenericImage> {
        let [_, certificate, key] = &self.files;
        let settings = json!({ "pebble": {
            "listenAddress": format!("127.0.0.1:{}", self.port),
            "managementListenAddress": format!("127.0.0.1:{}", self.management),
            "certificate": "/authority/cert.pem", "privateKey": "/authority/key.pem",
            "httpPort": port_80.port, "tlsPort": 1, "ocspResponderURL": "",
            "externalAccountBindingRequired": false,
            "retryAfter": { "authz": 1, "order": 1 },
            "profiles": { "default": { "description": "The usual one", "validityPeriod": 7_776_000 } },
        } });
        GenericImage::new("ghcr.io/letsencrypt/pebble", "2.8.0")
            .with_wait_for(WaitFor::message_on_either_std("ACME directory available"))
            .with_network("host")
            .with_host(NAME, Host::Addr([127, 0, 0, 1].into()))
            .with_env_var("PEBBLE_VA_NOSLEEP", "1")
            .with_copy_to("/authority/config.json", settings.to_string().into_bytes())
            .with_copy_to("/authority/cert.pem", certificate.clone().into_bytes())
            .with_copy_to("/authority/key.pem", key.clone().into_bytes())
            .with_cmd(["-config", "/authority/config.json"])
            .start()
            .await
            .unwrap()
    }

    fn configure(&self, installation: &mut Installation) {
        let root = installation.directory.join("authority.pem");
        fs::write(&root, &self.files[0]).unwrap();
        installation.set("ACME_ROOT", root);
        installation.set("ACME_NAMES", NAME);
        installation.set("ACME_CONTACT", CONTACT);
        installation.set("ACME_ACCEPT_TERMS", "true");
        installation.set("ACME_ALLOW_INTERNAL", "true");
        let directory = format!("https://localhost:{}/dir", self.port);
        installation.set("ACME_DIRECTORY", directory);
    }

    /// Of the certificates that it issues.
    async fn root(&self) -> CertificateDer<'static> {
        let own = reqwest::Certificate::from_pem(self.files[0].as_bytes()).unwrap();
        let client = Client::builder().tls_certs_only([own]).build().unwrap();
        let url = format!("https://localhost:{}/roots/0", self.management);
        let pem = client.get(url).send().await.unwrap().text().await.unwrap();
        CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }
}

/// A session with a certificate of the authority, as soon as there is one.
async fn issued(gateway: &Gateway, root: &CertificateDer<'static>) -> Smtp {
    within(PATIENCE, "the certificate", async || {
        Smtp::start_tls_as(NAME, gateway.smtp, root).await.ok()
    })
    .await
}

async fn administrator(installation: &mut Installation, mut api: Api) -> Api {
    let code = installation.run("setup-code").stdout;
    let code = String::from_utf8(code).unwrap().trim().to_owned();
    installation.secrets.push(code.clone());
    let admin =
        json!({ "code": code, "email": ADMIN, "display_name": "Ann", "password": PASSWORD });
    api.post("/api/v1/setup/admin", admin, 201).await;
    api
}

/// Waits for this state and returns what the API shows.
async fn state(api: &mut Api, wanted: &str) -> Value {
    within(PATIENCE, wanted, async || {
        let shown = api.get("/api/v1/certificate").await;
        (shown["managed"]["state"] == wanted).then_some(shown)
    })
    .await
}

fn assert_no_key_is_readable(installation: &Installation) {
    let output = installation.output();
    for text in ["PRIVATE KEY", "key_pkcs8"] {
        assert!(!output.contains(text), "{text} was logged");
    }
    for file in ["mailculvert.db", "mailculvert.db-wal"] {
        let bytes = fs::read(installation.directory.join("data").join(file)).unwrap_or_default();
        let holds = |text: &str| {
            bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(!holds("PRIVATE KEY") && !holds("key_pkcs8"), "{file}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_ordered_and_renewed_for_smtp_and_https() {
    let (port_80, authority) = (Port80::open(Semaphore::MAX_PERMITS).await, Authority::new());
    let _pebble = authority.start(&port_80).await;
    let mut installation = Installation::new("acme-order");
    authority.configure(&mut installation);
    let https = free_port();
    installation.set("HTTPS_LISTEN", format!("127.0.0.1:{https}"));
    installation.set("HTTPS_REDIRECT", "true");
    installation.set("PUBLIC_URL", format!("https://{NAME}:{https}"));
    let gateway = installation.start().await;
    port_80.lead_to(&[&gateway]);
    let root = authority.root().await;
    let mut session = issued(&gateway, &root).await;
    let first = session.certificate();

    // The dashboard without a proxy: the same certificate, and nothing without encryption.
    let trusted = reqwest::Certificate::from_der(&root).unwrap();
    let client = Client::builder()
        .tls_certs_only([trusted])
        .redirect(Policy::none())
        .resolve(NAME, gateway.https);
    let api = Api {
        client: client.build().unwrap(),
        base: format!("https://{NAME}:{https}"),
        session: None,
    };
    let page = api.client.get(format!("http://{}/queue", gateway.http));
    let page = page.send().await.unwrap();
    assert_eq!(page.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        page.headers()["location"].to_str().unwrap(),
        format!("{}/queue", api.base)
    );
    let mut api = administrator(&mut installation, api).await;
    let sign_in = json!({ "email": ADMIN, "password": PASSWORD });
    let request = api.client.post(format!("{}/api/v1/session", api.base));
    let request = request.header("origin", &api.base).json(&sign_in);
    let reply = request.send().await.unwrap();
    let cookie = reply.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("; Secure"));
    assert!(reply.headers().contains_key("strict-transport-security"));

    let shown = state(&mut api, "active").await;
    assert_eq!(shown["source"], "managed");
    assert_eq!(shown["names"], json!([NAME]));
    assert_eq!(shown["managed"]["last_error"], Value::Null);

    let (status, _) = api
        .call(Method::POST, "/api/v1/certificate/renew", Value::Null)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    within(PATIENCE, "the renewal", async || {
        let new = Smtp::start_tls_as(NAME, gateway.smtp, &root).await.ok()?;
        (new.certificate() != first).then_some(())
    })
    .await;
    assert!(session.ask("NOOP").await.unwrap().starts_with("250"));
    api.get("/api/v1/certificate").await;

    // The next start uses it at once, without a new order.
    assert!(gateway.terminate().await.0.success());
    let orders = installation.output().matches("acme.ordering").count();
    let gateway = installation.start().await;
    let again = Smtp::start_tls_as(NAME, gateway.smtp, &root).await.unwrap();
    assert_ne!(again.certificate(), first);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let output = installation.output();
    assert_eq!(output.matches("acme.ordering").count(), orders);
    // Pebble says when it wants the renewal, and it was asked.
    assert!(output.contains("acme.renewal_planned"));
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
    assert_no_key_is_readable(&installation);
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_are_explained_and_leave_the_old_certificate() {
    let (port_80, authority) = (Port80::open(Semaphore::MAX_PERMITS).await, Authority::new());
    let mut installation = Installation::new("acme-failures");
    authority.configure(&mut installation);
    let gateway = installation.start().await;
    let mut api = administrator(&mut installation, Api::new(&gateway, None)).await;
    // Nobody listens there yet.
    let shown = state(&mut api, "failing").await;
    let why = shown["managed"]["last_error"].as_str().unwrap();
    assert!(why.contains("The authority cannot be used"), "{why}");
    assert_eq!(shown["source"], "generated");
    let own = installation.certificate();
    Smtp::start_tls_as("mailculvert.localhost", gateway.smtp, &own)
        .await
        .unwrap();

    // The name leads to another server.
    let _pebble = authority.start(&port_80).await;
    api.post("/api/v1/certificate/renew", Value::Null, 202)
        .await;
    let shown = within(PATIENCE, "the refusal", async || {
        let shown = api.get("/api/v1/certificate").await;
        let why = shown["managed"]["last_error"].as_str().unwrap_or_default();
        why.contains("another server").then_some(shown)
    })
    .await;
    assert_eq!(shown["managed"]["state"], "failing");

    port_80.lead_to(&[&gateway]);
    api.post("/api/v1/certificate/renew", Value::Null, 202)
        .await;
    issued(&gateway, &authority.root().await).await;
    state(&mut api, "active").await;
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
    assert_no_key_is_readable(&installation);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_order_goes_on_after_the_gateway_was_killed() {
    let (mut port_80, authority) = (Port80::open(0).await, Authority::new());
    let _pebble = authority.start(&port_80).await;
    let mut installation = Installation::new("acme-killed");
    authority.configure(&mut installation);
    let gateway = installation.start().await;
    port_80.lead_to(&[&gateway]);
    // The authority has asked, and nobody is left when it is content with the answer.
    let asked = tokio::time::timeout(PATIENCE, port_80.asked.recv()).await;
    asked.unwrap().unwrap();
    gateway.kill().await;
    port_80.passes.add_permits(Semaphore::MAX_PERMITS);

    let gateway = installation.start().await;
    port_80.lead_to(&[&gateway]);
    issued(&gateway, &authority.root().await).await;
    let output = installation.output();
    assert!(output.contains("acme.order_resumed"));
    assert_eq!(output.matches("acme.account_created").count(), 1);
    assert!(gateway.terminate().await.0.success());
    assert_no_key_is_readable(&installation);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_of_two_gateways_orders_and_both_serve_the_certificate() {
    let database = GenericImage::new("postgres", "18")
        .with_exposed_port(5432.tcp())
        // The image starts the server once to set it up, and then for good.
        .with_wait_for(WaitFor::message_on_stdout(
            "PostgreSQL init process complete",
        ))
        .with_wait_for(WaitFor::message_on_stderr("ready to accept connections"))
        .with_env_var("POSTGRES_PASSWORD", "canary-database")
        .start()
        .await
        .unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let (port_80, authority) = (Port80::open(0).await, Authority::new());
    let _pebble = authority.start(&port_80).await;
    let mut installation = Installation::new("acme-two");
    authority.configure(&mut installation);
    let url = format!("postgres://postgres:canary-database@127.0.0.1:{port}/postgres");
    installation.set("DATABASE_URL", url);
    let first = installation.start().await;
    installation.set("DATA_DIR", installation.directory.join("second"));
    let second = installation.start().await;
    // Every question goes to both, and both must know the same answer.
    port_80.lead_to(&[&first, &second]);
    port_80.passes.add_permits(Semaphore::MAX_PERMITS);
    let mut api = administrator(&mut installation, Api::new(&second, None)).await;
    // The first question may have come before there was a second gateway.
    within(PATIENCE, "the certificate", async || {
        let shown = api.get("/api/v1/certificate").await;
        if shown["managed"]["state"] == "failing" {
            api.post("/api/v1/certificate/renew", Value::Null, 202)
                .await;
        }
        (shown["managed"]["state"] == "active").then_some(())
    })
    .await;
    let root = authority.root().await;
    let (one, other) = (issued(&first, &root).await, issued(&second, &root).await);
    assert!(one.certificate() == other.certificate());

    let before = installation.output().matches("acme.issued").count();
    assert_eq!(before, 1);
    api.post("/api/v1/certificate/renew", Value::Null, 202)
        .await;
    for gateway in [&first, &second] {
        within(PATIENCE, "the renewal", async || {
            let new = Smtp::start_tls_as(NAME, gateway.smtp, &root).await.ok()?;
            (new.certificate() != one.certificate()).then_some(())
        })
        .await;
    }
    assert_eq!(installation.output().matches("acme.issued").count(), 2);
    for gateway in [first, second] {
        assert!(gateway.terminate().await.0.success());
    }
    installation.assert_no_secret_was_logged();
    assert_no_key_is_readable(&installation);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_own_certificate_that_ends_soon_opens_an_incident() {
    let mut installation = Installation::new("certificate-ends");
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.not_after = (SystemTime::now() + Duration::from_secs(5 * 86_400)).into();
    let certificate = params.self_signed(&key).unwrap();
    let files = ["cert.pem", "key.pem"].map(|name| installation.directory.join(name));
    fs::write(&files[0], certificate.pem()).unwrap();
    fs::write(&files[1], key.serialize_pem()).unwrap();
    installation.set("TLS_CERTIFICATE", &files[0]);
    installation.set("TLS_PRIVATE_KEY", &files[1]);
    let gateway = installation.start().await;
    let mut api = administrator(&mut installation, Api::new(&gateway, None)).await;
    let shown = api.get("/api/v1/certificate").await;
    assert_eq!(
        (&shown["source"], &shown["managed"]),
        (&json!("files"), &Value::Null)
    );
    api.post("/api/v1/certificate/renew", Value::Null, 409)
        .await;
    let incident = eventually("the incident", async || {
        let all = api.list("/api/v1/incidents?limit=50").await;
        all.into_iter()
            .find(|incident| incident["subject"]["kind"] == "certificate")
    })
    .await;
    assert_eq!(incident["condition"], "credential_trouble");
    assert_eq!(incident["name"], "TLS certificate");
    assert_eq!(incident["detail"], "ends in 4 days");
    gateway.kill().await;
}
