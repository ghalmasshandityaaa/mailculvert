//! A way to a server that the test can cut, and that gives the server an address before it runs.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[derive(Clone)]
pub struct Relay {
    pub port: u16,
    target: Arc<Mutex<Option<SocketAddr>>>,
    /// Rises with every cut.
    cuts: watch::Sender<u64>,
    is_blocked: Arc<AtomicBool>,
    accepted: Arc<AtomicU64>,
}

impl Relay {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = Self {
            port: listener.local_addr().unwrap().port(),
            target: Arc::default(),
            cuts: watch::Sender::new(0),
            is_blocked: Arc::default(),
            accepted: Arc::default(),
        };
        let serving = relay.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                serving.accepted.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(serving.clone().serve(stream));
            }
        });
        relay
    }

    async fn serve(self, mut stream: TcpStream) {
        let mut cuts = self.cuts.subscribe();
        let target = *self.target.lock().unwrap();
        let (Some(target), false) = (target, self.is_blocked.load(Ordering::SeqCst)) else {
            return;
        };
        let Ok(mut server) = TcpStream::connect(target).await else {
            return;
        };
        stream.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        tokio::select! {
            _ = cuts.changed() => {}
            _ = tokio::io::copy_bidirectional(&mut stream, &mut server) => {}
        }
    }

    pub fn lead_to(&self, port: u16) {
        *self.target.lock().unwrap() = Some(([127, 0, 0, 1], port).into());
    }

    pub fn cut(&self) {
        self.cuts.send_modify(|cuts| *cuts += 1);
    }

    pub fn block(&self, is_blocked: bool) {
        self.is_blocked.store(is_blocked, Ordering::SeqCst);
        self.cut();
    }

    pub fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }
}

/// Room for one broker. The tests share the machine.
pub fn limit(
    megabytes: i64,
) -> impl Fn(&mut testcontainers::bollard::models::HostConfig) + Send + Sync {
    move |config| config.memory = Some(megabytes * 1024 * 1024)
}

pub const STARTUP: Duration = Duration::from_secs(120);
