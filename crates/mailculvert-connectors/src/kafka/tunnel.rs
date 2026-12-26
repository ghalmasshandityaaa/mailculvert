//! The way to the brokers. krafka opens its own sockets, to whatever addresses the cluster announces, and its
//! only hook is a SOCKS5 proxy (RFC 1928). This is that proxy: on loopback, behind a password (RFC 1929) that
//! nobody else in the process or on the machine knows, and with the egress policy as the only way out.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use mailculvert_providers::egress::{Destination, Egress, EgressError};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

use crate::runner::lock;

pub const USER: &str = "mailculvert";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const SOCKS: u8 = 5;
const PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const SUCCEEDED: u8 = 0;
const NOT_ALLOWED: u8 = 2;
const UNREACHABLE: u8 = 4;

struct Shared {
    policy: Egress,
    internal_only: bool,
    password: String,
    /// The last destination that could not be reached, and why.
    failure: Mutex<Option<(String, u16, EgressError)>>,
}

/// Dropping it ends every connection to the brokers.
pub struct Tunnel {
    pub address: SocketAddr,
    shared: Arc<Shared>,
    _task: AbortOnDropHandle<()>,
}

impl Tunnel {
    pub async fn open(
        policy: Egress,
        internal_only: bool,
        password: String,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            policy,
            internal_only,
            password,
            failure: Mutex::default(),
        });
        let serving = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = connections.join_next() => {}
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            let shared = Arc::clone(&serving);
                            connections.spawn(async move { shared.serve(stream).await });
                        }
                        // Out of descriptors, for example.
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            }
        });
        Ok(Self {
            address,
            shared,
            _task: AbortOnDropHandle::new(task),
        })
    }

    pub fn failure(&self) -> Option<(String, u16, EgressError)> {
        lock(&self.shared.failure).clone()
    }
}

impl Shared {
    async fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let request = timeout(HANDSHAKE_TIMEOUT, self.request(&mut stream)).await;
        let Ok(Ok(Some((host, port)))) = request else {
            return Ok(());
        };
        let to = Destination {
            host: &host,
            port,
            internal_only: self.internal_only,
        };
        let opened = self.policy.open(to).await;
        let answer = match &opened {
            Ok(_) => SUCCEEDED,
            Err(EgressError::Unreachable(_)) => UNREACHABLE,
            Err(_) => NOT_ALLOWED,
        };
        if let Err(error) = &opened {
            *lock(&self.failure) = Some((host, port, *error));
        }
        // The address in the answer means nothing to the client.
        stream
            .write_all(&[SOCKS, answer, 0, 1, 0, 0, 0, 0, 0, 0])
            .await?;
        if let Ok(mut broker) = opened {
            stream.set_nodelay(true)?;
            tokio::io::copy_bidirectional(&mut stream, &mut broker).await?;
        }
        Ok(())
    }

    /// Where the client wants to go. `None` when it does not know the password or asks for something else.
    async fn request(&self, stream: &mut TcpStream) -> std::io::Result<Option<(String, u16)>> {
        if stream.read_u8().await? != SOCKS {
            return Ok(None);
        }
        let methods = text(stream).await?;
        if !methods.contains(&PASSWORD) {
            stream.write_all(&[SOCKS, NO_METHOD]).await?;
            return Ok(None);
        }
        stream.write_all(&[SOCKS, PASSWORD]).await?;
        let version = stream.read_u8().await?;
        let user = text(stream).await?;
        let password = text(stream).await?;
        let is_known =
            version == 1 && user == USER.as_bytes() && password == self.password.as_bytes();
        stream.write_all(&[1, u8::from(!is_known)]).await?;
        if !is_known {
            return Ok(None);
        }
        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        let [SOCKS, CONNECT, _, kind] = head else {
            return Ok(None);
        };
        let host = match kind {
            1 => Ipv4Addr::from(stream.read_u32().await?).to_string(),
            3 => match String::from_utf8(text(stream).await?) {
                Ok(name) => name,
                Err(_) => return Ok(None),
            },
            4 => Ipv6Addr::from(stream.read_u128().await?).to_string(),
            _ => return Ok(None),
        };
        Ok(Some((host, stream.read_u16().await?)))
    }
}

/// Bytes with their number in front.
async fn text(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::from(stream.read_u8().await?)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(tunnel: &Tunnel, password: &str, host: &str, port: u16) -> Option<u8> {
        let mut stream = TcpStream::connect(tunnel.address).await.unwrap();
        stream.write_all(&[5, 2, 0, 2]).await.unwrap();
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 2]);
        let mut sign_in = vec![1, USER.len() as u8];
        sign_in.extend(USER.as_bytes());
        sign_in.push(password.len() as u8);
        sign_in.extend(password.as_bytes());
        stream.write_all(&sign_in).await.unwrap();
        stream.read_exact(&mut answer).await.unwrap();
        if answer[1] != 0 {
            return None;
        }
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend(host.as_bytes());
        request.extend(port.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut answer = [0; 10];
        stream.read_exact(&mut answer).await.unwrap();
        Some(answer[1])
    }

    #[tokio::test]
    async fn leads_only_where_the_policy_permits_and_only_with_the_password() {
        let broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = broker.local_addr().unwrap().port();
        let policy = Egress::from_system().unwrap();
        let policy = policy.allowing("127.0.0.1", port).unwrap();
        let tunnel = Tunnel::open(policy, false, "secret".to_owned())
            .await
            .unwrap();
        assert_eq!(ask(&tunnel, "wrong", "127.0.0.1", port).await, None);
        assert_eq!(ask(&tunnel, "secret", "127.0.0.1", port).await, Some(0));
        for host in ["localhost", "169.254.169.254", "10.0.0.1", "0x7f.2"] {
            assert_eq!(ask(&tunnel, "secret", host, port).await, Some(NOT_ALLOWED));
            assert_eq!(tunnel.failure().unwrap().0, host);
        }
        // Another port of the allowed host.
        let answer = ask(&tunnel, "secret", "127.0.0.1", port ^ 1).await;
        assert_eq!(answer, Some(NOT_ALLOWED));
    }
}
