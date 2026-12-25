//! How a connection is opened. The egress policy implements [`Connector`].

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use mailculvert_app::ports::BoxFuture;
use tokio::net::{TcpStream, lookup_host};

use crate::wire::BoxStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination<'a> {
    pub host: &'a str,
    pub port: u16,
    /// Mail will be sent unencrypted. The connector must refuse an address outside the operator's
    /// own network.
    pub internal_only: bool,
}

/// Resolves the host, checks the addresses, and connects to one that it checked.
pub trait Connector: Send + Sync + 'static {
    fn connect<'a>(&'a self, destination: Destination<'a>) -> BoxFuture<'a, io::Result<BoxStream>>;
}

/// Connects to whatever the system resolver returns, private and metadata addresses included.
/// For tests: production goes through the egress policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct UncheckedConnector;

impl Connector for UncheckedConnector {
    fn connect<'a>(&'a self, destination: Destination<'a>) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let found = lookup_host((destination.host, destination.port)).await?;
            let addresses: Vec<SocketAddr> = found
                .filter(|address| !destination.internal_only || is_internal(address.ip()))
                .collect();
            if addresses.is_empty() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let stream = TcpStream::connect(&*addresses).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

fn is_internal(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plaintext_goes_to_internal_addresses_only() {
        for (address, internal) in [
            ("127.0.0.1", true),
            ("10.1.2.3", true),
            ("::1", true),
            ("fd00::1", true),
            ("::ffff:10.0.0.1", true),
            ("192.0.2.1", false),
            ("::ffff:192.0.2.1", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(is_internal(address.parse().unwrap()), internal, "{address}");
        }
        let refused = UncheckedConnector
            .connect(Destination {
                host: "192.0.2.1",
                port: 25,
                internal_only: true,
            })
            .await;
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }
}
