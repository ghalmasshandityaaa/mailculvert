//! The one way out. Every outgoing connection of the gateway is opened by [`Egress::open`], or goes
//! to an address from [`Egress::check`].

mod address;
#[cfg(test)]
mod tests;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_resolver::{
    TokioResolver,
    config::LookupIpStrategy,
    proto::rr::{RData, RecordType},
};
use mailculvert_app::{ports::BoxFuture, settings::LiveSettings};
use mailculvert_smtp::{BoxStream, client::Connector};
use tokio::{net::TcpStream, time::timeout};
use url::Host;

use crate::dns::{DnsFailed, DnsKind, DnsRecord};

pub use address::AddressClass;
use address::classify;
pub use mailculvert_smtp::client::Destination;

/// With the time for the connection, less than the 25 seconds that an account test may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Names the rule, never an address: a tenant may read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error("the host is not a valid name or address")]
    InvalidHost,
    #[error("the host has {0}, and no instance administrator has allowed this host and port")]
    NotAllowed(AddressClass),
    #[error("the host has {0}, which is never a permitted destination")]
    Forbidden(AddressClass),
    #[error(
        "a connection without encryption is possible only to an internal host and port that an \
         instance administrator has allowed"
    )]
    NeedsEncryption,
    #[error("the host name could not be resolved")]
    Unresolved,
    #[error("resolving the host name took too long")]
    LookupTimeout,
    #[error("the host cannot be reached: {0}")]
    Unreachable(io::ErrorKind),
}

/// Name resolution and connections, so that tests can script both.
pub(crate) trait Network: Send + Sync + 'static {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<Vec<IpAddr>>>;
    /// The records of exactly this name and kind, after any alias. None when the name does not
    /// exist or has no such record; an error when that cannot be said.
    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: DnsKind,
    ) -> BoxFuture<'a, Result<Vec<DnsRecord>, DnsFailed>>;
    fn dial(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>>;
}

struct SystemNetwork(TokioResolver);

impl Network for SystemNetwork {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<Vec<IpAddr>>> {
        Box::pin(async move {
            let found = self.0.lookup_ip(name).await.ok()?;
            Some(found.iter().collect())
        })
    }

    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: DnsKind,
    ) -> BoxFuture<'a, Result<Vec<DnsRecord>, DnsFailed>> {
        Box::pin(async move {
            let record_type = match kind {
                DnsKind::Txt => RecordType::TXT,
                DnsKind::Mx => RecordType::MX,
                DnsKind::Cname => RecordType::CNAME,
                DnsKind::A => RecordType::A,
                DnsKind::Aaaa => RecordType::AAAA,
            };
            // With the final dot, or the search domains of the system would be tried as well.
            let found = self.0.lookup(format!("{name}."), record_type).await;
            let found = match found {
                Ok(found) => found,
                Err(error) if error.is_no_records_found() => return Ok(Vec::new()),
                Err(_) => return Err(DnsFailed),
            };
            let target = |name: &dyn std::fmt::Display| {
                let name = name.to_string().to_ascii_lowercase();
                name.strip_suffix('.').unwrap_or(&name).to_owned()
            };
            let records = found.answers().iter().filter_map(|record| {
                if record.record_type() != record_type {
                    return None;
                }
                Some(match &record.data {
                    RData::TXT(txt) => {
                        DnsRecord::Txt(txt.txt_data.iter().map(|part| part.to_vec()).collect())
                    }
                    RData::MX(mx) => DnsRecord::Mx(mx.preference, target(&mx.exchange)),
                    RData::CNAME(alias) => DnsRecord::Cname(target(&alias.0)),
                    _ => DnsRecord::Address,
                })
            });
            Ok(records.collect())
        })
    }

    fn dial(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(TcpStream::connect(address))
    }
}

/// The policy, with the destinations that an instance administrator has allowed. Clones share the
/// resolver and its cache.
#[derive(Clone)]
pub struct Egress {
    network: Arc<dyn Network>,
    allowed: Arc<[(Host, u16)]>,
    allows_container_role: bool,
    /// How long a connection may take.
    settings: LiveSettings,
}

/// Where a container on ECS and on EKS gets the credentials of its own role, on port 80. The address with those
/// of the machine is not among them.
const CONTAINER_ROLE: [Ipv4Addr; 2] = [
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];

impl Egress {
    /// Allows no internal destination. Reads the resolver configuration of the system from disk,
    /// once; must be called inside a Tokio runtime.
    pub fn from_system() -> io::Result<Self> {
        let mut builder = TokioResolver::builder_tokio().map_err(io::Error::other)?;
        // Containers often have IPv6 addresses to look up but no route to them.
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let resolver = builder.build().map_err(io::Error::other)?;
        Ok(Self::with_network(Arc::new(SystemNetwork(resolver))))
    }

    pub(crate) fn with_network(network: Arc<dyn Network>) -> Self {
        Self {
            network,
            allowed: Arc::new([]),
            allows_container_role: false,
            settings: LiveSettings::default(),
        }
    }

    pub fn following(self, settings: LiveSettings) -> Self {
        Self { settings, ..self }
    }

    /// The same policy with one more allowed destination: exactly this host, as written or as an
    /// equal spelling of the same IP address, and this port. It covers private and loopback
    /// addresses and nothing else.
    pub fn allowing(&self, host: &str, port: u16) -> Result<Self, EgressError> {
        let mut allowed = self.allowed.to_vec();
        allowed.push((parse_host(host)?, port));
        Ok(Self {
            network: Arc::clone(&self.network),
            allowed: allowed.into(),
            allows_container_role: self.allows_container_role,
            settings: self.settings.clone(),
        })
    }

    /// The same policy, which also leads to the credentials of the container's own role. Only for a request that
    /// this gateway makes for itself, and only when an instance administrator has approved the role.
    pub fn allowing_container_role(&self) -> Self {
        Self {
            allows_container_role: true,
            ..self.clone()
        }
    }

    /// Asks the resolver, for diagnostics. Nothing is connected to what it answers.
    pub(crate) async fn records(
        &self,
        name: &str,
        kind: DnsKind,
    ) -> Result<Vec<DnsRecord>, DnsFailed> {
        self.network.records(name, kind).await
    }

    /// Connects to an address that was checked.
    pub async fn open(&self, to: Destination<'_>) -> Result<TcpStream, EgressError> {
        let addresses = self.check(to).await?;
        self.connect(&addresses).await
    }

    /// The addresses that [`Self::open`] would try, in its order and never empty, for a client
    /// that opens its own sockets. It must connect to one of these and not to the name, which could
    /// lead elsewhere by then, and check again for every new connection. TLS still needs the name.
    ///
    /// One forbidden address refuses the whole host, because the next lookup could return only
    /// that one.
    pub async fn check(&self, to: Destination<'_>) -> Result<Vec<SocketAddr>, EgressError> {
        let host = parse_host(to.host)?;
        if let Host::Ipv4(address) = &host
            && self.allows_container_role
            && to.port == 80
            && CONTAINER_ROLE.contains(address)
        {
            return Ok(vec![SocketAddr::new((*address).into(), to.port)]);
        }
        let is_allowed = self
            .allowed
            .iter()
            .any(|(h, p)| *h == host && *p == to.port);
        if to.internal_only && !is_allowed {
            return Err(EgressError::NeedsEncryption);
        }
        let addresses = self.resolve(host).await?;
        for address in &addresses {
            match classify(*address) {
                AddressClass::Public if to.internal_only => {
                    return Err(EgressError::NeedsEncryption);
                }
                AddressClass::Public => {}
                AddressClass::Private | AddressClass::Loopback if is_allowed => {}
                class @ (AddressClass::Private | AddressClass::Loopback) => {
                    return Err(EgressError::NotAllowed(class));
                }
                class => return Err(EgressError::Forbidden(class)),
            }
        }
        let with_port = |address| SocketAddr::new(address, to.port);
        Ok(addresses.into_iter().map(with_port).collect())
    }

    async fn resolve(&self, host: Host) -> Result<Vec<IpAddr>, EgressError> {
        let name = match host {
            Host::Ipv4(address) => return Ok(vec![address.into()]),
            Host::Ipv6(address) => return Ok(vec![address.into()]),
            Host::Domain(name) => name,
        };
        let found = timeout(LOOKUP_TIMEOUT, self.network.lookup(&name)).await;
        let found = found.map_err(|_| EgressError::LookupTimeout)?;
        found
            .filter(|addresses| !addresses.is_empty())
            .ok_or(EgressError::Unresolved)
    }

    async fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream, EgressError> {
        let limit = self.settings.get().delivery.connect_timeout_seconds;
        let limit = Duration::from_secs(limit.into());
        // A silent address leaves time for the next one.
        let for_each = limit / u32::try_from(addresses.len()).unwrap_or(3).clamp(1, 3);
        let mut last = io::ErrorKind::TimedOut;
        let attempts = async {
            for address in addresses {
                let dial = self.network.dial(*address);
                last = match timeout(for_each, dial).await {
                    Ok(Ok(stream)) => return Some(stream),
                    Ok(Err(error)) => error.kind(),
                    Err(_) => io::ErrorKind::TimedOut,
                };
            }
            None
        };
        let stream = timeout(limit, attempts).await.ok().flatten();
        let stream = stream.ok_or(EgressError::Unreachable(last))?;
        // Only costs latency when it fails.
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

impl Connector for Egress {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let stream = self.open(to).await.map_err(io::Error::other)?;
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

/// Reads a host as a browser would: `0x7f.1` and `2130706433` are IP addresses, not names. An IPv6
/// address may have brackets and a zone.
pub(crate) fn parse_host(text: &str) -> Result<Host, EgressError> {
    let bare = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text);
    if !bare.contains(':') {
        return Host::parse(text).map_err(|_| EgressError::InvalidHost);
    }
    let address = bare.split_once('%').map_or(bare, |(address, _)| address);
    let address: Ipv6Addr = address.parse().map_err(|_| EgressError::InvalidHost)?;
    Ok(match address.to_canonical() {
        IpAddr::V4(address) => Host::Ipv4(address),
        IpAddr::V6(address) => Host::Ipv6(address),
    })
}

/// As TLS and the resolver take it: an IPv6 address has no brackets here.
pub(crate) fn host_text(host: &Host) -> String {
    match host {
        Host::Domain(name) => name.clone(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    }
}
