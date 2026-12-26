use std::{io::ErrorKind, net::SocketAddr};

use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::{
        op::{Message, ResponseCode},
        rr::{Name, Record, rdata},
    },
};
use mailculvert_smtp::client::Connector;
use tokio::{
    net::{TcpListener, UdpSocket},
    time::Instant,
};

use super::{AddressClass::*, *};
use crate::testing::{SILENT, Script};

/// A name server on this host, so that the real resolver reads real answers.
async fn name_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let query = request.queries[0].clone();
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_desired = true;
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            let name = |text: &str| Name::from_ascii(text).unwrap();
            let record = |owner: &str, data: RData| Record::from_rdata(name(owner), 60, data);
            let parts = vec!["v=spf1 ".to_owned(), "-all".to_owned()];
            let text = record(
                "txt.test.",
                RData::TXT(rdata::TXT::try_new(parts.into_iter().map(String::into_bytes)).unwrap()),
            );
            let alias = record("alias.test.", RData::CNAME(rdata::CNAME(name("TXT.test."))));
            match (query.name().to_ascii().as_str(), query.query_type()) {
                ("txt.test.", RecordType::TXT) => {
                    response.add_answer(text);
                }
                ("alias.test.", RecordType::TXT) => {
                    response.add_answer(alias).add_answer(text);
                }
                ("alias.test.", RecordType::CNAME) => {
                    response.add_answer(alias);
                }
                ("null.test.", RecordType::MX) => {
                    let null = RData::MX(rdata::MX::new(0, Name::root()));
                    response.add_answer(record("null.test.", null));
                }
                ("gone.test.", _) => response.metadata.response_code = ResponseCode::NXDomain,
                ("broken.test.", _) => response.metadata.response_code = ResponseCode::ServFail,
                _ => {}
            }
            let response = response.to_vec().unwrap();
            socket.send_to(&response, from).await.unwrap();
        }
    });
    address
}

#[tokio::test]
async fn the_role_of_the_container_opens_two_addresses_and_nothing_else() {
    let policy = Egress::with_network(Arc::new(Script::default()));
    let check = async |policy: &Egress, host: &str, port: u16| {
        let to = Destination {
            host,
            port,
            internal_only: true,
        };
        policy.check(to).await.is_ok()
    };
    assert!(!check(&policy, "169.254.170.2", 80).await);
    let role = policy.allowing_container_role();
    for host in ["169.254.170.2", "169.254.170.23"] {
        assert!(check(&role, host, 80).await);
        assert!(!check(&role, host, 443).await);
    }
    for host in ["169.254.169.254", "169.254.170.3", "127.0.0.1", "10.0.0.1"] {
        assert!(!check(&role, host, 80).await, "{host}");
    }
    // An allowance for a source does not open them.
    let allowed = policy.allowing("169.254.170.2", 80).unwrap();
    assert!(!check(&allowed, "169.254.170.2", 80).await);
}

#[tokio::test]
async fn records_and_failures_are_told_apart() {
    let server = name_server().await;
    let mut connection = ConnectionConfig::udp();
    connection.port = server.port();
    let server = NameServerConfig::new(server.ip(), true, vec![connection]);
    let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
    let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let network = SystemNetwork(builder.build().unwrap());
    let ask = |name, kind| network.records(name, kind);
    let split = DnsRecord::Txt(vec![b"v=spf1 ".to_vec(), b"-all".to_vec()]);
    assert_eq!(ask("txt.test", DnsKind::Txt).await, Ok(vec![split.clone()]));
    assert_eq!(ask("alias.test", DnsKind::Txt).await, Ok(vec![split]));
    let target = DnsRecord::Cname("txt.test".to_owned());
    assert_eq!(ask("alias.test", DnsKind::Cname).await, Ok(vec![target]));
    let null = DnsRecord::Mx(0, String::new());
    assert_eq!(ask("null.test", DnsKind::Mx).await, Ok(vec![null]));
    assert_eq!(ask("gone.test", DnsKind::Txt).await, Ok(Vec::new()));
    assert_eq!(ask("empty.test", DnsKind::Txt).await, Ok(Vec::new()));
    assert_eq!(ask("broken.test", DnsKind::Txt).await, Err(DnsFailed));
}

/// The script refuses every connection, so this is what a permitted destination looks like.
const PERMITTED: EgressError = EgressError::Unreachable(ErrorKind::ConnectionRefused);

const TABLE: &[(&str, AddressClass)] = &[
    // Public.
    ("1.1.1.1", Public),
    ("8.8.8.8", Public),
    ("9.255.255.255", Public),
    ("11.0.0.0", Public),
    ("100.63.255.255", Public),
    ("100.128.0.0", Public),
    ("126.255.255.255", Public),
    ("128.0.0.1", Public),
    ("169.253.255.255", Public),
    ("169.255.0.0", Public),
    ("172.15.255.255", Public),
    ("172.32.0.0", Public),
    ("192.0.1.1", Public),
    ("192.167.255.255", Public),
    ("192.169.0.0", Public),
    ("198.17.255.255", Public),
    ("198.20.0.0", Public),
    ("223.255.255.255", Public),
    ("134744072", Public),
    ("2606:4700:4700::1111", Public),
    ("[2a00:1450:4001:81b::200e]", Public),
    ("2001:4860:4860::8888", Public),
    ("::ffff:8.8.8.8", Public),
    ("64:ff9b::8.8.8.8", Public),
    ("2002:808:808::1", Public),
    // Private.
    ("10.0.0.0", Private),
    ("10.255.255.255", Private),
    ("172.16.0.1", Private),
    ("172.31.255.255", Private),
    ("192.168.0.1", Private),
    ("192.168.255.255", Private),
    ("::ffff:10.0.0.1", Private),
    ("[::ffff:c0a8:1]", Private),
    ("fc00::1", Private),
    ("fdff:ffff::1", Private),
    ("0xa.1", Private),
    ("167772161", Private),
    ("012.0.0.1", Private),
    ("10.1", Private),
    // Loopback.
    ("127.0.0.1", Loopback),
    ("127.255.255.254", Loopback),
    ("127.1", Loopback),
    ("127.0.0.1.", Loopback),
    ("2130706433", Loopback),
    ("0x7f000001", Loopback),
    ("0x7f.0.0.1", Loopback),
    ("0X7F.1", Loopback),
    ("0177.0.0.1", Loopback),
    ("017700000001", Loopback),
    ("127.0.0x0.01", Loopback),
    ("%31%32%37.0.0.1", Loopback),
    ("１２７.０.０.１", Loopback),
    ("127。0。0。1", Loopback),
    ("::1", Loopback),
    ("[::1]", Loopback),
    ("0:0:0:0:0:0:0:1", Loopback),
    ("::1%lo", Loopback),
    ("::ffff:127.0.0.1", Loopback),
    ("::ffff:7f00:1", Loopback),
    // Link-local.
    ("169.254.0.1", LinkLocal),
    ("169.254.255.255", LinkLocal),
    ("fe80::1", LinkLocal),
    ("fe80::1%eth0", LinkLocal),
    ("[fe80::1%25eth0]", LinkLocal),
    ("febf::1", LinkLocal),
    // Shared.
    ("100.64.0.1", Shared),
    ("100.127.255.255", Shared),
    ("64:ff9b::100.64.0.1", Shared),
    // Metadata.
    ("169.254.169.254", Metadata),
    ("2852039166", Metadata),
    ("0xa9fea9fe", Metadata),
    ("0251.0376.0251.0376", Metadata),
    ("::ffff:169.254.169.254", Metadata),
    ("64:ff9b::a9fe:a9fe", Metadata),
    ("2002:a9fe:a9fe::", Metadata),
    ("169.254.170.2", Metadata),
    ("169.254.170.23", Metadata),
    ("100.100.100.200", Metadata),
    ("192.0.0.192", Metadata),
    ("168.63.129.16", Metadata),
    ("fd00:ec2::254", Metadata),
    ("fd00:ec2::23", Metadata),
    ("fd20:ce::254", Metadata),
    ("fd00:c1::a9fe:a9fe", Metadata),
    ("fd00:42::42", Metadata),
    ("fe80::a9fe:a9fe", Metadata),
    // Unspecified, multicast, broadcast.
    ("0.0.0.0", Unspecified),
    ("0", Unspecified),
    ("0x0", Unspecified),
    ("::", Unspecified),
    ("::ffff:0.0.0.0", Unspecified),
    ("224.0.0.1", Multicast),
    ("239.255.255.255", Multicast),
    ("ff02::1", Multicast),
    ("255.255.255.255", Broadcast),
    ("4294967295", Broadcast),
    // Reserved.
    ("0.1.2.3", Reserved),
    ("192.0.0.1", Reserved),
    ("192.0.2.1", Reserved),
    ("198.51.100.1", Reserved),
    ("203.0.113.1", Reserved),
    ("198.18.0.1", Reserved),
    ("198.19.255.255", Reserved),
    ("192.88.99.1", Reserved),
    ("240.0.0.1", Reserved),
    ("::127.0.0.1", Reserved),
    ("::10.0.0.1", Reserved),
    ("::169.254.169.254", Reserved),
    ("::ffff:0:127.0.0.1", Reserved),
    ("64:ff9b::10.0.0.1", Reserved),
    ("64:ff9b::127.0.0.1", Reserved),
    ("64:ff9b:1::10.0.0.1", Reserved),
    ("2002:7f00:1::1", Reserved),
    ("2002:c0a8:101::1", Reserved),
    ("2001::1", Reserved),
    ("2001:2::1", Reserved),
    ("2001:db8::1", Reserved),
    ("3fff::1", Reserved),
    ("100::1", Reserved),
    ("fec0::1", Reserved),
    ("4000::1", Reserved),
];

const NOT_HOSTS: &[&str] = &[
    "",
    " ",
    "256.1.1.1",
    "1.2.3.4.5",
    "4294967296",
    "0x7f.0.0.0.1",
    "127.0.0.1:80",
    "::1::",
    "[::1",
    "[127.0.0.1]",
    "::g",
    "a b",
    "user@example.com",
    "example.com/path",
    "example.com\0.internal",
];

fn to(host: &str, port: u16) -> Destination<'_> {
    Destination {
        host,
        port,
        internal_only: false,
    }
}

fn verdict(class: AddressClass, is_allowed: bool) -> EgressError {
    match class {
        Public => PERMITTED,
        Private | Loopback if is_allowed => PERMITTED,
        Private | Loopback => EgressError::NotAllowed(class),
        _ => EgressError::Forbidden(class),
    }
}

#[tokio::test]
async fn addresses_and_spellings_follow_the_policy() {
    let script = Script::new();
    let egress = script.egress();
    for (host, class) in TABLE {
        let result = egress.open(to(host, 25)).await.err();
        assert_eq!(result, Some(verdict(*class, false)), "{host}");
        let allowing = egress.allowing(host, 25).unwrap();
        let result = allowing.open(to(host, 25)).await.err();
        assert_eq!(
            result,
            Some(verdict(*class, true)),
            "{host} with an allowance"
        );
        // The same address behind a name.
        if let Ok(address) = host.parse::<IpAddr>() {
            script.name("name.example", &[&[&address.to_string()]]);
            let result = egress.open(to("name.example", 25)).await.err();
            assert_eq!(result, Some(verdict(*class, false)), "{host} by name");
        }
    }
    for dialed in script.dialed() {
        let address: SocketAddr = dialed.parse().unwrap();
        assert!(matches!(
            classify(address.ip()),
            Public | Private | Loopback
        ));
    }
}

#[tokio::test]
async fn what_is_not_a_host_is_refused() {
    let script = Script::new();
    for host in NOT_HOSTS {
        let result = script.egress().open(to(host, 25)).await.err();
        assert_eq!(result, Some(EgressError::InvalidHost), "{host:?}");
    }
    assert!(script.dialed().is_empty());
}

/// DNS rebinding: the address that was checked is the one that is used.
#[tokio::test]
async fn a_second_answer_cannot_replace_the_checked_one() {
    let script = Script::new();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    script.route("8.8.8.8", server.local_addr().unwrap());
    script.name("rebind.example", &[&["8.8.8.8"], &["10.0.0.5"]]);
    let egress = script.egress();
    assert!(egress.open(to("rebind.example", 443)).await.is_ok());
    let second = egress.open(to("rebind.example", 443)).await.err();
    assert_eq!(second, Some(EgressError::NotAllowed(Private)));
    assert_eq!(script.dialed(), ["8.8.8.8:443"]);
}

#[tokio::test]
async fn one_private_address_refuses_the_whole_name() {
    let script = Script::new();
    for answer in [["8.8.8.8", "10.0.0.5"], ["10.0.0.5", "8.8.8.8"]] {
        script.name("mixed.example", &[&answer]);
        let result = script.egress().open(to("mixed.example", 443)).await.err();
        assert_eq!(result, Some(EgressError::NotAllowed(Private)));
    }
    script.name("mixed.example", &[&["10.0.0.5", "169.254.169.254"]]);
    let allowing = script.egress().allowing("mixed.example", 443).unwrap();
    let result = allowing.open(to("mixed.example", 443)).await.err();
    assert_eq!(result, Some(EgressError::Forbidden(Metadata)));
    assert!(script.dialed().is_empty());
}

#[tokio::test]
async fn an_allowance_is_for_one_host_and_port() {
    let script = Script::new();
    script.name("relay.internal", &[&["10.0.0.5"]]);
    script.name("other.internal", &[&["10.0.0.5"]]);
    let egress = script.egress().allowing("Relay.Internal", 25).unwrap();
    let open = async |host, port| egress.open(to(host, port)).await.err();
    assert_eq!(open("relay.internal", 25).await, Some(PERMITTED));
    let refused = Some(EgressError::NotAllowed(Private));
    assert_eq!(open("relay.internal", 26).await, refused);
    assert_eq!(open("other.internal", 25).await, refused);
    assert_eq!(open("10.0.0.5", 25).await, refused);
    assert_eq!(script.dialed(), ["10.0.0.5:25"]);
    // The policy it was made from stays as it was.
    let result = script.egress().open(to("relay.internal", 25)).await.err();
    assert_eq!(result, refused);
    // The name may move inside the network, but never to the metadata service.
    script.name("relay.internal", &[&["169.254.169.254"]]);
    let refused = Some(EgressError::Forbidden(Metadata));
    assert_eq!(open("relay.internal", 25).await, refused);
}

#[tokio::test]
async fn plaintext_needs_an_allowed_internal_destination() {
    let script = Script::new();
    script.name("relay.internal", &[&["10.0.0.5"]]);
    script.name("public.example", &[&["8.8.8.8"]]);
    script.name("mixed.example", &[&["10.0.0.5", "8.8.8.8"]]);
    let egress = script.egress();
    let plain = |host| Destination {
        internal_only: true,
        ..to(host, 25)
    };
    let refused = Some(EgressError::NeedsEncryption);
    for host in [
        "relay.internal",
        "public.example",
        "mixed.example",
        "8.8.8.8",
    ] {
        assert_eq!(egress.open(plain(host)).await.err(), refused, "{host}");
        let allowing = egress.allowing(host, 25).unwrap();
        let expected = if host == "relay.internal" {
            Some(PERMITTED)
        } else {
            refused
        };
        assert_eq!(allowing.open(plain(host)).await.err(), expected, "{host}");
    }
    assert_eq!(script.dialed(), ["10.0.0.5:25"]);
}

#[tokio::test]
async fn the_next_checked_address_is_used_when_one_refuses() {
    let script = Script::new();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    script.route("8.8.4.4", server.local_addr().unwrap());
    script.name("many.example", &[&["9.9.9.9", "8.8.4.4", "8.8.8.8"]]);
    assert!(script.egress().open(to("many.example", 25)).await.is_ok());
    assert_eq!(script.dialed(), ["9.9.9.9:25", "8.8.4.4:25"]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_address_leaves_time_for_the_next() {
    let script = Script::new();
    script.name("many.example", &[&[SILENT, "8.8.4.4"]]);
    let result = script.egress().open(to("many.example", 25)).await.err();
    assert_eq!(result, Some(PERMITTED));
    assert_eq!(script.dialed(), ["1.2.3.4:25", "8.8.4.4:25"]);
}

#[tokio::test(start_paused = true)]
async fn lookups_and_connections_end_in_time() {
    let script = Script::new();
    let egress = script.egress();
    let started = Instant::now();
    let slow = egress.open(to("slow.example", 25)).await.err();
    assert_eq!(slow, Some(EgressError::LookupTimeout));
    assert_eq!(started.elapsed(), LOOKUP_TIMEOUT);
    script.name("silent.example", &[&[SILENT; 50]]);
    let started = Instant::now();
    let silent = egress.open(to("silent.example", 25)).await.err();
    assert_eq!(silent, Some(EgressError::Unreachable(ErrorKind::TimedOut)));
    assert_eq!(started.elapsed(), Duration::from_secs(15));
    script.name("empty.example", &[&[]]);
    for name in ["empty.example", "missing.example"] {
        let result = egress.open(to(name, 25)).await.err();
        assert_eq!(result, Some(EgressError::Unresolved));
    }
}

#[tokio::test]
async fn the_reason_names_the_rule_and_no_address() {
    let script = Script::new();
    script.name("relay.internal", &[&["10.20.30.40"]]);
    let egress = script.egress();
    let refused = Connector::connect(&egress, to("relay.internal", 25)).await;
    assert_eq!(
        refused.err().unwrap().to_string(),
        "the host has a private address, and no instance administrator has allowed this host and port"
    );
}

/// The real resolver, with a name that needs no server.
#[tokio::test]
async fn the_system_resolver_obeys_the_policy() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let egress = Egress::from_system().unwrap();
    let refused = egress.open(to("localhost", port)).await.err();
    assert_eq!(refused, Some(EgressError::NotAllowed(Loopback)));
    let allowing = egress.allowing("localhost", port).unwrap();
    assert!(allowing.open(to("localhost", port)).await.is_ok());
}

#[tokio::test]
async fn checking_applies_every_rule_and_connects_to_nothing() {
    let script = Script::new();
    script.name("db.internal", &[&["10.0.0.5", "fd00::5"]]);
    script.name("db.example", &[&["8.8.8.8", "8.8.4.4"]]);
    script.name("mixed.example", &[&["8.8.8.8", "10.0.0.5"]]);
    let egress = script.egress();
    let public = egress.check(to("db.example", 5432)).await.unwrap();
    assert_eq!(
        public,
        ["8.8.8.8:5432", "8.8.4.4:5432"].map(|a| a.parse().unwrap())
    );
    let refused = Err(EgressError::NotAllowed(Private));
    assert_eq!(egress.check(to("db.internal", 5432)).await, refused);
    assert_eq!(egress.check(to("mixed.example", 5432)).await, refused);
    let plain = |host| Destination {
        internal_only: true,
        ..to(host, 5432)
    };
    let refused = Err(EgressError::NeedsEncryption);
    assert_eq!(egress.check(plain("db.internal")).await, refused);
    let allowing = egress.allowing("db.internal", 5432).unwrap();
    let internal = allowing.check(plain("db.internal")).await.unwrap();
    assert_eq!(
        internal,
        ["10.0.0.5:5432", "[fd00::5]:5432"].map(|a| a.parse().unwrap())
    );
    assert!(script.dialed().is_empty());
}
