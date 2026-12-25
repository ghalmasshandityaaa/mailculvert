use std::{collections::BTreeSet, sync::Arc};

use super::*;
use crate::testing::Script;

/// Public keys made for these tests with `openssl genrsa`.
const RSA_512: &str = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALYN1uDHAKzi+8nqCbM3NKWefcHz1Rvuw60SmNUKo/HCz0D/Lq9PcjA48T1zBDzUT15Lsa+5mSXsGB4PlWUYodECAwEAAQ==";
const RSA_1024: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC9UHWPY1qdUOmRPnUGpRDVV4Eh2lI1it3PlEVcGsgUjXMej1v78jcQUjDVE7xBzT/xKI/swdeayBY5UPDmsZdIOvfLFwBB0kVP633lGVTpfAEAllijPGx9mxDc+L4NrpgQQz6s4i4gaBgufsH5z9CzbKW15Xhts1HzkZX9dW8F7wIDAQAB";
const RSA_2048: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyWxv3YbS8kh8/vEqH0SNtqMyjj235KA6zwaXlaIeyDanGFidGs/IkntKw46rJH+lLn0pyWvIqxY9Q9aGTt6+dKWwSIIw3VNcyVtLIXuLJQLedm6cr0M6LLjQEUc18zC2dZRv1A9aHunsj7w+A8l12K2eyvrpmv5K6ohwnnLneKrN4idaBb2zu0mL+WZxJwI3K3d7rv/nj9M1y9laEPRU9SL3gbFQZeSoiOC1LqMYXWCrCdpD8tn/cnAVTmOun+EQi2/wgNvk3SLvpkymRr3Won6gv4HbkwSWDnwGRObInhIHs/j4JL9armx/m+SXCW3jsmU4JEwBAyzGs86/we+OSwIDAQAB";
/// RFC 8463 appendix A.
const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

/// The name, the kind and the value; an MX value is `preference host`.
type Entry = (String, &'static str, String);

fn t(name: &str, value: impl Into<String>) -> Entry {
    (name.to_owned(), "TXT", value.into())
}

fn r(name: &str, kind: &'static str, value: &str) -> Entry {
    (name.to_owned(), kind, value.to_owned())
}

fn script(zone: &[Entry]) -> Arc<Script> {
    let script = Script::new();
    for (name, kind, value) in zone {
        let (kind, record) = match *kind {
            "TXT" => (
                DnsKind::Txt,
                DnsRecord::Txt(vec![value.clone().into_bytes()]),
            ),
            "MX" => {
                let (preference, host) = value.split_once(' ').unwrap();
                let record = DnsRecord::Mx(preference.parse().unwrap(), host.to_owned());
                (DnsKind::Mx, record)
            }
            "CNAME" => (DnsKind::Cname, DnsRecord::Cname(value.clone())),
            "A" => (DnsKind::A, DnsRecord::Address),
            "AAAA" => (DnsKind::Aaaa, DnsRecord::Address),
            other => panic!("{other}"),
        };
        script.record(name, kind, record);
    }
    script
}

async fn run(script: &Arc<Script>, selectors: &[&str], providers: &[&str]) -> Report {
    run_for(script, "example.com", selectors, providers).await
}

async fn run_for(
    script: &Arc<Script>,
    domain: &str,
    selectors: &[&str],
    providers: &[&str],
) -> Report {
    let selectors: Vec<String> = selectors.iter().map(|&s| s.to_owned()).collect();
    let providers: Vec<Provider> = providers.iter().map(|p| p.parse().unwrap()).collect();
    let domain = domain.parse().unwrap();
    diagnose(&script.egress(), &domain, &selectors, &providers).await
}

fn codes(report: &Report, check: Check) -> Vec<Code> {
    let of_check = report.findings.iter().filter(|f| f.check == check);
    of_check.map(|f| f.code).collect()
}

fn finding(report: &Report, code: Code) -> &Finding {
    let found = report.findings.iter().find(|f| f.code == code);
    found.unwrap_or_else(|| panic!("no {code:?} in {:#?}", report.findings))
}

fn published(report: &Report, code: Code) -> (&str, RecordKind, &str) {
    let publish = finding(report, code).publish.as_ref().unwrap();
    (&publish.name, publish.kind, &publish.value)
}

struct Case {
    zone: Vec<Entry>,
    /// Names whose server fails.
    broken: &'static [&'static str],
    selectors: &'static [&'static str],
    providers: &'static [&'static str],
    check: Check,
    expected: &'static [Code],
}

fn case(check: Check, zone: Vec<Entry>, expected: &'static [Code]) -> Case {
    Case {
        zone,
        broken: &[],
        selectors: &[],
        providers: &[],
        check,
        expected,
    }
}

fn includes(count: usize) -> Vec<Entry> {
    let list: Vec<String> = (0..count).map(|i| format!("include:s{i}.test")).collect();
    let mut zone = vec![t("example.com", format!("v=spf1 {} -all", list.join(" ")))];
    zone.extend((0..count).map(|i| t(&format!("s{i}.test"), "v=spf1 -all")));
    zone
}

fn spf_cases() -> Vec<Case> {
    use Code::*;
    let spf = |record: &str, expected| case(Check::Spf, vec![t("example.com", record)], expected);
    let with = |providers, case: Case| Case { providers, ..case };
    let google = t("_spf.google.com", "v=spf1 ip4:192.0.2.0/24 ~all");
    let mut many_mx = vec![t("example.com", "v=spf1 mx -all")];
    many_mx.extend((0..11).map(|i| r("example.com", "MX", &format!("{i} mx{i}.test"))));
    vec![
        with(
            &["gmail"],
            case(
                Check::Spf,
                vec![
                    t("example.com", "v=spf1 include:_spf.google.com ~all"),
                    google.clone(),
                ],
                &[SpfOk],
            ),
        ),
        case(
            Check::Spf,
            vec![
                t(
                    "example.com",
                    "v=spf1 a mx a:a.test/24 mx:a.test//64 a/24//64 ip4:192.0.2.1 \
                     ip6:2001:db8::/32 exists:%{i}._spf.example.com exp=why.test unknown=x ?all",
                ),
                r("example.com", "A", ""),
                r("example.com", "MX", "10 mx.test"),
                r("a.test", "A", ""),
                r("a.test", "MX", "10 mx.test"),
            ],
            &[SpfOk],
        ),
        spf("v=spf10 -all", &[SpfMissing]),
        with(&["gmail"], case(Check::Spf, vec![google], &[SpfMissing])),
        case(
            Check::Spf,
            vec![
                t("example.com", "v=spf1 -all"),
                t("example.com", "V=SPF1 ~all"),
            ],
            &[SpfMultiple],
        ),
        spf("v=spf1 ip4:300.0.0.1 -all", &[SpfSyntax]),
        spf("v=spf1 ip4:192.0.2.0/33 -all", &[SpfSyntax]),
        spf("v=spf1 a/33 -all", &[SpfSyntax]),
        spf("v=spf1 include: -all", &[SpfSyntax]),
        spf("v=spf1 foo -all", &[SpfSyntax]),
        spf("v=spf1 -redirect=a.test", &[SpfSyntax]),
        spf("v=spf1 redirect=a.test redirect=b.test", &[SpfSyntax]),
        case(Check::Spf, includes(10), &[SpfOk]),
        case(Check::Spf, includes(11), &[SpfTooManyLookups]),
        spf("v=spf1 a:v1.test a:v2.test -all", &[SpfOk]),
        spf(
            "v=spf1 a:v1.test mx:v2.test exists:v3.test -all",
            &[SpfTooManyVoidLookups],
        ),
        case(
            Check::Spf,
            vec![
                t("example.com", "v=spf1 include:a.test -all"),
                t("a.test", "v=spf1 include:b.test -all"),
                t("b.test", "v=spf1 include:a.test -all"),
            ],
            &[SpfLoop],
        ),
        spf("v=spf1 include:example.com -all", &[SpfLoop]),
        spf("v=spf1 include:gone.test -all", &[SpfIncludeWithoutRecord]),
        case(
            Check::Spf,
            vec![
                t("example.com", "v=spf1 redirect=bad.test"),
                t("bad.test", "v=spf1 nonsense"),
            ],
            &[SpfSyntax],
        ),
        case(Check::Spf, many_mx, &[SpfTooManyMx]),
        spf("v=spf1 +all", &[SpfPassAll]),
        spf("v=spf1 all", &[SpfPassAll]),
        case(
            Check::Spf,
            vec![
                t("example.com", "v=spf1 include:open.test -all"),
                t("open.test", "v=spf1 +all"),
            ],
            &[SpfPassAll],
        ),
        spf("v=spf1 ip4:192.0.2.1", &[SpfNoAll]),
        spf("v=spf1 ptr -all", &[SpfPtr]),
        spf("v=spf1 -all ip4:192.0.2.1", &[SpfIgnoredTerms]),
        spf("v=spf1 redirect=gone.test -all", &[SpfIgnoredTerms]),
        with(&["gmail"], spf("v=spf1 -all", &[SpfProviderMissing])),
        Case {
            broken: &["example.com"],
            ..case(Check::Spf, Vec::new(), &[SpfLookupFailed])
        },
        // What could not be seen says nothing about the providers.
        Case {
            broken: &["a.test"],
            providers: &["gmail"],
            ..spf("v=spf1 include:a.test -all", &[SpfLookupFailed])
        },
    ]
}

fn dkim_cases() -> Vec<Case> {
    use Code::*;
    const NAME: &str = "s._domainkey.example.com";
    let dkim = |record: String, expected| Case {
        selectors: &["s"],
        ..case(Check::Dkim, vec![t(NAME, record)], expected)
    };
    let key = |extra: &str, expected| dkim(format!("v=DKIM1; {extra}; p={RSA_2048}"), expected);
    let other = |zone, expected| Case {
        selectors: &["s"],
        ..case(Check::Dkim, zone, expected)
    };
    vec![
        dkim(format!("v=DKIM1; k=rsa; p={RSA_2048}"), &[DkimOk]),
        // Without `v`, and with folding white space in the key.
        dkim(
            format!("p={} {};", &RSA_2048[..100], &RSA_2048[100..]),
            &[DkimOk],
        ),
        dkim(format!("k=ed25519; p={ED25519}"), &[DkimOk]),
        dkim(format!("p={RSA_1024}"), &[DkimKeyWeak]),
        dkim(format!("p={RSA_512}"), &[DkimKeyTooShort]),
        dkim("v=DKIM1; p=".to_owned(), &[DkimRevoked]),
        dkim(format!("k=rsa; v=DKIM1; p={RSA_2048}"), &[DkimSyntax]),
        dkim(format!("v=DKIM2; p={RSA_2048}"), &[DkimSyntax]),
        dkim("v=DKIM1; k=rsa".to_owned(), &[DkimSyntax]),
        dkim("p=!!!".to_owned(), &[DkimKeyInvalid]),
        dkim("p=AAAA".to_owned(), &[DkimKeyInvalid]),
        dkim(format!("k=ed25519; p={RSA_1024}"), &[DkimKeyInvalid]),
        dkim(format!("k=dsa; p={RSA_2048}"), &[DkimKeyType]),
        key("h=sha1", &[DkimSha1Only]),
        key("h=sha1:sha256", &[DkimOk]),
        key("s=other", &[DkimService]),
        key("s=*", &[DkimOk]),
        key("t=y:s", &[DkimTesting]),
        other(Vec::new(), &[DkimMissing]),
        other(
            vec![
                r(NAME, "CNAME", "key.vendor.test"),
                t("key.vendor.test", format!("p={RSA_2048}")),
            ],
            &[DkimDelegated, DkimOk],
        ),
        other(
            vec![r(NAME, "CNAME", "gone.vendor.test")],
            &[DkimCnameDangling],
        ),
        other(
            vec![t(NAME, format!("p={RSA_2048}")), t(NAME, "p=")],
            &[DkimMultiple],
        ),
        Case {
            selectors: &["a b", "a..b", ""],
            ..case(
                Check::Dkim,
                Vec::new(),
                &[
                    DkimSelectorInvalid,
                    DkimSelectorInvalid,
                    DkimSelectorInvalid,
                ],
            )
        },
        case(Check::Dkim, Vec::new(), &[DkimNoSelectors]),
        Case {
            broken: &[NAME],
            ..other(Vec::new(), &[DkimLookupFailed])
        },
    ]
}

/// A DMARC record at the domain, and a selector with a good key.
fn dmarc(record: &str, expected: &'static [Code]) -> Case {
    Case {
        selectors: &["s"],
        ..case(
            Check::Dmarc,
            vec![
                t("_dmarc.example.com", record),
                t("s._domainkey.example.com", format!("p={RSA_2048}")),
            ],
            expected,
        )
    }
}

fn dmarc_cases() -> Vec<Case> {
    use Code::*;
    const GOOD: &str = "v=DMARC1; p=reject; rua=mailto:d@example.com";
    let zone = |mut case: Case, more: Vec<Entry>| {
        case.zone.extend(more);
        case
    };
    let spf_for = |include: &str| t("example.com", format!("v=spf1 include:{include} -all"));
    let google = || {
        vec![
            spf_for("_spf.google.com"),
            t("_spf.google.com", "v=spf1 -all"),
        ]
    };
    // No selector has a key.
    let without_key = |record: &str, providers, more, expected| Case {
        providers,
        selectors: &["none"],
        ..zone(dmarc(record, expected), more)
    };
    let bounces = || vec![r("pm-bounces.example.com", "CNAME", "pm.mtasv.net")];
    vec![
        dmarc(GOOD, &[DmarcOk, DmarcAligned]),
        dmarc(
            "v=DMARC1 ; p = quarantine ; rua=mailto:d@reports.example.com!10m; x=y;",
            &[DmarcOk, DmarcAligned],
        ),
        Case {
            selectors: &["s"],
            ..case(
                Check::Dmarc,
                vec![t("s._domainkey.example.com", format!("p={RSA_2048}"))],
                &[DmarcMissing, DmarcAligned],
            )
        },
        zone(
            dmarc(GOOD, &[DmarcMultiple, DmarcMissing, DmarcAligned]),
            vec![t("_dmarc.example.com", "v=DMARC1; p=none")],
        ),
        dmarc(
            "v=dmarc1; p=none",
            &[DmarcSyntax, DmarcMissing, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=reject; rua=mailto:d@example.com; nonsense",
            &[DmarcSyntax, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=rejectall",
            &[DmarcPolicyInvalid, DmarcNoReports, DmarcAligned],
        ),
        // With a report address an invalid policy counts as `none`.
        dmarc(
            "v=DMARC1; p=reject; sp=all; rua=mailto:d@example.com",
            &[DmarcPolicyInvalid, DmarcPolicyNone, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=none; rua=mailto:d@example.com",
            &[DmarcPolicyNone, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=reject; t=y; rua=mailto:d@example.com",
            &[DmarcTesting, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=reject; pct=0; ri=3600; rua=mailto:d@example.com",
            &[DmarcRetiredTag, DmarcAligned],
        ),
        dmarc("v=DMARC1; p=reject", &[DmarcNoReports, DmarcAligned]),
        dmarc(
            "v=DMARC1; p=reject; rua=https://example.com/reports",
            &[DmarcReportAddress, DmarcAligned],
        ),
        dmarc(
            "v=DMARC1; p=reject; rua=mailto:d@other.test",
            &[DmarcReportUnauthorized, DmarcAligned],
        ),
        zone(
            dmarc(
                "v=DMARC1; p=reject; rua=mailto:d@other.test",
                &[DmarcOk, DmarcAligned],
            ),
            vec![t("example.com._report._dmarc.other.test", "v=DMARC1")],
        ),
        Case {
            broken: &["example.com._report._dmarc.other.test"],
            ..dmarc(
                "v=DMARC1; p=reject; rua=mailto:d@other.test",
                &[DmarcLookupFailed, DmarcAligned],
            )
        },
        Case {
            broken: &["_dmarc.example.com"],
            ..dmarc(GOOD, &[DmarcLookupFailed, DmarcAligned])
        },
        without_key(GOOD, &["gmail"], Vec::new(), &[DmarcOk, DmarcNotAligned]),
        without_key(GOOD, &[], Vec::new(), &[DmarcOk, DmarcNotAligned]),
        without_key(
            GOOD,
            &["gmail"],
            google(),
            &[DmarcOk, DmarcAligned, DmarcRejectSpfOnly],
        ),
        without_key(
            GOOD,
            &["smtp"],
            vec![spf_for("a.test"), t("a.test", "v=spf1 -all")],
            &[DmarcOk, DmarcAligned, DmarcRejectSpfOnly],
        ),
        without_key(
            GOOD,
            &["postmark"],
            bounces(),
            &[DmarcOk, DmarcAligned, DmarcRejectSpfOnly],
        ),
        without_key(
            "v=DMARC1; p=reject; aspf=s; rua=mailto:d@example.com",
            &["postmark"],
            bounces(),
            &[DmarcOk, DmarcStrictSpfSubdomain, DmarcNotAligned],
        ),
        // The return path of SendGrid has a name that DNS does not reveal.
        without_key(
            GOOD,
            &["sendgrid"],
            Vec::new(),
            &[DmarcOk, DmarcAlignmentUnknown],
        ),
    ]
}

fn path_and_mx_cases() -> Vec<Case> {
    use Code::*;
    let path = |providers, zone, expected| Case {
        providers,
        ..case(Check::ReturnPath, zone, expected)
    };
    let mx = |zone, expected| case(Check::Mx, zone, expected);
    let at = "example.com";
    vec![
        path(
            &["postmark"],
            vec![r("pm-bounces.example.com", "CNAME", "pm.mtasv.net")],
            &[ReturnPathOk],
        ),
        path(&["postmark"], Vec::new(), &[ReturnPathMissing]),
        path(
            &["resend"],
            vec![t("send.example.com", "v=spf1 include:amazonses.com ~all")],
            &[ReturnPathOk],
        ),
        path(
            &["resend"],
            vec![r("send.example.com", "CNAME", "x.resend.test")],
            &[ReturnPathOk],
        ),
        path(
            &["resend"],
            vec![t("send.example.com", "v=spf1 -all")],
            &[ReturnPathMissing],
        ),
        path(
            &["mailersend"],
            vec![r("mta.example.com", "CNAME", "mailersend.net")],
            &[ReturnPathOk],
        ),
        Case {
            broken: &["pm-bounces.example.com"],
            ..path(&["postmark"], Vec::new(), &[ReturnPathLookupFailed])
        },
        mx(vec![r(at, "MX", "10 mx.test")], &[MxOk]),
        mx(vec![r(at, "A", "")], &[MxMissing]),
        mx(vec![r(at, "AAAA", "")], &[MxMissing]),
        mx(Vec::new(), &[MxUnreachable]),
        mx(vec![r(at, "MX", "0 ")], &[MxNull]),
        mx(
            vec![r(at, "MX", "0 "), r(at, "MX", "10 mx.test")],
            &[MxNullWithOthers],
        ),
        Case {
            broken: &["example.com"],
            ..mx(Vec::new(), &[MxLookupFailed])
        },
    ]
}

#[tokio::test]
async fn every_finding_is_reached() {
    let mut seen = BTreeSet::new();
    let cases = [
        spf_cases(),
        dkim_cases(),
        dmarc_cases(),
        path_and_mx_cases(),
    ];
    for case in cases.into_iter().flatten() {
        let script = script(&case.zone);
        for name in case.broken {
            script.broken(name, false);
        }
        let report = run(&script, case.selectors, case.providers).await;
        assert_eq!(
            codes(&report, case.check),
            case.expected,
            "{:?} {:?}",
            case.zone,
            case.providers
        );
        for found in &report.findings {
            seen.insert(found.code.as_str());
            assert!(found.message.ends_with('.'), "{}", found.message);
            if found.code.as_str().ends_with("lookup_failed") {
                assert_eq!(found.status, Status::Unknown);
            }
        }
    }
    let all: BTreeSet<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(seen, all);
    assert_eq!(all.len(), Code::ALL.len(), "a code is used twice");
}

#[tokio::test]
async fn records_to_publish_are_exact() {
    let script = script(&[
        t("example.com", "v=spf1 ip4:192.0.2.1 -all"),
        t(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; pct=0; rf=afrf; rua=mailto:d@other.test",
        ),
    ]);
    let providers = ["gmail", "mailersend", "postmark"];
    let report = run(&script, &["ms1", "google"], &providers).await;
    assert_eq!(
        published(&report, Code::SpfProviderMissing),
        (
            "example.com",
            RecordKind::Txt,
            "v=spf1 ip4:192.0.2.1 include:_spf.google.com include:_spf.mailersend.net -all"
        )
    );
    assert_eq!(
        published(&report, Code::DmarcRetiredTag),
        (
            "_dmarc.example.com",
            RecordKind::Txt,
            "v=DMARC1; p=reject; rua=mailto:d@other.test; t=y"
        )
    );
    assert_eq!(
        published(&report, Code::DmarcReportUnauthorized),
        (
            "example.com._report._dmarc.other.test",
            RecordKind::Txt,
            "v=DMARC1"
        )
    );
    // Only MailerSend documents the whole record of a selector.
    let missing: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == Code::DkimMissing)
        .map(|f| f.publish.as_ref().map(|p| (p.kind, p.value.as_str())))
        .collect();
    assert_eq!(
        missing,
        [
            Some((RecordKind::Cname, "ms1._domainkey.mailersend.net")),
            None
        ]
    );
    let paths: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == Code::ReturnPathMissing)
        .map(|f| {
            let publish = f.publish.as_ref().unwrap();
            (publish.name.as_str(), publish.value.as_str())
        })
        .collect();
    assert_eq!(
        paths,
        [
            ("pm-bounces.example.com", "pm.mtasv.net"),
            ("mta.example.com", "mailersend.net")
        ]
    );
    let guided: Vec<_> = report.setup.iter().map(|setup| setup.provider).collect();
    assert_eq!(guided, ["gmail", "postmark", "mailersend"]);
    assert!(report.setup.iter().all(|setup| !setup.sources.is_empty()));
}

#[tokio::test]
async fn a_missing_record_is_built_from_the_providers() {
    let report = run(&script(&[]), &[], &["gmail", "mailgun"]).await;
    assert_eq!(
        published(&report, Code::SpfMissing),
        (
            "example.com",
            RecordKind::Txt,
            "v=spf1 include:_spf.google.com include:mailgun.org ~all"
        )
    );
    assert_eq!(finding(&report, Code::SpfMissing).status, Status::Fail);
    assert_eq!(
        published(&report, Code::DmarcMissing),
        ("_dmarc.example.com", RecordKind::Txt, "v=DMARC1; p=none")
    );
    // Nobody asks for a record at the domain.
    let report = run(&script(&[]), &[], &["sendgrid"]).await;
    let found = finding(&report, Code::SpfMissing);
    assert_eq!((found.status, &found.publish), (Status::Warn, &None));
}

#[tokio::test]
async fn the_strings_of_a_record_are_joined_without_a_space() {
    let script = script(&[t("_spf.google.com", "v=spf1 -all")]);
    let split = |parts: &[&str]| {
        DnsRecord::Txt(parts.iter().map(|part| part.as_bytes().to_vec()).collect())
    };
    let spf = split(&["v=spf1 include:_spf.goo", "gle.com ~all"]);
    script.record("example.com", DnsKind::Txt, spf);
    let key = split(&["v=DKIM1; p=", &RSA_2048[..200], &RSA_2048[200..]]);
    script.record("s._domainkey.example.com", DnsKind::Txt, key);
    let dmarc = split(&["v=DMA", "RC1; p=reject; rua=mailto:d@exam", "ple.com"]);
    script.record("_dmarc.example.com", DnsKind::Txt, dmarc);
    let report = run(&script, &["s"], &["gmail"]).await;
    for code in [Code::SpfOk, Code::DkimOk, Code::DmarcOk] {
        finding(&report, code);
    }
}

#[tokio::test]
async fn lookups_of_nested_records_are_counted() {
    // Five includes with one each are ten lookups; one `a` more is too many.
    let mut zone = Vec::new();
    let mut list = String::new();
    for i in 0..5 {
        list.push_str(&format!(" include:s{i}.test"));
        zone.push(t(
            &format!("s{i}.test"),
            format!("v=spf1 include:n{i}.test -all"),
        ));
        zone.push(t(&format!("n{i}.test"), "v=spf1 -all"));
    }
    zone.push(r("example.com", "A", ""));
    for (extra, expected) in [("", Code::SpfOk), (" a", Code::SpfTooManyLookups)] {
        let mut zone = zone.clone();
        zone.push(t("example.com", format!("v=spf1{list}{extra} -all")));
        let report = run(&script(&zone), &[], &[]).await;
        assert_eq!(codes(&report, Check::Spf), [expected], "{extra:?}");
    }
}

fn policy_questions(script: &Script) -> Vec<String> {
    let asked = script.asked().into_iter();
    asked
        .filter(|(name, kind)| *kind == DnsKind::Txt && name.starts_with("_dmarc."))
        .map(|(name, _)| name)
        .collect()
}

/// The example of RFC 9989 section 4.10.
#[tokio::test]
async fn a_long_name_takes_eight_questions() {
    let script = script(&[]);
    run_for(&script, "a.b.c.d.e.f.g.h.i.j.mail.example.com", &[], &[]).await;
    assert_eq!(
        policy_questions(&script),
        [
            "_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com",
            "_dmarc.g.h.i.j.mail.example.com",
            "_dmarc.h.i.j.mail.example.com",
            "_dmarc.i.j.mail.example.com",
            "_dmarc.j.mail.example.com",
            "_dmarc.mail.example.com",
            "_dmarc.example.com",
            "_dmarc.com",
        ]
    );
}

#[tokio::test]
async fn the_policy_of_a_parent_applies_to_a_subdomain() {
    let script = script(&[t(
        "_dmarc.example.com",
        "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com",
    )]);
    let report = run_for(&script, "news.eu.example.com", &[], &[]).await;
    let found = finding(&report, Code::DmarcOk);
    assert_eq!(found.name, "_dmarc.example.com");
    assert_eq!(found.message, "The policy is `quarantine`.");
}

#[tokio::test]
async fn a_public_suffix_tag_ends_the_walk() {
    // `psd=n`: an organization of its own, whatever is above.
    let own = script(&[
        t(
            "_dmarc.b.example.com",
            "v=DMARC1; p=quarantine; psd=n; rua=mailto:d@b.example.com",
        ),
        t("_dmarc.example.com", "v=DMARC1; p=reject"),
    ]);
    let report = run_for(&own, "a.b.example.com", &[], &[]).await;
    assert_eq!(finding(&report, Code::DmarcOk).name, "_dmarc.b.example.com");
    assert_eq!(
        policy_questions(&own),
        ["_dmarc.a.b.example.com", "_dmarc.b.example.com"]
    );
    // `psd=y`: the organization is one label below, and its record wins.
    let suffix = t(
        "_dmarc.test",
        "v=DMARC1; p=reject; psd=y; rua=mailto:d@shop.test",
    );
    let report = run_for(
        &script(std::slice::from_ref(&suffix)),
        "a.shop.test",
        &[],
        &[],
    )
    .await;
    assert_eq!(finding(&report, Code::DmarcOk).name, "_dmarc.test");
    let below = script(&[
        suffix,
        t(
            "_dmarc.shop.test",
            "v=DMARC1; p=quarantine; rua=mailto:d@other.shop.test",
        ),
    ]);
    let report = run_for(&below, "a.shop.test", &[], &[]).await;
    assert_eq!(finding(&report, Code::DmarcOk).name, "_dmarc.shop.test");
    // The report address is in the same organization: nobody has to agree.
    assert!(
        below
            .asked()
            .iter()
            .all(|(name, _)| !name.contains("_report"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_is_unknown_and_the_report_ends() {
    let script = script(&[]);
    let selectors: Vec<String> = (0..10).map(|i| format!("s{i}")).collect();
    for name in ["example.com", "_dmarc.example.com"] {
        script.broken(name, true);
    }
    for selector in &selectors {
        script.broken(&format!("{selector}._domainkey.example.com"), true);
    }
    let selectors: Vec<&str> = selectors.iter().map(String::as_str).collect();
    let started = Instant::now();
    let report = run(&script, &selectors, &["gmail"]).await;
    assert!(started.elapsed() <= TIME_LIMIT, "{:?}", started.elapsed());
    assert!(
        report.findings.iter().all(|f| f.status == Status::Unknown),
        "{:#?}",
        report.findings
    );
    for code in [
        Code::SpfLookupFailed,
        Code::DkimLookupFailed,
        Code::DmarcLookupFailed,
        Code::DmarcAlignmentUnknown,
        Code::MxLookupFailed,
    ] {
        finding(&report, code);
    }
}

#[tokio::test]
async fn the_number_of_questions_is_bounded() {
    let selectors: Vec<String> = (0..80).map(|i| format!("s{i}")).collect();
    let selectors: Vec<&str> = selectors.iter().map(String::as_str).collect();
    let script = script(&[]);
    let report = run(&script, &selectors, &[]).await;
    assert_eq!(script.asked().len(), MAX_QUERIES);
    // What was not asked is not reported as missing.
    let last = &codes(&report, Check::Dkim);
    assert_eq!(last.last(), Some(&Code::DkimLookupFailed));
    assert_eq!(codes(&report, Check::Mx), [Code::MxLookupFailed]);
}

#[tokio::test]
async fn a_record_is_cut_and_kept_as_it_is() {
    let long = format!("v=spf1 ip4:192.0.2.1 x={}é<b> +all", "a".repeat(480));
    let report = run(&script(&[t("example.com", long.clone())]), &[], &[]).await;
    let record = finding(&report, Code::SpfPassAll)
        .record
        .as_deref()
        .unwrap();
    assert!(record.len() <= MAX_RECORD, "{}", record.len());
    assert!(long.starts_with(record));
}
