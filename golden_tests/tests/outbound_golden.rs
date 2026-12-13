use std::net::IpAddr;
use std::sync::Arc;

use golden_tests::{assert_no_version_markers, load_fixture_array};
use simmock_template::{
    parse_outbound_rules, DnsResolver, OutboundContext, OutboundPolicy, ServerOutboundRules,
    ServerStrictPolicy,
};
use url::Url;

struct FixedDnsResolver {
    ips: Vec<IpAddr>,
}

#[async_trait::async_trait]
impl DnsResolver for FixedDnsResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        Ok(self.ips.clone())
    }
}

#[tokio::test]
async fn outbound_policy_golden_cases_match_contract() {
    let (raw, cases) = load_fixture_array("outbound_policy.json");
    assert_no_version_markers("outbound_policy.json", &raw);
    assert!(cases.len() >= 10, "expected >= 10 outbound_policy cases");

    for case in cases {
        let obj = case.as_object().expect("case object");
        let id = obj["id"].as_str().expect("case id");
        let kind = obj["kind"].as_str().expect("case kind");
        let expected_valid = obj["expected_valid"].as_bool().expect("expected_valid");

        match kind {
            "parse_rules" => {
                let input = obj["raw"].as_str().expect("raw");
                let res = parse_outbound_rules(input);
                if expected_valid {
                    let parsed = res.unwrap_or_else(|e| panic!("{id}: unexpected parse err: {e}"));
                    let actual: Vec<String> = parsed.into_iter().map(|r| r.raw).collect();
                    let expected: Vec<String> = obj["expected"]
                        .as_array()
                        .expect("expected array")
                        .iter()
                        .map(|v| v.as_str().expect("str").to_owned())
                        .collect();
                    assert_eq!(actual, expected, "{id}: parsed entries mismatch");
                } else {
                    let err = res.expect_err(&format!("{id}: expected parse error"));
                    let expected_code = obj["expected_error"].as_str().expect("expected_error");
                    assert_eq!(err.code, expected_code, "{id}: error code mismatch");
                }
            }
            "server_check" => {
                let allow_private = obj["allow_private"].as_bool().expect("allow_private");
                let allowlist =
                    parse_outbound_rules(obj["allowlist"].as_str().expect("allowlist")).unwrap();
                let denylist =
                    parse_outbound_rules(obj["denylist"].as_str().expect("denylist")).unwrap();
                let dns_ips: Vec<IpAddr> = obj["dns_ips"]
                    .as_array()
                    .expect("dns_ips")
                    .iter()
                    .map(|v| v.as_str().expect("ip str").parse().expect("valid ip"))
                    .collect();
                let url = Url::parse(obj["url"].as_str().expect("url")).expect("valid url");
                let policy = ServerStrictPolicy::with_resolver(Arc::new(FixedDnsResolver {
                    ips: dns_ips,
                }))
                .with_rules(ServerOutboundRules {
                    allow_private,
                    allowlist,
                    denylist,
                });

                let res = policy.check_url(&url, &OutboundContext::default()).await;
                if expected_valid {
                    res.unwrap_or_else(|e| panic!("{id}: expected allow, got {e}"));
                } else {
                    let err = res.expect_err(&format!("{id}: expected block"));
                    let expected_code = obj["expected_error"].as_str().expect("expected_error");
                    assert_eq!(err.error.code, expected_code, "{id}: block code mismatch");
                }
            }
            other => panic!("{id}: unknown kind `{other}`"),
        }
    }
}
