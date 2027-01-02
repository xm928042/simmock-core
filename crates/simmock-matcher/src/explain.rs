//! Unified offline HTTP route and stub match explanation shared by Server and Desktop MCP hosts.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::predicate::{match_stub_detailed, DetailedStubMatchResult, MatchRequest, StubCandidate};
use crate::route::{CompiledRoutes, RouteCandidate, RouteMissDiagnosis, RouteRequest};

/// Zero-value-leak outcome explaining why an HTTP request matched or missed a mock definition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct HttpMatchExplainResult {
    /// Whether both route selection and stub selection matched.
    pub matched: bool,
    /// Winning route API key (if route matching succeeded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_api_key: Option<String>,
    /// Winning example stub ID (if stub matching succeeded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_example_id: Option<String>,
    /// Winning example stub display name (if stub matching succeeded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_example_name: Option<String>,
    /// Route-level miss diagnosis when no route matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_miss: Option<RouteMissDiagnosis>,
    /// Per-example stub evaluation details when a route matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_detail: Option<DetailedStubMatchResult>,
    /// Actionable Simplified Chinese hints.
    #[serde(default)]
    pub hints_zh: Vec<String>,
    /// Actionable English hints.
    #[serde(default)]
    pub hints_en: Vec<String>,
}

/// Evaluates an HTTP request offline against routes and per-API stub candidates without leaking
/// secret or literal request values.
#[must_use]
pub fn explain_http_match(
    routes: &[RouteCandidate],
    stubs_by_api_key: &BTreeMap<String, Vec<StubCandidate>>,
    request: &RouteRequest,
    match_req: &MatchRequest,
) -> HttpMatchExplainResult {
    let compiled = CompiledRoutes::new(routes);
    let route_res = compiled.match_route(request);

    if !route_res.matched {
        let miss = compiled.diagnose_miss(request);
        let (zh, en) = match miss.reason.as_str() {
            "method_not_matched" => {
                let methods = miss.allowed_methods.join(", ");
                (
                    format!("路径已命中，但 HTTP 方法不匹配；允许的方法：{methods}"),
                    format!("Path matched, but HTTP method did not match; allowed methods: {methods}"),
                )
            }
            "path_match_failed" => (
                "存在无效的正则或空包含路由规则，导致路径匹配失败".to_owned(),
                "One or more route regex/contains rules failed to compile".to_owned(),
            ),
            _ => (
                "未找到与请求路径匹配的 Mock 路由，请检查路径前缀或模板参数".to_owned(),
                "No mock route matched the request path; check path prefix or template params".to_owned(),
            ),
        };
        return HttpMatchExplainResult {
            matched: false,
            matched_api_key: None,
            matched_example_id: None,
            matched_example_name: None,
            route_miss: Some(miss),
            stub_detail: None,
            hints_zh: vec![zh],
            hints_en: vec![en],
        };
    }

    let api_key = route_res.api_key.unwrap_or_default();
    let stubs = stubs_by_api_key
        .get(&api_key)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut enriched_req = match_req.clone();
    for (k, v) in route_res.path_params {
        enriched_req.path_params.entry(k).or_insert(v);
    }

    let stub_detail = match_stub_detailed(stubs, &enriched_req);
    if stub_detail.matched {
        return HttpMatchExplainResult {
            matched: true,
            matched_api_key: Some(api_key),
            matched_example_id: stub_detail.stub_example_id.clone(),
            matched_example_name: stub_detail.stub_name.clone(),
            route_miss: None,
            stub_detail: Some(stub_detail),
            hints_zh: Vec::new(),
            hints_en: Vec::new(),
        };
    }

    let (zh, en) = if stubs.is_empty() {
        (
            "路由已命中，但该接口尚未配置任何启用的 Example Stub".to_owned(),
            "Route matched, but no enabled example stubs are configured for this API".to_owned(),
        )
    } else if stub_detail.truncated {
        let total = stubs.len();
        let shown = stub_detail.failed_examples.len();
        (
            format!("路由已命中，共 {total} 个候选 Example 均未满足匹配条件（仅展示前 {shown} 个）"),
            format!("Route matched, but all {total} candidate examples failed predicates (showing first {shown})"),
        )
    } else {
        let total = stubs.len();
        (
            format!("路由已命中，但 {total} 个候选 Example 均未满足匹配条件，请检查 failed_examples"),
            format!("Route matched, but all {total} candidate examples failed predicates; inspect failed_examples"),
        )
    };

    HttpMatchExplainResult {
        matched: false,
        matched_api_key: Some(api_key),
        matched_example_id: None,
        matched_example_name: None,
        route_miss: None,
        stub_detail: Some(stub_detail),
        hints_zh: vec![zh],
        hints_en: vec![en],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MatchMode, MatchOperator, MatchType, PredicateRule};

    fn sample_routes() -> Vec<RouteCandidate> {
        vec![RouteCandidate {
            api_key: "POST:/orders".to_owned(),
            method: Some("POST".to_owned()),
            pattern: Some("/orders".to_owned()),
            match_type: MatchType::Exact,
            priority: 0,
            sort_order: 0,
        }]
    }

    fn sample_stubs() -> BTreeMap<String, Vec<StubCandidate>> {
        let mut map = BTreeMap::new();
        map.insert(
            "POST:/orders".to_owned(),
            vec![StubCandidate {
                example_id: Some("ex-vip".to_owned()),
                name: "vip".to_owned(),
                is_default: false,
                sort_order: 0,
                match_mode: MatchMode::All,
                had_disabled_predicates: false,
                predicates: vec![PredicateRule {
                    target: "header:x-tier".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(serde_json::json!("vip")),
                    case_insensitive: false,
                }],
            }],
        );
        map
    }

    #[test]
    fn explains_method_mismatch_and_path_miss() {
        let routes = sample_routes();
        let stubs = sample_stubs();
        let res = explain_http_match(
            &routes,
            &stubs,
            &RouteRequest {
                method: "GET".to_owned(),
                path: "/orders".to_owned(),
            },
            &MatchRequest::default(),
        );
        assert!(!res.matched);
        assert_eq!(res.route_miss.as_ref().unwrap().reason, "method_not_matched");
        assert_eq!(res.route_miss.as_ref().unwrap().allowed_methods, vec!["POST"]);

        let path_miss = explain_http_match(
            &routes,
            &stubs,
            &RouteRequest {
                method: "POST".to_owned(),
                path: "/unknown".to_owned(),
            },
            &MatchRequest::default(),
        );
        assert!(!path_miss.matched);
        assert_eq!(path_miss.route_miss.as_ref().unwrap().reason, "path_not_matched");
    }

    #[test]
    fn explains_stub_miss_and_full_match() {
        let routes = sample_routes();
        let stubs = sample_stubs();

        let miss = explain_http_match(
            &routes,
            &stubs,
            &RouteRequest {
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
            },
            &MatchRequest::default(),
        );
        assert!(!miss.matched);
        assert_eq!(miss.matched_api_key.as_deref(), Some("POST:/orders"));
        assert_eq!(miss.stub_detail.as_ref().unwrap().failed_examples.len(), 1);

        let mut hit_req = MatchRequest::default();
        hit_req.headers.insert("x-tier".to_owned(), "vip".to_owned());
        let hit = explain_http_match(
            &routes,
            &stubs,
            &RouteRequest {
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
            },
            &hit_req,
        );
        assert!(hit.matched);
        assert_eq!(hit.matched_example_id.as_deref(), Some("ex-vip"));
        assert_eq!(hit.matched_example_name.as_deref(), Some("vip"));
    }
}
