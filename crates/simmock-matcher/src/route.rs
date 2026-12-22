//! Multi-strategy HTTP route matching with strict `Exact > Template > Contains > Regex` precedence.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use simmock_template::BilingualError;

use crate::error::{compile_linear_regex, invalid_route};
use crate::{MatchDiagnostics, MatchType};

/// A declared route competing for an incoming request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteCandidate {
    /// Route key such as `"GET:/orders/{id}"`, `"GET:contains:users"`, or `"POST:^/pay/.*$"`.
    pub api_key: String,
    /// Path matching strategy.
    pub match_type: MatchType,
    /// Tie-breaker within the same strategy (higher wins).
    #[serde(default)]
    pub priority: i32,
    /// Secondary tie-breaker within the same strategy and priority (lower wins).
    #[serde(default)]
    pub sort_order: i32,
    /// Explicit HTTP method; derived from the `api_key` prefix when absent.
    #[serde(default)]
    pub method: Option<String>,
    /// Explicit path pattern; derived from the `api_key` when absent.
    #[serde(default)]
    pub pattern: Option<String>,
}

/// Protocol-agnostic incoming request line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteRequest {
    /// HTTP method (matched case-insensitively).
    pub method: String,
    /// Request path (for example `"/orders/42"`).
    pub path: String,
}

/// Maximum number of allowed HTTP methods returned by [`CompiledRoutes::diagnose_miss`].
pub const MATCH_DIAG_MAX_METHODS: usize = 10;

/// Structured diagnosis explaining why a route lookup missed without leaking request values.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RouteMissDiagnosis {
    /// One of `"method_not_matched"`, `"path_match_failed"`, or `"path_not_matched"`.
    pub reason: String,
    /// Uppercase deduplicated HTTP methods configured on matching paths (at most 10).
    pub allowed_methods: Vec<String>,
}

/// Outcome of [`match_route`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RouteMatchResult {
    /// Whether any candidate matched.
    pub matched: bool,
    /// Winning candidate key.
    pub api_key: Option<String>,
    /// Winning candidate strategy.
    pub match_type: Option<MatchType>,
    /// Path parameters extracted by a winning `Template` route.
    pub path_params: BTreeMap<String, String>,
    /// Evaluation trace, including non-fatal errors such as invalid regex patterns.
    pub diagnostics: MatchDiagnostics,
}

const METHOD_WORDS: [&str; 11] = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "ANY", "*",
];

impl RouteCandidate {
    /// Splits `api_key` into an optional method prefix and the remaining pattern text.
    fn split_api_key(&self) -> (Option<&str>, &str) {
        if let Some((head, rest)) = self.api_key.split_once(':') {
            let head_trimmed = head.trim();
            if METHOD_WORDS
                .iter()
                .any(|word| word.eq_ignore_ascii_case(head_trimmed))
            {
                return (Some(head_trimmed), rest);
            }
        }
        (None, self.api_key.as_str())
    }

    /// Effective HTTP method constraint (`None` means any method).
    fn effective_method(&self) -> Option<&str> {
        let method = match self.method.as_deref() {
            Some(explicit) => Some(explicit.trim()),
            None => self.split_api_key().0,
        };
        method.filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("ANY") && *m != "*")
    }

    /// Effective path pattern with any strategy prefix (for example `contains:`) stripped.
    fn effective_pattern(&self) -> &str {
        if let Some(explicit) = self.pattern.as_deref() {
            return explicit;
        }
        let raw = self.split_api_key().1;
        let prefix = match self.match_type {
            MatchType::Exact => "exact:",
            MatchType::Template => "template:",
            MatchType::Contains => "contains:",
            MatchType::Regex => "regex:",
        };
        raw.strip_prefix(prefix).unwrap_or(raw)
    }
}

/// Matches `path` against a segment template where `{name}` / `:name` capture exactly one non-empty segment.
fn match_template(pattern: &str, path: &str) -> Option<BTreeMap<String, String>> {
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let path_segments: Vec<&str> = path.split('/').collect();
    if pattern_segments.len() != path_segments.len() {
        return None;
    }
    let mut params = BTreeMap::new();
    for (pat, seg) in pattern_segments.iter().zip(path_segments.iter()) {
        let param_name = pat
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .or_else(|| pat.strip_prefix(':'))
            .filter(|name| !name.is_empty());
        match param_name {
            Some(name) => {
                if seg.is_empty() {
                    return None;
                }
                params.insert(name.to_owned(), (*seg).to_owned());
            }
            None => {
                if pat != seg {
                    return None;
                }
            }
        }
    }
    Some(params)
}

#[derive(Debug, Clone)]
enum CompiledStrategy {
    Exact(String),
    Template(String),
    Contains(Result<String, BilingualError>),
    Regex(Result<regex::Regex, BilingualError>),
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    api_key: String,
    match_type: MatchType,
    priority: i32,
    sort_order: i32,
    method: Option<String>,
    strategy: CompiledStrategy,
}

/// Precompiled set of [`RouteCandidate`] entries for repeated request matching without recompiling regexes.
#[derive(Debug, Clone, Default)]
pub struct CompiledRoutes {
    routes: Vec<CompiledRoute>,
}

impl CompiledRoutes {
    /// Parses route candidates once and precompiles regex/contains strategies.
    #[must_use]
    pub fn new(candidates: &[RouteCandidate]) -> Self {
        let routes = candidates
            .iter()
            .map(|candidate| {
                let method = candidate.effective_method().map(str::to_owned);
                let pattern = candidate.effective_pattern();
                let strategy = match candidate.match_type {
                    MatchType::Exact => CompiledStrategy::Exact(pattern.to_owned()),
                    MatchType::Template => CompiledStrategy::Template(pattern.to_owned()),
                    MatchType::Contains => {
                        if pattern.is_empty() {
                            CompiledStrategy::Contains(Err(invalid_route(
                                &candidate.api_key,
                                "contains pattern must not be empty",
                            )))
                        } else {
                            CompiledStrategy::Contains(Ok(pattern.to_owned()))
                        }
                    }
                    MatchType::Regex => CompiledStrategy::Regex(compile_linear_regex(pattern)),
                };
                CompiledRoute {
                    api_key: candidate.api_key.clone(),
                    match_type: candidate.match_type,
                    priority: candidate.priority,
                    sort_order: candidate.sort_order,
                    method,
                    strategy,
                }
            })
            .collect();
        Self { routes }
    }

    /// Selects the best matching route for `request` against the precompiled candidates.
    ///
    /// Winners are ordered by `MatchType::precedence() DESC`, then `priority DESC`, then
    /// `sort_order ASC`, then `api_key ASC`. Invalid regex or empty contains candidates are skipped
    /// and reported in [`MatchDiagnostics::errors`] without aborting evaluation of other candidates.
    #[must_use]
    pub fn match_route(&self, request: &RouteRequest) -> RouteMatchResult {
        let mut diagnostics = MatchDiagnostics::default();
        let mut hits: Vec<(&CompiledRoute, BTreeMap<String, String>)> = Vec::new();
        let request_method = request.method.trim();

        for candidate in &self.routes {
            if let Some(method) = candidate.method.as_deref() {
                if !method.eq_ignore_ascii_case(request_method) {
                    continue;
                }
            }
            let params = match &candidate.strategy {
                CompiledStrategy::Exact(pattern) => (request.path == *pattern).then(BTreeMap::new),
                CompiledStrategy::Template(pattern) => match_template(pattern, &request.path),
                CompiledStrategy::Contains(Ok(pattern)) => {
                    request.path.contains(pattern.as_str()).then(BTreeMap::new)
                }
                CompiledStrategy::Contains(Err(err)) => {
                    diagnostics.reasons.push(format!(
                        "candidate `{}` skipped: empty contains pattern",
                        candidate.api_key
                    ));
                    diagnostics.errors.push(err.clone());
                    None
                }
                CompiledStrategy::Regex(Ok(re)) => re.is_match(&request.path).then(BTreeMap::new),
                CompiledStrategy::Regex(Err(err)) => {
                    diagnostics.reasons.push(format!(
                        "candidate `{}` skipped: invalid regex",
                        candidate.api_key
                    ));
                    diagnostics.errors.push(err.clone());
                    None
                }
            };
            if let Some(params) = params {
                hits.push((candidate, params));
            }
        }

        hits.sort_by(|(a, _), (b, _)| {
            b.match_type
                .precedence()
                .cmp(&a.match_type.precedence())
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.sort_order.cmp(&b.sort_order))
                .then_with(|| a.api_key.cmp(&b.api_key))
        });

        let hit_count = hits.len();
        let Some((winner, path_params)) = hits.into_iter().next() else {
            diagnostics.reasons.push(format!(
                "no route matched {} {}",
                request.method, request.path
            ));
            return RouteMatchResult {
                diagnostics,
                ..RouteMatchResult::default()
            };
        };

        diagnostics.matched = true;
        diagnostics.matched_api_key = Some(winner.api_key.clone());
        diagnostics.match_type = Some(winner.match_type);
        diagnostics.score = route_score(winner);
        diagnostics.reasons.push(format!(
            "route `{}` won via {:?} (priority {}, sort_order {}) among {hit_count} matching candidate(s)",
            winner.api_key, winner.match_type, winner.priority, winner.sort_order
        ));

        RouteMatchResult {
            matched: true,
            api_key: Some(winner.api_key.clone()),
            match_type: Some(winner.match_type),
            path_params,
            diagnostics,
        }
    }

    /// Diagnoses why a route lookup missed: distinguishes `method_not_matched` (with deduplicated
    /// uppercase `allowed_methods`), `path_match_failed` (broken regex/contains candidate), and
    /// `path_not_matched`.
    #[must_use]
    pub fn diagnose_miss(&self, request: &RouteRequest) -> RouteMissDiagnosis {
        let mut allowed: Vec<String> = Vec::new();
        let mut any_path_hit = false;
        let mut any_compile_error = false;

        for candidate in &self.routes {
            let hit = match &candidate.strategy {
                CompiledStrategy::Exact(pattern) => request.path == *pattern,
                CompiledStrategy::Template(pattern) => {
                    match_template(pattern, &request.path).is_some()
                }
                CompiledStrategy::Contains(Ok(pattern)) => request.path.contains(pattern.as_str()),
                CompiledStrategy::Contains(Err(_)) => {
                    any_compile_error = true;
                    false
                }
                CompiledStrategy::Regex(Ok(re)) => re.is_match(&request.path),
                CompiledStrategy::Regex(Err(_)) => {
                    any_compile_error = true;
                    false
                }
            };
            if hit {
                any_path_hit = true;
                if let Some(m) = candidate.method.as_deref() {
                    let upper = m.trim().to_ascii_uppercase();
                    if !upper.is_empty()
                        && upper.len() <= 10
                        && upper.bytes().all(|b| b.is_ascii_uppercase())
                        && !allowed.contains(&upper)
                    {
                        allowed.push(upper);
                    }
                }
            }
        }

        if any_path_hit {
            allowed.sort();
            allowed.truncate(MATCH_DIAG_MAX_METHODS);
            return RouteMissDiagnosis {
                reason: "method_not_matched".to_owned(),
                allowed_methods: allowed,
            };
        }

        if any_compile_error {
            return RouteMissDiagnosis {
                reason: "path_match_failed".to_owned(),
                allowed_methods: Vec::new(),
            };
        }

        RouteMissDiagnosis {
            reason: "path_not_matched".to_owned(),
            allowed_methods: Vec::new(),
        }
    }
}

/// Computes the diagnostic specificity score (`precedence * 1_000_000 + clamped priority`).
fn route_score(candidate: &CompiledRoute) -> u32 {
    let priority = u32::try_from(candidate.priority.clamp(0, 999_999)).unwrap_or(0);
    u32::from(candidate.match_type.precedence()) * 1_000_000 + priority
}

/// Selects the best matching route for `request`.
///
/// Winners are ordered by `MatchType::precedence() DESC`, then `priority DESC`, then
/// `sort_order ASC`, then `api_key ASC`. Invalid regex or empty contains candidates are skipped
/// and reported in [`MatchDiagnostics::errors`] without aborting evaluation of other candidates.
#[must_use]
pub fn match_route(candidates: &[RouteCandidate], request: &RouteRequest) -> RouteMatchResult {
    CompiledRoutes::new(candidates).match_route(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(
        api_key: &str,
        match_type: MatchType,
        priority: i32,
        sort_order: i32,
    ) -> RouteCandidate {
        RouteCandidate {
            api_key: api_key.to_owned(),
            match_type,
            priority,
            sort_order,
            method: None,
            pattern: None,
        }
    }

    fn req(method: &str, path: &str) -> RouteRequest {
        RouteRequest {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    fn assert_winner(result: &RouteMatchResult, api_key: &str, match_type: MatchType) {
        assert!(result.matched, "expected a match: {result:?}");
        assert_eq!(result.api_key.as_deref(), Some(api_key));
        assert_eq!(result.match_type, Some(match_type));
        assert!(result.diagnostics.matched);
        assert_eq!(result.diagnostics.matched_api_key.as_deref(), Some(api_key));
        assert_eq!(result.diagnostics.match_type, Some(match_type));
        assert!(result.diagnostics.score > 0);
        assert!(!result.diagnostics.reasons.is_empty());
    }

    #[test]
    fn golden_exact_over_high_priority_template() {
        let candidates = [
            cand("GET:/orders/{id}", MatchType::Template, 100, 0),
            cand("GET:/orders/summary", MatchType::Exact, 0, 0),
        ];
        let result = match_route(&candidates, &req("GET", "/orders/summary"));
        assert_winner(&result, "GET:/orders/summary", MatchType::Exact);
        assert!(result.path_params.is_empty());
    }

    #[test]
    fn golden_template_over_contains_extracts_params() {
        let candidates = [
            cand("GET:contains:users", MatchType::Contains, 50, 0),
            cand("GET:/users/{id}", MatchType::Template, 1, 0),
        ];
        let result = match_route(&candidates, &req("GET", "/users/42"));
        assert_winner(&result, "GET:/users/{id}", MatchType::Template);
        assert_eq!(result.path_params.get("id").map(String::as_str), Some("42"));
        assert_eq!(result.path_params.len(), 1);
    }

    #[test]
    fn golden_contains_over_high_priority_regex() {
        let candidates = [
            cand("POST:^/pay/.*$", MatchType::Regex, 99, 0),
            cand("POST:contains:/pay/refund", MatchType::Contains, 0, 0),
        ];
        let result = match_route(&candidates, &req("POST", "/pay/refund/batch"));
        assert_winner(&result, "POST:contains:/pay/refund", MatchType::Contains);
    }

    #[test]
    fn golden_same_type_priority_tiebreaker() {
        let candidates = [
            cand("GET:^/items/[0-9]+$", MatchType::Regex, 5, 0),
            cand("GET:^/items/42$", MatchType::Regex, 20, 1),
        ];
        let result = match_route(&candidates, &req("GET", "/items/42"));
        assert_winner(&result, "GET:^/items/42$", MatchType::Regex);
    }

    #[test]
    fn golden_fixture_shape_deserializes_with_defaults() {
        let raw = r#"[
            {"api_key": "GET:^/items/[0-9]+$", "match_type": "regex", "priority": 5, "sort_order": 0},
            {"api_key": "GET:/orders/{id}", "match_type": "template", "priority": 100}
        ]"#;
        let parsed: Vec<RouteCandidate> = serde_json::from_str(raw).expect("deserialize");
        assert_eq!(parsed[1].sort_order, 0);
        assert_eq!(parsed[1].method, None);
        assert_eq!(parsed[1].pattern, None);
    }

    #[test]
    fn sort_order_then_api_key_break_remaining_ties() {
        let candidates = [
            cand("GET:contains:/a", MatchType::Contains, 1, 5),
            cand("GET:contains:/a/b", MatchType::Contains, 1, 2),
        ];
        let result = match_route(&candidates, &req("GET", "/a/b/c"));
        assert_winner(&result, "GET:contains:/a/b", MatchType::Contains);

        let candidates = [
            cand("GET:contains:/z", MatchType::Contains, 1, 0),
            cand("GET:contains:/", MatchType::Contains, 1, 0),
        ];
        let result = match_route(&candidates, &req("GET", "/z"));
        assert_winner(&result, "GET:contains:/", MatchType::Contains);
    }

    #[test]
    fn colon_template_params_and_segment_count() {
        let candidates = [cand(
            "GET:/orders/:orderId/items/{itemId}",
            MatchType::Template,
            0,
            0,
        )];
        let result = match_route(&candidates, &req("get", "/orders/A1/items/9"));
        assert_winner(
            &result,
            "GET:/orders/:orderId/items/{itemId}",
            MatchType::Template,
        );
        assert_eq!(
            result.path_params.get("orderId").map(String::as_str),
            Some("A1")
        );
        assert_eq!(
            result.path_params.get("itemId").map(String::as_str),
            Some("9")
        );

        // Param segments never match empty text or span multiple segments.
        assert!(!match_route(&candidates, &req("GET", "/orders//items/9")).matched);
        assert!(!match_route(&candidates, &req("GET", "/orders/A1/x/items/9")).matched);
        assert!(!match_route(&candidates, &req("GET", "/orders/A1/items/9/extra")).matched);
    }

    #[test]
    fn method_is_case_insensitive_and_mismatch_rejects() {
        let candidates = [cand("POST:/orders", MatchType::Exact, 0, 0)];
        assert!(match_route(&candidates, &req("post", "/orders")).matched);
        let result = match_route(&candidates, &req("GET", "/orders"));
        assert!(!result.matched);
        assert!(!result.diagnostics.matched);
        assert_eq!(result.api_key, None);
        assert_eq!(result.match_type, None);
    }

    #[test]
    fn missing_or_wildcard_method_matches_any() {
        for key in ["/health", "ANY:/health", "*:/health", "any:/health"] {
            let candidates = [cand(key, MatchType::Exact, 0, 0)];
            for method in ["GET", "DELETE", "options"] {
                let result = match_route(&candidates, &req(method, "/health"));
                assert_winner(&result, key, MatchType::Exact);
            }
        }
    }

    #[test]
    fn explicit_method_and_pattern_override_api_key() {
        let candidates = [RouteCandidate {
            api_key: "custom-orders-route".to_owned(),
            match_type: MatchType::Template,
            priority: 0,
            sort_order: 0,
            method: Some("put".to_owned()),
            pattern: Some("/orders/{id}".to_owned()),
        }];
        let result = match_route(&candidates, &req("PUT", "/orders/7"));
        assert_winner(&result, "custom-orders-route", MatchType::Template);
        assert_eq!(result.path_params.get("id").map(String::as_str), Some("7"));
        assert!(!match_route(&candidates, &req("GET", "/orders/7")).matched);
    }

    #[test]
    fn invalid_regex_is_reported_without_blocking_other_candidates() {
        let candidates = [
            cand("GET:^/orders/[0-9", MatchType::Regex, 100, 0),
            cand("GET:^/orders/.*$", MatchType::Regex, 0, 0),
        ];
        let result = match_route(&candidates, &req("GET", "/orders/42"));
        assert_winner(&result, "GET:^/orders/.*$", MatchType::Regex);
        assert_eq!(result.diagnostics.errors.len(), 1);
        let err = &result.diagnostics.errors[0];
        assert_eq!(err.code, "matcher.invalid_regex");
        assert!(!err.zh.is_empty() && !err.en.is_empty());
    }

    #[test]
    fn invalid_regex_alone_yields_no_match_with_error() {
        let candidates = [cand("GET:^/orders/[0-9", MatchType::Regex, 0, 0)];
        let result = match_route(&candidates, &req("GET", "/orders/42"));
        assert!(!result.matched);
        assert_eq!(result.diagnostics.errors.len(), 1);
        assert_eq!(result.diagnostics.errors[0].code, "matcher.invalid_regex");
    }

    #[test]
    fn redos_route_pattern_finishes_quickly() {
        let candidates = [cand("(a+)+$", MatchType::Regex, 0, 0)];
        let path = format!("{}!", "a".repeat(10_000));
        let started = std::time::Instant::now();
        let result = match_route(&candidates, &req("GET", &path));
        let elapsed = started.elapsed();
        assert!(!result.matched);
        assert!(result.diagnostics.errors.is_empty());
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "ReDoS route evaluation took {elapsed:?}"
        );
    }

    #[test]
    fn empty_candidates_yield_no_match() {
        let result = match_route(&[], &req("GET", "/"));
        assert!(!result.matched);
        assert!(result.diagnostics.errors.is_empty());
    }

    #[test]
    fn compiled_routes_repeated_matches_and_errors_are_stable() {
        let compiled = CompiledRoutes::new(&[
            cand("GET:^/orders/[0-9", MatchType::Regex, 100, 0),
            cand("GET:^/orders/[0-9]+$", MatchType::Regex, 10, 0),
            cand("POST:/orders/{id}", MatchType::Template, 0, 0),
        ]);

        let first = compiled.match_route(&req("GET", "/orders/42"));
        assert_winner(&first, "GET:^/orders/[0-9]+$", MatchType::Regex);
        assert_eq!(first.diagnostics.errors.len(), 1);
        assert_eq!(first.diagnostics.errors[0].code, "matcher.invalid_regex");

        for _ in 0..3 {
            let repeated = compiled.match_route(&req("GET", "/orders/42"));
            assert_eq!(repeated, first);
        }

        let no_match = compiled.match_route(&req("GET", "/other"));
        assert!(!no_match.matched);
        assert_eq!(no_match.diagnostics.errors.len(), 1);
        assert_eq!(no_match.diagnostics.errors[0].code, "matcher.invalid_regex");

        let post = compiled.match_route(&req("POST", "/orders/99"));
        assert_winner(&post, "POST:/orders/{id}", MatchType::Template);
        assert_eq!(post.path_params.get("id").map(String::as_str), Some("99"));
        assert!(post.diagnostics.errors.is_empty());
    }

    #[test]
    fn trace_and_connect_methods_are_parsed_from_api_key() {
        let compiled = CompiledRoutes::new(&[
            cand("TRACE:/x", MatchType::Exact, 0, 0),
            cand("CONNECT:/tunnel", MatchType::Exact, 0, 0),
        ]);

        let trace_hit = compiled.match_route(&req("TRACE", "/x"));
        assert_winner(&trace_hit, "TRACE:/x", MatchType::Exact);
        let trace_lower = compiled.match_route(&req("trace", "/x"));
        assert_winner(&trace_lower, "TRACE:/x", MatchType::Exact);
        assert!(!compiled.match_route(&req("GET", "/x")).matched);

        let connect_hit = compiled.match_route(&req("CONNECT", "/tunnel"));
        assert_winner(&connect_hit, "CONNECT:/tunnel", MatchType::Exact);
        assert!(!compiled.match_route(&req("GET", "/tunnel")).matched);
    }

    #[test]
    fn empty_contains_pattern_skips_with_invalid_route_error() {
        let compiled = CompiledRoutes::new(&[
            cand("GET:contains:", MatchType::Contains, 100, 0),
            cand("GET:^/users/.*$", MatchType::Regex, 0, 0),
        ]);

        let result = compiled.match_route(&req("GET", "/users/42"));
        assert_winner(&result, "GET:^/users/.*$", MatchType::Regex);
        assert_eq!(result.diagnostics.errors.len(), 1);
        assert_eq!(result.diagnostics.errors[0].code, "matcher.invalid_route");
        assert!(!result.diagnostics.errors[0].zh.is_empty());
        assert!(!result.diagnostics.errors[0].en.is_empty());
        assert_eq!(compiled.match_route(&req("GET", "/users/42")), result);

        let alone = match_route(
            &[cand("GET:contains:", MatchType::Contains, 0, 0)],
            &req("GET", "/anything"),
        );
        assert!(!alone.matched);
        assert_eq!(alone.diagnostics.errors.len(), 1);
        assert_eq!(alone.diagnostics.errors[0].code, "matcher.invalid_route");

        let explicit_empty = CompiledRoutes::new(&[RouteCandidate {
            api_key: "custom-contains".to_owned(),
            match_type: MatchType::Contains,
            priority: 0,
            sort_order: 0,
            method: Some("POST".to_owned()),
            pattern: Some(String::new()),
        }]);
        let explicit_res = explicit_empty.match_route(&req("POST", "/anything"));
        assert!(!explicit_res.matched);
        assert_eq!(explicit_res.diagnostics.errors.len(), 1);
        assert_eq!(
            explicit_res.diagnostics.errors[0].code,
            "matcher.invalid_route"
        );
        assert_eq!(
            explicit_empty.match_route(&req("POST", "/anything")),
            explicit_res
        );
    }

    #[test]
    fn diagnose_miss_distinguishes_method_mismatch_compile_error_and_path_miss() {
        let compiled = CompiledRoutes::new(&[
            cand("POST:/wms/physical-id/query", MatchType::Exact, 0, 0),
            cand("put:/wms/physical-id/query", MatchType::Exact, 0, 0),
            cand("GET:/wms/physical-id/query", MatchType::Exact, 0, 0),
        ]);
        let diag = compiled.diagnose_miss(&req("DELETE", "/wms/physical-id/query"));
        assert_eq!(diag.reason, "method_not_matched");
        assert_eq!(diag.allowed_methods, vec!["GET", "POST", "PUT"]);

        let miss = compiled.diagnose_miss(&req("POST", "/other"));
        assert_eq!(miss.reason, "path_not_matched");
        assert!(miss.allowed_methods.is_empty());

        let broken = CompiledRoutes::new(&[cand("POST:^/broken/[0-9", MatchType::Regex, 0, 0)]);
        let broken_diag = broken.diagnose_miss(&req("POST", "/broken/1"));
        assert_eq!(broken_diag.reason, "path_match_failed");
        assert!(broken_diag.allowed_methods.is_empty());
    }
}
