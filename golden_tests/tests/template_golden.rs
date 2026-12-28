use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use golden_tests::{assert_no_version_markers, compile_golden_regex, load_fixture_array};
use serde_json::{json, Value};
use simmock_faker::verify_id_card_cn;
use simmock_template::{
    BilingualError, DesktopLocalPolicy, DnsResolver, GuardedHttpClient, HttpRequestSpec,
    HttpResponsePayload, HttpTransport, OutboundCaller, OutboundContext, OutboundPolicy,
    RenderBudget, ServerStrictPolicy, TemplateEngine, DEFAULT_MAX_HOPS,
};
use url::Url;

const TEMPLATE_DIRECTIVE_CASE_KEYS: [&str; 9] = [
    "id",
    "category",
    "description",
    "input",
    "context",
    "budget",
    "expected",
    "expected_text",
    "expected_error",
];

const BUDGET_KEYS: [&str; 4] = [
    "timeout_ms",
    "max_output_bytes",
    "max_depth",
    "max_repeat_items",
];

const BUILTIN_FUNCTION_CASE_KEYS: [&str; 7] = [
    "id",
    "category",
    "description",
    "expression",
    "expressions",
    "context",
    "expected",
];

const BUILTIN_SPEC_KEYS: [&str; 8] = [
    "type",
    "min",
    "max",
    "length",
    "pattern",
    "one_of",
    "unique",
    "subset_of",
];

fn assert_allowed_keys(case_id: &str, obj: &serde_json::Map<String, Value>, allowed: &[&str], label: &str) {
    for key in obj.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{case_id}: unhandled key `{key}` in {label}"
        );
    }
}

fn assert_bilingual_non_empty(case_id: &str, err: &BilingualError) {
    assert!(
        !err.zh.trim().is_empty() && !err.en.trim().is_empty(),
        "{case_id}: error `{}` must carry non-empty zh/en messages: {err:?}",
        err.code
    );
}

fn parse_budget(case_id: &str, value: &Value) -> RenderBudget {
    let obj = value
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `budget` must be a JSON object"));
    assert_allowed_keys(case_id, obj, &BUDGET_KEYS, "budget");

    let mut budget = RenderBudget::default();
    if let Some(timeout_ms) = obj.get("timeout_ms") {
        budget.timeout_ms = timeout_ms
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `budget.timeout_ms` must be unsigned integer"));
    }
    if let Some(max_output_bytes) = obj.get("max_output_bytes") {
        budget.max_output_bytes = max_output_bytes
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `budget.max_output_bytes` must be unsigned integer"))
            as usize;
    }
    if let Some(max_depth) = obj.get("max_depth") {
        budget.max_depth = max_depth
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `budget.max_depth` must be unsigned integer"))
            as usize;
    }
    if let Some(max_repeat_items) = obj.get("max_repeat_items") {
        budget.max_repeat_items = max_repeat_items
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `budget.max_repeat_items` must be unsigned integer"))
            as usize;
    }
    budget
}

fn build_nested_json(depth: usize) -> Value {
    let mut node = json!("leaf");
    for _ in 0..depth {
        node = json!({ "nested": node });
    }
    node
}

fn is_builtin_spec_object(obj: &serde_json::Map<String, Value>) -> bool {
    BUILTIN_SPEC_KEYS
        .iter()
        .any(|key| obj.contains_key(*key))
}

fn assert_builtin_expectation(case_id: &str, actual: &Value, expected: &Value) {
    let Some(spec) = expected.as_object() else {
        assert_eq!(actual, expected, "{case_id}: exact JSON equality failed");
        return;
    };

    if !is_builtin_spec_object(spec) {
        assert_eq!(
            actual, expected,
            "{case_id}: literal object JSON equality failed"
        );
        return;
    }

    assert_allowed_keys(case_id, spec, &BUILTIN_SPEC_KEYS, "expected");

    if let Some(one_of_val) = spec.get("one_of") {
        let one_of = one_of_val
            .as_array()
            .unwrap_or_else(|| panic!("{case_id}: `expected.one_of` must be an array"));
        assert!(
            one_of.contains(actual),
            "{case_id}: `{actual}` is not in `one_of` {one_of:?}"
        );
        if !spec.contains_key("type") {
            return;
        }
    }

    let expected_type = spec
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{case_id}: expectation spec must declare `type` or `one_of`"));

    match expected_type {
        "integer" => {
            let n = actual
                .as_i64()
                .unwrap_or_else(|| panic!("{case_id}: expected integer, got {actual}"));
            if let Some(min_val) = spec.get("min") {
                let min = min_val
                    .as_i64()
                    .unwrap_or_else(|| panic!("{case_id}: integer `min` must be i64"));
                assert!(n >= min, "{case_id}: {n} < min {min}");
            }
            if let Some(max_val) = spec.get("max") {
                let max = max_val
                    .as_i64()
                    .unwrap_or_else(|| panic!("{case_id}: integer `max` must be i64"));
                assert!(n <= max, "{case_id}: {n} > max {max}");
            }
        }
        "number" => {
            let f = actual
                .as_f64()
                .unwrap_or_else(|| panic!("{case_id}: expected number, got {actual}"));
            if let Some(min_val) = spec.get("min") {
                let min = min_val
                    .as_f64()
                    .unwrap_or_else(|| panic!("{case_id}: number `min` must be f64"));
                assert!(f >= min, "{case_id}: {f} < min {min}");
            }
            if let Some(max_val) = spec.get("max") {
                let max = max_val
                    .as_f64()
                    .unwrap_or_else(|| panic!("{case_id}: number `max` must be f64"));
                assert!(f <= max, "{case_id}: {f} > max {max}");
            }
        }
        "string" => {
            let s = actual
                .as_str()
                .unwrap_or_else(|| panic!("{case_id}: expected string, got {actual}"));
            if let Some(len_val) = spec.get("length") {
                let expected_len = len_val
                    .as_u64()
                    .unwrap_or_else(|| panic!("{case_id}: string `length` must be u64"))
                    as usize;
                let char_len = s.chars().count();
                assert_eq!(
                    char_len, expected_len,
                    "{case_id}: string `{s}` length {char_len} != {expected_len}"
                );
            }
            if let Some(pat_val) = spec.get("pattern") {
                let pat = pat_val
                    .as_str()
                    .unwrap_or_else(|| panic!("{case_id}: string `pattern` must be string"));
                let re = compile_golden_regex(case_id, pat);
                assert!(
                    re.is_match(s),
                    "{case_id}: string `{s}` failed pattern `{pat}`"
                );
            }
        }
        "boolean" => {
            assert!(
                actual.is_boolean(),
                "{case_id}: expected boolean, got {actual}"
            );
        }
        "array" => {
            let arr = actual
                .as_array()
                .unwrap_or_else(|| panic!("{case_id}: expected array, got {actual}"));
            if let Some(len_val) = spec.get("length") {
                let expected_len = len_val
                    .as_u64()
                    .unwrap_or_else(|| panic!("{case_id}: array `length` must be u64"))
                    as usize;
                assert_eq!(
                    arr.len(),
                    expected_len,
                    "{case_id}: array length {} != {expected_len}",
                    arr.len()
                );
            }
            if let Some(unique_val) = spec.get("unique") {
                let require_unique = unique_val
                    .as_bool()
                    .unwrap_or_else(|| panic!("{case_id}: array `unique` must be boolean"));
                if require_unique {
                    let unique_items: HashSet<String> = arr.iter().map(Value::to_string).collect();
                    assert_eq!(
                        unique_items.len(),
                        arr.len(),
                        "{case_id}: array items are not unique: {arr:?}"
                    );
                }
            }
            if let Some(subset_val) = spec.get("subset_of") {
                let subset = subset_val
                    .as_array()
                    .unwrap_or_else(|| panic!("{case_id}: array `subset_of` must be an array"));
                for item in arr {
                    assert!(
                        subset.contains(item),
                        "{case_id}: item {item} is not in `subset_of` {subset:?}"
                    );
                }
            }
        }
        other => panic!("{case_id}: unhandled expectation type `{other}`"),
    }
}

#[test]
fn template_directives_golden_suite_executes_every_case() {
    let (raw, cases) = load_fixture_array("template_directives.json");
    assert_no_version_markers("template_directives.json", &raw);
    assert_eq!(
        cases.len(),
        28,
        "expected 28 golden cases in template_directives.json"
    );

    let mut executed = 0usize;
    for case in &cases {
        let obj = case
            .as_object()
            .expect("template_directives case must be a JSON object");
        let case_id = obj
            .get("id")
            .and_then(Value::as_str)
            .expect("case must have string `id`");
        assert_allowed_keys(case_id, obj, &TEMPLATE_DIRECTIVE_CASE_KEYS, "case");

        let category = obj
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{case_id}: missing string `category`"));
        match category {
            "directive_set"
            | "directive_if"
            | "directive_switch"
            | "directive_raw"
            | "directive_repeat"
            | "escaping"
            | "filters"
            | "expressions"
            | "readonly_methods"
            | "exemption"
            | "error_strict_undefined"
            | "error_sandbox"
            | "syntax_sandbox"
            | "error_diagnostic"
            | "budget_guard" => {}
            other => panic!("{case_id}: unhandled golden category `{other}`"),
        }

        let context = obj
            .get("context")
            .unwrap_or_else(|| panic!("{case_id}: missing `context`"));
        let budget = obj
            .get("budget")
            .map(|b| parse_budget(case_id, b))
            .unwrap_or_default();
        let mut engine = TemplateEngine::new()
            .with_locale("zh_CN")
            .with_seed(2026)
            .with_budget(budget);

        let raw_input = obj
            .get("input")
            .unwrap_or_else(|| panic!("{case_id}: missing `input`"));
        let input = if case_id == "tpl-budget-max-depth-exceeded" {
            let input_obj = raw_input
                .as_object()
                .unwrap_or_else(|| panic!("{case_id}: `input` must be an object"));
            assert_eq!(
                input_obj.len(),
                1,
                "{case_id}: expected only `nested_depth` key in input"
            );
            let depth = input_obj
                .get("nested_depth")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("{case_id}: missing integer `input.nested_depth`"))
                as usize;
            assert!(
                depth > budget.max_depth,
                "{case_id}: nested_depth ({depth}) must exceed budget.max_depth ({})",
                budget.max_depth
            );
            build_nested_json(depth)
        } else {
            raw_input.clone()
        };

        let expectation_count = ["expected", "expected_text", "expected_error"]
            .into_iter()
            .filter(|k| obj.contains_key(*k))
            .count();
        assert_eq!(
            expectation_count, 1,
            "{case_id}: case must define exactly one of expected / expected_text / expected_error"
        );

        if let Some(expected) = obj.get("expected") {
            let actual = engine
                .render_json(&input, context)
                .unwrap_or_else(|err| panic!("{case_id}: unexpected render_json error: {err}"));
            assert_eq!(actual, *expected, "{case_id}: rendered JSON mismatch");
        } else if let Some(expected_text_val) = obj.get("expected_text") {
            let expected_text = expected_text_val
                .as_str()
                .unwrap_or_else(|| panic!("{case_id}: `expected_text` must be string"));
            let text_template = if let Some(s) = input.as_str() {
                s
            } else if let Some(input_obj) = input.as_object() {
                assert_eq!(
                    input_obj.len(),
                    1,
                    "{case_id}: object input for expected_text must contain only `text`"
                );
                input_obj
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("{case_id}: missing `input.text` string"))
            } else {
                panic!("{case_id}: unsupported input shape for `expected_text`");
            };

            let actual_text = engine
                .render_text(text_template, context)
                .unwrap_or_else(|err| panic!("{case_id}: unexpected render_text error: {err}"));
            assert_eq!(actual_text, expected_text, "{case_id}: rendered text mismatch");

            let actual_json = engine
                .render_json(&input, context)
                .unwrap_or_else(|err| panic!("{case_id}: unexpected render_json error: {err}"));
            assert_eq!(
                actual_json,
                json!({ "text": expected_text }),
                "{case_id}: render_json for text case mismatch"
            );
        } else if let Some(expected_error_val) = obj.get("expected_error") {
            let expected_error = expected_error_val
                .as_str()
                .unwrap_or_else(|| panic!("{case_id}: `expected_error` must be string"));
            let err = engine
                .render_json(&input, context)
                .expect_err(&format!("{case_id}: expected error `{expected_error}`"));
            assert_eq!(
                err.code, expected_error,
                "{case_id}: expected error code `{expected_error}`, got `{}` ({err:?})",
                err.code
            );
            assert_bilingual_non_empty(case_id, &err);
        } else {
            unreachable!("validated expectation_count == 1");
        }

        executed += 1;
    }

    assert_eq!(executed, cases.len(), "0 golden cases may be skipped");
}

#[test]
fn builtin_functions_golden_suite_executes_every_case() {
    let (raw, cases) = load_fixture_array("builtin_functions.json");
    assert_no_version_markers("builtin_functions.json", &raw);
    assert_eq!(
        cases.len(),
        34,
        "expected 34 golden cases in builtin_functions.json"
    );

    let mut engine = TemplateEngine::new().with_locale("zh_CN").with_seed(2026);
    let mut executed = 0usize;

    for case in &cases {
        let obj = case
            .as_object()
            .expect("builtin_functions case must be a JSON object");
        let case_id = obj
            .get("id")
            .and_then(Value::as_str)
            .expect("case must have string `id`");
        assert_allowed_keys(case_id, obj, &BUILTIN_FUNCTION_CASE_KEYS, "case");

        let category = obj
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{case_id}: missing string `category`"));
        match category {
            "random" | "id" | "time" | "encode" | "utils" => {}
            other => panic!("{case_id}: unhandled golden category `{other}`"),
        }

        let context = obj.get("context").cloned().unwrap_or_else(|| json!({}));
        let expected = obj
            .get("expected")
            .unwrap_or_else(|| panic!("{case_id}: missing `expected`"));

        let has_single = obj.contains_key("expression");
        let has_multi = obj.contains_key("expressions");
        assert!(
            has_single ^ has_multi,
            "{case_id}: case must define exactly one of `expression` or `expressions`"
        );

        if let Some(expr_val) = obj.get("expression") {
            let expr = expr_val
                .as_str()
                .unwrap_or_else(|| panic!("{case_id}: `expression` must be string"));
            let actual = engine
                .render_string(expr, &context)
                .unwrap_or_else(|err| panic!("{case_id}: render_string failed: {err}"));
            assert_builtin_expectation(case_id, &actual, expected);
        } else if let Some(exprs_val) = obj.get("expressions") {
            let exprs = exprs_val
                .as_array()
                .unwrap_or_else(|| panic!("{case_id}: `expressions` must be an array"));
            let expected_arr = expected
                .as_array()
                .unwrap_or_else(|| panic!("{case_id}: `expected` for `expressions` must be an array"));
            assert_eq!(
                exprs.len(),
                expected_arr.len(),
                "{case_id}: `expressions` and `expected` array lengths differ"
            );
            for (idx, (expr_val, exp_item)) in exprs.iter().zip(expected_arr.iter()).enumerate() {
                let expr = expr_val
                    .as_str()
                    .unwrap_or_else(|| panic!("{case_id}[{idx}]: expression must be string"));
                let actual = engine
                    .render_string(expr, &context)
                    .unwrap_or_else(|err| panic!("{case_id}[{idx}]: render_string failed: {err}"));
                assert_builtin_expectation(case_id, &actual, exp_item);
            }
        }

        executed += 1;
    }

    assert_eq!(executed, cases.len(), "0 golden cases may be skipped");
}

#[test]
fn faker_in_template_cross_crate_integration() {
    let mut engine = TemplateEngine::new().with_locale("zh_CN").with_seed(2026);
    let ctx = json!({});

    // Default zh_CN faker produces valid GB 11643-1999 checksum CN ID card
    let id_card = engine
        .render_string("${faker.id_card_cn()}", &ctx)
        .expect("faker.id_card_cn() should succeed");
    let id_str = id_card
        .as_str()
        .expect("faker.id_card_cn() must return string");
    assert!(
        verify_id_card_cn(id_str),
        "generated ID card `{id_str}` failed GB 11643 checksum"
    );

    // Explicit locale call faker('ja_JP').name()
    let ja_name = engine
        .render_string("${faker('ja_JP').name()}", &ctx)
        .expect("faker('ja_JP').name() should succeed");
    assert!(
        ja_name.as_str().is_some_and(|s| !s.trim().is_empty()),
        "ja_JP name should be non-empty, got {ja_name}"
    );

    // CN-only method on ja_JP triggers faker.locale_concept_unsupported
    let unsupported = engine
        .render_string("${faker('ja_JP').id_card_cn()}", &ctx)
        .expect_err("ja_JP id_card_cn() must fail");
    assert_eq!(unsupported.code, "faker.locale_concept_unsupported");
    assert_bilingual_non_empty("faker-ja-id-card", &unsupported);

    // Missing parentheses on faker method triggers faker.missing_parens
    let missing_parens = engine
        .render_string("${faker.name}", &ctx)
        .expect_err("faker.name without parens must fail");
    assert_eq!(missing_parens.code, "faker.missing_parens");
    assert_bilingual_non_empty("faker-missing-parens", &missing_parens);

    // Shorthand neutral English global faker_en
    let en_name = engine
        .render_string("${faker_en.name()}", &ctx)
        .expect("faker_en.name() should succeed");
    assert!(
        en_name.as_str().is_some_and(|s| !s.trim().is_empty()),
        "faker_en name should be non-empty, got {en_name}"
    );
}

struct MockDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

#[async_trait::async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        self.records.get(host).cloned().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no mock DNS record for {host}"),
            )
        })
    }
}

struct MockHttpTransport {
    calls: AtomicUsize,
}

impl MockHttpTransport {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl HttpTransport for MockHttpTransport {
    async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if req.url.ends_with("/err500") {
            return Ok(HttpResponsePayload {
                status: 500,
                headers: BTreeMap::new(),
                body: r#"{"err":"upstream boom"}"#.to_owned(),
                json: None,
            });
        }
        if req.url.ends_with("/transport-err") {
            return Err(BilingualError::template_http_failed(0, "connection reset"));
        }
        Ok(HttpResponsePayload {
            status: 201,
            headers: BTreeMap::from([("x-method".to_owned(), req.method)]),
            body: r#"{"created":true,"id":42}"#.to_owned(),
            json: None,
        })
    }
}

fn server_strict_policy_with_mock_dns() -> ServerStrictPolicy {
    let resolver = MockDnsResolver {
        records: HashMap::from([
            (
                "api.example.com".to_owned(),
                vec!["93.184.216.34".parse().unwrap()],
            ),
            (
                "rebind.example.com".to_owned(),
                vec!["127.0.0.1".parse().unwrap()],
            ),
            (
                "private.example.com".to_owned(),
                vec!["10.0.0.5".parse().unwrap()],
            ),
        ]),
    };
    ServerStrictPolicy::with_resolver(Arc::new(resolver))
}

#[tokio::test]
async fn outbound_policy_server_strict_and_desktop_local_rules() {
    let strict = server_strict_policy_with_mock_dns();
    let default_ctx = OutboundContext {
        caller: Some(OutboundCaller::TemplateHttpFn),
        local_mock_port: None,
        hop_count: 0,
    };

    // ServerStrictPolicy blocks loopback, localhost, metadata IP, and DNS rebinding
    for blocked_url in [
        "http://127.0.0.1/admin",
        "http://localhost:8080/health",
        "http://169.254.169.254/latest/meta-data/",
        "https://rebind.example.com/hook",
        "https://private.example.com/internal",
    ] {
        let parsed = Url::parse(blocked_url).unwrap();
        let blocked = strict
            .check_url(&parsed, &default_ctx)
            .await
            .expect_err(&format!("ServerStrictPolicy must block {blocked_url}"));
        assert_eq!(blocked.error.code, "outbound.ssrf_blocked");
        assert_bilingual_non_empty(blocked_url, &blocked.error);
    }

    // ServerStrictPolicy permits public domain resolving to public IP
    let public_url = Url::parse("https://api.example.com/items").unwrap();
    strict
        .check_url(&public_url, &default_ctx)
        .await
        .expect("ServerStrictPolicy should allow public IP resolution");

    // DesktopLocalPolicy blocks MockPassthrough same-port self-loop & excessive hops,
    // while allowing RunnerStep / LoadWorker / TemplateHttpFn to local mock port
    let desktop = DesktopLocalPolicy::new();
    for self_loop_url in [
        "http://127.0.0.1:9001/orders",
        "http://localhost:9001/orders",
    ] {
        let parsed = Url::parse(self_loop_url).unwrap();
        let blocked = desktop
            .check_url(
                &parsed,
                &OutboundContext {
                    caller: Some(OutboundCaller::MockPassthrough),
                    local_mock_port: Some(9001),
                    hop_count: 0,
                },
            )
            .await
            .expect_err("MockPassthrough targeting its own listening port must be blocked");
        assert_eq!(blocked.error.code, "outbound.self_loop");
        assert_bilingual_non_empty(self_loop_url, &blocked.error);
    }

    // MockPassthrough targeting a different local port with hop_count < DEFAULT_MAX_HOPS succeeds
    let other_port_url = Url::parse("http://127.0.0.1:9002/upstream").unwrap();
    desktop
        .check_url(
            &other_port_url,
            &OutboundContext {
                caller: Some(OutboundCaller::MockPassthrough),
                local_mock_port: Some(9001),
                hop_count: 1,
            },
        )
        .await
        .expect("MockPassthrough to a different local port should succeed");

    // MockPassthrough exceeding hop budget fails with outbound.self_loop
    let hop_blocked = desktop
        .check_url(
            &other_port_url,
            &OutboundContext {
                caller: Some(OutboundCaller::MockPassthrough),
                local_mock_port: Some(9001),
                hop_count: DEFAULT_MAX_HOPS,
            },
        )
        .await
        .expect_err("MockPassthrough at max_hops must be blocked");
    assert_eq!(hop_blocked.error.code, "outbound.self_loop");

    // RunnerStep, LoadWorker, and TemplateHttpFn are permitted to call local mock port
    let local_mock_url = Url::parse("http://127.0.0.1:9001/orders").unwrap();
    for caller in [
        OutboundCaller::RunnerStep,
        OutboundCaller::LoadWorker,
        OutboundCaller::TemplateHttpFn,
    ] {
        desktop
            .check_url(
                &local_mock_url,
                &OutboundContext {
                    caller: Some(caller),
                    local_mock_port: Some(9001),
                    hop_count: 0,
                },
            )
            .await
            .unwrap_or_else(|e| {
                panic!("DesktopLocalPolicy must allow {caller:?} to target local mock port: {e}")
            });
    }
}

#[test]
fn guarded_http_client_and_template_engine_integration() {
    let ctx = json!({});

    // Unconfigured TemplateEngine returns template.http_disabled
    let mut unconfigured = TemplateEngine::new();
    for expr in [
        "${http_get('https://api.example.com/items')}",
        "${http_try('https://api.example.com/items')}",
        "${http_require('https://api.example.com/items')}",
    ] {
        let err = unconfigured
            .render_string(expr, &ctx)
            .expect_err("unconfigured TemplateEngine must reject http_*");
        assert_eq!(err.code, "template.http_disabled");
        assert_bilingual_non_empty(expr, &err);
    }

    // Configured ServerStrictPolicy + GuardedHttpClient
    let transport = Arc::new(MockHttpTransport::new());
    let strict_client = GuardedHttpClient::new(
        Arc::new(server_strict_policy_with_mock_dns()),
        Arc::clone(&transport) as Arc<dyn HttpTransport>,
        OutboundCaller::TemplateHttpFn,
    );
    let mut engine = TemplateEngine::new().with_http_client(strict_client);

    // http_get returns parsed JSON payload
    let id = engine
        .render_string("${http_get('https://api.example.com/items').json.id}", &ctx)
        .expect("http_get should succeed");
    assert_eq!(id, json!(42));

    // http_try wraps non-2xx and transport errors cleanly
    let try_500 = engine
        .render_string("${http_try('https://api.example.com/err500')}", &ctx)
        .expect("http_try should catch 500");
    assert_eq!(try_500["ok"], json!(false));
    assert_eq!(try_500["status"], json!(500));
    assert_eq!(try_500["json"]["err"], json!("upstream boom"));
    assert!(try_500["error"].is_string());

    let try_transport = engine
        .render_string(
            "${http_try('https://api.example.com/transport-err')}",
            &ctx,
        )
        .expect("http_try should catch transport failure");
    assert_eq!(try_transport["ok"], json!(false));
    assert_eq!(try_transport["status"], json!(null));
    assert!(try_transport["error"].is_string());

    // http_try NEVER swallows outbound.* policy errors and never invokes transport
    let calls_before_ssrf = transport.call_count();
    let try_ssrf = engine
        .render_string("${http_try('http://127.0.0.1/secret')}", &ctx)
        .expect_err("http_try must preserve outbound.ssrf_blocked");
    assert_eq!(try_ssrf.code, "outbound.ssrf_blocked");
    assert_bilingual_non_empty("http_try-ssrf", &try_ssrf);
    assert_eq!(transport.call_count(), calls_before_ssrf);

    let try_rebind = engine
        .render_string("${http_try('https://rebind.example.com/secret')}", &ctx)
        .expect_err("http_try must preserve DNS rebinding outbound.ssrf_blocked");
    assert_eq!(try_rebind.code, "outbound.ssrf_blocked");
    assert_eq!(transport.call_count(), calls_before_ssrf);

    // http_require succeeds on 2xx and fails with template.http_failed on non-2xx
    let req_ok = engine
        .render_string(
            "${http_require('https://api.example.com/items').json.created}",
            &ctx,
        )
        .expect("http_require should succeed on 201");
    assert_eq!(req_ok, json!(true));

    let req_err = engine
        .render_string("${http_require('https://api.example.com/err500')}", &ctx)
        .expect_err("http_require must fail on 500");
    assert_eq!(req_err.code, "template.http_failed");
    assert_bilingual_non_empty("http_require-500", &req_err);

    // DesktopLocalPolicy allows TemplateHttpFn calling local mock port
    let desktop_client = GuardedHttpClient::new(
        Arc::new(DesktopLocalPolicy::new()),
        transport,
        OutboundCaller::TemplateHttpFn,
    )
    .with_local_mock_port(9001);
    let mut desktop_engine = TemplateEngine::new().with_http_client(desktop_client);
    let local_status = desktop_engine
        .render_string("${http_get('http://127.0.0.1:9001/items').status}", &ctx)
        .expect("DesktopLocalPolicy should allow TemplateHttpFn to local mock port");
    assert_eq!(local_status, json!(201));
}

#[test]
fn vars_expand_golden_suite_executes_every_case() {
    let (raw, cases) = load_fixture_array("vars_expand.json");
    assert_no_version_markers("vars_expand.json", &raw);
    assert!(!cases.is_empty(), "vars_expand.json must not be empty");

    let uuid_re = compile_golden_regex(
        "vars_expand_uuid",
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    );

    for case in &cases {
        let case_id = case["id"].as_str().expect("case id");
        let ctx = &case["context"];
        let strict = case["strict"].as_bool().unwrap_or(false);
        let mut engine = TemplateEngine::new().with_seed(42);
        let res = engine.expand_context_vars(
            ctx,
            simmock_template::VarExpandOptions {
                max_depth: simmock_template::DEFAULT_MAX_VAR_EXPAND_DEPTH,
                strict,
            },
        );

        if let Some(expected_err) = case.get("expected_error").and_then(Value::as_str) {
            let err = res.expect_err(&format!("{case_id}: expected error `{expected_err}`"));
            assert_eq!(err.code, expected_err, "{case_id}: error code mismatch");
            assert_bilingual_non_empty(case_id, &err);
            continue;
        }

        let actual = res.unwrap_or_else(|err| panic!("{case_id}: unexpected error {err}"));
        let expected = &case["expected"];
        if let Some(exact) = expected.get("exact") {
            assert_eq!(&actual, exact, "{case_id}: exact expanded context mismatch");
        }
        if let Some(eq_paths) = expected.get("equal_paths").and_then(Value::as_array) {
            let mut vals: Vec<&Value> = Vec::new();
            for path in eq_paths {
                let mut cur = &actual;
                for seg in path.as_array().expect("path array") {
                    cur = &cur[seg.as_str().expect("segment string")];
                }
                vals.push(cur);
            }
            for pair in vals.windows(2) {
                assert_eq!(pair[0], pair[1], "{case_id}: mirrored paths must be equal");
            }
        }
        if let Some(uuid_path) = expected.get("uuid_path").and_then(Value::as_array) {
            let mut cur = &actual;
            for seg in uuid_path {
                cur = &cur[seg.as_str().expect("segment string")];
            }
            let s = cur.as_str().expect("uuid must be string");
            assert!(uuid_re.is_match(s), "{case_id}: invalid UUID `{s}`");
        }
    }
}

#[test]
fn multi_bank_set_same_var_isolation_golden() {
    let mut engine = TemplateEngine::new().with_locale("zh_CN").with_seed(2026);

    // Same variable key `token` lives independently under distinct bank sets `test` and `uat`.
    let ctx = json!({
        "vars": {
            "test": {
                "token": "TEST_TOK",
                "auth": "Bearer ${vars.test.token}",
                "cross_ref": "${vars.uat.token}",
                "chain": "${vars.uat.mid}"
            },
            "uat": {
                "token": "UAT_TOK",
                "auth": "Bearer ${vars.uat.token}",
                "mid": "uat-${vars.staging.leaf}"
            },
            "staging": {
                "leaf": "STAGE_LEAF"
            }
        }
    });

    assert_eq!(
        engine
            .render_string("${vars.test.token}", &ctx)
            .expect("vars.test.token must resolve"),
        json!("TEST_TOK")
    );
    assert_eq!(
        engine
            .render_string("${vars.uat.token}", &ctx)
            .expect("vars.uat.token must resolve"),
        json!("UAT_TOK")
    );

    let expanded = engine
        .expand_context_vars(
            &ctx,
            simmock_template::VarExpandOptions {
                max_depth: simmock_template::DEFAULT_MAX_VAR_EXPAND_DEPTH,
                strict: true,
            },
        )
        .expect("recursive cross-set expansion must succeed");

    assert_eq!(expanded["vars"]["test"]["token"], json!("TEST_TOK"));
    assert_eq!(expanded["vars"]["uat"]["token"], json!("UAT_TOK"));
    assert_eq!(expanded["vars"]["test"]["auth"], json!("Bearer TEST_TOK"));
    assert_eq!(expanded["vars"]["uat"]["auth"], json!("Bearer UAT_TOK"));
    assert_eq!(expanded["vars"]["test"]["cross_ref"], json!("UAT_TOK"));
    assert_eq!(expanded["vars"]["test"]["chain"], json!("uat-STAGE_LEAF"));

    // Expanded values remain strictly isolated per set namespace during template rendering.
    assert_eq!(
        engine
            .render_string("${vars.test.auth}|${vars.uat.auth}", &expanded)
            .expect("combined isolated render must succeed"),
        json!("Bearer TEST_TOK|Bearer UAT_TOK")
    );

    // Cross-set circular dependency must fail fast with bilingual template.var_cycle_detected.
    let cycle_ctx = json!({
        "vars": {
            "test": {
                "token": "${vars.uat.token}"
            },
            "uat": {
                "token": "${vars.test.token}"
            }
        }
    });
    let cycle_err = engine
        .expand_context_vars(
            &cycle_ctx,
            simmock_template::VarExpandOptions {
                max_depth: simmock_template::DEFAULT_MAX_VAR_EXPAND_DEPTH,
                strict: true,
            },
        )
        .expect_err("cross-set cycle must return error");
    assert_eq!(cycle_err.code, "template.var_cycle_detected");
    assert_bilingual_non_empty("multi_bank_set_cross_cycle", &cycle_err);
    assert!(
        cycle_err.zh.contains("vars.test.token") && cycle_err.zh.contains("vars.uat.token"),
        "zh cycle diagnostic should name both sets: {}",
        cycle_err.zh
    );
    assert!(
        cycle_err.en.contains("vars.test.token") && cycle_err.en.contains("vars.uat.token"),
        "en cycle diagnostic should name both sets: {}",
        cycle_err.en
    );
}

#[test]
fn vars_interface_removed_golden() {
    let mut engine = TemplateEngine::new().with_locale("zh_CN").with_seed(2026);
    let ctx = json!({
        "interface": {
            "token": "TOP_LEVEL_IFACE_TOK"
        },
        "vars": {
            "test": {
                "token": "TEST_TOK"
            }
        }
    });

    for expr in ["${vars.interface.token}", "${vars.interface}"] {
        let err_val = engine
            .render_string(expr, &ctx)
            .expect_err(&format!("{expr} must fail as undefined variable"));
        assert_eq!(
            err_val.code, "template.undefined_variable",
            "render_string({expr}) returned unexpected code: {err_val:?}"
        );
        assert_bilingual_non_empty(expr, &err_val);

        let err_text = engine
            .render_text(expr, &ctx)
            .expect_err(&format!("render_text({expr}) must fail as undefined variable"));
        assert_eq!(
            err_text.code, "template.undefined_variable",
            "render_text({expr}) returned unexpected code: {err_text:?}"
        );
        assert_bilingual_non_empty(expr, &err_text);
    }
}
