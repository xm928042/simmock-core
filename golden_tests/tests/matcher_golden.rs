use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use golden_tests::{assert_no_version_markers, compile_golden_regex, load_fixture_array};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use simmock_faker::{verify_id_card_cn, verify_luhn, verify_uscc};
use simmock_matcher::{
    evaluate_operator, evaluate_rule, evaluate_ws_message, match_graphql, match_grpc, match_route,
    match_sse, match_stub, match_ws_handshake, CompiledRoutes, GraphQlRequest, GraphQlStubRule,
    GrpcRequest, GrpcStubRule, JsonPathResult, MatchDiagnostics, MatchMode, MatchOperator,
    MatchRequest, MatchType, PredicateRule, RouteCandidate, RouteRequest, SchemaDiffKind,
    SchemaDiffOptions, SseEventRule, SseRequest, SseStubRule, StubCandidate, TemplatizeOptions,
    WsFrameMessage, WsHandshakeRequest, WsHandshakeRule, WsMessageRule, WsRulesConfig,
    schema_diff, templatize,
};
use simmock_template::{BilingualError, TemplateEngine};

const ROUTE_PRECEDENCE_KEYS: [&str; 7] = [
    "id",
    "category",
    "description",
    "match_type",
    "candidates",
    "request",
    "expected",
];

const ROUTE_EXPECTED_KEYS: [&str; 3] = ["matched_api_key", "match_type", "path_params"];

const OPERATOR_CASE_KEYS: [&str; 9] = [
    "id",
    "category",
    "description",
    "operator",
    "match_mode",
    "rule",
    "input",
    "expected",
    "expected_error",
];

const STUB_SPECIFICITY_KEYS: [&str; 8] = [
    "id",
    "category",
    "description",
    "match_mode",
    "stub_all",
    "stub_any",
    "request",
    "expected",
];

const STUB_SPEC_KEYS: [&str; 5] = [
    "match_mode",
    "match_headers",
    "match_query",
    "match_path_params",
    "match_body",
];

const DYNAMIC_VARS_KEYS: [&str; 8] = [
    "id",
    "category",
    "description",
    "operator",
    "vars",
    "rule",
    "request",
    "expected",
];

const PROTOCOL_GRAPHQL_KEYS: [&str; 8] = [
    "id",
    "category",
    "description",
    "protocol",
    "match_type",
    "operator",
    "request",
    "expected",
];

const PROTOCOL_SSE_KEYS: [&str; 9] = [
    "id",
    "category",
    "description",
    "protocol",
    "match_type",
    "operator",
    "request",
    "rule_events",
    "expected",
];

const PROTOCOL_WS_HANDSHAKE_KEYS: [&str; 8] = [
    "id",
    "category",
    "description",
    "protocol",
    "match_type",
    "operator",
    "request",
    "expected_status",
];

const PROTOCOL_WS_SESSION_KEYS: [&str; 7] = [
    "id",
    "category",
    "description",
    "protocol",
    "operator",
    "inbound_frame",
    "expected",
];

const PROTOCOL_GRPC_KEYS: [&str; 8] = [
    "id",
    "category",
    "description",
    "protocol",
    "match_type",
    "operator",
    "request",
    "expected",
];

const TEMPLATIZE_KEYS: [&str; 5] = ["id", "category", "description", "input", "expected"];

const SCHEMA_DIFF_KEYS: [&str; 6] = [
    "id",
    "category",
    "description",
    "expected_schema",
    "actual_payload",
    "expected",
];

const UUID_PATTERN: &str = r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const CN_MOBILE_PATTERN: &str =
    r"^1(?:3[0-9]|4[5-9]|5[0-35-9]|6[2567]|7[0-8]|8[0-9]|9[0-35-9])\d{8}$";
const RFC3339_PATTERN: &str =
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$";
const EMAIL_PATTERN: &str =
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$";
const COLOR_HEX_PATTERN: &str = r"^#[0-9a-fA-F]{6}$";

fn assert_allowed_keys(case_id: &str, obj: &Map<String, Value>, allowed: &[&str], label: &str) {
    for key in obj.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{case_id}: unhandled key `{key}` in {label}"
        );
    }
}

fn parse_json<T: DeserializeOwned>(case_id: &str, value: &Value, label: &str) -> T {
    serde_json::from_value(value.clone())
        .unwrap_or_else(|err| panic!("{case_id}: failed to deserialize {label}: {err}"))
}

fn assert_bilingual_non_empty(case_id: &str, err: &BilingualError) {
    assert!(
        !err.zh.trim().is_empty() && !err.en.trim().is_empty(),
        "{case_id}: error `{}` must have non-empty zh/en messages: {err:?}",
        err.code
    );
}

fn parse_stub_from_spec(case_id: &str, name: &str, spec: &Value) -> StubCandidate {
    let obj = spec
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `{name}` must be an object"));
    assert_allowed_keys(case_id, obj, &STUB_SPEC_KEYS, name);

    let match_mode: MatchMode = parse_json(
        case_id,
        obj.get("match_mode")
            .unwrap_or_else(|| panic!("{case_id}: `{name}.match_mode` missing")),
        &format!("{name}.match_mode"),
    );
    let match_headers: Option<BTreeMap<String, Value>> = obj
        .get("match_headers")
        .map(|v| parse_json(case_id, v, &format!("{name}.match_headers")));
    let match_query: Option<BTreeMap<String, Value>> = obj
        .get("match_query")
        .map(|v| parse_json(case_id, v, &format!("{name}.match_query")));
    let match_path_params: Option<BTreeMap<String, Value>> = obj
        .get("match_path_params")
        .map(|v| parse_json(case_id, v, &format!("{name}.match_path_params")));
    let match_body: Option<BTreeMap<String, Value>> = obj
        .get("match_body")
        .map(|v| parse_json(case_id, v, &format!("{name}.match_body")));

    StubCandidate::from_maps(
        name,
        match_mode,
        false,
        0,
        match_headers.as_ref(),
        match_query.as_ref(),
        match_path_params.as_ref(),
        match_body.as_ref(),
    )
}

fn run_route_precedence(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &ROUTE_PRECEDENCE_KEYS, "route_precedence case");
    let top_match_type: MatchType = parse_json(case_id, &obj["match_type"], "match_type");
    let candidates: Vec<RouteCandidate> = parse_json(case_id, &obj["candidates"], "candidates");
    let request: RouteRequest = parse_json(case_id, &obj["request"], "request");
    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(case_id, expected, &ROUTE_EXPECTED_KEYS, "expected");

    let expected_api_key = expected["matched_api_key"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched_api_key` must be string"));
    let expected_match_type: MatchType =
        parse_json(case_id, &expected["match_type"], "expected.match_type");
    assert_eq!(
        top_match_type, expected_match_type,
        "{case_id}: top-level match_type differs from expected.match_type"
    );

    let expected_params: BTreeMap<String, String> = expected
        .get("path_params")
        .map(|v| parse_json(case_id, v, "expected.path_params"))
        .unwrap_or_default();

    let compiled = CompiledRoutes::new(&candidates);
    for (label, res) in [
        ("match_route", match_route(&candidates, &request)),
        ("CompiledRoutes::match_route", compiled.match_route(&request)),
    ] {
        assert!(res.matched, "{case_id} ({label}): expected route match");
        assert_eq!(
            res.api_key.as_deref(),
            Some(expected_api_key),
            "{case_id} ({label}): winning api_key mismatch"
        );
        assert_eq!(
            res.match_type,
            Some(expected_match_type),
            "{case_id} ({label}): winning match_type mismatch"
        );
        assert_eq!(
            res.path_params, expected_params,
            "{case_id} ({label}): path_params mismatch"
        );
        assert!(res.diagnostics.matched);
        assert_eq!(
            res.diagnostics.matched_api_key.as_deref(),
            Some(expected_api_key)
        );
        assert_eq!(res.diagnostics.match_type, Some(expected_match_type));
        assert!(res.diagnostics.errors.is_empty());
    }
}

fn run_operators(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &OPERATOR_CASE_KEYS, "operators case");
    let top_operator: MatchOperator = parse_json(case_id, &obj["operator"], "operator");
    let rule: PredicateRule = parse_json(case_id, &obj["rule"], "rule");
    assert_eq!(
        rule.operator, top_operator,
        "{case_id}: top-level operator differs from rule.operator"
    );

    let input = &obj["input"];
    let mut req = MatchRequest::default();
    if rule.target.starts_with("header:") {
        let headers_val = input
            .get("headers")
            .unwrap_or_else(|| panic!("{case_id}: header operator case requires `input.headers`"));
        req.headers = parse_json(case_id, headers_val, "input.headers");
    } else {
        req.body = Some(input.clone());
    }

    let res = evaluate_rule(&req, &rule);

    let has_expected = obj.contains_key("expected");
    let has_expected_error = obj.contains_key("expected_error");
    assert!(
        has_expected ^ has_expected_error,
        "{case_id}: operators case must specify exactly one of `expected` or `expected_error`"
    );

    if let Some(expected_val) = obj.get("expected") {
        let expected_obj = expected_val
            .as_object()
            .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
        assert_allowed_keys(case_id, expected_obj, &["matched"], "expected");
        let expected_matched = expected_obj["matched"]
            .as_bool()
            .unwrap_or_else(|| panic!("{case_id}: `expected.matched` must be boolean"));
        assert_eq!(
            res.matched, expected_matched,
            "{case_id}: operator evaluation mismatch: {res:?}"
        );
        assert!(
            res.diagnostics.errors.is_empty(),
            "{case_id}: unexpected diagnostic errors: {:?}",
            res.diagnostics.errors
        );

        if let Some(mode_val) = obj.get("match_mode") {
            let mode: MatchMode = parse_json(case_id, mode_val, "match_mode");
            let stub = StubCandidate {
                example_id: None,
                name: case_id.to_owned(),
                match_mode: mode,
                is_default: false,
                sort_order: 0,
                had_disabled_predicates: false,
                predicates: vec![rule],
            };
            let stub_res = match_stub(&[stub], &req);
            assert_eq!(stub_res.matched, expected_matched);
        }
    } else if let Some(expected_err_val) = obj.get("expected_error") {
        let expected_code = expected_err_val
            .as_str()
            .unwrap_or_else(|| panic!("{case_id}: `expected_error` must be string"));
        assert!(
            !res.matched,
            "{case_id}: error case must not report matched = true"
        );
        assert_eq!(
            res.diagnostics.errors.len(),
            1,
            "{case_id}: expected exactly 1 diagnostic error, got {:?}",
            res.diagnostics.errors
        );
        let err = &res.diagnostics.errors[0];
        assert_eq!(err.code, expected_code, "{case_id}: error code mismatch");
        assert_bilingual_non_empty(case_id, err);
    }
}

fn run_stub_specificity(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &STUB_SPECIFICITY_KEYS, "stub_specificity case");
    let top_mode: MatchMode = parse_json(case_id, &obj["match_mode"], "match_mode");
    let stub_all = parse_stub_from_spec(case_id, "stub_all", &obj["stub_all"]);
    let stub_any = parse_stub_from_spec(case_id, "stub_any", &obj["stub_any"]);
    assert_eq!(stub_all.match_mode, MatchMode::All);
    assert_eq!(stub_any.match_mode, top_mode);

    let request: MatchRequest = parse_json(case_id, &obj["request"], "request");
    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(
        case_id,
        expected,
        &["matched_stub", "specificity_winner"],
        "expected",
    );
    let expected_stub = expected["matched_stub"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched_stub` must be string"));
    let expected_winner = expected["specificity_winner"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: `expected.specificity_winner` must be string"));
    assert_eq!(expected_stub, expected_winner);

    for ordered in [
        vec![stub_any.clone(), stub_all.clone()],
        vec![stub_all.clone(), stub_any.clone()],
    ] {
        let res = match_stub(&ordered, &request);
        assert!(res.matched, "{case_id}: expected stub match");
        assert_eq!(res.stub_name.as_deref(), Some(expected_winner));
        assert_eq!(
            res.diagnostics.matched_example_name.as_deref(),
            Some(expected_winner)
        );
        assert!(res.diagnostics.score > 1_000);
    }

    // Verify `stub_any` alone matches when `stub_all` fails on query mismatch.
    let mut fallback_req = request;
    fallback_req.query.insert("dry".to_owned(), "other".to_owned());
    let any_res = match_stub(&[stub_all, stub_any], &fallback_req);
    assert!(any_res.matched, "{case_id}: stub_any should match alone");
    assert_eq!(any_res.stub_name.as_deref(), Some("stub_any"));
    assert!(any_res.diagnostics.score < 1_000);
}

fn run_dynamic_vars(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &DYNAMIC_VARS_KEYS, "dynamic_vars case");
    let top_op: MatchOperator = parse_json(case_id, &obj["operator"], "operator");
    let rule: PredicateRule = parse_json(case_id, &obj["rule"], "rule");
    assert_eq!(rule.operator, top_op);

    let mut request: MatchRequest = parse_json(case_id, &obj["request"], "request");
    request.vars = parse_json(case_id, &obj["vars"], "vars");

    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(case_id, expected, &["matched"], "expected");
    let expected_matched = expected["matched"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched` must be boolean"));

    let res = evaluate_rule(&request, &rule);
    assert_eq!(res.matched, expected_matched, "{case_id}: {res:?}");
    assert!(res.diagnostics.errors.is_empty());

    // Negative check: mismatched header fails dynamic equality.
    let mut mismatch_req = request;
    mismatch_req
        .headers
        .insert("X-Tenant-Id".to_owned(), "tenant-beta".to_owned());
    assert!(!evaluate_rule(&mismatch_req, &rule).matched);
}

fn run_protocol_graphql(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &PROTOCOL_GRAPHQL_KEYS, "protocol_graphql case");
    assert_eq!(obj["protocol"].as_str(), Some("graphql"));
    let _match_type: MatchType = parse_json(case_id, &obj["match_type"], "match_type");
    let op: MatchOperator = parse_json(case_id, &obj["operator"], "operator");
    let request: GraphQlRequest = parse_json(case_id, &obj["request"], "request");

    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(case_id, expected, &["matched", "operationName"], "expected");
    let expected_matched = expected["matched"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched` must be boolean"));
    let expected_op_name = expected["operationName"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: `expected.operationName` must be string"));

    let rule = GraphQlStubRule {
        path: request.path.clone(),
        method: Some(request.method.clone()),
        operation_name: Some(expected_op_name.to_owned()),
        operation_operator: op,
        variable_predicates: vec![PredicateRule {
            target: "jsonpath:$.id".to_owned(),
            operator: op,
            expected: Some(json!("ord_900")),
            case_insensitive: false,
        }],
        ..GraphQlStubRule::default()
    };

    let res = match_graphql(&request, &rule);
    assert_eq!(res.matched, expected_matched, "{case_id}: {res:?}");
    assert_eq!(res.operation_name.as_deref(), Some(expected_op_name));
    assert!(res.diagnostics.errors.is_empty());
}

fn run_protocol_sse(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &PROTOCOL_SSE_KEYS, "protocol_sse case");
    assert_eq!(obj["protocol"].as_str(), Some("sse"));
    let _match_type: MatchType = parse_json(case_id, &obj["match_type"], "match_type");
    let op: MatchOperator = parse_json(case_id, &obj["operator"], "operator");
    let request: SseRequest = parse_json(case_id, &obj["request"], "request");

    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(case_id, expected, &["matched", "events"], "expected");
    let expected_matched = expected["matched"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched` must be boolean"));
    let expected_events: Vec<SseEventRule> =
        parse_json(case_id, &expected["events"], "expected.events");
    let rule_events: Vec<SseEventRule> = match obj.get("rule_events") {
        Some(raw) => parse_json(case_id, raw, "rule_events"),
        None => expected_events.clone(),
    };

    let rule = SseStubRule {
        path: request.path.clone(),
        method: Some(request.method.clone()),
        accept_operator: op,
        expected_accept: "text/event-stream".to_owned(),
        events: rule_events,
        ..SseStubRule::default()
    };

    let res = match_sse(&request, &rule);
    assert_eq!(res.matched, expected_matched, "{case_id}: {res:?}");
    assert_eq!(res.events, expected_events);
    assert!(res.diagnostics.errors.is_empty());
}

fn run_protocol_websocket(case_id: &str, obj: &Map<String, Value>) {
    assert_eq!(obj["protocol"].as_str(), Some("websocket"));
    let op: MatchOperator = parse_json(case_id, &obj["operator"], "operator");

    if obj.contains_key("expected_status") {
        assert_allowed_keys(
            case_id,
            obj,
            &PROTOCOL_WS_HANDSHAKE_KEYS,
            "protocol_websocket handshake case",
        );
        let _match_type: MatchType = parse_json(case_id, &obj["match_type"], "match_type");
        let expected_status = obj["expected_status"]
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `expected_status` must be u64"))
            as u16;
        let request: WsHandshakeRequest = parse_json(case_id, &obj["request"], "request");
        let subprotocol = request
            .headers
            .get("Sec-WebSocket-Protocol")
            .cloned()
            .unwrap_or_else(|| panic!("{case_id}: missing Sec-WebSocket-Protocol"));

        let rule = WsHandshakeRule {
            path: request.path.clone(),
            expected_subprotocol: Some(subprotocol.clone()),
            subprotocol_operator: op,
            ..WsHandshakeRule::default()
        };

        let res = match_ws_handshake(&request, &rule);
        assert!(res.matched, "{case_id}: {res:?}");
        assert_eq!(res.status_code, expected_status);
        assert_eq!(res.selected_subprotocol.as_deref(), Some(subprotocol.as_str()));
        assert!(res.diagnostics.errors.is_empty());
    } else if obj.contains_key("inbound_frame") {
        assert_allowed_keys(
            case_id,
            obj,
            &PROTOCOL_WS_SESSION_KEYS,
            "protocol_websocket session case",
        );
        let inbound: WsFrameMessage = parse_json(case_id, &obj["inbound_frame"], "inbound_frame");
        let expected = obj["expected"]
            .as_object()
            .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
        assert_allowed_keys(
            case_id,
            expected,
            &["on_connect_count", "replies"],
            "expected",
        );
        let on_connect_count = expected["on_connect_count"]
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `expected.on_connect_count` must be u64"))
            as usize;
        let expected_replies: Vec<WsFrameMessage> =
            parse_json(case_id, &expected["replies"], "expected.replies");

        let on_connect: Vec<WsFrameMessage> = (0..on_connect_count)
            .map(|idx| WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: format!(r#"{{"op":"welcome","seq":{idx}}}"#),
            })
            .collect();

        let config = WsRulesConfig {
            on_connect,
            on_message: vec![WsMessageRule {
                match_operator: op,
                match_value: "ping".to_owned(),
                replies: expected_replies.clone(),
            }],
        };

        let res = evaluate_ws_message(&config, Some(&inbound));
        assert!(res.matched, "{case_id}: {res:?}");
        assert_eq!(res.on_connect_frames.len(), on_connect_count);
        assert_eq!(res.replies, expected_replies);
        assert!(res.diagnostics.errors.is_empty());
    } else {
        panic!("{case_id}: unknown protocol_websocket fixture shape");
    }
}

fn run_protocol_grpc(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &PROTOCOL_GRPC_KEYS, "protocol_grpc case");
    assert_eq!(obj["protocol"].as_str(), Some("grpc"));
    let _match_type: MatchType = parse_json(case_id, &obj["match_type"], "match_type");
    let op: MatchOperator = parse_json(case_id, &obj["operator"], "operator");
    let request: GrpcRequest = parse_json(case_id, &obj["request"], "request");

    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(
        case_id,
        expected,
        &["matched", "grpc_status", "call_type"],
        "expected",
    );
    let expected_matched = expected["matched"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case_id}: `expected.matched` must be boolean"));

    let mut rule = GrpcStubRule {
        path: request.path.clone(),
        ..GrpcStubRule::default()
    };

    if let Some(grpc_status) = expected.get("grpc_status").and_then(Value::as_str) {
        rule.grpc_status = grpc_status.to_owned();
        let meta_key = request
            .metadata
            .keys()
            .next()
            .unwrap_or_else(|| panic!("{case_id}: expected request.metadata entry"));
        rule.metadata_predicates.push(PredicateRule {
            target: format!("metadata:{meta_key}"),
            operator: op,
            expected: None,
            case_insensitive: false,
        });
    }

    if let Some(call_type) = expected.get("call_type").and_then(Value::as_str) {
        rule.call_type = call_type.to_owned();
        let body_obj = request
            .body_json
            .as_ref()
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{case_id}: expected object request.body_json"));
        let (field, val) = body_obj
            .iter()
            .next()
            .unwrap_or_else(|| panic!("{case_id}: expected body_json field"));
        rule.body_predicates.push(PredicateRule {
            target: format!("jsonpath:$.{field}"),
            operator: op,
            expected: Some(val.clone()),
            case_insensitive: false,
        });
    }

    let res = match_grpc(&request, &rule);
    assert_eq!(res.matched, expected_matched, "{case_id}: {res:?}");
    if let Some(grpc_status) = expected.get("grpc_status").and_then(Value::as_str) {
        assert_eq!(res.grpc_status, grpc_status);
    }
    if let Some(call_type) = expected.get("call_type").and_then(Value::as_str) {
        assert_eq!(res.call_type, call_type);
    }
    assert!(res.diagnostics.errors.is_empty());
}

fn run_templatize(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &TEMPLATIZE_KEYS, "templatize case");
    let input = &obj["input"];
    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));

    let templatized = templatize(input, &TemplatizeOptions::default());

    if expected.contains_key("has_repeat_directive") || expected.contains_key("repeat_count") {
        assert_allowed_keys(
            case_id,
            expected,
            &["has_repeat_directive", "repeat_count"],
            "expected",
        );
        let has_repeat = expected["has_repeat_directive"]
            .as_bool()
            .unwrap_or_else(|| panic!("{case_id}: `has_repeat_directive` must be bool"));
        let repeat_count = expected["repeat_count"]
            .as_u64()
            .unwrap_or_else(|| panic!("{case_id}: `repeat_count` must be u64"))
            as usize;
        assert!(has_repeat);
        let items_ast = templatized["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{case_id}: expected array `items` in templatized output"));
        assert_eq!(items_ast.len(), 2);
        assert_eq!(items_ast[0], json!(format!("${{repeat({repeat_count})}}")));

        let rendered = TemplateEngine::new()
            .render_json(&templatized, &json!({}))
            .unwrap_or_else(|err| panic!("{case_id}: TemplateEngine::render_json failed: {err}"));
        let rendered_items = rendered["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{case_id}: rendered `items` must be an array"));
        assert_eq!(rendered_items.len(), repeat_count);
    } else {
        assert_allowed_keys(case_id, expected, &["request_id", "phone"], "expected");
        assert_eq!(
            templatized,
            Value::Object(expected.clone()),
            "{case_id}: templatized scalar directives mismatch"
        );

        let rendered = TemplateEngine::new()
            .render_json(&templatized, &json!({}))
            .unwrap_or_else(|err| panic!("{case_id}: TemplateEngine::render_json failed: {err}"));
        let req_id = rendered["request_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{case_id}: rendered `request_id` must be string"));
        let phone = rendered["phone"]
            .as_str()
            .unwrap_or_else(|| panic!("{case_id}: rendered `phone` must be string"));

        assert!(
            compile_golden_regex(case_id, UUID_PATTERN).is_match(req_id),
            "{case_id}: rendered request_id `{req_id}` is not a valid UUID"
        );
        assert!(
            compile_golden_regex(case_id, CN_MOBILE_PATTERN).is_match(phone),
            "{case_id}: rendered phone `{phone}` is not a valid 11-digit CN mobile"
        );
    }
}

fn run_schema_diff(case_id: &str, obj: &Map<String, Value>) {
    assert_allowed_keys(case_id, obj, &SCHEMA_DIFF_KEYS, "schema_diff case");
    let expected_schema = &obj["expected_schema"];
    let actual_payload = &obj["actual_payload"];
    let expected = obj["expected"]
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be an object"));
    assert_allowed_keys(case_id, expected, &["diff_count", "kinds"], "expected");

    let expected_count = expected["diff_count"]
        .as_u64()
        .unwrap_or_else(|| panic!("{case_id}: `expected.diff_count` must be u64"))
        as usize;

    let report = schema_diff(expected_schema, actual_payload, &SchemaDiffOptions::default());
    assert_eq!(report.diff_count, expected_count, "{case_id}: {report:?}");
    assert_eq!(report.clean, expected_count == 0);
    assert_eq!(report.diffs.len(), expected_count);

    for diff in &report.diffs {
        assert!(!diff.message_zh.trim().is_empty());
        assert!(!diff.message_en.trim().is_empty());
    }

    if let Some(kinds_val) = expected.get("kinds") {
        let expected_kinds: Vec<SchemaDiffKind> =
            parse_json(case_id, kinds_val, "expected.kinds");
        let actual_kinds: Vec<SchemaDiffKind> = report.diffs.iter().map(|d| d.kind).collect();
        assert_eq!(actual_kinds, expected_kinds, "{case_id}: diff kinds mismatch");
    }
}

#[test]
fn matcher_protocols_golden_suite_executes_every_case() {
    let (raw, cases) = load_fixture_array("matcher_protocols.json");
    assert_no_version_markers("matcher_protocols.json", &raw);
    assert_eq!(
        cases.len(),
        27,
        "expected 27 golden cases in matcher_protocols.json"
    );

    let mut executed = 0usize;
    for case in &cases {
        let obj = case
            .as_object()
            .expect("matcher_protocols case must be a JSON object");
        let case_id = obj
            .get("id")
            .and_then(Value::as_str)
            .expect("case must have string `id`");
        let category = obj
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{case_id}: missing string `category`"));

        match category {
            "route_precedence" => run_route_precedence(case_id, obj),
            "operators" => run_operators(case_id, obj),
            "stub_specificity" => run_stub_specificity(case_id, obj),
            "dynamic_vars" => run_dynamic_vars(case_id, obj),
            "protocol_graphql" => run_protocol_graphql(case_id, obj),
            "protocol_sse" => run_protocol_sse(case_id, obj),
            "protocol_websocket" => run_protocol_websocket(case_id, obj),
            "protocol_grpc" => run_protocol_grpc(case_id, obj),
            "templatize" => run_templatize(case_id, obj),
            "schema_diff" => run_schema_diff(case_id, obj),
            other => panic!("{case_id}: unrecognized golden category `{other}`"),
        }

        executed += 1;
    }

    assert_eq!(executed, 27, "0 golden cases may be skipped");
}

#[test]
fn templatize_all_nine_scalar_patterns_render_end_to_end() {
    let mut sampler = TemplateEngine::new().with_seed(2026);
    let sample = json!({
        "uuid": "550e8400-e29b-41d4-a716-446655440000",
        "id_card_cn": sampler
            .render_text("${faker.id_card_cn()}", &json!({}))
            .expect("sample id_card_cn"),
        "uscc": sampler
            .render_text("${faker.uscc()}", &json!({}))
            .expect("sample uscc"),
        "bank_card_cn": sampler
            .render_text("${faker.bank_card_cn(16)}", &json!({}))
            .expect("sample bank_card_cn"),
        "mobile": "13800138000",
        "now_iso": "2026-12-04T12:34:56.789Z",
        "email": "alice.bob+1@example.co.uk",
        "ipv4": "192.168.1.42",
        "color_hex": "#3a7bd5"
    });

    let templatized = templatize(&sample, &TemplatizeOptions::default());
    assert_eq!(templatized["uuid"], "${uuid()}");
    assert_eq!(templatized["id_card_cn"], "${faker.id_card_cn()}");
    assert_eq!(templatized["uscc"], "${faker.uscc()}");
    assert_eq!(templatized["bank_card_cn"], "${faker.bank_card_cn()}");
    assert_eq!(templatized["mobile"], "${faker.mobile()}");
    assert_eq!(templatized["now_iso"], "${now_iso()}");
    assert_eq!(templatized["email"], "${faker.email()}");
    assert_eq!(templatized["ipv4"], "${faker.ipv4()}");
    assert_eq!(templatized["color_hex"], "${faker.color_hex()}");

    let rendered = TemplateEngine::new()
        .with_locale("zh_CN")
        .with_seed(2026)
        .render_json(&templatized, &json!({}))
        .expect("all 9 templatized scalar patterns must render cleanly");

    let uuid_val = rendered["uuid"].as_str().expect("uuid string");
    assert!(compile_golden_regex("scalar-uuid", UUID_PATTERN).is_match(uuid_val));

    let id_card_val = rendered["id_card_cn"].as_str().expect("id_card_cn string");
    assert!(
        verify_id_card_cn(id_card_val),
        "rendered id_card_cn `{id_card_val}` failed GB 11643-1999 checksum"
    );

    let uscc_val = rendered["uscc"].as_str().expect("uscc string");
    assert!(
        verify_uscc(uscc_val),
        "rendered uscc `{uscc_val}` failed GB 32100-2015 checksum"
    );

    let bank_card_val = rendered["bank_card_cn"]
        .as_str()
        .expect("bank_card_cn string");
    assert!(
        (16..=19).contains(&bank_card_val.len())
            && bank_card_val.starts_with("62")
            && verify_luhn(bank_card_val),
        "rendered bank_card_cn `{bank_card_val}` failed UnionPay Luhn check"
    );

    let mobile_val = rendered["mobile"].as_str().expect("mobile string");
    assert!(compile_golden_regex("scalar-mobile", CN_MOBILE_PATTERN).is_match(mobile_val));

    let now_iso_val = rendered["now_iso"].as_str().expect("now_iso string");
    assert!(compile_golden_regex("scalar-now-iso", RFC3339_PATTERN).is_match(now_iso_val));

    let email_val = rendered["email"].as_str().expect("email string");
    assert!(compile_golden_regex("scalar-email", EMAIL_PATTERN).is_match(email_val));

    let ipv4_val = rendered["ipv4"].as_str().expect("ipv4 string");
    assert!(
        ipv4_val.parse::<Ipv4Addr>().is_ok(),
        "rendered ipv4 `{ipv4_val}` is invalid"
    );

    let color_val = rendered["color_hex"].as_str().expect("color_hex string");
    assert!(compile_golden_regex("scalar-color-hex", COLOR_HEX_PATTERN).is_match(color_val));
}

#[test]
fn redos_timing_guard_across_compiled_routes_and_operator() {
    let adversarial = format!("{}!", "a".repeat(10_000));
    let compiled = CompiledRoutes::new(&[RouteCandidate {
        api_key: "GET:(a+)+$".to_owned(),
        match_type: MatchType::Regex,
        priority: 0,
        sort_order: 0,
        method: None,
        pattern: None,
    }]);
    let route_req = RouteRequest {
        method: "GET".to_owned(),
        path: adversarial.clone(),
    };

    let route_start = Instant::now();
    let route_res = compiled.match_route(&route_req);
    let route_elapsed = route_start.elapsed();
    assert!(!route_res.matched);
    assert!(route_res.diagnostics.errors.is_empty());
    assert!(
        route_elapsed < Duration::from_millis(100),
        "CompiledRoutes::match_route ReDoS check took {route_elapsed:?}"
    );

    let mut op_diag = MatchDiagnostics::default();
    let actual = JsonPathResult::Present(Cow::Owned(Value::String(adversarial)));
    let pattern = json!("(a+)+$");

    let op_start = Instant::now();
    let op_matched = evaluate_operator(
        &actual,
        MatchOperator::Matches,
        Some(&pattern),
        &mut op_diag,
    );
    let op_elapsed = op_start.elapsed();
    assert!(!op_matched);
    assert!(op_diag.errors.is_empty());
    assert!(
        op_elapsed < Duration::from_millis(100),
        "evaluate_operator(Matches) ReDoS check took {op_elapsed:?}"
    );
}

#[test]
fn multiformat_body_matching_diagnostics_and_route_miss_contract() {
    use simmock_matcher::{
        match_stub_detailed, FailedConditionKind, MATCH_DIAG_MAX_CONDITIONS,
        MATCH_DIAG_MAX_EXAMPLES,
    };
    use simmock_template::parse_request_body;

    // 1. x-www-form-urlencoded + loose scalar + caseInsensitive
    let form_headers = BTreeMap::from([(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
    )]);
    let parsed_form = parse_request_body(
        &form_headers,
        "requisitionNo=RK202405000&qty=3&name=%E5%BC%A0%E4%B8%89".as_bytes(),
    );
    let form_req = MatchRequest {
        method: "POST".to_owned(),
        path: "/wms/physical-id/query".to_owned(),
        headers: form_headers,
        ..MatchRequest::default()
    }
    .with_parsed_body(&parsed_form);
    let form_stub = StubCandidate::from_maps(
        "form-stub",
        MatchMode::All,
        false,
        0,
        None,
        None,
        None,
        Some(&BTreeMap::from([
            (
                "requisitionNo".to_owned(),
                json!({"operator": "equalTo", "value": "rk202405000", "caseInsensitive": true}),
            ),
            ("qty".to_owned(), json!(3)),
            ("name".to_owned(), json!("张三")),
        ])),
    );
    assert!(match_stub(&[form_stub], &form_req).matched);

    // 2. multipart/form-data (text + file metadata only, no binary body leak)
    let mp_headers = BTreeMap::from([(
        "Content-Type".to_owned(),
        "multipart/form-data; boundary=\"b-golden\"".to_owned(),
    )]);
    let mp_payload = concat!(
        "--b-golden\r\n",
        "Content-Disposition: form-data; name=\"orderNo\"\r\n\r\n",
        "PO-9981\r\n",
        "--b-golden\r\n",
        "Content-Disposition: form-data; name=\"doc\"; filename=\"invoice.pdf\"\r\n",
        "Content-Type: application/pdf\r\n\r\n",
        "RAW_BINARY_SECRET_PAYLOAD\r\n",
        "--b-golden--\r\n"
    );
    let parsed_mp = parse_request_body(&mp_headers, mp_payload.as_bytes());
    assert!(
        !serde_json::to_string(&parsed_mp.structured)
            .expect("json")
            .contains("RAW_BINARY_SECRET_PAYLOAD"),
        "multipart structured JSON must not embed binary file payload"
    );
    let mp_req = MatchRequest::default().with_parsed_body(&parsed_mp);
    let mp_stub = StubCandidate::from_maps(
        "mp-stub",
        MatchMode::All,
        false,
        0,
        None,
        None,
        None,
        Some(&BTreeMap::from([
            ("orderNo".to_owned(), json!("PO-9981")),
            ("doc.filename".to_owned(), json!("invoice.pdf")),
            ("doc.content_type".to_owned(), json!("application/pdf")),
        ])),
    );
    assert!(match_stub(&[mp_stub], &mp_req).matched);

    // 3. XML (@attr, #text, repeated tag array)
    let xml_headers = BTreeMap::from([("Content-Type".to_owned(), "application/xml".to_owned())]);
    let parsed_xml = parse_request_body(
        &xml_headers,
        br#"<order id="77"><item sku="A1">pen</item><item sku="B2">book</item></order>"#,
    );
    let xml_req = MatchRequest::default().with_parsed_body(&parsed_xml);
    let xml_stub = StubCandidate::from_maps(
        "xml-stub",
        MatchMode::All,
        false,
        0,
        None,
        None,
        None,
        Some(&BTreeMap::from([
            ("order.@id".to_owned(), json!(77)),
            ("order.item[0].@sku".to_owned(), json!("A1")),
            ("order.item[1].#text".to_owned(), json!("book")),
        ])),
    );
    assert!(match_stub(&[xml_stub], &xml_req).matched);

    // 4. Plain text $raw + JSON dot/index shorthand
    let text_req = MatchRequest::default().with_parsed_body(&parse_request_body(
        &BTreeMap::from([("Content-Type".to_owned(), "text/plain".to_owned())]),
        b"2026-12-22 WARN threshold exceeded",
    ));
    let raw_stub = StubCandidate::from_maps(
        "raw-stub",
        MatchMode::All,
        false,
        0,
        None,
        None,
        None,
        Some(&BTreeMap::from([(
            "$raw".to_owned(),
            json!({"operator": "contains", "value": "warn", "caseInsensitive": true}),
        )])),
    );
    assert!(match_stub(&[raw_stub], &text_req).matched);

    let json_req = MatchRequest {
        body: Some(json!({"user": {"name": "Alice"}, "items": [{"sku": "X1"}]})),
        ..MatchRequest::default()
    };
    let dot_stub = StubCandidate::from_maps(
        "dot-stub",
        MatchMode::All,
        false,
        0,
        None,
        None,
        None,
        Some(&BTreeMap::from([
            ("user.name".to_owned(), json!("Alice")),
            ("items[0].sku".to_owned(), json!("X1")),
        ])),
    );
    assert!(match_stub(&[dot_stub], &json_req).matched);

    // 5. enabled: false all-disabled non-default stub -> no_enabled_conditions; zero value leak + caps
    let mut candidates = Vec::new();
    candidates.push(
        StubCandidate::from_maps(
            "disabled-only",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "secret".to_owned(),
                json!({"operator": "equalTo", "value": "DO_NOT_LEAK_1", "enabled": false}),
            )])),
        )
        .with_example_id("00000000-0000-0000-0000-000000000001"),
    );
    for i in 0..(MATCH_DIAG_MAX_EXAMPLES + 2) {
        let mut body_rules = BTreeMap::new();
        for j in 0..(MATCH_DIAG_MAX_CONDITIONS + 2) {
            body_rules.insert(
                format!("field_{j}"),
                json!({"operator": "equalTo", "value": format!("SECRET_EXP_{i}_{j}")}),
            );
        }
        candidates.push(
            StubCandidate::from_maps(
                format!("cand-{i}"),
                MatchMode::All,
                false,
                (i + 1) as i32,
                None,
                None,
                None,
                Some(&body_rules),
            )
            .with_example_id(format!("00000000-0000-0000-0000-{i:012}")),
        );
    }
    let detailed = match_stub_detailed(&candidates, &form_req);
    assert!(!detailed.matched);
    assert!(detailed.truncated);
    assert_eq!(detailed.failed_examples.len(), MATCH_DIAG_MAX_EXAMPLES);
    assert_eq!(detailed.failed_examples[0].reason, "no_enabled_conditions");
    assert_eq!(
        detailed.failed_examples[1].failed.len(),
        MATCH_DIAG_MAX_CONDITIONS
    );
    assert!(detailed.failed_examples[1].failed_truncated);
    assert_eq!(
        detailed.failed_examples[1].failed[0].kind,
        FailedConditionKind::Missing
    );
    let dumped = serde_json::to_string(&detailed).expect("serialize");
    assert!(!dumped.contains("DO_NOT_LEAK_1"));
    assert!(!dumped.contains("SECRET_EXP_"));
    assert!(!dumped.contains("RK202405000"));

    // 6. CompiledRoutes::diagnose_miss distinguishes method mismatch, broken regex, and path miss
    let routes = CompiledRoutes::new(&[
        RouteCandidate {
            api_key: "POST:/wms/physical-id/query".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            sort_order: 0,
            method: Some("POST".to_owned()),
            pattern: Some("/wms/physical-id/query".to_owned()),
        },
        RouteCandidate {
            api_key: "GET:/wms/physical-id/query".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            sort_order: 1,
            method: Some("GET".to_owned()),
            pattern: Some("/wms/physical-id/query".to_owned()),
        },
    ]);
    let method_miss = routes.diagnose_miss(&RouteRequest {
        method: "DELETE".to_owned(),
        path: "/wms/physical-id/query".to_owned(),
    });
    assert_eq!(method_miss.reason, "method_not_matched");
    assert_eq!(method_miss.allowed_methods, vec!["GET", "POST"]);

    let path_miss = routes.diagnose_miss(&RouteRequest {
        method: "POST".to_owned(),
        path: "/nonexistent".to_owned(),
    });
    assert_eq!(path_miss.reason, "path_not_matched");
    assert!(path_miss.allowed_methods.is_empty());

    let broken_routes = CompiledRoutes::new(&[RouteCandidate {
        api_key: "POST:^/bad/[0-9".to_owned(),
        match_type: MatchType::Regex,
        priority: 0,
        sort_order: 0,
        method: Some("POST".to_owned()),
        pattern: Some("^/bad/[0-9".to_owned()),
    }]);
    let broken_miss = broken_routes.diagnose_miss(&RouteRequest {
        method: "POST".to_owned(),
        path: "/bad/1".to_owned(),
    });
    assert_eq!(broken_miss.reason, "path_match_failed");
}
