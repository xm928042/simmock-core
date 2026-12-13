//! Cross-host golden fixture corpus and integrity guards for SimMock.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;
use regex::Regex;
use simmock_faker::{by_short, resolve_locale, FakerLocale, EMBEDDED_LOCALES};
use simmock_matcher::{MatchMode, MatchOperator, MatchType};
use simmock_protocol::{
    project_canonical_sha256, validate_project_secrets, EnvironmentScope, SimMockProjectEnvelope,
    PROJECT_FORMAT,
};
use simmock_template::{
    BilingualError, DEFAULT_MAX_DEPTH, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_REPEAT_ITEMS,
    DEFAULT_TIMEOUT_MS,
};

/// Canonical fixture filenames and their minimum required case counts.
pub const FIXTURE_SPECS: [(&str, usize); 6] = [
    ("template_directives.json", 25),
    ("builtin_functions.json", 30),
    ("faker_cn_and_locales.json", 20),
    ("matcher_protocols.json", 20),
    ("protocol_contracts.json", 10),
    ("outbound_policy.json", 10),
];

const EXPECTED_KEYS: [&str; 5] = [
    "expected",
    "expected_text",
    "expected_error",
    "expected_status",
    "expected_valid",
];

/// Summary metadata parsed from each golden fixture case.
#[derive(Debug, Deserialize)]
pub struct GoldenCaseHeader {
    /// Globally unique fixture identifier.
    pub id: String,
    /// Short human-readable case description.
    pub description: String,
}

/// Returns the `golden_tests/fixtures` directory path.
#[must_use]
pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Loads a golden fixture JSON array and returns its raw text plus parsed items.
pub fn load_fixture_array(filename: &str) -> (String, Vec<Value>) {
    let path = fixtures_dir().join(filename);
    let raw = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "Missing or unreadable golden fixture {}: {err}",
            path.display()
        );
    });
    let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!("Invalid JSON in golden fixture {}: {err}", path.display());
    });
    let array = parsed
        .as_array()
        .unwrap_or_else(|| panic!("Golden fixture {filename} root must be a JSON array"))
        .clone();
    (raw, array)
}

/// Compiles a golden fixture regex pattern, panicking with the case id on invalid syntax.
#[must_use]
pub fn compile_golden_regex(case_id: &str, pattern: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|err| panic!("{case_id}: invalid golden regex `{pattern}`: {err}"))
}

/// Asserts that a raw fixture file contains zero version suffix markers (`v1`/`v2`/`v3`/`schema_version`/`schema_v`).
pub fn assert_no_version_markers(filename: &str, raw: &str) {
    if let Some(forbidden) = simmock_protocol::codegen::contains_forbidden_version_token(raw) {
        panic!("Forbidden version marker `{forbidden}` found in {filename}");
    }
}

/// Verifies minimum counts, global ID uniqueness, explicit expectations, and zero version markers.
/// Returns the per-file case counts in [`FIXTURE_SPECS`] order.
pub fn verify_corpus_integrity() -> Vec<(&'static str, usize)> {
    let mut seen_ids = HashSet::new();
    let mut total_count = 0usize;
    let mut counts = Vec::with_capacity(FIXTURE_SPECS.len());

    for (filename, min_count) in FIXTURE_SPECS {
        let (raw, cases) = load_fixture_array(filename);
        assert_no_version_markers(filename, &raw);
        assert!(
            cases.len() >= min_count,
            "Fixture {filename} has {} cases, expected >= {min_count}",
            cases.len()
        );
        total_count += cases.len();
        counts.push((filename, cases.len()));

        for (idx, case) in cases.iter().enumerate() {
            let header: GoldenCaseHeader = serde_json::from_value(case.clone())
                .unwrap_or_else(|err| panic!("{filename}[{idx}] missing header fields: {err}"));
            let case_id = header.id.trim();
            assert!(
                !case_id.is_empty(),
                "{filename}[{idx}] has blank `id` field"
            );
            assert!(
                !header.description.trim().is_empty(),
                "{filename} case `{case_id}` has blank `description`"
            );
            assert!(
                seen_ids.insert(case_id.to_string()),
                "Duplicate golden fixture id `{case_id}` detected in {filename}"
            );

            let obj = case
                .as_object()
                .unwrap_or_else(|| panic!("{filename} case `{case_id}` must be a JSON object"));
            let has_expectation = EXPECTED_KEYS
                .iter()
                .any(|key| obj.get(*key).is_some_and(|v| !v.is_null()));
            assert!(
                has_expectation,
                "{filename} case `{case_id}` must declare an explicit expectation field ({EXPECTED_KEYS:?})"
            );
        }
    }

    assert!(
        total_count >= 105,
        "Total golden fixture count {total_count} must be >= 105"
    );

    counts
}

/// Verifies all positive and negative contracts in `protocol_contracts.json`.
pub fn verify_protocol_contracts() -> (usize, usize) {
    let (_raw, cases) = load_fixture_array("protocol_contracts.json");
    let mut positive_count = 0usize;
    let mut negative_count = 0usize;

    for case in &cases {
        let case_id = case["id"].as_str().expect("case id");
        let expected_valid = case["expected_valid"]
            .as_bool()
            .unwrap_or_else(|| panic!("{case_id} missing boolean `expected_valid`"));
        let payload = &case["input"];

        if expected_valid {
            positive_count += 1;
            let envelope: SimMockProjectEnvelope = serde_json::from_value(payload.clone())
                .unwrap_or_else(|err| panic!("{case_id} should deserialize: {err}"));
            assert_eq!(envelope.format, PROJECT_FORMAT, "{case_id} format mismatch");
            validate_project_secrets(&envelope)
                .unwrap_or_else(|err| panic!("{case_id} should pass secret guard: {err}"));

            let hash_initial = project_canonical_sha256(&envelope)
                .unwrap_or_else(|err| panic!("{case_id} canonical hash failed: {err}"));
            assert_eq!(hash_initial.len(), 64, "{case_id} hash must be 64 hex chars");

            let reserialized = serde_json::to_string(&envelope)
                .unwrap_or_else(|err| panic!("{case_id} serialize failed: {err}"));
            let roundtripped: SimMockProjectEnvelope = serde_json::from_str(&reserialized)
                .unwrap_or_else(|err| panic!("{case_id} roundtrip deserialize failed: {err}"));
            assert_eq!(envelope, roundtripped, "{case_id} roundtrip equality failed");

            let hash_roundtrip = project_canonical_sha256(&roundtripped)
                .unwrap_or_else(|err| panic!("{case_id} roundtrip hash failed: {err}"));
            assert_eq!(
                hash_initial, hash_roundtrip,
                "{case_id} canonical SHA-256 drifted across roundtrip"
            );

            if let Some(equivalent_payload) = case.get("equivalent_input") {
                let equivalent_env: SimMockProjectEnvelope =
                    serde_json::from_value(equivalent_payload.clone()).unwrap_or_else(|err| {
                        panic!("{case_id} equivalent_input deserialize failed: {err}")
                    });
                let equivalent_hash = project_canonical_sha256(&equivalent_env)
                    .unwrap_or_else(|err| panic!("{case_id} equivalent hash failed: {err}"));
                assert_eq!(
                    hash_initial, equivalent_hash,
                    "{case_id} canonical SHA-256 must match equivalent_input"
                );
            }

            if let Some(expected_scopes) = case.get("expected_env_scopes").and_then(Value::as_array)
            {
                let actual_scopes: Vec<&str> = envelope
                    .environments
                    .iter()
                    .map(|e| match e.scope {
                        EnvironmentScope::Local => "local",
                        EnvironmentScope::Server => "server",
                    })
                    .collect();
                let expected: Vec<&str> = expected_scopes
                    .iter()
                    .map(|v| v.as_str().expect("scope string"))
                    .collect();
                assert_eq!(actual_scopes, expected, "{case_id} env scopes mismatch");
            }
        } else {
            negative_count += 1;
            let kind = case["kind"].as_str().unwrap_or("validation_error");
            match kind {
                "secret_leak" | "invalid_format" => {
                    let envelope: SimMockProjectEnvelope = serde_json::from_value(payload.clone())
                        .unwrap_or_else(|err| {
                            panic!("{case_id} ({kind}) should deserialize before validator: {err}")
                        });
                    let err: BilingualError = validate_project_secrets(&envelope)
                        .expect_err(&format!("{case_id} must fail validate_project_secrets"));
                    let expected_code = case["expected_error"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{case_id} missing `expected_error`"));
                    assert_eq!(err.code, expected_code, "{case_id} error code mismatch");
                    assert!(!err.zh.is_empty() && !err.en.is_empty());
                }
                "deserialization_error" => {
                    let parsed: Result<SimMockProjectEnvelope, _> =
                        serde_json::from_value(payload.clone());
                    assert!(
                        parsed.is_err(),
                        "{case_id} must fail strict deserialization"
                    );
                }
                other => panic!("{case_id} has unknown negative contract kind `{other}`"),
            }
        }
    }

    (positive_count, negative_count)
}

fn static_locale_code(locale: &'static FakerLocale) -> &'static str {
    match &locale.code {
        Cow::Borrowed(s) => s,
        Cow::Owned(_) => panic!("embedded locale code must be static"),
    }
}

/// Verifies locale resolution fixtures against `simmock-faker`.
pub fn verify_faker_locales() -> usize {
    assert_eq!(EMBEDDED_LOCALES.len(), 12);
    let (_raw, cases) = load_fixture_array("faker_cn_and_locales.json");

    let mut locale_checks = 0usize;
    let mut visited_resolved: HashSet<&'static str> = HashSet::new();
    let mut visited_short: HashSet<&'static str> = HashSet::new();

    for case in &cases {
        let case_id = case["id"].as_str().expect("case id");
        if let Some(locale_tag) = case.get("locale_tag") {
            locale_checks += 1;
            let input = locale_tag.as_str();
            let resolved = resolve_locale(input);
            let resolved_code = static_locale_code(resolved.locale);

            if let Some(expected_code) = case["expected"]["resolved_code"].as_str() {
                assert_eq!(
                    resolved_code, expected_code,
                    "{case_id} resolved locale mismatch"
                );
            }
            if let Some(expected_fallback) = case["expected"]["used_fallback"].as_bool() {
                assert_eq!(
                    resolved.used_fallback, expected_fallback,
                    "{case_id} used_fallback mismatch"
                );
                assert_eq!(
                    resolved.warning.is_some(),
                    expected_fallback,
                    "{case_id} warning presence mismatch"
                );
            }
            if !resolved.used_fallback {
                visited_resolved.insert(resolved_code);
            }
        }

        if let Some(short) = case.get("short_code").and_then(Value::as_str) {
            locale_checks += 1;
            let expected_code = case["expected"]["by_short_code"].as_str();
            let resolved_short = by_short(short);
            let actual = resolved_short.map(static_locale_code);
            assert_eq!(actual, expected_code, "{case_id} by_short({short}) mismatch");
            if let Some(code) = actual {
                visited_short.insert(code);
            }
        }
    }

    for embedded in &EMBEDDED_LOCALES {
        let code = static_locale_code(embedded);
        assert!(
            visited_resolved.contains(code),
            "EMBEDDED_LOCALES entry `{code}` was not visited via locale_tag resolution"
        );
        assert!(
            visited_short.contains(code),
            "EMBEDDED_LOCALES entry `{code}` was not visited via by_short resolution"
        );
    }
    assert_eq!(visited_resolved.len(), EMBEDDED_LOCALES.len());
    assert_eq!(visited_short.len(), EMBEDDED_LOCALES.len());

    locale_checks
}

/// Verifies matcher enum wire literals and template render budget constants.
pub fn verify_matcher_and_template_alignment() {
    let (_raw_m, matcher_cases) = load_fixture_array("matcher_protocols.json");
    assert!(MatchType::Exact.precedence() > MatchType::Template.precedence());
    assert!(MatchType::Template.precedence() > MatchType::Contains.precedence());
    assert!(MatchType::Contains.precedence() > MatchType::Regex.precedence());

    for case in &matcher_cases {
        let case_id = case["id"].as_str().expect("case id");
        if let Some(mt) = case.get("match_type").and_then(Value::as_str) {
            let parsed: MatchType = serde_json::from_value(Value::String(mt.to_string()))
                .unwrap_or_else(|err| panic!("{case_id} invalid match_type `{mt}`: {err}"));
            assert!(parsed.precedence() >= 1);
        }
        if let Some(op) = case.get("operator").and_then(Value::as_str) {
            let _parsed: MatchOperator = serde_json::from_value(Value::String(op.to_string()))
                .unwrap_or_else(|err| panic!("{case_id} invalid operator `{op}`: {err}"));
        }
        if let Some(mode) = case.get("match_mode").and_then(Value::as_str) {
            let _parsed: MatchMode = serde_json::from_value(Value::String(mode.to_string()))
                .unwrap_or_else(|err| panic!("{case_id} invalid match_mode `{mode}`: {err}"));
        }
    }

    let (_raw_t, template_cases) = load_fixture_array("template_directives.json");
    let has_budget_case = template_cases.iter().any(|c| {
        c.get("budget")
            .and_then(|b| b.get("max_repeat_items"))
            .and_then(Value::as_u64)
            .is_some()
    });
    assert!(
        has_budget_case,
        "template_directives.json must include budget guard cases"
    );
    assert_eq!(DEFAULT_TIMEOUT_MS, 5_000);
    assert_eq!(DEFAULT_MAX_OUTPUT_BYTES, 1_048_576);
    assert_eq!(DEFAULT_MAX_DEPTH, 64);
    assert_eq!(DEFAULT_MAX_REPEAT_ITEMS, 10_000);
}
