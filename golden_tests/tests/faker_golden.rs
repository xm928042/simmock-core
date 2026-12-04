use std::collections::HashSet;

use golden_tests::{
    assert_no_version_markers, compile_golden_regex, load_fixture_array, verify_faker_locales,
};
use serde_json::Value;
use simmock_faker::{
    by_short, verify_id_card_cn, verify_luhn, verify_uscc, FakerArg, FakerEngine, FakerError,
    FakerValue, EMBEDDED_LOCALES,
};
use simmock_template::BilingualError;

const SAMPLE_ITERATIONS: usize = 160;
const DETERMINISTIC_SEED: u64 = 42;

const GENERATOR_EXPECTED_KEYS: [&str; 8] = [
    "length",
    "min_length",
    "max_length",
    "allowed_lengths",
    "pattern",
    "forbidden_chars",
    "ev_markers",
    "checksum",
];

const LOCALE_EXPECTED_KEYS: [&str; 3] = ["resolved_code", "used_fallback", "by_short_code"];

#[derive(Debug)]
struct ParsedFakerCall {
    locale: Option<String>,
    method: String,
    args: Vec<FakerArg>,
    has_parens: bool,
}

fn parse_faker_expression(case_id: &str, expr: &str) -> ParsedFakerCall {
    let inner = expr
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or_else(|| panic!("{case_id}: expression `{expr}` must be wrapped in ${{...}}"));

    let (locale, member) = if let Some(after_prefix) = inner.strip_prefix("faker('") {
        let (loc, rest) = after_prefix
            .split_once("').")
            .unwrap_or_else(|| panic!("{case_id}: malformed locale call `{expr}`"));
        (Some(loc.to_owned()), rest)
    } else if let Some(rest) = inner.strip_prefix("faker.") {
        (None, rest)
    } else {
        panic!("{case_id}: unsupported faker expression `{expr}`");
    };

    if let Some((method, args_tail)) = member.split_once('(') {
        let raw_args = args_tail
            .strip_suffix(')')
            .unwrap_or_else(|| panic!("{case_id}: missing closing `)` in `{expr}`"))
            .trim();
        let args = if raw_args.is_empty() {
            Vec::new()
        } else if raw_args.starts_with('\'') && raw_args.ends_with('\'') && raw_args.len() >= 2 {
            vec![FakerArg::String(raw_args[1..raw_args.len() - 1].to_owned())]
        } else if raw_args == "true" {
            vec![FakerArg::Bool(true)]
        } else if raw_args == "false" {
            vec![FakerArg::Bool(false)]
        } else if raw_args == "null" {
            vec![FakerArg::Null]
        } else if let Ok(int_arg) = raw_args.parse::<i64>() {
            vec![FakerArg::Int(int_arg)]
        } else {
            panic!("{case_id}: unsupported argument literal `{raw_args}` in `{expr}`");
        };

        ParsedFakerCall {
            locale,
            method: method.to_owned(),
            args,
            has_parens: true,
        }
    } else {
        assert!(
            !member.contains(')'),
            "{case_id}: unexpected `)` without `(` in `{expr}`"
        );
        ParsedFakerCall {
            locale,
            method: member.to_owned(),
            args: Vec::new(),
            has_parens: false,
        }
    }
}

fn invoke_parsed(
    engine: &mut FakerEngine,
    call: &ParsedFakerCall,
) -> Result<FakerValue, FakerError> {
    if !call.has_parens {
        return Err(engine.missing_parens_error(&call.method));
    }
    engine.call(&call.method, &call.args)
}

fn assert_allowed_expected_keys(case_id: &str, expected: &Value, allowed: &[&str]) {
    let obj = expected
        .as_object()
        .unwrap_or_else(|| panic!("{case_id}: `expected` must be a JSON object"));
    for key in obj.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{case_id}: unhandled expectation key `{key}` in `expected`"
        );
    }
}

fn verify_positive_generator_case(case_id: &str, case: &Value) {
    let expr = case["expression"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: missing `expression`"));
    let parsed = parse_faker_expression(case_id, expr);
    let expected = &case["expected"];
    assert_allowed_expected_keys(case_id, expected, &GENERATOR_EXPECTED_KEYS);

    let exact_len = expected["length"].as_u64().map(|n| n as usize);
    let min_len = expected["min_length"].as_u64().map(|n| n as usize);
    let max_len = expected["max_length"].as_u64().map(|n| n as usize);
    let allowed_lengths: Option<Vec<usize>> = expected["allowed_lengths"].as_array().map(|arr| {
        arr.iter()
            .map(|v| {
                v.as_u64()
                    .unwrap_or_else(|| panic!("{case_id}: `allowed_lengths` item must be integer"))
                    as usize
            })
            .collect()
    });
    let pattern = expected["pattern"]
        .as_str()
        .map(|pat| compile_golden_regex(case_id, pat));
    let forbidden_chars: Vec<&str> = expected["forbidden_chars"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .unwrap_or_else(|| panic!("{case_id}: `forbidden_chars` must be strings"))
                })
                .collect()
        })
        .unwrap_or_default();
    let ev_markers: Vec<char> = expected["ev_markers"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|v| {
                    let s = v
                        .as_str()
                        .unwrap_or_else(|| panic!("{case_id}: `ev_markers` must be strings"));
                    let mut chars = s.chars();
                    let ch = chars
                        .next()
                        .unwrap_or_else(|| panic!("{case_id}: empty ev_marker"));
                    assert!(
                        chars.next().is_none(),
                        "{case_id}: ev_marker `{s}` must be a single char"
                    );
                    ch
                })
                .collect()
        })
        .unwrap_or_default();
    let checksum = expected["checksum"].as_str();

    let mut engine = FakerEngine::with_seed(parsed.locale.as_deref(), DETERMINISTIC_SEED);
    let mut replay_engine = FakerEngine::with_seed(parsed.locale.as_deref(), DETERMINISTIC_SEED);
    let mut seen_lengths = HashSet::new();
    let mut seen_ev_markers = HashSet::new();

    for iter in 0..SAMPLE_ITERATIONS {
        let generated = invoke_parsed(&mut engine, &parsed)
            .unwrap_or_else(|err| panic!("{case_id} iter {iter}: unexpected error: {err}"))
            .into_string();
        let replay = invoke_parsed(&mut replay_engine, &parsed)
            .unwrap_or_else(|err| panic!("{case_id} replay iter {iter}: unexpected error: {err}"))
            .into_string();
        assert_eq!(
            generated, replay,
            "{case_id} iter {iter}: seeded output was not deterministic"
        );

        let char_len = generated.chars().count();
        seen_lengths.insert(char_len);

        if let Some(len) = exact_len {
            assert_eq!(
                char_len, len,
                "{case_id} iter {iter}: `{generated}` char length {char_len} != {len}"
            );
        }
        if let Some(min) = min_len {
            assert!(
                char_len >= min,
                "{case_id} iter {iter}: `{generated}` char length {char_len} < min {min}"
            );
        }
        if let Some(max) = max_len {
            assert!(
                char_len <= max,
                "{case_id} iter {iter}: `{generated}` char length {char_len} > max {max}"
            );
        }
        if let Some(allowed) = &allowed_lengths {
            assert!(
                allowed.contains(&char_len),
                "{case_id} iter {iter}: `{generated}` char length {char_len} not in {allowed:?}"
            );
        }
        if let Some(re) = &pattern {
            assert!(
                re.is_match(&generated),
                "{case_id} iter {iter}: `{generated}` failed pattern `{}`",
                re.as_str()
            );
        }
        for forbidden in &forbidden_chars {
            assert!(
                !generated.contains(forbidden),
                "{case_id} iter {iter}: `{generated}` contains forbidden char `{forbidden}`"
            );
        }
        if !ev_markers.is_empty() && char_len == 8 {
            let chars: Vec<char> = generated.chars().collect();
            let marker_at_3 = chars[2];
            let marker_at_8 = chars[7];
            let matched = if ev_markers.contains(&marker_at_3) {
                Some(marker_at_3)
            } else if ev_markers.contains(&marker_at_8) {
                Some(marker_at_8)
            } else {
                None
            };
            let marker = matched.unwrap_or_else(|| {
                panic!(
                    "{case_id} iter {iter}: 8-char EV plate `{generated}` missing EV marker from {ev_markers:?}"
                )
            });
            seen_ev_markers.insert(marker);
        }
        if let Some(kind) = checksum {
            let valid = match kind {
                "gb11643_mod11" => verify_id_card_cn(&generated),
                "luhn" => verify_luhn(&generated),
                "gb32100_mod31" => verify_uscc(&generated),
                other => panic!("{case_id}: unhandled checksum `{other}`"),
            };
            assert!(
                valid,
                "{case_id} iter {iter}: `{generated}` failed `{kind}` checksum"
            );
        }
    }

    if let Some(allowed) = &allowed_lengths {
        for &required_len in allowed {
            assert!(
                seen_lengths.contains(&required_len),
                "{case_id}: allowed length {required_len} never appeared in {SAMPLE_ITERATIONS} samples (seen: {seen_lengths:?})"
            );
        }
    }
    if !ev_markers.is_empty() {
        for &marker in &ev_markers {
            assert!(
                seen_ev_markers.contains(&marker),
                "{case_id}: EV marker `{marker}` never appeared in {SAMPLE_ITERATIONS} samples"
            );
        }
    }
}

fn verify_error_case(case_id: &str, case: &Value) {
    let expr = case["expression"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: missing `expression`"));
    let expected_code = case["expected_error"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: missing `expected_error`"));
    let parsed = parse_faker_expression(case_id, expr);

    let mut engine = FakerEngine::with_seed(parsed.locale.as_deref(), DETERMINISTIC_SEED);
    let err = invoke_parsed(&mut engine, &parsed)
        .expect_err(&format!("{case_id}: expected error `{expected_code}`"));
    assert_eq!(
        err.code, expected_code,
        "{case_id}: expected error code `{expected_code}`, got `{}`",
        err.code
    );
    assert!(
        !err.zh.trim().is_empty() && !err.en.trim().is_empty(),
        "{case_id}: error messages must be non-empty bilingual strings: {err:?}"
    );

    let bridged = BilingualError::from(err.clone());
    assert_eq!(bridged.code, err.code, "{case_id}: bridged code mismatch");
    assert_eq!(bridged.zh, err.zh, "{case_id}: bridged zh mismatch");
    assert_eq!(bridged.en, err.en, "{case_id}: bridged en mismatch");
}

fn verify_locale_case(case_id: &str, case: &Value) {
    let expected = &case["expected"];
    assert_allowed_expected_keys(case_id, expected, &LOCALE_EXPECTED_KEYS);

    let locale_tag = case
        .get("locale_tag")
        .unwrap_or_else(|| panic!("{case_id}: missing `locale_tag`"))
        .as_str();
    let engine = FakerEngine::with_seed(locale_tag, DETERMINISTIC_SEED);
    let expected_code = expected["resolved_code"]
        .as_str()
        .unwrap_or_else(|| panic!("{case_id}: missing `expected.resolved_code`"));
    let expected_fallback = expected["used_fallback"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case_id}: missing `expected.used_fallback`"));

    assert_eq!(
        engine.locale_code(),
        expected_code,
        "{case_id}: resolved locale mismatch"
    );
    assert_eq!(
        engine.resolution().used_fallback,
        expected_fallback,
        "{case_id}: used_fallback mismatch"
    );
    assert_eq!(
        engine.resolution().warning.is_some(),
        expected_fallback,
        "{case_id}: fallback warning presence mismatch"
    );

    if let Some(short) = case.get("short_code").and_then(Value::as_str) {
        let expected_short = expected["by_short_code"].as_str();
        let actual_short = by_short(short).map(|l| l.code.as_ref());
        assert_eq!(
            actual_short, expected_short,
            "{case_id}: by_short({short}) mismatch"
        );
    }
}

#[test]
fn faker_cn_and_locales_golden_suite_executes_every_case() {
    let (raw, cases) = load_fixture_array("faker_cn_and_locales.json");
    assert_no_version_markers("faker_cn_and_locales.json", &raw);
    assert_eq!(cases.len(), 26, "expected 26 golden cases in faker_cn_and_locales.json");

    let locale_checks = verify_faker_locales();
    assert!(locale_checks >= 24);

    for case in &cases {
        let case_id = case["id"].as_str().expect("case id");
        let category = case["category"]
            .as_str()
            .unwrap_or_else(|| panic!("{case_id}: missing `category`"));

        match category {
            "cn_checksum" | "cn_mobile" => verify_positive_generator_case(case_id, case),
            "error_bilingual" => verify_error_case(case_id, case),
            "locale_resolution" | "locale_fallback" => verify_locale_case(case_id, case),
            other => panic!("{case_id}: unhandled golden category `{other}`"),
        }
    }
}

#[test]
fn all_twelve_embedded_locales_generate_valid_localized_fields() {
    assert_eq!(EMBEDDED_LOCALES.len(), 12);

    for embedded in &EMBEDDED_LOCALES {
        let code = embedded.code.as_ref();
        let mut engine = FakerEngine::with_seed(Some(code), 2026);
        assert_eq!(engine.locale_code(), code);
        assert!(!engine.resolution().used_fallback);

        for method in ["name", "city", "address", "company", "phone"] {
            let value = engine
                .call(method, &[])
                .unwrap_or_else(|err| panic!("locale `{code}` method `{method}` failed: {err}"))
                .into_string();
            assert!(
                !value.trim().is_empty(),
                "locale `{code}` method `{method}` returned empty output"
            );
        }

        let email = engine
            .call("email", &[])
            .unwrap_or_else(|err| panic!("locale `{code}` method `email` failed: {err}"))
            .into_string();
        assert!(
            email.is_ascii()
                && email == email.to_ascii_lowercase()
                && email.contains('@')
                && !email.starts_with('@')
                && !email.ends_with('@'),
            "locale `{code}` generated invalid email `{email}`"
        );
    }
}
