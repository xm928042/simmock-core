//! Offline JSON sample templatization (`${repeat(N)}` and `${faker.*}` inference).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use simmock_faker::{verify_id_card_cn, verify_luhn, verify_uscc};

/// Configuration options controlling offline JSON templatization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TemplatizeOptions {
    /// Maximum recursion depth before nodes are cloned unchanged (prevents stack overflow).
    pub max_depth: usize,
    /// Minimum array length required before collapsing homogeneous object arrays into `${repeat(N)}`.
    pub min_repeat_len: usize,
    /// Minimum Jaccard key-set similarity (`|A ∩ B| / |A ∪ B|`) for object arrays to be considered homogeneous.
    pub key_overlap_threshold: f64,
}

impl Default for TemplatizeOptions {
    fn default() -> Self {
        Self {
            max_depth: 32,
            min_repeat_len: 2,
            key_overlap_threshold: 0.7,
        }
    }
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
            .expect("valid static UUID regex")
    })
}

fn cn_mobile_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^1(?:3[0-9]|4[5-9]|5[0-35-9]|6[2567]|7[0-8]|8[0-9]|9[0-35-9])\d{8}$")
            .expect("valid static CN mobile regex")
    })
}

fn rfc3339_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$")
            .expect("valid static RFC3339 regex")
    })
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")
            .expect("valid static email regex")
    })
}

fn hex_color_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^#[0-9a-fA-F]{6}$").expect("valid static hex color regex"))
}

fn contains_template_expr(s: &str) -> bool {
    s.find("${").is_some_and(|idx| s[idx + 2..].contains('}'))
}

fn infer_string_template(s: &str) -> String {
    if contains_template_expr(s) {
        return s.to_owned();
    }
    if uuid_regex().is_match(s) {
        return "${uuid()}".to_owned();
    }
    if verify_id_card_cn(s) {
        return "${faker.id_card_cn()}".to_owned();
    }
    if verify_uscc(s) {
        return "${faker.uscc()}".to_owned();
    }
    if (16..=19).contains(&s.len()) && s.starts_with("62") && verify_luhn(s) {
        return "${faker.bank_card_cn()}".to_owned();
    }
    if cn_mobile_regex().is_match(s) {
        return "${faker.mobile()}".to_owned();
    }
    if rfc3339_regex().is_match(s) {
        return "${now_iso()}".to_owned();
    }
    if email_regex().is_match(s) {
        return "${faker.email()}".to_owned();
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return "${faker.ipv4()}".to_owned();
    }
    if hex_color_regex().is_match(s) {
        return "${faker.color_hex()}".to_owned();
    }
    s.to_owned()
}

fn jaccard_similarity(a: &BTreeSet<&str>, b: &BTreeSet<&str>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        1.0
    } else {
        intersection as f64 / union as f64
    }
}

fn is_homogeneous_object_array(arr: &[Value], threshold: f64) -> bool {
    let threshold = if threshold.is_nan() {
        0.7
    } else {
        threshold.clamp(0.0, 1.0)
    };
    let key_sets: Vec<BTreeSet<&str>> = arr
        .iter()
        .filter_map(Value::as_object)
        .map(|obj| obj.keys().map(String::as_str).collect())
        .collect();
    if key_sets.len() != arr.len() || key_sets.is_empty() {
        return false;
    }
    if key_sets.len() <= 64 {
        for i in 0..key_sets.len() {
            for j in (i + 1)..key_sets.len() {
                if jaccard_similarity(&key_sets[i], &key_sets[j]) < threshold {
                    return false;
                }
            }
        }
        true
    } else {
        let base = &key_sets[0];
        key_sets.iter().enumerate().all(|(idx, set)| {
            jaccard_similarity(base, set) >= threshold
                && (idx == 0 || jaccard_similarity(&key_sets[idx - 1], set) >= threshold)
        })
    }
}

fn build_object_prototype(arr: &[Value]) -> Value {
    let mut proto = arr[0].as_object().cloned().unwrap_or_default();
    for item in &arr[1..] {
        if let Some(obj) = item.as_object() {
            for (k, v) in obj {
                match proto.get(k) {
                    None => {
                        proto.insert(k.clone(), v.clone());
                    }
                    Some(existing) if existing.is_null() && !v.is_null() => {
                        proto.insert(k.clone(), v.clone());
                    }
                    Some(_) => {}
                }
            }
        }
    }
    Value::Object(proto)
}

fn templatize_at(value: &Value, options: &TemplatizeOptions, depth: usize) -> Value {
    if depth >= options.max_depth {
        return value.clone();
    }

    match value {
        Value::String(s) => Value::String(infer_string_template(s)),
        Value::Array(arr) => {
            let min_len = options.min_repeat_len.max(1);
            if arr.len() >= min_len
                && arr.iter().all(Value::is_object)
                && is_homogeneous_object_array(arr, options.key_overlap_threshold)
            {
                let prototype = build_object_prototype(arr);
                let templatized_proto = templatize_at(&prototype, options, depth + 1);
                return Value::Array(vec![
                    Value::String(format!("${{repeat({})}}", arr.len())),
                    templatized_proto,
                ]);
            }
            Value::Array(
                arr.iter()
                    .map(|item| templatize_at(item, options, depth + 1))
                    .collect(),
            )
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), templatize_at(v, options, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Converts a concrete JSON sample into a reusable SimMock template AST without external LLM calls.
#[must_use]
pub fn templatize(value: &Value, options: &TemplatizeOptions) -> Value {
    templatize_at(value, options, 0)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use simmock_template::TemplateEngine;

    use super::*;

    #[test]
    fn templatizes_homogeneous_object_array_to_repeat_and_renders_with_template_engine() {
        let input = json!({
            "items": [
                { "id": 1, "name": "alpha" },
                { "id": 2, "name": "beta" },
                { "id": 3, "name": "gamma" }
            ]
        });

        let out = templatize(&input, &TemplatizeOptions::default());
        assert_eq!(
            out,
            json!({
                "items": [
                    "${repeat(3)}",
                    { "id": 1, "name": "alpha" }
                ]
            })
        );

        let rendered = TemplateEngine::new()
            .render_json(&out, &json!({}))
            .expect("templatized repeat AST must render");
        let items = rendered
            .get("items")
            .and_then(Value::as_array)
            .expect("rendered items array");
        assert_eq!(items.len(), 3);
    }

    #[test]
    fn keeps_heterogeneous_or_primitive_arrays_without_collapsing() {
        let input = json!({
            "mixed": [
                { "id": 1, "name": "alpha" },
                { "title": "completely different", "active": true }
            ],
            "tags": [
                "550e8400-e29b-41d4-a716-446655440000",
                "plain"
            ]
        });

        let out = templatize(&input, &TemplatizeOptions::default());
        assert_eq!(
            out,
            json!({
                "mixed": [
                    { "id": 1, "name": "alpha" },
                    { "title": "completely different", "active": true }
                ],
                "tags": [
                    "${uuid()}",
                    "plain"
                ]
            })
        );
    }

    #[test]
    fn handles_empty_objects_and_min_repeat_len() {
        let empty_objs = json!([{}, {}]);
        assert_eq!(
            templatize(&empty_objs, &TemplatizeOptions::default()),
            json!(["${repeat(2)}", {}])
        );

        let single_obj = json!([{ "id": 1 }]);
        assert_eq!(
            templatize(&single_obj, &TemplatizeOptions::default()),
            json!([{ "id": 1 }])
        );

        let opts_min_one = TemplatizeOptions {
            min_repeat_len: 1,
            ..TemplatizeOptions::default()
        };
        assert_eq!(
            templatize(&single_obj, &opts_min_one),
            json!(["${repeat(1)}", { "id": 1 }])
        );
    }

    #[test]
    fn infers_high_confidence_string_patterns_and_preserves_ordinary_strings() {
        let mut engine = TemplateEngine::new().with_seed(42);
        let sample_id_card = engine
            .render_text("${faker.id_card_cn()}", &json!({}))
            .expect("id_card_cn");
        let sample_uscc = engine
            .render_text("${faker.uscc()}", &json!({}))
            .expect("uscc");
        let sample_bank_card = engine
            .render_text("${faker.bank_card_cn(16)}", &json!({}))
            .expect("bank_card_cn");

        let input = json!({
            "request_id": "550e8400-e29b-41d4-a716-446655440000",
            "id_card": sample_id_card,
            "uscc": sample_uscc,
            "bank_card": sample_bank_card,
            "phone": "13800138000",
            "created_at": "2026-12-04T12:34:56.789Z",
            "created_offset": "2026-12-04t08:00:00+08:00",
            "email": "alice.bob+1@example.co.uk",
            "ip": "192.168.1.42",
            "accent": "#3a7bd5",
            "word": "alpha",
            "order_no": "ORD-1",
            "short_id": "short123",
            "not_mobile": "12345678901",
            "date_only": "2026-12-04"
        });

        let out = templatize(&input, &TemplatizeOptions::default());
        assert_eq!(out["request_id"], "${uuid()}");
        assert_eq!(out["id_card"], "${faker.id_card_cn()}");
        assert_eq!(out["uscc"], "${faker.uscc()}");
        assert_eq!(out["bank_card"], "${faker.bank_card_cn()}");
        assert_eq!(out["phone"], "${faker.mobile()}");
        assert_eq!(out["created_at"], "${now_iso()}");
        assert_eq!(out["created_offset"], "${now_iso()}");
        assert_eq!(out["email"], "${faker.email()}");
        assert_eq!(out["ip"], "${faker.ipv4()}");
        assert_eq!(out["accent"], "${faker.color_hex()}");
        assert_eq!(out["word"], "alpha");
        assert_eq!(out["order_no"], "ORD-1");
        assert_eq!(out["short_id"], "short123");
        assert_eq!(out["not_mobile"], "12345678901");
        assert_eq!(out["date_only"], "2026-12-04");
    }

    #[test]
    fn templatize_is_idempotent_on_existing_directives() {
        let input = json!({
            "items": [
                { "id": 1, "phone": "13800138000" },
                { "id": 2, "phone": "13900139000" }
            ],
            "trace": "550e8400-e29b-41d4-a716-446655440000"
        });

        let once = templatize(&input, &TemplatizeOptions::default());
        let twice = templatize(&once, &TemplatizeOptions::default());
        assert_eq!(once, twice);
    }

    #[test]
    fn stops_safely_at_max_depth_without_stack_overflow() {
        let mut node = json!({ "phone": "13800138000" });
        for _ in 0..80 {
            node = json!({ "nested": node });
        }

        let opts = TemplatizeOptions {
            max_depth: 5,
            ..TemplatizeOptions::default()
        };
        let out = templatize(&node, &opts);

        let mut cursor = &out;
        for _ in 0..80 {
            cursor = &cursor["nested"];
        }
        assert_eq!(cursor["phone"], "13800138000");

        // Also ensure default max_depth=32 safely processes deep nesting without stack overflow.
        let deep_default = templatize(&node, &TemplatizeOptions::default());
        assert!(deep_default.is_object());
    }
}
