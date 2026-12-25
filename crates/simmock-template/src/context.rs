//! Canonical request-context assembly for SimMock template evaluation and mock gateways.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// Unified input contract for constructing the template evaluation context (`request.*`, `req.*`,
/// and top-level shortcuts).
#[derive(Debug, Clone, Default)]
pub struct TemplateRequestContext {
    /// HTTP/gRPC/WebSocket request method (e.g. `GET`, `POST`).
    pub method: String,
    /// Effective matched path (excluding project base path prefix).
    pub path: String,
    /// Request headers (or gRPC metadata) map.
    pub headers: BTreeMap<String, String>,
    /// Query parameters map.
    pub query: BTreeMap<String, String>,
    /// Extracted path parameters map.
    pub path_params: BTreeMap<String, String>,
    /// Request metadata map (HTTP headers or gRPC metadata).
    pub metadata: BTreeMap<String, String>,
    /// Parsed JSON body when the payload is valid JSON.
    pub body_json: Option<Value>,
    /// Original raw request body text when available.
    pub raw_body: Option<String>,
    /// Form fields (`application/x-www-form-urlencoded` or explicit preview form rows).
    pub form: BTreeMap<String, String>,
    /// Client IP address string (if known).
    pub client_ip: Option<String>,
    /// Environment-scoped variables exposed under the isolated top-level `env.*` namespace.
    pub env: serde_json::Map<String, Value>,
    /// Data-bank / step-captured variables (`vars.*`).
    pub vars: BTreeMap<String, Value>,
}

impl TemplateRequestContext {
    /// Converts this structured request input into the canonical `serde_json::Value` context.
    #[must_use]
    pub fn to_context_value(&self) -> Value {
        build_template_context(self)
    }
}

/// Returns `true` when `headers` contains a `Content-Type` header (case-insensitive) starting with
/// `application/x-www-form-urlencoded`.
#[must_use]
pub fn is_form_urlencoded_headers(headers: &BTreeMap<String, String>) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.trim()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
    })
}

pub use crate::body_parser::{
    is_multipart_form_headers, parse_multipart_form, parse_urlencoded_form,
};

/// Extracts the caller IP string by priority:
/// `X-Forwarded-For` (first comma-separated trimmed non-empty entry) -> `X-Real-IP` -> `peer_ip`.
#[must_use]
pub fn extract_client_ip_from_headers(
    headers: &BTreeMap<String, String>,
    peer_ip: Option<&str>,
) -> Option<String> {
    if let Some((_, xff)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
    {
        if let Some(first) = xff.split(',').map(str::trim).find(|s| !s.is_empty()) {
            return Some(first.to_owned());
        }
    }
    if let Some((_, real_ip)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-real-ip"))
    {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    peer_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds the canonical SimMock template evaluation context (`request.*` / `req.*` + top-level
/// aliases and `vars`).
#[must_use]
pub fn build_template_context(input: &TemplateRequestContext) -> Value {
    let body_val = if let Some(v) = &input.body_json {
        v.clone()
    } else if let Some(raw) = &input.raw_body {
        if raw.is_empty() {
            Value::Null
        } else {
            Value::String(raw.clone())
        }
    } else {
        Value::Null
    };

    let raw_body_str = if let Some(raw) = &input.raw_body {
        raw.clone()
    } else if let Some(v) = &input.body_json {
        serde_json::to_string(v).unwrap_or_default()
    } else {
        String::new()
    };

    let form_map = if !input.form.is_empty() {
        input.form.clone()
    } else if is_form_urlencoded_headers(&input.headers) && !raw_body_str.is_empty() {
        parse_urlencoded_form(&raw_body_str)
    } else if is_multipart_form_headers(&input.headers) && !raw_body_str.is_empty() {
        parse_multipart_form(&input.headers, &raw_body_str)
    } else {
        BTreeMap::new()
    };

    let client_ip_str = input
        .client_ip
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    let req_obj = json!({
        "method": input.method,
        "path": input.path,
        "headers": input.headers,
        "query": input.query,
        "path_params": input.path_params,
        "metadata": input.metadata,
        "body": body_val,
        "raw_body": raw_body_str,
        "form": form_map,
        "client_ip": client_ip_str,
    });

    json!({
        "request": req_obj,
        "req": req_obj,
        "headers": input.headers,
        "query": input.query,
        "path_params": input.path_params,
        "metadata": input.metadata,
        "body": body_val,
        "raw_body": raw_body_str,
        "form": form_map,
        "env": input.env,
        "vars": input.vars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TemplateEngine;

    #[test]
    fn json_body_sets_parsed_body_and_raw_body() {
        let raw = r#"{"user":{"id":"u-1","vip":true},"amount":99}"#;
        let parsed: Value = serde_json::from_str(raw).expect("valid json");
        let ctx = build_template_context(&TemplateRequestContext {
            method: "POST".to_owned(),
            path: "/orders".to_owned(),
            body_json: Some(parsed),
            raw_body: Some(raw.to_owned()),
            client_ip: Some("203.0.113.10".to_owned()),
            ..TemplateRequestContext::default()
        });

        let mut engine = TemplateEngine::new();
        let rendered = engine
            .render_json(
                &json!({
                    "id": "${request.body.user.id}",
                    "vip": "${request.body.user.vip}",
                    "raw_len": "${len(request.raw_body)}",
                    "ip": "${request.client_ip}",
                    "req_alias": "${req.body.amount}"
                }),
                &ctx,
            )
            .expect("render json body context");

        assert_eq!(
            rendered,
            json!({
                "id": "u-1",
                "vip": true,
                "raw_len": raw.len(),
                "ip": "203.0.113.10",
                "req_alias": 99
            })
        );
    }

    #[test]
    fn non_json_raw_body_falls_back_to_string_in_body_and_raw_body() {
        let ctx = build_template_context(&TemplateRequestContext {
            method: "POST".to_owned(),
            path: "/xml".to_owned(),
            raw_body: Some("<xml>ok</xml>".to_owned()),
            ..TemplateRequestContext::default()
        });

        assert_eq!(ctx["request"]["body"], json!("<xml>ok</xml>"));
        assert_eq!(ctx["request"]["raw_body"], json!("<xml>ok</xml>"));
        assert_eq!(ctx["request"]["client_ip"], json!(""));
        assert_eq!(ctx["request"]["form"], json!({}));

        let mut engine = TemplateEngine::new();
        let rendered = engine
            .render_text("${request.body}|${request.raw_body}", &ctx)
            .expect("render non-json body");
        assert_eq!(rendered, "<xml>ok</xml>|<xml>ok</xml>");
    }

    #[test]
    fn empty_body_yields_null_body_and_empty_raw_body() {
        let ctx = build_template_context(&TemplateRequestContext {
            method: "GET".to_owned(),
            path: "/health".to_owned(),
            raw_body: Some(String::new()),
            ..TemplateRequestContext::default()
        });

        assert_eq!(ctx["request"]["body"], Value::Null);
        assert_eq!(ctx["request"]["raw_body"], json!(""));
        assert_eq!(ctx["body"], Value::Null);
        assert_eq!(ctx["raw_body"], json!(""));
    }

    #[test]
    fn urlencoded_headers_auto_parse_request_form() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_owned(),
            "Application/X-WWW-Form-Urlencoded; charset=utf-8".to_owned(),
        );
        let ctx = build_template_context(&TemplateRequestContext {
            method: "POST".to_owned(),
            path: "/submit".to_owned(),
            headers,
            raw_body: Some("a=1&name=hello+world&cn=%E4%B8%AD%E6%96%87&a=2".to_owned()),
            ..TemplateRequestContext::default()
        });

        let mut engine = TemplateEngine::new();
        let rendered = engine
            .render_json(
                &json!({
                    "a": "${request.form.a}",
                    "name": "${request.form.name}",
                    "cn": "${request.form.cn}"
                }),
                &ctx,
            )
            .expect("render urlencoded form");
        assert_eq!(
            rendered,
            json!({
                "a": "2",
                "name": "hello world",
                "cn": "中文"
            })
        );
    }

    #[test]
    fn client_ip_extraction_respects_priority() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Real-IP".to_owned(), "10.0.0.2".to_owned());
        headers.insert(
            "X-Forwarded-For".to_owned(),
            " 198.51.100.1 , 10.0.0.1 ".to_owned(),
        );
        assert_eq!(
            extract_client_ip_from_headers(&headers, Some("127.0.0.1")).as_deref(),
            Some("198.51.100.1")
        );

        headers.remove("X-Forwarded-For");
        assert_eq!(
            extract_client_ip_from_headers(&headers, Some("127.0.0.1")).as_deref(),
            Some("10.0.0.2")
        );

        headers.remove("X-Real-IP");
        assert_eq!(
            extract_client_ip_from_headers(&headers, Some("127.0.0.1")).as_deref(),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn env_field_populates_top_level_env_isolated_from_vars() {
        let mut env = serde_json::Map::new();
        env.insert("BASE_URL".to_owned(), json!("https://api.example.com"));
        let mut vars = BTreeMap::new();
        vars.insert("global".to_owned(), json!({ "app": "mengdeck" }));

        let ctx = build_template_context(&TemplateRequestContext {
            env,
            vars,
            ..TemplateRequestContext::default()
        });

        assert_eq!(ctx["env"]["BASE_URL"], json!("https://api.example.com"));
        assert!(ctx["vars"].get("BASE_URL").is_none());
        assert_eq!(ctx["vars"]["global"]["app"], json!("mengdeck"));
    }
}
