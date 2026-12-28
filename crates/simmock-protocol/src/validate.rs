//! Contract and secret-hygiene validators for SimMock envelopes.

use std::collections::BTreeSet;

use serde_json::Value;
use simmock_template::BilingualError;

use crate::model::{
    bank_var_symbol, BankSpec, EnvironmentSpec, LoadReportEnvelope, PersonalSpaceEnvelope,
    ScenarioStepSpec, SimMockProjectEnvelope, BANK_SET_RESERVED_SLUGS, LOAD_REPORT_FORMAT,
    PROJECT_FORMAT,
};

/// Canonical contract validation error type for `simmock-protocol`.
pub type ProtocolError = BilingualError;

/// Unified error code when plaintext credentials appear in persisted or synced payloads.
pub const ERR_SECRET_PLAINTEXT_FORBIDDEN: &str = "protocol.secret_plaintext_forbidden";
/// Unified error code for invalid bank variable set slugs.
pub const ERR_INVALID_BANK_SET_SLUG: &str = "protocol.invalid_bank_set_slug";
/// Unified error code for invalid bank variable template symbols.
pub const ERR_INVALID_BANK_VAR_SYMBOL: &str = "protocol.invalid_bank_var_symbol";
/// Unified error code for duplicate bank variable keys or symbols within the same set.
pub const ERR_DUPLICATE_BANK_VAR: &str = "protocol.duplicate_bank_var";
/// Unified error code for duplicate bank operation keys within the same set.
pub const ERR_DUPLICATE_BANK_OP: &str = "protocol.duplicate_bank_op";
/// Unified error code for invalid or reserved project codes.
pub const ERR_INVALID_PROJECT_CODE: &str = "protocol.invalid_project_code";
/// Unified error code when attempting to delete or mutate an immutable built-in set.
pub const ERR_BUILTIN_SET_IMMUTABLE: &str = "bank.builtin_set_immutable";
/// Unified error code for invalid server-side scenario/request step specifications.
pub const ERR_INVALID_STEP_SPEC: &str = "server.invalid_step_spec";
/// Unified error code when desktop sync targets a mismatched remote server identity.
pub const ERR_REMOTE_SERVER_MISMATCH: &str = "desktop.remote_server_mismatch";
/// Unified error code when incremental sync omits required base revision/hashes.
pub const ERR_SYNC_BASE_REQUIRED: &str = "server.sync_base_required";
/// Unified error code when sync deletes exceed confirmation threshold without confirmation.
pub const ERR_SYNC_CONFIRM_DELETES_REQUIRED: &str = "server.sync_confirm_deletes_required";
/// Unified error code when force-replacing personal space without explicit confirmation.
pub const ERR_SYNC_CONFIRM_REPLACE_REQUIRED: &str = "server.sync_confirm_replace_required";
/// Unified error code for three-way sync conflicts requiring explicit resolution.
pub const ERR_SYNC_CONFLICT: &str = "server.sync_conflict";
/// Unified error code when OS keychain/secret store is locked or unavailable on desktop.
pub const ERR_KEYCHAIN_LOCKED: &str = "desktop.keychain_locked";

const ALLOWED_SECRET_REF_SCHEMES: [&str; 4] = [
    "keychain://",
    "server-preset://",
    "env://",
    "vault://",
];

const FORBIDDEN_DATASOURCE_SECRET_KEYS: [&str; 8] = [
    "password",
    "passwd",
    "plaintext_password",
    "password_plain",
    "secret",
    "connection_string",
    "dsn",
    "token",
];

const FORBIDDEN_ENV_KEYS: [&str; 6] = [
    "secret_values",
    "secrets_ciphertext",
    "password",
    "passwd",
    "secret",
    "token",
];

const FORBIDDEN_ENV_VAR_KEYS: [&str; 6] = [
    "value",
    "secret",
    "password",
    "passwd",
    "secrets_ciphertext",
    "plaintext",
];

const FORBIDDEN_BANK_VAR_KEYS: [&str; 6] = [
    "secret",
    "password",
    "passwd",
    "secrets_ciphertext",
    "plaintext",
    "token",
];

const FORBIDDEN_AUTH_EXTRA_KEYS: [&str; 3] = ["secret", "secrets_ciphertext", "plaintext"];

const REQUEST_SENSITIVE_KEY_NAMES: [&str; 8] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-simmock-token",
    "x-auth-token",
    "x-access-token",
];

const REQUEST_SENSITIVE_KEY_SUBSTRINGS: [&str; 8] = [
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "api-key",
    "api_key",
    "apikey",
];

const AUTH_SCHEME_PREFIXES: [&str; 5] = ["bearer", "basic", "token", "apikey", "digest"];

fn secret_plaintext_forbidden(zh: impl Into<String>, en: impl Into<String>) -> ProtocolError {
    ProtocolError::new("protocol.secret_plaintext_forbidden", zh, en)
}

/// Returns `true` when `key` looks like a sensitive request header, metadata, or query key.
#[must_use]
pub fn is_sensitive_request_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    REQUEST_SENSITIVE_KEY_NAMES.contains(&lower.as_str())
        || REQUEST_SENSITIVE_KEY_SUBSTRINGS
            .iter()
            .any(|needle| lower.contains(needle))
}

fn is_safe_var_ref_expr(raw: &str) -> bool {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let Some(root) = parts.next() else {
        return false;
    };
    let Some(first) = parts.next() else {
        return false;
    };
    let second = parts.next();
    if parts.next().is_some() {
        return false;
    }
    match (root, second) {
        ("env", None) | ("vars", None) | ("secrets", None) => is_template_ident(first),
        ("vars", Some(key)) | ("secrets", Some(key)) => {
            is_template_ident(first) && is_template_ident(key)
        }
        _ => false,
    }
}

/// Removes only safe `${...}` / `{{ ... }}` variable references in a single `O(n)` pass.
///
/// Allowed forms are `env.<ident>`, `vars.<ident>`, `vars.<ident>.<ident>`,
/// `secrets.<ident>`, and `secrets.<ident>.<ident>` with ASCII identifiers
/// `[A-Za-z_][A-Za-z0-9_]*`. Any other expression is preserved verbatim so plaintext
/// credentials wrapped in template syntax cannot bypass secret scanning.
#[must_use]
pub fn strip_template_placeholders(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if i + 1 < len && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let mut j = i + 2;
            while j < len && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.')) {
                j += 1;
            }
            if j < len && bytes[j] == b'}' && is_safe_var_ref_expr(&input[i + 2..j]) {
                i = j + 1;
                continue;
            }
            // Advance straight to the stop index without backtracking so repeated `${` stays O(n).
            out.push_str(&input[i..j]);
            i = j;
            continue;
        }

        if i + 1 < len && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let mut j = i + 2;
            while j < len
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'_' | b'.')
                    || bytes[j].is_ascii_whitespace())
            {
                j += 1;
            }
            if j + 1 < len
                && bytes[j] == b'}'
                && bytes[j + 1] == b'}'
                && is_safe_var_ref_expr(&input[i + 2..j])
            {
                i = j + 2;
                continue;
            }
            // Advance straight to the stop index without backtracking so repeated `{{` stays O(n).
            out.push_str(&input[i..j]);
            i = j;
            continue;
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Strips repeated leading authentication scheme prefixes (such as `Bearer`, `Basic`,
/// `Token`, `ApiKey`, or `Digest`) and surrounding whitespace.
#[must_use]
pub fn strip_auth_scheme_prefixes(input: &str) -> String {
    let mut current = input.trim_start();
    loop {
        let lower = current.to_ascii_lowercase();
        let mut matched_len = None;
        for scheme in AUTH_SCHEME_PREFIXES {
            if let Some(after) = lower.strip_prefix(scheme) {
                if after.is_empty() || after.starts_with(char::is_whitespace) {
                    matched_len = Some(scheme.len());
                    break;
                }
            }
        }
        let Some(len) = matched_len else {
            break;
        };
        current = current[len..].trim_start();
    }
    current.trim().to_string()
}

fn contains_raw_prefixed_token(input: &str, prefix: &str) -> bool {
    let bytes = input.as_bytes();
    let plen = prefix.len();
    let mut i = 0;
    while i + plen + 4 <= bytes.len() {
        if input[i..].starts_with(prefix) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut end = i + plen;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'.' | b'_' | b'-'))
                {
                    end += 1;
                }
                if end - (i + plen) >= 4 {
                    return true;
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
    }
    false
}

/// Returns `true` when `s` contains a raw `smp_` or `smu_` token literal.
#[must_use]
pub fn contains_smp_or_smu_token_in_str(s: &str) -> bool {
    contains_raw_prefixed_token(s, "smp_") || contains_raw_prefixed_token(s, "smu_")
}

/// Recursively checks JSON keys and string values for raw `smp_` or `smu_` token literals.
#[must_use]
pub fn contains_smp_or_smu_token_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => contains_smp_or_smu_token_in_str(s),
        Value::Array(items) => items.iter().any(contains_smp_or_smu_token_in_json),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_smp_or_smu_token_in_str(k) || contains_smp_or_smu_token_in_json(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Returns `true` when `s` contains a PEM private key marker block.
#[must_use]
pub fn contains_pem_private_key_in_str(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----")
}

/// Recursively checks JSON keys and string values for PEM private key marker blocks.
#[must_use]
pub fn contains_pem_private_key_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => contains_pem_private_key_in_str(s),
        Value::Array(items) => items.iter().any(contains_pem_private_key_in_json),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_pem_private_key_in_str(k) || contains_pem_private_key_in_json(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Returns `true` when `text` contains a `Bearer <token>` literal whose token is not
/// removed by [`strip_template_placeholders`].
///
/// Leading single or double quotes after `Bearer ` are stripped before token extraction
/// so bare quoted literals such as `Bearer 'sk_live_123'` and `Bearer "sk_live_123"`
/// are detected alongside unquoted and unsafe template-wrapped literals.
#[must_use]
pub fn has_non_templated_bearer_literal(text: &str) -> bool {
    let stripped = strip_template_placeholders(text);
    let lower = stripped.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 7 <= bytes.len() {
        if lower[i..].starts_with("bearer") {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = &lower[i + 6..];
            if prev_ok && after.starts_with(char::is_whitespace) {
                let tail = after.trim_start().trim_start_matches(['"', '\'']);
                let token = tail
                    .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                    .next()
                    .unwrap_or("");
                if !token.is_empty() {
                    return true;
                }
            }
        }
        let Some(ch) = lower[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
    }
    false
}

fn contains_bearer_literal_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => has_non_templated_bearer_literal(s),
        Value::Array(items) => items.iter().any(contains_bearer_literal_in_json),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| has_non_templated_bearer_literal(k) || contains_bearer_literal_in_json(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn validate_sensitive_kv_entry(
    req_id: &str,
    section_zh: &str,
    section_en: &str,
    key: &str,
    is_secret: bool,
    val: &Value,
) -> Result<(), ProtocolError> {
    if is_secret || is_sensitive_request_key(key) {
        match val {
            Value::Null => {}
            Value::String(s) => {
                let stripped = strip_template_placeholders(s);
                let literal = strip_auth_scheme_prefixes(&stripped);
                if !literal.is_empty() {
                    return Err(secret_plaintext_forbidden(
                        format!(
                            "个人请求 `{req_id}` 的敏感{section_zh} `{}` 包含明文凭据，请改用 `${{env.*}}`、`${{vars.*}}` 或 `{{{{ vars.* }}}}` 变量占位符",
                            key.trim()
                        ),
                        format!(
                            "Sensitive {section_en} `{}` in personal request `{req_id}` contains a plaintext secret; use `${{env.*}}`, `${{vars.*}}`, or `{{{{ vars.* }}}}` placeholders instead",
                            key.trim()
                        ),
                    ));
                }
            }
            _ => {
                return Err(secret_plaintext_forbidden(
                    format!(
                        "个人请求 `{req_id}` 的敏感{section_zh} `{}` 包含非占位符明文凭据",
                        key.trim()
                    ),
                    format!(
                        "Sensitive {section_en} `{}` in personal request `{req_id}` contains a non-placeholder plaintext secret",
                        key.trim()
                    ),
                ));
            }
        }
    }

    if let Some(s) = val.as_str() {
        if has_non_templated_bearer_literal(s) {
            return Err(secret_plaintext_forbidden(
                format!(
                    "个人请求 `{req_id}` 的{section_zh}包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 变量占位符"
                ),
                format!(
                    "Plaintext `Bearer` token detected in {section_en} of personal request `{req_id}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                ),
            ));
        }
    }

    Ok(())
}

fn validate_sensitive_kv_json(
    req_id: &str,
    section_zh: &str,
    section_en: &str,
    value: &Value,
) -> Result<(), ProtocolError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                validate_sensitive_kv_entry(req_id, section_zh, section_en, k, false, v)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let key = obj.get("key").and_then(Value::as_str).unwrap_or("");
                let is_secret = obj.get("is_secret").and_then(Value::as_bool).unwrap_or(false);
                if let Some(val) = obj.get("value") {
                    validate_sensitive_kv_entry(req_id, section_zh, section_en, key, is_secret, val)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Inspects raw personal space JSON before typed deserialization so plaintext tokens,
/// PEM private keys, forbidden credential keys, and non-templated auth literals are
/// rejected without ever echoing secret values in error messages.
pub fn validate_personal_space_json_secrets(raw: &Value) -> Result<(), ProtocolError> {
    // Run global token and PEM scans first so a secret placed inside a datasource name/key,
    // header key, or request identifier can never be echoed by downstream field checks.
    if contains_smp_or_smu_token_in_json(raw) {
        return Err(secret_plaintext_forbidden(
            "个人空间数据中检测到明文 `smp_` 或 `smu_` 令牌，请改用 `${env.*}` 或 `${vars.*}` 占位符",
            "Plaintext `smp_` or `smu_` token detected in personal space payload; use `${env.*}` or `${vars.*}` placeholders instead",
        ));
    }
    if contains_pem_private_key_in_json(raw) {
        return Err(secret_plaintext_forbidden(
            "个人空间数据中检测到 PEM 私钥明文",
            "Plaintext PEM private key detected in personal space payload",
        ));
    }

    validate_project_json_secrets(raw)?;

    if let Some(envs) = raw.get("environments").and_then(Value::as_array) {
        for (idx, item) in envs.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let slug = obj
                .get("slug")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("environments[{idx}]"));
            for key in obj.keys() {
                if FORBIDDEN_ENV_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                    return Err(secret_plaintext_forbidden(
                        format!("个人环境 `{slug}` 包含禁止字段 `{key}`"),
                        format!("Personal environment `{slug}` contains forbidden field `{key}`"),
                    ));
                }
            }
            if let Some(vars) = obj.get("variables").and_then(Value::as_array) {
                for var in vars {
                    let Some(var_obj) = var.as_object() else {
                        continue;
                    };
                    for key in var_obj.keys() {
                        if FORBIDDEN_ENV_VAR_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                            return Err(secret_plaintext_forbidden(
                                format!("个人环境 `{slug}` 变量包含禁止字段 `{key}`"),
                                format!(
                                    "Personal environment `{slug}` variable contains forbidden field `{key}`"
                                ),
                            ));
                        }
                    }
                    let is_secret = var_obj
                        .get("is_secret")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if let Some(default_val) = var_obj.get("default_value") {
                        if is_secret && !default_val.is_null() {
                            return Err(secret_plaintext_forbidden(
                                format!("个人环境 `{slug}` 密钥变量包含明文 default_value"),
                                format!(
                                    "Secret variable in personal environment `{slug}` must not carry a plaintext default_value"
                                ),
                            ));
                        }
                        if !is_secret && contains_bearer_literal_in_json(default_val) {
                            return Err(secret_plaintext_forbidden(
                                format!("个人环境 `{slug}` 变量包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 变量占位符"),
                                format!(
                                    "Plaintext `Bearer` token detected in personal environment `{slug}` variable; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(sets) = raw
        .get("bank")
        .and_then(|b| b.get("sets"))
        .and_then(Value::as_array)
    {
        for (idx, set_val) in sets.iter().enumerate() {
            let Some(set_obj) = set_val.as_object() else {
                continue;
            };
            let slug = set_obj
                .get("slug")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("bank.sets[{idx}]"));
            if let Some(vars) = set_obj.get("variables").and_then(Value::as_array) {
                for var in vars {
                    let Some(var_obj) = var.as_object() else {
                        continue;
                    };
                    for key in var_obj.keys() {
                        if FORBIDDEN_BANK_VAR_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                            return Err(secret_plaintext_forbidden(
                                format!("个人变量集 `{slug}` 变量包含禁止字段 `{key}`"),
                                format!(
                                    "Personal bank set `{slug}` variable contains forbidden field `{key}`"
                                ),
                            ));
                        }
                    }
                    let is_secret = var_obj
                        .get("is_secret")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if let Some(val) = var_obj.get("value") {
                        if is_secret && !val.is_null() {
                            return Err(secret_plaintext_forbidden(
                                format!("个人变量集 `{slug}` 密钥变量包含明文 value"),
                                format!(
                                    "Secret variable in personal bank set `{slug}` must not carry a plaintext value"
                                ),
                            ));
                        }
                        if !is_secret && contains_bearer_literal_in_json(val) {
                            return Err(secret_plaintext_forbidden(
                                format!("个人变量集 `{slug}` 变量包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 变量占位符"),
                                format!(
                                    "Plaintext `Bearer` token detected in personal bank set `{slug}` variable; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(reqs) = raw.get("requests").and_then(Value::as_array) {
        for (idx, req_val) in reqs.iter().enumerate() {
            let req_id = req_val
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("requests[{idx}]"));

            if let Some(auth_obj) = req_val.get("auth").and_then(Value::as_object) {
                for key in auth_obj.keys() {
                    if FORBIDDEN_AUTH_EXTRA_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                        return Err(secret_plaintext_forbidden(
                            format!("个人请求 `{req_id}` 鉴权配置包含禁止字段 `{key}`"),
                            format!(
                                "Personal request `{req_id}` auth contains forbidden field `{key}`"
                            ),
                        ));
                    }
                }
            }

            for (field, section_zh, section_en) in [
                ("headers", "请求头", "header"),
                ("grpc_metadata", "gRPC 元数据", "gRPC metadata"),
                ("query", "Query 参数", "query parameter"),
                ("params", "Query 参数", "query parameter"),
            ] {
                if let Some(kv_val) = req_val.get(field) {
                    validate_sensitive_kv_json(&req_id, section_zh, section_en, kv_val)?;
                }
            }

            for (field, field_zh, field_en) in [
                ("url", "URL", "URL"),
                ("body", "请求体", "body"),
                ("body_text", "请求体", "body"),
                ("graphql_variables", "GraphQL 变量", "GraphQL variables"),
                ("grpc_message_json", "gRPC 消息体", "gRPC message"),
                ("ws_send_text", "WebSocket 消息", "WebSocket payload"),
            ] {
                if let Some(text) = req_val.get(field).and_then(Value::as_str) {
                    if has_non_templated_bearer_literal(text) {
                        return Err(secret_plaintext_forbidden(
                            format!(
                                "个人请求 `{req_id}` 的{field_zh}包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 变量占位符"
                            ),
                            format!(
                                "Plaintext `Bearer` token detected in {field_en} of personal request `{req_id}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                            ),
                        ));
                    }
                }
            }

            for (field, field_zh, field_en) in [
                ("pre_steps", "前置步骤", "pre_steps"),
                ("post_steps", "后置步骤", "post_steps"),
            ] {
                if let Some(steps_val) = req_val.get(field) {
                    if contains_bearer_literal_in_json(steps_val) {
                        return Err(secret_plaintext_forbidden(
                            format!(
                                "个人请求 `{req_id}` 的{field_zh}包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 变量占位符"
                            ),
                            format!(
                                "Plaintext `Bearer` token detected in {field_en} of personal request `{req_id}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                            ),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

fn has_inline_uri_credentials(raw_ref: &str) -> bool {
    let Some((_, after_scheme)) = raw_ref.split_once("://") else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let Some((userinfo, _host)) = authority.rsplit_once('@') else {
        return false;
    };
    userinfo.contains(':')
}

/// Inspects raw project JSON before typed deserialization so unauthorized plaintext
/// credential keys on `bank.datasources[]` cannot be silently ignored by Serde.
pub fn validate_project_json_secrets(raw: &Value) -> Result<(), BilingualError> {
    let Some(datasources) = raw
        .get("bank")
        .and_then(|bank| bank.get("datasources"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    for (idx, item) in datasources.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ds_name = obj
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                obj.get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("datasources[{idx}]"));

        for key in obj.keys() {
            let normalized = key.to_ascii_lowercase();
            if FORBIDDEN_DATASOURCE_SECRET_KEYS.contains(&normalized.as_str()) {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "数据源 `{ds_name}` 包含未受保护的明文凭据字段 `{key}`，请改用 secret_ref 引用凭据"
                    ),
                    format!(
                        "Datasource `{ds_name}` contains forbidden plaintext credential field `{key}`; use secret_ref instead"
                    ),
                ));
            }
        }
    }

    Ok(())
}

fn is_template_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn validate_steps_target_sets(steps: &[ScenarioStepSpec]) -> Result<(), ProtocolError> {
    for step in steps {
        if let Some(slug) = step.target_set_slug.as_deref() {
            validate_bank_set_slug(slug)?;
        }
        if let Some(slug) = step.operation_set_slug.as_deref() {
            validate_bank_set_slug(slug)?;
        }
        for rule in &step.extract {
            if let Some(slug) = rule.target_set_slug.as_deref() {
                validate_bank_set_slug(slug)?;
            }
        }
    }
    Ok(())
}

/// Validates that a bank variable template symbol matches `^[a-zA-Z_][a-zA-Z0-9_]*$` (length 1..=64).
pub fn validate_bank_var_symbol(symbol: &str) -> Result<(), ProtocolError> {
    let bytes = symbol.as_bytes();
    let valid_format = (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid_format {
        return Err(ProtocolError::new(
            ERR_INVALID_BANK_VAR_SYMBOL,
            format!("变量符号 `{symbol}` 非法，仅允许匹配 ^[a-zA-Z_][a-zA-Z0-9_]*$（长度 1..=64）"),
            format!(
                "Invalid bank variable symbol `{symbol}`; must match ^[a-zA-Z_][a-zA-Z0-9_]*$ (length 1..=64)"
            ),
        ));
    }
    Ok(())
}

/// Validates that a variable set slug matches `^[a-z_][a-z0-9_]*$` and is not a
/// reserved top-level template namespace.
///
/// `"global"` is permitted here for built-in set validation; callers remain responsible
/// for preventing duplicate `"global"` sets or deleting `is_builtin = true` sets.
pub fn validate_bank_set_slug(slug: &str) -> Result<(), ProtocolError> {
    let bytes = slug.as_bytes();
    let valid_format = !bytes.is_empty()
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');

    if !valid_format {
        return Err(ProtocolError::new(
            "protocol.invalid_bank_set_slug",
            format!("变量集 slug `{slug}` 非法，仅允许匹配 ^[a-z_][a-z0-9_]*$"),
            format!("Invalid bank variable set slug `{slug}`; must match ^[a-z_][a-z0-9_]*$"),
        ));
    }

    if BANK_SET_RESERVED_SLUGS.contains(&slug) {
        return Err(ProtocolError::new(
            "protocol.invalid_bank_set_slug",
            format!("变量集 slug `{slug}` 属于保留命名空间，禁止使用"),
            format!("Bank variable set slug `{slug}` is a reserved namespace and cannot be used"),
        ));
    }

    Ok(())
}

fn validate_environment_secrets(environments: &[EnvironmentSpec]) -> Result<(), ProtocolError> {
    for env in environments {
        for var in &env.variables {
            if var.is_secret && var.default_value.is_some() {
                return Err(ProtocolError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "环境变量 `{}.{}` 标记为密钥，禁止包含明文 default_value",
                        env.slug, var.key
                    ),
                    format!(
                        "Environment variable `{}.{}` is marked as secret and must not carry a plaintext default_value",
                        env.slug, var.key
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Validates bank variable set slugs, built-in invariants, variable symbols, per-set
/// uniqueness (`var.key`, `bank_var_symbol(var)`, and `op.key`), and secret hygiene.
/// Duplicate `op.key` values across *different* variable sets are intentionally allowed.
pub fn validate_bank_spec(bank: &BankSpec) -> Result<(), ProtocolError> {
    let mut seen_slugs = BTreeSet::new();
    for set in &bank.sets {
        validate_bank_set_slug(&set.slug)?;
        if (set.slug == "global") != set.is_builtin {
            return Err(ProtocolError::new(
                "protocol.invalid_bank_set_builtin",
                format!(
                    "变量集 `{}` 的 is_builtin（{}）与内置名称 `global` 不一致",
                    set.slug, set.is_builtin
                ),
                format!(
                    "Bank variable set `{}` has is_builtin={} which violates the builtin `global` invariant",
                    set.slug, set.is_builtin
                ),
            ));
        }
        if !seen_slugs.insert(set.slug.as_str()) {
            return Err(ProtocolError::new(
                "protocol.duplicate_bank_set_slug",
                format!("检测到重复的变量集 slug：`{}`", set.slug),
                format!("Duplicate bank variable set slug detected: `{}`", set.slug),
            ));
        }
        let mut seen_var_keys = BTreeSet::new();
        let mut seen_var_symbols = BTreeSet::new();
        for var in &set.variables {
            let symbol = bank_var_symbol(var);
            validate_bank_var_symbol(symbol)?;
            let var_key = var.key.trim();
            if !seen_var_keys.insert(var_key) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_VAR,
                    format!("变量集 `{}` 内检测到重复的变量 key：`{var_key}`", set.slug),
                    format!(
                        "Duplicate bank variable key `{var_key}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
            if !seen_var_symbols.insert(symbol) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_VAR,
                    format!("变量集 `{}` 内检测到重复的变量符号：`{symbol}`", set.slug),
                    format!(
                        "Duplicate bank variable symbol `{symbol}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
            if var.is_secret && var.value.is_some() {
                return Err(ProtocolError::new(
                    ERR_SECRET_PLAINTEXT_FORBIDDEN,
                    format!(
                        "数据银行变量 `{}.{}` 标记为密钥，禁止包含明文 value",
                        set.slug, var.key
                    ),
                    format!(
                        "Bank variable `{}.{}` is marked as secret and must not carry a plaintext value",
                        set.slug, var.key
                    ),
                ));
            }
        }
        let mut seen_op_keys = BTreeSet::new();
        for op in &set.operations {
            let op_key = op.key.trim();
            if !seen_op_keys.insert(op_key) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_OP,
                    format!("变量集 `{}` 内检测到重复的操作 key：`{op_key}`", set.slug),
                    format!(
                        "Duplicate bank operation key `{op_key}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
            for rule in &op.capture_rules {
                if let Some(slug) = rule.target_set_slug.as_deref() {
                    validate_bank_set_slug(slug)?;
                }
            }
        }
    }

    for ds in &bank.datasources {
        if let Some(raw_ref) = &ds.secret_ref {
            if raw_ref.trim().is_empty() {
                return Err(ProtocolError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("数据源 `{}` 的 secret_ref 不能为空白字符串", ds.key),
                    format!(
                        "Datasource `{}` secret_ref must not be empty or whitespace-only",
                        ds.key
                    ),
                ));
            }
            if has_inline_uri_credentials(raw_ref) {
                return Err(ProtocolError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "数据源 `{}` 的 secret_ref 禁止内联明文凭据 URI",
                        ds.key
                    ),
                    format!(
                        "Datasource `{}` secret_ref must not contain inline URI credentials (user:pass@)",
                        ds.key
                    ),
                ));
            }
            let matched_scheme = ALLOWED_SECRET_REF_SCHEMES
                .iter()
                .find(|scheme| raw_ref.starts_with(**scheme));
            match matched_scheme {
                Some(scheme) if !raw_ref[scheme.len()..].trim().is_empty() => {}
                _ => {
                    return Err(ProtocolError::new(
                        "protocol.secret_plaintext_forbidden",
                        format!(
                            "数据源 `{}` 的 secret_ref 必须以受支持的密钥引用协议前缀开头（keychain://、server-preset://、env://、vault://），禁止直接填写明文",
                            ds.key
                        ),
                        format!(
                            "Datasource `{}` secret_ref must start with a recognized scheme (keychain://, server-preset://, env://, vault://); unreferenced plaintext values are forbidden",
                            ds.key
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn validate_bank_secrets(bank: &BankSpec) -> Result<(), ProtocolError> {
    validate_bank_spec(bank)
}

fn validate_auth_credential_ref(
    request_id: &str,
    field: &str,
    value: Option<&str>,
) -> Result<(), ProtocolError> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Some(expr) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let parts: Vec<&str> = expr.split('.').collect();
        match parts.as_slice() {
            ["env", key] if is_template_ident(key) => return Ok(()),
            ["vars", key] if is_template_ident(key) => return Ok(()),
            ["vars", set_slug, key] if is_template_ident(key) => {
                validate_bank_set_slug(set_slug)?;
                return Ok(());
            }
            _ => {}
        }
    }
    Err(ProtocolError::new(
        "protocol.secret_plaintext_forbidden",
        format!(
            "个人请求 `{request_id}` 的鉴权字段 `{field}` 禁止保存明文凭据，请改用 ${{env.*}} 或 ${{vars.*}} 引用"
        ),
        format!(
            "Personal request `{request_id}` auth field `{field}` must not contain plaintext credentials; use ${{env.*}} or ${{vars.*}} references"
        ),
    ))
}

/// Validates that a [`SimMockProjectEnvelope`] uses the canonical `"simmock-project"`
/// format marker, valid unique bank variable set slugs, and zero plaintext secrets in
/// environment variables, bank variables, or datasource `secret_ref` entries.
pub fn validate_project_secrets(project: &SimMockProjectEnvelope) -> Result<(), ProtocolError> {
    if project.format != PROJECT_FORMAT {
        return Err(ProtocolError::new(
            "protocol.invalid_format",
            format!(
                "项目契约 format 非法：期望 `{PROJECT_FORMAT}`，实际为 `{}`",
                project.format
            ),
            format!(
                "Invalid project contract format: expected `{PROJECT_FORMAT}`, got `{}`",
                project.format
            ),
        ));
    }

    validate_environment_secrets(&project.environments)?;
    validate_bank_secrets(&project.bank)?;
    for api in &project.apis {
        validate_steps_target_sets(&api.pre_steps)?;
        validate_steps_target_sets(&api.post_steps)?;
        for ex in &api.examples {
            validate_steps_target_sets(&ex.pre_steps)?;
        }
    }
    for scenario in &project.scenarios {
        validate_steps_target_sets(&scenario.setup_steps)?;
        validate_steps_target_sets(&scenario.main_steps)?;
        validate_steps_target_sets(&scenario.teardown_steps)?;
    }
    Ok(())
}

/// Validates that a [`PersonalSpaceEnvelope`] contains zero plaintext secrets in
/// saved request authentication credentials, environment variables, bank variables,
/// or datasource `secret_ref` entries, and that all bank variable set slugs are valid.
pub fn validate_personal_space_secrets(space: &PersonalSpaceEnvelope) -> Result<(), ProtocolError> {
    for req in &space.requests {
        validate_auth_credential_ref(&req.id, "auth.token", req.auth.token.as_deref())?;
        validate_auth_credential_ref(&req.id, "auth.password", req.auth.password.as_deref())?;
        validate_auth_credential_ref(
            &req.id,
            "auth.api_key_value",
            req.auth.api_key_value.as_deref(),
        )?;
        validate_steps_target_sets(&req.pre_steps)?;
        validate_steps_target_sets(&req.post_steps)?;
    }

    validate_environment_secrets(&space.environments)?;
    validate_bank_secrets(&space.bank)?;
    Ok(())
}

/// Strips device-local fields from a [`PersonalSpaceEnvelope`] before syncing across devices.
pub fn sanitize_personal_space_for_sync(space: &mut PersonalSpaceEnvelope) {
    for req in &mut space.requests {
        req.binary_file_path = None;
    }
}

/// Validates that a [`LoadReportEnvelope`] carries the canonical `"simmock-load-report"`
/// format marker.
pub fn validate_load_report(report: &LoadReportEnvelope) -> Result<(), BilingualError> {
    if report.format != LOAD_REPORT_FORMAT {
        return Err(BilingualError::new(
            "protocol.invalid_format",
            format!(
                "压测报告 format 非法：期望 `{LOAD_REPORT_FORMAT}`，实际为 `{}`",
                report.format
            ),
            format!(
                "Invalid load report format: expected `{LOAD_REPORT_FORMAT}`, got `{}`",
                report.format
            ),
        ));
    }

    Ok(())
}
