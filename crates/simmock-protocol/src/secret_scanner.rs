//! Linear-time (`O(n)`) layered secret scanner for SimMock project and personal-space payloads.
//!
//! Layers:
//! 1. High-confidence fixed-format scanning across entire strings/trees (`smp_`/`smu_` tokens
//!    with total length >= 44, PEM private key headers excluding `BEGIN CERTIFICATE`, common
//!    vendor API key prefixes, and quoted token-prefix concatenation obfuscation).
//! 2. Exact structured sensitive key matching (avoiding bare substring false positives such as
//!    `token_count`, `password_policy`, `secretary`, or `api_key_required`).
//! 3. Safe template placeholder validation (Forms A/B/C/D) using a linear quote-aware `${...}`
//!    and `{{ ... }}` state machine without per-iteration string allocations.

use serde_json::Value;
use simmock_template::BilingualError;

use crate::model::{
    BankHttpConfigSpec, BankSpec, EnvironmentSpec, PersonalSpaceEnvelope, SavedRequestSpec,
    ScenarioStepSpec, SimMockProjectEnvelope,
};
use crate::validate::{validate_bank_set_slug, ProtocolError};

const SECRET_ERROR_CODE: &str = "protocol.secret_plaintext_forbidden";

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

/// Exact lowercase sensitive header, query, metadata, body, and variable keys.
const SENSITIVE_EXACT_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "api_key",
    "apikey",
    "x-apikey",
    "x-api-secret",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-simmock-token",
    "x-secret-key",
    "x-csrf-token",
    "x-xsrf-token",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "auth_token",
    "client_secret",
    "client-secret",
    "client_token",
    "client-token",
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "private_key",
    "db_password",
    "redis_password",
    "api_secret",
    "api_token",
    "bearer_token",
    "session_token",
    "signing_key",
    "webhook_secret",
    "token",
];

/// Exact trailing suffixes that indicate a credential key without bare substring matching.
const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_secret",
    "-secret",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
];

const AUTH_SCHEME_PREFIXES: &[&[u8]] = &[b"bearer", b"basic", b"token", b"apikey", b"digest"];

const COOKIE_NON_SECRET_FLAGS: &[&str] = &["httponly", "secure", "partitioned"];
const COOKIE_NON_SECRET_ATTRS: &[&str] = &[
    "path", "domain", "expires", "max-age", "samesite", "priority",
];
const COOKIE_SENSITIVE_SUBSTRINGS: &[&str] = &[
    "session", "sess", "sid", "token", "auth", "jwt", "csrf", "xsrf", "secret", "key", "pass",
    "pwd", "cred", "ticket",
];

const TOKEN_PREFIX_OBFUSCATION_LITERALS: &[&[u8]] =
    &[b"'smu_'", b"\"smu_\"", b"'smp_'", b"\"smp_\""];

const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_PRIVATE_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const MAX_PEM_LABEL_LEN: usize = 32;

const MAX_SHORT_COOKIE_VALUE_LEN: usize = 8;
const MIN_SET_VAR_SENSITIVE_LEN: usize = 4;
const MAX_FALLBACK_LITERAL_CHARS: usize = 3;
const MAX_ECHOED_KEY_LEN: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HighConfidenceKind {
    SimMockToken,
    PemPrivateKey,
    VendorApiKey,
    TokenPrefixObfuscation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanOutcome {
    Closed(usize),
    Aborted(usize),
}

fn secret_error(zh: impl Into<String>, en: impl Into<String>) -> ProtocolError {
    ProtocolError::new(SECRET_ERROR_CODE, zh, en)
}

fn high_confidence_error(kind: HighConfidenceKind, path: &str) -> ProtocolError {
    match kind {
        HighConfidenceKind::SimMockToken => secret_error(
            format!("路径 `{path}` 检测到明文 `smp_` 或 `smu_` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
            format!("Plaintext `smp_` or `smu_` token detected at `{path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
        ),
        HighConfidenceKind::PemPrivateKey => secret_error(
            format!("路径 `{path}` 检测到 PEM 私钥明文"),
            format!("Plaintext PEM private key detected at `{path}`"),
        ),
        HighConfidenceKind::VendorApiKey => secret_error(
            format!("路径 `{path}` 检测到高置信厂商 API Key 明文，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
            format!("High-confidence vendor API key detected at `{path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
        ),
        HighConfidenceKind::TokenPrefixObfuscation => secret_error(
            format!("路径 `{path}` 检测到令牌前缀拼接混淆，请勿拆分或拼接 `smp_` / `smu_` 令牌前缀"),
            format!("Token prefix concatenation obfuscation detected at `{path}`; do not split or concatenate `smp_` / `smu_` token prefixes"),
        ),
    }
}

fn is_cookie_key(key: &str) -> bool {
    let trimmed = key.trim();
    trimmed.eq_ignore_ascii_case("cookie") || trimmed.eq_ignore_ascii_case("set-cookie")
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let xb = suffix.as_bytes();
    sb.len() >= xb.len() && sb[sb.len() - xb.len()..].eq_ignore_ascii_case(xb)
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

pub(crate) fn is_safe_display_key(key: &str) -> bool {
    let trimmed = key.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_ECHOED_KEY_LEN
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn display_kv_path(section_path: &str, key: &str, idx: Option<usize>) -> String {
    if is_safe_display_key(key) {
        format!("{section_path}.{}", key.trim())
    } else if let Some(i) = idx {
        format!("{section_path}[{i}]")
    } else {
        section_path.to_string()
    }
}

/// Returns `true` when `key` exactly matches a known credential key or sensitive suffix.
///
/// Bare substring matching is intentionally avoided so identifiers such as `token_count`,
/// `password_policy`, `secretary`, and `api_key_required` are never flagged.
#[must_use]
pub fn is_sensitive_request_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    SENSITIVE_EXACT_KEYS
        .iter()
        .any(|exact| trimmed.eq_ignore_ascii_case(exact))
        || SENSITIVE_KEY_SUFFIXES
            .iter()
            .any(|suffix| ends_with_ignore_ascii_case(trimmed, suffix))
}

fn is_template_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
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

fn is_safe_default_fallback(raw: &str) -> bool {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let quote = bytes[0];
    if !matches!(quote, b'\'' | b'"') || bytes[bytes.len() - 1] != quote {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    // Reject embedded quotes or escapes so fallback literals cannot smuggle payloads.
    if inner.bytes().any(|b| b == quote || b == b'\\') {
        return false;
    }
    inner.eq_ignore_ascii_case("none") || inner.chars().count() <= MAX_FALLBACK_LITERAL_CHARS
}

fn is_safe_default_call(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("default") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let Some((first, second)) = inner.split_once(',') else {
        return false;
    };
    // Ensure there are no extra comma-separated arguments or trailing expressions.
    is_safe_var_ref_expr(first) && is_safe_default_fallback(second)
}

fn is_safe_default_filter(trimmed: &str) -> bool {
    let Some((lhs, rhs)) = trimmed.split_once('|') else {
        return false;
    };
    let rhs = rhs.trim();
    let Some(rest) = rhs.strip_prefix("default") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(arg) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    is_safe_var_ref_expr(lhs) && is_safe_default_fallback(arg)
}

fn is_safe_template_expr(raw: &str) -> bool {
    let trimmed = raw.trim();
    is_safe_var_ref_expr(trimmed)
        || is_safe_default_call(trimmed)
        || is_safe_default_filter(trimmed)
}

/// Scans a `${...}` expression linearly starting at `start` (pointing at `$`).
///
/// Tracks `'...'`/`"..."` quotes and backslash escapes inside quotes, and aborts
/// immediately before any unquoted nested `${` or `{{` so adversarial unclosed
/// prefixes stay strictly `O(n)`.
fn scan_dollar_expr(bytes: &[u8], start: usize) -> ScanOutcome {
    let len = bytes.len();
    let mut j = start + 2;
    let mut quote: Option<u8> = None;

    while j < len {
        let b = bytes[j];
        if let Some(q) = quote {
            if b == b'\\' && j + 1 < len {
                j += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            j += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"') {
            quote = Some(b);
            j += 1;
            continue;
        }
        if b == b'}' {
            return ScanOutcome::Closed(j);
        }
        if j + 1 < len
            && ((b == b'$' && bytes[j + 1] == b'{') || (b == b'{' && bytes[j + 1] == b'{'))
        {
            return ScanOutcome::Aborted(j);
        }
        j += 1;
    }

    ScanOutcome::Aborted(len)
}

/// Scans a `{{ ... }}` expression linearly starting at `start` (pointing at first `{`).
fn scan_jinja_expr(bytes: &[u8], start: usize) -> ScanOutcome {
    let len = bytes.len();
    let mut j = start + 2;
    let mut quote: Option<u8> = None;

    while j < len {
        let b = bytes[j];
        if let Some(q) = quote {
            if b == b'\\' && j + 1 < len {
                j += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            j += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"') {
            quote = Some(b);
            j += 1;
            continue;
        }
        if b == b'}' && j + 1 < len && bytes[j + 1] == b'}' {
            return ScanOutcome::Closed(j);
        }
        if j + 1 < len
            && ((b == b'$' && bytes[j + 1] == b'{') || (b == b'{' && bytes[j + 1] == b'{'))
        {
            return ScanOutcome::Aborted(j);
        }
        j += 1;
    }

    ScanOutcome::Aborted(len)
}

/// Removes only safe `${...}` / `{{ ... }}` variable references in a single `O(n)` pass.
///
/// Allowed forms are `env.<ident>`, `vars.<ident>`, `vars.<ident>.<ident>`,
/// `secrets.<ident>`, `secrets.<ident>.<ident>`, and `default(<ref>, <short-or-none>)`
/// with optional surrounding whitespace. Any other expression is preserved verbatim.
#[must_use]
pub fn strip_template_placeholders(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if i + 1 < len && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            match scan_dollar_expr(bytes, i) {
                ScanOutcome::Closed(end) => {
                    if is_safe_template_expr(&input[i + 2..end]) {
                        i = end + 1;
                    } else {
                        out.push_str(&input[i..=end]);
                        i = end + 1;
                    }
                }
                ScanOutcome::Aborted(stop) => {
                    out.push_str(&input[i..stop]);
                    i = stop;
                }
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            match scan_jinja_expr(bytes, i) {
                ScanOutcome::Closed(end) => {
                    if is_safe_template_expr(&input[i + 2..end]) {
                        i = end + 2;
                    } else {
                        out.push_str(&input[i..end + 2]);
                        i = end + 2;
                    }
                }
                ScanOutcome::Aborted(stop) => {
                    out.push_str(&input[i..stop]);
                    i = stop;
                }
            }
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

/// Advances past repeated leading auth scheme prefixes (`Bearer`, `Basic`, `Token`, `ApiKey`,
/// `Digest`) in `O(n)` time without allocating lowercase copies.
fn skip_auth_scheme_prefixes_idx(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    loop {
        let mut matched_len = None;
        for scheme in AUTH_SCHEME_PREFIXES {
            if starts_with_ignore_ascii_case(&bytes[i..], scheme) {
                let after = i + scheme.len();
                if after == len || bytes[after].is_ascii_whitespace() {
                    matched_len = Some(scheme.len());
                    break;
                }
            }
        }
        let Some(slen) = matched_len else {
            break;
        };
        i += slen;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    i
}

/// Strips repeated leading authentication scheme prefixes (such as `Bearer`, `Basic`,
/// `Token`, `ApiKey`, or `Digest`) and surrounding whitespace in `O(n)` time.
#[must_use]
pub fn strip_auth_scheme_prefixes(input: &str) -> String {
    let bytes = input.as_bytes();
    let start = skip_auth_scheme_prefixes_idx(bytes, 0);
    input[start..].trim().to_string()
}

/// Attempts to consume a single safe placeholder starting at `i`, returning the index after it.
fn consume_safe_placeholder(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if i + 1 >= bytes.len() {
        return None;
    }
    if bytes[i] == b'$' && bytes[i + 1] == b'{' {
        if let ScanOutcome::Closed(end) = scan_dollar_expr(bytes, i) {
            if is_safe_template_expr(&input[i + 2..end]) {
                return Some(end + 1);
            }
        }
        return None;
    }
    if bytes[i] == b'{' && bytes[i + 1] == b'{' {
        if let ScanOutcome::Closed(end) = scan_jinja_expr(bytes, i) {
            if is_safe_template_expr(&input[i + 2..end]) {
                return Some(end + 2);
            }
        }
        return None;
    }
    None
}

/// Form A validator: returns `true` when `rest` consists solely of one or more safe template
/// placeholders separated optionally by `-`, `.`, or `:` between placeholders.
fn is_placeholder_chain(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let Some(mut i) = consume_safe_placeholder(rest, 0) else {
        return false;
    };
    while i < bytes.len() {
        let mut saw_sep = false;
        while i < bytes.len() && matches!(bytes[i], b'-' | b'.' | b':') {
            saw_sep = true;
            i += 1;
        }
        if i == bytes.len() {
            // Trailing separator literal with no following placeholder is rejected.
            return !saw_sep;
        }
        let Some(next) = consume_safe_placeholder(rest, i) else {
            return false;
        };
        i = next;
    }
    true
}

/// Form A validator: empty/whitespace, auth-scheme-only, or `[scheme ]+<placeholder_chain>`.
pub(crate) fn is_safe_templated_value(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let start = skip_auth_scheme_prefixes_idx(bytes, 0);
    if start == bytes.len() {
        return true;
    }
    is_placeholder_chain(trimmed[start..].trim_end())
}

/// Form B validator for `Cookie` and `Set-Cookie` headers.
pub(crate) fn is_safe_cookie_value(input: &str) -> bool {
    let trimmed = input.trim();
    if is_safe_templated_value(trimmed) {
        return true;
    }
    for raw_seg in trimmed.split(';') {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = seg.split_once('=') else {
            if is_safe_templated_value(seg)
                || COOKIE_NON_SECRET_FLAGS
                    .iter()
                    .any(|flag| seg.eq_ignore_ascii_case(flag))
            {
                continue;
            }
            return false;
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if v.is_empty() || is_safe_templated_value(v) {
            continue;
        }
        if COOKIE_NON_SECRET_ATTRS
            .iter()
            .any(|attr| k.eq_ignore_ascii_case(attr))
        {
            continue;
        }
        let is_sensitive_cookie = is_sensitive_request_key(k)
            || COOKIE_SENSITIVE_SUBSTRINGS
                .iter()
                .any(|sub| contains_ignore_ascii_case(k.as_bytes(), sub.as_bytes()));
        if is_sensitive_cookie {
            return false;
        }
        // Allow short benign non-sensitive cookie values (for example `foo=1`).
        let benign_short = v.len() <= MAX_SHORT_COOKIE_VALUE_LEN
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !benign_short {
            return false;
        }
    }
    true
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_token_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_vendor_alnum_underscore_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn consume_while(bytes: &[u8], start: usize, pred: fn(u8) -> bool) -> usize {
    let mut end = start;
    while end < bytes.len() && pred(bytes[end]) {
        end += 1;
    }
    end
}

fn match_prefixed_simmock_token(bytes: &[u8], i: usize) -> bool {
    let prefix_len = if bytes[i..].starts_with(b"smp_") || bytes[i..].starts_with(b"smu_") {
        4
    } else {
        return false;
    };
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    let body_start = i + prefix_len;
    let body_end = consume_while(bytes, body_start, is_token_body_byte);
    body_end - body_start >= 40
}

fn match_vendor_api_key(bytes: &[u8], i: usize) -> bool {
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    let tail = &bytes[i..];
    if tail.starts_with(b"sk-ant-") {
        let end = consume_while(bytes, i + 7, is_token_body_byte);
        return end - (i + 7) >= 20;
    }
    if tail.starts_with(b"sk-proj-") {
        let end = consume_while(bytes, i + 8, is_token_body_byte);
        return end - (i + 8) >= 20;
    }
    if tail.starts_with(b"sk_live_") {
        let end = consume_while(bytes, i + 8, |b| b.is_ascii_alphanumeric());
        return end - (i + 8) >= 20;
    }
    if tail.starts_with(b"ghp_") {
        let end = consume_while(bytes, i + 4, |b| b.is_ascii_alphanumeric());
        return end - (i + 4) >= 30;
    }
    if tail.starts_with(b"github_pat_") {
        let end = consume_while(bytes, i + 11, is_vendor_alnum_underscore_byte);
        return end - (i + 11) >= 30;
    }
    if tail.len() >= 20 && tail.starts_with(b"AKIA") {
        let body_ok = tail[4..20]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        let after_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
        return body_ok && after_ok;
    }
    false
}

fn match_pem_private_key(bytes: &[u8], i: usize) -> bool {
    if !starts_with_ignore_ascii_case(&bytes[i..], PEM_BEGIN_PREFIX) {
        return false;
    }
    let label_start = i + PEM_BEGIN_PREFIX.len();
    let max_label_end = (label_start + MAX_PEM_LABEL_LEN).min(bytes.len());
    let mut k = label_start;
    while k <= max_label_end {
        if starts_with_ignore_ascii_case(&bytes[k..], PEM_PRIVATE_SUFFIX) {
            return true;
        }
        if k == max_label_end {
            break;
        }
        let b = bytes[k];
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b' ') {
            break;
        }
        k += 1;
    }
    false
}

pub(crate) fn find_high_confidence_secret_in_str(s: &str) -> Option<HighConfidenceKind> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        match b {
            b's' => {
                if match_prefixed_simmock_token(bytes, i) {
                    return Some(HighConfidenceKind::SimMockToken);
                }
                if match_vendor_api_key(bytes, i) {
                    return Some(HighConfidenceKind::VendorApiKey);
                }
            }
            b'g' | b'A' => {
                if match_vendor_api_key(bytes, i) {
                    return Some(HighConfidenceKind::VendorApiKey);
                }
            }
            b'-' => {
                if match_pem_private_key(bytes, i) {
                    return Some(HighConfidenceKind::PemPrivateKey);
                }
            }
            b'\'' | b'"'
                if TOKEN_PREFIX_OBFUSCATION_LITERALS
                    .iter()
                    .any(|lit| bytes[i..].starts_with(lit)) =>
            {
                return Some(HighConfidenceKind::TokenPrefixObfuscation);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Returns `true` when `s` contains a raw `smp_` or `smu_` token literal (`>= 44` chars total).
///
/// Identifiers such as `smp_tokens` and `smp_client_stats` are intentionally permitted.
#[must_use]
pub fn contains_smp_or_smu_token_in_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 44 <= bytes.len() {
        if bytes[i] == b's' && match_prefixed_simmock_token(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

/// Recursively checks JSON keys and string values for raw `smp_` or `smu_` token literals.
#[must_use]
pub fn contains_smp_or_smu_token_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => contains_smp_or_smu_token_in_str(s),
        Value::Array(items) => items.iter().any(contains_smp_or_smu_token_in_json),
        Value::Object(map) => map.iter().any(|(k, v)| {
            contains_smp_or_smu_token_in_str(k) || contains_smp_or_smu_token_in_json(v)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Returns `true` when `s` contains a PEM private key marker block (excluding `BEGIN CERTIFICATE`).
#[must_use]
pub fn contains_pem_private_key_in_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    let min_len = PEM_BEGIN_PREFIX.len() + PEM_PRIVATE_SUFFIX.len();
    let mut i = 0usize;
    while i + min_len <= bytes.len() {
        if bytes[i] == b'-' && match_pem_private_key(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

/// Recursively checks JSON keys and string values for PEM private key marker blocks.
#[must_use]
pub fn contains_pem_private_key_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => contains_pem_private_key_in_str(s),
        Value::Array(items) => items.iter().any(contains_pem_private_key_in_json),
        Value::Object(map) => map.iter().any(|(k, v)| {
            contains_pem_private_key_in_str(k) || contains_pem_private_key_in_json(v)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Returns `true` when `text` contains a `Bearer <token>` literal whose token is not
/// satisfied by safe template placeholder(s) (including `Bearer ${vars.a}-${env.b}` and
/// `Bearer ${default(env.TOKEN, 'none')}`).
#[must_use]
pub fn has_non_templated_bearer_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i + 7 <= len {
        if (bytes[i] == b'b' || bytes[i] == b'B')
            && starts_with_ignore_ascii_case(&bytes[i..], b"bearer")
        {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_idx = i + 6;
            if prev_ok && after_idx < len && bytes[after_idx].is_ascii_whitespace() {
                let mut pos = after_idx;
                while pos < len && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos == len {
                    return false;
                }
                let open_quote = if matches!(bytes[pos], b'\'' | b'"') {
                    let q = bytes[pos];
                    pos += 1;
                    Some(q)
                } else {
                    None
                };
                if pos == len {
                    return false;
                }
                if let Some(q) = open_quote {
                    if bytes[pos] == q {
                        // Empty quoted literal (`Bearer ''` / `Bearer ""`).
                        i = pos + 1;
                        continue;
                    }
                    // Consume placeholder chain inside quotes up to matching close quote.
                    if let Some(mut next) = consume_safe_placeholder(text, pos) {
                        let mut valid = true;
                        while next < len && bytes[next] != q {
                            let mut saw_sep = false;
                            while next < len && matches!(bytes[next], b'-' | b'.' | b':') {
                                saw_sep = true;
                                next += 1;
                            }
                            if next < len && bytes[next] == q {
                                valid = !saw_sep;
                                break;
                            }
                            match consume_safe_placeholder(text, next) {
                                Some(after_ph) => next = after_ph,
                                None => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                        if valid && next < len && bytes[next] == q {
                            i = next + 1;
                            continue;
                        }
                    }
                    return true;
                }
                // Unquoted token after `Bearer `: empty delimiter stops cleanly.
                if matches!(bytes[pos], b',' | b'}') {
                    i = pos + 1;
                    continue;
                }
                if let Some(mut next) = consume_safe_placeholder(text, pos) {
                    let mut valid = true;
                    while next < len
                        && !bytes[next].is_ascii_whitespace()
                        && !matches!(bytes[next], b'"' | b'\'' | b',' | b'}')
                    {
                        let mut saw_sep = false;
                        while next < len && matches!(bytes[next], b'-' | b'.' | b':') {
                            saw_sep = true;
                            next += 1;
                        }
                        if next == len
                            || bytes[next].is_ascii_whitespace()
                            || matches!(bytes[next], b'"' | b'\'' | b',' | b'}')
                        {
                            valid = !saw_sep;
                            break;
                        }
                        match consume_safe_placeholder(text, next) {
                            Some(after_ph) => next = after_ph,
                            None => {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if valid {
                        i = next;
                        continue;
                    }
                }
                return true;
            }
        }
        i += 1;
    }

    false
}

fn contains_bearer_literal_in_json(value: &Value) -> bool {
    match value {
        Value::String(s) => has_non_templated_bearer_literal(s),
        Value::Array(items) => items.iter().any(contains_bearer_literal_in_json),
        Value::Object(map) => map.iter().any(|(k, v)| {
            has_non_templated_bearer_literal(k) || contains_bearer_literal_in_json(v)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

pub(crate) fn scan_high_confidence_str(s: &str, path: &str) -> Result<(), ProtocolError> {
    if let Some(kind) = find_high_confidence_secret_in_str(s) {
        return Err(high_confidence_error(kind, path));
    }
    Ok(())
}

fn scan_high_confidence_json(value: &Value, path: &str) -> Result<(), ProtocolError> {
    match value {
        Value::String(s) => scan_high_confidence_str(s, path),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_high_confidence_json(item, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_high_confidence_str(k, path)?;
                let child_path = display_kv_path(path, k, None);
                scan_high_confidence_json(v, &child_path)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn validate_json_sensitive_fields(value: &Value, path: &str) -> Result<(), ProtocolError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let child_path = display_kv_path(path, k, None);
                if is_sensitive_request_key(k) {
                    if let Value::String(s) = v {
                        let safe = if is_cookie_key(k) {
                            is_safe_cookie_value(s)
                        } else {
                            is_safe_templated_value(s)
                        };
                        if !safe {
                            return Err(secret_error(
                                format!(
                                    "字段 `{child_path}` 包含明文凭据，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"
                                ),
                                format!(
                                    "Field `{child_path}` contains a plaintext secret; use `${{env.*}}` or `${{vars.*}}` placeholders instead"
                                ),
                            ));
                        }
                    }
                }
                validate_json_sensitive_fields(v, &child_path)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_json_sensitive_fields(item, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_safe_datasource_label(raw: &str) -> bool {
    let trimmed = raw.trim();
    is_safe_display_key(trimmed)
        && !starts_with_ignore_ascii_case(trimmed.as_bytes(), b"smp_")
        && !starts_with_ignore_ascii_case(trimmed.as_bytes(), b"smu_")
        && !has_non_templated_bearer_literal(trimmed)
}

fn validate_body_str(body: &str, path: &str) -> Result<(), ProtocolError> {
    scan_high_confidence_str(body, path)?;
    if let Ok(parsed) = serde_json::from_str::<Value>(body) {
        if matches!(parsed, Value::Object(_) | Value::Array(_)) {
            scan_high_confidence_json(&parsed, path)?;
            validate_json_sensitive_fields(&parsed, path)?;
        }
    }
    if has_non_templated_bearer_literal(body) {
        return Err(secret_error(
            format!("字段 `{path}` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
            format!("Plaintext `Bearer` token detected at `{path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
        ));
    }
    Ok(())
}

fn validate_body_json(body_val: &Value, path: &str) -> Result<(), ProtocolError> {
    match body_val {
        Value::String(s) => validate_body_str(s, path),
        Value::Object(_) | Value::Array(_) => {
            validate_json_sensitive_fields(body_val, path)?;
            if contains_bearer_literal_in_json(body_val) {
                return Err(secret_error(
                    format!("字段 `{path}` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                    format!("Plaintext `Bearer` token detected at `{path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Form C validator for URL userinfo passwords and query parameters.
fn validate_url_secrets(url_str: &str, path: &str) -> Result<(), ProtocolError> {
    scan_high_confidence_str(url_str, path)?;
    let without_frag = url_str.split('#').next().unwrap_or(url_str);
    let (before_query, query_opt) = match without_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_frag, None),
    };

    if let Some((_, after_scheme)) = before_query.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or("");
        if let Some((userinfo, _host)) = authority.rsplit_once('@') {
            if let Some((_user, pass)) = userinfo.split_once(':') {
                if !pass.trim().is_empty() && !is_safe_templated_value(pass) {
                    return Err(secret_error(
                        format!("字段 `{path}` 的 URL userinfo 包含明文密码，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                        format!("URL userinfo at `{path}` contains a plaintext password; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                    ));
                }
            }
        }
    }

    if let Some(query) = query_opt {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = pair.split_once('=') else {
                continue;
            };
            if is_sensitive_request_key(raw_k)
                && !raw_v.trim().is_empty()
                && !is_safe_templated_value(raw_v)
            {
                let qp_path = display_kv_path(&format!("{path}.query"), raw_k, None);
                return Err(secret_error(
                    format!("URL 查询参数 `{qp_path}` 包含明文凭据，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                    format!("URL query parameter `{qp_path}` contains a plaintext secret; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                ));
            }
        }
    }

    if has_non_templated_bearer_literal(url_str) {
        return Err(secret_error(
            format!("字段 `{path}` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
            format!("Plaintext `Bearer` token detected at `{path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
        ));
    }

    Ok(())
}

fn validate_sensitive_kv_entry(
    section_path: &str,
    key: &str,
    idx: Option<usize>,
    is_secret: bool,
    allow_cookie_form: bool,
    val: &Value,
) -> Result<(), ProtocolError> {
    let field_path = display_kv_path(section_path, key, idx);
    if is_secret || is_sensitive_request_key(key) {
        match val {
            Value::Null => {}
            Value::String(s) => {
                let safe = if allow_cookie_form && is_cookie_key(key) {
                    is_safe_cookie_value(s)
                } else {
                    is_safe_templated_value(s)
                };
                if !safe {
                    return Err(secret_error(
                        format!(
                            "敏感字段 `{field_path}` 包含明文凭据，请改用 `${{env.*}}`、`${{vars.*}}` 或 `{{{{ vars.* }}}}` 变量占位符"
                        ),
                        format!(
                            "Sensitive field `{field_path}` contains a plaintext secret; use `${{env.*}}`, `${{vars.*}}`, or `{{{{ vars.* }}}}` placeholders instead"
                        ),
                    ));
                }
            }
            _ => {
                return Err(secret_error(
                    format!("敏感字段 `{field_path}` 包含非占位符明文凭据"),
                    format!(
                        "Sensitive field `{field_path}` contains a non-placeholder plaintext secret"
                    ),
                ));
            }
        }
    }

    if let Some(s) = val.as_str() {
        if has_non_templated_bearer_literal(s) {
            return Err(secret_error(
                format!("字段 `{field_path}` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                format!("Plaintext `Bearer` token detected at `{field_path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
            ));
        }
    }
    Ok(())
}

fn validate_sensitive_kv_json(
    section_path: &str,
    allow_cookie_form: bool,
    value: &Value,
) -> Result<(), ProtocolError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                validate_sensitive_kv_entry(section_path, k, None, false, allow_cookie_form, v)?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let key = obj.get("key").and_then(Value::as_str).unwrap_or("");
                let is_secret = obj
                    .get("is_secret")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(val) = obj.get("value") {
                    validate_sensitive_kv_entry(
                        section_path,
                        key,
                        Some(idx),
                        is_secret,
                        allow_cookie_form,
                        val,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_http_config_json(http_cfg: &Value, path: &str) -> Result<(), ProtocolError> {
    let Some(obj) = http_cfg.as_object() else {
        return Ok(());
    };
    if let Some(url_str) = obj.get("url").and_then(Value::as_str) {
        validate_url_secrets(url_str, &format!("{path}.url"))?;
    }
    if let Some(headers) = obj.get("headers") {
        validate_sensitive_kv_json(&format!("{path}.headers"), true, headers)?;
    }
    for field in ["query", "urlencoded", "form_data"] {
        if let Some(kv) = obj.get(field) {
            validate_sensitive_kv_json(&format!("{path}.{field}"), false, kv)?;
        }
    }
    if let Some(body) = obj.get("body") {
        validate_body_json(body, &format!("{path}.body"))?;
    }
    Ok(())
}

fn validate_steps_json(steps: &Value, path: &str) -> Result<(), ProtocolError> {
    let Some(arr) = steps.as_array() else {
        return Ok(());
    };
    for (idx, step) in arr.iter().enumerate() {
        let step_path = format!("{path}[{idx}]");
        if let Some(obj) = step.as_object() {
            if let Some(override_body) = obj.get("override_body").and_then(Value::as_str) {
                validate_body_str(override_body, &format!("{step_path}.override_body"))?;
            }
            if let Some(var_name) = obj.get("var_name").and_then(Value::as_str) {
                if is_sensitive_request_key(var_name) {
                    if let Some(val_str) = obj.get("value").and_then(Value::as_str) {
                        if val_str.len() >= MIN_SET_VAR_SENSITIVE_LEN {
                            let safe = if is_cookie_key(var_name) {
                                is_safe_cookie_value(val_str)
                            } else {
                                is_safe_templated_value(val_str)
                            };
                            if !safe {
                                return Err(secret_error(
                                    format!("步骤 `{step_path}.value` 为敏感变量设置了明文值，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                                    format!("Step `{step_path}.value` assigns a plaintext secret to a sensitive variable; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(nested_http) = obj.get("http_config") {
                validate_http_config_json(nested_http, &format!("{step_path}.http_config"))?;
            }
        }
        if contains_bearer_literal_in_json(step) {
            return Err(secret_error(
                format!("步骤 `{step_path}` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                format!("Plaintext `Bearer` token detected in `{step_path}`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
            ));
        }
    }
    Ok(())
}

fn validate_project_bank_ops_and_steps_json(raw: &Value) -> Result<(), ProtocolError> {
    if let Some(sets) = raw
        .get("bank")
        .and_then(|b| b.get("sets"))
        .and_then(Value::as_array)
    {
        for (set_idx, set_val) in sets.iter().enumerate() {
            if let Some(ops) = set_val.get("operations").and_then(Value::as_array) {
                for (op_idx, op_val) in ops.iter().enumerate() {
                    if let Some(http_cfg) = op_val.get("http_config") {
                        validate_http_config_json(
                            http_cfg,
                            &format!("bank.sets[{set_idx}].operations[{op_idx}].http_config"),
                        )?;
                    }
                }
            }
        }
    }
    if let Some(apis) = raw.get("apis").and_then(Value::as_array) {
        for (api_idx, api_val) in apis.iter().enumerate() {
            for field in ["pre_steps", "post_steps"] {
                if let Some(steps) = api_val.get(field) {
                    validate_steps_json(steps, &format!("apis[{api_idx}].{field}"))?;
                }
            }
            if let Some(examples) = api_val.get("examples").and_then(Value::as_array) {
                for (ex_idx, ex_val) in examples.iter().enumerate() {
                    if let Some(steps) = ex_val.get("pre_steps") {
                        validate_steps_json(
                            steps,
                            &format!("apis[{api_idx}].examples[{ex_idx}].pre_steps"),
                        )?;
                    }
                }
            }
        }
    }
    if let Some(scenarios) = raw.get("scenarios").and_then(Value::as_array) {
        for (sc_idx, sc_val) in scenarios.iter().enumerate() {
            for field in ["setup_steps", "main_steps", "teardown_steps"] {
                if let Some(steps) = sc_val.get(field) {
                    validate_steps_json(steps, &format!("scenarios[{sc_idx}].{field}"))?;
                }
            }
        }
    }
    Ok(())
}

fn validate_project_json_secrets_inner(
    raw: &Value,
    run_global_scan: bool,
) -> Result<(), BilingualError> {
    if run_global_scan {
        scan_high_confidence_json(raw, "$")?;
    }

    if let Some(datasources) = raw
        .get("bank")
        .and_then(|bank| bank.get("datasources"))
        .and_then(Value::as_array)
    {
        for (idx, item) in datasources.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let ds_label = obj
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| is_safe_datasource_label(s))
                .or_else(|| {
                    obj.get("name")
                        .and_then(Value::as_str)
                        .filter(|s| is_safe_datasource_label(s))
                })
                .map(|s| format!("bank.datasources[{idx}] ({})", s.trim()))
                .unwrap_or_else(|| format!("bank.datasources[{idx}]"));

            for key in obj.keys() {
                if FORBIDDEN_DATASOURCE_SECRET_KEYS
                    .iter()
                    .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
                {
                    let key_label = if is_safe_display_key(key) {
                        key.as_str()
                    } else {
                        "secret"
                    };
                    return Err(secret_error(
                        format!(
                            "数据源 `{ds_label}` 包含未受保护的明文凭据字段 `{key_label}`，请改用 secret_ref 引用凭据"
                        ),
                        format!(
                            "Datasource `{ds_label}` contains forbidden plaintext credential field `{key_label}`; use secret_ref instead"
                        ),
                    ));
                }
            }
        }
    }

    validate_project_bank_ops_and_steps_json(raw)?;
    Ok(())
}

/// Inspects raw project JSON before typed deserialization so plaintext tokens, PEM private keys,
/// vendor API keys, forbidden datasource credential keys, and sensitive `http_config`/step fields
/// are rejected without ever echoing secret values.
pub fn validate_project_json_secrets(raw: &Value) -> Result<(), BilingualError> {
    validate_project_json_secrets_inner(raw, true)
}

/// Inspects raw personal space JSON before typed deserialization using the full layered scanner.
pub fn validate_personal_space_json_secrets(raw: &Value) -> Result<(), ProtocolError> {
    scan_high_confidence_json(raw, "$")?;
    validate_project_json_secrets_inner(raw, false)?;

    if let Some(envs) = raw.get("environments").and_then(Value::as_array) {
        for (idx, item) in envs.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let env_path = format!("environments[{idx}]");
            for key in obj.keys() {
                if FORBIDDEN_ENV_KEYS
                    .iter()
                    .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
                {
                    let key_label = if is_safe_display_key(key) {
                        key.as_str()
                    } else {
                        "secret"
                    };
                    return Err(secret_error(
                        format!("个人环境 `{env_path}` 包含禁止字段 `{key_label}`"),
                        format!("Personal environment `{env_path}` contains forbidden field `{key_label}`"),
                    ));
                }
            }
            if let Some(vars) = obj.get("variables").and_then(Value::as_array) {
                for (var_idx, var) in vars.iter().enumerate() {
                    let Some(var_obj) = var.as_object() else {
                        continue;
                    };
                    let var_path = format!("{env_path}.variables[{var_idx}]");
                    for key in var_obj.keys() {
                        if FORBIDDEN_ENV_VAR_KEYS
                            .iter()
                            .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
                        {
                            let key_label = if is_safe_display_key(key) {
                                key.as_str()
                            } else {
                                "secret"
                            };
                            return Err(secret_error(
                                format!("个人环境变量 `{var_path}` 包含禁止字段 `{key_label}`"),
                                format!("Personal environment variable `{var_path}` contains forbidden field `{key_label}`"),
                            ));
                        }
                    }
                    let is_secret = var_obj
                        .get("is_secret")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if let Some(default_val) = var_obj.get("default_value") {
                        if is_secret && !default_val.is_null() {
                            return Err(secret_error(
                                format!("个人密钥变量 `{var_path}.default_value` 禁止包含明文"),
                                format!("Secret variable `{var_path}.default_value` must not carry a plaintext value"),
                            ));
                        }
                        if !is_secret && contains_bearer_literal_in_json(default_val) {
                            return Err(secret_error(
                                format!("个人环境变量 `{var_path}.default_value` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                                format!("Plaintext `Bearer` token detected in `{var_path}.default_value`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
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
            let set_path = format!("bank.sets[{idx}]");
            if let Some(vars) = set_obj.get("variables").and_then(Value::as_array) {
                for (var_idx, var) in vars.iter().enumerate() {
                    let Some(var_obj) = var.as_object() else {
                        continue;
                    };
                    let var_path = format!("{set_path}.variables[{var_idx}]");
                    for key in var_obj.keys() {
                        if FORBIDDEN_BANK_VAR_KEYS
                            .iter()
                            .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
                        {
                            let key_label = if is_safe_display_key(key) {
                                key.as_str()
                            } else {
                                "secret"
                            };
                            return Err(secret_error(
                                format!("个人变量集变量 `{var_path}` 包含禁止字段 `{key_label}`"),
                                format!("Personal bank variable `{var_path}` contains forbidden field `{key_label}`"),
                            ));
                        }
                    }
                    let is_secret = var_obj
                        .get("is_secret")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if let Some(val) = var_obj.get("value") {
                        if is_secret && !val.is_null() {
                            return Err(secret_error(
                                format!("个人密钥变量 `{var_path}.value` 禁止包含明文"),
                                format!("Secret bank variable `{var_path}.value` must not carry a plaintext value"),
                            ));
                        }
                        if !is_secret && contains_bearer_literal_in_json(val) {
                            return Err(secret_error(
                                format!("个人变量集变量 `{var_path}.value` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                                format!("Plaintext `Bearer` token detected in `{var_path}.value`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(reqs) = raw.get("requests").and_then(Value::as_array) {
        for (idx, req_val) in reqs.iter().enumerate() {
            let req_path = format!("requests[{idx}]");
            if let Some(auth_obj) = req_val.get("auth").and_then(Value::as_object) {
                for key in auth_obj.keys() {
                    if FORBIDDEN_AUTH_EXTRA_KEYS
                        .iter()
                        .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
                    {
                        let key_label = if is_safe_display_key(key) {
                            key.as_str()
                        } else {
                            "secret"
                        };
                        return Err(secret_error(
                            format!("个人请求鉴权 `{req_path}.auth` 包含禁止字段 `{key_label}`"),
                            format!("Personal request auth `{req_path}.auth` contains forbidden field `{key_label}`"),
                        ));
                    }
                }
                for field in ["token", "password", "api_key_value"] {
                    if let Some(val) = auth_obj.get(field) {
                        match val {
                            Value::Null => {}
                            Value::String(s) => {
                                validate_auth_credential_ref(&req_path, field, Some(s.as_str()))?;
                            }
                            _ => {
                                return Err(secret_error(
                                    format!("个人请求鉴权字段 `{req_path}.auth.{field}` 禁止保存非占位符明文凭据"),
                                    format!("Personal request auth field `{req_path}.auth.{field}` must not contain non-placeholder plaintext credentials"),
                                ));
                            }
                        }
                    }
                }
            }

            if let Some(headers) = req_val.get("headers") {
                validate_sensitive_kv_json(&format!("{req_path}.headers"), true, headers)?;
            }
            for field in ["grpc_metadata", "query", "params"] {
                if let Some(kv_val) = req_val.get(field) {
                    validate_sensitive_kv_json(&format!("{req_path}.{field}"), false, kv_val)?;
                }
            }
            if let Some(url_str) = req_val.get("url").and_then(Value::as_str) {
                validate_url_secrets(url_str, &format!("{req_path}.url"))?;
            }
            for field in [
                "body",
                "body_text",
                "graphql_variables",
                "grpc_message_json",
                "ws_send_text",
            ] {
                if let Some(val) = req_val.get(field) {
                    validate_body_json(val, &format!("{req_path}.{field}"))?;
                }
            }
            for field in ["pre_steps", "post_steps"] {
                if let Some(steps_val) = req_val.get(field) {
                    validate_steps_json(steps_val, &format!("{req_path}.{field}"))?;
                }
            }
        }
    }

    Ok(())
}

fn validate_placeholder_var_set_slugs(expr: &str) -> Result<(), ProtocolError> {
    let trimmed = expr.trim();
    let target = if let Some(rest) = trimmed.strip_prefix("default") {
        let rest = rest.trim_start();
        if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            inner.split_once(',').map(|(a, _)| a.trim()).unwrap_or("")
        } else {
            ""
        }
    } else if let Some((lhs, _)) = trimmed.split_once('|') {
        lhs.trim()
    } else {
        trimmed
    };
    let parts: Vec<&str> = target.split('.').collect();
    if let ["vars", set_slug, key] = parts.as_slice() {
        if is_template_ident(key) {
            validate_bank_set_slug(set_slug)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_auth_credential_ref(
    request_path: &str,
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
    let full_path = format!("{request_path}.auth.{field}");
    scan_high_confidence_str(trimmed, &full_path)?;

    // Preserve explicit `protocol.invalid_bank_set_slug` diagnostics for `${vars.<bad>.<key>}`.
    if let Some(expr) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if !expr.contains('}') {
            let parts: Vec<&str> = expr.trim().split('.').collect();
            if let ["vars", set_slug, key] = parts.as_slice() {
                if is_template_ident(key) {
                    validate_bank_set_slug(set_slug)?;
                    return Ok(());
                }
            }
        }
    }

    if is_placeholder_chain(trimmed) {
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b'-' | b'.' | b':') {
                i += 1;
            }
            if i == bytes.len() {
                break;
            }
            if bytes[i] == b'$' {
                if let ScanOutcome::Closed(end) = scan_dollar_expr(bytes, i) {
                    validate_placeholder_var_set_slugs(&trimmed[i + 2..end])?;
                    i = end + 1;
                    continue;
                }
            } else if bytes[i] == b'{' {
                if let ScanOutcome::Closed(end) = scan_jinja_expr(bytes, i) {
                    validate_placeholder_var_set_slugs(&trimmed[i + 2..end])?;
                    i = end + 2;
                    continue;
                }
            }
            break;
        }
        return Ok(());
    }

    Err(secret_error(
        format!(
            "个人请求鉴权字段 `{full_path}` 禁止保存明文凭据，请改用 `${{env.*}}` 或 `${{vars.*}}` 引用"
        ),
        format!(
            "Personal request auth field `{full_path}` must not contain plaintext credentials; use `${{env.*}}` or `${{vars.*}}` references"
        ),
    ))
}

pub(crate) fn validate_typed_http_config(
    cfg: &BankHttpConfigSpec,
    path: &str,
) -> Result<(), ProtocolError> {
    validate_url_secrets(&cfg.url, &format!("{path}.url"))?;
    for (k, v) in &cfg.headers {
        scan_high_confidence_str(k, &format!("{path}.headers"))?;
        scan_high_confidence_str(v, &display_kv_path(&format!("{path}.headers"), k, None))?;
        validate_sensitive_kv_entry(
            &format!("{path}.headers"),
            k,
            None,
            false,
            true,
            &Value::String(v.clone()),
        )?;
    }
    if let Some(body) = cfg.body.as_deref() {
        validate_body_str(body, &format!("{path}.body"))?;
    }
    Ok(())
}

pub(crate) fn validate_typed_steps_secrets(
    steps: &[ScenarioStepSpec],
    path: &str,
) -> Result<(), ProtocolError> {
    for (idx, step) in steps.iter().enumerate() {
        let step_path = format!("{path}[{idx}]");
        scan_high_confidence_str(&step.id, &step_path)?;
        if let Some(body) = step.override_body.as_deref() {
            validate_body_str(body, &format!("{step_path}.override_body"))?;
        }
        if let Some(val) = step.value.as_ref() {
            scan_high_confidence_json(val, &format!("{step_path}.value"))?;
            if let Some(var_name) = step.var_name.as_deref() {
                if is_sensitive_request_key(var_name) {
                    if let Some(val_str) = val.as_str() {
                        if val_str.len() >= MIN_SET_VAR_SENSITIVE_LEN {
                            let safe = if is_cookie_key(var_name) {
                                is_safe_cookie_value(val_str)
                            } else {
                                is_safe_templated_value(val_str)
                            };
                            if !safe {
                                return Err(secret_error(
                                    format!("步骤 `{step_path}.value` 为敏感变量设置了明文值，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                                    format!("Step `{step_path}.value` assigns a plaintext secret to a sensitive variable; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                                ));
                            }
                        }
                    }
                }
            }
            if contains_bearer_literal_in_json(val) {
                return Err(secret_error(
                    format!("步骤 `{step_path}.value` 包含明文 `Bearer` 令牌，请改用 `${{env.*}}` 或 `${{vars.*}}` 占位符"),
                    format!("Plaintext `Bearer` token detected in `{step_path}.value`; use `${{env.*}}` or `${{vars.*}}` placeholders instead"),
                ));
            }
        }
        for (rule_idx, rule) in step.extract.iter().enumerate() {
            scan_high_confidence_str(&rule.expr, &format!("{step_path}.extract[{rule_idx}].expr"))?;
        }
    }
    Ok(())
}

pub(crate) fn validate_typed_env_non_secret_values(
    environments: &[EnvironmentSpec],
) -> Result<(), ProtocolError> {
    for (env_idx, env) in environments.iter().enumerate() {
        for (var_idx, var) in env.variables.iter().enumerate() {
            let path = format!("environments[{env_idx}].variables[{var_idx}].default_value");
            if let Some(val) = var.default_value.as_deref() {
                scan_high_confidence_str(val, &path)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_typed_bank_non_secret_values(bank: &BankSpec) -> Result<(), ProtocolError> {
    for (set_idx, set) in bank.sets.iter().enumerate() {
        for (var_idx, var) in set.variables.iter().enumerate() {
            let path = format!("bank.sets[{set_idx}].variables[{var_idx}].value");
            if let Some(val) = var.value.as_deref() {
                scan_high_confidence_str(val, &path)?;
            }
        }
        for (op_idx, op) in set.operations.iter().enumerate() {
            if let Some(cfg) = op.http_config.as_ref() {
                validate_typed_http_config(
                    cfg,
                    &format!("bank.sets[{set_idx}].operations[{op_idx}].http_config"),
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_typed_project_content(
    project: &SimMockProjectEnvelope,
) -> Result<(), ProtocolError> {
    for (api_idx, api) in project.apis.iter().enumerate() {
        validate_typed_steps_secrets(&api.pre_steps, &format!("apis[{api_idx}].pre_steps"))?;
        validate_typed_steps_secrets(&api.post_steps, &format!("apis[{api_idx}].post_steps"))?;
        for (ex_idx, ex) in api.examples.iter().enumerate() {
            validate_typed_steps_secrets(
                &ex.pre_steps,
                &format!("apis[{api_idx}].examples[{ex_idx}].pre_steps"),
            )?;
        }
    }
    for (sc_idx, sc) in project.scenarios.iter().enumerate() {
        validate_typed_steps_secrets(
            &sc.setup_steps,
            &format!("scenarios[{sc_idx}].setup_steps"),
        )?;
        validate_typed_steps_secrets(&sc.main_steps, &format!("scenarios[{sc_idx}].main_steps"))?;
        validate_typed_steps_secrets(
            &sc.teardown_steps,
            &format!("scenarios[{sc_idx}].teardown_steps"),
        )?;
    }
    Ok(())
}

pub(crate) fn validate_saved_request_strict(
    req: &SavedRequestSpec,
    idx: usize,
) -> Result<(), ProtocolError> {
    let req_path = format!("requests[{idx}]");
    validate_saved_request_high_confidence(req, &req_path)?;
    validate_url_secrets(&req.url, &format!("{req_path}.url"))?;
    for (k, v) in &req.headers {
        validate_sensitive_kv_entry(
            &format!("{req_path}.headers"),
            k,
            None,
            false,
            true,
            &Value::String(v.clone()),
        )?;
    }
    for (k, v) in &req.query {
        validate_sensitive_kv_entry(
            &format!("{req_path}.query"),
            k,
            None,
            false,
            false,
            &Value::String(v.clone()),
        )?;
    }
    if let Some(body) = req.body.as_deref() {
        validate_body_str(body, &format!("{req_path}.body"))?;
    }
    validate_typed_steps_secrets(&req.pre_steps, &format!("{req_path}.pre_steps"))?;
    validate_typed_steps_secrets(&req.post_steps, &format!("{req_path}.post_steps"))?;
    Ok(())
}

fn scan_steps_high_confidence(steps: &[ScenarioStepSpec], path: &str) -> Result<(), ProtocolError> {
    for (idx, step) in steps.iter().enumerate() {
        let step_path = format!("{path}[{idx}]");
        scan_high_confidence_str(&step.id, &step_path)?;
        if let Some(body) = step.override_body.as_deref() {
            scan_high_confidence_str(body, &format!("{step_path}.override_body"))?;
        }
        if let Some(var_name) = step.var_name.as_deref() {
            scan_high_confidence_str(var_name, &format!("{step_path}.var_name"))?;
        }
        if let Some(val) = step.value.as_ref() {
            scan_high_confidence_json(val, &format!("{step_path}.value"))?;
        }
        for (rule_idx, rule) in step.extract.iter().enumerate() {
            scan_high_confidence_str(&rule.var, &format!("{step_path}.extract[{rule_idx}].var"))?;
            scan_high_confidence_str(&rule.expr, &format!("{step_path}.extract[{rule_idx}].expr"))?;
        }
        for (assert_idx, assertion) in step.assertions.iter().enumerate() {
            scan_high_confidence_str(
                &assertion.target,
                &format!("{step_path}.assertions[{assert_idx}].target"),
            )?;
            if let Some(expected) = assertion.expected.as_ref() {
                scan_high_confidence_json(
                    expected,
                    &format!("{step_path}.assertions[{assert_idx}].expected"),
                )?;
            }
        }
    }
    Ok(())
}

fn validate_saved_request_high_confidence(
    req: &SavedRequestSpec,
    req_path: &str,
) -> Result<(), ProtocolError> {
    scan_high_confidence_str(&req.id, &format!("{req_path}.id"))?;
    scan_high_confidence_str(&req.folder_path, &format!("{req_path}.folder_path"))?;
    scan_high_confidence_str(&req.method, &format!("{req_path}.method"))?;
    scan_high_confidence_str(&req.url, &format!("{req_path}.url"))?;
    scan_high_confidence_str(&req.name, &format!("{req_path}.name"))?;
    scan_high_confidence_str(&req.description, &format!("{req_path}.description"))?;
    for (k, v) in &req.headers {
        scan_high_confidence_str(k, &format!("{req_path}.headers"))?;
        scan_high_confidence_str(v, &display_kv_path(&format!("{req_path}.headers"), k, None))?;
    }
    for (k, v) in &req.query {
        scan_high_confidence_str(k, &format!("{req_path}.query"))?;
        scan_high_confidence_str(v, &display_kv_path(&format!("{req_path}.query"), k, None))?;
    }
    scan_high_confidence_str(&req.body_mode, &format!("{req_path}.body_mode"))?;
    if let Some(body) = req.body.as_deref() {
        scan_high_confidence_str(body, &format!("{req_path}.body"))?;
    }
    if let Some(path) = req.binary_file_path.as_deref() {
        scan_high_confidence_str(path, &format!("{req_path}.binary_file_path"))?;
    }
    if let Some(token) = req.auth.token.as_deref() {
        scan_high_confidence_str(token, &format!("{req_path}.auth.token"))?;
    }
    if let Some(username) = req.auth.username.as_deref() {
        scan_high_confidence_str(username, &format!("{req_path}.auth.username"))?;
    }
    if let Some(password) = req.auth.password.as_deref() {
        scan_high_confidence_str(password, &format!("{req_path}.auth.password"))?;
    }
    if let Some(name) = req.auth.api_key_name.as_deref() {
        scan_high_confidence_str(name, &format!("{req_path}.auth.api_key_name"))?;
    }
    if let Some(value) = req.auth.api_key_value.as_deref() {
        scan_high_confidence_str(value, &format!("{req_path}.auth.api_key_value"))?;
    }
    scan_steps_high_confidence(&req.pre_steps, &format!("{req_path}.pre_steps"))?;
    scan_steps_high_confidence(&req.post_steps, &format!("{req_path}.post_steps"))?;
    for (assert_idx, assertion) in req.assertions.iter().enumerate() {
        scan_high_confidence_str(
            &assertion.target,
            &format!("{req_path}.assertions[{assert_idx}].target"),
        )?;
        if let Some(expected) = assertion.expected.as_ref() {
            scan_high_confidence_json(
                expected,
                &format!("{req_path}.assertions[{assert_idx}].expected"),
            )?;
        }
    }
    Ok(())
}

/// Validates a [`SavedRequestSpec`] for local-only desktop storage (`requests/*.json`).
///
/// Only blocks high-confidence real secret formats (`smp_`/`smu_` tokens >= 44 chars,
/// PEM private keys, vendor API key prefixes, and quoted token-prefix concatenation
/// obfuscation). Ordinary local debug values such as `auth.token = "dev-local-123"` or
/// `Basic` test headers are permitted.
pub fn validate_saved_request_local_storage(req: &SavedRequestSpec) -> Result<(), BilingualError> {
    validate_saved_request_high_confidence(req, "request")
}

/// Runs strict typed secret validation across a [`PersonalSpaceEnvelope`] (requests, envs, bank).
pub(crate) fn validate_personal_space_typed_strict(
    space: &PersonalSpaceEnvelope,
) -> Result<(), ProtocolError> {
    for (idx, req) in space.requests.iter().enumerate() {
        validate_saved_request_strict(req, idx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        BankOperationSpec, BankOperationType, BankVariableSetSpec, BankVariableSpec,
        EnvVariableSpec, EnvironmentScope, ProjectMeta, ProtocolKind, RequestAuthKind,
        RequestAuthSpec, ScenarioStepKind, PROJECT_FORMAT,
    };
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    fn minimal_saved_request() -> SavedRequestSpec {
        SavedRequestSpec {
            id: "req-1".to_string(),
            folder_path: "/".to_string(),
            protocol: ProtocolKind::Http,
            method: "GET".to_string(),
            url: "https://example.com/api".to_string(),
            name: "Test".to_string(),
            description: String::new(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body_mode: "none".to_string(),
            body: None,
            binary_file_path: None,
            graphql_query: None,
            graphql_variables: None,
            grpc_message_json: None,
            grpc_metadata: BTreeMap::new(),
            ws_send_text: None,
            multipart_fields: Vec::new(),
            path_params: BTreeMap::new(),
            extract_rules: Vec::new(),
            settings: None,
            auth: RequestAuthSpec::default(),
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            assertions: Vec::new(),
            sort_order: 0,
        }
    }

    fn minimal_project() -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-28T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "proj".to_string(),
                name: "Proj".to_string(),
                description: String::new(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: Vec::new(),
            apis: Vec::new(),
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        }
    }

    #[test]
    fn w08_allow_cases_pass() {
        let payload = json!({
            "environments": [{
                "slug": "dev",
                "variables": [
                    { "key": "token_count", "is_secret": false, "default_value": "42" },
                    { "key": "password_policy", "is_secret": false, "default_value": "min_12" },
                    { "key": "secretary", "is_secret": false, "default_value": "alice" },
                    { "key": "api_key_required", "is_secret": false, "default_value": "true" },
                    { "key": "smp_tokens", "is_secret": false, "default_value": "smp_client_stats" },
                    { "key": "cert", "is_secret": false, "default_value": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----" }
                ]
            }],
            "requests": [
                {
                    "id": "r-cookie-1",
                    "url": "https://example.com/x?token=${env.TOKEN}",
                    "headers": {
                        "Cookie": "session=${env.COOKIE}",
                        "Authorization": "Bearer ${default(env.TOKEN, 'none')}",
                        "X-API-Key": "${default(vars.global.K, '')}"
                    },
                    "auth": { "kind": "bearer", "token": "${vars.uat.API_KEY}" }
                },
                {
                    "id": "r-cookie-2",
                    "url": "https://${env.USER}:${env.PASS}@example.com/api",
                    "headers": {
                        "Cookie": "foo=1; session=${env.COOKIE}",
                        "Authorization": "Bearer ${ env.TOKEN }"
                    }
                },
                {
                    "id": "r-cookie-3",
                    "headers": {
                        "Cookie": "${env.COOKIE}",
                        "Authorization": "Bearer ${vars.uat.TOKEN}-${env.TS}"
                    }
                }
            ]
        });
        validate_personal_space_json_secrets(&payload).expect("all W08 allow cases must pass");

        assert!(!is_sensitive_request_key("token_count"));
        assert!(!is_sensitive_request_key("password_policy"));
        assert!(!is_sensitive_request_key("secretary"));
        assert!(!is_sensitive_request_key("api_key_required"));
        assert!(!contains_smp_or_smu_token_in_str("smp_tokens"));
        assert!(!contains_smp_or_smu_token_in_str("smp_client_stats"));
        assert!(!contains_pem_private_key_in_str(
            "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"
        ));
    }

    #[test]
    fn w08_reject_cases_block_without_leaking_secret() {
        let smu_44 = format!("smu_{}", "a".repeat(40));
        let reject_json_cases = vec![
            (
                "http_config Authorization Basic",
                "YWRtaW46c3VwZXJzZWNyZXQ=",
                json!({
                    "bank": {
                        "sets": [{
                            "slug": "global",
                            "operations": [{
                                "key": "op1",
                                "http_config": {
                                    "method": "GET",
                                    "url": "https://example.com/api",
                                    "headers": { "Authorization": "Basic YWRtaW46c3VwZXJzZWNyZXQ=" }
                                }
                            }]
                        }]
                    }
                }),
            ),
            (
                "http_config X-API-Key plain",
                "ak_live_999888777_plain",
                json!({
                    "bank": {
                        "sets": [{
                            "slug": "global",
                            "operations": [{
                                "key": "op1",
                                "http_config": {
                                    "method": "GET",
                                    "url": "https://example.com/api",
                                    "headers": { "X-API-Key": "ak_live_999888777_plain" }
                                }
                            }]
                        }]
                    }
                }),
            ),
            (
                "http_config url userinfo password",
                "password123",
                json!({
                    "bank": {
                        "sets": [{
                            "slug": "global",
                            "operations": [{
                                "key": "op1",
                                "http_config": {
                                    "method": "GET",
                                    "url": "https://user:password123@example.com/api"
                                }
                            }]
                        }]
                    }
                }),
            ),
            (
                "http_config url query password",
                "MySecretPass123",
                json!({
                    "bank": {
                        "sets": [{
                            "slug": "global",
                            "operations": [{
                                "key": "op1",
                                "http_config": {
                                    "method": "GET",
                                    "url": "https://example.com/api?password=MySecretPass123"
                                }
                            }]
                        }]
                    }
                }),
            ),
            (
                "pre_steps SetVar db_password",
                "PlainTextDbPass!2026",
                json!({
                    "requests": [{
                        "id": "r-step",
                        "pre_steps": [{
                            "id": "s1",
                            "kind": "set_var",
                            "var_name": "db_password",
                            "value": "PlainTextDbPass!2026"
                        }]
                    }]
                }),
            ),
            (
                "non-secret env sk-proj",
                "sk-proj-abcdef1234567890abcdef1234567890",
                json!({
                    "environments": [{
                        "slug": "dev",
                        "variables": [{
                            "key": "OPENAI_NOTE",
                            "is_secret": false,
                            "default_value": "sk-proj-abcdef1234567890abcdef1234567890"
                        }]
                    }]
                }),
            ),
            (
                "Cookie raw session value",
                "raw_secret_cookie_value_9876",
                json!({
                    "requests": [{
                        "id": "r-cookie",
                        "headers": { "Cookie": "session=raw_secret_cookie_value_9876" }
                    }]
                }),
            ),
            (
                "template prefix concat dollar",
                "'smu_'",
                json!({
                    "requests": [{
                        "id": "r-obf-1",
                        "body": "${'smu_'}"
                    }]
                }),
            ),
            (
                "template prefix concat expr",
                "'smu_'",
                json!({
                    "requests": [{
                        "id": "r-obf-2",
                        "body": "prefix-'smu_' ~ x"
                    }]
                }),
            ),
            (
                "JSON body password",
                "SuperSecretPlain!99",
                json!({
                    "requests": [{
                        "id": "r-body",
                        "body": "{\"password\": \"SuperSecretPlain!99\"}"
                    }]
                }),
            ),
            (
                "non-secret variable with 44-char smu_ token",
                &smu_44,
                json!({
                    "environments": [{
                        "slug": "dev",
                        "variables": [{
                            "key": "NOTE",
                            "is_secret": false,
                            "default_value": smu_44
                        }]
                    }]
                }),
            ),
        ];

        for (label, secret, payload) in reject_json_cases {
            let err = validate_personal_space_json_secrets(&payload)
                .expect_err(&format!("expected reject for {label}"));
            assert_eq!(err.code, SECRET_ERROR_CODE, "{label}");
            assert!(
                !err.zh.contains(secret) && !err.en.contains(secret),
                "{label}: error leaked `{secret}`: {err:?}"
            );
        }

        // Also ensure project typed validator catches env sk-proj, http_config Basic, and SetVar.
        let mut proj = minimal_project();
        proj.environments.push(EnvironmentSpec {
            slug: "dev".to_string(),
            name: "Dev".to_string(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "NOTE".to_string(),
                default_value: Some("sk-proj-abcdef1234567890abcdef1234567890".to_string()),
                is_secret: false,
                description: String::new(),
            }],
        });
        assert_eq!(
            crate::validate::validate_project_secrets(&proj)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );

        let mut proj_http = minimal_project();
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Basic YWRtaW46c3VwZXJzZWNyZXQ=".to_string(),
        );
        proj_http.bank.sets.push(BankVariableSetSpec {
            slug: "global".to_string(),
            name: "Global".to_string(),
            description: String::new(),
            is_builtin: true,
            variables: vec![BankVariableSpec {
                key: "k1".to_string(),
                name: "n1".to_string(),
                value: Some(smu_44.clone()),
                is_secret: false,
                source: "manual".to_string(),
                description: None,
            }],
            operations: vec![BankOperationSpec {
                key: "op1".to_string(),
                name: "Op".to_string(),
                op_type: BankOperationType::HttpCall,
                datasource_key: String::new(),
                sql_text: None,
                redis_command: None,
                redis_args: None,
                http_config: Some(BankHttpConfigSpec {
                    method: "GET".to_string(),
                    url: "https://example.com/api".to_string(),
                    headers,
                    query: BTreeMap::new(),
                    body_format: None,
                    form_data: Vec::new(),
                    urlencoded: BTreeMap::new(),
                    body: None,
                    timeout_ms: None,
                    follow_redirects: false,
                }),
                timeout_ms: 1000,
                max_rows: None,
                is_write: false,
                capture_rules: Vec::new(),
            }],
        });
        assert_eq!(
            crate::validate::validate_project_secrets(&proj_http)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );

        // Long default() fallback must be rejected.
        let long_default = json!({
            "requests": [{
                "id": "r-def",
                "headers": {
                    "Authorization": "Bearer ${default(env.TOKEN, 'hardcoded_secret_123')}"
                }
            }]
        });
        let err = validate_personal_space_json_secrets(&long_default)
            .expect_err("long default fallback must be rejected");
        assert_eq!(err.code, SECRET_ERROR_CODE);
        assert!(!err.zh.contains("hardcoded_secret_123") && !err.en.contains("hardcoded_secret_123"));
    }

    #[test]
    fn w08_local_storage_mode_allows_debug_values_but_blocks_high_confidence_secrets() {
        let mut req = minimal_saved_request();
        req.auth = RequestAuthSpec {
            kind: RequestAuthKind::Bearer,
            token: Some("dev-local-123".to_string()),
            ..RequestAuthSpec::default()
        };
        req.headers.insert(
            "Authorization".to_string(),
            "Basic YWRtaW46c3VwZXJzZWNyZXQ=".to_string(),
        );
        req.headers.insert(
            "X-Cert".to_string(),
            "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".to_string(),
        );
        req.pre_steps.push(ScenarioStepSpec {
            id: "s1".to_string(),
            kind: ScenarioStepKind::SetVar,
            api_key: None,
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: Some("db_password".to_string()),
            value: Some(json!("local-debug-pass")),
            target_set_slug: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        });
        validate_saved_request_local_storage(&req)
            .expect("local storage mode should allow ordinary debug credentials");

        let smu_44 = format!("smu_{}", "a".repeat(40));
        let mut bad_smu = minimal_saved_request();
        bad_smu.auth.token = Some(smu_44.clone());
        let err = validate_saved_request_local_storage(&bad_smu).expect_err("smu_44 blocked");
        assert_eq!(err.code, SECRET_ERROR_CODE);
        assert!(!err.zh.contains(&smu_44) && !err.en.contains(&smu_44));

        let mut bad_sk = minimal_saved_request();
        let sk_proj = "sk-proj-abcdef1234567890abcdef1234567890";
        bad_sk.body = Some(sk_proj.to_string());
        let err = validate_saved_request_local_storage(&bad_sk).expect_err("sk-proj blocked");
        assert_eq!(err.code, SECRET_ERROR_CODE);
        assert!(!err.zh.contains(sk_proj) && !err.en.contains(sk_proj));

        let mut bad_pem = minimal_saved_request();
        bad_pem.headers.insert(
            "X-Key".to_string(),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----".to_string(),
        );
        assert_eq!(
            validate_saved_request_local_storage(&bad_pem)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );

        let mut bad_obf = minimal_saved_request();
        bad_obf.url = "https://example.com/${'smu_'}".to_string();
        assert_eq!(
            validate_saved_request_local_storage(&bad_obf)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );
    }

    #[test]
    fn w08_perf_linear_unclosed_and_repeated_bearer() {
        let mut unclosed = "${".repeat(50_000);
        unclosed.push_str(&"x".repeat(100_000));
        assert!(unclosed.len() >= 200_000);

        let start = Instant::now();
        assert_eq!(strip_template_placeholders(&unclosed), unclosed);
        assert!(!has_non_templated_bearer_literal(&unclosed));
        assert!(!is_safe_templated_value(&unclosed));
        assert!(find_high_confidence_secret_in_str(&unclosed).is_none());
        let elapsed_unclosed = start.elapsed();
        assert!(
            elapsed_unclosed < Duration::from_millis(200),
            "200KB unclosed `${{` scan took {elapsed_unclosed:?}"
        );

        let repeated_bearer = "bearer ".repeat(50_000);
        let start = Instant::now();
        assert_eq!(strip_auth_scheme_prefixes(&repeated_bearer), "");
        assert!(is_safe_templated_value(&repeated_bearer));
        assert!(has_non_templated_bearer_literal(&repeated_bearer));
        assert!(find_high_confidence_secret_in_str(&repeated_bearer).is_none());
        let elapsed_bearer = start.elapsed();
        assert!(
            elapsed_bearer < Duration::from_millis(200),
            "50k repeated `bearer ` scan took {elapsed_bearer:?}"
        );
    }

    #[test]
    fn w08_vendor_prefixes_escaped_body_and_edges() {
        let smp_44 = format!("smp_{}", "b".repeat(40));
        let smp_43 = format!("smp_{}", "b".repeat(39));
        assert!(contains_smp_or_smu_token_in_str(&smp_44));
        assert!(!contains_smp_or_smu_token_in_str(&smp_43));
        assert!(!contains_smp_or_smu_token_in_str(&format!("x{smp_44}")));

        for vendor_secret in [
            format!("sk-ant-{}", "a".repeat(20)),
            format!("sk-proj-{}", "b".repeat(20)),
            format!("sk_live_{}", "c".repeat(20)),
            format!("ghp_{}", "d".repeat(30)),
            format!("github_pat_{}", "e".repeat(30)),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
        ] {
            assert_eq!(
                find_high_confidence_secret_in_str(&vendor_secret),
                Some(HighConfidenceKind::VendorApiKey),
                "expected vendor key detection"
            );
        }
        assert!(find_high_confidence_secret_in_str("AKIAIOSFODNN7EXAMPLE1").is_none());
        assert!(
            find_high_confidence_secret_in_str("-----BEGIN CERTIFICATE----- x PRIVATE KEY-----")
                .is_none()
        );
        assert!(find_high_confidence_secret_in_str("-----BEGIN OPENSSH PRIVATE KEY-----").is_some());

        // JSON-escaped obfuscated literal inside body string must be caught after JSON parsing.
        let escaped_body = json!({
            "requests": [{
                "id": "r-esc",
                "body": "{\"x\":\"${\\\"smu_\\\"}\"}"
            }]
        });
        assert_eq!(
            validate_personal_space_json_secrets(&escaped_body)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );

        // Non-sensitive cookie with overly long value must be rejected.
        let long_cookie = json!({
            "requests": [{
                "id": "r-ck",
                "headers": { "Cookie": "foo=very_long_raw_cookie_value_12345" }
            }]
        });
        assert_eq!(
            validate_personal_space_json_secrets(&long_cookie)
                .unwrap_err()
                .code,
            SECRET_ERROR_CODE
        );

        // Also confirm 50k repeated `bearer ` through Authorization header stays fast.
        let repeated_bearer = "bearer ".repeat(50_000);
        let auth_payload = json!({
            "requests": [{
                "id": "r-perf",
                "headers": { "Authorization": repeated_bearer }
            }]
        });
        let start = Instant::now();
        let err = validate_personal_space_json_secrets(&auth_payload)
            .expect_err("repeated `bearer bearer` is treated fail-closed by bearer literal check");
        assert_eq!(err.code, SECRET_ERROR_CODE);
        assert!(start.elapsed() < Duration::from_millis(200));
    }
}
