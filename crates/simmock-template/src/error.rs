//! Bilingual error payload shared across all SimMock core crates.

use std::error::Error as StdError;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Sentinel prefix embedded in `minijinja::Error` details to transport structured [`BilingualError`]s losslessly.
pub const BILINGUAL_ERR_PREFIX: &str = "SIMMOCK_BILINGUAL_ERR::";

/// Structured bilingual error returned by SimMock core engines and validators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("[{code}] {en} / {zh}")]
pub struct BilingualError {
    /// Stable dotted error code (for example `"protocol.secret_plaintext_forbidden"`).
    pub code: String,
    /// Simplified Chinese diagnostic message.
    pub zh: String,
    /// English diagnostic message.
    pub en: String,
}

impl BilingualError {
    /// Creates a new [`BilingualError`] from a code and bilingual messages.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        zh: impl Into<String>,
        en: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            zh: zh.into(),
            en: en.into(),
        }
    }

    /// Creates a `"template.var_cycle_detected"` error when variable definitions form a reference cycle.
    #[must_use]
    pub fn template_var_cycle(chain: impl AsRef<str>) -> Self {
        let chain = chain.as_ref();
        Self::new(
            "template.var_cycle_detected",
            format!("检测到变量循环引用：{chain}"),
            format!("Detected variable reference cycle: {chain}"),
        )
    }

    /// Creates a `"template.undefined_variable"` error.
    #[must_use]
    pub fn template_undefined_variable(
        detail_zh: impl Into<String>,
        detail_en: impl Into<String>,
    ) -> Self {
        Self::new("template.undefined_variable", detail_zh, detail_en)
    }

    /// Creates a `"template.forbidden_method"` error for blocked mutable container methods.
    #[must_use]
    pub fn template_forbidden_method(method: impl AsRef<str>) -> Self {
        let method = method.as_ref();
        Self::new(
            "template.forbidden_method",
            format!("沙箱禁止调用容器可变方法 `.{method}()`"),
            format!("Sandbox forbids calling mutable container method `.{method}()`"),
        )
    }

    /// Creates a `"template.budget_exceeded"` error.
    #[must_use]
    pub fn template_budget_exceeded(
        reason_zh: impl Into<String>,
        reason_en: impl Into<String>,
    ) -> Self {
        Self::new("template.budget_exceeded", reason_zh, reason_en)
    }

    /// Creates a `"template.invalid_argument"` error for a template function or operation.
    #[must_use]
    pub fn template_invalid_argument(
        func: impl AsRef<str>,
        reason_zh: impl Into<String>,
        reason_en: impl Into<String>,
    ) -> Self {
        let func = func.as_ref();
        Self::new(
            "template.invalid_argument",
            format!("函数 `{func}` 参数无效：{}", reason_zh.into()),
            format!("Invalid argument for `{func}`: {}", reason_en.into()),
        )
    }

    /// Creates a `"template.syntax_error"` error.
    #[must_use]
    pub fn template_syntax_error(
        reason_zh: impl Into<String>,
        reason_en: impl Into<String>,
    ) -> Self {
        Self::new("template.syntax_error", reason_zh, reason_en)
    }

    /// Creates a `"template.namespace_not_renderable"` error when an `env`, `vars`, or `vars.<set_slug>` container is rendered directly.
    #[must_use]
    pub fn template_namespace_not_renderable(namespace: &str) -> Self {
        let (zh, en) = match namespace {
            "env" => (
                "不能直接渲染环境变量命名空间 `env`，请指定具体变量名，例如 `${env.变量名}`".to_owned(),
                "Cannot render environment namespace `env` directly; specify a variable name such as `${env.<var>}`".to_owned(),
            ),
            "vars" => (
                "不能直接渲染变量命名空间 `vars`，请指定集合与变量名，例如 `${vars.<集合名>.<变量名>}` 或环境变量 `${env.变量名}`".to_owned(),
                "Cannot render variable namespace `vars` directly; specify a set and variable name such as `${vars.<set_slug>.<var_name>}` or environment variable `${env.<var>}`".to_owned(),
            ),
            ns if ns.starts_with("vars.") => (
                format!("不能直接渲染变量命名空间 `{ns}`，请指定具体变量名，例如 `${{{ns}.变量名}}`（通用格式：`${{vars.<集合名>.<变量名>}}`）"),
                format!("Cannot render variable namespace `{ns}` directly; specify a variable name such as `${{{ns}.<var_name>}}` (format: `${{vars.<set_slug>.<var_name>}}`)"),
            ),
            other => (
                format!("不能直接渲染命名空间 `{other}`，请指定具体变量名，例如 `${{vars.<集合名>.<变量名>}}` 或 `${{env.变量名}}`"),
                format!("Cannot render namespace `{other}` directly; specify a variable name such as `${{vars.<set_slug>.<var_name>}}` or `${{env.<var>}}`"),
            ),
        };
        Self::new("template.namespace_not_renderable", zh, en)
    }

    /// Creates a `"template.directive_repeat_object_key"` error when `$repeat` is used as an object key.
    #[must_use]
    pub fn template_directive_repeat_object_key() -> Self {
        Self::new(
            "template.directive_repeat_object_key",
            "不允许将 `$repeat` 作为对象键，请改为数组首元素 `\"${repeat(...)}\"`",
            "`$repeat` cannot be used as an object key; use `\"${repeat(...)}\"` as the first array element",
        )
    }

    /// Creates a `"template.directive_homoglyph"` error for non-ASCII homoglyph directive keys.
    #[must_use]
    pub fn template_directive_homoglyph(key: impl AsRef<str>) -> Self {
        let key = key.as_ref();
        Self::new(
            "template.directive_homoglyph",
            format!("指令键 `{key}` 包含非 ASCII 同形字字符，请改用标准 ASCII 指令名"),
            format!("Directive key `{key}` contains non-ASCII homoglyph characters; use standard ASCII directive names"),
        )
    }

    /// Creates a `"template.directive_typo"` error with a suggested valid directive name.
    #[must_use]
    pub fn template_directive_typo(
        key: impl AsRef<str>,
        suggestion: impl AsRef<str>,
    ) -> Self {
        let key = key.as_ref();
        let suggestion = suggestion.as_ref();
        Self::new(
            "template.directive_typo",
            format!("未知指令 `{key}`，你是否想写 `{suggestion}`？"),
            format!("Unknown directive `{key}`; did you mean `{suggestion}`?"),
        )
    }

    /// Creates a `"template.unknown_directive"` error.
    #[must_use]
    pub fn template_unknown_directive(key: impl AsRef<str>) -> Self {
        let key = key.as_ref();
        Self::new(
            "template.unknown_directive",
            format!("未注册的模板指令 `{key}`"),
            format!("Unknown template directive `{key}`"),
        )
    }

    /// Creates a `"template.http_disabled"` error when `http_*` is called without an `HttpTransport`.
    #[must_use]
    pub fn template_http_disabled(func: impl AsRef<str>) -> Self {
        let func = func.as_ref();
        Self::new(
            "template.http_disabled",
            format!("当前场景不支持调用出站函数 `{func}`（仅在 Mock 响应、模板预览、主动请求与场景主步骤中可用）"),
            format!("Outbound HTTP function `{func}` is not available in this context (only enabled in Mock responses, template previews, outbound requests, and scenario main steps)"),
        )
    }

    /// Creates a `"template.http_failed"` error for failed outbound `http_*` calls.
    #[must_use]
    pub fn template_http_failed(status: u16, detail: impl AsRef<str>) -> Self {
        let detail = detail.as_ref();
        Self::template_http_failed_bilingual(status, detail, detail)
    }

    /// Creates a `"template.http_failed"` error with distinct Simplified Chinese and English details.
    #[must_use]
    pub fn template_http_failed_bilingual(
        status: u16,
        detail_zh: impl AsRef<str>,
        detail_en: impl AsRef<str>,
    ) -> Self {
        Self::new(
            "template.http_failed",
            format!("HTTP 请求失败（状态码 {status}）：{}", detail_zh.as_ref()),
            format!("HTTP request failed (status {status}): {}", detail_en.as_ref()),
        )
    }
}

/// Encodes a [`BilingualError`] into a [`minijinja::Error`] via the JSON sentinel prefix.
#[must_use]
pub fn encode_jinja_error(kind: minijinja::ErrorKind, err: &BilingualError) -> minijinja::Error {
    let payload = match serde_json::to_string(err) {
        Ok(json) => format!("{BILINGUAL_ERR_PREFIX}{json}"),
        Err(_) => format!(
            "{BILINGUAL_ERR_PREFIX}{}",
            serde_json::json!({
                "code": err.code,
                "zh": err.zh,
                "en": err.en,
            })
        ),
    };
    minijinja::Error::new(kind, payload)
}

pub(crate) fn decode_sentinel_from_str(text: &str) -> Option<BilingualError> {
    let idx = text.find(BILINGUAL_ERR_PREFIX)?;
    let rest = &text[idx + BILINGUAL_ERR_PREFIX.len()..];
    let mut de = serde_json::Deserializer::from_str(rest);
    BilingualError::deserialize(&mut de).ok()
}

/// Extracts a [`BilingualError`] from a [`minijinja::Error`], decoding the JSON sentinel if present
/// or mapping `minijinja::ErrorKind` cleanly to a structured fallback error.
#[must_use]
pub fn extract_bilingual_error(err: &minijinja::Error) -> BilingualError {
    if let Some(detail) = err.detail() {
        if let Some(decoded) = decode_sentinel_from_str(detail) {
            return decoded;
        }
    }

    let display = err.to_string();
    if let Some(decoded) = decode_sentinel_from_str(&display) {
        return decoded;
    }

    let mut source = StdError::source(err);
    while let Some(inner) = source {
        if let Some(decoded) = decode_sentinel_from_str(&inner.to_string()) {
            return decoded;
        }
        source = inner.source();
    }

    let detail_msg = err
        .detail()
        .map(str::to_string)
        .unwrap_or_else(|| display);

    match err.kind() {
        minijinja::ErrorKind::UndefinedError => BilingualError::template_undefined_variable(
            format!("未定义的模板变量：{detail_msg}"),
            detail_msg,
        ),
        minijinja::ErrorKind::SyntaxError | minijinja::ErrorKind::BadEscape => {
            BilingualError::template_syntax_error(
                format!("模板语法错误：{detail_msg}"),
                detail_msg,
            )
        }
        minijinja::ErrorKind::OutOfFuel => BilingualError::template_budget_exceeded(
            format!("模板执行燃料耗尽（计算步骤过多）：{detail_msg}"),
            format!("Template execution out of fuel: {detail_msg}"),
        ),
        minijinja::ErrorKind::MissingArgument
        | minijinja::ErrorKind::TooManyArguments
        | minijinja::ErrorKind::InvalidOperation
        | minijinja::ErrorKind::BadSerialization
        | minijinja::ErrorKind::CannotUnpack
        | minijinja::ErrorKind::UnknownFunction
        | minijinja::ErrorKind::UnknownMethod
        | minijinja::ErrorKind::UnknownFilter
        | minijinja::ErrorKind::UnknownTest
        | minijinja::ErrorKind::NonKey
        | minijinja::ErrorKind::NonPrimitive => BilingualError::template_invalid_argument(
            "template",
            format!("模板求值操作或参数无效：{detail_msg}"),
            detail_msg,
        ),
        _ => BilingualError::template_syntax_error(
            format!("模板求值错误：{detail_msg}"),
            detail_msg,
        ),
    }
}

impl From<simmock_faker::FakerError> for BilingualError {
    fn from(err: simmock_faker::FakerError) -> Self {
        Self {
            code: err.code,
            zh: err.zh,
            en: err.en,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BilingualError;
    use simmock_faker::FakerError;

    #[test]
    fn converts_faker_error_into_bilingual_error_losslessly() {
        let faker_err = FakerError::unknown_member("foo", "zh_CN");
        let expected_zh = faker_err.zh.clone();
        let expected_en = faker_err.en.clone();
        let converted = BilingualError::from(faker_err);
        assert_eq!(converted.code, "faker.unknown_member");
        assert_eq!(converted.zh, expected_zh);
        assert_eq!(converted.en, expected_en);

        let json = serde_json::to_string(&converted).expect("serialize converted error");
        let round_trip: BilingualError =
            serde_json::from_str(&json).expect("deserialize converted error");
        assert_eq!(round_trip, converted);
    }

    #[test]
    fn encodes_and_extracts_bilingual_error_losslessly_through_minijinja() {
        let original = BilingualError::template_invalid_argument(
            "random_int",
            "min 不能大于 max",
            "min must not exceed max",
        );
        let jinja_err = super::encode_jinja_error(minijinja::ErrorKind::InvalidOperation, &original);
        let raw_display = jinja_err.to_string();
        assert!(raw_display.contains(super::BILINGUAL_ERR_PREFIX));

        let extracted = super::extract_bilingual_error(&jinja_err);
        assert_eq!(extracted, original);
    }

    #[test]
    fn extracts_bilingual_error_from_wrapped_or_fallback_minijinja_errors() {
        let undef = minijinja::Error::new(
            minijinja::ErrorKind::UndefinedError,
            "variable 'missing_field' is undefined",
        );
        let extracted_undef = super::extract_bilingual_error(&undef);
        assert_eq!(extracted_undef.code, "template.undefined_variable");
        assert!(extracted_undef.en.contains("missing_field"));

        let syntax = minijinja::Error::new(
            minijinja::ErrorKind::SyntaxError,
            "unexpected end of template",
        );
        let extracted_syntax = super::extract_bilingual_error(&syntax);
        assert_eq!(extracted_syntax.code, "template.syntax_error");
        assert!(extracted_syntax.en.contains("unexpected end of template"));
    }

    #[test]
    fn structured_error_constructors_produce_expected_codes_and_bilingual_text() {
        let cases = [
            (
                BilingualError::template_undefined_variable("缺少字段", "missing field"),
                "template.undefined_variable",
            ),
            (
                BilingualError::template_forbidden_method("pop"),
                "template.forbidden_method",
            ),
            (
                BilingualError::template_budget_exceeded("超出深度", "depth exceeded"),
                "template.budget_exceeded",
            ),
            (
                BilingualError::template_invalid_argument("len", "参数无效", "invalid argument"),
                "template.invalid_argument",
            ),
            (
                BilingualError::template_syntax_error("语法错误", "syntax error"),
                "template.syntax_error",
            ),
            (
                BilingualError::template_directive_repeat_object_key(),
                "template.directive_repeat_object_key",
            ),
            (
                BilingualError::template_directive_homoglyph("$іf"),
                "template.directive_homoglyph",
            ),
            (
                BilingualError::template_directive_typo("$swtich", "$switch"),
                "template.directive_typo",
            ),
            (
                BilingualError::template_unknown_directive("$foo"),
                "template.unknown_directive",
            ),
            (
                BilingualError::template_http_disabled("http_get"),
                "template.http_disabled",
            ),
            (
                BilingualError::template_http_failed(502, "bad gateway"),
                "template.http_failed",
            ),
            (
                BilingualError::template_var_cycle("vars.global.a -> vars.global.a"),
                "template.var_cycle_detected",
            ),
        ];

        for (err, expected_code) in cases {
            assert_eq!(err.code, expected_code);
            assert!(!err.zh.trim().is_empty());
            assert!(!err.en.trim().is_empty());
        }
    }
}
