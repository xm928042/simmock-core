//! Bilingual error definitions for the `simmock-faker` engine.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Structured bilingual error emitted by `simmock-faker` resolution and generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("[{code}] {en} / {zh}")]
pub struct FakerError {
    /// Stable dotted error code (for example `"faker.missing_parens"`).
    pub code: String,
    /// Simplified Chinese diagnostic message.
    pub zh: String,
    /// English diagnostic message.
    pub en: String,
}

impl FakerError {
    /// Error emitted when a Faker method is referenced without trailing parentheses.
    #[must_use]
    pub fn missing_parens(member: &str) -> Self {
        Self {
            code: "faker.missing_parens".to_owned(),
            zh: format!("Faker 方法 `{member}` 缺少调用括号，请改写为 `{member}()`"),
            en: format!("Faker method `{member}` is missing parentheses; call it as `{member}()`"),
        }
    }

    /// Error emitted when an unknown Faker member or method is invoked.
    #[must_use]
    pub fn unknown_member(member: &str, locale: &str) -> Self {
        Self {
            code: "faker.unknown_member".to_owned(),
            zh: format!("Faker 语种 `{locale}` 中不存在成员或方法 `{member}`"),
            en: format!("Unknown Faker member or method `{member}` for locale `{locale}`"),
        }
    }

    /// Error emitted when a mainland-China-only method is invoked on a non-`zh_CN` locale.
    #[must_use]
    pub fn locale_concept_unsupported(method: &str, locale: &str) -> Self {
        Self {
            code: "faker.locale_concept_unsupported".to_owned(),
            zh: format!("Faker 方法 `{method}` 仅支持中国大陆语种 `zh_CN`，当前语种 `{locale}` 不适用"),
            en: format!(
                "Faker method `{method}` is only supported for locale `zh_CN`, not `{locale}`"
            ),
        }
    }

    /// Error emitted when an unsupported mobile carrier alias is passed to `mobile(...)`.
    #[must_use]
    pub fn unknown_mobile_operator(operator: &str) -> Self {
        Self {
            code: "faker.unknown_mobile_operator".to_owned(),
            zh: format!(
                "未知的手机号运营商 `{operator}`，可选值：移动/联通/电信（或 cmcc/cucc/chinatelecom）"
            ),
            en: format!(
                "Unknown mobile operator `{operator}`; expected cmcc/cucc/chinatelecom (or 移动/联通/电信)"
            ),
        }
    }

    /// Error emitted when a Faker method receives an out-of-range or mismatched argument.
    #[must_use]
    pub fn invalid_argument(
        method: &str,
        zh: impl Into<String>,
        en: impl Into<String>,
    ) -> Self {
        Self {
            code: "faker.invalid_argument".to_owned(),
            zh: format!("Faker 方法 `{method}` 参数无效：{}", zh.into()),
            en: format!("Invalid argument for Faker method `{method}`: {}", en.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FakerError;

    #[test]
    fn constructs_all_bilingual_error_variants() {
        let missing = FakerError::missing_parens("name");
        assert_eq!(missing.code, "faker.missing_parens");
        assert!(missing.zh.contains("name()"));
        assert!(missing.en.contains("name()"));

        let unknown = FakerError::unknown_member("bogus", "ja_JP");
        assert_eq!(unknown.code, "faker.unknown_member");
        assert!(unknown.zh.contains("bogus"));
        assert!(unknown.en.contains("ja_JP"));

        let unsupported = FakerError::locale_concept_unsupported("id_card_cn", "en_US");
        assert_eq!(unsupported.code, "faker.locale_concept_unsupported");
        assert!(unsupported.zh.contains("zh_CN"));
        assert!(unsupported.en.contains("zh_CN"));

        let operator = FakerError::unknown_mobile_operator("unknown_carrier");
        assert_eq!(operator.code, "faker.unknown_mobile_operator");
        assert!(operator.zh.contains("移动/联通/电信"));
        assert!(operator.en.contains("cmcc/cucc/chinatelecom"));

        let invalid = FakerError::invalid_argument(
            "bank_card_cn",
            "卡号长度必须在 16..=19 之间",
            "card length must be within 16..=19",
        );
        assert_eq!(invalid.code, "faker.invalid_argument");
        assert!(invalid.zh.contains("bank_card_cn"));
        assert!(invalid.en.contains("16..=19"));
    }

    #[test]
    fn formats_display_string_cleanly() {
        let err = FakerError::missing_parens("email");
        let rendered = err.to_string();
        assert!(rendered.starts_with("[faker.missing_parens] "));
        assert!(rendered.contains("email()"));
    }
}
