//! Bilingual error payload shared across all SimMock core crates.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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
}
