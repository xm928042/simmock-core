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
