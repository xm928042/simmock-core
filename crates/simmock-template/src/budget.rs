//! Resource guardrails for sandboxed template rendering.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default maximum wall-clock render budget in milliseconds (`5,000 ms`).
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// Default maximum rendered output size in bytes (`1 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1_048_576;

/// Default maximum AST nesting depth (`64`).
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Default maximum number of items produced by a single `repeat()` expansion (`10,000`).
pub const DEFAULT_MAX_REPEAT_ITEMS: usize = 10_000;

/// Safety limits enforced during template evaluation and JSON AST expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RenderBudget {
    /// Maximum execution duration in milliseconds.
    pub timeout_ms: u64,
    /// Maximum rendered payload size in bytes.
    pub max_output_bytes: usize,
    /// Maximum JSON AST recursion depth.
    pub max_depth: usize,
    /// Maximum iterations allowed for a single `repeat()` directive.
    pub max_repeat_items: usize,
}

impl Default for RenderBudget {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_repeat_items: DEFAULT_MAX_REPEAT_ITEMS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BilingualError;

    #[test]
    fn render_budget_default_matches_spec_caps() {
        let budget = RenderBudget::default();
        assert_eq!(budget.timeout_ms, 5_000);
        assert_eq!(budget.max_output_bytes, 1_048_576);
        assert_eq!(budget.max_depth, 64);
        assert_eq!(budget.max_repeat_items, 10_000);
    }

    #[test]
    fn bilingual_error_preserves_code_and_messages() {
        let err = BilingualError::new("template.budget_exceeded", "渲染超时", "Render timed out");
        assert_eq!(err.code, "template.budget_exceeded");
        assert_eq!(err.zh, "渲染超时");
        assert_eq!(err.en, "Render timed out");
        assert!(err.to_string().contains("template.budget_exceeded"));
    }
}
