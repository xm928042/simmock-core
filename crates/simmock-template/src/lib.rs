//! Sandboxed template evaluation and JSON AST directives for SimMock.

pub mod budget;
pub mod error;
pub mod outbound;

pub use budget::{
    RenderBudget, DEFAULT_MAX_DEPTH, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_REPEAT_ITEMS,
    DEFAULT_TIMEOUT_MS,
};
pub use error::BilingualError;
pub use outbound::{OutboundBlockedError, OutboundCaller, OutboundContext, OutboundPolicy};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-template"
}

/// Verifies upstream dependency linkage to `simmock-faker`.
#[must_use]
pub const fn upstream_faker_name() -> &'static str {
    simmock_faker::crate_name()
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_faker_name};

    #[test]
    fn links_upstream_faker() {
        assert_eq!(crate_name(), "simmock-template");
        assert_eq!(upstream_faker_name(), "simmock-faker");
    }
}
