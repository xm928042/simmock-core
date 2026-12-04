//! Canonical project contract models, schemas, and format converters for SimMock.

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-protocol"
}

/// Verifies upstream dependency linkage to `simmock-template` and `simmock-matcher`.
#[must_use]
pub const fn upstream_crates() -> (&'static str, &'static str) {
    (
        simmock_template::crate_name(),
        simmock_matcher::crate_name(),
    )
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_crates};

    #[test]
    fn links_upstream_template_and_matcher() {
        assert_eq!(crate_name(), "simmock-protocol");
        assert_eq!(
            upstream_crates(),
            ("simmock-template", "simmock-matcher")
        );
    }
}
