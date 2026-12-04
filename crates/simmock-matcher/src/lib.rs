//! Multi-protocol request matching, templatization, and schema diffing for SimMock.

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-matcher"
}

/// Verifies upstream dependency linkage to `simmock-template`.
#[must_use]
pub const fn upstream_template_name() -> &'static str {
    simmock_template::crate_name()
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_template_name};

    #[test]
    fn links_upstream_template() {
        assert_eq!(crate_name(), "simmock-matcher");
        assert_eq!(upstream_template_name(), "simmock-template");
    }
}
