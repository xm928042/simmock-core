//! Sandboxed template evaluation and JSON AST directives for SimMock.

/// Returns the crate identifier along with its upstream faker dependency name.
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
