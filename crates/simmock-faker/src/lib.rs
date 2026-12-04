//! Locale-aware synthetic data generators for SimMock.

pub mod locales;

pub use locales::{
    by_short, resolve_locale, FakerLocale, LocaleResolution, DEFAULT_LOCALE_CODE,
    EMBEDDED_LOCALES, FALLBACK_LOCALE_CODE,
};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-faker"
}

#[cfg(test)]
mod tests {
    use super::crate_name;

    #[test]
    fn exposes_crate_name() {
        assert_eq!(crate_name(), "simmock-faker");
    }
}
