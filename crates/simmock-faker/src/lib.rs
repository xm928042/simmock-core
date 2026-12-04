//! Locale-aware synthetic data generators for SimMock.

pub mod catalog;
pub mod cn;
pub mod datasets;
pub mod engine;
pub mod error;
pub mod generic;
pub mod locales;
pub mod types;

pub use catalog::{find_method_doc, method_catalog, FakerMethodDoc};
pub use cn::{
    bank_card_cn, id_card_cn, mobile, plate_cn, uscc, verify_id_card_cn, verify_luhn, verify_uscc,
};
pub use datasets::{dataset_for_locale, dataset_or_fallback, LocaleDataset};
pub use engine::FakerEngine;
pub use error::FakerError;
pub use locales::{
    by_short, resolve_locale, FakerLocale, LocaleResolution, DEFAULT_LOCALE_CODE,
    EMBEDDED_LOCALES, FALLBACK_LOCALE_CODE,
};
pub use types::{FakerArg, FakerValue};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-faker"
}

#[cfg(test)]
mod tests {
    use super::{crate_name, FakerError};

    #[test]
    fn exposes_crate_name() {
        assert_eq!(crate_name(), "simmock-faker");
    }

    #[test]
    fn faker_error_builders_use_expected_codes() {
        assert_eq!(
            FakerError::missing_parens("name").code,
            "faker.missing_parens"
        );
    }
}
