//! Unified dynamic dispatch, seeded determinism, and bilingual concept guards for `simmock-faker`.

use std::borrow::Cow;

use rand::rngs::SmallRng;
use rand::SeedableRng;

use crate::catalog::find_method_doc;
use crate::cn;
use crate::datasets::{self, dataset_or_fallback};
use crate::error::FakerError;
use crate::generic;
use crate::locales::{resolve_locale, LocaleResolution};
use crate::types::{FakerArg, FakerValue};

/// Stateful synthetic data engine holding resolved locale metadata and a deterministic RNG.
#[derive(Debug, Clone)]
pub struct FakerEngine {
    resolution: LocaleResolution,
    rng: SmallRng,
    seeded: bool,
}

impl FakerEngine {
    /// Creates a new engine initialized from OS entropy for the requested locale.
    #[must_use]
    pub fn new(locale: Option<&str>) -> Self {
        Self {
            resolution: resolve_locale(locale),
            rng: SmallRng::from_entropy(),
            seeded: false,
        }
    }

    /// Creates a new deterministic engine seeded with `seed` for reproducible output sequences.
    #[must_use]
    pub fn with_seed(locale: Option<&str>, seed: u64) -> Self {
        Self {
            resolution: resolve_locale(locale),
            rng: SmallRng::seed_from_u64(seed),
            seeded: true,
        }
    }

    /// Returns the canonical resolved locale code (for example `"zh_CN"` or `"en"`).
    #[must_use]
    pub fn locale_code(&self) -> &'static str {
        match &self.resolution.locale.code {
            Cow::Borrowed(s) => s,
            Cow::Owned(s) => s.as_str(),
        }
    }

    /// Returns the full [`LocaleResolution`] including fallback diagnostics.
    #[must_use]
    pub const fn resolution(&self) -> &LocaleResolution {
        &self.resolution
    }

    /// Updates the active locale in place and returns the new [`LocaleResolution`].
    pub fn set_locale(&mut self, locale: Option<&str>) -> &LocaleResolution {
        self.resolution = resolve_locale(locale);
        &self.resolution
    }

    /// Consumes and returns this engine with its active locale updated.
    #[must_use]
    pub fn with_locale(mut self, locale: Option<&str>) -> Self {
        self.resolution = resolve_locale(locale);
        self
    }

    /// Returns `true` when `name` corresponds to a built-in method in [`crate::method_catalog`].
    #[must_use]
    pub fn has_method(&self, name: &str) -> bool {
        find_method_doc(name).is_some()
    }

    /// Builds the appropriate error when a member is accessed without trailing parentheses.
    #[must_use]
    pub fn missing_parens_error(&self, name: &str) -> FakerError {
        if self.has_method(name) {
            FakerError::missing_parens(name)
        } else {
            FakerError::unknown_member(name, self.locale_code())
        }
    }

    /// Dynamically invokes a built-in Faker method with argument validation and locale concept guards.
    ///
    /// # Errors
    ///
    /// Returns [`FakerError`] with code:
    /// - `"faker.unknown_member"` when `name` is not a built-in method;
    /// - `"faker.locale_concept_unsupported"` when a `zh_CN`-only method is called on another locale;
    /// - `"faker.unknown_mobile_operator"` when `mobile` receives an unrecognized operator alias;
    /// - `"faker.invalid_argument"` when argument count, type, or range is invalid.
    pub fn call(&mut self, name: &str, args: &[FakerArg]) -> Result<FakerValue, FakerError> {
        let locale_code = self.locale_code();
        let Some(doc) = find_method_doc(name) else {
            return Err(FakerError::unknown_member(name, locale_code));
        };

        if doc.cn_only && locale_code != "zh_CN" {
            return Err(FakerError::locale_concept_unsupported(name, locale_code));
        }

        match name {
            // Mainland China checksum & carrier generators (zh_CN only)
            "id_card_cn" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(cn::id_card_cn(&mut self.rng)))
            }
            "bank_card_cn" => {
                let length = parse_optional_int(name, args)?;
                Ok(FakerValue::String(cn::bank_card_cn(&mut self.rng, length)?))
            }
            "plate_cn" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(cn::plate_cn(&mut self.rng)))
            }
            "uscc" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(cn::uscc(&mut self.rng)))
            }
            "mobile" => {
                let operator = parse_optional_str(name, args)?;
                Ok(FakerValue::String(cn::mobile(&mut self.rng, operator)?))
            }
            // Localized dataset generators
            "name" | "first_name" | "last_name" | "phone" | "phone_number" | "email" | "address"
            | "city" | "province" | "state" | "company" | "sentence" | "paragraph" => {
                ensure_no_args(name, args)?;
                let dataset = dataset_or_fallback(locale_code);
                let out = match name {
                    "name" => dataset.name(&mut self.rng),
                    "first_name" => dataset.first_name(&mut self.rng),
                    "last_name" => dataset.last_name(&mut self.rng),
                    "phone" | "phone_number" => dataset.phone(&mut self.rng),
                    "email" => dataset.email(&mut self.rng),
                    "address" => dataset.address(&mut self.rng),
                    "city" => dataset.city(&mut self.rng),
                    "province" | "state" => dataset.province(&mut self.rng),
                    "company" => dataset.company(&mut self.rng),
                    "sentence" => dataset.sentence(&mut self.rng),
                    "paragraph" => dataset.paragraph(&mut self.rng),
                    _ => unreachable!("handled all localized zero-arg methods"),
                };
                Ok(FakerValue::String(out))
            }
            "text" => {
                let max_length = parse_optional_int(name, args)?;
                let dataset = dataset_or_fallback(locale_code);
                Ok(FakerValue::String(datasets::text(
                    dataset,
                    &mut self.rng,
                    max_length,
                )))
            }
            // Locale-independent generic generators
            "uuid" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::uuid(&mut self.rng)))
            }
            "unix_timestamp" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::Int(generic::unix_timestamp(
                    &mut self.rng,
                    self.seeded,
                )))
            }
            "latitude" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::Float(generic::latitude(&mut self.rng)))
            }
            "longitude" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::Float(generic::longitude(&mut self.rng)))
            }
            "color_hex" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::color_hex(&mut self.rng)))
            }
            "color_name" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::color_name(&mut self.rng)))
            }
            "file_ext" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::file_ext(&mut self.rng)))
            }
            "semver" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::semver(&mut self.rng)))
            }
            "currency_code" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::currency_code(&mut self.rng)))
            }
            "language_tag" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::language_tag(&mut self.rng)))
            }
            "ipv4" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::ipv4(&mut self.rng)))
            }
            "ipv6" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::ipv6(&mut self.rng)))
            }
            "user_agent" => {
                ensure_no_args(name, args)?;
                Ok(FakerValue::String(generic::user_agent(&mut self.rng)))
            }
            "binary" => {
                let length = parse_optional_int(name, args)?;
                Ok(FakerValue::Bytes(generic::binary(&mut self.rng, length)))
            }
            _ => Err(FakerError::unknown_member(name, locale_code)),
        }
    }
}

fn ensure_no_args(method: &str, args: &[FakerArg]) -> Result<(), FakerError> {
    if args.is_empty() {
        return Ok(());
    }
    Err(FakerError::invalid_argument(
        method,
        format!("该方法不接受参数，但收到 {} 个参数", args.len()),
        format!("expected 0 arguments, got {}", args.len()),
    ))
}

fn ensure_at_most_one_arg<'a>(
    method: &str,
    args: &'a [FakerArg],
) -> Result<Option<&'a FakerArg>, FakerError> {
    match args {
        [] => Ok(None),
        [single] => Ok(Some(single)),
        _ => Err(FakerError::invalid_argument(
            method,
            format!("最多接受 1 个参数，但收到 {} 个参数", args.len()),
            format!("expected at most 1 argument, got {}", args.len()),
        )),
    }
}

fn parse_optional_int(method: &str, args: &[FakerArg]) -> Result<Option<i64>, FakerError> {
    match ensure_at_most_one_arg(method, args)? {
        None | Some(FakerArg::Null) => Ok(None),
        Some(FakerArg::Int(n)) => Ok(Some(*n)),
        Some(_) => Err(FakerError::invalid_argument(
            method,
            "参数类型无效，期望整数或 null",
            "expected integer or null argument",
        )),
    }
}

fn parse_optional_str<'a>(
    method: &str,
    args: &'a [FakerArg],
) -> Result<Option<&'a str>, FakerError> {
    match ensure_at_most_one_arg(method, args)? {
        None | Some(FakerArg::Null) => Ok(None),
        Some(FakerArg::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(FakerError::invalid_argument(
            method,
            "参数类型无效，期望字符串或 null",
            "expected string or null argument",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::FakerEngine;
    use crate::catalog::method_catalog;
    use crate::cn::{verify_id_card_cn, verify_luhn, verify_uscc};
    use crate::types::{FakerArg, FakerValue};

    #[test]
    fn identical_seed_yields_identical_sequences_across_methods() {
        let mut a = FakerEngine::with_seed(Some("zh_CN"), 42);
        let mut b = FakerEngine::with_seed(Some("zh_CN"), 42);
        let mut c = FakerEngine::with_seed(Some("zh_CN"), 43);

        let methods = [
            "name",
            "id_card_cn",
            "bank_card_cn",
            "mobile",
            "plate_cn",
            "uscc",
            "uuid",
            "unix_timestamp",
            "latitude",
            "longitude",
            "binary",
            "text",
        ];

        let mut seq_a = Vec::new();
        let mut seq_b = Vec::new();
        let mut seq_c = Vec::new();

        for _ in 0..3 {
            for method in methods {
                seq_a.push(a.call(method, &[]).expect("engine a call"));
                seq_b.push(b.call(method, &[]).expect("engine b call"));
                seq_c.push(c.call(method, &[]).expect("engine c call"));
            }
        }

        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);
    }

    #[test]
    fn cn_only_methods_reject_non_zh_cn_locales() {
        let cn_methods = ["id_card_cn", "bank_card_cn", "plate_cn", "uscc", "mobile"];
        for locale in ["ja_JP", "en", "zh_TW", "en_US", "unknown_xx"] {
            let mut engine = FakerEngine::new(Some(locale));
            for method in cn_methods {
                let err = engine
                    .call(method, &[])
                    .expect_err("CN-only method must fail on non-zh_CN");
                assert_eq!(
                    err.code, "faker.locale_concept_unsupported",
                    "unexpected error code for {method} on {locale}"
                );
            }
            // Concept guard must still fire before argument validation.
            let err = engine
                .call("bank_card_cn", &[FakerArg::Int(15)])
                .expect_err("CN concept guard must fail first");
            assert_eq!(err.code, "faker.locale_concept_unsupported");
        }
    }

    #[test]
    fn has_method_missing_parens_and_unknown_member_work_consistently() {
        let mut engine = FakerEngine::new(Some("ja_JP"));

        assert!(engine.has_method("name"));
        assert!(engine.has_method("id_card_cn"));
        assert!(!engine.has_method("nonexistent"));

        assert_eq!(
            engine.missing_parens_error("name").code,
            "faker.missing_parens"
        );
        assert_eq!(
            engine.missing_parens_error("nonexistent").code,
            "faker.unknown_member"
        );

        let err = engine
            .call("nonexistent_field", &[])
            .expect_err("unknown method must error");
        assert_eq!(err.code, "faker.unknown_member");
    }

    #[test]
    fn validates_optional_and_zero_arg_constraints_and_clamps() {
        let mut engine = FakerEngine::with_seed(Some("zh_CN"), 2026);

        // Zero-arg methods reject any argument, including Null.
        for bad in [FakerArg::Int(1), FakerArg::Null] {
            let err = engine
                .call("name", &[bad])
                .expect_err("zero-arg method must reject arguments");
            assert_eq!(err.code, "faker.invalid_argument");
        }

        // bank_card_cn validation
        let err_str = engine
            .call("bank_card_cn", &[FakerArg::String("bad".into())])
            .expect_err("string arg must fail");
        assert_eq!(err_str.code, "faker.invalid_argument");

        let err_short = engine
            .call("bank_card_cn", &[FakerArg::Int(15)])
            .expect_err("length 15 must fail");
        assert_eq!(err_short.code, "faker.invalid_argument");

        let err_many = engine
            .call("bank_card_cn", &[FakerArg::Int(16), FakerArg::Int(19)])
            .expect_err("extra args must fail");
        assert_eq!(err_many.code, "faker.invalid_argument");

        let card19 = engine
            .call("bank_card_cn", &[FakerArg::Int(19)])
            .expect("length 19 succeeds")
            .into_string();
        assert_eq!(card19.len(), 19);
        assert!(verify_luhn(&card19));

        let card_null = engine
            .call("bank_card_cn", &[FakerArg::Null])
            .expect("Null arg succeeds")
            .into_string();
        assert!(matches!(card_null.len(), 16 | 19));
        assert!(verify_luhn(&card_null));

        // mobile validation
        let cmcc = engine
            .call("mobile", &[FakerArg::String("cmcc".into())])
            .expect("cmcc succeeds")
            .into_string();
        assert_eq!(cmcc.len(), 11);

        let err_carrier = engine
            .call("mobile", &[FakerArg::String("unknown_carrier".into())])
            .expect_err("unknown carrier must fail");
        assert_eq!(err_carrier.code, "faker.unknown_mobile_operator");

        let err_empty_carrier = engine
            .call("mobile", &[FakerArg::String(String::new())])
            .expect_err("empty carrier must fail");
        assert_eq!(err_empty_carrier.code, "faker.unknown_mobile_operator");

        let err_mobile_int = engine
            .call("mobile", &[FakerArg::Int(139)])
            .expect_err("int arg for mobile must fail");
        assert_eq!(err_mobile_int.code, "faker.invalid_argument");

        // text clamping & type checks
        let short_text = engine
            .call("text", &[FakerArg::Int(2)])
            .expect("text(2) clamps to min 5")
            .into_string();
        assert_eq!(short_text.chars().count(), 5);

        let long_text = engine
            .call("text", &[FakerArg::Int(10_000_000)])
            .expect("text(10M) clamps to 2000")
            .into_string();
        assert_eq!(long_text.chars().count(), 2000);

        let err_text = engine
            .call("text", &[FakerArg::Bool(true)])
            .expect_err("bool arg for text must fail");
        assert_eq!(err_text.code, "faker.invalid_argument");

        // binary clamping & type checks
        let bin_default = engine.call("binary", &[]).expect("binary() succeeds");
        assert_eq!(bin_default.as_bytes().map(<[u8]>::len), Some(16));

        let bin_min = engine
            .call("binary", &[FakerArg::Int(-5)])
            .expect("binary(-5) clamps to 1");
        assert_eq!(bin_min.as_bytes().map(<[u8]>::len), Some(1));

        let bin_max = engine
            .call("binary", &[FakerArg::Int(10_000_000)])
            .expect("binary(10M) clamps to 4096");
        assert_eq!(bin_max.as_bytes().map(<[u8]>::len), Some(4096));

        let err_bin = engine
            .call("binary", &[FakerArg::String("16".into())])
            .expect_err("string arg for binary must fail");
        assert_eq!(err_bin.code, "faker.invalid_argument");

        // Check CN checksums via engine
        let id = engine.call("id_card_cn", &[]).expect("id_card_cn").into_string();
        assert!(verify_id_card_cn(&id));
        let uscc_code = engine.call("uscc", &[]).expect("uscc").into_string();
        assert!(verify_uscc(&uscc_code));
    }

    #[test]
    fn locale_switching_and_accessors_behave_correctly() {
        let mut engine = FakerEngine::new(None);
        assert_eq!(engine.locale_code(), "zh_CN");
        assert!(!engine.resolution().used_fallback);

        let res = engine.set_locale(Some("ja"));
        assert_eq!(res.locale.code, "ja_JP");
        assert_eq!(engine.locale_code(), "ja_JP");

        let engine_fallback = engine.with_locale(Some("mars_XX"));
        assert_eq!(engine_fallback.locale_code(), "en");
        assert!(engine_fallback.resolution().used_fallback);
        assert!(engine_fallback.resolution().warning.is_some());
    }

    #[test]
    fn catalog_and_dispatch_stay_synchronized() {
        let mut zh_engine = FakerEngine::with_seed(Some("zh_CN"), 99);
        let mut en_engine = FakerEngine::with_seed(Some("en"), 99);

        for doc in method_catalog() {
            assert!(
                zh_engine.has_method(doc.name),
                "has_method missing catalog method {}",
                doc.name
            );
            let zh_val = zh_engine
                .call(doc.name, &[])
                .unwrap_or_else(|e| panic!("zh_CN call failed for {}: {e}", doc.name));
            match &zh_val {
                FakerValue::String(s) => assert!(!s.is_empty(), "{} returned empty string", doc.name),
                FakerValue::Int(n) => assert!(*n > 0, "{} returned non-positive int", doc.name),
                FakerValue::Float(f) => assert!(f.is_finite(), "{} returned non-finite float", doc.name),
                FakerValue::Bytes(b) => assert!(!b.is_empty(), "{} returned empty bytes", doc.name),
            }

            let en_res = en_engine.call(doc.name, &[]);
            if doc.cn_only {
                let err = en_res.expect_err("cn_only method must fail on en");
                assert_eq!(err.code, "faker.locale_concept_unsupported");
            } else {
                assert!(
                    en_res.is_ok(),
                    "non-cn_only method {} failed on en: {:?}",
                    doc.name,
                    en_res
                );
            }
        }
    }
}
