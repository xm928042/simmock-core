//! Embedded 12-locale catalog and short-code resolution rules.

use std::borrow::Cow;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default project faker locale when none is specified.
pub const DEFAULT_LOCALE_CODE: &str = "zh_CN";

/// Neutral fallback locale when an unsupported locale code is requested.
pub const FALLBACK_LOCALE_CODE: &str = "en";

/// Metadata describing an embedded synthetic data locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FakerLocale {
    /// Canonical locale identifier (e.g. `"zh_CN"`, `"en"`, `"ja_JP"`).
    pub code: Cow<'static, str>,
    /// Short language code used by `${faker_xx.*}` shorthands.
    pub short_code: Cow<'static, str>,
    /// Human-readable English display name.
    pub display_name_en: Cow<'static, str>,
    /// Human-readable Simplified Chinese display name.
    pub display_name_zh: Cow<'static, str>,
    /// Whether this entry is the default locale.
    pub is_default: bool,
}

/// Result of resolving a requested faker locale tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocaleResolution {
    /// Resolved embedded locale metadata.
    pub locale: &'static FakerLocale,
    /// `true` when an unrecognized locale triggered fallback to neutral `"en"`.
    pub used_fallback: bool,
    /// Optional bilingual diagnostic warning emitted when fallback occurs.
    pub warning: Option<String>,
}

const fn locale(
    code: &'static str,
    short_code: &'static str,
    display_name_en: &'static str,
    display_name_zh: &'static str,
    is_default: bool,
) -> FakerLocale {
    FakerLocale {
        code: Cow::Borrowed(code),
        short_code: Cow::Borrowed(short_code),
        display_name_en: Cow::Borrowed(display_name_en),
        display_name_zh: Cow::Borrowed(display_name_zh),
        is_default,
    }
}

/// Static table of the 12 core locales compiled directly into `simmock-faker`.
pub static EMBEDDED_LOCALES: [FakerLocale; 12] = [
    locale("zh_CN", "zh", "Simplified Chinese", "简体中文", true),
    locale("zh_TW", "zh_tw", "Traditional Chinese", "繁体中文", false),
    locale("en", "en", "English (Neutral)", "中性英语", false),
    locale("en_US", "en_us", "English (United States)", "英语（美国）", false),
    locale("en_GB", "en_gb", "English (United Kingdom)", "英语（英国）", false),
    locale("ja_JP", "ja", "Japanese", "日语", false),
    locale("ko_KR", "ko", "Korean", "韩语", false),
    locale("de_DE", "de", "German", "德语", false),
    locale("fr_FR", "fr", "French", "法语", false),
    locale("es_ES", "es", "Spanish", "西班牙语", false),
    locale("pt_BR", "pt", "Portuguese (Brazil)", "葡萄牙语（巴西）", false),
    locale("ru_RU", "ru", "Russian", "俄语", false),
];

fn find_exact(normalized: &str) -> Option<&'static FakerLocale> {
    EMBEDDED_LOCALES
        .iter()
        .find(|entry| entry.code.eq_ignore_ascii_case(normalized))
}

/// Looks up an embedded locale by short language tag (e.g. `"en"`, `"ja"`, `"zh"`).
///
/// Short tag `"en"` always resolves to neutral `"en"` rather than `"en_US"`.
#[must_use]
pub fn by_short(short: &str) -> Option<&'static FakerLocale> {
    let normalized = short.trim().replace('-', "_");
    if normalized.is_empty() {
        return None;
    }
    EMBEDDED_LOCALES
        .iter()
        .find(|entry| entry.short_code.eq_ignore_ascii_case(&normalized))
}

/// Resolves an optional locale tag to an embedded locale.
///
/// - `None` selects default `"zh_CN"` with `used_fallback: false`.
/// - Known exact or short codes select the matching locale with `used_fallback: false`.
/// - Unknown or blank tags fall back to neutral `"en"` with `used_fallback: true`.
#[must_use]
pub fn resolve_locale(code: Option<&str>) -> LocaleResolution {
    let Some(raw) = code else {
        let default_locale = find_exact(DEFAULT_LOCALE_CODE)
            .expect("DEFAULT_LOCALE_CODE must exist in EMBEDDED_LOCALES");
        return LocaleResolution {
            locale: default_locale,
            used_fallback: false,
            warning: None,
        };
    };

    let normalized = raw.trim().replace('-', "_");
    if !normalized.is_empty() {
        if let Some(matched) = find_exact(&normalized).or_else(|| by_short(&normalized)) {
            return LocaleResolution {
                locale: matched,
                used_fallback: false,
                warning: None,
            };
        }
    }

    let fallback_locale = find_exact(FALLBACK_LOCALE_CODE)
        .expect("FALLBACK_LOCALE_CODE must exist in EMBEDDED_LOCALES");
    LocaleResolution {
        locale: fallback_locale,
        used_fallback: true,
        warning: Some(format!(
            "Unsupported faker locale `{raw}`, falling back to `en` / 不支持的 Faker 语种 `{raw}`，已回退至 `en`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_locales_has_twelve_entries() {
        assert_eq!(EMBEDDED_LOCALES.len(), 12);
        let codes: Vec<&str> = EMBEDDED_LOCALES.iter().map(|l| l.code.as_ref()).collect();
        for expected in [
            "zh_CN", "zh_TW", "en", "en_US", "en_GB", "ja_JP", "ko_KR", "de_DE", "fr_FR",
            "es_ES", "pt_BR", "ru_RU",
        ] {
            assert!(codes.contains(&expected), "missing locale {expected}");
        }
    }

    #[test]
    fn short_code_en_prefers_neutral_en() {
        let locale = by_short("en").expect("short code 'en' must resolve");
        assert_eq!(locale.code, "en");
        assert_eq!(by_short("ja").expect("short code 'ja'").code, "ja_JP");
        assert!(by_short("xx").is_none());
    }

    #[test]
    fn resolve_locale_handles_default_and_unknown_fallback() {
        let default_res = resolve_locale(None);
        assert_eq!(default_res.locale.code, "zh_CN");
        assert!(!default_res.used_fallback);
        assert!(default_res.warning.is_none());

        let exact_res = resolve_locale(Some("ja-JP"));
        assert_eq!(exact_res.locale.code, "ja_JP");
        assert!(!exact_res.used_fallback);

        let fallback_res = resolve_locale(Some("yo_NG"));
        assert_eq!(fallback_res.locale.code, "en");
        assert!(fallback_res.used_fallback);
        assert!(fallback_res.warning.is_some());

        let blank_res = resolve_locale(Some("  "));
        assert_eq!(blank_res.locale.code, "en");
        assert!(blank_res.used_fallback);
    }
}
