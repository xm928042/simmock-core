//! Timezone-aware error locale resolution and minimal Mock gateway error envelopes.

use std::collections::BTreeMap;

use chrono::Local;
use serde_json::json;

use crate::error::BilingualError;

/// Response header carrying the semantic SimMock error code alongside the numeric HTTP status.
pub const SIMMOCK_ERROR_CODE_HEADER: &str = "x-simmock-error-code";

/// Request header lookup order for caller timezone hints (case-insensitive).
const TIMEZONE_HEADER_CANDIDATES: [&str; 4] =
    ["x-timezone", "time-zone", "x-time-zone", "timezone"];

/// Selected single-language locale for outward Mock gateway error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorLocale {
    Zh,
    En,
}

/// Parses a timezone name or UTC offset into [`ErrorLocale`], returning `None` for empty/invalid values.
#[must_use]
pub fn parse_timezone_locale(raw: &str) -> Option<ErrorLocale> {
    let trimmed = raw.trim().trim_start_matches(':').trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if matches!(
        lower.as_str(),
        "asia/shanghai"
            | "asia/chongqing"
            | "asia/chungking"
            | "asia/harbin"
            | "asia/urumqi"
            | "asia/kashgar"
            | "asia/hong_kong"
            | "asia/taipei"
            | "asia/macau"
            | "asia/macao"
            | "prc"
            | "roc"
            | "hongkong"
    ) {
        return Some(ErrorLocale::Zh);
    }

    if matches!(
        lower.as_str(),
        "z" | "utc" | "gmt" | "etc/utc" | "etc/gmt" | "etc/gmt0" | "etc/gmt+0" | "etc/gmt-0"
    ) {
        return Some(ErrorLocale::En);
    }

    // POSIX `Etc/GMT-N` uses inverted sign (`Etc/GMT-8` == UTC+8).
    if let Some(rest) = lower.strip_prefix("etc/gmt") {
        let sign = rest.as_bytes().first()?;
        if *sign != b'+' && *sign != b'-' {
            return None;
        }
        let hours_str = &rest[1..];
        if hours_str.is_empty() || !hours_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hours: u32 = hours_str.parse().ok()?;
        if hours > 14 {
            return None;
        }
        return if *sign == b'-' && hours == 8 {
            Some(ErrorLocale::Zh)
        } else {
            Some(ErrorLocale::En)
        };
    }

    if let Some(offset_secs) = parse_numeric_utc_offset(&lower) {
        return if offset_secs == 8 * 3600 {
            Some(ErrorLocale::Zh)
        } else {
            Some(ErrorLocale::En)
        };
    }

    // Other syntactically valid IANA zone names (including non-Chinese UTC+8 zones such as Asia/Singapore).
    if trimmed.contains('/')
        && !trimmed.starts_with('/')
        && !trimmed.ends_with('/')
        && !trimmed.contains("//")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Some(ErrorLocale::En);
    }

    None
}

fn parse_numeric_utc_offset(lower: &str) -> Option<i32> {
    let body = lower
        .strip_prefix("utc")
        .or_else(|| lower.strip_prefix("gmt"))
        .unwrap_or(lower)
        .trim();
    let (sign, rest) = if let Some(r) = body.strip_prefix('+') {
        (1i32, r)
    } else {
        let r = body.strip_prefix('-')?;
        (-1i32, r)
    };
    if rest.is_empty() {
        return None;
    }

    let (hours, minutes): (u32, u32) = if let Some((h_str, m_str)) = rest.split_once(':') {
        if h_str.is_empty()
            || h_str.len() > 2
            || m_str.len() != 2
            || !h_str.bytes().all(|b| b.is_ascii_digit())
            || !m_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        (h_str.parse().ok()?, m_str.parse().ok()?)
    } else if rest.bytes().all(|b| b.is_ascii_digit()) {
        match rest.len() {
            1 | 2 => (rest.parse().ok()?, 0),
            4 => (rest[..2].parse().ok()?, rest[2..].parse().ok()?),
            _ => return None,
        }
    } else {
        return None;
    };

    if hours > 14 || minutes > 59 || (hours == 14 && minutes > 0) {
        return None;
    }

    Some(sign * ((hours as i32) * 3600 + (minutes as i32) * 60))
}

/// Detects the deployment host timezone name without modifying process environment.
#[must_use]
pub fn detect_system_timezone_name() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    #[cfg(unix)]
    {
        if let Ok(target) = std::fs::read_link("/etc/localtime") {
            let target_str = target.to_string_lossy();
            if let Some(idx) = target_str.find("zoneinfo/") {
                let name = target_str[idx + "zoneinfo/".len()..].trim();
                if !name.is_empty() {
                    return Some(name.to_owned());
                }
            }
        }
        if let Ok(contents) = std::fs::read_to_string("/etc/timezone") {
            if let Some(first_line) = contents.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Some(first_line.to_owned());
            }
        }
    }

    None
}

/// Extracts the first non-empty timezone header value by documented priority.
#[must_use]
pub fn extract_timezone_header(headers: &BTreeMap<String, String>) -> Option<&str> {
    for candidate in TIMEZONE_HEADER_CANDIDATES {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case(candidate) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

/// Pure resolver: `header_tz` -> `system_tz` -> `system_offset_secs == +08:00` -> `En`.
#[must_use]
pub fn resolve_error_locale_with_fallback(
    header_tz: Option<&str>,
    system_tz: Option<&str>,
    system_offset_secs: i32,
) -> ErrorLocale {
    if let Some(locale) = header_tz.and_then(parse_timezone_locale) {
        return locale;
    }
    if let Some(locale) = system_tz.and_then(parse_timezone_locale) {
        return locale;
    }
    if system_offset_secs == 8 * 3600 {
        ErrorLocale::Zh
    } else {
        ErrorLocale::En
    }
}

/// Resolves the error locale from the deployment host timezone and UTC offset.
#[must_use]
pub fn resolve_system_error_locale() -> ErrorLocale {
    let sys_tz = detect_system_timezone_name();
    let offset_secs = Local::now().offset().local_minus_utc();
    resolve_error_locale_with_fallback(None, sys_tz.as_deref(), offset_secs)
}

/// Resolves the error locale from incoming request headers, falling back to the host system timezone.
#[must_use]
pub fn resolve_error_locale_from_headers(headers: &BTreeMap<String, String>) -> ErrorLocale {
    let header_tz = extract_timezone_header(headers);
    let sys_tz = detect_system_timezone_name();
    let offset_secs = Local::now().offset().local_minus_utc();
    resolve_error_locale_with_fallback(header_tz, sys_tz.as_deref(), offset_secs)
}

/// Selects the localized message, falling back to the other language if the preferred one is blank.
#[must_use]
pub fn select_bilingual_message<'a>(zh: &'a str, en: &'a str, locale: ErrorLocale) -> &'a str {
    match locale {
        ErrorLocale::Zh => {
            if !zh.trim().is_empty() {
                zh
            } else {
                en
            }
        }
        ErrorLocale::En => {
            if !en.trim().is_empty() {
                en
            } else {
                zh
            }
        }
    }
}

/// Serializes the minimal Mock gateway error envelope `{ "error": { "code": <u16>, "message": "<str>" } }`.
#[must_use]
pub fn mock_error_json_raw(
    status_code: u16,
    message_zh: &str,
    message_en: &str,
    locale: ErrorLocale,
) -> String {
    let message = select_bilingual_message(message_zh, message_en, locale);
    serde_json::to_string(&json!({
        "error": {
            "code": status_code,
            "message": message,
        }
    }))
    .unwrap_or_else(|_| match locale {
        ErrorLocale::Zh => format!(r#"{{"error":{{"code":{status_code},"message":"内部错误"}}}}"#),
        ErrorLocale::En => {
            format!(r#"{{"error":{{"code":{status_code},"message":"Internal error"}}}}"#)
        }
    })
}

/// Serializes a [`BilingualError`] into the minimal single-language Mock gateway error envelope.
#[must_use]
pub fn mock_error_json(status_code: u16, err: &BilingualError, locale: ErrorLocale) -> String {
    mock_error_json_raw(status_code, &err.zh, &err.en, locale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn parses_chinese_and_english_timezones_accurately() {
        for tz in [
            "Asia/Shanghai",
            "asia/shanghai",
            "Asia/Chongqing",
            "Asia/Chungking",
            "Asia/Harbin",
            "Asia/Urumqi",
            "Asia/Kashgar",
            "Asia/Hong_Kong",
            "Asia/Taipei",
            "Asia/Macau",
            "Asia/Macao",
            "PRC",
            "ROC",
            "Hongkong",
            ":Asia/Shanghai",
            "Etc/GMT-8",
            "+8",
            "+08",
            "+0800",
            "+08:00",
            "UTC+8",
            "GMT+08:00",
        ] {
            assert_eq!(
                parse_timezone_locale(tz),
                Some(ErrorLocale::Zh),
                "expected Zh for `{tz}`"
            );
        }

        for tz in [
            "Asia/Singapore",
            "Australia/Perth",
            "America/New_York",
            "Europe/London",
            "Asia/Tokyo",
            "Z",
            "UTC",
            "GMT",
            "Etc/UTC",
            "Etc/GMT",
            "Etc/GMT0",
            "Etc/GMT+0",
            "Etc/GMT-0",
            "Etc/GMT+8",
            "Etc/GMT-9",
            "-05:00",
            "+09:30",
            "UTC-04:00",
            "GMT+0000",
        ] {
            assert_eq!(
                parse_timezone_locale(tz),
                Some(ErrorLocale::En),
                "expected En for `{tz}`"
            );
        }

        for invalid in ["", "   ", ":", "invalid", "+25:00", "UTC+08:99", "+14:30", "Etc/GMT-15", "/Asia/Shanghai", "Asia//Shanghai"] {
            assert_eq!(
                parse_timezone_locale(invalid),
                None,
                "expected None for `{invalid}`"
            );
        }
    }

    #[test]
    fn resolves_priority_header_then_system_then_offset() {
        assert_eq!(
            resolve_error_locale_with_fallback(Some("America/New_York"), Some("Asia/Shanghai"), 8 * 3600),
            ErrorLocale::En
        );
        assert_eq!(
            resolve_error_locale_with_fallback(Some("invalid"), Some("Asia/Shanghai"), 0),
            ErrorLocale::Zh
        );
        assert_eq!(
            resolve_error_locale_with_fallback(None, Some("Asia/Singapore"), 8 * 3600),
            ErrorLocale::En
        );
        assert_eq!(
            resolve_error_locale_with_fallback(None, None, 8 * 3600),
            ErrorLocale::Zh
        );
        assert_eq!(
            resolve_error_locale_with_fallback(None, None, 0),
            ErrorLocale::En
        );
    }

    #[test]
    fn extracts_timezone_header_by_priority_case_insensitively() {
        let mut headers = BTreeMap::new();
        headers.insert("Timezone".to_owned(), "Europe/London".to_owned());
        headers.insert("X-Time-Zone".to_owned(), "Asia/Tokyo".to_owned());
        headers.insert("Time-Zone".to_owned(), "Asia/Singapore".to_owned());
        headers.insert("x-timezone".to_owned(), "Asia/Shanghai".to_owned());
        assert_eq!(extract_timezone_header(&headers), Some("Asia/Shanghai"));

        headers.insert("x-timezone".to_owned(), "   ".to_owned());
        assert_eq!(extract_timezone_header(&headers), Some("Asia/Singapore"));
    }

    #[test]
    fn serializes_minimal_error_envelope_with_fallback_message() {
        let err = BilingualError::new("template.invalid_argument", "参数无效", "Invalid argument");
        let zh_json: Value = serde_json::from_str(&mock_error_json(500, &err, ErrorLocale::Zh)).expect("json");
        let zh_obj = zh_json["error"].as_object().expect("error object");
        assert_eq!(zh_obj.len(), 2);
        assert_eq!(zh_obj["code"], json!(500));
        assert_eq!(zh_obj["message"], json!("参数无效"));

        let en_json: Value = serde_json::from_str(&mock_error_json(404, &err, ErrorLocale::En)).expect("json");
        let en_obj = en_json["error"].as_object().expect("error object");
        assert_eq!(en_obj.len(), 2);
        assert_eq!(en_obj["code"], json!(404));
        assert_eq!(en_obj["message"], json!("Invalid argument"));

        assert_eq!(select_bilingual_message("  ", "Fallback EN", ErrorLocale::Zh), "Fallback EN");
        assert_eq!(select_bilingual_message("兜底中文", "", ErrorLocale::En), "兜底中文");
    }
}
