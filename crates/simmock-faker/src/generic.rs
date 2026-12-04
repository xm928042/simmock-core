//! Locale-independent generic generators with safety clamps.

use std::time::{SystemTime, UNIX_EPOCH};

use rand::seq::SliceRandom;
use rand::Rng;

/// Default byte length returned by [`binary`] when length is omitted.
pub const DEFAULT_BINARY_LENGTH: usize = 16;

/// Minimum clamped byte length for [`binary`].
pub const MIN_BINARY_LENGTH: usize = 1;

/// Maximum clamped byte length for [`binary`].
pub const MAX_BINARY_LENGTH: usize = 4096;

const SEEDED_TIMESTAMP_BASE: i64 = 1_700_000_000;
const SEEDED_TIMESTAMP_SPAN: i64 = 100_000_000;

const COLOR_NAMES: [&str; 24] = [
    "amber", "azure", "beige", "black", "blue", "bronze", "coral", "crimson", "cyan", "emerald",
    "gold", "gray", "green", "indigo", "ivory", "lavender", "magenta", "navy", "olive", "orange",
    "purple", "red", "silver", "teal",
];

const FILE_EXTENSIONS: [&str; 20] = [
    "json", "yaml", "toml", "rs", "ts", "tsx", "vue", "md", "txt", "csv", "pdf", "png", "jpg",
    "svg", "xml", "html", "css", "sql", "log", "zip",
];

const CURRENCY_CODES: [&str; 16] = [
    "CNY", "USD", "EUR", "GBP", "JPY", "KRW", "HKD", "TWD", "SGD", "AUD", "CAD", "CHF", "BRL",
    "RUB", "INR", "SEK",
];

const LANGUAGE_TAGS: [&str; 12] = [
    "zh-CN", "zh-TW", "en", "en-US", "en-GB", "ja-JP", "ko-KR", "de-DE", "fr-FR", "es-ES",
    "pt-BR", "ru-RU",
];

const USER_AGENTS: [&str; 8] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
];

/// Generates a 36-character lowercase RFC 4122 v4 UUID (`8-4-4-4-12`).
pub fn uuid<R: Rng + ?Sized>(rng: &mut R) -> String {
    let mut b = [0_u8; 16];
    rng.fill_bytes(&mut b);
    // RFC 4122 version 4 and variant 1 bits.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// Generates a positive Unix epoch timestamp in seconds (deterministic when `seeded == true`).
pub fn unix_timestamp<R: Rng + ?Sized>(rng: &mut R, seeded: bool) -> i64 {
    if seeded {
        return SEEDED_TIMESTAMP_BASE + rng.gen_range(0_i64..=SEEDED_TIMESTAMP_SPAN);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(SEEDED_TIMESTAMP_BASE)
}

/// Generates a latitude coordinate within `-90.0..=90.0` (6 decimal places).
pub fn latitude<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    let micro = rng.gen_range(-90_000_000_i64..=90_000_000_i64);
    (micro as f64) / 1_000_000.0
}

/// Generates a longitude coordinate within `-180.0..=180.0` (6 decimal places).
pub fn longitude<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    let micro = rng.gen_range(-180_000_000_i64..=180_000_000_i64);
    (micro as f64) / 1_000_000.0
}

/// Generates a lowercase `#rrggbb` hexadecimal color string.
pub fn color_hex<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "#{:02x}{:02x}{:02x}",
        rng.gen::<u8>(),
        rng.gen::<u8>(),
        rng.gen::<u8>()
    )
}

/// Generates a common English color name.
pub fn color_name<R: Rng + ?Sized>(rng: &mut R) -> String {
    COLOR_NAMES
        .choose(rng)
        .copied()
        .unwrap_or("blue")
        .to_owned()
}

/// Generates a common file extension without a leading dot.
pub fn file_ext<R: Rng + ?Sized>(rng: &mut R) -> String {
    FILE_EXTENSIONS
        .choose(rng)
        .copied()
        .unwrap_or("json")
        .to_owned()
}

/// Generates a semantic version string in `X.Y.Z` format.
pub fn semver<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{}.{}.{}",
        rng.gen_range(0_u16..=12),
        rng.gen_range(0_u16..=40),
        rng.gen_range(0_u16..=99)
    )
}

/// Generates a 3-letter uppercase ISO 4217 currency code.
pub fn currency_code<R: Rng + ?Sized>(rng: &mut R) -> String {
    CURRENCY_CODES
        .choose(rng)
        .copied()
        .unwrap_or("USD")
        .to_owned()
}

/// Generates a standard BCP-47 language tag.
pub fn language_tag<R: Rng + ?Sized>(rng: &mut R) -> String {
    LANGUAGE_TAGS
        .choose(rng)
        .copied()
        .unwrap_or("en-US")
        .to_owned()
}

/// Generates a valid dotted-quad IPv4 address.
pub fn ipv4<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{}.{}.{}.{}",
        rng.gen_range(1_u8..=223),
        rng.gen::<u8>(),
        rng.gen::<u8>(),
        rng.gen_range(1_u8..=254)
    )
}

/// Generates a standard 8-group hexadecimal IPv6 address.
pub fn ipv6<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>(),
        rng.gen::<u16>()
    )
}

/// Generates a realistic browser User-Agent string.
pub fn user_agent<R: Rng + ?Sized>(rng: &mut R) -> String {
    USER_AGENTS
        .choose(rng)
        .copied()
        .unwrap_or(USER_AGENTS[0])
        .to_owned()
}

/// Generates random bytes clamped to `[1, 4096]` (default `16`).
pub fn binary<R: Rng + ?Sized>(rng: &mut R, length: Option<i64>) -> Vec<u8> {
    let target = match length {
        None => DEFAULT_BINARY_LENGTH,
        Some(n) => {
            let clamped = n.clamp(
                i64::try_from(MIN_BINARY_LENGTH).unwrap_or(1),
                i64::try_from(MAX_BINARY_LENGTH).unwrap_or(4096),
            );
            usize::try_from(clamped).unwrap_or(MIN_BINARY_LENGTH)
        }
    };
    let mut buf = vec![0_u8; target];
    rng.fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use rand::rngs::SmallRng;
    use rand::SeedableRng;

    use super::{
        binary, color_hex, color_name, currency_code, file_ext, ipv4, ipv6, language_tag,
        latitude, longitude, semver, unix_timestamp, user_agent, uuid,
    };

    #[test]
    fn uuid_follows_rfc4122_v4_lowercase_layout() {
        let mut rng = SmallRng::seed_from_u64(11);
        for _ in 0..50 {
            let id = uuid(&mut rng);
            assert_eq!(id.len(), 36);
            let bytes = id.as_bytes();
            for idx in [8, 13, 18, 23] {
                assert_eq!(bytes[idx], b'-');
            }
            assert_eq!(bytes[14], b'4', "version nibble must be 4 in {id}");
            assert!(
                matches!(bytes[19], b'8' | b'9' | b'a' | b'b'),
                "variant nibble must be 8/9/a/b in {id}"
            );
            assert!(id
                .chars()
                .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c)));
        }
    }

    #[test]
    fn unix_timestamp_is_positive_and_deterministic_when_seeded() {
        let mut rng_a = SmallRng::seed_from_u64(77);
        let mut rng_b = SmallRng::seed_from_u64(77);
        let ts_a = unix_timestamp(&mut rng_a, true);
        let ts_b = unix_timestamp(&mut rng_b, true);
        assert_eq!(ts_a, ts_b);
        assert!(ts_a > 0);

        let live = unix_timestamp(&mut rng_a, false);
        assert!(live > 1_700_000_000);
    }

    #[test]
    fn geo_color_network_and_misc_formats_are_valid() {
        let mut rng = SmallRng::seed_from_u64(2026);
        for _ in 0..100 {
            let lat = latitude(&mut rng);
            assert!((-90.0..=90.0).contains(&lat), "lat out of range: {lat}");
            let lon = longitude(&mut rng);
            assert!((-180.0..=180.0).contains(&lon), "lon out of range: {lon}");

            let hex = color_hex(&mut rng);
            assert_eq!(hex.len(), 7);
            assert!(hex.starts_with('#'));
            assert!(hex[1..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

            assert!(!color_name(&mut rng).is_empty());
            let ext = file_ext(&mut rng);
            assert!(!ext.is_empty() && !ext.starts_with('.'));

            let ver = semver(&mut rng);
            let parts: Vec<&str> = ver.split('.').collect();
            assert_eq!(parts.len(), 3);
            assert!(parts.iter().all(|p| p.parse::<u16>().is_ok()));

            let curr = currency_code(&mut rng);
            assert_eq!(curr.len(), 3);
            assert!(curr.bytes().all(|b| b.is_ascii_uppercase()));

            assert!(!language_tag(&mut rng).is_empty());

            let v4 = ipv4(&mut rng);
            assert!(v4.parse::<Ipv4Addr>().is_ok(), "invalid ipv4: {v4}");

            let v6 = ipv6(&mut rng);
            assert_eq!(v6.split(':').count(), 8);
            assert!(v6.parse::<Ipv6Addr>().is_ok(), "invalid ipv6: {v6}");

            assert!(!user_agent(&mut rng).is_empty());
        }
    }

    #[test]
    fn binary_clamps_lengths_without_oom() {
        let mut rng = SmallRng::seed_from_u64(5);
        assert_eq!(binary(&mut rng, None).len(), 16);
        assert_eq!(binary(&mut rng, Some(10_000_000)).len(), 4096);
        assert_eq!(binary(&mut rng, Some(0)).len(), 1);
        assert_eq!(binary(&mut rng, Some(-10)).len(), 1);
        assert_eq!(binary(&mut rng, Some(64)).len(), 64);
    }
}
