//! Mainland China (`zh_CN`) real-checksum generators and deterministic validators.

use rand::seq::SliceRandom;
use rand::Rng;

use crate::error::FakerError;

const CN_ADMIN_CODES: [&str; 41] = [
    "110101", "110105", "110108", "120101", "130102", "140105", "150102", "210102", "210202",
    "220102", "230102", "310101", "310104", "310115", "320102", "320505", "330102", "330203",
    "340102", "350102", "360102", "370102", "370202", "410102", "420102", "430102", "440103",
    "440304", "440305", "450102", "460105", "500103", "510104", "520102", "530102", "540102",
    "610102", "620102", "630102", "640104", "650102",
];

const ID_CARD_WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const ID_CARD_CHECK_CHARS: &[u8; 11] = b"10X98765432";

const UNIONPAY_BINS: [&str; 12] = [
    "622202", "622848", "621700", "622588", "622609", "622155", "622700", "622262", "621661",
    "622908", "622666", "623052",
];

const CN_PROVINCES: [&str; 31] = [
    "京", "津", "沪", "渝", "冀", "晋", "蒙", "辽", "吉", "黑", "苏", "浙", "皖", "闽", "赣", "鲁",
    "豫", "鄂", "湘", "粤", "桂", "琼", "川", "贵", "云", "藏", "陕", "甘", "青", "宁", "新",
];

const PLATE_CITY_LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const PLATE_ALNUM: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const EV_MARKERS: [char; 2] = ['D', 'F'];

const USCC_ALPHABET: &[u8; 31] = b"0123456789ABCDEFGHJKLMNPQRTUWXY";
const USCC_WEIGHTS: [usize; 17] = [
    1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28,
];
const USCC_ORG_TYPES: [char; 4] = ['1', '5', '9', 'Y'];
const USCC_SUB_TYPES: [char; 4] = ['1', '2', '3', '9'];

const CMCC_PREFIXES: [&str; 24] = [
    "134", "135", "136", "137", "138", "139", "147", "148", "150", "151", "152", "157", "158",
    "159", "172", "178", "182", "183", "184", "187", "188", "195", "197", "198",
];
const CUCC_PREFIXES: [&str; 14] = [
    "130", "131", "132", "145", "146", "155", "156", "166", "171", "175", "176", "185", "186",
    "196",
];
const CTCC_PREFIXES: [&str; 12] = [
    "133", "149", "153", "173", "177", "180", "181", "189", "190", "191", "193", "199",
];

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

fn id_card_check_char(prefix17: &[u8]) -> Option<u8> {
    if prefix17.len() != 17 {
        return None;
    }
    let mut sum = 0_u32;
    for (&byte, &weight) in prefix17.iter().zip(ID_CARD_WEIGHTS.iter()) {
        if !byte.is_ascii_digit() {
            return None;
        }
        sum += u32::from(byte - b'0') * weight;
    }
    Some(ID_CARD_CHECK_CHARS[(sum % 11) as usize])
}

/// Generates an 18-character GB11643 mainland China ID card number with a valid check digit.
pub fn id_card_cn<R: Rng + ?Sized>(rng: &mut R) -> String {
    let region = CN_ADMIN_CODES
        .choose(rng)
        .copied()
        .unwrap_or("110101");
    let year = rng.gen_range(1950_u32..=2005_u32);
    let month = rng.gen_range(1_u32..=12_u32);
    let max_day = days_in_month(year, month).unwrap_or(28);
    let day = rng.gen_range(1_u32..=max_day);
    let seq = rng.gen_range(0_u32..=999_u32);

    let mut out = format!("{region}{year:04}{month:02}{day:02}{seq:03}");
    let check = id_card_check_char(out.as_bytes()).unwrap_or(b'0');
    out.push(char::from(check));
    out
}

/// Validates an 18-character GB11643 mainland China ID card number, including leap-year dates and mod-11 checksum.
#[must_use]
pub fn verify_id_card_cn(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 18 || !id.is_ascii() {
        return false;
    }
    if !(b'1'..=b'8').contains(&bytes[0]) || !bytes[..17].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let Ok(year) = id[6..10].parse::<u32>() else {
        return false;
    };
    if !(1900..=2099).contains(&year) {
        return false;
    }
    let Ok(month) = id[10..12].parse::<u32>() else {
        return false;
    };
    let Some(max_day) = days_in_month(year, month) else {
        return false;
    };
    let Ok(day) = id[12..14].parse::<u32>() else {
        return false;
    };
    if !(1..=max_day).contains(&day) {
        return false;
    }
    id_card_check_char(&bytes[..17]) == Some(bytes[17])
}

fn luhn_sum(digits: &[u8]) -> Option<u32> {
    let mut sum = 0_u32;
    for (offset_from_right, &byte) in digits.iter().rev().enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let mut d = u32::from(byte - b'0');
        if offset_from_right % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    Some(sum)
}

/// Generates a UnionPay (`62` BIN) bank card number passing Luhn checksum.
///
/// # Errors
///
/// Returns [`FakerError`] with code `"faker.invalid_argument"` when `length` is outside `16..=19`.
pub fn bank_card_cn<R: Rng + ?Sized>(
    rng: &mut R,
    length: Option<i64>,
) -> Result<String, FakerError> {
    let target_len = match length {
        None => {
            if rng.gen_bool(0.5) {
                16_usize
            } else {
                19_usize
            }
        }
        Some(len) if (16..=19).contains(&len) => len as usize,
        Some(other) => {
            return Err(FakerError::invalid_argument(
                "bank_card_cn",
                format!("银行卡长度 `{other}` 无效，仅支持 16..=19 位"),
                format!("invalid card length `{other}`; expected 16..=19"),
            ));
        }
    };

    let bin = UNIONPAY_BINS
        .choose(rng)
        .copied()
        .unwrap_or("622202");
    let mut digits = Vec::with_capacity(target_len);
    digits.extend_from_slice(bin.as_bytes());
    while digits.len() + 1 < target_len {
        digits.push(b'0' + rng.gen_range(0_u8..=9_u8));
    }
    // Compute check digit by temporarily appending '0' at the check position.
    digits.push(b'0');
    let sum = luhn_sum(&digits).unwrap_or(0);
    let check_digit = ((10 - (sum % 10)) % 10) as u8;
    *digits.last_mut().expect("non-empty digits") = b'0' + check_digit;

    Ok(String::from_utf8(digits).expect("ASCII digits"))
}

/// Validates a numeric string using the Luhn mod-10 checksum algorithm.
#[must_use]
pub fn verify_luhn(number: &str) -> bool {
    let bytes = number.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    luhn_sum(bytes).is_some_and(|sum| sum % 10 == 0)
}

fn push_ascii_choice<R: Rng + ?Sized>(out: &mut String, rng: &mut R, pool: &[u8]) {
    let byte = pool.choose(rng).copied().unwrap_or(pool[0]);
    out.push(char::from(byte));
}

/// Generates a mainland China 7-character fuel or 8-character EV license plate excluding `I` and `O`.
pub fn plate_cn<R: Rng + ?Sized>(rng: &mut R) -> String {
    let province = CN_PROVINCES.choose(rng).copied().unwrap_or("京");
    let mut out = String::with_capacity(10);
    out.push_str(province);
    push_ascii_choice(&mut out, rng, PLATE_CITY_LETTERS);

    if rng.gen_ratio(7, 10) {
        for _ in 0..5 {
            push_ascii_choice(&mut out, rng, PLATE_ALNUM);
        }
    } else {
        let marker = EV_MARKERS.choose(rng).copied().unwrap_or('D');
        if rng.gen_bool(0.5) {
            // Small EV plate: D/F at 1-based position 3.
            out.push(marker);
            push_ascii_choice(&mut out, rng, PLATE_ALNUM);
            for _ in 0..4 {
                out.push(char::from(b'0' + rng.gen_range(0_u8..=9_u8)));
            }
        } else {
            // Large EV plate: D/F at 1-based position 8.
            for _ in 0..5 {
                out.push(char::from(b'0' + rng.gen_range(0_u8..=9_u8)));
            }
            out.push(marker);
        }
    }

    out
}

fn uscc_char_value(byte: u8) -> Option<usize> {
    USCC_ALPHABET.iter().position(|&candidate| candidate == byte)
}

fn uscc_check_char(prefix17: &[u8]) -> Option<u8> {
    if prefix17.len() != 17 {
        return None;
    }
    let mut sum = 0_usize;
    for (&byte, &weight) in prefix17.iter().zip(USCC_WEIGHTS.iter()) {
        let val = uscc_char_value(byte)?;
        sum += val * weight;
    }
    let idx = (31 - (sum % 31)) % 31;
    Some(USCC_ALPHABET[idx])
}

/// Generates an 18-character GB32100 Unified Social Credit Code with a valid mod-31 check character.
pub fn uscc<R: Rng + ?Sized>(rng: &mut R) -> String {
    let mut bytes = Vec::with_capacity(18);
    let org_type = USCC_ORG_TYPES.choose(rng).copied().unwrap_or('9');
    let sub_type = USCC_SUB_TYPES.choose(rng).copied().unwrap_or('1');
    let region = CN_ADMIN_CODES
        .choose(rng)
        .copied()
        .unwrap_or("110105");

    bytes.push(org_type as u8);
    bytes.push(sub_type as u8);
    bytes.extend_from_slice(region.as_bytes());
    for _ in 0..9 {
        bytes.push(USCC_ALPHABET.choose(rng).copied().unwrap_or(b'0'));
    }
    let check = uscc_check_char(&bytes).unwrap_or(b'0');
    bytes.push(check);

    String::from_utf8(bytes).expect("ASCII USCC")
}

/// Validates an 18-character GB32100 Unified Social Credit Code.
#[must_use]
pub fn verify_uscc(code: &str) -> bool {
    let bytes = code.as_bytes();
    if bytes.len() != 18 || !code.is_ascii() {
        return false;
    }
    if !matches!(bytes[0], b'1' | b'5' | b'9' | b'Y') {
        return false;
    }
    if !matches!(bytes[1], b'1' | b'2' | b'3' | b'9') {
        return false;
    }
    if !bytes[2..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    uscc_check_char(&bytes[..17]) == Some(bytes[17])
}

/// Generates an 11-digit mainland China mobile phone number, optionally filtered by carrier.
///
/// # Errors
///
/// Returns [`FakerError`] with code `"faker.unknown_mobile_operator"` when `operator` is unrecognized.
pub fn mobile<R: Rng + ?Sized>(rng: &mut R, operator: Option<&str>) -> Result<String, FakerError> {
    let prefix = match operator {
        None => {
            let total = CMCC_PREFIXES.len() + CUCC_PREFIXES.len() + CTCC_PREFIXES.len();
            let idx = rng.gen_range(0..total);
            if idx < CMCC_PREFIXES.len() {
                CMCC_PREFIXES[idx]
            } else if idx < CMCC_PREFIXES.len() + CUCC_PREFIXES.len() {
                CUCC_PREFIXES[idx - CMCC_PREFIXES.len()]
            } else {
                CTCC_PREFIXES[idx - CMCC_PREFIXES.len() - CUCC_PREFIXES.len()]
            }
        }
        Some(raw) => {
            let normalized = raw.trim().to_ascii_lowercase();
            match normalized.as_str() {
                "移动" | "mobile" | "cmcc" => CMCC_PREFIXES.choose(rng).copied().unwrap_or("139"),
                "联通" | "unicom" | "cucc" => CUCC_PREFIXES.choose(rng).copied().unwrap_or("130"),
                "电信" | "telecom" | "ctcc" | "chinatelecom" => {
                    CTCC_PREFIXES.choose(rng).copied().unwrap_or("133")
                }
                _ => return Err(FakerError::unknown_mobile_operator(raw)),
            }
        }
    };

    let suffix = rng.gen_range(0_u32..100_000_000_u32);
    Ok(format!("{prefix}{suffix:08}"))
}

#[cfg(test)]
mod tests {
    use rand::rngs::SmallRng;
    use rand::SeedableRng;

    use super::{
        bank_card_cn, id_card_cn, mobile, plate_cn, uscc, uscc_check_char, verify_id_card_cn,
        verify_luhn, verify_uscc,
    };

    const PROVINCES: [&str; 31] = [
        "京", "津", "沪", "渝", "冀", "晋", "蒙", "辽", "吉", "黑", "苏", "浙", "皖", "闽", "赣",
        "鲁", "豫", "鄂", "湘", "粤", "桂", "琼", "川", "贵", "云", "藏", "陕", "甘", "青", "宁",
        "新",
    ];

    fn is_cmcc_prefix(p: &str) -> bool {
        matches!(
            p,
            "134"
                | "135"
                | "136"
                | "137"
                | "138"
                | "139"
                | "147"
                | "148"
                | "150"
                | "151"
                | "152"
                | "157"
                | "158"
                | "159"
                | "172"
                | "178"
                | "182"
                | "183"
                | "184"
                | "187"
                | "188"
                | "195"
                | "197"
                | "198"
        )
    }

    fn is_cucc_prefix(p: &str) -> bool {
        matches!(
            p,
            "130"
                | "131"
                | "132"
                | "145"
                | "146"
                | "155"
                | "156"
                | "166"
                | "171"
                | "175"
                | "176"
                | "185"
                | "186"
                | "196"
        )
    }

    fn is_ctcc_prefix(p: &str) -> bool {
        matches!(
            p,
            "133"
                | "149"
                | "153"
                | "173"
                | "177"
                | "180"
                | "181"
                | "189"
                | "190"
                | "191"
                | "193"
                | "199"
        )
    }

    #[test]
    fn id_card_cn_generates_valid_ids_and_checks_leap_years() {
        let mut rng = SmallRng::seed_from_u64(42);
        for _ in 0..1_000 {
            let id = id_card_cn(&mut rng);
            assert_eq!(id.len(), 18, "expected 18-char ID, got {id}");
            assert!(
                verify_id_card_cn(&id),
                "generated ID failed verify_id_card_cn: {id}"
            );
            let first = id.as_bytes()[0];
            assert!((b'1'..=b'8').contains(&first), "invalid admin prefix in {id}");
            let year: u32 = id[6..10].parse().expect("numeric year");
            assert!((1950..=2005).contains(&year), "year out of range: {year}");
        }

        // Non-leap year Feb 29 must be rejected even when mod-11 check digit ('5') matches.
        assert!(!verify_id_card_cn("110105199902291234"));
        assert!(!verify_id_card_cn("110105199902291235"));
        assert!(!verify_id_card_cn("110105200102291233"));
        // Leap year 2000 Feb 29 with valid GB11643 check digit ('5') must pass.
        assert!(verify_id_card_cn("110105200002291235"));
        // Wrong check digit or malformed dates/lengths must fail.
        assert!(!verify_id_card_cn("11010520000229123X"));
        assert!(!verify_id_card_cn("110105199904311234"));
        assert!(!verify_id_card_cn("110105199913011234"));
        assert!(!verify_id_card_cn("91010520000101123X"));
        assert!(!verify_id_card_cn("11010520000229123"));
    }

    #[test]
    fn bank_card_cn_respects_lengths_and_luhn() {
        let mut rng = SmallRng::seed_from_u64(43);
        let mut saw_16 = false;
        let mut saw_19 = false;
        for _ in 0..500 {
            let card = bank_card_cn(&mut rng, None).expect("default bank_card_cn");
            assert!(
                card.len() == 16 || card.len() == 19,
                "expected 16 or 19 digits, got {} ({card})",
                card.len()
            );
            saw_16 |= card.len() == 16;
            saw_19 |= card.len() == 19;
            assert!(card.starts_with("62"), "expected 62 BIN in {card}");
            assert!(card.bytes().all(|b| b.is_ascii_digit()));
            assert!(verify_luhn(&card), "failed Luhn: {card}");
        }
        assert!(saw_16 && saw_19, "default should emit both 16 and 19 digits");

        for len in 16..=19 {
            let card = bank_card_cn(&mut rng, Some(len)).expect("valid explicit length");
            assert_eq!(card.len(), usize::try_from(len).expect("positive len"));
            assert!(card.starts_with("62"));
            assert!(verify_luhn(&card));
        }

        for invalid in [15, 20, 0, -5] {
            let err = bank_card_cn(&mut rng, Some(invalid)).expect_err("must reject invalid length");
            assert_eq!(err.code, "faker.invalid_argument");
        }

        assert!(!verify_luhn(""));
        assert!(!verify_luhn("0"));
        assert!(!verify_luhn("622202000000000a"));
    }

    #[test]
    fn plate_cn_generates_fuel_and_ev_plates_without_i_or_o() {
        let mut rng = SmallRng::seed_from_u64(44);
        let mut saw_fuel = false;
        let mut saw_ev = false;

        for _ in 0..500 {
            let plate = plate_cn(&mut rng);
            let chars: Vec<char> = plate.chars().collect();
            assert!(
                chars.len() == 7 || chars.len() == 8,
                "expected 7 or 8 chars, got {} ({plate})",
                chars.len()
            );
            assert!(
                !chars.contains(&'I') && !chars.contains(&'O'),
                "forbidden I/O in {plate}"
            );

            let province = chars[0].to_string();
            assert!(
                PROVINCES.contains(&province.as_str()),
                "invalid province char in {plate}"
            );
            assert!(
                chars[1].is_ascii_uppercase() && chars[1] != 'I' && chars[1] != 'O',
                "invalid city code in {plate}"
            );

            if chars.len() == 7 {
                saw_fuel = true;
                assert!(chars[2..]
                    .iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
            } else {
                saw_ev = true;
                let pos3 = chars[2];
                let pos8 = chars[7];
                assert!(
                    matches!(pos3, 'D' | 'F') || matches!(pos8, 'D' | 'F'),
                    "EV plate missing D/F marker at pos 3 or 8: {plate}"
                );
            }
        }

        assert!(
            saw_fuel && saw_ev,
            "expected both 7-char fuel and 8-char EV plates"
        );
    }

    #[test]
    fn uscc_generates_valid_codes_and_rejects_invalid_inputs() {
        let mut rng = SmallRng::seed_from_u64(45);
        for _ in 0..500 {
            let code = uscc(&mut rng);
            assert_eq!(code.len(), 18, "expected 18-char USCC, got {code}");
            assert!(verify_uscc(&code), "generated USCC failed verification: {code}");
            for forbidden in ['I', 'O', 'S', 'V', 'Z'] {
                assert!(
                    !code.contains(forbidden),
                    "forbidden char {forbidden} in {code}"
                );
            }
            let bytes = code.as_bytes();
            assert!(matches!(bytes[0], b'1' | b'5' | b'9' | b'Y'));
            assert!(matches!(bytes[1], b'1' | b'2' | b'3' | b'9'));
        }

        // Verify zero-remainder check digit ('0') handles (31 - 0) % 31 == 0 cleanly.
        let mut zero_rem = *b"91110105000000000";
        let mut tested_zero_rem = false;
        for &ch in super::USCC_ALPHABET {
            zero_rem[16] = ch;
            if uscc_check_char(&zero_rem) == Some(b'0') {
                let full = format!("{}0", std::str::from_utf8(&zero_rem).expect("ascii"));
                assert!(verify_uscc(&full));
                tested_zero_rem = true;
                break;
            }
        }
        assert!(tested_zero_rem, "failed to construct zero-remainder USCC sample");

        assert!(!verify_uscc(""));
        assert!(!verify_uscc("91110105000000000I"));
        assert!(!verify_uscc("91110105000000000O"));
        assert!(!verify_uscc("91110105000000000S"));
        assert!(!verify_uscc("91110105000000000V"));
        assert!(!verify_uscc("91110105000000000Z"));
    }

    #[test]
    fn mobile_matches_carrier_prefixes_and_rejects_unknown() {
        let mut rng = SmallRng::seed_from_u64(46);

        for _ in 0..1_000 {
            let num = mobile(&mut rng, None).expect("default mobile");
            assert_eq!(num.len(), 11);
            assert!(num.bytes().all(|b| b.is_ascii_digit()));
            let prefix = &num[..3];
            assert!(
                is_cmcc_prefix(prefix) || is_cucc_prefix(prefix) || is_ctcc_prefix(prefix),
                "unexpected mobile prefix in {num}"
            );
        }

        for alias in ["移动", "cmcc", "mobile", " CMCC "] {
            for _ in 0..250 {
                let num = mobile(&mut rng, Some(alias)).expect("cmcc mobile");
                assert_eq!(num.len(), 11);
                assert!(num.bytes().all(|b| b.is_ascii_digit()));
                assert!(is_cmcc_prefix(&num[..3]), "invalid cmcc number {num}");
            }
        }

        for alias in ["联通", "cucc", "unicom", "Unicom"] {
            for _ in 0..250 {
                let num = mobile(&mut rng, Some(alias)).expect("cucc mobile");
                assert_eq!(num.len(), 11);
                assert!(num.bytes().all(|b| b.is_ascii_digit()));
                assert!(is_cucc_prefix(&num[..3]), "invalid cucc number {num}");
            }
        }

        for alias in ["电信", "chinatelecom", "ctcc", "telecom", "TELECOM"] {
            for _ in 0..250 {
                let num = mobile(&mut rng, Some(alias)).expect("ctcc mobile");
                assert_eq!(num.len(), 11);
                assert!(num.bytes().all(|b| b.is_ascii_digit()));
                assert!(is_ctcc_prefix(&num[..3]), "invalid ctcc number {num}");
            }
        }

        for bad in ["unknown_carrier", "", "   "] {
            let err = mobile(&mut rng, Some(bad)).expect_err("must reject unknown carrier");
            assert_eq!(err.code, "faker.unknown_mobile_operator");
        }
    }
}
