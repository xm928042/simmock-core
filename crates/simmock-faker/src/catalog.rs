//! Self-describing method catalog metadata for editor completion and docs.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Metadata describing a built-in `simmock-faker` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FakerMethodDoc {
    /// Canonical method name (for example `"id_card_cn"`).
    pub name: &'static str,
    /// Display call signature (for example `"bank_card_cn(length?)"`).
    pub signature: &'static str,
    /// Logical category identifier (for example `"cn_checksum"`, `"person"`, `"network"`).
    pub category: &'static str,
    /// `true` when this method is restricted strictly to `zh_CN`.
    pub cn_only: bool,
    /// Simplified Chinese description.
    pub description_zh: &'static str,
    /// English description.
    pub description_en: &'static str,
}

const fn doc(
    name: &'static str,
    signature: &'static str,
    category: &'static str,
    cn_only: bool,
    description_zh: &'static str,
    description_en: &'static str,
) -> FakerMethodDoc {
    FakerMethodDoc {
        name,
        signature,
        category,
        cn_only,
        description_zh,
        description_en,
    }
}

static METHOD_CATALOG: [FakerMethodDoc; 33] = [
    // Mainland China checksum & carrier generators (zh_CN only)
    doc(
        "id_card_cn",
        "id_card_cn()",
        "cn_checksum",
        true,
        "生成符合 GB11643 校验位与中国行政区划规则的 18 位中国大陆身份证号",
        "Generate an 18-character mainland China ID card number with valid GB11643 mod-11 check digit",
    ),
    doc(
        "bank_card_cn",
        "bank_card_cn(length?)",
        "cn_checksum",
        true,
        "生成符合银联 62 BIN 前缀与 Luhn 校验位的银行卡号（长度支持 16..=19，默认随机 16 或 19 位）",
        "Generate a UnionPay (62 BIN) bank card number passing Luhn checksum (length 16..=19, default 16 or 19)",
    ),
    doc(
        "plate_cn",
        "plate_cn()",
        "cn_checksum",
        true,
        "生成中国大陆燃油车牌（7 位）或新能源车牌（8 位，含 D/F 标识，排除 I/O）",
        "Generate a mainland China 7-char fuel or 8-char EV (D/F) license plate excluding I/O",
    ),
    doc(
        "uscc",
        "uscc()",
        "cn_checksum",
        true,
        "生成符合 GB32100 模 31 校验规则的 18 位统一社会信用代码（排除 I/O/S/V/Z）",
        "Generate an 18-character GB32100 Unified Social Credit Code with mod-31 check character",
    ),
    doc(
        "mobile",
        "mobile(operator?)",
        "cn_checksum",
        true,
        "生成 11 位中国大陆手机号，可选运营商：移动/联通/电信（cmcc/cucc/chinatelecom）",
        "Generate an 11-digit mainland China mobile number, optionally filtered by carrier (cmcc/cucc/chinatelecom)",
    ),
    // Localized generators (12 embedded locales)
    doc(
        "name",
        "name()",
        "person",
        false,
        "按当前语种姓名习惯生成完整姓名",
        "Generate a localized full name following the active locale conventions",
    ),
    doc(
        "first_name",
        "first_name()",
        "person",
        false,
        "按当前语种生成名字（Given Name）",
        "Generate a localized given/first name",
    ),
    doc(
        "last_name",
        "last_name()",
        "person",
        false,
        "按当前语种生成姓氏（Family Name）",
        "Generate a localized family/last name",
    ),
    doc(
        "phone",
        "phone()",
        "contact",
        false,
        "按当前语种地区号码格式生成电话号码",
        "Generate a localized telephone number formatted for the active locale",
    ),
    doc(
        "phone_number",
        "phone_number()",
        "contact",
        false,
        "phone() 的别名，按当前语种格式生成电话号码",
        "Alias of phone(); generate a localized telephone number",
    ),
    doc(
        "email",
        "email()",
        "contact",
        false,
        "生成合法的纯 ASCII 小写电子邮箱地址",
        "Generate a valid lowercase ASCII email address",
    ),
    doc(
        "address",
        "address()",
        "location",
        false,
        "按当前语种格式生成街道与门牌完整地址",
        "Generate a localized street address",
    ),
    doc(
        "city",
        "city()",
        "location",
        false,
        "按当前语种生成城市名称",
        "Generate a localized city name",
    ),
    doc(
        "province",
        "province()",
        "location",
        false,
        "按当前语种生成省、州或一级行政区名称",
        "Generate a localized province, state, or prefecture name",
    ),
    doc(
        "state",
        "state()",
        "location",
        false,
        "province() 的别名，按当前语种生成一级行政区名称",
        "Alias of province(); generate a localized state or province name",
    ),
    doc(
        "company",
        "company()",
        "company",
        false,
        "按当前语种生成公司或机构名称",
        "Generate a localized company or organization name",
    ),
    doc(
        "sentence",
        "sentence()",
        "text",
        false,
        "按当前语种生成一句自然感文本",
        "Generate a localized synthetic sentence",
    ),
    doc(
        "paragraph",
        "paragraph()",
        "text",
        false,
        "按当前语种生成一段多句组成的文本",
        "Generate a localized synthetic paragraph",
    ),
    doc(
        "text",
        "text(max_length?)",
        "text",
        false,
        "按当前语种生成受长度钳制（[5, 2000]，默认 100）的文本",
        "Generate localized text clamped to max_length in [5, 2000] (default 100)",
    ),
    // Locale-independent generic generators
    doc(
        "uuid",
        "uuid()",
        "identifier",
        false,
        "生成 36 位小写随机十六进制标准 UUID（8-4-4-4-12）",
        "Generate a 36-character lowercase standard UUID (8-4-4-4-12)",
    ),
    doc(
        "unix_timestamp",
        "unix_timestamp()",
        "datetime",
        false,
        "生成合法正整数 Unix 秒级时间戳（固定种子模式下确定性可复现）",
        "Generate a positive integer Unix epoch timestamp in seconds (deterministic under seeded mode)",
    ),
    doc(
        "latitude",
        "latitude()",
        "geo",
        false,
        "生成 [-90.0, 90.0] 范围内的纬度浮点数",
        "Generate a latitude coordinate in [-90.0, 90.0]",
    ),
    doc(
        "longitude",
        "longitude()",
        "geo",
        false,
        "生成 [-180.0, 180.0] 范围内的经度浮点数",
        "Generate a longitude coordinate in [-180.0, 180.0]",
    ),
    doc(
        "color_hex",
        "color_hex()",
        "color",
        false,
        "生成 #rrggbb 格式的十六进制颜色值",
        "Generate a #rrggbb hexadecimal color string",
    ),
    doc(
        "color_name",
        "color_name()",
        "color",
        false,
        "生成常见英文颜色名称",
        "Generate a common color name",
    ),
    doc(
        "file_ext",
        "file_ext()",
        "misc",
        false,
        "生成常见文件扩展名（不含前导点号）",
        "Generate a common file extension without leading dot",
    ),
    doc(
        "semver",
        "semver()",
        "misc",
        false,
        "生成 X.Y.Z 格式的语义化版本字符串",
        "Generate a semantic version string in X.Y.Z format",
    ),
    doc(
        "currency_code",
        "currency_code()",
        "misc",
        false,
        "生成 ISO 4217 三位大写货币代码",
        "Generate a 3-letter uppercase ISO currency code",
    ),
    doc(
        "language_tag",
        "language_tag()",
        "misc",
        false,
        "生成常见 BCP-47 语种标签",
        "Generate a standard BCP-47 language tag",
    ),
    doc(
        "ipv4",
        "ipv4()",
        "network",
        false,
        "生成合法的点分四段 IPv4 地址",
        "Generate a dotted-quad IPv4 address",
    ),
    doc(
        "ipv6",
        "ipv6()",
        "network",
        false,
        "生成标准 8 组十六进制 IPv6 地址",
        "Generate a standard 8-group hexadecimal IPv6 address",
    ),
    doc(
        "user_agent",
        "user_agent()",
        "network",
        false,
        "生成常见桌面或移动端浏览器 User-Agent 字符串",
        "Generate a realistic browser User-Agent string",
    ),
    doc(
        "binary",
        "binary(length?)",
        "binary",
        false,
        "生成指定长度的随机字节序列（默认 16 字节，安全钳制在 [1, 4096]）",
        "Generate random bytes clamped to [1, 4096] (default 16 bytes)",
    ),
];

/// Returns the static catalog of all built-in `simmock-faker` methods.
#[must_use]
pub fn method_catalog() -> &'static [FakerMethodDoc] {
    &METHOD_CATALOG
}

/// Looks up method metadata by canonical method name.
#[must_use]
pub fn find_method_doc(name: &str) -> Option<&'static FakerMethodDoc> {
    METHOD_CATALOG.iter().find(|entry| entry.name == name)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{find_method_doc, method_catalog};

    #[test]
    fn method_catalog_covers_all_required_methods_without_duplicates() {
        let catalog = method_catalog();
        let mut names = HashSet::new();
        for doc in catalog {
            assert!(!doc.name.is_empty());
            assert!(!doc.signature.is_empty());
            assert!(!doc.category.is_empty());
            assert!(!doc.description_zh.is_empty());
            assert!(!doc.description_en.is_empty());
            assert!(
                names.insert(doc.name),
                "duplicate catalog method: {}",
                doc.name
            );
            assert_eq!(find_method_doc(doc.name), Some(doc));
        }

        for cn_method in ["id_card_cn", "bank_card_cn", "plate_cn", "uscc", "mobile"] {
            let doc = find_method_doc(cn_method)
                .unwrap_or_else(|| panic!("missing CN method {cn_method}"));
            assert!(doc.cn_only, "{cn_method} must have cn_only = true");
        }

        for localized_method in [
            "name",
            "first_name",
            "last_name",
            "phone",
            "phone_number",
            "email",
            "address",
            "city",
            "province",
            "state",
            "company",
            "sentence",
            "paragraph",
            "text",
        ] {
            let doc = find_method_doc(localized_method)
                .unwrap_or_else(|| panic!("missing localized method {localized_method}"));
            assert!(!doc.cn_only, "{localized_method} must have cn_only = false");
        }

        for generic_method in [
            "uuid",
            "unix_timestamp",
            "latitude",
            "longitude",
            "color_hex",
            "color_name",
            "file_ext",
            "semver",
            "currency_code",
            "language_tag",
            "ipv4",
            "ipv6",
            "user_agent",
            "binary",
        ] {
            let doc = find_method_doc(generic_method)
                .unwrap_or_else(|| panic!("missing generic method {generic_method}"));
            assert!(!doc.cn_only, "{generic_method} must have cn_only = false");
        }

        assert!(find_method_doc("nonexistent").is_none());
    }
}
