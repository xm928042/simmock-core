//! Built-in template function metadata catalog.

use serde::Serialize;

/// Documentation entry describing a single built-in template function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BuiltinFunctionDoc {
    /// Built-in function name callable in `${...}` expressions.
    pub name: &'static str,
    /// Parameter signature displayed in editor completion and docs.
    pub signature: &'static str,
    /// Valid default argument list inserted by autocomplete so calls execute without errors.
    pub default_args: Option<&'static str>,
    /// Logical category (`"random"`, `"id"`, `"time"`, `"encode"`, `"utils"`, or `"http"`).
    pub category: &'static str,
    /// Simplified Chinese description.
    pub description_zh: &'static str,
    /// English description.
    pub description_en: &'static str,
}

const BUILTIN_FUNCTION_CATALOG: &[BuiltinFunctionDoc] = &[
    // Random (7)
    BuiltinFunctionDoc {
        name: "random_int",
        signature: "random_int(min, max)",
        default_args: Some("1, 100"),
        category: "random",
        description_zh: "生成闭区间 [min, max] 内的随机整数",
        description_en: "Generates a random integer within the inclusive range [min, max]",
    },
    BuiltinFunctionDoc {
        name: "random_float",
        signature: "random_float(min, max)",
        default_args: Some("0, 1"),
        category: "random",
        description_zh: "生成区间 [min, max] 内的随机浮点数",
        description_en: "Generates a random floating-point number within [min, max]",
    },
    BuiltinFunctionDoc {
        name: "random_str",
        signature: "random_str(length)",
        default_args: Some("8"),
        category: "random",
        description_zh: "生成指定长度的字母数字随机字符串",
        description_en: "Generates an alphanumeric random string of the specified length",
    },
    BuiltinFunctionDoc {
        name: "random_choice",
        signature: "random_choice(items)",
        default_args: Some("['a', 'b']"),
        category: "random",
        description_zh: "从非空数组中随机选取一个元素",
        description_en: "Picks one random element from a non-empty array",
    },
    BuiltinFunctionDoc {
        name: "random_sample",
        signature: "random_sample(items, k)",
        default_args: Some("['a', 'b', 'c'], 2"),
        category: "random",
        description_zh: "从数组中无放回随机抽取 k 个不重复元素",
        description_en: "Samples k distinct elements without replacement from an array",
    },
    BuiltinFunctionDoc {
        name: "random_bool",
        signature: "random_bool()",
        default_args: None,
        category: "random",
        description_zh: "随机返回布尔值 true 或 false",
        description_en: "Returns a random boolean value (true or false)",
    },
    BuiltinFunctionDoc {
        name: "random_weighted",
        signature: "random_weighted(items)",
        default_args: Some("[{'value': 'a', 'weight': 1}]"),
        category: "random",
        description_zh: "按权重列表 {value, weight} 加权随机选择一个值",
        description_en: "Selects a value randomly according to {value, weight} entries",
    },
    // ID (4)
    BuiltinFunctionDoc {
        name: "uuid",
        signature: "uuid()",
        default_args: None,
        category: "id",
        description_zh: "生成标准 36 位带连字符的 UUID 字符串",
        description_en: "Generates a canonical 36-character hyphenated UUID string",
    },
    BuiltinFunctionDoc {
        name: "uuid_short",
        signature: "uuid_short()",
        default_args: None,
        category: "id",
        description_zh: "生成 32 位无连字符的小写十六进制 UUID 字符串",
        description_en: "Generates a compact 32-character lowercase hex UUID string without hyphens",
    },
    BuiltinFunctionDoc {
        name: "snowflake",
        signature: "snowflake()",
        default_args: None,
        category: "id",
        description_zh: "生成引擎实例内严格单调递增的 64 位数字 ID 字符串",
        description_en: "Generates a strictly monotonic 64-bit numeric ID string within the engine instance",
    },
    BuiltinFunctionDoc {
        name: "incr",
        signature: "incr(key, step?)",
        default_args: Some("'seq'"),
        category: "id",
        description_zh: "按 key 维护作用域自增计数器（从 1 开始，默认步长为 1）",
        description_en: "Increments a key-scoped sequence counter starting at 1 (default step 1)",
    },
    // Time (6)
    BuiltinFunctionDoc {
        name: "now",
        signature: "now()",
        default_args: None,
        category: "time",
        description_zh: "返回当前 UTC Unix 秒级时间戳",
        description_en: "Returns the current Unix epoch timestamp in seconds",
    },
    BuiltinFunctionDoc {
        name: "now_ms",
        signature: "now_ms()",
        default_args: None,
        category: "time",
        description_zh: "返回当前 UTC Unix 毫秒级时间戳",
        description_en: "Returns the current Unix epoch timestamp in milliseconds",
    },
    BuiltinFunctionDoc {
        name: "now_iso",
        signature: "now_iso()",
        default_args: None,
        category: "time",
        description_zh: "返回当前 UTC RFC3339 / ISO-8601 时间字符串",
        description_en: "Returns the current UTC timestamp formatted as RFC3339 / ISO-8601",
    },
    BuiltinFunctionDoc {
        name: "date_format",
        signature: "date_format(ts, fmt)",
        default_args: Some("now(), '%Y-%m-%d'"),
        category: "time",
        description_zh: "将 Unix 秒级时间戳按指定 strftime 格式格式化为 UTC 字符串",
        description_en: "Formats a Unix epoch timestamp in seconds as a UTC string using strftime",
    },
    BuiltinFunctionDoc {
        name: "date_parse",
        signature: "date_parse(str, fmt)",
        default_args: Some("'2026-01-01', '%Y-%m-%d'"),
        category: "time",
        description_zh: "按指定 strftime 格式解析 UTC 时间字符串并返回 Unix 秒级时间戳",
        description_en: "Parses a UTC datetime string using strftime and returns Unix epoch seconds",
    },
    BuiltinFunctionDoc {
        name: "date_add",
        signature: "date_add(ts, delta_secs)",
        default_args: Some("now(), 3600"),
        category: "time",
        description_zh: "在 Unix 秒级时间戳基础上增减指定秒数",
        description_en: "Adds a signed second offset to a Unix epoch timestamp",
    },
    // Encode (11)
    BuiltinFunctionDoc {
        name: "md5",
        signature: "md5(str)",
        default_args: Some("'hello'"),
        category: "encode",
        description_zh: "计算字符串的小写十六进制 MD5 摘要",
        description_en: "Computes the lowercase hexadecimal MD5 digest of a string",
    },
    BuiltinFunctionDoc {
        name: "sha1",
        signature: "sha1(str)",
        default_args: Some("'hello'"),
        category: "encode",
        description_zh: "计算字符串的小写十六进制 SHA-1 摘要",
        description_en: "Computes the lowercase hexadecimal SHA-1 digest of a string",
    },
    BuiltinFunctionDoc {
        name: "sha256",
        signature: "sha256(str)",
        default_args: Some("'hello'"),
        category: "encode",
        description_zh: "计算字符串的小写十六进制 SHA-256 摘要",
        description_en: "Computes the lowercase hexadecimal SHA-256 digest of a string",
    },
    BuiltinFunctionDoc {
        name: "base64_encode",
        signature: "base64_encode(str)",
        default_args: Some("'hello'"),
        category: "encode",
        description_zh: "将 UTF-8 字符串编码为标准 Base64 字符串",
        description_en: "Encodes a UTF-8 string into standard Base64",
    },
    BuiltinFunctionDoc {
        name: "base64_decode",
        signature: "base64_decode(str)",
        default_args: Some("'aGVsbG8='"),
        category: "encode",
        description_zh: "将标准 Base64 字符串解码为 UTF-8 文本",
        description_en: "Decodes a standard Base64 string back into UTF-8 text",
    },
    BuiltinFunctionDoc {
        name: "url_encode",
        signature: "url_encode(str)",
        default_args: Some("'hello world'"),
        category: "encode",
        description_zh: "按 RFC 3986 对字符串执行全量百分号编码",
        description_en: "Percent-encodes reserved URL characters according to RFC 3986",
    },
    BuiltinFunctionDoc {
        name: "url_decode",
        signature: "url_decode(str)",
        default_args: Some("'hello%20world'"),
        category: "encode",
        description_zh: "解码百分号编码的 URL 字符串",
        description_en: "Decodes a percent-encoded URL string",
    },
    BuiltinFunctionDoc {
        name: "hex_encode",
        signature: "hex_encode(str)",
        default_args: Some("'hello'"),
        category: "encode",
        description_zh: "将字符串字节编码为小写十六进制字符串",
        description_en: "Encodes string bytes as lowercase hexadecimal",
    },
    BuiltinFunctionDoc {
        name: "hex_decode",
        signature: "hex_decode(str)",
        default_args: Some("'68656c6c6f'"),
        category: "encode",
        description_zh: "将十六进制字符串解码为 UTF-8 文本",
        description_en: "Decodes a hexadecimal string back into UTF-8 text",
    },
    BuiltinFunctionDoc {
        name: "jwt_sign",
        signature: "jwt_sign(payload, secret, alg?)",
        default_args: Some("{'sub': '1'}, 'secret'"),
        category: "encode",
        description_zh: "使用密钥签发 JWT（默认 HS256）",
        description_en: "Signs a JSON payload into a JWT token (defaults to HS256)",
    },
    BuiltinFunctionDoc {
        name: "jwt_decode",
        signature: "jwt_decode(token)",
        default_args: Some("'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'"),
        category: "encode",
        description_zh: "解析 JWT 的 Payload Claims 为 JSON 对象",
        description_en: "Decodes the payload claims JSON object from a JWT token",
    },
    // Utils (8)
    BuiltinFunctionDoc {
        name: "json_dumps",
        signature: "json_dumps(val)",
        default_args: Some("{'a': 1}"),
        category: "utils",
        description_zh: "将任意 JSON 值序列化为紧凑 JSON 字符串",
        description_en: "Serializes any value into a compact JSON string",
    },
    BuiltinFunctionDoc {
        name: "json_parse",
        signature: "json_parse(str)",
        default_args: Some("'{\"a\":1}'"),
        category: "utils",
        description_zh: "将 JSON 字符串解析为结构化值",
        description_en: "Parses a JSON string into a structured value",
    },
    BuiltinFunctionDoc {
        name: "default",
        signature: "default(val, fallback)",
        default_args: Some("vars.global.key, 'fallback'"),
        category: "utils",
        description_zh: "当值未定义或为 null 时返回兜底值 fallback",
        description_en: "Returns fallback when the value is undefined or null",
    },
    BuiltinFunctionDoc {
        name: "len",
        signature: "len(val)",
        default_args: Some("'hello'"),
        category: "utils",
        description_zh: "返回数组、对象或字符串的成员/字符数量",
        description_en: "Returns the element or character count of an array, object, or string",
    },
    BuiltinFunctionDoc {
        name: "range",
        signature: "range(start, end, step?)",
        default_args: Some("0, 5"),
        category: "utils",
        description_zh: "生成半开区间 [start, end) 的整数数组（受预算上限保护）",
        description_en: "Builds an exclusive-end integer sequence [start, end) guarded by render budget",
    },
    BuiltinFunctionDoc {
        name: "sum",
        signature: "sum(arr)",
        default_args: Some("[1, 2, 3]"),
        category: "utils",
        description_zh: "对数值数组求和",
        description_en: "Computes the sum of numeric array elements",
    },
    BuiltinFunctionDoc {
        name: "max",
        signature: "max(arr)",
        default_args: Some("[1, 2, 3]"),
        category: "utils",
        description_zh: "返回非空数值数组中的最大值",
        description_en: "Returns the maximum value in a non-empty numeric array",
    },
    BuiltinFunctionDoc {
        name: "min",
        signature: "min(arr)",
        default_args: Some("[1, 2, 3]"),
        category: "utils",
        description_zh: "返回非空数值数组中的最小值",
        description_en: "Returns the minimum value in a non-empty numeric array",
    },
    // HTTP (5)
    BuiltinFunctionDoc {
        name: "http_request",
        signature: "http_request(opts)",
        default_args: Some("{'method': 'GET', 'url': 'https://example.com'}"),
        category: "http",
        description_zh: "经由宿主机 OutboundPolicy 与 HttpTransport 发起受控 HTTP 请求",
        description_en: "Executes an outbound HTTP request guarded by OutboundPolicy and HttpTransport",
    },
    BuiltinFunctionDoc {
        name: "http_get",
        signature: "http_get(url, opts?)",
        default_args: Some("'https://example.com'"),
        category: "http",
        description_zh: "发起受出站策略保护的 HTTP GET 请求",
        description_en: "Executes a policy-checked HTTP GET request",
    },
    BuiltinFunctionDoc {
        name: "http_post",
        signature: "http_post(url, body?, opts?)",
        default_args: Some("'https://example.com', {}"),
        category: "http",
        description_zh: "发起受出站策略保护的 HTTP POST 请求",
        description_en: "Executes a policy-checked HTTP POST request",
    },
    BuiltinFunctionDoc {
        name: "http_try",
        signature: "http_try(opts)",
        default_args: Some("{'method': 'GET', 'url': 'https://example.com'}"),
        category: "http",
        description_zh: "尝试发起 HTTP 请求；除策略拒绝外，传输或状态异常时返回 {ok: false, error, status}",
        description_en: "Attempts an HTTP request; returns {ok: false, error, status} on transport or status failures (policy blocks still fail)",
    },
    BuiltinFunctionDoc {
        name: "http_require",
        signature: "http_require(opts)",
        default_args: Some("{'method': 'GET', 'url': 'https://example.com'}"),
        category: "http",
        description_zh: "发起 HTTP 请求并要求返回 2xx 状态码，否则直接返回 template.http_failed 错误",
        description_en: "Executes an HTTP request and fails with template.http_failed on non-2xx responses",
    },
];

/// Returns the static metadata catalog covering all built-in template functions.
#[must_use]
pub fn builtin_function_catalog() -> &'static [BuiltinFunctionDoc] {
    BUILTIN_FUNCTION_CATALOG
}

/// Looks up documentation metadata for a built-in template function by exact name.
#[must_use]
pub fn find_builtin_function_doc(name: &str) -> Option<&'static BuiltinFunctionDoc> {
    BUILTIN_FUNCTION_CATALOG.iter().find(|doc| doc.name == name)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::{builtin_function_catalog, find_builtin_function_doc};

    #[test]
    fn catalog_contains_all_41_unique_functions_with_bilingual_docs() {
        let catalog = builtin_function_catalog();
        assert_eq!(catalog.len(), 41);

        let mut names = HashSet::new();
        let mut category_counts: HashMap<&str, usize> = HashMap::new();
        for doc in catalog {
            assert!(
                names.insert(doc.name),
                "duplicate function in catalog: {}",
                doc.name
            );
            assert!(!doc.signature.trim().is_empty());
            assert!(!doc.description_zh.trim().is_empty());
            assert!(!doc.description_en.trim().is_empty());
            *category_counts.entry(doc.category).or_default() += 1;
        }

        assert_eq!(category_counts.get("random"), Some(&7));
        assert_eq!(category_counts.get("id"), Some(&4));
        assert_eq!(category_counts.get("time"), Some(&6));
        assert_eq!(category_counts.get("encode"), Some(&11));
        assert_eq!(category_counts.get("utils"), Some(&8));
        assert_eq!(category_counts.get("http"), Some(&5));

        assert!(find_builtin_function_doc("random_int").is_some());
        assert!(find_builtin_function_doc("http_require").is_some());
        assert!(find_builtin_function_doc("non_existent_fn").is_none());
    }

    #[test]
    fn every_catalog_function_default_args_executes_without_error() {
        use std::collections::BTreeMap;
        use std::net::IpAddr;
        use std::sync::Arc;

        use serde_json::json;

        use crate::engine::TemplateEngine;
        use crate::http::{GuardedHttpClient, HttpRequestSpec, HttpResponsePayload, HttpTransport};
        use crate::outbound::{DnsResolver, OutboundCaller, ServerStrictPolicy};
        use crate::error::BilingualError;

        struct StaticDns(IpAddr);
        #[async_trait::async_trait]
        impl DnsResolver for StaticDns {
            async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
                Ok(vec![self.0])
            }
        }

        struct OkTransport;
        #[async_trait::async_trait]
        impl HttpTransport for OkTransport {
            async fn send(&self, _req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
                Ok(HttpResponsePayload {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"ok":true}"#.to_owned(),
                    json: None,
                })
            }
        }

        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(StaticDns(
            "93.184.216.34".parse().unwrap(),
        ))));
        let client = GuardedHttpClient::new(
            policy,
            Arc::new(OkTransport),
            OutboundCaller::TemplateHttpFn,
        );
        let ctx = json!({
            "vars": {
                "global": {},
                "interface": {}
            }
        });

        let mut engine = TemplateEngine::new().with_seed(42).with_http_client(client);
        for doc in builtin_function_catalog() {
            let expr = match doc.default_args {
                Some(args) => format!("${{{}({args})}}", doc.name),
                None => format!("${{{}()}}", doc.name),
            };
            engine
                .render_string(&expr, &ctx)
                .unwrap_or_else(|err| panic!("builtin `{}` default expr `{expr}` failed: {err}", doc.name));
        }

        for faker_doc in simmock_faker::method_catalog() {
            let expr = format!("${{faker.{}()}}", faker_doc.name);
            engine
                .render_string(&expr, &ctx)
                .unwrap_or_else(|err| panic!("zh_CN faker `{expr}` failed: {err}"));
        }

        let mut ja_engine = TemplateEngine::new().with_locale("ja_JP").with_seed(42);
        for faker_doc in simmock_faker::method_catalog() {
            if faker_doc.cn_only {
                continue;
            }
            let expr = format!("${{faker_ja.{}()}}", faker_doc.name);
            ja_engine
                .render_string(&expr, &ctx)
                .unwrap_or_else(|err| panic!("ja_JP faker `{expr}` failed: {err}"));
        }
    }
}
