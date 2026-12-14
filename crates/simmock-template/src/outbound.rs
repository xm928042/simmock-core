//! Host-injectable outbound network policy trait, concrete server/desktop guards,
//! DNS resolver abstraction, and CIDR utilities.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Host;

use crate::error::BilingualError;

/// Default maximum `X-SimMock-Hop` proxy hop count permitted by [`DesktopLocalPolicy`].
pub const DEFAULT_MAX_HOPS: u32 = 5;

const BUILTIN_DENIED_HOSTS: &[&str] = &[
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
];

/// Identifies which core subsystem is initiating an outbound network request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutboundCaller {
    /// `http_*` built-in template function.
    TemplateHttpFn,
    /// Mock server upstream passthrough proxy.
    MockPassthrough,
    /// Scenario functional test runner step.
    RunnerStep,
    /// High-QPS load test worker.
    LoadWorker,
}

/// Execution context passed to [`OutboundPolicy::check_url`] for host-specific decisions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct OutboundContext {
    /// Subsystem initiating the request.
    pub caller: Option<OutboundCaller>,
    /// Local mock server listening port when invoked from desktop companion.
    pub local_mock_port: Option<u16>,
    /// Number of proxy hops observed via `X-SimMock-Hop`.
    pub hop_count: u32,
}

/// Error returned when a host [`OutboundPolicy`] blocks a target URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("{error}")]
pub struct OutboundBlockedError {
    /// Target URL string that was rejected.
    pub url: String,
    /// Machine-readable policy rejection category (for example `"ssrf_loopback"` or `"self_loop"`).
    pub reason: String,
    /// User-facing bilingual error payload.
    pub error: BilingualError,
}

impl OutboundBlockedError {
    /// Constructs an [`OutboundBlockedError`].
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        reason: impl Into<String>,
        error: BilingualError,
    ) -> Self {
        Self {
            url: url.into(),
            reason: reason.into(),
            error,
        }
    }
}

impl From<OutboundBlockedError> for BilingualError {
    fn from(value: OutboundBlockedError) -> Self {
        value.error
    }
}

/// Host-injectable guard controlling outbound HTTP, connector, and proxy requests.
///
/// - Server hosts inject strict SSRF and DNS-rebinding protections.
/// - Desktop hosts permit local loopback debugging while blocking mock-passthrough self-loops.
#[async_trait::async_trait]
pub trait OutboundPolicy: Send + Sync {
    /// Validates whether `url` may be contacted under `ctx`.
    async fn check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError>;

    /// Validates whether `url` may be contacted under `ctx`, optionally returning
    /// the resolved and policy-verified socket addresses so callers can dial them
    /// directly without a second DNS lookup (eliminating DNS rebinding TOCTOU).
    async fn resolve_and_check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<Option<Vec<std::net::SocketAddr>>, OutboundBlockedError> {
        self.check_url(url, ctx).await?;
        Ok(None)
    }
}

/// Asynchronous DNS resolver abstraction used by [`ServerStrictPolicy`] to guard against DNS rebinding.
#[async_trait::async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolves `(host, port)` to a list of IP addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, std::io::Error>;
}

/// Default [`DnsResolver`] backed by `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

#[async_trait::async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        let addrs = tokio::net::lookup_host((host, port)).await?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    }
}

/// Parsed IPv4 or IPv6 CIDR range with normalized network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Constructs a normalized [`IpCidr`], validating that `prefix_len` is within bounds for `ip`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `prefix_len` exceeds `32` (IPv4) or `128` (IPv6).
    pub fn new(ip: IpAddr, prefix_len: u8) -> Result<Self, BilingualError> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(BilingualError::template_invalid_argument(
                        "IpCidr",
                        format!("IPv4 CIDR 前缀长度 {prefix_len} 超出 0..=32"),
                        format!("IPv4 CIDR prefix length {prefix_len} exceeds 0..=32"),
                    ));
                }
                let masked = u32::from(v4) & ipv4_mask(prefix_len);
                Ok(Self {
                    network: IpAddr::V4(Ipv4Addr::from(masked)),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(BilingualError::template_invalid_argument(
                        "IpCidr",
                        format!("IPv6 CIDR 前缀长度 {prefix_len} 超出 0..=128"),
                        format!("IPv6 CIDR prefix length {prefix_len} exceeds 0..=128"),
                    ));
                }
                let masked = u128::from(v6) & ipv6_mask(prefix_len);
                Ok(Self {
                    network: IpAddr::V6(Ipv6Addr::from(masked)),
                    prefix_len,
                })
            }
        }
    }

    /// Parses a CIDR string such as `"10.0.0.0/8"` or `"fc00::/7"`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on malformed IP or prefix syntax.
    pub fn parse(cidr: &str) -> Result<Self, BilingualError> {
        cidr.parse()
    }

    /// Returns the normalized network address.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// Returns the prefix length in bits.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` belongs to this CIDR block (including IPv4-mapped IPv6 against IPv4 CIDRs).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            (IpAddr::V4(net), IpAddr::V6(addr)) => {
                if let Some(mapped) = addr.to_ipv4_mapped().or_else(|| addr.to_ipv4()) {
                    let mask = ipv4_mask(self.prefix_len);
                    (u32::from(net) & mask) == (u32::from(mapped) & mask)
                } else {
                    false
                }
            }
            (IpAddr::V6(net), IpAddr::V4(addr)) => {
                if self.prefix_len >= 96 && net.to_ipv4_mapped().is_some() {
                    let mapped = addr.to_ipv6_mapped();
                    let mask = ipv6_mask(self.prefix_len);
                    (u128::from(net) & mask) == (u128::from(mapped) & mask)
                } else {
                    false
                }
            }
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for IpCidr {
    type Err = BilingualError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
            BilingualError::template_invalid_argument(
                "IpCidr",
                format!("CIDR `{trimmed}` 缺少 `/` 前缀分隔符"),
                format!("CIDR `{trimmed}` is missing `/` prefix separator"),
            )
        })?;
        let ip: IpAddr = ip_str.trim().parse().map_err(|_| {
            BilingualError::template_invalid_argument(
                "IpCidr",
                format!("CIDR `{trimmed}` 包含无效 IP 地址"),
                format!("CIDR `{trimmed}` contains an invalid IP address"),
            )
        })?;
        let prefix_len: u8 = prefix_str.trim().parse().map_err(|_| {
            BilingualError::template_invalid_argument(
                "IpCidr",
                format!("CIDR `{trimmed}` 包含无效前缀长度"),
                format!("CIDR `{trimmed}` contains an invalid prefix length"),
            )
        })?;
        Self::new(ip, prefix_len)
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Returns `true` if `ip` belongs to loopback, private, link-local, metadata, CGNAT,
/// unspecified, benchmarking, multicast, broadcast, or IPv4-mapped restricted ranges.
#[must_use]
pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0 // 0.0.0.0/8 ("this network" / unspecified)
                || a == 10 // 10.0.0.0/8 (RFC 1918)
                || (a == 100 && (b & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT)
                || a == 127 // 127.0.0.0/8 (loopback)
                || (a == 169 && b == 254) // 169.254.0.0/16 (link-local & cloud metadata)
                || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 (RFC 1918)
                || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments)
                || (a == 192 && b == 168) // 192.168.0.0/16 (RFC 1918)
                || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 (benchmarking)
                || v4.is_multicast() // 224.0.0.0/4
                || v4.is_broadcast() // 255.255.255.255
                || a >= 240 // 240.0.0.0/4 (reserved / broadcast)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_restricted_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() // ::1
                || v6.is_unspecified() // ::
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 (unique local)
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
                || (seg0 & 0xffc0) == 0xfec0 // fec0::/10 (site-local)
                || v6.is_multicast() // ff00::/8
        }
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches_denied(normalized_host: &str, denied: &str) -> bool {
    normalized_host == denied
        || normalized_host
            .strip_suffix(denied)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn ssrf_blocked(
    url: &url::Url,
    reason: &'static str,
    zh: impl Into<String>,
    en: impl Into<String>,
) -> OutboundBlockedError {
    OutboundBlockedError::new(
        url.as_str(),
        reason,
        BilingualError::new("outbound.ssrf_blocked", zh, en),
    )
}

fn self_loop_blocked(
    url: &url::Url,
    zh: impl Into<String>,
    en: impl Into<String>,
) -> OutboundBlockedError {
    OutboundBlockedError::new(
        url.as_str(),
        "self_loop",
        BilingualError::new("outbound.self_loop", zh, en),
    )
}

/// Target matched by a parsed [`OutboundRuleEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OutboundRuleTarget {
    /// Exact IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Normalized CIDR range (excluding `/0` wildcard ranges).
    Cidr(IpCidr),
    /// Normalized lowercase domain name (matches exact domain and subdomains).
    Domain(String),
}

/// Parsed allowlist/denylist rule supporting IP, CIDR, or domain with optional `:port`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutboundRuleEntry {
    /// Target IP, CIDR, or domain matcher.
    pub target: OutboundRuleTarget,
    /// Optional port restriction (`1..=65535`).
    pub port: Option<u16>,
    /// Normalized textual representation.
    pub raw: String,
}

impl OutboundRuleEntry {
    /// Returns `true` if `target_port` satisfies this rule's optional port constraint.
    #[must_use]
    pub fn matches_port(&self, target_port: u16) -> bool {
        self.port.is_none_or(|p| p == target_port)
    }

    /// Returns `true` if `(ip, target_port)` matches this rule (handling IPv4-mapped IPv6).
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr, target_port: u16) -> bool {
        if !self.matches_port(target_port) {
            return false;
        }
        match &self.target {
            OutboundRuleTarget::Ip(rule_ip) => ips_equivalent(*rule_ip, ip),
            OutboundRuleTarget::Cidr(cidr) => cidr.contains(ip),
            OutboundRuleTarget::Domain(_) => false,
        }
    }

    /// Returns `true` if `(normalized_domain, target_port)` matches this rule (exact or subdomain).
    #[must_use]
    pub fn matches_domain(&self, normalized_domain: &str, target_port: u16) -> bool {
        if !self.matches_port(target_port) {
            return false;
        }
        match &self.target {
            OutboundRuleTarget::Domain(rule_domain) => {
                host_matches_denied(normalized_domain, rule_domain)
            }
            OutboundRuleTarget::Ip(_) | OutboundRuleTarget::Cidr(_) => false,
        }
    }
}

/// Complete server outbound policy rule set synchronized from system settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerOutboundRules {
    /// Whether internal/loopback/restricted targets may be reached when matched by `allowlist`.
    pub allow_private: bool,
    /// Unified internal allowlist entries.
    pub allowlist: Vec<OutboundRuleEntry>,
    /// Highest-priority denylist entries (applies to both public and internal targets).
    pub denylist: Vec<OutboundRuleEntry>,
}

fn ips_equivalent(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        (IpAddr::V4(x), IpAddr::V6(y)) => {
            y.to_ipv4_mapped().or_else(|| y.to_ipv4()) == Some(x)
        }
        (IpAddr::V6(x), IpAddr::V4(y)) => {
            x.to_ipv4_mapped().or_else(|| x.to_ipv4()) == Some(y)
        }
    }
}

fn invalid_rule(zh: impl Into<String>, en: impl Into<String>) -> BilingualError {
    BilingualError::new("outbound.invalid_rule", zh, en)
}

fn parse_port_str(port_str: &str, raw: &str) -> Result<u16, BilingualError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid_rule(
            format!("出站规则 `{raw}` 的端口格式无效（须为 1-65535 整数）"),
            format!("Invalid port in outbound rule `{raw}` (must be an integer in 1..=65535)"),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        invalid_rule(
            format!("出站规则 `{raw}` 的端口号超出 1-65535 范围"),
            format!("Port in outbound rule `{raw}` exceeds 1..=65535"),
        )
    })?;
    if port == 0 {
        return Err(invalid_rule(
            format!("出站规则 `{raw}` 的端口号须为 1-65535"),
            format!("Port in outbound rule `{raw}` must be in 1..=65535"),
        ));
    }
    Ok(port)
}

fn split_entry_host_port(trimmed: &str) -> Result<(&str, Option<u16>, bool), BilingualError> {
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(invalid_rule(
                format!("出站规则 `{trimmed}` 缺少闭合 `]`"),
                format!("Outbound rule `{trimmed}` is missing closing `]`"),
            ));
        };
        let host = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        if rest.is_empty() {
            return Ok((host, None, true));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(invalid_rule(
                format!("出站规则 `{trimmed}` 在 `]` 后仅支持 `:端口`"),
                format!("Outbound rule `{trimmed}` only permits `:port` after `]`"),
            ));
        };
        let port = parse_port_str(port_str, trimmed)?;
        return Ok((host, Some(port), true));
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            let port = parse_port_str(port_str, trimmed)?;
            return Ok((host, Some(port), false));
        }
    }
    Ok((trimmed, None, false))
}

fn is_valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_domain_host(host: &str) -> bool {
    !host.is_empty() && host.split('.').all(is_valid_domain_label)
}

/// Parses and validates a single outbound allowlist/denylist entry.
///
/// Supports IPv4, IPv6 (`[::1]:8080` with port), CIDR (`192.168.1.0/24`, `fd00::/8`),
/// and domains (`ollama.internal:11434`), rejecting `/0` wildcard networks and URL schemes.
///
/// # Errors
///
/// Returns [`BilingualError`] (`"outbound.invalid_rule"`) on invalid syntax, out-of-range port,
/// URL scheme prefix, or `/0` wildcard CIDR.
pub fn parse_outbound_entry(raw: &str) -> Result<OutboundRuleEntry, BilingualError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_rule("出站规则条目不能为空", "Outbound rule entry must not be empty"));
    }
    if trimmed.contains("://") {
        return Err(invalid_rule(
            format!("出站规则 `{trimmed}` 不应包含协议前缀（://），仅填写主机或网段"),
            format!("Outbound rule `{trimmed}` must not contain a scheme (://); enter host or CIDR only"),
        ));
    }

    let (host_raw, port, bracketed) = split_entry_host_port(trimmed)?;
    let host = host_raw.trim_end_matches('.');
    if host.is_empty() {
        return Err(invalid_rule("出站规则主机名不能为空", "Outbound rule host must not be empty"));
    }
    if host.len() > 253 {
        return Err(invalid_rule(
            format!("出站规则 `{trimmed}` 主机部分超过 253 个字符"),
            format!("Host part of outbound rule `{trimmed}` exceeds 253 characters"),
        ));
    }

    if host.contains('/') {
        let cidr = IpCidr::parse(host).map_err(|_| {
            invalid_rule(
                format!("出站规则 `{trimmed}` 不是合法的 CIDR 网段"),
                format!("Outbound rule `{trimmed}` is not a valid CIDR range"),
            )
        })?;
        if cidr.prefix_len() == 0 {
            return Err(invalid_rule(
                format!("出站规则 `{trimmed}` 禁止使用 `/0` 全网段通配"),
                format!("Outbound rule `{trimmed}` forbids `/0` wildcard networks"),
            ));
        }
        if bracketed && !matches!(cidr.network(), IpAddr::V6(_)) {
            return Err(invalid_rule(
                format!("出站规则 `{trimmed}` 方括号内仅支持 IPv6 网段"),
                format!("Outbound rule `{trimmed}` brackets may only wrap IPv6 CIDR"),
            ));
        }
        let formatted_target = cidr.to_string();
        let canonical = match (cidr.network(), port) {
            (IpAddr::V6(_), Some(p)) => format!("[{formatted_target}]:{p}"),
            (_, Some(p)) => format!("{formatted_target}:{p}"),
            (_, None) => formatted_target,
        };
        return Ok(OutboundRuleEntry {
            target: OutboundRuleTarget::Cidr(cidr),
            port,
            raw: canonical,
        });
    }

    if host.contains(':') {
        let v6: Ipv6Addr = host.parse().map_err(|_| {
            invalid_rule(
                format!("出站规则 `{trimmed}` 不是合法的 IPv6 地址"),
                format!("Outbound rule `{trimmed}` is not a valid IPv6 address"),
            )
        })?;
        let canonical = match port {
            Some(p) => format!("[{v6}]:{p}"),
            None => v6.to_string(),
        };
        return Ok(OutboundRuleEntry {
            target: OutboundRuleTarget::Ip(IpAddr::V6(v6)),
            port,
            raw: canonical,
        });
    }

    if bracketed {
        return Err(invalid_rule(
            format!("出站规则 `{trimmed}` 方括号内不是合法的 IPv6 地址"),
            format!("Outbound rule `{trimmed}` brackets must wrap a valid IPv6 address"),
        ));
    }

    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        let canonical = match port {
            Some(p) => format!("{v4}:{p}"),
            None => v4.to_string(),
        };
        return Ok(OutboundRuleEntry {
            target: OutboundRuleTarget::Ip(IpAddr::V4(v4)),
            port,
            raw: canonical,
        });
    }

    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(invalid_rule(
            format!("出站规则 `{trimmed}` 不是合法的 IPv4 地址"),
            format!("Outbound rule `{trimmed}` is not a valid IPv4 address"),
        ));
    }

    let normalized_domain = normalize_domain(host);
    if !is_valid_domain_host(&normalized_domain) {
        return Err(invalid_rule(
            format!("出站规则 `{trimmed}` 格式非法（应为 IP、域名或 CIDR，可选 :端口）"),
            format!("Invalid outbound rule `{trimmed}` (expected IP, domain, or CIDR with optional :port)"),
        ));
    }

    let canonical = match port {
        Some(p) => format!("{normalized_domain}:{p}"),
        None => normalized_domain.clone(),
    };
    Ok(OutboundRuleEntry {
        target: OutboundRuleTarget::Domain(normalized_domain),
        port,
        raw: canonical,
    })
}

/// Parses a comma- or whitespace-separated outbound allowlist/denylist string.
///
/// Empty segments are skipped cleanly; returns [`BilingualError`] on the first invalid entry.
pub fn parse_outbound_rules(raw: &str) -> Result<Vec<OutboundRuleEntry>, BilingualError> {
    let mut entries = Vec::new();
    for segment in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        entries.push(parse_outbound_entry(trimmed)?);
    }
    Ok(entries)
}

/// Strict SSRF and DNS-rebinding protection policy for `simmock-server`.
#[derive(Clone)]
pub struct ServerStrictPolicy {
    dns_resolver: Arc<dyn DnsResolver>,
    allow_private: bool,
    allow_cidrs: Vec<IpCidr>,
    allowlist: Vec<OutboundRuleEntry>,
    extra_deny_hosts: Vec<String>,
    denylist: Vec<OutboundRuleEntry>,
    max_hops: u32,
}

impl fmt::Debug for ServerStrictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerStrictPolicy")
            .field("allow_private", &self.allow_private)
            .field("allow_cidrs", &self.allow_cidrs)
            .field("allowlist", &self.allowlist)
            .field("extra_deny_hosts", &self.extra_deny_hosts)
            .field("denylist", &self.denylist)
            .field("max_hops", &self.max_hops)
            .finish_non_exhaustive()
    }
}

impl Default for ServerStrictPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerStrictPolicy {
    /// Creates a [`ServerStrictPolicy`] backed by [`SystemDnsResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_resolver(Arc::new(SystemDnsResolver))
    }

    /// Creates a [`ServerStrictPolicy`] using a custom [`DnsResolver`] (for tests or custom DNS).
    #[must_use]
    pub fn with_resolver(dns_resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            dns_resolver,
            allow_private: false,
            allow_cidrs: Vec::new(),
            allowlist: Vec::new(),
            extra_deny_hosts: Vec::new(),
            denylist: Vec::new(),
            max_hops: DEFAULT_MAX_HOPS,
        }
    }

    /// Configures the maximum `X-SimMock-Hop` limit for [`OutboundCaller::MockPassthrough`].
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: u32) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Configures whether internal/restricted targets may be accessed via `allowlist`.
    #[must_use]
    pub const fn with_allow_private(mut self, allow_private: bool) -> Self {
        self.allow_private = allow_private;
        self
    }

    /// Configures explicit CIDR ranges allowed to bypass default private-IP blocks.
    #[must_use]
    pub fn with_allow_cidrs(mut self, allow_cidrs: Vec<IpCidr>) -> Self {
        self.allow_cidrs = allow_cidrs;
        self
    }

    /// Configures port-aware allowlist entries (effective only when `allow_private` is `true`).
    #[must_use]
    pub fn with_allowlist(mut self, allowlist: Vec<OutboundRuleEntry>) -> Self {
        self.allowlist = allowlist;
        self
    }

    /// Configures additional denied hostnames (exact and subdomain match).
    #[must_use]
    pub fn with_extra_deny_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.extra_deny_hosts = hosts
            .into_iter()
            .map(|h| normalize_domain(&h.into()))
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    /// Configures highest-priority denylist entries (blocks both public and private targets).
    #[must_use]
    pub fn with_denylist(mut self, denylist: Vec<OutboundRuleEntry>) -> Self {
        self.denylist = denylist;
        self
    }

    /// Applies a complete [`ServerOutboundRules`] snapshot.
    #[must_use]
    pub fn with_rules(mut self, rules: ServerOutboundRules) -> Self {
        self.allow_private = rules.allow_private;
        self.allowlist = rules.allowlist;
        self.denylist = rules.denylist;
        self
    }

    fn is_ip_denied(&self, ip: IpAddr, port: u16) -> bool {
        self.denylist.iter().any(|rule| rule.matches_ip(ip, port))
    }

    fn is_ip_allowed(&self, ip: IpAddr, port: u16) -> bool {
        if self.is_ip_denied(ip, port) {
            return false;
        }
        if !is_restricted_ip(ip) {
            return true;
        }
        if self.allow_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return true;
        }
        self.allow_private && self.allowlist.iter().any(|rule| rule.matches_ip(ip, port))
    }

    fn check_passthrough_ctx(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        if ctx.caller != Some(OutboundCaller::MockPassthrough) {
            return Ok(());
        }
        if ctx.hop_count >= self.max_hops {
            return Err(self_loop_blocked(
                url,
                format!(
                    "Mock 透传代理跳数 ({}) 已达到上限 ({})，已阻断递归环路",
                    ctx.hop_count, self.max_hops
                ),
                format!(
                    "Mock passthrough hop count ({}) reached max_hops ({}); recursive loop blocked",
                    ctx.hop_count, self.max_hops
                ),
            ));
        }
        if let Some(local_port) = ctx.local_mock_port {
            if is_loopback_host(url) && url.port_or_known_default() == Some(local_port) {
                return Err(self_loop_blocked(
                    url,
                    format!("禁止 Mock 透传代理请求自身监听端口 {local_port}"),
                    format!("Mock passthrough proxy cannot target its own listening port {local_port}"),
                ));
            }
        }
        Ok(())
    }

    async fn validate_and_resolve(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<Vec<SocketAddr>, OutboundBlockedError> {
        self.check_passthrough_ctx(url, ctx)?;

        if !matches!(url.scheme(), "http" | "https") {
            return Err(ssrf_blocked(
                url,
                "ssrf_scheme",
                format!("服务端仅允许 http/https 出站协议，已拦截 `{}`", url.scheme()),
                format!(
                    "Server outbound policy only permits http/https schemes, blocked `{}`",
                    url.scheme()
                ),
            ));
        }

        let Some(host) = url.host() else {
            return Err(ssrf_blocked(
                url,
                "ssrf_missing_host",
                "目标 URL 缺少有效主机名",
                "Target URL is missing a valid host",
            ));
        };
        let port = url.port_or_known_default().unwrap_or(80);

        match host {
            Host::Ipv4(v4) => {
                let ip = IpAddr::V4(v4);
                if ctx.caller == Some(OutboundCaller::MockPassthrough)
                    && ctx.local_mock_port == Some(port)
                    && (v4.is_loopback() || v4.is_unspecified())
                {
                    return Err(self_loop_blocked(
                        url,
                        format!("禁止 Mock 透传代理请求自身监听端口 {port}"),
                        format!("Mock passthrough proxy cannot target its own listening port {port}"),
                    ));
                }
                if self.is_ip_denied(ip, port) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_denied_ip",
                        format!("出站禁止名单已拦截 IP 地址 `{ip}:{port}`"),
                        format!("Server outbound denylist blocks IP address `{ip}:{port}`"),
                    ));
                }
                if !self.is_ip_allowed(ip, port) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_restricted_ip",
                        format!("禁止服务端访问受限 IP 地址 `{ip}`"),
                        format!("Server outbound policy blocks restricted IP address `{ip}`"),
                    ));
                }
                Ok(vec![SocketAddr::new(ip, port)])
            }
            Host::Ipv6(v6) => {
                let ip = IpAddr::V6(v6);
                if ctx.caller == Some(OutboundCaller::MockPassthrough)
                    && ctx.local_mock_port == Some(port)
                    && (v6.is_loopback()
                        || v6.is_unspecified()
                        || v6
                            .to_ipv4_mapped()
                            .or_else(|| v6.to_ipv4())
                            .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified()))
                {
                    return Err(self_loop_blocked(
                        url,
                        format!("禁止 Mock 透传代理请求自身监听端口 {port}"),
                        format!("Mock passthrough proxy cannot target its own listening port {port}"),
                    ));
                }
                if self.is_ip_denied(ip, port) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_denied_ip",
                        format!("出站禁止名单已拦截 IPv6 地址 `[{ip}]:{port}`"),
                        format!("Server outbound denylist blocks IPv6 address `[{ip}]:{port}`"),
                    ));
                }
                if !self.is_ip_allowed(ip, port) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_restricted_ip",
                        format!("禁止服务端访问受限 IPv6 地址 `{ip}`"),
                        format!("Server outbound policy blocks restricted IPv6 address `{ip}`"),
                    ));
                }
                Ok(vec![SocketAddr::new(ip, port)])
            }
            Host::Domain(domain) => {
                let normalized = normalize_domain(domain);
                if normalized.is_empty() {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_missing_host",
                        "目标 URL 缺少有效主机名",
                        "Target URL is missing a valid host",
                    ));
                }
                if self
                    .extra_deny_hosts
                    .iter()
                    .any(|denied| host_matches_denied(&normalized, denied))
                    || self
                        .denylist
                        .iter()
                        .any(|rule| rule.matches_domain(&normalized, port))
                {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_denied_host",
                        format!("出站禁止名单已拦截主机 `{normalized}:{port}`"),
                        format!("Server outbound denylist blocks host `{normalized}:{port}`"),
                    ));
                }

                let is_builtin_denied = BUILTIN_DENIED_HOSTS
                    .iter()
                    .any(|denied| host_matches_denied(&normalized, denied));
                if !self.allow_private && is_builtin_denied {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_denied_host",
                        format!("禁止服务端访问受保护主机 `{normalized}`"),
                        format!("Server outbound policy blocks protected host `{normalized}`"),
                    ));
                }

                let resolved = self
                    .dns_resolver
                    .resolve(&normalized, port)
                    .await
                    .map_err(|e| {
                        ssrf_blocked(
                            url,
                            "ssrf_dns_failed",
                            format!("DNS 解析 `{normalized}` 失败，按安全策略拒绝出站：{e}"),
                            format!("DNS resolution failed for `{normalized}` (fail-closed): {e}"),
                        )
                    })?;

                if resolved.is_empty() {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_dns_empty",
                        format!("主机 `{normalized}` 未解析到任何 IP 地址，拒绝出站"),
                        format!("Host `{normalized}` resolved to no IP addresses (fail-closed)"),
                    ));
                }

                let domain_allowed = self.allow_private
                    && self
                        .allowlist
                        .iter()
                        .any(|rule| rule.matches_domain(&normalized, port));

                let mut checked_addrs = Vec::with_capacity(resolved.len());
                for ip in resolved {
                    if ctx.caller == Some(OutboundCaller::MockPassthrough)
                        && ctx.local_mock_port == Some(port)
                        && is_loopback_ip(ip)
                    {
                        return Err(self_loop_blocked(
                            url,
                            format!("禁止 Mock 透传代理请求自身监听端口 {port}"),
                            format!(
                                "Mock passthrough proxy cannot target its own listening port {port}"
                            ),
                        ));
                    }
                    if self.is_ip_denied(ip, port) {
                        return Err(ssrf_blocked(
                            url,
                            "ssrf_denied_ip",
                            format!(
                                "主机 `{normalized}` 解析到禁止名单中的 IP `{ip}:{port}`，已拦截"
                            ),
                            format!(
                                "Host `{normalized}` resolved to denylisted IP `{ip}:{port}`"
                            ),
                        ));
                    }
                    if is_restricted_ip(ip) {
                        let allowed_by_cidr = self.allow_cidrs.iter().any(|cidr| cidr.contains(ip));
                        let allowed_by_rule = self.allow_private
                            && (domain_allowed
                                || self.allowlist.iter().any(|rule| rule.matches_ip(ip, port)));
                        if !allowed_by_cidr && !allowed_by_rule {
                            return Err(ssrf_blocked(
                                url,
                                "ssrf_dns_rebinding",
                                format!("主机 `{normalized}` 解析到受限 IP `{ip}`，已拦截潜在 DNS Rebinding"),
                                format!("Host `{normalized}` resolved to restricted IP `{ip}` (DNS rebinding guard)"),
                            ));
                        }
                    } else if is_builtin_denied
                        && !domain_allowed
                        && !self.allowlist.iter().any(|rule| rule.matches_ip(ip, port))
                    {
                        return Err(ssrf_blocked(
                            url,
                            "ssrf_denied_host",
                            format!("禁止服务端访问受保护主机 `{normalized}`"),
                            format!("Server outbound policy blocks protected host `{normalized}`"),
                        ));
                    }
                    checked_addrs.push(SocketAddr::new(ip, port));
                }
                Ok(checked_addrs)
            }
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .or_else(|| v6.to_ipv4())
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

#[async_trait::async_trait]
impl OutboundPolicy for ServerStrictPolicy {
    async fn check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        let _ = self.validate_and_resolve(url, ctx).await?;
        Ok(())
    }

    async fn resolve_and_check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<Option<Vec<SocketAddr>>, OutboundBlockedError> {
        let addrs = self.validate_and_resolve(url, ctx).await?;
        Ok(Some(addrs))
    }
}

/// Local development policy for `simmock-desktop` allowing local/LAN debugging while blocking
/// user-configured deny rules and `MockPassthrough` self-loops.
#[derive(Debug, Clone)]
pub struct DesktopLocalPolicy {
    deny_hosts: Vec<String>,
    deny_cidrs: Vec<IpCidr>,
    max_hops: u32,
}

impl Default for DesktopLocalPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopLocalPolicy {
    /// Creates a [`DesktopLocalPolicy`] with `max_hops = 5` and empty deny lists.
    #[must_use]
    pub fn new() -> Self {
        Self {
            deny_hosts: Vec::new(),
            deny_cidrs: Vec::new(),
            max_hops: DEFAULT_MAX_HOPS,
        }
    }

    /// Configures denied hostnames (exact and subdomain match).
    #[must_use]
    pub fn with_deny_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.deny_hosts = hosts
            .into_iter()
            .map(|h| normalize_domain(&h.into()))
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    /// Configures denied CIDR blocks.
    #[must_use]
    pub fn with_deny_cidrs(mut self, deny_cidrs: Vec<IpCidr>) -> Self {
        self.deny_cidrs = deny_cidrs;
        self
    }

    /// Configures the maximum `X-SimMock-Hop` limit for [`OutboundCaller::MockPassthrough`].
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: u32) -> Self {
        self.max_hops = max_hops;
        self
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Some(Host::Ipv6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .or_else(|| v6.to_ipv4())
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
        Some(Host::Domain(domain)) => {
            let normalized = normalize_domain(domain);
            host_matches_denied(&normalized, "localhost")
        }
        None => false,
    }
}

#[async_trait::async_trait]
impl OutboundPolicy for DesktopLocalPolicy {
    async fn check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        if let Some(host) = url.host() {
            match host {
                Host::Domain(domain) => {
                    let normalized = normalize_domain(domain);
                    if self
                        .deny_hosts
                        .iter()
                        .any(|denied| host_matches_denied(&normalized, denied))
                    {
                        return Err(OutboundBlockedError::new(
                            url.as_str(),
                            "denied_host",
                            BilingualError::new(
                                "outbound.denied",
                                format!("本地出站策略黑名单已拦截主机 `{normalized}`"),
                                format!("Desktop outbound denylist blocked host `{normalized}`"),
                            ),
                        ));
                    }
                }
                Host::Ipv4(v4) => {
                    let ip = IpAddr::V4(v4);
                    if self.deny_cidrs.iter().any(|cidr| cidr.contains(ip)) {
                        return Err(OutboundBlockedError::new(
                            url.as_str(),
                            "denied_cidr",
                            BilingualError::new(
                                "outbound.denied",
                                format!("本地出站策略 CIDR 黑名单已拦截 `{ip}`"),
                                format!("Desktop outbound CIDR denylist blocked `{ip}`"),
                            ),
                        ));
                    }
                }
                Host::Ipv6(v6) => {
                    let ip = IpAddr::V6(v6);
                    if self.deny_cidrs.iter().any(|cidr| cidr.contains(ip)) {
                        return Err(OutboundBlockedError::new(
                            url.as_str(),
                            "denied_cidr",
                            BilingualError::new(
                                "outbound.denied",
                                format!("本地出站策略 CIDR 黑名单已拦截 `{ip}`"),
                                format!("Desktop outbound CIDR denylist blocked `{ip}`"),
                            ),
                        ));
                    }
                }
            }
        }

        if ctx.caller == Some(OutboundCaller::MockPassthrough) {
            if ctx.hop_count >= self.max_hops {
                return Err(self_loop_blocked(
                    url,
                    format!(
                        "Mock 透传代理跳数 ({}) 已达到上限 ({})，已阻断递归环路",
                        ctx.hop_count, self.max_hops
                    ),
                    format!(
                        "Mock passthrough hop count ({}) reached max_hops ({}); recursive loop blocked",
                        ctx.hop_count, self.max_hops
                    ),
                ));
            }
            if let Some(local_port) = ctx.local_mock_port {
                if is_loopback_host(url) && url.port_or_known_default() == Some(local_port) {
                    return Err(self_loop_blocked(
                        url,
                        format!("禁止 Mock 透传代理请求自身监听端口 {local_port}"),
                        format!("Mock passthrough proxy cannot target its own listening port {local_port}"),
                    ));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LoopbackBlockingPolicy;

    #[async_trait::async_trait]
    impl OutboundPolicy for LoopbackBlockingPolicy {
        async fn check_url(
            &self,
            url: &url::Url,
            ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            if ctx.caller == Some(OutboundCaller::MockPassthrough)
                && url.host_str() == Some("127.0.0.1")
                && url.port() == ctx.local_mock_port
            {
                return Err(OutboundBlockedError::new(
                    url.as_str(),
                    "self_loop",
                    BilingualError::new(
                        "outbound.self_loop",
                        "禁止 Mock 透传代理请求自身监听端口",
                        "Mock passthrough proxy cannot target its own listening port",
                    ),
                ));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn outbound_policy_trait_supports_async_host_checks() {
        let policy = LoopbackBlockingPolicy;
        let url = url::Url::parse("http://127.0.0.1:9001/orders").expect("valid url");

        let passthrough_ctx = OutboundContext {
            caller: Some(OutboundCaller::MockPassthrough),
            local_mock_port: Some(9001),
            hop_count: 1,
        };
        let blocked = policy
            .check_url(&url, &passthrough_ctx)
            .await
            .expect_err("self-loop must be blocked");
        assert_eq!(blocked.reason, "self_loop");
        assert_eq!(blocked.error.code, "outbound.self_loop");

        let runner_ctx = OutboundContext {
            caller: Some(OutboundCaller::RunnerStep),
            local_mock_port: Some(9001),
            hop_count: 0,
        };
        assert!(policy.check_url(&url, &runner_ctx).await.is_ok());
    }

    struct MockDnsResolver {
        response: Result<Vec<IpAddr>, std::io::ErrorKind>,
    }

    impl MockDnsResolver {
        fn ok(ips: Vec<IpAddr>) -> Arc<Self> {
            Arc::new(Self { response: Ok(ips) })
        }

        fn err(kind: std::io::ErrorKind) -> Arc<Self> {
            Arc::new(Self {
                response: Err(kind),
            })
        }
    }

    #[async_trait::async_trait]
    impl DnsResolver for MockDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            match &self.response {
                Ok(ips) => Ok(ips.clone()),
                Err(kind) => Err(std::io::Error::new(*kind, "mock dns error")),
            }
        }
    }

    #[test]
    fn ip_cidr_parses_normalizes_and_matches_v4_v6_and_v4_mapped() {
        let v4: IpCidr = "192.168.1.99/24".parse().expect("valid v4 cidr");
        assert!(v4.contains("192.168.1.1".parse().unwrap()));
        assert!(!v4.contains("192.168.2.1".parse().unwrap()));
        assert!(v4.contains("::ffff:192.168.1.42".parse().unwrap()));

        let v6: IpCidr = "fc00::/7".parse().expect("valid v6 cidr");
        assert!(v6.contains("fd12:3456::1".parse().unwrap()));
        assert!(!v6.contains("2606:2800:220:1::1".parse().unwrap()));

        assert!("10.0.0.1/33".parse::<IpCidr>().is_err());
        assert!("::1/129".parse::<IpCidr>().is_err());
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_restricted_ips_schemes_and_metadata_hosts() {
        let policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
        ]));
        let ctx = OutboundContext {
            caller: Some(OutboundCaller::TemplateHttpFn),
            ..Default::default()
        };

        let blocked_urls = [
            "file:///etc/passwd",
            "ftp://93.184.216.34/pub",
            "http://0.0.0.1/",
            "http://10.0.0.1/",
            "http://100.64.0.1/",
            "http://127.0.0.1/",
            "http://127.0.0.1:9001/a",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.0.0.1/",
            "http://192.168.1.1/",
            "http://198.18.0.1/",
            "http://224.0.0.1/",
            "http://255.255.255.255/",
            "http://[::1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fc00::1]/",
            "http://[fd00::1]/",
            "http://[fe80::1]/",
            "http://[fec0::1]/",
            "http://[ff02::1]/",
            "http://localhost/admin",
            "http://sub.localhost./admin",
            "http://metadata.google.internal/computeMetadata/v1/",
        ];

        for raw in blocked_urls {
            let url = url::Url::parse(raw).expect("valid test url");
            let err = policy
                .check_url(&url, &ctx)
                .await
                .expect_err(&format!("expected {raw} to be blocked"));
            assert_eq!(
                err.error.code, "outbound.ssrf_blocked",
                "unexpected error code for {raw}: {err:?}"
            );
        }

        let public_v4 = url::Url::parse("http://93.184.216.34/ok").unwrap();
        assert!(policy.check_url(&public_v4, &ctx).await.is_ok());

        let public_v6 = url::Url::parse("https://[2606:2800:220:1:248:1893:25c8:1946]/").unwrap();
        assert!(policy.check_url(&public_v6, &ctx).await.is_ok());
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_dns_rebinding_empty_and_lookup_failures() {
        let ctx = OutboundContext::default();
        let target = url::Url::parse("https://api.example.com/v1").unwrap();

        let ok_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
        ]));
        assert!(ok_policy.check_url(&target, &ctx).await.is_ok());

        let rebinding_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
        ]));
        let err = rebinding_policy
            .check_url(&target, &ctx)
            .await
            .expect_err("mixed public+private DNS must fail closed");
        assert_eq!(err.error.code, "outbound.ssrf_blocked");

        let mapped_rebinding = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "::ffff:127.0.0.1".parse().unwrap(),
        ]));
        let err = mapped_rebinding
            .check_url(&target, &ctx)
            .await
            .expect_err("ipv4-mapped loopback DNS must fail closed");
        assert_eq!(err.error.code, "outbound.ssrf_blocked");

        let empty_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![]));
        let err = empty_policy
            .check_url(&target, &ctx)
            .await
            .expect_err("empty DNS result must fail closed");
        assert_eq!(err.error.code, "outbound.ssrf_blocked");

        let fail_policy =
            ServerStrictPolicy::with_resolver(MockDnsResolver::err(std::io::ErrorKind::NotFound));
        let err = fail_policy
            .check_url(&target, &ctx)
            .await
            .expect_err("DNS error must fail closed");
        assert_eq!(err.error.code, "outbound.ssrf_blocked");
    }

    #[tokio::test]
    async fn server_strict_policy_respects_allow_cidrs_and_extra_deny_hosts() {
        let policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
        ]))
        .with_allow_cidrs(vec!["10.20.0.0/16".parse().unwrap()])
        .with_extra_deny_hosts(["blocked.example.com"]);
        let ctx = OutboundContext::default();

        let allowed_private = url::Url::parse("http://10.20.1.5:8080/hook").unwrap();
        assert!(policy.check_url(&allowed_private, &ctx).await.is_ok());

        let still_blocked_private = url::Url::parse("http://10.0.0.1/").unwrap();
        assert_eq!(
            policy
                .check_url(&still_blocked_private, &ctx)
                .await
                .unwrap_err()
                .error
                .code,
            "outbound.ssrf_blocked"
        );

        let denied_domain = url::Url::parse("https://sub.blocked.example.com/a").unwrap();
        assert_eq!(
            policy
                .check_url(&denied_domain, &ctx)
                .await
                .unwrap_err()
                .error
                .code,
            "outbound.ssrf_blocked"
        );
    }

    #[tokio::test]
    async fn desktop_local_policy_blocks_mock_passthrough_self_loop_and_allows_other_callers() {
        let policy = DesktopLocalPolicy::new()
            .with_deny_hosts(["evil.local"])
            .with_deny_cidrs(vec!["198.51.100.0/24".parse().unwrap()]);

        let local_urls = [
            "http://127.0.0.1:9001/a",
            "http://localhost:9001/a",
            "http://[::1]:9001/a",
            "http://[::ffff:127.0.0.1]:9001/a",
            "http://0.0.0.0:9001/a",
        ];
        for raw in local_urls {
            let url = url::Url::parse(raw).unwrap();
            let passthrough_ctx = OutboundContext {
                caller: Some(OutboundCaller::MockPassthrough),
                local_mock_port: Some(9001),
                hop_count: 1,
            };
            let err = policy
                .check_url(&url, &passthrough_ctx)
                .await
                .expect_err(&format!("MockPassthrough to {raw} must be blocked"));
            assert_eq!(err.reason, "self_loop");
            assert_eq!(err.error.code, "outbound.self_loop");

            for caller in [
                Some(OutboundCaller::RunnerStep),
                Some(OutboundCaller::LoadWorker),
                Some(OutboundCaller::TemplateHttpFn),
                None,
            ] {
                let ctx = OutboundContext {
                    caller,
                    local_mock_port: Some(9001),
                    hop_count: 0,
                };
                assert!(
                    policy.check_url(&url, &ctx).await.is_ok(),
                    "caller {caller:?} must be allowed to reach {raw}"
                );
            }
        }

        // Different port is allowed for MockPassthrough when hop_count < max_hops
        let other_port = url::Url::parse("http://127.0.0.1:9002/upstream").unwrap();
        let ok_passthrough = OutboundContext {
            caller: Some(OutboundCaller::MockPassthrough),
            local_mock_port: Some(9001),
            hop_count: 1,
        };
        assert!(policy.check_url(&other_port, &ok_passthrough).await.is_ok());

        // Exceeding max_hops triggers self_loop even on remote URL
        let hop_exceeded = OutboundContext {
            caller: Some(OutboundCaller::MockPassthrough),
            local_mock_port: Some(9001),
            hop_count: 5,
        };
        let remote = url::Url::parse("https://upstream.example.com/a").unwrap();
        let err = policy
            .check_url(&remote, &hop_exceeded)
            .await
            .expect_err("hop_count >= max_hops must be blocked");
        assert_eq!(err.reason, "self_loop");
        assert_eq!(err.error.code, "outbound.self_loop");

        // Explicit deny_hosts and deny_cidrs apply to all callers
        let runner_ctx = OutboundContext {
            caller: Some(OutboundCaller::RunnerStep),
            local_mock_port: Some(9001),
            hop_count: 0,
        };
        assert!(policy
            .check_url(&url::Url::parse("http://api.evil.local/").unwrap(), &runner_ctx)
            .await
            .is_err());
        assert!(policy
            .check_url(&url::Url::parse("http://198.51.100.42/").unwrap(), &runner_ctx)
            .await
            .is_err());

        // Default port 80 matches port_or_known_default()
        let default_port_ctx = OutboundContext {
            caller: Some(OutboundCaller::MockPassthrough),
            local_mock_port: Some(80),
            hop_count: 0,
        };
        assert_eq!(
            policy
                .check_url(&url::Url::parse("http://127.0.0.1/").unwrap(), &default_port_ctx)
                .await
                .unwrap_err()
                .error
                .code,
            "outbound.self_loop"
        );
    }

    #[tokio::test]
    async fn system_dns_resolver_resolves_numeric_loopback() {
        let resolver = SystemDnsResolver;
        let ips = resolver
            .resolve("127.0.0.1", 80)
            .await
            .expect("numeric loopback lookup should succeed");
        assert!(ips.contains(&"127.0.0.1".parse::<IpAddr>().unwrap()));
    }

    struct CountingPanickingDnsResolver;

    #[async_trait::async_trait]
    impl DnsResolver for CountingPanickingDnsResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            panic!("DnsResolver::resolve must not be called for empty normalized host `{host}`");
        }
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_empty_normalized_host_without_dns_lookup() {
        let policy = ServerStrictPolicy::with_resolver(Arc::new(CountingPanickingDnsResolver));
        let url = url::Url::parse("http://./").expect("url crate parses single dot domain");
        let err = policy
            .check_url(&url, &OutboundContext::default())
            .await
            .expect_err("http://./ must be blocked as missing host");
        assert_eq!(err.error.code, "outbound.ssrf_blocked");
        assert_eq!(err.reason, "ssrf_missing_host");
    }

    #[test]
    fn parse_outbound_rules_handles_ipv4_ipv6_cidr_domain_ports_and_rejects_wildcard() {
        let rules = parse_outbound_rules(
            "127.0.0.1:11434, 192.168.1.0/24, [::1]:8080, [fd00::/8]:9000, ollama.internal:11434",
        )
        .expect("valid rules");
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0].raw, "127.0.0.1:11434");
        assert_eq!(rules[1].raw, "192.168.1.0/24");
        assert_eq!(rules[2].raw, "[::1]:8080");
        assert_eq!(rules[3].raw, "[fd00::/8]:9000");
        assert_eq!(rules[4].raw, "ollama.internal:11434");

        let invalid = [
            "0.0.0.0/0",
            "::/0",
            "192.168.1.0/0:80",
            "http://127.0.0.1",
            "999.1.1.1",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            "127.0.0.1:080",
            "[::1",
            "-bad.local",
        ];
        for raw in invalid {
            let err = parse_outbound_entry(raw).expect_err(&format!("expected `{raw}` to fail"));
            assert_eq!(err.code, "outbound.invalid_rule");
        }
    }

    #[tokio::test]
    async fn server_strict_policy_enforces_port_aware_allowlist_denylist_and_precedence() {
        let ctx = OutboundContext::default();
        let allowlist =
            parse_outbound_rules("127.0.0.1:11434, ollama.internal:11434, [::1]:8080, 10.20.0.0/16")
                .unwrap();
        let denylist =
            parse_outbound_rules("10.20.99.99, 93.184.216.34:443, blocked.public.example")
                .unwrap();

        // 1. allow_private = false blocks private IP even when allowlist is populated
        let closed_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "127.0.0.1".parse().unwrap(),
        ]))
        .with_rules(ServerOutboundRules {
            allow_private: false,
            allowlist: allowlist.clone(),
            denylist: denylist.clone(),
        });
        assert!(closed_policy
            .check_url(&url::Url::parse("http://127.0.0.1:11434/api").unwrap(), &ctx)
            .await
            .is_err());

        // 2. allow_private = true + empty allowlist blocks all private IPs
        let empty_allow_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "127.0.0.1".parse().unwrap(),
        ]))
        .with_allow_private(true);
        assert!(empty_allow_policy
            .check_url(&url::Url::parse("http://127.0.0.1:11434/").unwrap(), &ctx)
            .await
            .is_err());

        // 3. allow_private = true + allowlist + denylist
        let open_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "10.20.1.5".parse().unwrap(),
        ]))
        .with_rules(ServerOutboundRules {
            allow_private: true,
            allowlist,
            denylist,
        });

        // Matching IP + port allowed; wrong port rejected
        assert!(open_policy
            .check_url(&url::Url::parse("http://127.0.0.1:11434/api/tags").unwrap(), &ctx)
            .await
            .is_ok());
        assert!(open_policy
            .check_url(&url::Url::parse("http://127.0.0.1:8080/api/tags").unwrap(), &ctx)
            .await
            .is_err());

        // Matching IPv6 + port allowed; wrong port rejected
        assert!(open_policy
            .check_url(&url::Url::parse("http://[::1]:8080/health").unwrap(), &ctx)
            .await
            .is_ok());
        assert!(open_policy
            .check_url(&url::Url::parse("http://[::1]:9090/health").unwrap(), &ctx)
            .await
            .is_err());

        // Domain + port allowed via domain allowlist; wrong port rejected when resolved IP is not otherwise allowlisted
        let domain_only_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "192.168.50.10".parse().unwrap(),
        ]))
        .with_rules(ServerOutboundRules {
            allow_private: true,
            allowlist: parse_outbound_rules("ollama.internal:11434").unwrap(),
            denylist: vec![],
        });
        assert!(domain_only_policy
            .check_url(&url::Url::parse("http://ollama.internal:11434/v1/chat").unwrap(), &ctx)
            .await
            .is_ok());
        assert!(domain_only_policy
            .check_url(&url::Url::parse("http://ollama.internal:9999/v1/chat").unwrap(), &ctx)
            .await
            .is_err());

        // Denylist overrides CIDR allowlist and default public allow
        assert_eq!(
            open_policy
                .check_url(&url::Url::parse("http://10.20.99.99:80/").unwrap(), &ctx)
                .await
                .unwrap_err()
                .reason,
            "ssrf_denied_ip"
        );
        assert!(open_policy
            .check_url(&url::Url::parse("https://93.184.216.34/").unwrap(), &ctx)
            .await
            .is_err());
        assert!(open_policy
            .check_url(&url::Url::parse("http://93.184.216.34/").unwrap(), &ctx)
            .await
            .is_ok());
        assert_eq!(
            open_policy
                .check_url(&url::Url::parse("https://sub.blocked.public.example/").unwrap(), &ctx)
                .await
                .unwrap_err()
                .reason,
            "ssrf_denied_host"
        );
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_mixed_dns_rebinding_when_not_allowlisted() {
        let ctx = OutboundContext::default();
        let policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
            "192.168.10.2".parse().unwrap(),
        ]))
        .with_rules(ServerOutboundRules {
            allow_private: true,
            allowlist: parse_outbound_rules("10.0.0.0/8").unwrap(),
            denylist: vec![],
        });

        let err = policy
            .check_url(&url::Url::parse("https://rebind.example.com/").unwrap(), &ctx)
            .await
            .expect_err("mixed DNS with unallowlisted private IP must fail closed");
        assert_eq!(err.reason, "ssrf_dns_rebinding");
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_mock_passthrough_hops_and_self_loop_and_resolves_once() {
        let policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "93.184.216.34".parse().unwrap(),
        ]));
        let public_url = url::Url::parse("https://api.example.com/v1/items").unwrap();

        let resolved = policy
            .resolve_and_check_url(
                &public_url,
                &OutboundContext {
                    caller: Some(OutboundCaller::MockPassthrough),
                    local_mock_port: Some(8000),
                    hop_count: 4,
                },
            )
            .await
            .expect("hop 4 below default max_hops=5 should pass")
            .expect("ServerStrictPolicy should return resolved socket addrs");
        assert_eq!(
            resolved,
            vec![SocketAddr::new("93.184.216.34".parse().unwrap(), 443)]
        );

        let err = policy
            .resolve_and_check_url(
                &public_url,
                &OutboundContext {
                    caller: Some(OutboundCaller::MockPassthrough),
                    local_mock_port: Some(8000),
                    hop_count: 5,
                },
            )
            .await
            .expect_err("hop >= max_hops must be blocked");
        assert_eq!(err.error.code, "outbound.self_loop");

        // Self-loop to local_mock_port on loopback must be blocked even when allow_private=true
        let local_allowed_policy = ServerStrictPolicy::with_resolver(MockDnsResolver::ok(vec![
            "127.0.0.1".parse().unwrap(),
        ]))
        .with_rules(ServerOutboundRules {
            allow_private: true,
            allowlist: parse_outbound_rules("127.0.0.1/8,self-mock.local:8000").unwrap(),
            denylist: vec![],
        });
        let loop_err = local_allowed_policy
            .resolve_and_check_url(
                &url::Url::parse("http://self-mock.local:8000/mock/demo").unwrap(),
                &OutboundContext {
                    caller: Some(OutboundCaller::MockPassthrough),
                    local_mock_port: Some(8000),
                    hop_count: 0,
                },
            )
            .await
            .expect_err("self-loop on resolved loopback IP + local_mock_port must be blocked");
        assert_eq!(loop_err.error.code, "outbound.self_loop");
    }
}
