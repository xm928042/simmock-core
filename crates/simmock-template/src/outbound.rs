//! Host-injectable outbound network policy trait, concrete server/desktop guards,
//! DNS resolver abstraction, and CIDR utilities.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

/// Strict SSRF and DNS-rebinding protection policy for `simmock-server`.
#[derive(Clone)]
pub struct ServerStrictPolicy {
    dns_resolver: Arc<dyn DnsResolver>,
    allow_cidrs: Vec<IpCidr>,
    extra_deny_hosts: Vec<String>,
}

impl fmt::Debug for ServerStrictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerStrictPolicy")
            .field("allow_cidrs", &self.allow_cidrs)
            .field("extra_deny_hosts", &self.extra_deny_hosts)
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
            allow_cidrs: Vec::new(),
            extra_deny_hosts: Vec::new(),
        }
    }

    /// Configures explicit CIDR ranges allowed to bypass default private-IP blocks.
    #[must_use]
    pub fn with_allow_cidrs(mut self, allow_cidrs: Vec<IpCidr>) -> Self {
        self.allow_cidrs = allow_cidrs;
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

    fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return true;
        }
        !is_restricted_ip(ip)
    }
}

#[async_trait::async_trait]
impl OutboundPolicy for ServerStrictPolicy {
    async fn check_url(
        &self,
        url: &url::Url,
        _ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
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

        match host {
            Host::Ipv4(v4) => {
                let ip = IpAddr::V4(v4);
                if !self.is_ip_allowed(ip) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_restricted_ip",
                        format!("禁止服务端访问受限 IP 地址 `{ip}`"),
                        format!("Server outbound policy blocks restricted IP address `{ip}`"),
                    ));
                }
                Ok(())
            }
            Host::Ipv6(v6) => {
                let ip = IpAddr::V6(v6);
                if !self.is_ip_allowed(ip) {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_restricted_ip",
                        format!("禁止服务端访问受限 IPv6 地址 `{ip}`"),
                        format!("Server outbound policy blocks restricted IPv6 address `{ip}`"),
                    ));
                }
                Ok(())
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
                if BUILTIN_DENIED_HOSTS
                    .iter()
                    .copied()
                    .chain(self.extra_deny_hosts.iter().map(String::as_str))
                    .any(|denied| host_matches_denied(&normalized, denied))
                {
                    return Err(ssrf_blocked(
                        url,
                        "ssrf_denied_host",
                        format!("禁止服务端访问受保护主机 `{normalized}`"),
                        format!("Server outbound policy blocks protected host `{normalized}`"),
                    ));
                }

                let port = url.port_or_known_default().unwrap_or(80);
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

                for ip in resolved {
                    if !self.is_ip_allowed(ip) {
                        return Err(ssrf_blocked(
                            url,
                            "ssrf_dns_rebinding",
                            format!("主机 `{normalized}` 解析到受限 IP `{ip}`，已拦截潜在 DNS Rebinding"),
                            format!("Host `{normalized}` resolved to restricted IP `{ip}` (DNS rebinding guard)"),
                        ));
                    }
                }
                Ok(())
            }
        }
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
}
