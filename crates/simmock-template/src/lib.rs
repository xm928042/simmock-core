//! Sandboxed template evaluation and JSON AST directives for SimMock.

pub mod budget;
pub mod catalog;
pub mod error;
pub mod functions;
pub mod http;
pub mod outbound;
pub mod sandbox;

pub use budget::{
    RenderBudget, DEFAULT_MAX_DEPTH, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_REPEAT_ITEMS,
    DEFAULT_TIMEOUT_MS,
};
pub use catalog::{builtin_function_catalog, find_builtin_function_doc, BuiltinFunctionDoc};
pub use error::{
    encode_jinja_error, extract_bilingual_error, BilingualError, BILINGUAL_ERR_PREFIX,
};
pub use functions::{register_builtin_functions, SnowflakeGenerator, TemplateRuntimeState};
pub use http::{
    GuardedHttpClient, HttpExecutionError, HttpRequestSpec, HttpResponsePayload, HttpTransport,
    DEFAULT_HTTP_TIMEOUT_MS,
};
pub use outbound::{
    is_restricted_ip, DesktopLocalPolicy, DnsResolver, IpCidr, OutboundBlockedError,
    OutboundCaller, OutboundContext, OutboundPolicy, ServerStrictPolicy, SystemDnsResolver,
    DEFAULT_MAX_HOPS,
};
pub use sandbox::{
    jinja_to_json, json_to_jinja, DeferredFakerErrorObject, FakerCallFactory, FakerObject,
    ReadOnlyMap, ReadOnlySeq, SandboxEvaluator,
};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-template"
}

/// Verifies upstream dependency linkage to `simmock-faker`.
#[must_use]
pub const fn upstream_faker_name() -> &'static str {
    simmock_faker::crate_name()
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_faker_name};

    #[test]
    fn links_upstream_faker() {
        assert_eq!(crate_name(), "simmock-template");
        assert_eq!(upstream_faker_name(), "simmock-faker");
    }
}
