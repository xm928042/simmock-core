//! Sandboxed template evaluation and JSON AST directives for SimMock.

pub mod ast;
pub mod budget;
pub mod catalog;
pub mod context;
pub mod engine;
pub mod error;
pub mod functions;
pub mod http;
pub mod outbound;
pub mod sandbox;

pub use ast::{evaluate_json_ast, evaluate_string_with_budget, evaluate_text_with_budget};
pub use budget::{
    RenderBudget, DEFAULT_MAX_DEPTH, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_REPEAT_ITEMS,
    DEFAULT_TIMEOUT_MS,
};
pub use catalog::{builtin_function_catalog, find_builtin_function_doc, BuiltinFunctionDoc};
pub use context::{
    build_template_context, extract_client_ip_from_headers, is_form_urlencoded_headers,
    parse_urlencoded_form, TemplateRequestContext,
};
pub use engine::TemplateEngine;
pub use error::{
    encode_jinja_error, extract_bilingual_error, BilingualError, BILINGUAL_ERR_PREFIX,
};
pub use functions::{register_builtin_functions, SnowflakeGenerator, TemplateRuntimeState};
pub use http::{
    GuardedHttpClient, HttpExecutionError, HttpRequestSpec, HttpResponsePayload, HttpTransport,
    DEFAULT_HTTP_TIMEOUT_MS,
};
pub use outbound::{
    is_restricted_ip, parse_outbound_entry, parse_outbound_rules, DesktopLocalPolicy, DnsResolver,
    IpCidr, OutboundBlockedError, OutboundCaller, OutboundContext, OutboundPolicy,
    OutboundRuleEntry, OutboundRuleTarget, ServerOutboundRules, ServerStrictPolicy,
    SystemDnsResolver, DEFAULT_MAX_HOPS,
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
