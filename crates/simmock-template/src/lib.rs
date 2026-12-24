//! Sandboxed template evaluation and JSON AST directives for SimMock.

pub mod ast;
pub mod body_parser;
pub mod budget;
pub mod catalog;
pub mod context;
pub mod engine;
pub mod error;
pub mod functions;
pub mod http;
pub mod locale;
pub mod outbound;
pub mod sandbox;
pub mod vars_expand;

pub use ast::{evaluate_json_ast, evaluate_string_with_budget, evaluate_text_with_budget};
pub use body_parser::{
    is_multipart_form_headers, normalize_media_type, parse_multipart_form,
    parse_multipart_form_bytes, parse_request_body, parse_xml_to_json, ParsedBodyFormat,
    ParsedRequestBody, MAX_MULTIPART_PARTS, MAX_MULTIPART_RAW_PREVIEW_BYTES,
    MAX_MULTIPART_TEXT_FIELD_BYTES, MAX_XML_DEPTH, MAX_XML_NODES,
};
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
pub use locale::{
    detect_system_timezone_name, extract_timezone_header, mock_error_json, mock_error_json_raw,
    parse_timezone_locale, resolve_error_locale_from_headers, resolve_error_locale_with_fallback,
    resolve_system_error_locale, select_bilingual_message, ErrorLocale, SIMMOCK_ERROR_CODE_HEADER,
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
pub use vars_expand::{
    contains_unescaped_placeholder, expand_context_vars, VarExpandOptions,
    DEFAULT_MAX_VAR_EXPAND_DEPTH,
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
