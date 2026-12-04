//! Policy-guarded GraphQL client supporting Query, Mutation, and Schema Introspection.

use std::collections::BTreeMap;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::{BilingualError, OutboundCaller, OutboundPolicy};

use crate::error;
use crate::http_client::{HttpTimingBreakdown, RunnerHttpClient, RunnerHttpRequest};

const GRAPHQL_INTROSPECTION_QUERY: &str = "\
query IntrospectionQuery { \
  __schema { \
    queryType { name } \
    mutationType { name } \
    subscriptionType { name } \
    types { \
      kind \
      name \
      fields(includeDeprecated: true) { \
        name \
      } \
    } \
  } \
}";

/// GraphQL request payload executed by [`GraphQlClient`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GraphQlClientRequest {
    /// Target GraphQL endpoint URL (`http://` or `https://`).
    pub url: String,
    /// GraphQL query, mutation, or subscription document.
    pub query: String,
    /// Optional operation name within `query`.
    pub operation_name: Option<String>,
    /// Optional JSON variables object.
    pub variables: Option<serde_json::Value>,
    /// Optional custom HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Optional request timeout override in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// Structured GraphQL response returned by [`GraphQlClient::execute`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GraphQlClientResponse {
    /// HTTP status code returned by the GraphQL endpoint.
    pub status: u16,
    /// Lowercased HTTP response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Parsed `data` field, if present and non-null.
    #[serde(default)]
    pub data: Option<serde_json::Value>,
    /// Parsed `errors` array entries, if any.
    #[serde(default)]
    pub errors: Vec<serde_json::Value>,
    /// Parsed `extensions` object, if present and non-null.
    #[serde(default)]
    pub extensions: Option<serde_json::Value>,
    /// Raw UTF-8 lossy response body text.
    pub raw_body: String,
    /// Network phase timing breakdown.
    #[serde(default)]
    pub timings: HttpTimingBreakdown,
}

/// Summary of a single user-defined GraphQL schema type extracted from introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphQlTypeSummary {
    /// GraphQL type name (excluding `__*` introspection built-ins).
    pub name: String,
    /// GraphQL type kind (e.g. `"OBJECT"`, `"INPUT_OBJECT"`, `"ENUM"`).
    pub kind: String,
    /// Field names declared on this type, if applicable.
    #[serde(default)]
    pub fields: Vec<String>,
}

/// Structured summary returned by [`GraphQlClient::introspect`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GraphQlSchemaSummary {
    /// Name of the root Query type, if present.
    pub query_type: Option<String>,
    /// Name of the root Mutation type, if present.
    pub mutation_type: Option<String>,
    /// Name of the root Subscription type, if present.
    pub subscription_type: Option<String>,
    /// Non-internal schema types (`!name.starts_with("__")`).
    pub types: Vec<GraphQlTypeSummary>,
}

/// Policy-guarded GraphQL client backed by [`RunnerHttpClient`].
#[derive(Debug, Clone)]
pub struct GraphQlClient {
    http_client: RunnerHttpClient,
}

impl GraphQlClient {
    /// Creates a new [`GraphQlClient`] bound to `policy` and `caller`.
    #[must_use]
    pub fn new(policy: Arc<dyn OutboundPolicy>, caller: OutboundCaller) -> Self {
        Self {
            http_client: RunnerHttpClient::new(policy, caller),
        }
    }

    /// Configures the local mock listening port forwarded to [`simmock_template::OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.http_client = self.http_client.with_local_mock_port(port);
        self
    }

    /// Wraps an existing [`RunnerHttpClient`].
    #[must_use]
    pub const fn from_http_client(http_client: RunnerHttpClient) -> Self {
        Self { http_client }
    }

    /// Returns a reference to the underlying [`RunnerHttpClient`].
    #[must_use]
    pub const fn http_client(&self) -> &RunnerHttpClient {
        &self.http_client
    }

    /// Executes a GraphQL query or mutation against the target endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if blocked by [`OutboundPolicy`], network/HTTP fails,
    /// or the response body is not a valid JSON object.
    pub async fn execute(
        &self,
        req: GraphQlClientRequest,
    ) -> Result<GraphQlClientResponse, BilingualError> {
        let mut payload = serde_json::Map::new();
        payload.insert("query".to_owned(), serde_json::Value::String(req.query));
        if let Some(op_name) = req.operation_name {
            if !op_name.is_empty() {
                payload.insert(
                    "operationName".to_owned(),
                    serde_json::Value::String(op_name),
                );
            }
        }
        if let Some(vars) = req.variables {
            payload.insert("variables".to_owned(), vars);
        }

        let body_bytes = serde_json::to_vec(&serde_json::Value::Object(payload)).map_err(|e| {
            error::protocol_error(
                format!("序列化 GraphQL 请求体失败: {e}"),
                format!("failed to serialize GraphQL request payload: {e}"),
            )
        })?;

        let mut http_req = RunnerHttpRequest::new("POST", req.url);
        http_req.headers = req.headers;
        if !http_req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            http_req
                .headers
                .insert("Content-Type".to_owned(), "application/json".to_owned());
        }
        if !http_req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("accept"))
        {
            http_req
                .headers
                .insert("Accept".to_owned(), "application/json".to_owned());
        }
        http_req.body = Some(body_bytes);
        http_req.timeout_ms = req.timeout_ms;

        let resp = self.http_client.execute(http_req).await?;
        let raw_body = resp.body_text();

        let parsed: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| {
            error::protocol_error(
                format!("GraphQL 响应不是有效的 JSON（HTTP {}）: {e}", resp.status),
                format!(
                    "GraphQL response is not valid JSON (HTTP {}): {e}",
                    resp.status
                ),
            )
        })?;

        let obj = parsed.as_object().ok_or_else(|| {
            error::protocol_error(
                format!("GraphQL 响应必须是 JSON 对象（HTTP {}）", resp.status),
                format!(
                    "GraphQL response must be a JSON object (HTTP {})",
                    resp.status
                ),
            )
        })?;

        let data = obj.get("data").filter(|v| !v.is_null()).cloned();
        let errors = match obj.get("errors") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(arr)) => arr.clone(),
            Some(_) => {
                return Err(error::protocol_error(
                    "GraphQL 响应的 `errors` 字段必须是数组",
                    "GraphQL response `errors` field must be an array",
                ));
            }
        };
        let extensions = obj.get("extensions").filter(|v| !v.is_null()).cloned();

        Ok(GraphQlClientResponse {
            status: resp.status,
            headers: resp.headers,
            data,
            errors,
            extensions,
            raw_body,
            timings: resp.timings,
        })
    }

    /// Executes the standard GraphQL `__schema` introspection query and extracts user types.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the HTTP request fails, returns non-2xx/GraphQL errors,
    /// or omits the `__schema` payload.
    pub async fn introspect(
        &self,
        url: &str,
        headers: BTreeMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<GraphQlSchemaSummary, BilingualError> {
        let resp = self
            .execute(GraphQlClientRequest {
                url: url.to_owned(),
                query: GRAPHQL_INTROSPECTION_QUERY.to_owned(),
                operation_name: Some("IntrospectionQuery".to_owned()),
                variables: None,
                headers,
                timeout_ms,
            })
            .await?;

        if !(200..300).contains(&resp.status) {
            return Err(error::protocol_error(
                format!("GraphQL Introspection 返回非 2xx 状态码: {}", resp.status),
                format!(
                    "GraphQL introspection returned non-2xx status: {}",
                    resp.status
                ),
            ));
        }
        if !resp.errors.is_empty() && resp.data.is_none() {
            return Err(error::protocol_error(
                "GraphQL Introspection 查询返回错误且缺少 data",
                "GraphQL introspection query returned errors without data",
            ));
        }

        let schema_obj = resp
            .data
            .as_ref()
            .and_then(|d| d.get("__schema"))
            .and_then(|s| s.as_object())
            .ok_or_else(|| {
                error::protocol_error(
                    "GraphQL Introspection 响应缺少 `__schema` 对象",
                    "GraphQL introspection response is missing `__schema` object",
                )
            })?;

        let query_type = schema_obj
            .get("queryType")
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let mutation_type = schema_obj
            .get("mutationType")
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let subscription_type = schema_obj
            .get("subscriptionType")
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        let raw_types = schema_obj
            .get("types")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                error::protocol_error(
                    "GraphQL Introspection `__schema.types` 字段缺失或非数组",
                    "GraphQL introspection `__schema.types` field is missing or not an array",
                )
            })?;

        let mut types = Vec::new();
        for ty in raw_types {
            let Some(name) = ty.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if name.starts_with("__") {
                continue;
            }
            let kind = ty
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let fields = ty
                .get("fields")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            types.push(GraphQlTypeSummary {
                name: name.to_owned(),
                kind,
                fields,
            });
        }

        Ok(GraphQlSchemaSummary {
            query_type,
            mutation_type,
            subscription_type,
            types,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use simmock_template::{DesktopLocalPolicy, DnsResolver, ServerStrictPolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    struct StaticDnsResolver;

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec!["93.184.216.34".parse().expect("valid ip")])
        }
    }

    async fn read_full_http_request(socket: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;

        while let Ok(n) = socket.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers_str = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    for line in headers_str.lines() {
                        if let Some(v) = line.strip_prefix("content-length:") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_graphql_server<F, Fut>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
    where
        F: Fn(String, serde_json::Value) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (u16, String)> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let raw_req = read_full_http_request(&mut socket).await;
                    let (head, body_str) = raw_req.split_once("\r\n\r\n").unwrap_or((&raw_req, ""));
                    let body_json = serde_json::from_str(body_str).unwrap_or(serde_json::Value::Null);
                    let (status, resp_body) = handler(head.to_owned(), body_json).await;
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (addr, accepts)
    }

    #[tokio::test]
    async fn executes_query_and_mutation_with_variables_errors_and_extensions() {
        let (addr, accepts) = spawn_graphql_server(|head, body| async move {
            assert!(head.starts_with("POST /graphql "));
            assert!(head.to_ascii_lowercase().contains("content-type: application/json"));
            assert!(head.to_ascii_lowercase().contains("accept: application/json"));

            if body.get("operationName").and_then(|v| v.as_str()) == Some("GetOrder") {
                assert_eq!(body["variables"]["id"], json!("ord-42"));
                (
                    200,
                    json!({
                        "data": { "order": { "id": "ord-42", "status": "PAID" } },
                        "extensions": { "traceId": "tr-1" }
                    })
                    .to_string(),
                )
            } else {
                (
                    200,
                    json!({
                        "data": null,
                        "errors": [{ "message": "Order locked", "path": ["cancelOrder"] }],
                        "extensions": { "code": "LOCKED" }
                    })
                    .to_string(),
                )
            }
        })
        .await;

        let client = GraphQlClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let query_resp = client
            .execute(GraphQlClientRequest {
                url: format!("http://{addr}/graphql"),
                query: "query GetOrder($id: ID!) { order(id: $id) { id status } }".to_owned(),
                operation_name: Some("GetOrder".to_owned()),
                variables: Some(json!({ "id": "ord-42" })),
                headers: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .await
            .expect("query succeeds");

        assert_eq!(query_resp.status, 200);
        assert_eq!(
            query_resp.data,
            Some(json!({ "order": { "id": "ord-42", "status": "PAID" } }))
        );
        assert!(query_resp.errors.is_empty());
        assert_eq!(query_resp.extensions, Some(json!({ "traceId": "tr-1" })));
        assert!(query_resp.timings.total_ms >= 0.0);

        let mut_resp = client
            .execute(GraphQlClientRequest {
                url: format!("http://{addr}/graphql"),
                query: "mutation CancelOrder($id: ID!) { cancelOrder(id: $id) }".to_owned(),
                operation_name: Some("CancelOrder".to_owned()),
                variables: Some(json!({ "id": "ord-42" })),
                ..GraphQlClientRequest::default()
            })
            .await
            .expect("mutation response with GraphQL errors still returns structured payload");

        assert_eq!(mut_resp.status, 200);
        assert_eq!(mut_resp.data, None);
        assert_eq!(mut_resp.errors.len(), 1);
        assert_eq!(mut_resp.errors[0]["message"], json!("Order locked"));
        assert_eq!(mut_resp.extensions, Some(json!({ "code": "LOCKED" })));
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn introspect_extracts_schema_summary_and_filters_dunder_types() {
        let (addr, _) = spawn_graphql_server(|_, body| async move {
            let query = body["query"].as_str().unwrap_or("");
            assert!(query.contains("__schema"));
            (
                200,
                json!({
                    "data": {
                        "__schema": {
                            "queryType": { "name": "Query" },
                            "mutationType": { "name": "Mutation" },
                            "subscriptionType": { "name": "Subscription" },
                            "types": [
                                { "kind": "OBJECT", "name": "__Schema", "fields": [{ "name": "types" }] },
                                { "kind": "OBJECT", "name": "__Type", "fields": [{ "name": "name" }] },
                                { "kind": "OBJECT", "name": "Query", "fields": [{ "name": "order" }, { "name": "orders" }] },
                                { "kind": "OBJECT", "name": "Mutation", "fields": [{ "name": "createOrder" }] },
                                { "kind": "OBJECT", "name": "Order", "fields": [{ "name": "id" }, { "name": "total" }] },
                                { "kind": "ENUM", "name": "OrderStatus", "fields": null }
                            ]
                        }
                    }
                })
                .to_string(),
            )
        })
        .await;

        let client = GraphQlClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let summary = client
            .introspect(&format!("http://{addr}/graphql"), BTreeMap::new(), Some(2_000))
            .await
            .expect("introspection succeeds");

        assert_eq!(summary.query_type.as_deref(), Some("Query"));
        assert_eq!(summary.mutation_type.as_deref(), Some("Mutation"));
        assert_eq!(summary.subscription_type.as_deref(), Some("Subscription"));
        assert_eq!(
            summary.types,
            vec![
                GraphQlTypeSummary {
                    name: "Query".to_owned(),
                    kind: "OBJECT".to_owned(),
                    fields: vec!["order".to_owned(), "orders".to_owned()],
                },
                GraphQlTypeSummary {
                    name: "Mutation".to_owned(),
                    kind: "OBJECT".to_owned(),
                    fields: vec!["createOrder".to_owned()],
                },
                GraphQlTypeSummary {
                    name: "Order".to_owned(),
                    kind: "OBJECT".to_owned(),
                    fields: vec!["id".to_owned(), "total".to_owned()],
                },
                GraphQlTypeSummary {
                    name: "OrderStatus".to_owned(),
                    kind: "ENUM".to_owned(),
                    fields: Vec::new(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_graphql_loopback_before_connecting() {
        let (addr, accepts) = spawn_graphql_server(|_, _| async {
            (200, r#"{"data":{"ok":true}}"#.to_owned())
        })
        .await;

        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(StaticDnsResolver)));
        let client = GraphQlClient::new(policy, OutboundCaller::RunnerStep);

        let err = client
            .execute(GraphQlClientRequest {
                url: format!("http://{addr}/graphql"),
                query: "{ ok }".to_owned(),
                ..GraphQlClientRequest::default()
            })
            .await
            .expect_err("server policy must block loopback");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_invalid_non_json_graphql_response() {
        let (addr, _) = spawn_graphql_server(|_, _| async {
            (200, "<html>502 Bad Gateway</html>".to_owned())
        })
        .await;

        let client = GraphQlClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let err = client
            .execute(GraphQlClientRequest {
                url: format!("http://{addr}/graphql"),
                query: "{ ok }".to_owned(),
                ..GraphQlClientRequest::default()
            })
            .await
            .expect_err("non-JSON body must fail with protocol_error");
        assert_eq!(err.code, "runner.protocol_error");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }

    #[tokio::test]
    async fn rejects_non_object_json_array_graphql_response() {
        let (addr, _) = spawn_graphql_server(|_, _| async { (200, "[]".to_owned()) }).await;

        let client = GraphQlClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let err = client
            .execute(GraphQlClientRequest {
                url: format!("http://{addr}/graphql"),
                query: "{ ok }".to_owned(),
                ..GraphQlClientRequest::default()
            })
            .await
            .expect_err("JSON array must fail with protocol_error");
        assert_eq!(err.code, "runner.protocol_error");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }
}
