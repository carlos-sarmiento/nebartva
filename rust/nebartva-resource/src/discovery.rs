//! Grant-free MCP discovery classification and JSON-RPC call parsing.

use http::Method;
use serde_json::{Map, Value};

use crate::strict_json;

/// The JSON-RPC methods that are grant-free discovery in every service.
pub const BASE_DISCOVERY_METHODS: [&str; 6] = [
    "initialize",
    "server/discover",
    "tools/list",
    "skills/list",
    "ping",
    "notifications/initialized",
];

/// Which requests count as discovery.
///
/// `extra_methods` adds per-service listing methods such as `prompts/list`,
/// `resources/list`, or `skills/get`. `paths` replaces the default MCP paths.
/// `get_is_discovery` treats a `GET` with an empty body on an MCP path (the
/// streamable-HTTP event stream) as discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryOptions {
    /// The MCP paths (decoded, exact match). Default `/mcp` and `/mcp/`.
    pub paths: Vec<String>,
    /// Additional grant-free JSON-RPC methods.
    pub extra_methods: Vec<String>,
    /// Whether an empty-body `GET` on an MCP path is discovery.
    pub get_is_discovery: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            paths: vec!["/mcp".into(), "/mcp/".into()],
            extra_methods: Vec::new(),
            get_is_discovery: false,
        }
    }
}

impl DiscoveryOptions {
    /// Replaces the MCP paths.
    #[must_use]
    pub fn paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Adds grant-free JSON-RPC methods.
    #[must_use]
    pub fn extra_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_methods
            .extend(methods.into_iter().map(Into::into));
        self
    }

    /// Treats an empty-body `GET` on an MCP path as discovery.
    #[must_use]
    pub fn get_is_discovery(mut self, enabled: bool) -> Self {
        self.get_is_discovery = enabled;
        self
    }
}

/// One JSON-RPC 2.0 request or notification, decoded strictly: a single
/// object (no batch), no duplicate member at any depth, only `jsonrpc`, `id`,
/// `method`, and `params`, `jsonrpc` exactly `"2.0"`, a string `method`, and
/// `params` an object when present.
#[derive(Clone, Debug, PartialEq)]
pub struct JsonRpcCall {
    /// The request ID; `None` for a notification.
    pub id: Option<Value>,
    /// The method name.
    pub method: String,
    /// The parameters object.
    pub params: Option<Map<String, Value>>,
}

impl JsonRpcCall {
    /// Parses `body` as one strict JSON-RPC call.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let Value::Object(mut object) = strict_json::from_slice(body)? else {
            return None;
        };
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params"))
            || object.get("jsonrpc") != Some(&Value::String("2.0".into()))
        {
            return None;
        }
        let Some(Value::String(method)) = object.remove("method") else {
            return None;
        };
        let params = match object.remove("params") {
            None => None,
            Some(Value::Object(params)) => Some(params),
            Some(_) => return None,
        };
        Some(Self {
            id: object.remove("id"),
            method,
            params,
        })
    }

    /// For `tools/call`, the tool name.
    pub fn tool_name(&self) -> Option<&str> {
        (self.method == "tools/call")
            .then(|| self.params.as_ref()?.get("name")?.as_str())
            .flatten()
    }

    /// For `tools/call`, the tool arguments object.
    pub fn tool_arguments(&self) -> Option<&Map<String, Value>> {
        (self.method == "tools/call")
            .then(|| self.params.as_ref()?.get("arguments")?.as_object())
            .flatten()
    }

    fn is_skill_resource_read(&self) -> bool {
        self.method == "resources/read"
            && self
                .params
                .as_ref()
                .and_then(|params| params.get("uri"))
                .and_then(Value::as_str)
                .is_some_and(|uri| uri.starts_with("skill://"))
    }

    /// Whether this call is a discovery method under `options`.
    pub fn is_discovery_method(&self, options: &DiscoveryOptions) -> bool {
        BASE_DISCOVERY_METHODS.contains(&self.method.as_str())
            || self.is_skill_resource_read()
            || options.extra_methods.contains(&self.method)
    }
}

/// Whether a request is grant-free MCP discovery: a `POST` to an MCP path
/// whose body is one strict JSON-RPC call to a discovery method (see
/// [`JsonRpcCall`]), or with `get_is_discovery`, an empty-body `GET` to an
/// MCP path. Discovery never covers data, effects, or batches.
pub fn is_discovery(method: &Method, path: &str, body: &[u8], options: &DiscoveryOptions) -> bool {
    if !options.paths.iter().any(|candidate| candidate == path) {
        return false;
    }
    if *method == Method::GET {
        return options.get_is_discovery && body.is_empty();
    }
    *method == Method::POST
        && JsonRpcCall::parse(body).is_some_and(|call| call.is_discovery_method(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_stream_is_discovery_only_when_enabled_and_empty() {
        let options = DiscoveryOptions::default();
        assert!(!is_discovery(&Method::GET, "/mcp", b"", &options));
        let options = options.get_is_discovery(true);
        assert!(is_discovery(&Method::GET, "/mcp", b"", &options));
        assert!(!is_discovery(&Method::GET, "/mcp", b"x", &options));
        assert!(!is_discovery(&Method::GET, "/other", b"", &options));
    }

    #[test]
    fn tool_call_helpers() {
        let call = JsonRpcCall::parse(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","arguments":{"vault":"ops"}}}"#,
        )
        .unwrap();
        assert_eq!(call.tool_name(), Some("get"));
        assert_eq!(call.tool_arguments().unwrap()["vault"], "ops");
    }
}
