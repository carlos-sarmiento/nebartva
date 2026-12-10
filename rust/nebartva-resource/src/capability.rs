//! The capability a request is authorized against, and the route's decision
//! policy.

use serde_json::{Map, Value, json};

/// The exact grant a request needs: a type, a JSON payload, and the optional
/// subset matching the authority supports. The ask is always made at session
/// scope; agent grants still cover it through the session fallback.
///
/// Payloads are arbitrary JSON, so per-target capabilities such as a
/// per-vault payload (`{"vault": "ops"}`) or a tool-argument-derived
/// payload need no special support:
///
/// ```
/// use nebartva_resource::Capability;
/// use serde_json::json;
///
/// let read = Capability::new("passvault.read", json!({"vault": "ops", "fields": ["user"]}))
///     .with_field_subset();
/// assert!(read.allow_field_subset());
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct Capability {
    capability_type: String,
    payload: Value,
    allow_target_subset: bool,
    allow_field_subset: bool,
}

impl Capability {
    /// A capability of `capability_type` with `payload`.
    pub fn new(capability_type: impl Into<String>, payload: Value) -> Self {
        Self {
            capability_type: capability_type.into(),
            payload,
            allow_target_subset: false,
            allow_field_subset: false,
        }
    }

    /// The default capability, `<service_id>.access` with
    /// `{"resource": <service_id>}`.
    pub fn access(service_id: &str) -> Self {
        Self::new(
            format!("{service_id}.access"),
            json!({ "resource": service_id }),
        )
    }

    /// Lets a grant whose payload lists several targets cover a payload that
    /// names some of them (`allow_target_subset`). The payload must be an object.
    #[must_use]
    pub fn with_target_subset(mut self) -> Self {
        self.allow_target_subset = true;
        self
    }

    /// Lets a grant listing several fields cover a payload naming some of
    /// them (`allow_field_subset`).
    #[must_use]
    pub fn with_field_subset(mut self) -> Self {
        self.allow_field_subset = true;
        self
    }

    /// The capability type.
    pub fn capability_type(&self) -> &str {
        &self.capability_type
    }

    /// The capability payload.
    pub fn payload(&self) -> &Value {
        &self.payload
    }

    /// Whether `allow_target_subset` is requested.
    pub fn allow_target_subset(&self) -> bool {
        self.allow_target_subset
    }

    /// Whether `allow_field_subset` is requested.
    pub fn allow_field_subset(&self) -> bool {
        self.allow_field_subset
    }

    /// The `capability` member of an authorization request.
    pub(crate) fn wire(&self) -> Value {
        let mut value = Map::new();
        value.insert("type".into(), json!(self.capability_type));
        value.insert("payload".into(), self.payload.clone());
        value.insert("scope".into(), json!("session"));
        if self.allow_target_subset {
            value.insert("allow_target_subset".into(), json!(true));
        }
        if self.allow_field_subset {
            value.insert("allow_field_subset".into(), json!(true));
        }
        Value::Object(value)
    }
}

/// Local refinements applied after the authority allows. A refused allow is
/// a 403 `grant_required` carrying a [`PolicyRefusal`](crate::PolicyRefusal).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DecisionPolicy {
    /// Refuse an allow that came from an agent-scope grant.
    pub require_session_scope: bool,
    /// Refuse a standing allow, or one whose grant expires more than this
    /// many seconds from now.
    pub max_remaining_ttl_seconds: Option<i64>,
    /// Refuse a standing allow (`expires_at: null`).
    pub refuse_standing: bool,
}

impl DecisionPolicy {
    /// No refinement: every valid allow passes.
    pub const fn none() -> Self {
        Self {
            require_session_scope: false,
            max_remaining_ttl_seconds: None,
            refuse_standing: false,
        }
    }

    /// Sets `require_session_scope`.
    #[must_use]
    pub const fn require_session_scope(mut self) -> Self {
        self.require_session_scope = true;
        self
    }

    /// Sets `max_remaining_ttl_seconds`.
    #[must_use]
    pub const fn max_remaining_ttl_seconds(mut self, seconds: i64) -> Self {
        self.max_remaining_ttl_seconds = Some(seconds);
        self
    }

    /// Sets `refuse_standing`.
    #[must_use]
    pub const fn refuse_standing(mut self) -> Self {
        self.refuse_standing = true;
        self
    }
}
