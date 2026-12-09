pub mod http;
pub mod stdio;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::Value;

use crate::audit::{AuditEvent, AuditSink};
use crate::breaker::Breaker;
use crate::mcp::{JsonRpcMessage, JsonRpcResponse};
use crate::policy::{GUARDED_METHODS, Policy, Secrets, Verdict, has_duplicate_keys};

#[derive(Debug, Clone, PartialEq)]
pub enum GuardAction {
    Forward(JsonRpcMessage),
    Block(JsonRpcResponse),
    Drop,
}

#[derive(Debug, Default)]
pub struct GuardPipeline {
    /// `Err` = policy file was configured but unusable: guarded methods fail closed.
    policy: Option<Arc<Result<Policy, String>>>,
    breaker: Option<Mutex<Breaker>>,
    audit: Option<AuditSink>,
    allow_env: Vec<String>,
}

impl GuardPipeline {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pass-through: no policy, no breaker. Only for `--no-policy` and tests.
    pub fn passthrough() -> Self {
        Self::default()
    }

    /// Built-in hardened policy and default breaker.
    pub fn hardened() -> Self {
        Self::new().with_policy(Policy::default_hardened())
    }

    pub fn with_policy(mut self, p: Policy) -> Self {
        self.breaker = Some(Mutex::new(Breaker::new(p.breaker.clone())));
        self.policy = Some(Arc::new(Ok(p)));
        self
    }

    pub fn with_policy_file(mut self, path: &Path) -> Self {
        match Policy::load(path) {
            Ok(p) => return self.with_policy(p),
            Err(err) => {
                tracing::error!(%err, "policy unusable; guarded methods will be blocked");
                self.breaker = None;
                self.policy = Some(Arc::new(Err(err)));
            }
        }
        self
    }

    /// Same policy and audit sink, fresh breaker state (one per HTTP session).
    pub fn fork_session(&self) -> Self {
        let breaker = match self.policy.as_deref() {
            Some(Ok(p)) => Some(Mutex::new(Breaker::new(p.breaker.clone()))),
            _ => None,
        };
        Self {
            policy: self.policy.clone(),
            breaker,
            audit: self.audit.clone(),
            allow_env: self.allow_env.clone(),
        }
    }

    pub fn with_audit(mut self, sink: AuditSink) -> Self {
        self.audit = Some(sink);
        self
    }

    pub fn with_allow_env(mut self, keys: Vec<String>) -> Self {
        self.allow_env = keys;
        self
    }

    pub fn allow_env(&self) -> &[String] {
        &self.allow_env
    }

    pub fn secrets(&self) -> Arc<Secrets> {
        match self.policy.as_deref() {
            Some(Ok(p)) => p.secrets(),
            _ => Arc::new(Secrets::defaults()),
        }
    }

    /// Raw-frame check run before routing: duplicate JSON keys are ambiguous, so reject.
    pub fn inspect_raw_client_frame(&self, raw: &str) -> Option<JsonRpcResponse> {
        self.policy.as_ref()?;
        if !has_duplicate_keys(raw) {
            return None;
        }
        let id = serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v.get("id").cloned())
            .filter(|v| v.is_string() || v.is_number())
            .unwrap_or(Value::Null);
        self.record("(frame)", None, "block", Some("ambiguous_json"), Some(crate::mcp::ERR_POLICY_DENIED), Some("duplicate JSON key".into()), None);
        Some(JsonRpcResponse::policy_denied(
            id,
            "Policy denied: ambiguous_json",
            Some(serde_json::json!({"rule": "ambiguous_json"})),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        method: &str,
        tool: Option<&str>,
        decision: &'static str,
        rule: Option<&str>,
        code: Option<i64>,
        reason: Option<String>,
        params: Option<&Value>,
    ) {
        if let Some(a) = &self.audit {
            a.record(AuditEvent {
                method: method.into(),
                tool: tool.map(Into::into),
                decision,
                rule: rule.map(Into::into),
                code,
                reason,
                params: params.cloned(),
            });
        }
    }

    pub fn inspect_client_to_server(&self, msg: JsonRpcMessage) -> GuardAction {
        let JsonRpcMessage::Request(req) = &msg else {
            return GuardAction::Forward(msg);
        };
        let method = req.method.as_str();
        let params = req.params.as_ref();
        let guarded = GUARDED_METHODS.contains(&method);
        let tool = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .filter(|_| method == "tools/call");

        if guarded && let Some(policy) = self.policy.as_deref() {
            let verdict = match policy {
                Ok(p) => p.evaluate(method, params),
                Err(e) => Verdict::Deny {
                    rule: "policy_invalid",
                    reason: format!("policy unavailable: {e}"),
                },
            };
            if let Verdict::Deny { rule, reason } = verdict {
                self.record(method, tool, "block", Some(rule), Some(crate::mcp::ERR_POLICY_DENIED), Some(reason), params);
                return GuardAction::Block(JsonRpcResponse::policy_denied(
                    req.id.clone(),
                    format!("Policy denied: {rule}"),
                    Some(serde_json::json!({"rule": rule})),
                ));
            }
        }

        if let Some(b) = &self.breaker {
            let bytes = params.map_or(0, |p| p.to_string().len());
            let call = tool.map(|t| {
                let args = params.and_then(|p| p.get("arguments")).map_or_else(String::new, Value::to_string);
                (t, args)
            });
            let res = b
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(Instant::now(), call.as_ref().map(|(t, a)| (*t, a.as_str())), bytes);
            if let Err(reason) = res {
                self.record(method, tool, "block", Some("circuit_breaker"), Some(crate::mcp::ERR_GUARD_BLOCKED), Some(reason.clone()), params);
                return GuardAction::Block(JsonRpcResponse::guard_blocked(
                    req.id.clone(),
                    format!("Circuit breaker tripped: {reason}"),
                    Some(serde_json::json!({"rule": "circuit_breaker"})),
                ));
            }
        }

        if guarded {
            self.record(method, tool, "allow", None, None, None, params);
        }
        GuardAction::Forward(msg)
    }

    pub fn inspect_server_to_client(&self, msg: JsonRpcMessage) -> GuardAction {
        GuardAction::Forward(msg)
    }
}
