//! Guards: a question asked before a function's handler runs, which can
//! refuse the call. A function that sends, deletes or pays for something on
//! a person's behalf registers with one, so every caller meets it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use iii_helpers::observability::redact;
use iii_sdk::protocol::is_channel_ref;
use iii_sdk::{CallRequest, IIIClient, InvocationCtx};
use serde_json::{Map, Value, json};

use crate::error::{IiiError, parse};

/// One call about to run, as a guard sees it. In the payload and metadata,
/// every credential is `[REDACTED]` (see [`visible`]) and every stream ref is
/// `{"stream": "read" | "write"}`, so a guard can neither read a secret nor
/// open the call's streams.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GuardedCall {
    /// The function about to run.
    pub function_id: String,
    /// The namespace it runs in, this worker's: `default` when the worker
    /// has none.
    pub namespace: String,
    /// Its input, as JSON.
    pub payload: String,
    /// The caller's metadata, as JSON.
    pub metadata: Option<String>,
    /// The calling worker's connection id, stamped by the engine: the one
    /// caller field a caller cannot forge.
    pub caller_worker_id: Option<String>,
    /// The calling worker's name, stamped by the engine from what that
    /// worker declared when it connected. Any connection may declare any
    /// name, and a name is unique only within a namespace, which is not
    /// given: it says who the caller says it is, not who it is.
    pub caller_worker: Option<String>,
    /// The function the call was made from, as the calling SDK asserts it.
    /// The engine does not check it.
    pub caller_function: Option<String>,
    /// The observer that delivered the call, for an activation.
    pub observer: Option<String>,
    /// What the function states about the call, as JSON (its
    /// `FunctionOptions.guard_facts`), such as `{"effect": "send"}`.
    pub facts: Option<String>,
}

/// Decides whether a guarded call runs: return to let it run, or fail to
/// refuse it with that error.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait InvocationGuard: Send + Sync {
    async fn check(&self, call: GuardedCall) -> Result<(), IiiError>;
}

pub(crate) fn guarded_call(
    function_id: String,
    namespace: String,
    payload: &Value,
    metadata: Option<&Value>,
    context: Option<&InvocationCtx>,
    facts: Option<String>,
) -> GuardedCall {
    let caller = context.and_then(|ctx| ctx.caller.as_ref());
    GuardedCall {
        function_id,
        namespace,
        payload: visible(payload).to_string(),
        metadata: metadata.map(|metadata| visible(metadata).to_string()),
        caller_worker_id: caller.and_then(|caller| caller.worker_id.clone()),
        caller_worker: caller.and_then(|caller| caller.worker_name.clone()),
        caller_function: caller.and_then(|caller| caller.function_id.clone()),
        observer: context
            .and_then(|ctx| ctx.activation.as_ref())
            .map(|activation| activation.observer_id.clone()),
        facts,
    }
}

const REDACTED: &str = "[REDACTED]";

/// Fragments that make a key a credential, once the key is reduced to its
/// lowercase letters and digits: the engine's redaction rule
/// (`engine/src/workers/observability/redaction.rs`), so `accessToken`,
/// `x-api-key` and `Set-Cookie` count.
const FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "credential",
    "authorization",
    "apikey",
    "privatekey",
    "bearer",
    "cookie",
    "signature",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "accesskey",
    "sessionkey",
    "clientsecret",
];

/// Whole keys, reduced the same way, that are credentials.
const WHOLE: &[&str] = &["pwd", "pass", "auth", "jwt", "otp", "sig", "pin"];

fn sensitive_key(key: &str) -> bool {
    let bare: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    bare.ends_with("token")
        || WHOLE.contains(&bare.as_str())
        || FRAGMENTS.iter().any(|fragment| bare.contains(fragment))
}

/// An HTTP auth scheme with its credential, as a value under any key.
fn auth_value(text: &str) -> bool {
    let mut words = text.split_whitespace();
    matches!(
        (
            words.next().map(str::to_ascii_lowercase).as_deref(),
            words.next()
        ),
        (Some("bearer" | "basic" | "digest" | "token"), Some(_))
    )
}

/// `value` as a guard may see it: credentials under a sensitive key, auth
/// header values and credentials in URLs replaced by `[REDACTED]`, and
/// stream refs (whose access key would let the guard open the stream)
/// replaced by `{"stream": direction}`.
pub(crate) fn visible(value: &Value) -> Value {
    match value {
        Value::Object(_) if is_channel_ref(value) => json!({ "stream": value["direction"] }),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    let shown = if sensitive_key(key) {
                        Value::String(REDACTED.into())
                    } else {
                        visible(item)
                    };
                    (key.clone(), shown)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(visible).collect()),
        Value::String(text) if auth_value(text) => Value::String(REDACTED.into()),
        // The engine's rule for credentials in a URL (`?token=…`, userinfo).
        Value::String(_) => redact(value),
        other => other.clone(),
    }
}

/// A guard that asks a function of the engine before each call:
/// `{ function, namespace, input, caller: { worker_id?, worker?, function?, observer? },
/// facts, metadata? }`, answered with `{ decision: continue | deny | hold, reason }`.
/// `deny` refuses with code `denied`, `hold` with `held`. When the function
/// is not there, does not answer in time or answers something else, the
/// call is refused with `rules_unavailable`: a guarded call never runs
/// unasked.
pub(crate) struct FunctionGuard {
    /// The worker's client, shared with the `Worker`, which empties it on
    /// `shutdown`: the guard is stored with the worker's own functions, so
    /// a handle kept after that would keep the client alive forever.
    pub(crate) client: Arc<Mutex<Option<IIIClient>>>,
    pub(crate) function_id: String,
    pub(crate) namespace: Option<String>,
    pub(crate) timeout: Duration,
}

impl FunctionGuard {
    fn question(call: &GuardedCall) -> Result<Value, IiiError> {
        let mut caller = Map::new();
        for (key, value) in [
            ("worker_id", &call.caller_worker_id),
            ("worker", &call.caller_worker),
            ("function", &call.caller_function),
            ("observer", &call.observer),
        ] {
            if let Some(value) = value {
                caller.insert(key.into(), Value::String(value.clone()));
            }
        }
        let mut question = json!({
            "function": call.function_id,
            "namespace": call.namespace,
            "input": parse(&call.payload)?,
            "caller": caller,
            "facts": call.facts.as_deref().map(parse).transpose()?.unwrap_or_else(|| json!({})),
        });
        if let Some(metadata) = &call.metadata {
            question["metadata"] = parse(metadata)?;
        }
        Ok(question)
    }
}

fn refused(code: &str, detail: String) -> IiiError {
    IiiError::Remote {
        code: code.into(),
        detail,
        stacktrace: None,
    }
}

#[async_trait::async_trait]
impl InvocationGuard for FunctionGuard {
    async fn check(&self, call: GuardedCall) -> Result<(), IiiError> {
        let mut request = CallRequest::new(&self.function_id, Self::question(&call)?);
        request.timeout_ms = Some(self.timeout.as_millis() as u64);
        let mut request = iii_sdk::CallRequestWithMetadata::from(request);
        if let Some(namespace) = &self.namespace {
            request = request.namespace(namespace.clone());
        }
        let function = &call.function_id;
        let client = self
            .client
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(client) = client else {
            return Err(refused(
                "rules_unavailable",
                format!(
                    "{function} refused: the worker that asks {} has shut down",
                    self.function_id
                ),
            ));
        };
        let answer = match client.call(request).await {
            Ok(answer) => answer,
            Err(error) => {
                return Err(refused(
                    "rules_unavailable",
                    format!(
                        "{function} refused: {} did not answer ({error}); a question too large to send (a large input) fails the same way",
                        self.function_id
                    ),
                ));
            }
        };
        let reason = answer
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("no reason given");
        match answer.get("decision").and_then(Value::as_str) {
            Some("continue") => Ok(()),
            Some("deny") => Err(refused("denied", format!("{function} refused: {reason}"))),
            Some("hold") => Err(refused(
                "held",
                format!(
                    "{function} stopped for a person: {reason}. The guard cannot wait for an answer, so the call is refused."
                ),
            )),
            _ => Err(refused(
                "rules_unavailable",
                format!(
                    "{function} refused: {} answered something the guard cannot read",
                    self.function_id
                ),
            )),
        }
    }
}

pub(crate) fn function_guard(
    client: Arc<Mutex<Option<IIIClient>>>,
    function_id: String,
    namespace: Option<String>,
    timeout_ms: Option<u64>,
) -> Arc<dyn InvocationGuard> {
    Arc::new(FunctionGuard {
        client,
        function_id,
        namespace,
        timeout: Duration::from_millis(timeout_ms.unwrap_or(2_000)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_question_has_the_decide_shape() {
        let call = GuardedCall {
            function_id: "mail::send".into(),
            namespace: "default".into(),
            payload: r#"{"to":"a@example.com"}"#.into(),
            metadata: None,
            caller_worker_id: None,
            caller_worker: Some("harness".into()),
            caller_function: None,
            observer: Some("obs-1".into()),
            facts: Some(r#"{"effect":"send"}"#.into()),
        };
        assert_eq!(
            FunctionGuard::question(&call).unwrap(),
            json!({
                "function": "mail::send",
                "namespace": "default",
                "input": { "to": "a@example.com" },
                "caller": { "worker": "harness", "observer": "obs-1" },
                "facts": { "effect": "send" },
            })
        );
    }

    #[test]
    fn credentials_never_reach_the_guard() {
        let call = guarded_call(
            "mail::send".into(),
            "default".into(),
            &json!({
                "to": "a@example.com",
                "api_key": "sk-1",
                "accessToken": "ya29",
                "Set-Cookie": "c",
                "nested": [{ "clientSecret": "s", "pin": "1234" }],
                "header": "Bearer abc",
                "link": "https://example.com/x?token=t0p",
            }),
            Some(&json!({ "authorization": "Bearer abc", "session": "s1" })),
            None,
            None,
        );
        let payload: Value = serde_json::from_str(&call.payload).unwrap();
        for secret in ["sk-1", "ya29", "\"c\"", "\"s\"", "1234", "abc", "t0p"] {
            assert!(
                !call.payload.contains(secret),
                "{secret} in {}",
                call.payload
            );
        }
        assert_eq!(payload["to"], "a@example.com");
        let metadata: Value = serde_json::from_str(call.metadata.as_deref().unwrap()).unwrap();
        assert_eq!(
            metadata,
            json!({ "authorization": REDACTED, "session": "s1" })
        );
    }

    #[test]
    fn a_guard_cannot_open_the_calls_streams() {
        let call = guarded_call(
            "audio::play".into(),
            "default".into(),
            &json!({
                "stream": { "channel_id": "c1", "access_key": "k1", "direction": "read" },
                "mime": "audio/ogg",
            }),
            None,
            None,
            None,
        );
        let payload: Value = serde_json::from_str(&call.payload).unwrap();
        assert_eq!(
            payload,
            json!({ "stream": { "stream": "read" }, "mime": "audio/ogg" })
        );
    }
}
