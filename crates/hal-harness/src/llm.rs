use crate::HarnessError;
use hal_net_broker::{BrokerGateway, EgressRequest};
use hal_proto::TaintTag;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// OpenAI Chat Completions tool-call function payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawToolCallFunction {
    pub name: String,
    pub arguments: String,
}

/// OpenAI Chat Completions `tool_calls[]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: RawToolCallFunction,
}

/// OpenAI-compatible conversation message stored in [`crate::store::RunTranscript`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<RawToolCall>,
}

impl ChatMessage {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: Some(content.into()),
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: Some(content.into()),
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        payload: &Value,
    ) -> Self {
        Self {
            role: "tool".to_string(),
            content: Some(serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string())),
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn approx_chars(&self) -> usize {
        self.content.as_deref().map_or(0, str::len)
            + self
                .tool_calls
                .iter()
                .map(|c| c.function.name.len() + c.function.arguments.len())
                .sum::<usize>()
    }
}

/// Parsed tool invocation requested by an assistant turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// Tool JSON Schema declaration passed in `tools[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// Configuration for calling an OpenAI-compatible Chat Completions endpoint strictly through
/// [`BrokerGateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmConfig {
    pub service_id: String,
    pub model: String,
    pub path: String,
    pub system_prompt: String,
    pub max_messages: usize,
    pub max_chars: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            service_id: "llm_inference".to_string(),
            model: "hal-harness-v1".to_string(),
            path: "/v1/chat/completions".to_string(),
            system_prompt: "You are a zero-trust HAL Core agent running inside an unprivileged sandbox. Use only registered tools, never fabricate secrets, and summarize accurately.".to_string(),
            max_messages: 24,
            max_chars: 32_768,
        }
    }
}

/// Parsed result of a single brokered `chat/completions` turn.
#[derive(Debug, Clone)]
pub struct LlmTurnResponse {
    pub assistant_message: ChatMessage,
    pub tool_calls: Vec<ToolCall>,
    pub final_text: Option<String>,
    pub taint_tags: BTreeSet<TaintTag>,
}

/// Deterministically compacts middle conversation turns when message count or character budget
/// exceeds thresholds while keeping system + initial prompt and recent turns intact without
/// splitting assistant `tool_calls` from their `tool` responses.
pub fn compact_messages(
    messages: &mut Vec<ChatMessage>,
    max_messages: usize,
    max_chars: usize,
) -> usize {
    let total_chars: usize = messages.iter().map(ChatMessage::approx_chars).sum();
    if messages.len() <= max_messages && total_chars <= max_chars {
        return 0;
    }

    let head_keep = messages
        .iter()
        .take_while(|m| m.role == "system")
        .count()
        .saturating_add(1)
        .min(messages.len());
    let desired_tail = max_messages.saturating_sub(head_keep + 1).max(2);
    if messages.len() <= head_keep + desired_tail + 1 {
        return 0;
    }

    let mut cut = messages.len().saturating_sub(desired_tail);
    // Avoid orphaned `role == "tool"` messages at the beginning of the kept tail.
    while cut > head_keep && messages.get(cut).is_some_and(|m| m.role == "tool") {
        cut -= 1;
    }
    if cut <= head_keep + 1 {
        return 0;
    }

    let dropped = cut - head_keep;
    let summary_text: Vec<String> = messages[head_keep..cut]
        .iter()
        .filter_map(|m| {
            m.content.as_deref().map(|txt| {
                let snippet: String = txt.chars().take(60).collect();
                format!("{}: {}", m.role, snippet)
            })
        })
        .take(4)
        .collect();
    let summary = ChatMessage::system(format!(
        "[compacted {dropped} earlier harness messages: {}]",
        summary_text.join(" | ")
    ));
    messages.splice(head_keep..cut, [summary]);
    dropped
}

/// Sends a single multi-turn OpenAI-compatible `tool_calls` inference request strictly through
/// [`BrokerGateway`] (no direct sockets, no API keys in process).
pub fn chat_with_tools<G: BrokerGateway + ?Sized>(
    broker: &mut G,
    episode_id: &str,
    episode_taints: &BTreeSet<TaintTag>,
    cfg: &LlmConfig,
    messages: &[ChatMessage],
    tools: &[ToolSchema],
    now_ms: u64,
) -> Result<LlmTurnResponse, HarnessError> {
    let tool_defs: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                }
            })
        })
        .collect();

    let mut payload = json!({
        "model": cfg.model,
        "temperature": 0,
        "messages": messages,
    });
    if !tool_defs.is_empty() {
        payload["tools"] = Value::Array(tool_defs);
    }

    let req = EgressRequest {
        service_id: cfg.service_id.clone(),
        method: "POST".to_string(),
        path: cfg.path.clone(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: serde_json::to_vec(&payload)?,
    };
    let resp = broker.execute_egress(episode_id, episode_taints, &req, now_ms)?;
    if !(200..300).contains(&resp.status) {
        return Err(HarnessError::Llm(format!(
            "upstream LLM returned HTTP {}: {}",
            resp.status,
            resp.body.chars().take(240).collect::<String>()
        )));
    }

    let parsed: Value = serde_json::from_str(&resp.body)?;
    let msg_val = parsed
        .pointer("/choices/0/message")
        .ok_or_else(|| HarnessError::Llm("LLM reply missing choices[0].message".to_string()))?;

    let content = msg_val
        .get("content")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let mut raw_calls = Vec::new();
    let mut parsed_calls = Vec::new();
    if let Some(arr) = msg_val.get("tool_calls").and_then(|v| v.as_array()) {
        for (idx, tc) in arr.iter().enumerate() {
            let id = tc
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("call_0")
                .to_string();
            let func = tc
                .get("function")
                .ok_or_else(|| HarnessError::Llm(format!("tool_calls[{idx}] missing function")))?;
            let name = func
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::Llm(format!("tool_calls[{idx}] missing name")))?
                .to_string();
            let (args_raw, args_val) = match func.get("arguments") {
                Some(Value::String(s)) => {
                    let v = if s.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str::<Value>(s).map_err(|e| {
                            HarnessError::Llm(format!(
                                "invalid JSON in tool_calls[{idx}].function.arguments: {e}"
                            ))
                        })?
                    };
                    (s.clone(), v)
                }
                Some(v @ Value::Object(_)) => (serde_json::to_string(v)?, v.clone()),
                _ => ("{}".to_string(), json!({})),
            };
            raw_calls.push(RawToolCall {
                id: id.clone(),
                kind: "function".to_string(),
                function: RawToolCallFunction {
                    name: name.clone(),
                    arguments: args_raw,
                },
            });
            parsed_calls.push(ToolCall {
                id,
                name,
                arguments: args_val,
            });
        }
    }

    let assistant_message = ChatMessage {
        role: "assistant".to_string(),
        content: content.clone(),
        tool_call_id: None,
        name: None,
        tool_calls: raw_calls,
    };
    let final_text = if parsed_calls.is_empty() {
        content
    } else {
        None
    };

    Ok(LlmTurnResponse {
        assistant_message,
        tool_calls: parsed_calls,
        final_text,
        taint_tags: resp.taint_tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hal_audit::AuditLog;
    use hal_net_broker::{
        EgressAllowlist, InProcessBrokerGateway, MockTransport, NetBroker, SealedSecret, SecretStore,
    };
    use hal_proto::{AgentAuthKind, AgentPrincipal, TrustDomain};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn compact_messages_preserves_head_and_tool_pairs() {
        let mut msgs = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("goal"),
            ChatMessage {
                role: "assistant".to_string(),
                content: None,
                tool_call_id: None,
                name: None,
                tool_calls: vec![RawToolCall {
                    id: "c1".to_string(),
                    kind: "function".to_string(),
                    function: RawToolCallFunction {
                        name: "vault_read".to_string(),
                        arguments: "{}".to_string(),
                    },
                }],
            },
            ChatMessage::tool_result("c1", "vault_read", &json!({"ok": true})),
            ChatMessage::user("follow-up 1"),
            ChatMessage::user("follow-up 2"),
            ChatMessage::user("latest question"),
        ];
        let dropped = compact_messages(&mut msgs, 5, 10_000);
        assert!(dropped > 0);
        assert_eq!(msgs[0].role, "system");
        assert_eq!(msgs[1].role, "user");
        assert_eq!(msgs.last().unwrap().content.as_deref(), Some("latest question"));
        assert!(msgs.iter().all(|m| m.role != "tool" || msgs.iter().any(|p| p.tool_calls.iter().any(|c| Some(&c.id) == m.tool_call_id.as_ref()))));
    }

    #[test]
    fn chat_with_tools_parses_tool_calls_through_broker() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let audit_path = std::env::temp_dir().join(format!(
            "hal_harness_llm_{}_{}.jsonl",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        let allowlist = EgressAllowlist::from_toml_str(
            r#"
version = 1
default_policy = "deny"
[quotas]
max_requests_per_min = 30
max_egress_bytes = 65536
max_ingress_bytes = 65536
[dlp]
min_entropy_len = 24
shannon_entropy_threshold = 4.3
[[allow]]
service_id = "llm_inference"
host = "api.example-llm.local"
port = 443
methods = ["POST"]
path_prefixes = ["/v1/chat/completions"]
allowed_agents = ["agent-vault"]
secret_ref = "llm_api_key"
max_request_bytes = 32768
max_response_bytes = 32768
require_tls = true
"#,
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        secrets.insert(
            "llm_api_key",
            SealedSecret::new("Authorization", "Bearer ", "sk-harness-unit-secret"),
        );
        let mock = MockTransport {
            status: 200,
            body: serde_json::to_vec(&json!({
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "call_vault_1",
                            "type": "function",
                            "function": {
                                "name": "vault_read",
                                "arguments": "{\"path\":\"/vault/docs/secret_plan.txt\"}"
                            }
                        }]
                    }
                }]
            }))
            .unwrap(),
            ..Default::default()
        };
        let mut broker = NetBroker::new(allowlist, secrets, mock, AuditLog::open(&audit_path).unwrap());
        let mut gw = InProcessBrokerGateway {
            broker: &mut broker,
            principal: AgentPrincipal {
                agent_id: "agent-vault".to_string(),
                trust_domain: TrustDomain::ResidentCore,
                auth_kind: AgentAuthKind::LocalNoIpJail,
                parent_agent_id: None,
                peer_cred_or_cert_fp: "uid:1000".to_string(),
            },
        };
        let turn = chat_with_tools(
            &mut gw,
            "ep_1",
            &BTreeSet::new(),
            &LlmConfig::default(),
            &[ChatMessage::user("read plan")],
            &[ToolSchema {
                name: "vault_read".to_string(),
                description: "Read vault file".to_string(),
                parameters: json!({"type": "object"}),
            }],
            1_000,
        )
        .unwrap();
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].name, "vault_read");
        assert_eq!(
            turn.tool_calls[0].arguments["path"],
            "/vault/docs/secret_plan.txt"
        );
        assert!(turn.taint_tags.contains(&TaintTag::UntrustedWeb));
        let _ = std::fs::remove_file(audit_path);
    }
}
