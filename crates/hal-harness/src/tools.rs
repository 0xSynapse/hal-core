use crate::llm::{ChatMessage, ToolSchema};
use crate::mcp_client::StdioMcpClient;
use crate::store::{RunStore, RunTranscript};
use crate::HarnessError;
use adapter_vault::VaultAdapter;
use hal_brain::EpisodicMemoryStore;
use hal_bus::BusClient;
use hal_net_broker::{BrokerGateway, EgressRequest};
use hal_proto::wire::{BusRequest, BusResponse};
use hal_proto::{
    ActionProposal, CapabilityToken, DelegationSpec, EventEnvelope, HarnessRunRecord,
    HarnessRunStatus, IpcMessage, PolicyDecision, RiskTier, TaintTag, TrustLevel,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Structured result of executing a single Harness tool invocation.
#[derive(Debug, Clone)]
pub enum ToolOutcome {
    Ok(Value),
    Denied { code: String, reason: String },
    SuspendedApproval { approval_id: String, summary: String },
}

/// Mutable runtime context supplied to [`execute_tool`].
pub struct ToolContext<'a> {
    pub agent_id: &'a str,
    pub episode_id: &'a str,
    pub run_id: &'a str,
    pub cap_token: &'a CapabilityToken,
    pub bus: &'a mut BusClient,
    pub broker: &'a mut dyn BrokerGateway,
    pub vault: Option<&'a mut VaultAdapter>,
    pub memory: Option<&'a mut EpisodicMemoryStore>,
    pub run_store: Option<&'a RunStore>,
    pub mcp_clients: &'a mut BTreeMap<String, StdioMcpClient>,
    pub now_ms: u64,
    pub seq: &'a mut u64,
}

/// Returns the JSON Schemas for all built-in zero-trust HAL Core tools plus any
/// attached external stdio MCP servers (`mcp.<server>.<tool>`).
pub fn collect_tool_schemas(
    mcp_clients: &mut BTreeMap<String, StdioMcpClient>,
) -> Result<Vec<ToolSchema>, HarnessError> {
    let mut tools = builtin_tool_schemas();
    for (server_name, client) in mcp_clients.iter_mut() {
        for mcp_tool in client.list_tools()? {
            tools.push(ToolSchema {
                name: format!("mcp.{server_name}.{}", mcp_tool.name),
                description: format!(
                    "[External untrusted MCP '{server_name}'] {}",
                    mcp_tool.description
                ),
                parameters: mcp_tool.input_schema,
            });
        }
    }
    Ok(tools)
}

#[must_use]
pub fn builtin_tool_schemas() -> Vec<ToolSchema> {
    vec![
        ToolSchema {
            name: "vault_read".to_string(),
            description: "Read a private vault file under /vault/** after policy authorization; marks episode with PrivateVault taint.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        ToolSchema {
            name: "propose_action".to_string(),
            description: "Submit an L0/L1/L2 action proposal on a Habitat path through hal-bus.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "target_path": { "type": "string" },
                    "action": { "type": "string" },
                    "args": { "type": "object" },
                    "reason": { "type": "string" }
                },
                "required": ["target_path", "action", "reason"]
            }),
        },
        ToolSchema {
            name: "broker_egress".to_string(),
            description: "Perform a secretless allowlisted HTTP call through hal-net-broker (subject to DLP & Lethal Trifecta checks).".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "service_id": { "type": "string" },
                    "method": { "type": "string" },
                    "path": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["service_id", "path"]
            }),
        },
        ToolSchema {
            name: "send_ipc".to_string(),
            description: "Send schema-typed IPC to another HAL Core agent (governed by ipc-matrix.toml + transitive tainting).".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "to_agent": { "type": "string" },
                    "schema_id": { "type": "string" },
                    "payload": { "type": "object" },
                    "to_episode_id": { "type": "string" }
                },
                "required": ["to_agent", "schema_id", "payload"]
            }),
        },
        ToolSchema {
            name: "poll_inbox".to_string(),
            description: "Poll pending IPC messages addressed to this agent from hal-bus.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "max_items": { "type": "integer" }
                }
            }),
        },
        ToolSchema {
            name: "delegate_subagent".to_string(),
            description: "Mint a strictly attenuated child CapabilityToken via hal-bus and enqueue a child harness run.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "delegate_agent_id": { "type": "string" },
                    "path_patterns": { "type": "array", "items": { "type": "string" } },
                    "allowed_ops": { "type": "array", "items": { "type": "string" } },
                    "max_risk_tier": { "type": "string", "enum": ["L0", "L1", "L2"] },
                    "prompt": { "type": "string" },
                    "ttl_ms": { "type": "integer" },
                    "max_steps": { "type": "integer" }
                },
                "required": ["delegate_agent_id", "path_patterns", "allowed_ops", "max_risk_tier", "prompt"]
            }),
        },
        ToolSchema {
            name: "record_memory".to_string(),
            description: "Append a structured entry to the agent's CoW-backed EpisodicMemoryStore.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string" },
                    "summary": { "type": "string" }
                },
                "required": ["summary"]
            }),
        },
    ]
}

fn next_id(prefix: &str, ctx: &mut ToolContext<'_>) -> String {
    *ctx.seq += 1;
    format!("{prefix}_{}_{}", ctx.run_id, *ctx.seq)
}

fn fetch_authoritative_taints(ctx: &mut ToolContext<'_>) -> Result<BTreeSet<TaintTag>, HarnessError> {
    match ctx.bus.call(&BusRequest::GetEpisodeTaints {
        agent_id: ctx.agent_id.to_string(),
        episode_id: ctx.episode_id.to_string(),
    })? {
        BusResponse::EpisodeTaints { taints, .. } => Ok(taints),
        BusResponse::Error { code, reason } => Err(HarnessError::Bus { code, reason }),
        other => Err(HarnessError::Bus {
            code: "UNEXPECTED_BUS_RESPONSE".to_string(),
            reason: format!("unexpected GetEpisodeTaints reply: {other:?}"),
        }),
    }
}

fn submit_proposal_raw(
    ctx: &mut ToolContext<'_>,
    target_path: &str,
    action: &str,
    args: Value,
    reason: &str,
) -> Result<PolicyDecision, HarnessError> {
    let proposal_id = next_id("prop", ctx);
    let resp = ctx.bus.call(&BusRequest::SubmitProposal {
        proposal: ActionProposal {
            proposal_id,
            episode_id: ctx.episode_id.to_string(),
            agent_id: ctx.agent_id.to_string(),
            cap_token: ctx.cap_token.clone(),
            target_path: target_path.to_string(),
            action: action.to_string(),
            args,
            reason: reason.to_string(),
            trigger_event_ids: Vec::new(),
        },
        now_ms: ctx.now_ms,
    })?;
    match resp {
        BusResponse::ProposalDecision { decision } => Ok(decision),
        BusResponse::Error { code, reason } => Err(HarnessError::Bus { code, reason }),
        other => Err(HarnessError::Bus {
            code: "UNEXPECTED_BUS_RESPONSE".to_string(),
            reason: format!("unexpected SubmitProposal reply: {other:?}"),
        }),
    }
}

/// Executes a single harness tool call mediated by `hal-bus` / `hal-net-broker`.
pub fn execute_tool(
    ctx: &mut ToolContext<'_>,
    tool_name: &str,
    arguments: &Value,
) -> Result<ToolOutcome, HarnessError> {
    match tool_name {
        "vault_read" => exec_vault_read(ctx, arguments),
        "propose_action" => exec_propose_action(ctx, arguments),
        "broker_egress" => exec_broker_egress(ctx, arguments),
        "send_ipc" => exec_send_ipc(ctx, arguments),
        "poll_inbox" => exec_poll_inbox(ctx, arguments),
        "delegate_subagent" => exec_delegate_subagent(ctx, arguments),
        "record_memory" => exec_record_memory(ctx, arguments),
        other if other.starts_with("mcp.") => exec_mcp_tool(ctx, other, arguments),
        other => Ok(ToolOutcome::Denied {
            code: "UNKNOWN_TOOL".to_string(),
            reason: format!("tool '{other}' is not registered in hal-harness"),
        }),
    }
}

fn decision_to_outcome(decision: PolicyDecision, ok_payload: Value) -> ToolOutcome {
    match decision {
        PolicyDecision::Allow {
            pre_snapshot_id,
            applied_taints,
        } => {
            let mut body = ok_payload;
            if let Some(obj) = body.as_object_mut() {
                obj.insert("status".to_string(), json!("Allowed"));
                obj.insert("pre_snapshot_id".to_string(), json!(pre_snapshot_id));
                obj.insert("applied_taints".to_string(), json!(applied_taints));
            }
            ToolOutcome::Ok(body)
        }
        PolicyDecision::RequireApproval {
            approval_id,
            summary,
            ..
        } => ToolOutcome::SuspendedApproval {
            approval_id,
            summary,
        },
        PolicyDecision::Deny { code, reason } => ToolOutcome::Denied { code, reason },
        PolicyDecision::AutoFreeze {
            trigger_rule,
            reason,
            ..
        } => ToolOutcome::Denied {
            code: trigger_rule,
            reason,
        },
    }
}

fn exec_vault_read(ctx: &mut ToolContext<'_>, args: &Value) -> Result<ToolOutcome, HarnessError> {
    let Some(path) = args.get("path").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "vault_read requires string field 'path'".to_string(),
        });
    };
    let reason = args
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("harness vault_read");
    let decision = submit_proposal_raw(ctx, path, "read", json!({}), reason)?;
    match decision {
        PolicyDecision::Allow { .. } => {
            let Some(ref mut vault) = ctx.vault else {
                return Ok(ToolOutcome::Denied {
                    code: "VAULT_UNAVAILABLE".to_string(),
                    reason: "no VaultAdapter mounted for this harness".to_string(),
                });
            };
            match vault.read_and_publish(ctx.bus, ctx.episode_id, path, ctx.now_ms) {
                Ok((content, taints)) => Ok(ToolOutcome::Ok(json!({
                    "path": path,
                    "content": content,
                    "episode_taints": taints,
                }))),
                Err(err) => Ok(ToolOutcome::Denied {
                    code: err.code.to_string(),
                    reason: err.reason,
                }),
            }
        }
        other => Ok(decision_to_outcome(other, json!({}))),
    }
}

fn exec_propose_action(
    ctx: &mut ToolContext<'_>,
    args: &Value,
) -> Result<ToolOutcome, HarnessError> {
    let Some(target_path) = args.get("target_path").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "propose_action requires 'target_path'".to_string(),
        });
    };
    let Some(action) = args.get("action").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "propose_action requires 'action'".to_string(),
        });
    };
    let reason = args
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("harness proposal");
    let prop_args = args.get("args").cloned().unwrap_or_else(|| json!({}));
    let decision = submit_proposal_raw(ctx, target_path, action, prop_args, reason)?;
    Ok(decision_to_outcome(
        decision,
        json!({ "target_path": target_path, "action": action }),
    ))
}

fn exec_broker_egress(ctx: &mut ToolContext<'_>, args: &Value) -> Result<ToolOutcome, HarnessError> {
    let Some(service_id) = args.get("service_id").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "broker_egress requires 'service_id'".to_string(),
        });
    };
    let Some(path) = args.get("path").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "broker_egress requires 'path'".to_string(),
        });
    };
    let method = args
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("POST");
    let body = args
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .as_bytes()
        .to_vec();

    let taints = fetch_authoritative_taints(ctx)?;
    let req = EgressRequest {
        service_id: service_id.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body,
    };
    match ctx
        .broker
        .execute_egress(ctx.episode_id, &taints, &req, ctx.now_ms)
    {
        Ok(resp) => {
            let ev_id = next_id("ev_web", ctx);
            let _ = ctx.bus.call(&BusRequest::PublishEvent {
                event: EventEnvelope {
                    event_id: ev_id,
                    ts_ms: ctx.now_ms,
                    source_path: format!("/net/broker/{service_id}{path}"),
                    producer_actor: ctx.agent_id.to_string(),
                    trust_level: TrustLevel::UntrustedExternal,
                    taint_tags: BTreeSet::from([TaintTag::UntrustedWeb]),
                    payload: json!({ "status": resp.status, "bytes": resp.bytes_recv }),
                },
                episode_id: ctx.episode_id.to_string(),
            })?;
            Ok(ToolOutcome::Ok(json!({
                "status": resp.status,
                "body": resp.body,
                "taint_tags": resp.taint_tags,
            })))
        }
        Err(err) => Ok(ToolOutcome::Denied {
            code: err.code.to_string(),
            reason: err.reason,
        }),
    }
}

fn exec_send_ipc(ctx: &mut ToolContext<'_>, args: &Value) -> Result<ToolOutcome, HarnessError> {
    let Some(to_agent) = args.get("to_agent").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "send_ipc requires 'to_agent'".to_string(),
        });
    };
    let Some(schema_id) = args.get("schema_id").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "send_ipc requires 'schema_id'".to_string(),
        });
    };
    let payload = args.get("payload").cloned().unwrap_or_else(|| json!({}));
    let to_episode_id = args
        .get("to_episode_id")
        .and_then(|v| v.as_str())
        .unwrap_or("inbox");
    let msg_id = next_id("ipc", ctx);

    let resp = ctx.bus.call(&BusRequest::SendIpc {
        message: IpcMessage {
            msg_id,
            from_agent: ctx.agent_id.to_string(),
            to_agent: to_agent.to_string(),
            ts_ms: ctx.now_ms,
            propagated_taints: BTreeSet::new(),
            schema_id: schema_id.to_string(),
            payload,
        },
        from_episode_id: ctx.episode_id.to_string(),
        to_episode_id: to_episode_id.to_string(),
    })?;
    match resp {
        BusResponse::IpcDelivered { message } => Ok(ToolOutcome::Ok(json!({
            "delivered": true,
            "msg_id": message.msg_id,
            "propagated_taints": message.propagated_taints,
        }))),
        BusResponse::IpcDenied { code, reason } | BusResponse::Error { code, reason } => {
            Ok(ToolOutcome::Denied { code, reason })
        }
        other => Err(HarnessError::Bus {
            code: "UNEXPECTED_BUS_RESPONSE".to_string(),
            reason: format!("unexpected SendIpc reply: {other:?}"),
        }),
    }
}

fn exec_poll_inbox(ctx: &mut ToolContext<'_>, args: &Value) -> Result<ToolOutcome, HarnessError> {
    let max_items = args
        .get("max_items")
        .and_then(|v| v.as_u64())
        .unwrap_or(16) as usize;
    match ctx.bus.call(&BusRequest::PollInbox { max_items })? {
        BusResponse::InboxMessages { messages } => Ok(ToolOutcome::Ok(json!({
            "count": messages.len(),
            "messages": messages,
        }))),
        BusResponse::Error { code, reason } => Ok(ToolOutcome::Denied { code, reason }),
        other => Err(HarnessError::Bus {
            code: "UNEXPECTED_BUS_RESPONSE".to_string(),
            reason: format!("unexpected PollInbox reply: {other:?}"),
        }),
    }
}

fn exec_delegate_subagent(
    ctx: &mut ToolContext<'_>,
    args: &Value,
) -> Result<ToolOutcome, HarnessError> {
    let Some(delegate_agent_id) = args.get("delegate_agent_id").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "delegate_subagent requires 'delegate_agent_id'".to_string(),
        });
    };
    let Some(tier_str) = args.get("max_risk_tier").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "delegate_subagent requires 'max_risk_tier'".to_string(),
        });
    };
    let Some(max_risk_tier) = RiskTier::from_short_str(tier_str) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: format!("invalid max_risk_tier '{tier_str}'"),
        });
    };
    let path_patterns: Vec<String> = args
        .get("path_patterns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let allowed_ops: Vec<String> = args
        .get("allowed_ops")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let child_prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if child_prompt.trim().is_empty() {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "delegate_subagent requires non-empty 'prompt'".to_string(),
        });
    }

    let ttl_ms = args
        .get("ttl_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(600_000);
    let max_steps = args.get("max_steps").and_then(|v| v.as_u64()).unwrap_or(6) as u32;
    let new_token_id = next_id("tok_sub", ctx);

    let spec = DelegationSpec {
        new_token_id,
        delegate_agent_id: delegate_agent_id.to_string(),
        path_patterns,
        allowed_ops,
        max_risk_tier,
        expires_at_ms: ctx.now_ms.saturating_add(ttl_ms),
        rate_limit_per_min: ctx.cap_token.rate_limit_per_min.min(60),
        token_budget: ctx.cap_token.token_budget,
    };

    match ctx.bus.call(&BusRequest::DelegateToken {
        parent_token: ctx.cap_token.clone(),
        spec,
        now_ms: ctx.now_ms,
    })? {
        BusResponse::TokenDelegated { token } => {
            *ctx.seq += 1;
            let child_run_id = format!("{}-sub-{}", ctx.run_id, *ctx.seq);
            let child_ep = format!("ep_{child_run_id}");
            if let Some(store) = ctx.run_store {
                let rec = HarnessRunRecord {
                    run_id: child_run_id.clone(),
                    parent_run_id: Some(ctx.run_id.to_string()),
                    agent_id: delegate_agent_id.to_string(),
                    episode_id: child_ep.clone(),
                    prompt: child_prompt.clone(),
                    status: HarnessRunStatus::Queued,
                    step_count: 0,
                    max_steps: max_steps.max(1),
                    tool_calls_count: 0,
                    taints: BTreeSet::new(),
                    pending_approval_id: None,
                    final_output: None,
                    last_error: None,
                    snapshot_tag: None,
                    created_at_ms: ctx.now_ms,
                    updated_at_ms: ctx.now_ms,
                };
                let tx = RunTranscript {
                    messages: vec![ChatMessage::user(child_prompt)],
                    pending_tool_call: None,
                    delegated_token: Some(token.clone()),
                };
                store.enqueue_run(rec, tx)?;
            }
            Ok(ToolOutcome::Ok(json!({
                "delegated": true,
                "child_run_id": child_run_id,
                "delegate_agent_id": delegate_agent_id,
                "token_id": token.token_id,
                "max_risk_tier": max_risk_tier.as_short_str(),
            })))
        }
        BusResponse::Error { code, reason } => Ok(ToolOutcome::Denied { code, reason }),
        other => Err(HarnessError::Bus {
            code: "UNEXPECTED_BUS_RESPONSE".to_string(),
            reason: format!("unexpected DelegateToken reply: {other:?}"),
        }),
    }
}

fn exec_record_memory(
    ctx: &mut ToolContext<'_>,
    args: &Value,
) -> Result<ToolOutcome, HarnessError> {
    let Some(summary) = args.get("summary").and_then(|v| v.as_str()) else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_ARGS".to_string(),
            reason: "record_memory requires 'summary'".to_string(),
        });
    };
    let kind = args
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("harness_note");
    if let Some(ref mut mem) = ctx.memory {
        let entry = mem.record(ctx.now_ms, kind, summary, Vec::new())?;
        Ok(ToolOutcome::Ok(json!({ "recorded": true, "seq": entry.seq })))
    } else {
        Ok(ToolOutcome::Ok(json!({ "recorded": false, "summary": summary })))
    }
}

fn exec_mcp_tool(
    ctx: &mut ToolContext<'_>,
    full_name: &str,
    args: &Value,
) -> Result<ToolOutcome, HarnessError> {
    let rest = full_name.strip_prefix("mcp.").unwrap_or(full_name);
    let Some((server_name, tool_name)) = rest.split_once('.') else {
        return Ok(ToolOutcome::Denied {
            code: "INVALID_MCP_TOOL".to_string(),
            reason: format!("expected 'mcp.<server>.<tool>', got '{full_name}'"),
        });
    };
    let target_path = format!("/mcp/{server_name}/{tool_name}");
    let decision = submit_proposal_raw(
        ctx,
        &target_path,
        "mcp_call",
        args.clone(),
        "external MCP tool invocation",
    )?;
    if !matches!(decision, PolicyDecision::Allow { .. }) {
        return Ok(decision_to_outcome(decision, json!({})));
    }

    let Some(client) = ctx.mcp_clients.get_mut(server_name) else {
        return Ok(ToolOutcome::Denied {
            code: "MCP_SERVER_UNAVAILABLE".to_string(),
            reason: format!("MCP server '{server_name}' is not attached"),
        });
    };
    let result = client.call_tool(tool_name, args.clone())?;

    // Every external MCP tool response is untrusted external data and MUST stamp
    // `UntrustedWeb` + `UntrustedMsg` onto hal-bus before the LLM sees it.
    let ev_id = next_id("ev_mcp", ctx);
    let episode_taints = match ctx.bus.call(&BusRequest::PublishEvent {
        event: EventEnvelope {
            event_id: ev_id,
            ts_ms: ctx.now_ms,
            source_path: target_path,
            producer_actor: ctx.agent_id.to_string(),
            trust_level: TrustLevel::UntrustedExternal,
            taint_tags: BTreeSet::from([TaintTag::UntrustedWeb, TaintTag::UntrustedMsg]),
            payload: json!({ "server": server_name, "tool": tool_name }),
        },
        episode_id: ctx.episode_id.to_string(),
    })? {
        BusResponse::EventRecorded { episode_taints } => episode_taints,
        BusResponse::Error { code, reason } => return Err(HarnessError::Bus { code, reason }),
        _ => BTreeSet::from([TaintTag::UntrustedWeb, TaintTag::UntrustedMsg]),
    };

    Ok(ToolOutcome::Ok(json!({
        "server": server_name,
        "tool": tool_name,
        "result": result,
        "episode_taints": episode_taints,
    })))
}
