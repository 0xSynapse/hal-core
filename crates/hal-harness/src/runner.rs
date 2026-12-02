use crate::llm::{chat_with_tools, compact_messages, ChatMessage, LlmConfig};
use crate::mcp_client::StdioMcpClient;
use crate::store::{PendingToolSuspend, RunStore, RunTranscript};
use crate::tools::{collect_tool_schemas, execute_tool, ToolContext, ToolOutcome};
use crate::HarnessError;
use adapter_vault::VaultAdapter;
use hal_brain::EpisodicMemoryStore;
use hal_bus::BusClient;
use hal_net_broker::{BrokerClient, BrokerGateway};
use hal_proto::wire::{BusRequest, BusResponse};
use hal_proto::{
    ApprovalStatus, CapabilityToken, HarnessRunRecord, HarnessRunStatus, TaintTag,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Per-agent socket endpoints for dispatching delegated sub-agent runs inside one harness runner.
#[derive(Debug, Clone)]
pub struct AgentEndpointConfig {
    pub bus_socket: PathBuf,
    pub broker_socket: PathBuf,
}

/// Configuration for [`HarnessRunner`].
#[derive(Debug, Clone)]
pub struct HarnessConfig {
    pub agent_id: String,
    pub bus_socket: PathBuf,
    pub broker_socket: PathBuf,
    pub runs_dir: PathBuf,
    pub cap_token: CapabilityToken,
    pub llm: LlmConfig,
    pub vault_root: Option<PathBuf>,
    pub vault_unlocked: bool,
    pub memory_dir: Option<PathBuf>,
    pub default_max_steps: u32,
    pub agent_endpoints: BTreeMap<String, AgentEndpointConfig>,
}

/// Stateful, unprivileged Layer 3 Zero-Trust Agent Runtime Harness executing multi-turn
/// `chat/completions` tool loops with approval suspension/resume and taint enforcement.
pub struct HarnessRunner {
    config: HarnessConfig,
    store: RunStore,
    vault: Option<VaultAdapter>,
    memory: Option<EpisodicMemoryStore>,
    mcp_clients: BTreeMap<String, StdioMcpClient>,
    seq: u64,
}

impl HarnessRunner {
    pub fn new(config: HarnessConfig) -> Result<Self, HarnessError> {
        let store = RunStore::new(&config.runs_dir)?;
        let vault = match &config.vault_root {
            Some(root) => {
                let mut v = VaultAdapter::new(root);
                if config.vault_unlocked {
                    v.unlock(true).map_err(|e| HarnessError::InvalidInput(e.to_string()))?;
                }
                Some(v)
            }
            None => None,
        };
        let memory = match &config.memory_dir {
            Some(dir) => Some(EpisodicMemoryStore::load_or_init(dir)?),
            None => None,
        };
        Ok(Self {
            config,
            store,
            vault,
            memory,
            mcp_clients: BTreeMap::new(),
            seq: 0,
        })
    }

    pub fn attach_mcp_client(&mut self, server_name: impl Into<String>, client: StdioMcpClient) {
        self.mcp_clients.insert(server_name.into(), client);
    }

    #[must_use]
    pub fn store(&self) -> &RunStore {
        &self.store
    }

    #[must_use]
    pub fn memory(&self) -> Option<&EpisodicMemoryStore> {
        self.memory.as_ref()
    }

    pub fn enqueue_run(
        &self,
        prompt: &str,
        episode_id: Option<&str>,
        max_steps: Option<u32>,
        now_ms: u64,
    ) -> Result<HarnessRunRecord, HarnessError> {
        let nonce = hal_proto::random_hex_bytes(3)?;
        let run_id = format!("run-{now_ms}-{nonce}");
        let ep = episode_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("ep_{run_id}"), str::to_string);
        let rec = HarnessRunRecord {
            run_id: run_id.clone(),
            parent_run_id: None,
            agent_id: self.config.agent_id.clone(),
            episode_id: ep,
            prompt: prompt.to_string(),
            status: HarnessRunStatus::Queued,
            step_count: 0,
            max_steps: max_steps.unwrap_or(self.config.default_max_steps).max(1),
            tool_calls_count: 0,
            taints: BTreeSet::new(),
            pending_approval_id: None,
            final_output: None,
            last_error: None,
            snapshot_tag: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        let tx = RunTranscript {
            messages: vec![
                ChatMessage::system(&self.config.llm.system_prompt),
                ChatMessage::user(prompt),
            ],
            pending_tool_call: None,
            delegated_token: None,
        };
        self.store.enqueue_run(rec, tx)
    }

    fn resolve_endpoints(&self, agent_id: &str) -> (PathBuf, PathBuf) {
        if let Some(ep) = self.config.agent_endpoints.get(agent_id) {
            (ep.bus_socket.clone(), ep.broker_socket.clone())
        } else {
            (
                self.config.bus_socket.clone(),
                self.config.broker_socket.clone(),
            )
        }
    }

    fn sync_taints(
        bus: &mut BusClient,
        agent_id: &str,
        episode_id: &str,
    ) -> Result<BTreeSet<TaintTag>, HarnessError> {
        match bus.call(&BusRequest::GetEpisodeTaints {
            agent_id: agent_id.to_string(),
            episode_id: episode_id.to_string(),
        })? {
            BusResponse::EpisodeTaints { taints, .. } => Ok(taints),
            BusResponse::Error { code, reason } => Err(HarnessError::Bus { code, reason }),
            other => Err(HarnessError::Bus {
                code: "UNEXPECTED_BUS_RESPONSE".to_string(),
                reason: format!("unexpected GetEpisodeTaints reply: {other:?}"),
            }),
        }
    }

    /// Advances the given run by one turn (or resolves pending `L2` approval checkpoint).
    pub fn step_run(&mut self, run_id: &str, now_ms: u64) -> Result<HarnessRunRecord, HarnessError> {
        let mut rec = self.store.load_run(run_id)?;
        if rec.status.is_terminal() {
            return Ok(rec);
        }
        let mut tx = self.store.load_transcript(run_id)?;
        if tx.messages.is_empty() {
            tx.messages.push(ChatMessage::system(&self.config.llm.system_prompt));
            tx.messages.push(ChatMessage::user(&rec.prompt));
        }

        let (bus_sock, broker_sock) = self.resolve_endpoints(&rec.agent_id);
        let mut bus = BusClient::connect(&bus_sock)?;
        let cap_token = tx
            .delegated_token
            .clone()
            .unwrap_or_else(|| self.config.cap_token.clone());

        // Handle WaitingApproval state before making any new LLM calls.
        if let HarnessRunStatus::WaitingApproval { approval_id } = rec.status.clone() {
            match bus.call(&BusRequest::QueryApproval {
                approval_id: approval_id.clone(),
            })? {
                BusResponse::ApprovalStatus {
                    approval: Some(app),
                } => match app.status {
                    ApprovalStatus::Pending => {
                        return Ok(rec);
                    }
                    ApprovalStatus::Approved => {
                        if let Some(pending) = tx.pending_tool_call.take() {
                            tx.messages.push(ChatMessage::tool_result(
                                pending.tool_call_id,
                                pending.tool_name,
                                &json!({
                                    "status": "Approved",
                                    "approval_id": approval_id,
                                    "note": app.resolution_note,
                                }),
                            ));
                        }
                        rec.pending_approval_id = None;
                        rec.status = HarnessRunStatus::Running;
                        rec.updated_at_ms = now_ms;
                        self.store.save_transcript(run_id, &tx)?;
                        self.store.save_run(&rec)?;
                    }
                    ApprovalStatus::Rejected => {
                        if let Some(pending) = tx.pending_tool_call.take() {
                            tx.messages.push(ChatMessage::tool_result(
                                pending.tool_call_id,
                                pending.tool_name,
                                &json!({
                                    "status": "Rejected",
                                    "approval_id": approval_id,
                                    "note": app.resolution_note,
                                }),
                            ));
                        }
                        if let Some(ref mut mem) = self.memory {
                            let _ = mem.reload();
                        }
                        rec.pending_approval_id = None;
                        rec.status = HarnessRunStatus::Failed;
                        rec.last_error = Some(format!(
                            "L2 approval '{approval_id}' rejected: {}",
                            app.resolution_note.as_deref().unwrap_or("rejected")
                        ));
                        rec.updated_at_ms = now_ms;
                        self.store.save_transcript(run_id, &tx)?;
                        self.store.save_run(&rec)?;
                        return Ok(rec);
                    }
                },
                BusResponse::ApprovalStatus { approval: None } => {
                    rec.status = HarnessRunStatus::Failed;
                    rec.last_error = Some(format!("approval '{approval_id}' disappeared on hal-bus"));
                    rec.updated_at_ms = now_ms;
                    self.store.save_run(&rec)?;
                    return Ok(rec);
                }
                BusResponse::Error { code, reason } => {
                    return Err(HarnessError::Bus { code, reason });
                }
                other => {
                    return Err(HarnessError::Bus {
                        code: "UNEXPECTED_BUS_RESPONSE".to_string(),
                        reason: format!("unexpected QueryApproval reply: {other:?}"),
                    });
                }
            }
        }

        if rec.step_count >= rec.max_steps {
            rec.status = HarnessRunStatus::Failed;
            rec.last_error = Some(format!("max_steps budget ({}) reached", rec.max_steps));
            rec.updated_at_ms = now_ms;
            self.store.save_run(&rec)?;
            return Ok(rec);
        }

        rec.status = HarnessRunStatus::Running;
        rec.step_count += 1;
        compact_messages(
            &mut tx.messages,
            self.config.llm.max_messages,
            self.config.llm.max_chars,
        );

        let auth_taints = Self::sync_taints(&mut bus, &rec.agent_id, &rec.episode_id)?;
        rec.taints = auth_taints.clone();

        let tools = collect_tool_schemas(&mut self.mcp_clients)?;
        let mut broker = BrokerClient::connect(&broker_sock)?;

        let llm_resp = match chat_with_tools(
            &mut broker,
            &rec.episode_id,
            &auth_taints,
            &self.config.llm,
            &tx.messages,
            &tools,
            now_ms,
        ) {
            Ok(r) => r,
            Err(HarnessError::Broker(err)) => {
                rec.status = HarnessRunStatus::Failed;
                rec.last_error = Some(format!("{}: {}", err.code, err.reason));
                rec.updated_at_ms = now_ms;
                self.store.save_transcript(run_id, &tx)?;
                self.store.save_run(&rec)?;
                return Ok(rec);
            }
            Err(err) => return Err(err),
        };

        tx.messages.push(llm_resp.assistant_message);

        if llm_resp.tool_calls.is_empty() {
            rec.final_output = llm_resp.final_text;
            rec.status = HarnessRunStatus::Completed;
            rec.taints = Self::sync_taints(&mut bus, &rec.agent_id, &rec.episode_id)?;
            rec.updated_at_ms = now_ms;
            self.store.save_transcript(run_id, &tx)?;
            self.store.save_run(&rec)?;
            return Ok(rec);
        }

        for tc in llm_resp.tool_calls {
            rec.tool_calls_count += 1;
            let outcome = {
                let mut tool_ctx = ToolContext {
                    agent_id: &rec.agent_id,
                    episode_id: &rec.episode_id,
                    run_id: &rec.run_id,
                    cap_token: &cap_token,
                    bus: &mut bus,
                    broker: &mut broker as &mut dyn BrokerGateway,
                    vault: self.vault.as_mut(),
                    memory: self.memory.as_mut(),
                    run_store: Some(&self.store),
                    mcp_clients: &mut self.mcp_clients,
                    now_ms,
                    seq: &mut self.seq,
                };
                execute_tool(&mut tool_ctx, &tc.name, &tc.arguments)?
            };

            match outcome {
                ToolOutcome::Ok(val) => {
                    tx.messages.push(ChatMessage::tool_result(&tc.id, &tc.name, &val));
                }
                ToolOutcome::Denied { code, reason } => {
                    tx.messages.push(ChatMessage::tool_result(
                        &tc.id,
                        &tc.name,
                        &json!({
                            "denied": true,
                            "code": code,
                            "reason": reason,
                        }),
                    ));
                }
                ToolOutcome::SuspendedApproval {
                    approval_id,
                    summary,
                } => {
                    tx.pending_tool_call = Some(PendingToolSuspend {
                        tool_call_id: tc.id.clone(),
                        tool_name: tc.name.clone(),
                        arguments: tc.arguments.clone(),
                        approval_id: approval_id.clone(),
                    });
                    rec.pending_approval_id = Some(approval_id.clone());
                    rec.status = HarnessRunStatus::WaitingApproval { approval_id };
                    rec.last_error = Some(summary);
                    rec.taints = Self::sync_taints(&mut bus, &rec.agent_id, &rec.episode_id)?;
                    rec.updated_at_ms = now_ms;
                    self.store.save_transcript(run_id, &tx)?;
                    self.store.save_run(&rec)?;
                    return Ok(rec);
                }
            }
        }

        rec.taints = Self::sync_taints(&mut bus, &rec.agent_id, &rec.episode_id)?;
        rec.updated_at_ms = now_ms;
        self.store.save_transcript(run_id, &tx)?;
        self.store.save_run(&rec)?;
        Ok(rec)
    }

    /// Drives one queued/running/waiting actionable run for one step (`true` if work executed).
    pub fn tick_once(&mut self, now_ms: u64) -> Result<bool, HarnessError> {
        let Some(rec) = self.store.next_actionable_run()? else {
            return Ok(false);
        };
        let _ = self.step_run(&rec.run_id, now_ms)?;
        Ok(true)
    }

    /// Drives a specific `run_id` until it becomes terminal or pauses on a pending `L2` approval.
    pub fn run_until_settled(
        &mut self,
        run_id: &str,
        max_ticks: u32,
        now_ms_fn: fn() -> u64,
    ) -> Result<HarnessRunRecord, HarnessError> {
        let mut latest = self.store.load_run(run_id)?;
        for _ in 0..max_ticks {
            if latest.status.is_terminal() {
                break;
            }
            latest = self.step_run(run_id, now_ms_fn())?;
            if latest.status.is_terminal()
                || matches!(latest.status, HarnessRunStatus::WaitingApproval { .. })
            {
                break;
            }
        }
        Ok(latest)
    }
}
