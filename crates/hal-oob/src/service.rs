use hal_audit::{read_records_from_seq, verify_file, AuditError, VerifyReport};
use hal_bus::BusClient;
use hal_os_hal::{HalOsError, WorkspaceBackend};
use hal_proto::wire::{BusRequest, BusResponse};
use hal_proto::{
    is_valid_agent_id, is_valid_run_id, random_hex_bytes, AgentStatusEntry, AuditRecord,
    HarnessRunRecord, HarnessRunStatus, PendingApproval, ResourceLease, SystemMode,
    GENESIS_PREV_HASH,
};
use hal_workspace::LocalDirWorkspaceBackend;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum OobError {
    Io(io::Error),
    Audit(AuditError),
    Workspace(HalOsError),
    Bus { code: String, reason: String },
    InvalidConfig { code: &'static str, reason: String },
}

impl fmt::Display for OobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "OOB I/O error: {e}"),
            Self::Audit(e) => write!(f, "OOB audit error: {e}"),
            Self::Workspace(e) => write!(f, "OOB workspace error: {e}"),
            Self::Bus { code, reason } => write!(f, "hal-bus error ({code}): {reason}"),
            Self::InvalidConfig { code, reason } => write!(f, "{code}: {reason}"),
        }
    }
}

impl std::error::Error for OobError {}

impl From<io::Error> for OobError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<AuditError> for OobError {
    fn from(value: AuditError) -> Self {
        Self::Audit(value)
    }
}

impl From<HalOsError> for OobError {
    fn from(value: HalOsError) -> Self {
        Self::Workspace(value)
    }
}

/// High-level out-of-band status snapshot presented on `mgmt0` and `halctl status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OobStatusSummary {
    pub system_mode: SystemMode,
    pub agent_count: usize,
    pub frozen_count: usize,
    pub pending_approval_count: usize,
    pub audit_records: u64,
    pub audit_head_hash: String,
}

/// Out-of-band controller client mediating human sovereignty actions over `oob.sock`,
/// read-only `hal-audit` verification, and dual-snapshot workspace rollback.
#[derive(Debug, Clone)]
pub struct OobController {
    bus_oob_socket: PathBuf,
    audit_path: PathBuf,
    runs_dir: Option<PathBuf>,
}

impl OobController {
    #[must_use]
    pub fn new(bus_oob_socket: impl AsRef<Path>, audit_path: impl AsRef<Path>) -> Self {
        Self {
            bus_oob_socket: bus_oob_socket.as_ref().to_path_buf(),
            audit_path: audit_path.as_ref().to_path_buf(),
            runs_dir: None,
        }
    }

    #[must_use]
    pub fn with_runs_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.runs_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    #[must_use]
    pub fn runs_dir(&self) -> Option<&Path> {
        self.runs_dir.as_deref()
    }

    #[must_use]
    pub fn bus_oob_socket(&self) -> &Path {
        &self.bus_oob_socket
    }

    #[must_use]
    pub fn audit_path(&self) -> &Path {
        &self.audit_path
    }

    fn call_bus(&self, req: &BusRequest) -> Result<BusResponse, OobError> {
        let mut client = BusClient::connect(&self.bus_oob_socket)?;
        let resp = client.call(req)?;
        if let BusResponse::Error { code, reason } = resp {
            return Err(OobError::Bus { code, reason });
        }
        Ok(resp)
    }

    pub fn status(&self) -> Result<OobStatusSummary, OobError> {
        let (agents, system_mode) = self.list_agents()?;
        let approvals = self.list_approvals()?;
        let frozen_count = agents.iter().filter(|a| a.frozen_reason.is_some()).count();
        let pending_approval_count = approvals
            .iter()
            .filter(|a| a.status == hal_proto::ApprovalStatus::Pending)
            .count();

        let (audit_records, audit_head_hash) = if self.audit_path.exists() {
            let rpt = verify_file(&self.audit_path)?;
            (rpt.record_count, rpt.head_hash)
        } else {
            (0, GENESIS_PREV_HASH.to_string())
        };

        Ok(OobStatusSummary {
            system_mode,
            agent_count: agents.len(),
            frozen_count,
            pending_approval_count,
            audit_records,
            audit_head_hash,
        })
    }

    pub fn list_agents(&self) -> Result<(Vec<AgentStatusEntry>, SystemMode), OobError> {
        match self.call_bus(&BusRequest::ListAgents)? {
            BusResponse::AgentList {
                agents,
                system_mode,
            } => Ok((agents, system_mode)),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn freeze_agent(&self, agent_id: &str, reason: &str) -> Result<String, OobError> {
        match self.call_bus(&BusRequest::FreezeAgent {
            target_agent_id: agent_id.to_string(),
            reason: reason.to_string(),
        })? {
            BusResponse::AgentFrozen { agent_id, .. } => Ok(agent_id),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn unfreeze_agent(&self, agent_id: &str) -> Result<String, OobError> {
        match self.call_bus(&BusRequest::UnfreezeAgent {
            target_agent_id: agent_id.to_string(),
        })? {
            BusResponse::AgentUnfrozen { agent_id } => Ok(agent_id),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn revoke_agent(&self, agent_id: &str, reason: &str) -> Result<String, OobError> {
        match self.call_bus(&BusRequest::RevokeAgent {
            target_agent_id: agent_id.to_string(),
            reason: reason.to_string(),
        })? {
            BusResponse::AgentRevoked { agent_id, .. } => Ok(agent_id),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn set_mode(&self, mode: SystemMode, reason: &str) -> Result<SystemMode, OobError> {
        match self.call_bus(&BusRequest::SetSystemMode {
            mode,
            reason: reason.to_string(),
        })? {
            BusResponse::ModeUpdated { mode } => Ok(mode),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn list_approvals(&self) -> Result<Vec<PendingApproval>, OobError> {
        match self.call_bus(&BusRequest::ListPendingApprovals)? {
            BusResponse::PendingApprovals { approvals } => Ok(approvals),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn resolve_approval(
        &self,
        approval_id: &str,
        approve: bool,
        note: &str,
        now_ms: u64,
    ) -> Result<PendingApproval, OobError> {
        match self.call_bus(&BusRequest::ResolveApproval {
            approval_id: approval_id.to_string(),
            approve,
            note: note.to_string(),
            now_ms,
        })? {
            BusResponse::ApprovalResolved { approval } => Ok(*approval),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn preempt_lease(
        &self,
        resource_path: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<(ResourceLease, Option<String>), OobError> {
        match self.call_bus(&BusRequest::AcquireLease {
            resource_path: resource_path.to_string(),
            priority: u8::MAX,
            ttl_ms,
            now_ms,
            is_oob: true,
        })? {
            BusResponse::LeaseGranted {
                lease,
                preempted_lease_id,
            } => Ok((lease, preempted_lease_id)),
            BusResponse::LeaseDenied { code, reason } => Err(OobError::Bus { code, reason }),
            other => Err(unexpected_bus(other)),
        }
    }

    pub fn verify_audit(&self) -> Result<VerifyReport, OobError> {
        Ok(verify_file(&self.audit_path)?)
    }

    pub fn read_audit_records(&self, after_seq: u64) -> Result<Vec<AuditRecord>, OobError> {
        Ok(read_records_from_seq(&self.audit_path, after_seq)?)
    }

    /// Atomically rolls back BOTH workspace files and AI episodic memory for an agent episode.
    pub fn rollback_agent_workspace(
        &self,
        workspace_root: impl AsRef<Path>,
        agent_id: &str,
        episode_id: &str,
        tag: &str,
    ) -> Result<(), OobError> {
        let backend = LocalDirWorkspaceBackend::new(workspace_root)?;
        // Validate leaf paths through backend helpers before building dataset identifiers
        let _ = backend.episode_workspace_dir(agent_id, episode_id)?;
        let _ = backend.episode_memory_dir(agent_id, episode_id)?;
        let ws_ds = format!("halpool/workspaces/active/{agent_id}/{episode_id}");
        let mem_ds = format!("halpool/memory/active/{agent_id}/{episode_id}");
        backend.rollback_dual_snapshot(&ws_ds, &mem_ds, tag)?;
        Ok(())
    }

    pub fn list_runs(&self) -> Result<Vec<HarnessRunRecord>, OobError> {
        let Some(ref dir) = self.runs_dir else {
            return Ok(Vec::new());
        };
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut runs = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".json") || name.ends_with(".transcript.json") {
                continue;
            }
            if !path.is_file() {
                continue;
            }
            let raw = std::fs::read_to_string(&path)?;
            if let Ok(rec) = serde_json::from_str::<HarnessRunRecord>(&raw) {
                runs.push(rec);
            }
        }
        runs.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.run_id.cmp(&b.run_id))
        });
        Ok(runs)
    }

    pub fn get_run(&self, run_id: &str) -> Result<HarnessRunRecord, OobError> {
        if !is_valid_run_id(run_id) {
            return Err(OobError::InvalidConfig {
                code: "INVALID_RUN_ID",
                reason: format!("invalid run_id '{run_id}'"),
            });
        }
        let dir = self.runs_dir.as_deref().ok_or_else(|| OobError::InvalidConfig {
            code: "RUNS_DIR_UNCONFIGURED",
            reason: "runs_dir is not configured on OobController".to_string(),
        })?;
        let path = dir.join(format!("{run_id}.json"));
        if !path.exists() {
            return Err(OobError::InvalidConfig {
                code: "RUN_NOT_FOUND",
                reason: format!("run '{run_id}' not found"),
            });
        }
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str(&raw).map_err(|e| OobError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))
    }

    pub fn submit_run(
        &self,
        agent_id: &str,
        prompt: &str,
        episode_id: Option<&str>,
        max_steps: u32,
        now_ms: u64,
    ) -> Result<HarnessRunRecord, OobError> {
        if !is_valid_agent_id(agent_id) {
            return Err(OobError::InvalidConfig {
                code: "INVALID_AGENT_ID",
                reason: format!("invalid agent_id '{agent_id}'"),
            });
        }
        if prompt.trim().is_empty() {
            return Err(OobError::InvalidConfig {
                code: "EMPTY_PROMPT",
                reason: "run prompt cannot be empty".to_string(),
            });
        }
        if max_steps == 0 {
            return Err(OobError::InvalidConfig {
                code: "INVALID_MAX_STEPS",
                reason: "max_steps must be greater than zero".to_string(),
            });
        }
        let dir = self.runs_dir.as_deref().ok_or_else(|| OobError::InvalidConfig {
            code: "RUNS_DIR_UNCONFIGURED",
            reason: "runs_dir is not configured".to_string(),
        })?;
        std::fs::create_dir_all(dir)?;
        let nonce = random_hex_bytes(3)?;
        let run_id = format!("run-{now_ms}-{nonce}");
        let ep = episode_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("ep_{run_id}"), str::to_string);
        let rec = HarnessRunRecord {
            run_id: run_id.clone(),
            parent_run_id: None,
            agent_id: agent_id.to_string(),
            episode_id: ep,
            prompt: prompt.to_string(),
            status: HarnessRunStatus::Queued,
            step_count: 0,
            max_steps,
            tool_calls_count: 0,
            taints: Default::default(),
            pending_approval_id: None,
            final_output: None,
            last_error: None,
            snapshot_tag: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        write_run_atomic(dir, &rec)?;
        Ok(rec)
    }

    pub fn cancel_run(
        &self,
        run_id: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HarnessRunRecord, OobError> {
        let mut rec = self.get_run(run_id)?;
        if rec.status.is_terminal() {
            return Err(OobError::InvalidConfig {
                code: "RUN_ALREADY_TERMINAL",
                reason: format!("run '{run_id}' is already {}", rec.status.as_label()),
            });
        }
        let dir = self.runs_dir.as_deref().ok_or_else(|| OobError::InvalidConfig {
            code: "RUNS_DIR_UNCONFIGURED",
            reason: "runs_dir is not configured".to_string(),
        })?;
        rec.status = HarnessRunStatus::Cancelled;
        rec.pending_approval_id = None;
        rec.last_error = Some(reason.to_string());
        rec.updated_at_ms = now_ms;
        write_run_atomic(dir, &rec)?;
        Ok(rec)
    }
}

fn write_run_atomic(dir: &Path, rec: &HarnessRunRecord) -> Result<(), OobError> {
    let json = serde_json::to_vec_pretty(rec)
        .map_err(|e| OobError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let target = dir.join(format!("{}.json", rec.run_id));
    let tmp = dir.join(format!(".{}.json.tmp-{}", rec.run_id, std::process::id()));
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

fn unexpected_bus(resp: BusResponse) -> OobError {
    OobError::Bus {
        code: "UNEXPECTED_BUS_RESPONSE".to_string(),
        reason: format!("unexpected bus response: {resp:?}"),
    }
}
