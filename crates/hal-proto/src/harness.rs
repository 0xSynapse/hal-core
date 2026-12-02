//! Shared runtime state schema for Zero-Trust Agent Harness runs (`hal-harness`, `halctl`, `hal-oob`).

use crate::pairing::is_valid_agent_id;
use crate::types::TaintTag;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Lifecycle status of a persistent `hal-harness` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HarnessRunStatus {
    Queued,
    Running,
    WaitingApproval { approval_id: String },
    Completed,
    Failed,
    Cancelled,
    Frozen,
    RolledBack,
}

impl HarnessRunStatus {
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Running => "Running",
            Self::WaitingApproval { .. } => "WaitingApproval",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
            Self::Frozen => "Frozen",
            Self::RolledBack => "RolledBack",
        }
    }

    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Frozen | Self::RolledBack
        )
    }
}

/// Persistent checkpoint metadata for a single harness agent run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessRunRecord {
    pub run_id: String,
    pub parent_run_id: Option<String>,
    pub agent_id: String,
    pub episode_id: String,
    pub prompt: String,
    pub status: HarnessRunStatus,
    pub step_count: u32,
    pub max_steps: u32,
    pub tool_calls_count: u32,
    pub taints: BTreeSet<TaintTag>,
    pub pending_approval_id: Option<String>,
    pub final_output: Option<String>,
    pub last_error: Option<String>,
    pub snapshot_tag: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates a harness run identifier using the strict `agent_id` safe ASCII rules
/// (`1..=64` chars, starts with alphanumeric, allows `-`, `_`, `.`).
#[must_use]
pub fn is_valid_run_id(id: &str) -> bool {
    is_valid_agent_id(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_run_record_roundtrip_and_id_validation() {
        assert!(is_valid_run_id("run-vault-01"));
        assert!(is_valid_run_id("run_1.child"));
        assert!(!is_valid_run_id(""));
        assert!(!is_valid_run_id("../escape"));
        assert!(!is_valid_run_id("-leading-dash"));

        let rec = HarnessRunRecord {
            run_id: "run-vault-01".to_string(),
            parent_run_id: None,
            agent_id: "agent-vault".to_string(),
            episode_id: "ep_run_1".to_string(),
            prompt: "Summarize /vault/docs/secret_plan.txt safely".to_string(),
            status: HarnessRunStatus::WaitingApproval {
                approval_id: "appr_1".to_string(),
            },
            step_count: 2,
            max_steps: 12,
            tool_calls_count: 3,
            taints: BTreeSet::from([TaintTag::PrivateVault]),
            pending_approval_id: Some("appr_1".to_string()),
            final_output: None,
            last_error: None,
            snapshot_tag: Some("snap-run-1".to_string()),
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_001_000,
        };
        assert!(!rec.status.is_terminal());
        assert_eq!(rec.status.as_label(), "WaitingApproval");

        let json = serde_json::to_string_pretty(&rec).unwrap();
        let decoded: HarnessRunRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, rec);
    }
}
