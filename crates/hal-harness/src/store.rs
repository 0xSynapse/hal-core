use crate::llm::ChatMessage;
use crate::HarnessError;
use hal_proto::{is_valid_run_id, CapabilityToken, HarnessRunRecord, HarnessRunStatus};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Suspended `L2` tool call metadata stored alongside conversation transcript so the
/// run can resume seamlessly once `HAL Key` / `halctl` resolves the approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingToolSuspend {
    pub tool_call_id: String,
    pub tool_name: String,
    pub arguments: serde_json::Value,
    pub approval_id: String,
}

/// Persisted conversation transcript and suspension checkpoint for one harness run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunTranscript {
    pub messages: Vec<ChatMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_tool_call: Option<PendingToolSuspend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_token: Option<CapabilityToken>,
}

/// Atomic file-backed persistence store for [`HarnessRunRecord`] and [`RunTranscript`].
#[derive(Debug, Clone)]
pub struct RunStore {
    dir: PathBuf,
}

impl RunStore {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, HarnessError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn validate_id(run_id: &str) -> Result<(), HarnessError> {
        if !is_valid_run_id(run_id) {
            return Err(HarnessError::InvalidInput(format!(
                "invalid run_id '{run_id}'"
            )));
        }
        Ok(())
    }

    fn record_path(&self, run_id: &str) -> PathBuf {
        self.dir.join(format!("{run_id}.json"))
    }

    fn transcript_path(&self, run_id: &str) -> PathBuf {
        self.dir.join(format!("{run_id}.transcript.json"))
    }

    fn write_json_atomic<T: Serialize>(&self, path: &Path, val: &T) -> Result<(), HarnessError> {
        let bytes = serde_json::to_vec_pretty(val)?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("run.json");
        let tmp = self.dir.join(format!(".{fname}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn save_run(&self, rec: &HarnessRunRecord) -> Result<(), HarnessError> {
        Self::validate_id(&rec.run_id)?;
        std::fs::create_dir_all(&self.dir)?;
        let path = self.record_path(&rec.run_id);
        self.write_json_atomic(&path, rec)
    }

    pub fn load_run(&self, run_id: &str) -> Result<HarnessRunRecord, HarnessError> {
        Self::validate_id(run_id)?;
        let raw = std::fs::read_to_string(self.record_path(run_id))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_transcript(&self, run_id: &str, tx: &RunTranscript) -> Result<(), HarnessError> {
        Self::validate_id(run_id)?;
        std::fs::create_dir_all(&self.dir)?;
        let path = self.transcript_path(run_id);
        self.write_json_atomic(&path, tx)
    }

    pub fn load_transcript(&self, run_id: &str) -> Result<RunTranscript, HarnessError> {
        Self::validate_id(run_id)?;
        let path = self.transcript_path(run_id);
        if !path.exists() {
            return Ok(RunTranscript::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn enqueue_run(
        &self,
        rec: HarnessRunRecord,
        tx: RunTranscript,
    ) -> Result<HarnessRunRecord, HarnessError> {
        self.save_transcript(&rec.run_id, &tx)?;
        self.save_run(&rec)?;
        Ok(rec)
    }

    pub fn list_runs(&self) -> Result<Vec<HarnessRunRecord>, HarnessError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.')
                || !name.ends_with(".json")
                || name.ends_with(".transcript.json")
                || !path.is_file()
            {
                continue;
            }
            let raw = std::fs::read_to_string(&path)?;
            if let Ok(rec) = serde_json::from_str::<HarnessRunRecord>(&raw) {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.run_id.cmp(&b.run_id))
        });
        Ok(out)
    }

    pub fn next_actionable_run(&self) -> Result<Option<HarnessRunRecord>, HarnessError> {
        let runs = self.list_runs()?;
        // Prioritize Running -> Queued -> WaitingApproval
        for pred in [
            |r: &HarnessRunRecord| matches!(r.status, HarnessRunStatus::Running),
            |r: &HarnessRunRecord| matches!(r.status, HarnessRunStatus::Queued),
            |r: &HarnessRunRecord| matches!(r.status, HarnessRunStatus::WaitingApproval { .. }),
        ] {
            if let Some(found) = runs.iter().find(|r| pred(r)) {
                return Ok(Some(found.clone()));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn run_store_roundtrip_ordering_and_transcript_isolation() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hal_harness_store_{}_{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        let store = RunStore::new(&dir).unwrap();

        let rec = HarnessRunRecord {
            run_id: "run-unit-1".to_string(),
            parent_run_id: None,
            agent_id: "agent-vault".to_string(),
            episode_id: "ep_1".to_string(),
            prompt: "hello".to_string(),
            status: HarnessRunStatus::Queued,
            step_count: 0,
            max_steps: 5,
            tool_calls_count: 0,
            taints: BTreeSet::new(),
            pending_approval_id: None,
            final_output: None,
            last_error: None,
            snapshot_tag: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        let tx = RunTranscript {
            messages: vec![ChatMessage::user("hello")],
            pending_tool_call: None,
            delegated_token: None,
        };
        store.enqueue_run(rec.clone(), tx).unwrap();

        let listed = store.list_runs().unwrap();
        assert_eq!(listed, vec![rec.clone()]);
        assert_eq!(store.next_actionable_run().unwrap(), Some(rec));
        assert_eq!(store.load_transcript("run-unit-1").unwrap().messages.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
