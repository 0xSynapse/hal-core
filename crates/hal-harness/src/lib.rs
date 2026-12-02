//! Layer 3 unprivileged Zero-Trust Agent Runtime Harness (`hal-harness`).
//!
//! Runs OpenAI-compatible multi-turn `tool_calls` loops strictly over `hal-bus` (UDS)
//! and `hal-net-broker` (UDS), supporting `L2` approval suspend/resume, monotonic
//! capability delegation (`delegate_token`), untrusted MCP client tainting, and
//! keyless BYO-agent HTTP bridging while keeping the control plane deterministic.

use hal_net_broker::BrokerError;
use std::fmt;
use std::io;

pub mod host;
pub mod llm;
pub mod mcp_client;
pub mod runner;
pub mod store;
pub mod tools;

pub use host::{HostedAgentAdapter, LocalBrokerHttpBridge};
pub use llm::{
    chat_with_tools, compact_messages, ChatMessage, LlmConfig, LlmTurnResponse, ToolCall,
    ToolSchema,
};
pub use mcp_client::{McpToolInfo, StdioMcpClient};
pub use runner::{AgentEndpointConfig, HarnessConfig, HarnessRunner};
pub use store::{PendingToolSuspend, RunStore, RunTranscript};
pub use tools::{builtin_tool_schemas, collect_tool_schemas, execute_tool, ToolContext, ToolOutcome};

#[derive(Debug)]
pub enum HarnessError {
    Io(io::Error),
    Json(serde_json::Error),
    Bus { code: String, reason: String },
    Broker(BrokerError),
    Llm(String),
    Mcp(String),
    InvalidInput(String),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "harness I/O error: {e}"),
            Self::Json(e) => write!(f, "harness JSON error: {e}"),
            Self::Bus { code, reason } => write!(f, "hal-bus error ({code}): {reason}"),
            Self::Broker(e) => write!(f, "hal-net-broker error: {e}"),
            Self::Llm(msg) => write!(f, "harness LLM error: {msg}"),
            Self::Mcp(msg) => write!(f, "harness MCP client error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "harness input error: {msg}"),
        }
    }
}

impl std::error::Error for HarnessError {}

impl From<io::Error> for HarnessError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for HarnessError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<BrokerError> for HarnessError {
    fn from(value: BrokerError) -> Self {
        Self::Broker(value)
    }
}
