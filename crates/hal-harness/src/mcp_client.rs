use crate::HarnessError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// Metadata describing one tool exposed by an external stdio MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_params")]
    pub input_schema: Value,
}

fn default_params() -> Value {
    json!({"type": "object"})
}

/// Minimal stdlib JSON-RPC 2.0 stdio MCP client enabling `hal-harness` to host
/// untrusted external tool servers inside isolated processes and taint their results.
pub struct StdioMcpClient {
    server_name: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
}

impl StdioMcpClient {
    pub fn spawn(
        server_name: impl Into<String>,
        program: &str,
        args: &[&str],
    ) -> Result<Self, HarnessError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HarnessError::Mcp("failed to capture MCP child stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HarnessError::Mcp("failed to capture MCP child stdout".to_string()))?;

        let mut client = Self {
            server_name: server_name.into(),
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: AtomicU64::new(1),
        };
        let _ = client.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "hal-harness", "version": "0.1.0" },
                "capabilities": {}
            }),
        )?;
        client.notify("notifications/initialized", json!({}))?;
        Ok(client)
    }

    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), HarnessError> {
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, HarnessError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;

        let mut raw = String::new();
        loop {
            raw.clear();
            let n = self.stdout.read_line(&mut raw)?;
            if n == 0 {
                return Err(HarnessError::Mcp(format!(
                    "MCP server '{}' exited unexpectedly while waiting for '{method}'",
                    self.server_name
                )));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed)?;
            if val.get("id").and_then(|v| v.as_u64()) != Some(id) {
                continue;
            }
            if let Some(err) = val.get("error") {
                return Err(HarnessError::Mcp(format!(
                    "MCP '{}' error on '{method}': {err}",
                    self.server_name
                )));
            }
            return Ok(val.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    pub fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, HarnessError> {
        let res = self.request("tools/list", json!({}))?;
        let arr = res
            .get("tools")
            .and_then(|v| v.as_array())
            .ok_or_else(|| HarnessError::Mcp("tools/list missing 'tools' array".to_string()))?;
        let mut out = Vec::with_capacity(arr.len());
        for t in arr {
            let name = t
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::Mcp("MCP tool missing 'name'".to_string()))?
                .to_string();
            let description = t
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let input_schema = t
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(default_params);
            out.push(McpToolInfo {
                name,
                description,
                input_schema,
            });
        }
        Ok(out)
    }

    pub fn call_tool(&mut self, tool_name: &str, arguments: Value) -> Result<Value, HarnessError> {
        self.request(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_mcp_client_initialize_list_and_call_roundtrip() {
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"web_fetch","description":"Fetch summary","inputSchema":{"type":"object"}}]}}'
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"untrusted snippet"}]}}'
      ;;
  esac
done
"#;
        let mut client = StdioMcpClient::spawn("mock-web", "sh", &["-c", script]).unwrap();
        let tools = client.list_tools().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "web_fetch");

        let res = client.call_tool("web_fetch", json!({"url": "https://example.org"})).unwrap();
        assert_eq!(res["content"][0]["text"], "untrusted snippet");
    }
}
