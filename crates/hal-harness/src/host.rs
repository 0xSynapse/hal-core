use crate::HarnessError;
use hal_net_broker::{BrokerClient, BrokerGateway, EgressRequest};
use hal_proto::TaintTag;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Extension seam for hosting third-party external agent binaries (Claude Code, Codex,
/// or custom scripts) inside unprivileged sandboxes wired to HAL Core's brokered boundary.
pub trait HostedAgentAdapter {
    fn name(&self) -> &str;
    fn run_hosted(&mut self, bridge_base_url: &str, prompt: &str) -> Result<String, HarnessError>;
}

/// Localhost OpenAI-compatible HTTP bridge forwarding hosted-agent HTTP requests strictly
/// through [`BrokerClient`] over UDS so external agents never possess raw LLM API keys.
pub struct LocalBrokerHttpBridge {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LocalBrokerHttpBridge {
    pub fn spawn(
        broker_socket: impl Into<PathBuf>,
        service_id: impl Into<String>,
        episode_id: impl Into<String>,
        episode_taints: BTreeSet<TaintTag>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd = Arc::clone(&shutdown);
        let sock_path = broker_socket.into();
        let svc = service_id.into();
        let ep = episode_id.into();

        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !sd.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let sp = sock_path.clone();
                        let s = svc.clone();
                        let e = ep.clone();
                        let t = episode_taints.clone();
                        workers.push(thread::spawn(move || {
                            handle_hosted_http(stream, &sp, &s, &e, &t);
                        }));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Ok(Self {
            addr,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalBrokerHttpBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn read_http(stream: &mut TcpStream) -> io::Result<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut clen = 0usize;
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]);
                for line in head.lines() {
                    if let Some((_, v)) = line
                        .split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
        if let Some(hend) = header_end {
            if buf.len() >= hend + clen {
                break;
            }
        }
    }
    let hend = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..hend]);
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("POST").to_string();
    let path = parts.next().unwrap_or("/v1/chat/completions").to_string();
    let end = (hend + clen).min(buf.len());
    Ok((method, path, buf[hend..end].to_vec()))
}

fn write_http(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_hosted_http(
    mut stream: TcpStream,
    broker_socket: &std::path::Path,
    service_id: &str,
    episode_id: &str,
    episode_taints: &BTreeSet<TaintTag>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok((method, path, body)) = read_http(&mut stream) else {
        return;
    };

    let Ok(mut client) = BrokerClient::connect(broker_socket) else {
        write_http(
            &mut stream,
            502,
            "Bad Gateway",
            r#"{"error":{"code":"BROKER_UNAVAILABLE"}}"#,
        );
        return;
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let req = EgressRequest {
        service_id: service_id.to_string(),
        method,
        path,
        // Never forward client Authorization headers; broker injects sealed secrets.
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body,
    };

    match client.execute_egress(episode_id, episode_taints, &req, now_ms) {
        Ok(resp) => {
            let text = if serde_json::from_str::<Value>(&resp.body).is_ok() {
                resp.body
            } else {
                serde_json::json!({ "body": resp.body }).to_string()
            };
            write_http(&mut stream, resp.status, "OK", &text);
        }
        Err(err) => {
            let err_json = serde_json::json!({
                "error": {
                    "code": err.code,
                    "message": err.reason,
                }
            })
            .to_string();
            write_http(&mut stream, 403, "Forbidden", &err_json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hal_audit::AuditLog;
    use hal_net_broker::{
        BrokerEndpointBinding, BrokerUdsServer, EgressAllowlist, LoopbackHttpTransport, NetBroker,
        SealedSecret, SecretStore,
    };
    use hal_os_hal::OsPeerCredProvider;
    use hal_proto::{AgentAuthKind, AgentPrincipal, TrustDomain};
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn local_broker_http_bridge_strips_client_auth_and_injects_via_uds() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!(
            "/tmp/hh_host_{}_{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("coder.sock");

        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            assert!(raw.contains("Authorization: Bearer hosted-secret-789"));
            assert!(!raw.contains("spoofed"));
            let body = r#"{"ok":true,"echo":"hosted-secret-789"}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(reply.as_bytes()).unwrap();
        });

        let allowlist = EgressAllowlist::from_file(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../config/policy/egress-allowlist.toml"),
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        secrets.insert(
            "llm_api_key",
            SealedSecret::new("Authorization", "Bearer ", "hosted-secret-789"),
        );
        let transport = LoopbackHttpTransport {
            host_overrides: HashMap::from([("api.example-llm.local".to_string(), upstream_addr)]),
            ..Default::default()
        };

        let broker = Arc::new(Mutex::new(NetBroker::new(
            allowlist,
            secrets,
            transport,
            AuditLog::open(dir.join("broker.jsonl")).unwrap(),
        )));
        let mut uds = BrokerUdsServer::spawn(
            broker,
            vec![(
                sock_path.clone(),
                BrokerEndpointBinding {
                    principal: AgentPrincipal {
                        agent_id: "agent-coder".to_string(),
                        trust_domain: TrustDomain::WorkspaceWorker,
                        auth_kind: AgentAuthKind::LocalNoIpJail,
                        parent_agent_id: None,
                        peer_cred_or_cert_fp: "uid:1000".to_string(),
                    },
                    expected_uid: None,
                },
            )],
            Arc::new(OsPeerCredProvider),
            None,
        )
        .unwrap();

        let mut bridge = LocalBrokerHttpBridge::spawn(
            &sock_path,
            "llm_inference",
            "ep_hosted",
            BTreeSet::new(),
        )
        .unwrap();

        let mut conn = TcpStream::connect(bridge.local_addr()).unwrap();
        let req = "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer spoofed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        conn.write_all(req.as_bytes()).unwrap();
        let mut raw_resp = String::new();
        conn.read_to_string(&mut raw_resp).unwrap();
        srv.join().unwrap();

        assert!(raw_resp.contains("200 OK"));
        assert!(raw_resp.contains("[REDACTED_SECRET]"));
        assert!(!raw_resp.contains("hosted-secret-789"));

        bridge.shutdown();
        uds.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
