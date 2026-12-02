//! Unix Domain Socket proxy server (`BrokerUdsServer`), `PeerCred`-verified
//! client (`BrokerClient`), and transport-neutral [`BrokerGateway`] trait.

use crate::broker::{BrokerError, EgressRequest, EgressResponse, NetBroker};
use crate::transport::EgressTransport;
use hal_os_hal::PeerCredProvider;
use hal_proto::wire::{read_frame, write_frame, BusRequest, BusResponse};
use hal_proto::{AgentPrincipal, TaintTag};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Framed request sent over UDS from an unprivileged cognitive process to `hal-net-broker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum BrokerWireRequest {
    Ping,
    Execute {
        episode_id: String,
        #[serde(default)]
        episode_taints: BTreeSet<TaintTag>,
        request: EgressRequest,
        now_ms: u64,
    },
}

/// Framed response returned by `hal-net-broker --serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum BrokerWireResponse {
    Pong { agent_id: String },
    Executed { response: EgressResponse },
    Error { code: String, reason: String },
}

/// Kernel peer binding mapped to a single per-agent `hal-net-broker` UDS endpoint.
#[derive(Debug, Clone)]
pub struct BrokerEndpointBinding {
    pub principal: AgentPrincipal,
    pub expected_uid: Option<u32>,
}

/// Transport-neutral abstraction allowing callers (such as `hal-harness`) to execute
/// egress requests either through a remote UDS `hal-net-broker` daemon or in-process.
pub trait BrokerGateway {
    fn execute_egress(
        &mut self,
        episode_id: &str,
        episode_taints: &BTreeSet<TaintTag>,
        req: &EgressRequest,
        now_ms: u64,
    ) -> Result<EgressResponse, BrokerError>;
}

/// Synchronous Unix Domain Socket client for invoking `hal-net-broker --serve`.
pub struct BrokerClient {
    stream: UnixStream,
}

impl BrokerClient {
    pub fn connect(socket_path: impl AsRef<Path>) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        Ok(Self { stream })
    }

    pub fn ping(&mut self) -> Result<String, BrokerError> {
        write_frame(&mut self.stream, &BrokerWireRequest::Ping).map_err(|e| BrokerError {
            code: "BROKER_IO_ERROR",
            reason: format!("broker UDS write failed: {e}"),
        })?;
        let resp: BrokerWireResponse =
            read_frame(&mut self.stream).map_err(|e| BrokerError {
                code: "BROKER_IO_ERROR",
                reason: format!("broker UDS read failed: {e}"),
            })?;
        match resp {
            BrokerWireResponse::Pong { agent_id } => Ok(agent_id),
            BrokerWireResponse::Error { code, reason } => Err(BrokerError {
                code: static_broker_code(&code),
                reason,
            }),
            other => Err(BrokerError {
                code: "BROKER_PROTOCOL_ERROR",
                reason: format!("unexpected ping response: {other:?}"),
            }),
        }
    }

    pub fn execute(
        &mut self,
        episode_id: &str,
        episode_taints: &BTreeSet<TaintTag>,
        request: &EgressRequest,
        now_ms: u64,
    ) -> Result<EgressResponse, BrokerError> {
        let wire_req = BrokerWireRequest::Execute {
            episode_id: episode_id.to_string(),
            episode_taints: episode_taints.clone(),
            request: request.clone(),
            now_ms,
        };
        write_frame(&mut self.stream, &wire_req).map_err(|e| BrokerError {
            code: "BROKER_IO_ERROR",
            reason: format!("broker UDS write failed: {e}"),
        })?;
        let resp: BrokerWireResponse =
            read_frame(&mut self.stream).map_err(|e| BrokerError {
                code: "BROKER_IO_ERROR",
                reason: format!("broker UDS read failed: {e}"),
            })?;
        match resp {
            BrokerWireResponse::Executed { response } => Ok(response),
            BrokerWireResponse::Error { code, reason } => Err(BrokerError {
                code: static_broker_code(&code),
                reason,
            }),
            other => Err(BrokerError {
                code: "BROKER_PROTOCOL_ERROR",
                reason: format!("unexpected execute response: {other:?}"),
            }),
        }
    }
}

impl BrokerGateway for BrokerClient {
    fn execute_egress(
        &mut self,
        episode_id: &str,
        episode_taints: &BTreeSet<TaintTag>,
        req: &EgressRequest,
        now_ms: u64,
    ) -> Result<EgressResponse, BrokerError> {
        self.execute(episode_id, episode_taints, req, now_ms)
    }
}

/// In-process [`BrokerGateway`] adapter wrapping an owned or mutable [`NetBroker`] reference.
pub struct InProcessBrokerGateway<'a, T: EgressTransport> {
    pub broker: &'a mut NetBroker<T>,
    pub principal: AgentPrincipal,
}

impl<T: EgressTransport> BrokerGateway for InProcessBrokerGateway<'_, T> {
    fn execute_egress(
        &mut self,
        episode_id: &str,
        episode_taints: &BTreeSet<TaintTag>,
        req: &EgressRequest,
        now_ms: u64,
    ) -> Result<EgressResponse, BrokerError> {
        self.broker
            .execute(&self.principal, episode_id, episode_taints, req, now_ms)
    }
}

const fn static_broker_code(code: &str) -> &'static str {
    let b = code.as_bytes();
    match b {
        b"TAINT_EXFIL_BLOCKED" => "TAINT_EXFIL_BLOCKED",
        b"CREDENTIAL_HEADER_FORBIDDEN" => "CREDENTIAL_HEADER_FORBIDDEN",
        b"ALLOWLIST_DENIED" => "ALLOWLIST_DENIED",
        b"DLP_SECRET_LEAK_BLOCKED" => "DLP_SECRET_LEAK_BLOCKED",
        b"SECRET_UNAVAILABLE" => "SECRET_UNAVAILABLE",
        b"AGENT_EGRESS_BUDGET_EXCEEDED" => "AGENT_EGRESS_BUDGET_EXCEEDED",
        b"UPSTREAM_TRANSPORT_ERROR" => "UPSTREAM_TRANSPORT_ERROR",
        b"BROKER_IO_ERROR" => "BROKER_IO_ERROR",
        b"BROKER_PROTOCOL_ERROR" => "BROKER_PROTOCOL_ERROR",
        _ => "BROKER_DENIED",
    }
}

/// Running multi-endpoint `hal-net-broker` UDS server handle; shuts down cleanly on drop.
pub struct BrokerUdsServerHandle {
    shutdown: Arc<AtomicBool>,
    accept_threads: Vec<JoinHandle<()>>,
    socket_paths: Vec<PathBuf>,
}

impl BrokerUdsServerHandle {
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for h in self.accept_threads.drain(..) {
            let _ = h.join();
        }
        for path in &self.socket_paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for BrokerUdsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Multi-endpoint Unix Domain Socket server wrapping [`NetBroker`] with per-socket
/// kernel `PeerCred` binding and optional authoritative `hal-bus` taint querying.
pub struct BrokerUdsServer;

impl BrokerUdsServer {
    pub fn spawn<T: EgressTransport + 'static, P: PeerCredProvider + 'static>(
        broker: Arc<Mutex<NetBroker<T>>>,
        endpoints: Vec<(PathBuf, BrokerEndpointBinding)>,
        cred_provider: Arc<P>,
        bus_taint_socket: Option<PathBuf>,
    ) -> io::Result<BrokerUdsServerHandle> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut accept_threads = Vec::with_capacity(endpoints.len());
        let mut socket_paths = Vec::with_capacity(endpoints.len());

        for (sock_path, binding) in endpoints {
            if let Some(parent) = sock_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            if sock_path.exists() {
                std::fs::remove_file(&sock_path)?;
            }
            let listener = UnixListener::bind(&sock_path)?;
            listener.set_nonblocking(true)?;
            socket_paths.push(sock_path);

            let br = Arc::clone(&broker);
            let sd = Arc::clone(&shutdown);
            let cp = Arc::clone(&cred_provider);
            let bts = bus_taint_socket.clone();

            let handle = thread::spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !sd.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let br_c = Arc::clone(&br);
                            let bind_c = binding.clone();
                            let cp_c = Arc::clone(&cp);
                            let sd_c = Arc::clone(&sd);
                            let bts_c = bts.clone();
                            workers.push(thread::spawn(move || {
                                handle_connection(
                                    stream,
                                    &bind_c,
                                    &*cp_c,
                                    &br_c,
                                    bts_c.as_deref(),
                                    &sd_c,
                                );
                            }));
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => {
                            eprintln!("hal-net-broker listener accept error: {e}");
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            });
            accept_threads.push(handle);
        }

        Ok(BrokerUdsServerHandle {
            shutdown,
            accept_threads,
            socket_paths,
        })
    }
}

fn query_bus_episode_taints(
    bus_socket: &Path,
    agent_id: &str,
    episode_id: &str,
) -> Result<BTreeSet<TaintTag>, BrokerError> {
    let mut stream = UnixStream::connect(bus_socket).map_err(|e| BrokerError {
        code: "BROKER_IO_ERROR",
        reason: format!(
            "failed to query hal-bus taint socket '{}': {e}",
            bus_socket.display()
        ),
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let req = BusRequest::GetEpisodeTaints {
        agent_id: agent_id.to_string(),
        episode_id: episode_id.to_string(),
    };
    write_frame(&mut stream, &req).map_err(|e| BrokerError {
        code: "BROKER_IO_ERROR",
        reason: format!("failed to send GetEpisodeTaints to hal-bus: {e}"),
    })?;
    let resp: BusResponse = read_frame(&mut stream).map_err(|e| BrokerError {
        code: "BROKER_IO_ERROR",
        reason: format!("failed to read GetEpisodeTaints response from hal-bus: {e}"),
    })?;
    match resp {
        BusResponse::EpisodeTaints { taints, .. } => Ok(taints),
        BusResponse::Error { code, reason } => Err(BrokerError {
            code: "BROKER_DENIED",
            reason: format!("hal-bus taint lookup failed ({code}): {reason}"),
        }),
        other => Err(BrokerError {
            code: "BROKER_PROTOCOL_ERROR",
            reason: format!("unexpected hal-bus taint response: {other:?}"),
        }),
    }
}

fn handle_connection<T: EgressTransport>(
    mut stream: UnixStream,
    binding: &BrokerEndpointBinding,
    cred_provider: &dyn PeerCredProvider,
    broker: &Arc<Mutex<NetBroker<T>>>,
    bus_taint_socket: Option<&Path>,
    shutdown: &AtomicBool,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Ok(cred) = cred_provider.peer_cred(&stream) else {
        return;
    };
    if let Some(expected_uid) = binding.expected_uid {
        if cred.uid != expected_uid {
            return;
        }
    }

    let mut principal = binding.principal.clone();
    principal.peer_cred_or_cert_fp = cred.fingerprint();

    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    while !shutdown.load(Ordering::Relaxed) {
        let req: BrokerWireRequest = match read_frame(&mut stream) {
            Ok(r) => r,
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };

        let resp = match req {
            BrokerWireRequest::Ping => BrokerWireResponse::Pong {
                agent_id: principal.agent_id.clone(),
            },
            BrokerWireRequest::Execute {
                episode_id,
                mut episode_taints,
                request,
                now_ms,
            } => {
                if let Some(bus_sock) = bus_taint_socket {
                    match query_bus_episode_taints(bus_sock, &principal.agent_id, &episode_id) {
                        Ok(auth_taints) => episode_taints.extend(auth_taints),
                        Err(err) => {
                            let err_resp = BrokerWireResponse::Error {
                                code: err.code.to_string(),
                                reason: err.reason,
                            };
                            if write_frame(&mut stream, &err_resp).is_err() {
                                break;
                            }
                            continue;
                        }
                    }
                }
                let result = {
                    let mut guard = broker.lock().expect("NetBroker mutex poisoned");
                    guard.execute(&principal, &episode_id, &episode_taints, &request, now_ms)
                };
                match result {
                    Ok(response) => BrokerWireResponse::Executed { response },
                    Err(err) => BrokerWireResponse::Error {
                        code: err.code.to_string(),
                        reason: err.reason,
                    },
                }
            }
        };

        if write_frame(&mut stream, &resp).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::EgressAllowlist;
    use crate::secrets::{SealedSecret, SecretStore};
    use crate::transport::LoopbackHttpTransport;
    use hal_audit::AuditLog;
    use hal_os_hal::OsPeerCredProvider;
    use hal_proto::{AgentAuthKind, TrustDomain};
    use std::io::Write;
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn uds_broker_injects_secret_scrubs_reply_and_blocks_lethal_trifecta() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!(
            "/tmp/hb_uds_{}_{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("coder.sock");
        let audit_path = dir.join("broker.jsonl");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = std::io::Read::read(&mut sock, &mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            assert!(raw.contains("Authorization: Bearer uds-sealed-token-xyz"));
            let body = r#"{"ok":true,"echo":"uds-sealed-token-xyz"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.shutdown(std::net::Shutdown::Write);
        });

        let allowlist = EgressAllowlist::from_file(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policy/egress-allowlist.toml"),
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        secrets.insert(
            "ship_status_token",
            SealedSecret::new("Authorization", "Bearer ", "uds-sealed-token-xyz"),
        );
        let mut transport = LoopbackHttpTransport::default();
        transport
            .host_overrides
            .insert("status.ship.local".to_string(), upstream_addr);

        let broker = Arc::new(Mutex::new(NetBroker::new(
            allowlist,
            secrets,
            transport,
            AuditLog::open(&audit_path).unwrap(),
        )));
        let mut handle = BrokerUdsServer::spawn(
            broker,
            vec![(
                sock_path.clone(),
                BrokerEndpointBinding {
                    principal: AgentPrincipal {
                        agent_id: "agent-coder".to_string(),
                        trust_domain: TrustDomain::WorkspaceWorker,
                        auth_kind: AgentAuthKind::LocalNoIpJail,
                        parent_agent_id: None,
                        peer_cred_or_cert_fp: "unbound".to_string(),
                    },
                    expected_uid: None,
                },
            )],
            Arc::new(OsPeerCredProvider),
            None,
        )
        .unwrap();

        let mut client = BrokerClient::connect(&sock_path).unwrap();
        assert_eq!(client.ping().unwrap(), "agent-coder");

        let resp = client
            .execute_egress(
                "ep_uds_1",
                &BTreeSet::new(),
                &EgressRequest {
                    service_id: "ship_status_api".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/telemetry".to_string(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    body: br#"{"temp":22}"#.to_vec(),
                },
                1_000,
            )
            .unwrap();
        srv.join().unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("[REDACTED_SECRET]"));
        assert!(!resp.body.contains("uds-sealed-token-xyz"));

        let blocked = client
            .execute_egress(
                "ep_uds_trifecta",
                &BTreeSet::from([TaintTag::PrivateVault, TaintTag::UntrustedWeb]),
                &EgressRequest {
                    service_id: "ship_status_api".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/telemetry".to_string(),
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                },
                1_001,
            )
            .unwrap_err();
        assert_eq!(blocked.code, "TAINT_EXFIL_BLOCKED");

        handle.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
