use hal_audit::AuditLog;
use hal_net_broker::{
    BrokerEndpointBinding, BrokerUdsServer, CurlHttpsTransport, EgressAllowlist,
    LoopbackHttpTransport, NetBroker, SealedSecret, SecretStore,
};
use hal_os_hal::OsPeerCredProvider;
use hal_proto::{AgentAuthKind, AgentPrincipal, TrustDomain};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn take_arg(args: &[String], i: &mut usize) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("missing value after '{}'", args[*i]));
    }
    let val = args[*i + 1].clone();
    *i += 2;
    Ok(val)
}

fn load_env_map(path: &Path) -> Result<BTreeMap<String, String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("failed to stat secrets file '{}': {e}", path.display()))?
            .permissions()
            .mode();
        if (mode & 0o077) != 0 {
            return Err(format!(
                "secrets file '{}' has overly permissive mode {:03o}; require 0600",
                path.display(),
                mode & 0o777
            ));
        }
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read secrets file '{}': {e}", path.display()))?;
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim)
            .unwrap_or(trimmed);
        if let Some((k, v)) = body.split_once('=') {
            let val = v.trim();
            let unquoted = if val.len() >= 2
                && ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
            {
                &val[1..val.len() - 1]
            } else {
                val
            };
            map.insert(k.trim().to_string(), unquoted.to_string());
        }
    }
    Ok(map)
}

fn lookup_secret(env_name: &str, file_env: &BTreeMap<String, String>) -> Option<String> {
    if let Ok(val) = std::env::var(env_name) {
        let trimmed = val.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    file_env
        .get(env_name)
        .filter(|v| !v.trim().is_empty())
        .cloned()
}

fn load_secrets(
    allowlist: &EgressAllowlist,
    secrets_file: Option<&Path>,
    explicit_specs: &[String],
) -> Result<SecretStore, String> {
    let file_env = match secrets_file {
        Some(p) => load_env_map(p)?,
        None => BTreeMap::new(),
    };
    let mut store = SecretStore::default();
    let mut explicit_refs = BTreeSet::new();

    for spec in explicit_specs {
        let Some((secret_ref, rest)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --secret '{spec}': expected <ref>=<ENV>[:Header[:Prefix]]"
            ));
        };
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        let env_name = parts[0].trim();
        let header_name = parts
            .get(1)
            .copied()
            .filter(|s| !s.is_empty())
            .unwrap_or("Authorization");
        let header_prefix = parts.get(2).copied().unwrap_or("Bearer ");
        let Some(val) = lookup_secret(env_name, &file_env) else {
            return Err(format!(
                "missing sealed secret value in env '{env_name}' for secret_ref '{secret_ref}'"
            ));
        };
        store.insert(
            secret_ref.trim(),
            SealedSecret::new(header_name, header_prefix, val),
        );
        explicit_refs.insert(secret_ref.trim().to_string());
    }

    for rule in &allowlist.allow {
        let Some(ref secret_ref) = rule.secret_ref else {
            continue;
        };
        if explicit_refs.contains(secret_ref) {
            continue;
        }
        let env_candidate = secret_ref.to_ascii_uppercase();
        if let Some(val) = lookup_secret(&env_candidate, &file_env) {
            store.insert(
                secret_ref.clone(),
                SealedSecret::new("Authorization", "Bearer ", val),
            );
        }
    }

    Ok(store)
}

fn broker_binding(agent_id: &str, domain: TrustDomain, expected_uid: u32) -> BrokerEndpointBinding {
    BrokerEndpointBinding {
        principal: AgentPrincipal {
            agent_id: agent_id.to_string(),
            trust_domain: domain,
            auth_kind: AgentAuthKind::LocalNoIpJail,
            parent_agent_id: None,
            peer_cred_or_cert_fp: "unbound".to_string(),
        },
        expected_uid: Some(expected_uid),
    }
}

fn spawn_and_run_loop<T: hal_net_broker::EgressTransport + 'static>(
    broker: NetBroker<T>,
    sock_dir: &Path,
    bus_socket: Option<PathBuf>,
    duration_ms: Option<u64>,
    transport_label: &str,
) -> ExitCode {
    let euid = unsafe { libc::geteuid() } as u32;
    let endpoints = vec![
        (
            sock_dir.join("vault.sock"),
            broker_binding("agent-vault", TrustDomain::ResidentCore, euid),
        ),
        (
            sock_dir.join("coder.sock"),
            broker_binding("agent-coder", TrustDomain::WorkspaceWorker, euid),
        ),
        (
            sock_dir.join("habitat.sock"),
            broker_binding("agent-habitat", TrustDomain::ResidentCore, euid),
        ),
        (
            sock_dir.join("netsec.sock"),
            broker_binding("agent-netsec", TrustDomain::ResidentCore, euid),
        ),
        (
            sock_dir.join("research.sock"),
            broker_binding("agent-research", TrustDomain::UntrustedResearch, euid),
        ),
    ];
    let socket_count = endpoints.len();
    let mut handle = match BrokerUdsServer::spawn(
        Arc::new(Mutex::new(broker)),
        endpoints,
        Arc::new(OsPeerCredProvider),
        bus_socket,
    ) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("hal-net-broker serve failed: {err}");
            return ExitCode::from(1);
        }
    };

    println!(
        "HAL_NET_BROKER_SERVING socket_dir={} sockets={socket_count} transport={transport_label}",
        sock_dir.display()
    );
    let _ = std::io::stdout().flush();

    let started = Instant::now();
    loop {
        if let Some(limit) = duration_ms {
            if started.elapsed() >= Duration::from_millis(limit) {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    handle.shutdown();
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut allowlist_path: Option<PathBuf> = None;
    let mut secrets_file: Option<PathBuf> = None;
    let mut secret_specs: Vec<String> = Vec::new();
    let mut socket_dir: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut bus_socket: Option<PathBuf> = None;
    let mut loopback_overrides: HashMap<String, SocketAddr> = HashMap::new();
    let mut duration_ms: Option<u64> = None;
    let mut check_only = false;
    let mut serve = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--allowlist" => match take_arg(&args, &mut i) {
                Ok(v) => allowlist_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--secrets-file" => match take_arg(&args, &mut i) {
                Ok(v) => secrets_file = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--secret" => match take_arg(&args, &mut i) {
                Ok(v) => secret_specs.push(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--socket-dir" => match take_arg(&args, &mut i) {
                Ok(v) => socket_dir = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--audit-log" => match take_arg(&args, &mut i) {
                Ok(v) => audit_log = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--bus-socket" => match take_arg(&args, &mut i) {
                Ok(v) => bus_socket = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--loopback-override" => match take_arg(&args, &mut i) {
                Ok(v) => {
                    let Some((host, addr_raw)) = v.split_once('=') else {
                        eprintln!("--loopback-override expects <host>=<ip:port>");
                        return ExitCode::from(2);
                    };
                    let Ok(addr) = addr_raw.trim().parse::<SocketAddr>() else {
                        eprintln!("invalid SocketAddr in --loopback-override '{v}'");
                        return ExitCode::from(2);
                    };
                    loopback_overrides.insert(host.trim().to_string(), addr);
                }
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--duration-ms" => match take_arg(&args, &mut i) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) => duration_ms = Some(ms),
                    Err(e) => {
                        eprintln!("hal-net-broker invalid --duration-ms '{v}': {e}");
                        return ExitCode::from(2);
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--serve" => {
                serve = true;
                i += 1;
            }
            "--check" => {
                check_only = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: hal-net-broker --allowlist <path> [--secrets-file <path>] [--secret <ref=ENV[:Hdr[:Prefix]]>]... [--socket-dir <dir>] [--audit-log <path>] [--bus-socket <path>] [--loopback-override <host=ip:port>]... [--serve] [--duration-ms <ms>] [--check]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let path = allowlist_path.unwrap_or_else(|| PathBuf::from("config/policy/egress-allowlist.toml"));
    let allowlist = match EgressAllowlist::from_file(&path) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("hal-net-broker allowlist error ({}): {err}", path.display());
            return ExitCode::from(1);
        }
    };

    if check_only || !serve {
        println!(
            "HAL_NET_BROKER_READY services={} max_req_per_min={} min_entropy_len={} check_only={check_only}",
            allowlist.allow.len(),
            allowlist.quotas.max_requests_per_min,
            allowlist.dlp.min_entropy_len
        );
        return ExitCode::SUCCESS;
    }

    let secrets = match load_secrets(&allowlist, secrets_file.as_deref(), &secret_specs) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("hal-net-broker secrets error: {err}");
            return ExitCode::from(2);
        }
    };

    let audit_path =
        audit_log.unwrap_or_else(|| PathBuf::from("/pool/audit/hal-net-broker.jsonl"));
    if let Some(parent) = audit_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                eprintln!(
                    "hal-net-broker cannot create audit dir ({}): {err}",
                    parent.display()
                );
                return ExitCode::from(1);
            }
        }
    }
    let audit = match AuditLog::open(&audit_path) {
        Ok(a) => a,
        Err(err) => {
            eprintln!(
                "hal-net-broker audit error ({}): {err}",
                audit_path.display()
            );
            return ExitCode::from(1);
        }
    };

    let sock_dir = socket_dir.unwrap_or_else(|| PathBuf::from("/var/run/hal/broker"));
    if let Err(err) = std::fs::create_dir_all(&sock_dir) {
        eprintln!(
            "hal-net-broker cannot create socket dir ({}): {err}",
            sock_dir.display()
        );
        return ExitCode::from(1);
    }

    if loopback_overrides.is_empty() {
        let broker = NetBroker::new(allowlist, secrets, CurlHttpsTransport::default(), audit);
        spawn_and_run_loop(broker, &sock_dir, bus_socket, duration_ms, "curl")
    } else {
        let transport = LoopbackHttpTransport {
            host_overrides: loopback_overrides,
            ..Default::default()
        };
        let broker = NetBroker::new(allowlist, secrets, transport, audit);
        spawn_and_run_loop(broker, &sock_dir, bus_socket, duration_ms, "loopback")
    }
}
