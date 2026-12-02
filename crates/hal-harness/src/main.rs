use hal_harness::llm::LlmConfig;
use hal_harness::{HarnessConfig, HarnessRunner};
use hal_proto::CapabilityToken;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn take_arg(args: &[String], i: &mut usize) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("missing value after '{}'", args[*i]));
    }
    let val = args[*i + 1].clone();
    *i += 2;
    Ok(val)
}

fn print_usage() {
    println!(
        "Usage:
  hal-harness --check
  hal-harness --cap-token-file <path> [--agent-id <id>] [--bus-socket <path>] [--broker-socket <path>] [--runs-dir <dir>] [--vault-root <dir>] [--vault-unlocked] [--memory-dir <dir>] [--llm-service <id>] [--llm-model <name>] [--cron-interval-ms <ms>] [--cron-prompt <text>] [--duration-ms <ms>] --serve
  hal-harness --cap-token-file <path> run --prompt <text> [--episode <id>] [--max-steps <n>] [--agent-id <id>] [--bus-socket <path>] [--broker-socket <path>] [--runs-dir <dir>] [--vault-root <dir>] [--vault-unlocked] [--memory-dir <dir>] [--llm-service <id>] [--llm-model <name>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut agent_id = "agent-vault".to_string();
    let mut bus_socket = PathBuf::from("/var/run/hal/bus/vault.sock");
    let mut broker_socket = PathBuf::from("/var/run/hal/broker/vault.sock");
    let mut runs_dir = PathBuf::from("/var/run/hal/runs");
    let mut cap_token_file: Option<PathBuf> = None;
    let mut vault_root: Option<PathBuf> = None;
    let mut vault_unlocked = false;
    let mut memory_dir: Option<PathBuf> = None;
    let mut llm = LlmConfig::default();
    let mut cron_interval_ms: Option<u64> = None;
    let mut cron_prompt: Option<String> = None;
    let mut duration_ms: Option<u64> = None;
    let mut check_only = false;
    let mut serve = false;
    let mut run_subcmd = false;
    let mut run_prompt: Option<String> = None;
    let mut run_episode: Option<String> = None;
    let mut max_steps: u32 = 12;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "run" if !run_subcmd => {
                run_subcmd = true;
                i += 1;
            }
            "--agent-id" => match take_arg(&args, &mut i) {
                Ok(v) => agent_id = v,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--bus-socket" => match take_arg(&args, &mut i) {
                Ok(v) => bus_socket = PathBuf::from(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--broker-socket" => match take_arg(&args, &mut i) {
                Ok(v) => broker_socket = PathBuf::from(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--runs-dir" => match take_arg(&args, &mut i) {
                Ok(v) => runs_dir = PathBuf::from(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--cap-token-file" => match take_arg(&args, &mut i) {
                Ok(v) => cap_token_file = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--vault-root" => match take_arg(&args, &mut i) {
                Ok(v) => vault_root = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--vault-unlocked" => {
                vault_unlocked = true;
                i += 1;
            }
            "--memory-dir" => match take_arg(&args, &mut i) {
                Ok(v) => memory_dir = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--llm-service" => match take_arg(&args, &mut i) {
                Ok(v) => llm.service_id = v,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--llm-model" => match take_arg(&args, &mut i) {
                Ok(v) => llm.model = v,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--cron-interval-ms" => match take_arg(&args, &mut i) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) => cron_interval_ms = Some(ms.max(50)),
                    Err(e) => {
                        eprintln!("invalid --cron-interval-ms '{v}': {e}");
                        return ExitCode::from(2);
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--cron-prompt" => match take_arg(&args, &mut i) {
                Ok(v) => cron_prompt = Some(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--duration-ms" => match take_arg(&args, &mut i) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ms) => duration_ms = Some(ms),
                    Err(e) => {
                        eprintln!("invalid --duration-ms '{v}': {e}");
                        return ExitCode::from(2);
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--prompt" => match take_arg(&args, &mut i) {
                Ok(v) => run_prompt = Some(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--episode" => match take_arg(&args, &mut i) {
                Ok(v) => run_episode = Some(v),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            },
            "--max-steps" => match take_arg(&args, &mut i) {
                Ok(v) => match v.parse::<u32>() {
                    Ok(n) => max_steps = n.max(1),
                    Err(e) => {
                        eprintln!("invalid --max-steps '{v}': {e}");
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
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if check_only || (!serve && !run_subcmd) {
        println!(
            "HAL_HARNESS_READY agent_id={agent_id} llm_service={} check_only={check_only}",
            llm.service_id
        );
        return ExitCode::SUCCESS;
    }

    let Some(tok_path) = cap_token_file else {
        eprintln!("hal-harness requires --cap-token-file <path> in run or --serve mode");
        return ExitCode::from(2);
    };
    let tok_raw = match std::fs::read_to_string(&tok_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("hal-harness failed reading cap token '{}': {e}", tok_path.display());
            return ExitCode::from(1);
        }
    };
    let cap_token: CapabilityToken = match serde_json::from_str(&tok_raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("hal-harness invalid cap token JSON: {e}");
            return ExitCode::from(1);
        }
    };

    let cfg = HarnessConfig {
        agent_id: agent_id.clone(),
        bus_socket,
        broker_socket,
        runs_dir: runs_dir.clone(),
        cap_token,
        llm,
        vault_root,
        vault_unlocked,
        memory_dir,
        default_max_steps: max_steps,
        agent_endpoints: BTreeMap::new(),
    };
    let mut runner = match HarnessRunner::new(cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hal-harness init failed: {e}");
            return ExitCode::from(1);
        }
    };

    if run_subcmd {
        let Some(prompt) = run_prompt else {
            eprintln!("hal-harness run requires --prompt <text>");
            return ExitCode::from(2);
        };
        let rec = match runner.enqueue_run(&prompt, run_episode.as_deref(), Some(max_steps), now_unix_ms()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("hal-harness enqueue failed: {e}");
                return ExitCode::from(1);
            }
        };
        let settled = match runner.run_until_settled(&rec.run_id, max_steps + 4, now_unix_ms) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("hal-harness execution error: {e}");
                return ExitCode::from(1);
            }
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&settled).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "HAL_HARNESS_SERVING agent_id={agent_id} runs_dir={}",
        runs_dir.display()
    );
    let _ = std::io::stdout().flush();

    let started = Instant::now();
    let mut last_cron = Instant::now();
    loop {
        if let Some(limit) = duration_ms {
            if started.elapsed() >= Duration::from_millis(limit) {
                break;
            }
        }
        if let (Some(iv), Some(cp)) = (cron_interval_ms, cron_prompt.as_deref()) {
            if last_cron.elapsed() >= Duration::from_millis(iv) {
                if let Err(err) = runner.enqueue_run(cp, None, Some(max_steps), now_unix_ms()) {
                    eprintln!("hal-harness cron enqueue error: {err}");
                }
                last_cron = Instant::now();
            }
        }
        match runner.tick_once(now_unix_ms()) {
            Ok(true) => {}
            Ok(false) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                eprintln!("hal-harness tick error: {err}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    ExitCode::SUCCESS
}
