//! seedlab-cli — the shippable tester.
//!
//! Scope safety is structural: there is no sweep mode, no address-list input,
//! and private key material reaches stdout ONLY behind `--confirm-own-key`.
//! A third party can re-verify every verdict from the hash-chained audit log.

use seedlab_core::traits::Window;
use seedlab_core::{Budget, Spent, Verdict};
use seedlab_search::{run_plan, AuditLog, Plan};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("replay") => cmd_replay(&args[1..]),
        Some("test") => cmd_test(&args[1..]),
        Some("--help") | Some("-h") | Some("help") | None => usage(),
        Some(other) => {
            eprintln!("unknown subcommand: {other}");
            usage();
            std::process::exit(2);
        }
    }
}

fn usage() {
    eprintln!(
        "seedlab — weak-seed workbench (research tool; see README)\n\n\
SUBCOMMANDS\n\
  replay  --spec <zoo-id> --env '<json>' [--n <count>]\n\
          Deterministically replay a generation event; prints trace ids and\n\
          blake3 of raw output only — raw bytes never leave the process.\n\n\
  test    --spec <zoo-id> --env '<json with unix_time_range:[a,b]>'\n\
          --budget 60s --target <address> [--path m/44'/0'/0'/0/0]\n\
          [--passphrase <s>] [--audit-log <file>] [--format json|text]\n\
          [--confirm-own-key]\n\
          Budgeted enumeration over the clock-seed range. On Recovered the\n\
          mnemonic is printed ONLY with --confirm-own-key (for keys you own).\n"
    );
}

struct Opts {
    flags: std::collections::HashMap<String, String>,
    /// Positional args (none used yet; kept for future subcommand args).
    #[allow(dead_code)]
    positionals: Vec<String>,
}

fn parse_args(args: &[String]) -> Opts {
    let mut flags = std::collections::HashMap::new();
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(name) = a.strip_prefix("--") {
            // --confirm-own-key style boolean flags still accept --flag value
            // if the next arg does not start with --.
            let value = args
                .get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .cloned()
                .unwrap_or_else(|| "true".to_string());
            if value != "true" {
                i += 1;
            }
            flags.insert(name.to_string(), value);
        } else {
            positionals.push(a.clone());
        }
        i += 1;
    }
    Opts { flags, positionals }
}

fn parse_budget(s: &str) -> Duration {
    let s = s.trim();
    if let Some(secs) = s.strip_suffix('s') {
        Duration::from_secs(secs.parse().unwrap_or(60))
    } else if let Some(mins) = s.strip_suffix('m') {
        Duration::from_secs(mins.parse::<u64>().unwrap_or(1) * 60)
    } else {
        Duration::from_secs(s.parse().unwrap_or(60))
    }
}

fn cmd_replay(args: &[String]) {
    let o = parse_args(args);
    let spec = o.flags.get("spec").expect("--spec is required");
    let entry = seedlab_zoo::lookup(spec).unwrap_or_else(|| {
        eprintln!("unknown spec id: {spec}");
        std::process::exit(2);
    });
    let env_json = o.flags.get("env").map(String::as_str).unwrap_or("{}");
    let env: seedlab_core::traits::Env =
        serde_json::from_str(env_json).expect("env must be valid JSON");
    let n: u64 = o.flags.get("n").and_then(|v| v.parse().ok()).unwrap_or(1);

    let traces = entry
        .generator
        .replay(&env, if n == 1 { Window::Instant } else { Window::Stream(n as u32) })
        .expect("replay failed");
    for t in &traces {
        let raw_hash = blake3_hex(&t.raw);
        println!(
            "{}",
            serde_json::json!({
                "trace_id": t.id.to_string(),
                "spec": entry.id,
                "env_hash": t.env_hash.to_string(),
                "raw_blake3": raw_hash,
                "keyspace_bits_forward": t.keyspace_bits_forward,
            })
        );
    }
}

fn blake3_hex(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}

fn cmd_test(args: &[String]) {
    let o = parse_args(args);

    // Structural scope-safety: reject anything that smells like a sweep.
    for banned in ["address-list", "addresses", "sweep", "batch-targets"] {
        if o.flags.contains_key(banned) {
            eprintln!("REFUSED: seedlab has no {banned} mode. One target per run.");
            std::process::exit(2);
        }
    }

    let spec = o.flags.get("spec").expect("--spec is required");
    let entry = seedlab_zoo::lookup(spec).unwrap_or_else(|| {
        eprintln!("unknown spec id: {spec}");
        std::process::exit(2);
    });
    let env_json = o.flags.get("env").expect("--env is required");
    let env: serde_json::Value = serde_json::from_str(env_json).expect("env must be valid JSON");
    let range: [u64; 2] = env
        .get("unix_time_range")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .expect("test mode requires env.unix_time_range = [start, end]");
    let budget = Budget {
        wall: parse_budget(o.flags.get("budget").map(String::as_str).unwrap_or("60s")),
        gpu_seconds: 0.0,
        max_candidates: o
            .flags
            .get("max-candidates")
            .and_then(|v| v.parse().ok())
            .unwrap_or(100_000_000),
    };
    let plan = Plan {
        spec_id: entry.id.to_string(),
        start: range[0],
        end: range[1],
        path: o
            .flags
            .get("path")
            .cloned()
            .unwrap_or_else(|| "m/44'/0'/0'/0/0".to_string()),
        passphrase: o.flags.get("passphrase").cloned().unwrap_or_default(),
        target_address: o
            .flags
            .get("target")
            .expect("--target <mainnet address> is required")
            .clone(),
    };

    let mut sink: Box<dyn seedlab_search::CandidateSink> = match o.flags.get("audit-log") {
        Some(path) => Box::new(AuditLog::open(std::path::Path::new(path)).expect("audit log")),
        None => Box::new(seedlab_search::VecSink::default()),
    };

    let (verdict, spent): (Verdict, Spent) =
        run_plan(entry.generator.as_ref(), &plan, &budget, sink.as_mut());

    let mut out = serde_json::json!({
        "verdict": verdict.tag(),
        "spec": entry.id,
        "budget_wall_s": budget.wall.as_secs(),
        "spent_wall_s": spent.wall.as_secs(),
        "spent_candidates": spent.candidates,
    });
    if let Verdict::Recovered { proof, .. } = &verdict {
        out["proof"] = serde_json::json!({
            "candidate": proof.candidate,
            "check": proof.check,
            "raw_blake3": proof.raw_blake3,
        });
        if o.flags.get("confirm-own-key").map(|v| v.as_str()) == Some("true") {
            // The ONLY path where key material reaches stdout.
            let env0 = seedlab_core::traits::Env {
                unix_time: Some(proof.candidate.parse().expect("candidate")),
                ..Default::default()
            };
            let entropy = &entry.generator.replay(&env0, Window::Instant).unwrap()[0].raw;
            if let Some(m) = seedlab_derive::mnemonic_from_entropy(entropy) {
                out["mnemonic"] = serde_json::json!(m);
            }
            eprintln!(
                "WARNING: --confirm-own-key given; printing key material for a \
                 key you assert you own. Audit log does NOT contain it."
            );
        }
    }
    println!("{out}");
    match &verdict {
        Verdict::Recovered { .. } => std::process::exit(0),
        Verdict::Exhausted { .. } => std::process::exit(1),
        Verdict::Inconclusive { .. } => std::process::exit(3),
        // #[non_exhaustive] — new variants force an explicit decision here.
        _ => std::process::exit(4),
    }
}
