use crate::engine::BrowserEngine;
use crate::grant::{now_unix_secs, parse_ttl_secs, GrantStore};
use crate::img::{diff_image_files, DEFAULT_DIFF_THRESHOLD};
use crate::jobs::{
    cli_exit_code, client_cancel_job, client_job_status, client_list_jobs, client_wait_job,
    socket_dir, JobStatus,
};
use crate::serve::{run_http_bridge, DEFAULT_HTTP_PORT};
use crate::setup::run_setup;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const USAGE: &str = concat!(
    "Tabwire v",
    env!("CARGO_PKG_VERSION"),
    r#" — Ultra-fast cross-browser MCP server & CLI (Apache-2.0)

USAGE:
  tabwire                           Run as MCP JSON-RPC 2.0 server on stdio (default)
  tabwire --native-host             Run as browser Native Messaging Host
  tabwire <command> [options]       Run one-shot CLI command against live browsers

COMMANDS:
  setup [--dry-run] [--client <id>]   Register browser Native Messaging + AI agent MCP configs
  status                              Show all connected browsers (Chromium, Gecko/Zen, Direct CDP)
  endpoint [--json]                   Show Playwright / Puppeteer / Selenium connection endpoints
  serve [--port 18768]                Start authenticated local HTTP JSON-RPC bridge for any SDK
  tabs [list|create <url>|close <id>|focus <id>]
  goto <url> [--no-snap] [--wait none|load|networkidle]
  snap [--diff] [--all] [--max N]
  act <action> [target] [value] [--trusted] [--natural] [--diff] [--snap]
  batch "<script>" | --file <path>
  upload <target> <file...>
  shot [out.jpg] [--quality 72] [--full] [--keep-indicator] [--diff-against <file>] [--diff-threshold 18] [--diff-out <file>]
  visual-diff <current> <baseline> [--threshold 18] [--out <file>]
  eval "<expression>"
  text [--max 15000] [--offset 0]
  debug [console|network] [--all] [--pattern <str>]
  job wait <id> [--timeout-ms 300000] | status <id> | list | cancel <id>
  grant create --origin <url>... --actions <a,b,...> --ttl <35m> --max-uses <N>
  grant list | revoke <id> | verify <id> [--origin <url>] [--action <act>]

GLOBAL FLAGS:
  --browser <name>    Target browser (auto, cdp, brave, chrome, arc, edge, firefox, zen, ...)
  --tab <id>          Target tab ID
  -h, --help          Show this help
  -v, --version       Show version
"#
);

/// Runs CLI mode if subcommand arguments are present. Returns `Some(exit_code)` if handled.
pub fn maybe_run_cli(args: &[String]) -> Option<i32> {
    if args.len() <= 1 {
        return None;
    }
    let first = args[1].as_str();
    if first == "--native-host" {
        return None;
    }
    if first == "-h" || first == "--help" || first == "help" {
        print!("{USAGE}");
        return Some(0);
    }
    if first == "-v" || first == "--version" || first == "version" {
        println!("tabwire {}", env!("CARGO_PKG_VERSION"));
        return Some(0);
    }

    let mut browser: Option<String> = None;
    let mut tab_id: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--browser" | "-b" if i + 1 < args.len() => {
                browser = Some(args[i + 1].clone());
                i += 2;
            }
            "--tab" | "-t" if i + 1 < args.len() => {
                tab_id = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                rest.push(args[i].clone());
                i += 1;
            }
        }
    }

    if rest.is_empty() {
        print!("{USAGE}");
        return Some(0);
    }

    let cmd = rest[0].as_str();
    let tail = &rest[1..];
    if cmd == "setup" {
        return Some(run_setup(tail));
    }
    if cmd == "job" {
        return Some(run_job_cli(tail));
    }
    if cmd == "grant" {
        return Some(run_grant_cli(tail));
    }
    if cmd == "visual-diff" {
        return Some(run_visual_diff_cli(tail));
    }
    let mut base = json!({});
    if let Some(b) = browser {
        base["browser"] = json!(b);
    }
    if let Some(t) = tab_id {
        base["tabId"] = json!(t);
    }

    let mut engine = BrowserEngine::new();
    engine.set_allow_arbitrary_diff_out(true);
    if cmd == "serve" {
        let port = tail
            .iter()
            .position(|a| a == "--port" || a == "-p")
            .and_then(|pos| tail.get(pos + 1))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_HTTP_PORT);
        return Some(run_http_bridge(port));
    }
    if cmd == "endpoint" {
        let info = engine.framework_endpoint_info();
        if tail.iter().any(|a| a == "--json") {
            println!(
                "{}",
                serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".into())
            );
        } else {
            let cdp_on = info
                .pointer("/cdp/online")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pw = info
                .pointer("/cdp/playwright")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pp = info
                .pointer("/cdp/puppeteer")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sel = info
                .pointer("/cdp/selenium_debugger_address")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            println!(
                "Tabwire Framework Interop Endpoints (v{})",
                env!("CARGO_PKG_VERSION")
            );
            println!(
                "  Direct CDP:  {}",
                if cdp_on {
                    "ONLINE"
                } else {
                    "offline (launch with --remote-debugging-port=9222)"
                }
            );
            println!("  Playwright:  {pw}");
            println!("  Puppeteer:   {pp}");
            println!("  Selenium:    options.debugger_address = \"{sel}\"");
            println!(
                "  HTTP Bridge: tabwire serve -> POST http://127.0.0.1:{DEFAULT_HTTP_PORT}/rpc"
            );
            if let Some(arr) = info.get("live_browsers").and_then(|v| v.as_array()) {
                println!("  Live Hub Browsers ({}):", arr.len());
                for b in arr {
                    println!(
                        "    - {} ({}) lazy_cdp={}",
                        b.get("browser").and_then(|v| v.as_str()).unwrap_or("?"),
                        b.get("engine").and_then(|v| v.as_str()).unwrap_or("?"),
                        b.get("lazy_cdp").and_then(|v| v.as_bool()).unwrap_or(false)
                    );
                }
            }
        }
        return Some(0);
    }

    let result = match cmd {
        "status" => engine.dispatch("tabwire_status", &base),
        "tabs" => {
            let mut p = base;
            let act = tail.first().map(String::as_str).unwrap_or("list");
            p["action"] = json!(act);
            if act == "create" {
                if let Some(u) = tail.get(1) {
                    p["url"] = json!(u);
                }
            } else if (act == "close" || act == "focus") && tail.get(1).is_some() {
                p["tabId"] = json!(tail[1]);
            }
            engine.dispatch("tabwire_tabs", &p)
        }
        "goto" | "open" => {
            let mut p = base;
            let Some(url) = tail.first() else {
                eprintln!("Usage: tabwire goto <url> [--no-snap] [--wait load]");
                return Some(2);
            };
            p["url"] = json!(url);
            p["snap"] = json!(!tail.iter().any(|a| a == "--no-snap"));
            if let Some(pos) = tail.iter().position(|a| a == "--wait") {
                if let Some(w) = tail.get(pos + 1) {
                    p["wait"] = json!(w);
                }
            }
            engine.dispatch("tabwire_goto", &p)
        }
        "snap" => {
            let mut p = base;
            p["diff"] = json!(tail.iter().any(|a| a == "--diff"));
            p["viewport_only"] = json!(!tail.iter().any(|a| a == "--all"));
            if tail.iter().any(|a| a == "--no-redact") {
                p["redact_secrets"] = json!(false);
            } else {
                p["redact_secrets"] = json!(true);
            }
            if let Some(pos) = tail.iter().position(|a| a == "--max") {
                if let Some(m) = tail.get(pos + 1).and_then(|s| s.parse::<u64>().ok()) {
                    p["max_items"] = json!(m);
                }
            }
            engine.dispatch("tabwire_snap", &p)
        }
        "blind-store" | "blind_store" => {
            let mut p = base;
            let mut pos_args: Vec<&str> = Vec::new();
            let mut k = 0;
            while k < tail.len() {
                match tail[k].as_str() {
                    "--project" if k + 1 < tail.len() => {
                        p["project"] = json!(tail[k + 1]);
                        k += 2;
                    }
                    "--policy" if k + 1 < tail.len() => {
                        p["policy"] = json!(tail[k + 1]);
                        k += 2;
                    }
                    "--source" if k + 1 < tail.len() => {
                        p["source"] = json!(tail[k + 1]);
                        k += 2;
                    }
                    "--trusted" => {
                        p["trusted"] = json!(true);
                        k += 1;
                    }
                    "--untrusted" => {
                        p["trusted"] = json!(false);
                        k += 1;
                    }
                    other if other.starts_with("--") => {
                        eprintln!("Unknown flag for blind-store: {other}");
                        return Some(2);
                    }
                    other => {
                        pos_args.push(other);
                        k += 1;
                    }
                }
            }
            if pos_args.len() < 2 {
                eprintln!(
                    "Usage: tabwire blind-store <@vN:eK> <KEY> [--project <PROJECT>] [--policy <PATH>] [--source element|clipboard]"
                );
                return Some(2);
            }
            p["target"] = json!(pos_args[0]);
            p["key"] = json!(pos_args[1]);
            engine.dispatch("tabwire_blind_store", &p)
        }
        "act" => {
            let mut p = base;
            let Some(action) = tail.first() else {
                eprintln!("Usage: tabwire act <click|fill|key|hover|scroll|wait_selector|webmcp> [target] [value]");
                return Some(2);
            };
            p["action"] = json!(action);
            p["trusted"] = json!(tail.iter().any(|a| a == "--trusted"));
            if tail.iter().any(|a| a == "--natural") {
                p["motion"] = json!("natural");
            }
            p["diff"] = json!(tail.iter().any(|a| a == "--diff"));
            p["snap"] = json!(tail.iter().any(|a| a == "--snap"));
            let pos_args: Vec<&String> =
                tail[1..].iter().filter(|a| !a.starts_with("--")).collect();
            if action == "webmcp" {
                if let Some(tool) = pos_args.first() {
                    p["webmcpTool"] = json!(tool);
                }
                if let Some(raw_json) = pos_args.get(1) {
                    if let Ok(v) = serde_json::from_str::<Value>(raw_json) {
                        p["webmcpArgs"] = v;
                    }
                }
            } else if action == "key" || action == "wait_text" || action == "wait_url" {
                if let Some(v) = pos_args.first() {
                    p["value"] = json!(v);
                }
            } else if action == "scroll" {
                if let Some(dir) = pos_args.first() {
                    p["direction"] = json!(dir);
                }
                if let Some(amt) = pos_args.get(1).and_then(|s| s.parse::<i64>().ok()) {
                    p["amount"] = json!(amt);
                }
            } else {
                if let Some(t) = pos_args.first() {
                    p["target"] = json!(t);
                }
                if pos_args.len() > 1 {
                    let joined = pos_args[1..]
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    p["value"] = json!(joined);
                }
            }
            engine.dispatch("tabwire_act", &p)
        }
        "batch" => {
            let mut p = base;
            let script = if let Some(pos) = tail.iter().position(|a| a == "--file" || a == "-f") {
                let Some(path) = tail.get(pos + 1) else {
                    eprintln!("--file requires a path");
                    return Some(2);
                };
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Failed reading batch file {path}: {e}");
                        return Some(1);
                    }
                }
            } else {
                tail.join(" ")
            };
            p["script"] = json!(script);
            engine.dispatch("tabwire_batch", &p)
        }
        "upload" => {
            let mut p = base;
            if tail.len() < 2 {
                eprintln!("Usage: tabwire upload <target> <abs_file_path...>");
                return Some(2);
            }
            p["target"] = json!(tail[0]);
            p["filePaths"] = json!(&tail[1..]);
            engine.dispatch("tabwire_upload", &p)
        }
        "shot" => {
            let mut p = base;
            let mut out_path: Option<String> = None;
            let mut k = 0;
            while k < tail.len() {
                match tail[k].as_str() {
                    "--quality" | "-q" if k + 1 < tail.len() => {
                        if let Ok(q) = tail[k + 1].parse::<u64>() {
                            p["quality"] = json!(q);
                        }
                        k += 2;
                    }
                    "--full" => {
                        p["full_page"] = json!(true);
                        k += 1;
                    }
                    "--keep-indicator" => {
                        p["hide_indicator"] = json!(false);
                        k += 1;
                    }
                    "--diff-against" if k + 1 < tail.len() => {
                        p["diff_against"] = json!(tail[k + 1]);
                        k += 2;
                    }
                    "--diff-threshold" if k + 1 < tail.len() => {
                        match tail[k + 1].parse::<u8>() {
                            Ok(th) => p["diff_threshold"] = json!(th),
                            Err(_) => {
                                eprintln!(
                                    "Invalid --diff-threshold value '{}': expected 0..=255",
                                    tail[k + 1]
                                );
                                return Some(2);
                            }
                        }
                        k += 2;
                    }
                    "--diff-out" if k + 1 < tail.len() => {
                        p["diff_out"] = json!(tail[k + 1]);
                        k += 2;
                    }
                    s if !s.starts_with('-') => {
                        out_path = Some(s.to_string());
                        k += 1;
                    }
                    _ => k += 1,
                }
            }
            match engine.dispatch("tabwire_shot", &p) {
                Ok(out) => {
                    println!("{}", out.plain_text());
                    if let (Some(path), Some(b64)) = (out_path, out.first_image_b64()) {
                        match B64.decode(b64).and_then(|bytes| {
                            fs::write(&path, bytes).map_err(|_| base64::DecodeError::InvalidPadding)
                        }) {
                            Ok(()) => println!("Saved screenshot to {path}"),
                            Err(_) => {
                                eprintln!("Failed writing screenshot to {path}");
                                return Some(1);
                            }
                        }
                    }
                    return Some(0);
                }
                Err(e) => {
                    eprintln!("Tabwire Error: {e}");
                    return Some(1);
                }
            }
        }
        "eval" => {
            let mut p = base;
            p["expression"] = json!(tail.join(" "));
            engine.dispatch("tabwire_eval", &p)
        }
        "text" => {
            let mut p = base;
            if let Some(pos) = tail.iter().position(|a| a == "--max") {
                if let Some(m) = tail.get(pos + 1).and_then(|s| s.parse::<u64>().ok()) {
                    p["max_chars"] = json!(m);
                }
            }
            if let Some(pos) = tail.iter().position(|a| a == "--offset") {
                if let Some(o) = tail.get(pos + 1).and_then(|s| s.parse::<u64>().ok()) {
                    p["offset"] = json!(o);
                }
            }
            engine.dispatch("tabwire_text", &p)
        }
        "debug" => {
            let mut p = base;
            let kind = tail
                .first()
                .filter(|s| !s.starts_with('-'))
                .map(String::as_str)
                .unwrap_or("console");
            p["kind"] = json!(kind);
            p["onlyErrors"] = json!(!tail.iter().any(|a| a == "--all"));
            if let Some(pos) = tail.iter().position(|a| a == "--pattern") {
                if let Some(pat) = tail.get(pos + 1) {
                    p["pattern"] = json!(pat);
                }
            }
            engine.dispatch("tabwire_debug", &p)
        }
        other => {
            eprintln!("Unknown command '{other}'. Run `tabwire --help`.");
            return Some(2);
        }
    };

    match result {
        Ok(out) => {
            println!("{}", out.plain_text());
            Some(0)
        }
        Err(e) => {
            eprintln!("Tabwire Error: {e}");
            Some(1)
        }
    }
}

fn run_job_cli(tail: &[String]) -> i32 {
    let dir = socket_dir();
    match tail.first().map(String::as_str) {
        Some("wait") => {
            let Some(id) = tail.get(1) else {
                eprintln!("Usage: tabwire job wait <job_id> [--timeout-ms 300000]");
                return 2;
            };
            let timeout_ms = tail
                .iter()
                .position(|a| a == "--timeout-ms")
                .and_then(|pos| tail.get(pos + 1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(300_000);
            match client_wait_job(&dir, id, timeout_ms) {
                Ok((snap, waited_ms)) => {
                    match snap.status {
                        JobStatus::Working => {
                            println!(
                                "[status=running | job_id={} | waited={}ms | elapsed={}ms]\nNo news. The wait ended after {} seconds.",
                                snap.id, waited_ms, snap.elapsed_ms, waited_ms / 1000
                            );
                        }
                        JobStatus::Completed | JobStatus::Failed | JobStatus::Cancelled => {
                            println!(
                                "[status={} | job_id={} | waited={}ms | duration={}ms]\n{}",
                                snap.status.as_tool_str(),
                                snap.id,
                                waited_ms,
                                snap.elapsed_ms,
                                snap.joined_text()
                            );
                        }
                    }
                    cli_exit_code(snap.status)
                }
                Err(e) => {
                    eprintln!("Tabwire Error: {e}");
                    1
                }
            }
        }
        Some("status") => {
            let Some(id) = tail.get(1) else {
                eprintln!("Usage: tabwire job status <job_id>");
                return 2;
            };
            match client_job_status(&dir, id) {
                Ok(snap) => {
                    println!(
                        "[status={} | job_id={} | tool={} | elapsed={}ms]\n{}",
                        snap.status.as_tool_str(),
                        snap.id,
                        snap.tool,
                        snap.elapsed_ms,
                        snap.joined_text()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Tabwire Error: {e}");
                    1
                }
            }
        }
        Some("list") => {
            let jobs = client_list_jobs(&dir);
            if jobs.is_empty() {
                println!("[no active or recent Tabwire background jobs]");
            } else {
                for j in jobs {
                    println!(
                        "{}: status={} tool={} elapsed={}ms {}",
                        j.id,
                        j.status.as_tool_str(),
                        j.tool,
                        j.elapsed_ms,
                        j.summary
                    );
                }
            }
            0
        }
        Some("cancel") => {
            let Some(id) = tail.get(1) else {
                eprintln!("Usage: tabwire job cancel <job_id>");
                return 2;
            };
            match client_cancel_job(&dir, id) {
                Ok(snap) => {
                    println!(
                        "[status=failed | job_id={}]\n{}",
                        snap.id, snap.status_message
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Tabwire Error: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Usage: tabwire job <wait|status|list|cancel> [args]");
            2
        }
    }
}

fn run_visual_diff_cli(tail: &[String]) -> i32 {
    let mut positional: Vec<&str> = Vec::new();
    let mut threshold = DEFAULT_DIFF_THRESHOLD;
    let mut out_path: Option<&str> = None;

    let mut k = 0;
    while k < tail.len() {
        match tail[k].as_str() {
            "--threshold" | "-t" if k + 1 < tail.len() => {
                match tail[k + 1].parse::<u8>() {
                    Ok(th) => threshold = th,
                    Err(_) => {
                        eprintln!(
                            "Invalid --threshold value '{}': expected 0..=255",
                            tail[k + 1]
                        );
                        return 2;
                    }
                }
                k += 2;
            }
            "--out" | "-o" if k + 1 < tail.len() => {
                out_path = Some(tail[k + 1].as_str());
                k += 2;
            }
            s if !s.starts_with('-') => {
                positional.push(s);
                k += 1;
            }
            other => {
                eprintln!("Unknown flag '{other}'");
                eprintln!("Usage: tabwire visual-diff <current> <baseline> [--threshold 18] [--out <file>]");
                return 2;
            }
        }
    }

    if positional.len() != 2 {
        eprintln!(
            "Usage: tabwire visual-diff <current> <baseline> [--threshold 18] [--out <file>]"
        );
        return 2;
    }

    match diff_image_files(
        Path::new(positional[0]),
        Path::new(positional[1]),
        threshold,
        out_path.map(Path::new),
    ) {
        Ok(report) => match serde_json::to_string(&report) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(e) => {
                eprintln!("Tabwire Error: failed serializing visual diff report: {e}");
                1
            }
        },
        Err(e) => {
            eprintln!("Tabwire Error: {e}");
            1
        }
    }
}

fn run_grant_cli(tail: &[String]) -> i32 {
    let store = match GrantStore::load_default() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Tabwire Grant Error: {e}");
            return 1;
        }
    };
    let now = now_unix_secs();
    match tail.first().map(String::as_str) {
        Some("create") => {
            let mut origins: Vec<String> = Vec::new();
            let mut actions: Vec<String> = Vec::new();
            let mut ttl_raw: Option<String> = None;
            let mut max_uses: Option<u32> = None;
            let mut k = 1;
            while k < tail.len() {
                match tail[k].as_str() {
                    "--origin" if k + 1 < tail.len() => {
                        origins.push(tail[k + 1].clone());
                        k += 2;
                    }
                    "--actions" | "--action" if k + 1 < tail.len() => {
                        for part in tail[k + 1].split(',') {
                            let t = part.trim();
                            if !t.is_empty() {
                                actions.push(t.to_string());
                            }
                        }
                        k += 2;
                    }
                    "--ttl" if k + 1 < tail.len() => {
                        ttl_raw = Some(tail[k + 1].clone());
                        k += 2;
                    }
                    "--max-uses" if k + 1 < tail.len() => {
                        match tail[k + 1].parse::<u32>() {
                            Ok(n) => max_uses = Some(n),
                            Err(_) => {
                                eprintln!(
                                    "Invalid --max-uses value '{}': expected positive integer",
                                    tail[k + 1]
                                );
                                return 2;
                            }
                        }
                        k += 2;
                    }
                    other => {
                        eprintln!("Unknown flag or missing value for grant create: '{other}'");
                        eprintln!("Usage: tabwire grant create --origin <url>... --actions <a,b,...> --ttl <35m> --max-uses <N>");
                        return 2;
                    }
                }
            }
            let Some(ttl_str) = ttl_raw else {
                eprintln!("Missing required flag --ttl (e.g. --ttl 35m)");
                return 2;
            };
            let ttl_secs = match parse_ttl_secs(&ttl_str) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Tabwire Grant Error: {e}");
                    return 2;
                }
            };
            let Some(max_uses) = max_uses else {
                eprintln!("Missing required flag --max-uses (e.g. --max-uses 4)");
                return 2;
            };
            if origins.is_empty() || actions.is_empty() {
                eprintln!("Usage: tabwire grant create --origin <url>... --actions <a,b,...> --ttl <35m> --max-uses <N>");
                return 2;
            }
            match store.create_grant_hardware(origins, actions, ttl_secs, max_uses) {
                Ok(record) => {
                    println!(
                        "Created grant {} | origins={} | actions={} | max_uses={} | expires_at={}",
                        record.payload.id,
                        record.payload.origins.join(","),
                        record.payload.actions.join(","),
                        record.payload.max_uses,
                        record.payload.expires_at
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Tabwire Grant Error: {e}");
                    1
                }
            }
        }
        Some("list") => match store.list_grants(now) {
            Ok(items) => {
                if items.is_empty() {
                    println!("[no capability grants configured]");
                } else {
                    for g in items {
                        println!(
                            "{} | status={} | uses={}/{} | ttl={}s | origins={} | actions={}",
                            g.id,
                            g.status,
                            g.used,
                            g.max_uses,
                            g.remaining_ttl_secs,
                            g.origins.join(","),
                            g.actions.join(",")
                        );
                    }
                }
                0
            }
            Err(e) => {
                eprintln!("Tabwire Grant Error: {e}");
                1
            }
        },
        Some("revoke") => {
            let Some(id) = tail.get(1) else {
                eprintln!("Usage: tabwire grant revoke <grant_id>");
                return 2;
            };
            match store.revoke_grant(id, now) {
                Ok(()) => {
                    println!("Revoked grant {id}");
                    0
                }
                Err(e) => {
                    eprintln!("Tabwire Grant Error: {e}");
                    1
                }
            }
        }
        Some("verify") => {
            let Some(id) = tail.get(1) else {
                eprintln!(
                    "Usage: tabwire grant verify <grant_id> [--origin <url>] [--action <act>]"
                );
                return 2;
            };
            let mut origin_check: Option<&str> = None;
            let mut action_check: Option<&str> = None;
            let mut k = 2;
            while k < tail.len() {
                match tail[k].as_str() {
                    "--origin" if k + 1 < tail.len() => {
                        origin_check = Some(tail[k + 1].as_str());
                        k += 2;
                    }
                    "--action" if k + 1 < tail.len() => {
                        action_check = Some(tail[k + 1].as_str());
                        k += 2;
                    }
                    other => {
                        eprintln!("Unknown flag or missing value for grant verify: '{other}'");
                        return 2;
                    }
                }
            }
            match store.verify_stored(id, origin_check, action_check, now) {
                Ok(item) => {
                    println!(
                        "VALID {} | uses={}/{} | ttl={}s | origins={} | actions={}",
                        item.id,
                        item.used,
                        item.max_uses,
                        item.remaining_ttl_secs,
                        item.origins.join(","),
                        item.actions.join(",")
                    );
                    0
                }
                Err(e) => {
                    eprintln!("INVALID {id}: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Usage: tabwire grant <create|list|revoke|verify> [options]");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn mcp_tools_list_never_exposes_grant_tool() {
        let tools = crate::protocol::tools_list();
        let names: Vec<&str> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(
            !names.iter().any(|n| n.contains("grant")),
            "grant MUST remain CLI-only, never exposed via MCP: {names:?}"
        );
    }
}
