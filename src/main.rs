mod blind;
mod cdp;
mod cli;
mod diff;
mod engine;
mod grant;
mod guard;
mod hub;
mod img;
mod jobs;
mod motion;
mod native_host;
mod policy;
mod protocol;
mod serve;
mod setup;
mod snap_js;

use engine::BrowserEngine;
use jobs::{
    start_wakeup_server, JobRegistry, JobResultPayload, LaunchMode, LaunchOutcome,
    DEFAULT_TASK_TTL_MS, MAX_WAIT_MS,
};
use protocol::tools_list;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};
use std::thread;

/// Per-tab serialization locks so concurrent MCP `tools/call` requests targeting DIFFERENT
/// tabs run in true parallel while calls targeting the SAME tab never race each other.
#[derive(Default)]
struct TabLockMap {
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl TabLockMap {
    fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }
}

fn tab_lock_key(name: &str, args: &Value) -> String {
    if let Some(tab_id) = args.get("tabId") {
        let id_str = match tab_id {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        if !id_str.is_empty() {
            return format!("tab:{id_str}");
        }
    }
    if name == "tabwire_tabs" || name == "tabwire_status" {
        return format!("global:{name}");
    }
    "default".to_string()
}

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &ver in SUPPORTED_PROTOCOL_VERSIONS {
            if ver == req {
                return ver;
            }
        }
    }
    SUPPORTED_PROTOCOL_VERSIONS[0]
}

fn env_auto_async_ms() -> Option<u64> {
    std::env::var("TABWIRE_AUTO_ASYNC_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--native-host") {
        std::process::exit(native_host::run());
    }
    if let Some(code) = cli::maybe_run_cli(&args) {
        std::process::exit(code);
    }

    let stdin = io::stdin();
    let out = Arc::new(Mutex::new(io::stdout()));
    let mut engine = BrowserEngine::new();
    let shared_state = engine.shared_state();
    let job_registry = Arc::new(JobRegistry::new());
    let tab_locks = Arc::new(TabLockMap::default());
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    let _wakeup_guard = start_wakeup_server(Arc::clone(&job_registry)).ok();

    {
        let out_notify = Arc::clone(&out);
        job_registry.set_status_notifier(Arc::new(move |snap| {
            let _ = write_json_locked(
                &out_notify,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tasks/status",
                    "params": snap.to_mcp_task_json()
                }),
            );
        }));
    }

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let _ = write_json_locked(
                    &out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }),
                );
                continue;
            }
        };

        let Some(req_id) = req.get("id").cloned() else {
            continue;
        };
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        if method.starts_with("notifications/") {
            continue;
        }

        // Reap completed worker threads to keep the handle vec bounded
        workers.retain(|h| !h.is_finished());

        if method == "tools/call" {
            let shared_c = Arc::clone(&shared_state);
            let jobs_c = Arc::clone(&job_registry);
            let out_c = Arc::clone(&out);
            let locks_c = Arc::clone(&tab_locks);
            let req_id_c = req_id.clone();
            let params_c = params.clone();
            workers.push(thread::spawn(move || {
                let name = params_c
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let args = params_c
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let task_meta = params_c.get("task").filter(|v| v.is_object()).cloned();
                let lock_key = tab_lock_key(&name, &args);
                let tab_mu = locks_c.lock_for(&lock_key);
                let _tab_guard = tab_mu.lock().unwrap_or_else(|e| e.into_inner());
                let mut worker_engine = BrowserEngine::with_shared_state(shared_c, None);
                let result = handle_tool_call(
                    &name,
                    &args,
                    task_meta.as_ref(),
                    &mut worker_engine,
                    &jobs_c,
                );
                let response = json!({ "jsonrpc": "2.0", "id": req_id_c, "result": result });
                let _ = write_json_locked(&out_c, &response);
            }));
            continue;
        }

        let response = handle_rpc(method, &req_id, &params, &mut engine, &job_registry);
        if write_json_locked(&out, &response).is_err() {
            break;
        }
    }

    for handle in workers {
        let _ = handle.join();
    }

    drop(_wakeup_guard);
    job_registry.clear_status_notifier();
    job_registry.cancel_all();
}

fn handle_rpc(
    method: &str,
    req_id: &Value,
    params: &Value,
    engine: &mut BrowserEngine,
    jobs: &Arc<JobRegistry>,
) -> Value {
    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let proto = negotiate_protocol_version(requested);
            let capabilities = if proto == "2025-11-25" {
                json!({
                    "tools": { "listChanged": false },
                    "tasks": {
                        "list": {},
                        "cancel": {},
                        "requests": {
                            "tools": { "call": {} }
                        }
                    }
                })
            } else {
                json!({ "tools": { "listChanged": false } })
            };
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": capabilities,
                    "serverInfo": {
                        "name": "Tabwire",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": tools_list()
        }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let task_meta = params.get("task").filter(|v| v.is_object());
            let result = handle_tool_call(name, &args, task_meta, engine, jobs);
            json!({ "jsonrpc": "2.0", "id": req_id, "result": result })
        }
        "tasks/get" => {
            let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Missing taskId" }
                });
            };
            match jobs.get(task_id, false) {
                Some(snap) => {
                    json!({ "jsonrpc": "2.0", "id": req_id, "result": snap.to_mcp_task_json() })
                }
                None => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": format!("Unknown task '{task_id}'") }
                }),
            }
        }
        "tasks/list" => {
            let list: Vec<Value> = jobs
                .list()
                .into_iter()
                .map(|s| s.to_mcp_task_json())
                .collect();
            json!({ "jsonrpc": "2.0", "id": req_id, "result": { "tasks": list } })
        }
        "tasks/cancel" => {
            let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Missing taskId" }
                });
            };
            match jobs.cancel(task_id) {
                Ok(snap) => {
                    json!({ "jsonrpc": "2.0", "id": req_id, "result": snap.to_mcp_task_json() })
                }
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": msg }
                }),
            }
        }
        "tasks/result" => {
            let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Missing taskId" }
                });
            };
            match jobs.wait(task_id, MAX_WAIT_MS) {
                Ok(outcome) => {
                    let snap = outcome.snapshot;
                    let result = snap.mcp_result.unwrap_or_else(|| {
                        json!({
                            "isError": snap.is_error,
                            "content": [{ "type": "text", "text": snap.status_message }]
                        })
                    });
                    json!({ "jsonrpc": "2.0", "id": req_id, "result": result })
                }
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": msg }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }),
    }
}

fn handle_tool_call(
    name: &str,
    args: &Value,
    task_meta: Option<&Value>,
    engine: &mut BrowserEngine,
    jobs: &Arc<JobRegistry>,
) -> Value {
    if name == "tabwire_status" {
        if let Some(action) = args.get("job_action").and_then(Value::as_str) {
            return handle_job_action(jobs, action, args);
        }
    }

    let async_eligible = matches!(name, "tabwire_batch" | "tabwire_goto");
    if async_eligible {
        if let Some(meta) = task_meta {
            let ttl_ms = meta
                .get("ttl")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_TASK_TTL_MS);
            let tool_name = name.to_owned();
            let args_owned = args.clone();
            let shared = engine.shared_state();
            let summary = summarize_tool_call(name, args);
            let outcome = jobs.launch(
                name,
                summary,
                LaunchMode::McpTask { ttl_ms },
                move |cancel_flag| run_isolated_tool(&tool_name, &args_owned, shared, cancel_flag),
            );
            return match outcome {
                LaunchOutcome::Promoted(snap) => json!({ "task": snap.to_mcp_task_json() }),
                LaunchOutcome::Immediate(payload) => payload.mcp_result,
            };
        }

        let wait_ms = args
            .get("wait_ms")
            .and_then(Value::as_u64)
            .or_else(env_auto_async_ms);
        if let Some(grace_ms) = wait_ms {
            let tool_name = name.to_owned();
            let args_owned = args.clone();
            let shared = engine.shared_state();
            let summary = summarize_tool_call(name, args);
            let outcome = jobs.launch(
                name,
                summary,
                LaunchMode::GraceWindow { grace_ms },
                move |cancel_flag| run_isolated_tool(&tool_name, &args_owned, shared, cancel_flag),
            );
            return match outcome {
                LaunchOutcome::Immediate(payload) => payload.mcp_result,
                LaunchOutcome::Promoted(snap) => snap.format_running_mcp(),
            };
        }
    }

    match engine.dispatch(name, args) {
        Ok(tool_out) => tool_out.into_mcp(),
        Err(err) => json!({
            "isError": true,
            "content": [{ "type": "text", "text": format!("Tabwire Error: {err}") }]
        }),
    }
}

fn run_isolated_tool(
    name: &str,
    args: &Value,
    shared: std::sync::Arc<std::sync::Mutex<engine::SharedEngineState>>,
    cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> JobResultPayload {
    let mut worker = BrowserEngine::with_shared_state(shared, Some(cancel_flag));
    match worker.dispatch(name, args) {
        Ok(tool_out) => JobResultPayload {
            mcp_result: tool_out.into_mcp(),
            is_error: false,
        },
        Err(err) => JobResultPayload {
            mcp_result: json!({
                "isError": true,
                "content": [{ "type": "text", "text": format!("Tabwire Error: {err}") }]
            }),
            is_error: true,
        },
    }
}

fn summarize_tool_call(name: &str, args: &Value) -> String {
    if name == "tabwire_goto" {
        let url = args.get("url").and_then(Value::as_str).unwrap_or("?");
        return format!("goto {url}");
    }
    let script = args.get("script").and_then(Value::as_str).unwrap_or("");
    format!("batch {script}")
}

fn handle_job_action(jobs: &JobRegistry, action: &str, args: &Value) -> Value {
    match action {
        "list" => {
            let list = jobs.list();
            if list.is_empty() {
                return json!({
                    "content": [{ "type": "text", "text": "[no active or recent Tabwire background jobs]" }]
                });
            }
            let lines: Vec<String> = list
                .into_iter()
                .map(|j| {
                    format!(
                        "{}: status={} tool={} elapsed={}ms {}",
                        j.id,
                        j.status.as_tool_str(),
                        j.tool,
                        j.elapsed_ms,
                        j.summary
                    )
                })
                .collect();
            json!({ "content": [{ "type": "text", "text": lines.join("\n") }] })
        }
        "read" => {
            let Some(id) = args.get("job_id").and_then(Value::as_str) else {
                return json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "job_action='read' requires 'job_id'" }]
                });
            };
            match jobs.read_delta_mcp(id) {
                Ok(v) => v,
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e }] }),
            }
        }
        "wait" => {
            let Some(id) = args.get("job_id").and_then(Value::as_str) else {
                return json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "job_action='wait' requires 'job_id'" }]
                });
            };
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(15_000)
                .min(MAX_WAIT_MS);
            match jobs.wait(id, timeout_ms) {
                Ok(outcome) => JobRegistry::format_wait_mcp(&outcome),
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e }] }),
            }
        }
        "cancel" => {
            let Some(id) = args.get("job_id").and_then(Value::as_str) else {
                return json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "job_action='cancel' requires 'job_id'" }]
                });
            };
            match jobs.cancel(id) {
                Ok(snap) => json!({
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": format!("[status=failed | job_id={}]\n{}", snap.id, snap.status_message)
                    }]
                }),
                Err(e) => json!({ "isError": true, "content": [{ "type": "text", "text": e }] }),
            }
        }
        other => json!({
            "isError": true,
            "content": [{ "type": "text", "text": format!("unknown job_action '{other}' (expected wait|read|cancel|list)") }]
        }),
    }
}

fn write_json_locked(out: &Mutex<io::Stdout>, val: &Value) -> io::Result<()> {
    let s = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    let mut guard = out.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(s.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_negotiates_mcp_tasks_for_2025_11_25_and_handles_tasks_list() {
        let mut engine = BrowserEngine::new();
        let jobs = Arc::new(JobRegistry::new());
        let init_new = handle_rpc(
            "initialize",
            &json!(1),
            &json!({ "protocolVersion": "2025-11-25" }),
            &mut engine,
            &jobs,
        );
        assert_eq!(init_new["result"]["protocolVersion"], "2025-11-25");
        assert!(init_new["result"]["capabilities"]["tasks"].is_object());

        let init_old = handle_rpc(
            "initialize",
            &json!(2),
            &json!({ "protocolVersion": "2024-11-05" }),
            &mut engine,
            &jobs,
        );
        assert_eq!(init_old["result"]["protocolVersion"], "2024-11-05");
        assert!(init_old["result"]["capabilities"]["tasks"].is_null());

        let tlist = handle_rpc("tasks/list", &json!(3), &json!({}), &mut engine, &jobs);
        assert_eq!(tlist["result"]["tasks"], json!([]));

        let jlist = handle_rpc(
            "tools/call",
            &json!(4),
            &json!({ "name": "tabwire_status", "arguments": { "job_action": "list" } }),
            &mut engine,
            &jobs,
        );
        assert!(jlist["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("no active"));
    }

    #[test]
    fn tab_lock_map_isolates_different_tabs_and_serializes_same_tab() {
        let locks = TabLockMap::default();
        let k1 = tab_lock_key("tabwire_snap", &json!({ "tabId": 101 }));
        let k2 = tab_lock_key("tabwire_snap", &json!({ "tabId": 202 }));
        let k1_dup = tab_lock_key("tabwire_act", &json!({ "tabId": "101" }));
        assert_eq!(k1, "tab:101");
        assert_eq!(k2, "tab:202");
        assert_eq!(k1, k1_dup);

        let mu1 = locks.lock_for(&k1);
        let mu1_dup = locks.lock_for(&k1_dup);
        let mu2 = locks.lock_for(&k2);
        assert!(Arc::ptr_eq(&mu1, &mu1_dup));
        assert!(!Arc::ptr_eq(&mu1, &mu2));
    }
}
