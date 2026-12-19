use crate::guard::{is_allowed_navigation_url, is_protected_browser_url};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message, WebSocket};

const DEFAULT_CDP_PORT: u16 = 9222;
const MAX_EVENT_CAP: usize = 200;
const CDP_READ_TIMEOUT_SECS: u64 = 30;
const CDP_WRITE_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Debug)]
pub struct CdpTarget {
    pub id: String,
    pub title: String,
    pub url: String,
    pub ws_url: String,
}

#[derive(Default)]
struct TabLogs {
    debug_enabled: bool,
    console: VecDeque<Value>,
    network: VecDeque<Value>,
    pending_req: HashMap<String, (String, String)>,
}

/// Direct 1-hop Chromium DevTools Protocol client over localhost HTTP + WebSocket.
/// Zero Native Messaging, zero MV3 wakeups, sub-15ms action round-trips,
/// plus live per-tab console & network event buffering.
pub struct CdpClient {
    port: u16,
    sockets: HashMap<String, WebSocket<MaybeTlsStream<TcpStream>>>,
    logs: HashMap<String, TabLogs>,
    isolated_contexts: HashMap<String, i64>,
    next_id: u64,
}

impl CdpClient {
    pub fn from_env() -> Self {
        let port = std::env::var("TABWIRE_CDP_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_CDP_PORT);
        Self {
            port,
            sockets: HashMap::new(),
            logs: HashMap::new(),
            isolated_contexts: HashMap::new(),
            next_id: 1,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_reachable(&self) -> bool {
        http_get_localhost(self.port, "/json/version", 200).is_ok()
    }

    pub fn list_pages(&self) -> Result<Vec<CdpTarget>, String> {
        let body = http_get_localhost(self.port, "/json/list", 1500)?;
        let arr: Vec<Value> =
            serde_json::from_str(&body).map_err(|e| format!("bad /json/list: {e}"))?;
        let mut out = Vec::new();
        for item in arr {
            if item.get("type").and_then(|v| v.as_str()) != Some("page") {
                continue;
            }
            let id = item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let ws_url = item
                .get("webSocketDebuggerUrl")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() || ws_url.is_empty() {
                continue;
            }
            out.push(CdpTarget {
                id,
                title: item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                url: item
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ws_url,
            });
        }
        Ok(out)
    }

    pub fn create_tab(&self, url: Option<&str>) -> Result<CdpTarget, String> {
        if let Some(u) = url {
            if !u.is_empty()
                && (!is_allowed_navigation_url(u)
                    || (u.trim() != "about:blank" && is_protected_browser_url(u)))
            {
                return Err(format!(
                    "LOCK_PROTECTED_ORIGIN: refusing to open disallowed/protected URL: {u}"
                ));
            }
        }
        let path = match url {
            Some(u) if !u.is_empty() => format!("/json/new?{}", pct_encode(u)),
            _ => "/json/new".to_string(),
        };
        let body = http_request_localhost(self.port, "PUT", &path, 3000)
            .or_else(|_| http_request_localhost(self.port, "GET", &path, 3000))?;
        let item: Value =
            serde_json::from_str(&body).map_err(|e| format!("bad /json/new response: {e}"))?;
        Ok(CdpTarget {
            id: item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            title: item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            url: item
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            ws_url: item
                .get("webSocketDebuggerUrl")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }

    pub fn close_tab(&mut self, target_id: &str) -> Result<(), String> {
        validate_cdp_target_id(target_id)?;
        self.sockets.remove(target_id);
        self.logs.remove(target_id);
        let _ = http_get_localhost(self.port, &format!("/json/close/{target_id}"), 2000)?;
        Ok(())
    }

    pub fn activate_tab(&self, target_id: &str) -> Result<(), String> {
        validate_cdp_target_id(target_id)?;
        let _ = http_get_localhost(self.port, &format!("/json/activate/{target_id}"), 2000)?;
        Ok(())
    }

    fn resolve_target(&self, target_id: Option<&str>) -> Result<CdpTarget, String> {
        let pages = self.list_pages()?;
        if let Some(tid) = target_id {
            if let Some(found) = pages.iter().find(|p| p.id == tid) {
                if found.url != "about:blank" && is_protected_browser_url(&found.url) {
                    return Err(format!(
                        "LOCK_PROTECTED_ORIGIN: Direct CDP refuses attaching to protected browser/extension target ({})",
                        found.url
                    ));
                }
                return Ok(found.clone());
            }
            return Err(format!("CDP tab not found: {tid}"));
        }
        if let Some(first) = pages
            .into_iter()
            .find(|p| p.url == "about:blank" || !is_protected_browser_url(&p.url))
        {
            return Ok(first);
        }
        // Auto-open a blank page tab if the browser started with zero non-protected page targets
        self.create_tab(Some("about:blank"))
    }

    fn ensure_socket(&mut self, target_id: Option<&str>) -> Result<String, String> {
        // Always resolve live target URL first so cached sockets cannot drift into protected extension origins
        // and `target_id == None` stays consistent with `current_tab_url`.
        let target = self.resolve_target(target_id)?;
        if self.sockets.contains_key(&target.id) {
            return Ok(target.id);
        }
        let (ws, _) = connect(&target.ws_url).map_err(|e| format!("CDP ws connect failed: {e}"))?;
        if let MaybeTlsStream::Plain(tcp) = ws.get_ref() {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(CDP_READ_TIMEOUT_SECS)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(CDP_WRITE_TIMEOUT_SECS)));
        }
        self.sockets.insert(target.id.clone(), ws);
        Ok(target.id)
    }

    pub fn send(
        &mut self,
        target_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let tid = self.ensure_socket(target_id)?;
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();

        let res = self.send_on_socket(&tid, id, &payload);
        if res.is_err() {
            self.sockets.remove(&tid);
        }
        res
    }

    fn send_on_socket(
        &mut self,
        tid: &str,
        expected_id: u64,
        payload: &str,
    ) -> Result<Value, String> {
        {
            let ws = self.sockets.get_mut(tid).ok_or("CDP socket missing")?;
            ws.send(Message::Text(payload.to_string().into()))
                .map_err(|e| format!("CDP send error: {e}"))?;
        }

        let deadline = Instant::now() + Duration::from_secs(CDP_READ_TIMEOUT_SECS);
        loop {
            if Instant::now() >= deadline {
                return Err(format!(
                    "CDP_TIMEOUT: timed out after {CDP_READ_TIMEOUT_SECS}s waiting for response to id={expected_id}"
                ));
            }
            let text = {
                let ws = self.sockets.get_mut(tid).ok_or("CDP socket missing")?;
                let msg = ws.read().map_err(|e| format!("CDP read error: {e}"))?;
                match msg {
                    Message::Text(t) => t,
                    Message::Ping(p) => {
                        let _ = ws.send(Message::Pong(p));
                        continue;
                    }
                    Message::Close(_) => return Err("CDP socket closed".to_string()),
                    _ => continue,
                }
            };
            let v: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v.get("id").and_then(|x| x.as_u64()) == Some(expected_id) {
                if let Some(err) = v.get("error") {
                    return Err(format!("CDP error: {err}"));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            // Buffer incoming async CDP events (console / network) instead of dropping them
            if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
                let params = v.get("params").cloned().unwrap_or(Value::Null);
                self.record_event(tid, method, &params);
            }
        }
    }

    fn record_event(&mut self, tid: &str, method: &str, params: &Value) {
        let logs = self.logs.entry(tid.to_string()).or_default();
        match method {
            "Runtime.consoleAPICalled" => {
                let level = params.get("type").and_then(|v| v.as_str()).unwrap_or("log");
                let text = params
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|a| {
                                a.get("value")
                                    .and_then(|x| {
                                        x.as_str().map(String::from).or_else(|| Some(x.to_string()))
                                    })
                                    .or_else(|| {
                                        a.get("description")
                                            .and_then(|d| d.as_str())
                                            .map(String::from)
                                    })
                                    .unwrap_or_default()
                            })
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                logs.console
                    .push_back(json!({ "level": level, "text": text }));
                while logs.console.len() > MAX_EVENT_CAP {
                    logs.console.pop_front();
                }
            }
            "Runtime.exceptionThrown" => {
                let text = params
                    .pointer("/exceptionDetails/exception/description")
                    .or_else(|| params.pointer("/exceptionDetails/text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Uncaught exception");
                logs.console
                    .push_back(json!({ "level": "error", "text": text }));
                while logs.console.len() > MAX_EVENT_CAP {
                    logs.console.pop_front();
                }
            }
            "Network.requestWillBeSent" => {
                let req_id = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let method = params
                    .pointer("/request/method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET");
                let url = params
                    .pointer("/request/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !req_id.is_empty() && !url.is_empty() {
                    logs.pending_req
                        .insert(req_id.to_string(), (method.to_string(), url.to_string()));
                }
            }
            "Network.responseReceived" => {
                let req_id = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let status = params
                    .pointer("/response/status")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let url = params
                    .pointer("/response/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let (method, prev_url) = logs
                    .pending_req
                    .remove(req_id)
                    .unwrap_or_else(|| ("GET".into(), url.into()));
                logs.network.push_back(json!({
                    "method": method,
                    "url": if url.is_empty() { prev_url } else { url.to_string() },
                    "status": status
                }));
                while logs.network.len() > MAX_EVENT_CAP {
                    logs.network.pop_front();
                }
            }
            _ => {}
        }
    }

    /// Lazily enables Runtime & Network capture on a tab and returns filtered buffered logs.
    pub fn read_debug(
        &mut self,
        target_id: Option<&str>,
        kind: &str,
        only_errors: bool,
        pattern: &str,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        let tid = self.ensure_socket(target_id)?;
        let already = self
            .logs
            .get(&tid)
            .map(|l| l.debug_enabled)
            .unwrap_or(false);
        if !already {
            self.send(Some(&tid), "Runtime.enable", json!({}))?;
            self.send(Some(&tid), "Network.enable", json!({}))?;
            self.logs.entry(tid.clone()).or_default().debug_enabled = true;
        } else {
            // Trigger a quick harmless command so any queued events on the socket get drained
            let _ = self.send(Some(&tid), "Runtime.evaluate", json!({ "expression": "0" }));
        }

        let pat = pattern.to_ascii_lowercase();
        let Some(logs) = self.logs.get(&tid) else {
            return Ok(Vec::new());
        };
        let filtered: Vec<Value> = if kind == "network" {
            logs.network
                .iter()
                .filter(|e| {
                    pat.is_empty()
                        || e.get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&pat)
                })
                .cloned()
                .collect()
        } else {
            logs.console
                .iter()
                .filter(|e| {
                    let lvl = e.get("level").and_then(|v| v.as_str()).unwrap_or("");
                    !only_errors || lvl == "error" || lvl == "warning"
                })
                .filter(|e| {
                    pat.is_empty()
                        || e.get("text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&pat)
                })
                .cloned()
                .collect()
        };
        let start = filtered.len().saturating_sub(limit);
        Ok(filtered[start..].to_vec())
    }

    pub fn eval_js(
        &mut self,
        target_id: Option<&str>,
        expr: &str,
        await_promise: bool,
    ) -> Result<Value, String> {
        let res = self.send(
            target_id,
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": await_promise,
                "userGesture": true
            }),
        )?;
        if let Some(exc) = res.get("exceptionDetails") {
            let msg = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("JS evaluation exception");
            return Err(msg.to_string());
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Evaluates JS inside a dedicated CDP `ISOLATED` world (`Page.createIsolatedWorld`),
    /// shielding `window.__tabwire_state` and secret extraction from hostile MAIN-world page JS.
    pub fn eval_js_isolated(
        &mut self,
        target_id: Option<&str>,
        expr: &str,
        await_promise: bool,
    ) -> Result<Value, String> {
        let cache_key = target_id.unwrap_or("default").to_string();
        for attempt in 0..2 {
            let ctx_id = if let Some(&id) = self.isolated_contexts.get(&cache_key) {
                id
            } else {
                let tree = self.send(target_id, "Page.getFrameTree", json!({}))?;
                let frame_id = tree
                    .pointer("/frameTree/frame/id")
                    .and_then(|v| v.as_str())
                    .ok_or("CDP Page.getFrameTree missing frame.id")?
                    .to_string();
                let world = self.send(
                    target_id,
                    "Page.createIsolatedWorld",
                    json!({
                        "frameId": frame_id,
                        "worldName": "tabwire_isolated",
                        "grantUniveralAccess": false
                    }),
                )?;
                let id = world
                    .get("executionContextId")
                    .and_then(|v| v.as_i64())
                    .ok_or("CDP Page.createIsolatedWorld missing executionContextId")?;
                self.isolated_contexts.insert(cache_key.clone(), id);
                id
            };

            let res = self.send(
                target_id,
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "contextId": ctx_id,
                    "returnByValue": true,
                    "awaitPromise": await_promise,
                    "userGesture": true
                }),
            );
            match res {
                Ok(val) => {
                    if let Some(exc) = val.get("exceptionDetails") {
                        let msg = exc
                            .pointer("/exception/description")
                            .or_else(|| exc.get("text"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("JS evaluation exception");
                        return Err(msg.to_string());
                    }
                    return Ok(val.pointer("/result/value").cloned().unwrap_or(Value::Null));
                }
                Err(err) if attempt == 0 => {
                    // Context likely invalidated by navigation; drop cached ID and recreate once
                    let _ = err;
                    self.isolated_contexts.remove(&cache_key);
                }
                Err(err) => return Err(err),
            }
        }
        Err("CDP isolated world evaluation failed".into())
    }

    pub fn dispatch_key_chord(
        &mut self,
        target_id: Option<&str>,
        chord: &str,
    ) -> Result<(), String> {
        let mut modifiers: i64 = 0;
        let parts: Vec<&str> = chord.split('+').map(|s| s.trim()).collect();
        let main_key = parts.last().copied().unwrap_or(chord);
        for &m in &parts[..parts.len().saturating_sub(1)] {
            match m.to_ascii_lowercase().as_str() {
                "alt" | "option" => modifiers |= 1,
                "ctrl" | "control" => modifiers |= 2,
                "meta" | "cmd" | "command" | "super" => modifiers |= 4,
                "shift" => modifiers |= 8,
                _ => {}
            }
        }
        let norm_key = match main_key {
            "Return" => "Enter",
            "Esc" => "Escape",
            "Space" => " ",
            other => other,
        };
        self.send(
            target_id,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": norm_key, "modifiers": modifiers }),
        )?;
        self.send(
            target_id,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": norm_key, "modifiers": modifiers }),
        )?;
        Ok(())
    }

    pub fn capture_jpeg(
        &mut self,
        target_id: Option<&str>,
        quality: u8,
        full_page: bool,
    ) -> Result<String, String> {
        let res = self.send(
            target_id,
            "Page.captureScreenshot",
            json!({
                "format": "jpeg",
                "quality": quality.clamp(40, 95),
                "captureBeyondViewport": full_page
            }),
        )?;
        res.get("data")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "CDP screenshot missing data".to_string())
    }

    pub fn upload_files(
        &mut self,
        target_id: Option<&str>,
        css_selector: &str,
        files: &[String],
    ) -> Result<(), String> {
        let doc = self.send(
            target_id,
            "DOM.getDocument",
            json!({ "depth": 1, "pierce": true }),
        )?;
        let root_id = doc
            .pointer("/root/nodeId")
            .and_then(|v| v.as_i64())
            .ok_or("CDP DOM.getDocument missing root nodeId")?;
        let q = self.send(
            target_id,
            "DOM.querySelector",
            json!({ "nodeId": root_id, "selector": css_selector }),
        )?;
        let node_id = q
            .get("nodeId")
            .and_then(|v| v.as_i64())
            .filter(|&id| id > 0)
            .ok_or_else(|| format!("CDP DOM.querySelector did not find: {css_selector}"))?;
        self.send(
            target_id,
            "DOM.setFileInputFiles",
            json!({ "nodeId": node_id, "files": files }),
        )?;
        Ok(())
    }
}

fn http_get_localhost(port: u16, path: &str, timeout_ms: u64) -> Result<String, String> {
    http_request_localhost(port, "GET", path, timeout_ms)
}

fn http_request_localhost(
    port: u16,
    method: &str,
    path: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    let path_only = path.split('?').next().unwrap_or(path);
    if !path.starts_with('/')
        || path_only.contains("..")
        || path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err("INVALID_CDP_PATH: rejected unsafe CDP HTTP request path".into());
    }
    let addr = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("addr: {e}"))?,
        Duration::from_millis(timeout_ms),
    )
    .map_err(|e| format!("CDP connect failed on :{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)));

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("http write failed: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("http header read failed: {e}"))?;
        if n == 0 {
            return Err("EOF before HTTP headers completed".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let status_line = head.lines().next().unwrap_or("");
    let content_len = head.lines().find_map(|ln| {
        let (k, v) = ln.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
        } else {
            None
        }
    });

    if let Some(cl) = content_len {
        let target_total = header_end + cl;
        while buf.len() < target_total {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("http body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    } else {
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    }

    let body = String::from_utf8_lossy(&buf[header_end..]).to_string();
    if !status_line.contains(" 200 ") {
        return Err(format!("CDP HTTP {status_line}: {body}"));
    }
    Ok(body)
}

fn validate_cdp_target_id(target_id: &str) -> Result<(), String> {
    if target_id.is_empty()
        || target_id.len() > 128
        || !target_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "INVALID_TAB_ID: CDP target_id must be 1..=128 ASCII [A-Za-z0-9_-] chars".into(),
        );
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
