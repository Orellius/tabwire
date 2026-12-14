//! Authenticated localhost HTTP JSON-RPC bridge (`tabwire serve [--port 18768]`)
//! so Playwright, Puppeteer, Selenium, Python, Bun, or any external automation framework
//! can invoke Tabwire's unified multi-browser engine and discover CDP endpoints.

use crate::engine::BrowserEngine;
use crate::native_host::{load_or_create_tabwire_config, tokens_equal};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_HTTP_PORT: u16 = 18768;

pub fn run_http_bridge(port: u16) -> i32 {
    let (_, token) = match load_or_create_tabwire_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("tabwire serve config error: {e}");
            return 1;
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tabwire serve bind 127.0.0.1:{port} failed: {e}");
            return 1;
        }
    };

    println!(
        "Tabwire HTTP JSON-RPC bridge listening on http://127.0.0.1:{port}\n\
         Endpoints:\n\
           GET  /health    (public liveness check)\n\
           GET  /endpoint  (Authorization: Bearer <token> — Playwright/Puppeteer/Selenium endpoints)\n\
           POST /rpc       (Authorization: Bearer <token> — {{ \"tool\": \"tabwire_snap\", \"args\": {{}} }})\n\
         Auth token loaded from ~/.config/tabwire/config.json (never logged)."
    );

    let engine = Arc::new(Mutex::new(BrowserEngine::new()));
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        handle_http(&mut stream, &token, &engine);
    }
    0
}

fn handle_http(stream: &mut TcpStream, expected_token: &str, engine: &Arc<Mutex<BrowserEngine>>) {
    let Ok((method, path, headers, body)) = read_http_request(stream) else {
        return;
    };

    if method == "GET" && path == "/health" {
        let _ = write_http_json(
            stream,
            200,
            &json!({ "ok": true, "name": "Tabwire", "version": env!("CARGO_PKG_VERSION") }),
        );
        return;
    }

    // Constant-time Bearer auth check for all privileged endpoints
    let auth = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let provided = auth.strip_prefix("Bearer ").unwrap_or("").trim();
    if !tokens_equal(provided, expected_token) {
        let _ = write_http_json(
            stream,
            401,
            &json!({ "ok": false, "error": "Unauthorized: pass Authorization: Bearer <token from ~/.config/tabwire/config.json>" }),
        );
        return;
    }

    if method == "GET" && path == "/endpoint" {
        let mut eng = engine.lock().unwrap_or_else(|e| e.into_inner());
        let info = eng.framework_endpoint_info();
        let _ = write_http_json(stream, 200, &info);
        return;
    }

    if method == "POST" && path == "/rpc" {
        let req: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                let _ = write_http_json(
                    stream,
                    400,
                    &json!({ "ok": false, "error": format!("Invalid JSON body: {e}") }),
                );
                return;
            }
        };
        let tool = req.get("tool").and_then(|v| v.as_str()).unwrap_or("");
        let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
        let mut eng = engine.lock().unwrap_or_else(|e| e.into_inner());
        match eng.dispatch(tool, &args) {
            Ok(out) => {
                let _ = write_http_json(
                    stream,
                    200,
                    &json!({
                        "ok": true,
                        "text": out.plain_text(),
                        "mcp": out.into_mcp()
                    }),
                );
            }
            Err(err) => {
                let _ = write_http_json(stream, 400, &json!({ "ok": false, "error": err }));
            }
        }
        return;
    }

    let _ = write_http_json(
        stream,
        404,
        &json!({ "ok": false, "error": format!("Not found: {method} {path}") }),
    );
}

type HttpReq = (String, String, Vec<(String, String)>, Vec<u8>);

fn read_http_request(stream: &mut TcpStream) -> Result<HttpReq, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err("headers too large".into());
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().unwrap_or(0).min(8 * 1024 * 1024);
            }
            headers.push((key, val));
        }
    }

    let target = header_end + content_len;
    while buf.len() < target {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = buf[header_end..buf.len().min(target)].to_vec();
    Ok((method, path, headers, body))
}

fn write_http_json(stream: &mut TcpStream, status: u16, payload: &Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}
