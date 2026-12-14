use crate::guard;
use crate::native_host::{tabwire_browsers_dir, tabwire_config_path, TABWIRE_HUB_PORT};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct BrowserEndpoint {
    pub id: String,
    pub browser: String,
    pub engine: String,
    pub version: String,
    pub lazy_cdp: bool,
    pub transport: EndpointTransport,
}

#[derive(Debug, Clone)]
pub enum EndpointTransport {
    Unix(PathBuf),
    Tcp(u16),
}

enum ClientConn {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl ClientConn {
    fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            ClientConn::Unix(u) => Ok(ClientConn::Unix(u.try_clone()?)),
            ClientConn::Tcp(t) => Ok(ClientConn::Tcp(t.try_clone()?)),
        }
    }
}

impl Read for ClientConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ClientConn::Unix(u) => u.read(buf),
            ClientConn::Tcp(t) => t.read(buf),
        }
    }
}

impl Write for ClientConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ClientConn::Unix(u) => u.write(buf),
            ClientConn::Tcp(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ClientConn::Unix(u) => u.flush(),
            ClientConn::Tcp(t) => t.flush(),
        }
    }
}

struct BufferedConn {
    writer: ClientConn,
    reader: BufReader<ClientConn>,
}

impl BufferedConn {
    fn new(stream: ClientConn) -> std::io::Result<Self> {
        let reader_stream = stream.try_clone()?;
        Ok(Self {
            writer: stream,
            reader: BufReader::new(reader_stream),
        })
    }
}

enum ConnectErr {
    StaleSocket(String),
    Transient(String),
}

impl ConnectErr {
    fn into_message(self) -> String {
        match self {
            ConnectErr::StaleSocket(s) | ConnectErr::Transient(s) => s,
        }
    }
}

/// Multi-browser authenticated IPC pool.
/// Discovers all active Tabwire Native Hosts across `~/.tabwire/browsers/*.sock`
/// (Brave, Chrome, Arc, Edge, Vivaldi, Firefox, Zen Browser, Floorp, LibreWolf, etc.)
/// plus loopback TCP fallback (`:18766`), automatically reaping stale sockets.
pub struct BrowserPool {
    config_path: PathBuf,
    default_port: u16,
    port: u16,
    token: String,
    conns: HashMap<String, BufferedConn>,
    endpoints: Vec<BrowserEndpoint>,
    next_id: u64,
    frontmost_cache: Option<(Instant, Option<String>)>,
}

impl BrowserPool {
    pub fn new() -> Self {
        let mut pool = Self {
            config_path: tabwire_config_path(),
            default_port: TABWIRE_HUB_PORT,
            port: TABWIRE_HUB_PORT,
            token: String::new(),
            conns: HashMap::new(),
            endpoints: Vec::new(),
            next_id: 1,
            frontmost_cache: None,
        };
        pool.reload_config();
        pool
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    fn reload_config(&mut self) {
        self.port = self.default_port;
        if let Some((p, t)) = read_hub_config(&self.config_path, self.default_port) {
            self.port = p;
            self.token = t;
        }
        if let Ok(env_p) = std::env::var("TABWIRE_HUB_PORT") {
            if let Ok(p) = env_p.parse::<u16>() {
                if p > 0 {
                    self.port = p;
                }
            }
        }
    }

    /// Scans `~/.tabwire/browsers/*.sock` + TCP fallback, pruning dead sockets.
    pub fn discover(&mut self) -> Vec<BrowserEndpoint> {
        if self.token.len() < 16 {
            self.reload_config();
        }
        let mut found: Vec<BrowserEndpoint> = Vec::new();
        let bdir = tabwire_browsers_dir();

        if let Ok(entries) = fs::read_dir(&bdir) {
            let mut socks: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("sock"))
                .collect();
            socks.sort();

            for sock in socks {
                let stem = sock
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let meta_path = sock.with_extension("json");
                let id = format!("unix:{stem}");

                // Reuse cached live connection or probe socket (reaping dead sockets)
                let alive = if self.conns.contains_key(&id) {
                    true
                } else {
                    match self.connect_and_auth(&EndpointTransport::Unix(sock.clone())) {
                        Ok(conn) => {
                            self.conns.insert(id.clone(), conn);
                            true
                        }
                        Err(ConnectErr::StaleSocket(_)) => {
                            let _ = fs::remove_file(&sock);
                            let _ = fs::remove_file(&meta_path);
                            false
                        }
                        Err(ConnectErr::Transient(_)) => {
                            // Never unlink a live socket on transient handshake/auth/timeout errors
                            false
                        }
                    }
                };
                if !alive {
                    continue;
                }

                let meta = fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                let browser = meta
                    .as_ref()
                    .and_then(|v| v.get("browser"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("browser")
                    .to_string();
                let engine = meta
                    .as_ref()
                    .and_then(|v| v.get("engine"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("chromium")
                    .to_string();
                let version = meta
                    .as_ref()
                    .and_then(|v| v.get("version"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.2.0")
                    .to_string();
                let lazy_cdp = meta
                    .as_ref()
                    .and_then(|v| v.pointer("/capabilities/lazy_cdp"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(engine == "chromium");

                found.push(BrowserEndpoint {
                    id,
                    browser,
                    engine,
                    version,
                    lazy_cdp,
                    transport: EndpointTransport::Unix(sock),
                });
            }
        }

        // Only probe TCP fallback if no Unix socket endpoints were found
        if found.is_empty() && self.token.len() >= 16 {
            let tcp_id = format!("tcp:{}", self.port);
            let alive = if self.conns.contains_key(&tcp_id) {
                true
            } else if let Ok(conn) = self.connect_and_auth(&EndpointTransport::Tcp(self.port)) {
                self.conns.insert(tcp_id.clone(), conn);
                true
            } else {
                false
            };
            if alive {
                found.push(BrowserEndpoint {
                    id: tcp_id,
                    browser: "chromium".into(),
                    engine: "chromium".into(),
                    version: "0.2.0".into(),
                    lazy_cdp: true,
                    transport: EndpointTransport::Tcp(self.port),
                });
            }
        }

        self.endpoints = found.clone();
        found
    }

    pub fn select(&mut self, selector: Option<&str>) -> Option<BrowserEndpoint> {
        if self.endpoints.is_empty() {
            self.discover();
        }
        if let Some(sel) = selector {
            let s = sel.trim().to_ascii_lowercase();
            if !s.is_empty() && s != "auto" {
                if let Some(hit) = self
                    .endpoints
                    .iter()
                    .find(|e| e.browser == s || e.engine == s || e.id == s)
                {
                    return Some(hit.clone());
                }
                // Re-discover once in case a browser was just launched
                self.discover();
                return self
                    .endpoints
                    .iter()
                    .find(|e| e.browser == s || e.engine == s || e.id == s)
                    .cloned();
            }
        }
        if let Some(first) = self.endpoints.first() {
            return Some(first.clone());
        }
        self.discover();
        self.endpoints.first().cloned()
    }

    fn may_trigger_hard_lock(tool: &str, args: &Value) -> bool {
        if args
            .get("hardLock")
            .and_then(|h| h.get("enabled"))
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            return false;
        }
        match tool {
            "page.upload" | "page.eval" => true,
            "page.act" => matches!(
                args.get("action").and_then(|v| v.as_str()).unwrap_or(""),
                "click" | "dblclick" | "key" | "webmcp" | "type" | "fill"
            ),
            _ => false,
        }
    }

    fn cached_frontmost_app(&mut self) -> Option<String> {
        if let Some((at, ref cached)) = self.frontmost_cache {
            if at.elapsed() < Duration::from_millis(500) {
                return cached.clone();
            }
        }
        let app = guard::capture_frontmost_app();
        self.frontmost_cache = Some((Instant::now(), app.clone()));
        app
    }

    fn maybe_restore_after_hard_lock(
        &mut self,
        prev_app: Option<&str>,
        browser: &str,
        res: &Result<Value, String>,
    ) {
        let prompted = match res {
            Ok(val) => val.get("hardLockPrompted").and_then(|v| v.as_bool()) == Some(true),
            Err(err) => {
                err.contains("LOCK_DENIED")
                    || err.contains("LOCK_TIMEOUT")
                    || err.contains("LOCK_TOCTOU_MISMATCH")
                    || err.contains("LOCK_UNTRUSTED_EVENT")
            }
        };
        if !prompted {
            return;
        }
        self.frontmost_cache = None;
        if let Some(bundle_id) = prev_app {
            if !guard::is_browser_bundle_id(bundle_id, browser) {
                guard::restore_frontmost_app(bundle_id);
            }
        }
    }

    pub fn call(
        &mut self,
        selector: Option<&str>,
        tool: &str,
        args: Value,
    ) -> Result<(BrowserEndpoint, Value), String> {
        let ep = self.select(selector).ok_or_else(|| {
            if let Some(s) = selector {
                format!("Requested browser '{s}' is not connected to Tabwire")
            } else {
                "No live browser connected to Tabwire Hub".to_string()
            }
        })?;

        if !self.conns.contains_key(&ep.id) {
            let conn = self
                .connect_and_auth(&ep.transport)
                .map_err(ConnectErr::into_message)?;
            self.conns.insert(ep.id.clone(), conn);
        }

        let prev_app = if Self::may_trigger_hard_lock(tool, &args) {
            self.cached_frontmost_app()
        } else {
            None
        };

        let id = self.next_id.to_string();
        self.next_id += 1;
        let req = json!({
            "id": id,
            "type": "tool_request",
            "tool": tool,
            "args": args,
        });
        let mut wire = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        wire.push('\n');

        let res = self.send_and_recv(&ep.id, &wire, &id);
        self.maybe_restore_after_hard_lock(prev_app.as_deref(), &ep.browser, &res);
        match res {
            Ok(val) => Ok((ep, val)),
            Err(err) => {
                // Drop dead socket; only retry read-only tools or pre-send write failures (never double-fire mutations!)
                self.conns.remove(&ep.id);
                let is_mutating = matches!(
                    tool,
                    "page.act" | "page.upload" | "page.eval" | "page.extract_secret"
                );
                let can_retry = err.contains("write failed")
                    || (!is_mutating && (err.contains("closed") || err.contains("read failed")));
                if can_retry {
                    self.discover();
                    if let Some(ep2) = self.select(selector) {
                        if let Ok(conn) = self.connect_and_auth(&ep2.transport) {
                            self.conns.insert(ep2.id.clone(), conn);
                            let retry_res = self.send_and_recv(&ep2.id, &wire, &id);
                            self.maybe_restore_after_hard_lock(
                                prev_app.as_deref(),
                                &ep2.browser,
                                &retry_res,
                            );
                            if let Ok(val2) = retry_res {
                                return Ok((ep2, val2));
                            }
                            self.conns.remove(&ep2.id);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    fn connect_and_auth(&self, transport: &EndpointTransport) -> Result<BufferedConn, ConnectErr> {
        if self.token.len() < 16 {
            return Err(ConnectErr::Transient(format!(
                "Tabwire auth config missing at {}",
                self.config_path.display()
            )));
        }
        let raw_conn = match transport {
            EndpointTransport::Unix(path) => {
                let u = UnixStream::connect(path).map_err(|e| {
                    let msg = format!("unix connect {} failed: {e}", path.display());
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) {
                        ConnectErr::StaleSocket(msg)
                    } else {
                        ConnectErr::Transient(msg)
                    }
                })?;
                let _ = u.set_read_timeout(Some(Duration::from_secs(210)));
                let _ = u.set_write_timeout(Some(Duration::from_secs(10)));
                ClientConn::Unix(u)
            }
            EndpointTransport::Tcp(port) => {
                let addr = format!("127.0.0.1:{port}");
                let parsed = addr
                    .parse()
                    .map_err(|e| ConnectErr::Transient(format!("bad hub addr: {e}")))?;
                let t = TcpStream::connect_timeout(&parsed, Duration::from_millis(400)).map_err(
                    |_| ConnectErr::Transient(format!("tabwire tcp hub not listening on :{port}")),
                )?;
                let _ = t.set_nodelay(true);
                let _ = t.set_read_timeout(Some(Duration::from_secs(210)));
                let _ = t.set_write_timeout(Some(Duration::from_secs(10)));
                ClientConn::Tcp(t)
            }
        };

        let mut conn = BufferedConn::new(raw_conn)
            .map_err(|e| ConnectErr::Transient(format!("hub stream clone failed: {e}")))?;

        let hello = json!({
            "type": "client_hello",
            "token": self.token,
            "version": env!("CARGO_PKG_VERSION"),
            "client": "tabwire-rust"
        });
        let mut line =
            serde_json::to_string(&hello).map_err(|e| ConnectErr::Transient(e.to_string()))?;
        line.push('\n');
        conn.writer
            .write_all(line.as_bytes())
            .map_err(|e| ConnectErr::Transient(format!("hub hello write failed: {e}")))?;
        conn.writer
            .flush()
            .map_err(|e| ConnectErr::Transient(format!("hub flush failed: {e}")))?;

        let mut ack_line = String::new();
        conn.reader
            .read_line(&mut ack_line)
            .map_err(|e| ConnectErr::Transient(format!("hub ack read failed: {e}")))?;
        let ack: Value = serde_json::from_str(ack_line.trim())
            .map_err(|e| ConnectErr::Transient(format!("invalid hub ack: {e}")))?;
        if ack.get("type").and_then(|v| v.as_str()) != Some("client_ack") {
            let err = ack
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("handshake rejected");
            return Err(ConnectErr::Transient(format!(
                "Tabwire hub handshake failed: {err}"
            )));
        }
        Ok(conn)
    }

    fn send_and_recv(
        &mut self,
        ep_id: &str,
        wire: &str,
        expected_id: &str,
    ) -> Result<Value, String> {
        let conn = self.conns.get_mut(ep_id).ok_or("hub disconnected")?;
        conn.writer
            .write_all(wire.as_bytes())
            .map_err(|e| format!("hub write failed: {e}"))?;
        conn.writer
            .flush()
            .map_err(|e| format!("hub flush failed: {e}"))?;

        loop {
            let mut line = zeroize::Zeroizing::new(String::new());
            let n = conn
                .reader
                .read_line(&mut line)
                .map_err(|e| format!("hub read failed: {e}"))?;
            if n == 0 {
                return Err("hub closed connection mid-call".to_string());
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => continue,
            };
            drop(line);
            if msg.get("id").and_then(|v| v.as_str()) == Some(expected_id) {
                if msg.get("type").and_then(|v| v.as_str()) == Some("tool_error") {
                    let err = msg
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown hub tool error");
                    return Err(err.to_string());
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }
}

fn read_hub_config(path: &Path, default_port: u16) -> Option<(u16, String)> {
    let raw = fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    let port = v
        .get("port")
        .and_then(|x| x.as_u64())
        .filter(|&p| p > 0 && p < 65536)
        .map(|p| p as u16)
        .unwrap_or(default_port);
    let token = v.get("token").and_then(|x| x.as_str())?.to_string();
    Some((port, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn transient_handshake_error_is_not_classified_as_stale_socket() {
        let dir = std::env::temp_dir().join(format!("tabwire_hub_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let sock_path = dir.join("live.sock");
        let _ = fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"{\"type\":\"client_error\",\"error\":\"busy\"}\n");
                let _ = stream.flush();
            }
        });

        let mut pool = BrowserPool::new();
        pool.token = "0123456789abcdef0123456789abcdef".into();
        let res = pool.connect_and_auth(&EndpointTransport::Unix(sock_path.clone()));
        assert!(matches!(res, Err(ConnectErr::Transient(_))));
        assert!(
            sock_path.exists(),
            "live socket must not be unlinked on transient handshake error"
        );

        let _ = server.join();
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn persistent_buffered_conn_preserves_pipelined_lines() {
        let (client, mut server) = UnixStream::pair().expect("unix pair");
        let mut conn = BufferedConn::new(ClientConn::Unix(client)).expect("buffered conn");

        // Server writes two NDJSON lines in a single write() syscall
        server
            .write_all(b"{\"id\":\"1\",\"type\":\"tool_result\",\"result\":\"a\"}\n{\"id\":\"2\",\"type\":\"tool_result\",\"result\":\"b\"}\n")
            .unwrap();
        server.flush().unwrap();

        let mut line1 = String::new();
        let mut line2 = String::new();
        conn.reader.read_line(&mut line1).unwrap();
        conn.reader.read_line(&mut line2).unwrap();
        assert!(line1.contains("\"id\":\"1\""));
        assert!(line2.contains("\"id\":\"2\""));
    }
}
