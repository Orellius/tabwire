use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const TABWIRE_HUB_PORT: u16 = 18766;
const MAX_NATIVE_MSG_BYTES: usize = 32 * 1024 * 1024;

pub fn tabwire_config_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home)
        .join(".config")
        .join("tabwire")
        .join("config.json")
}

pub fn tabwire_browsers_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".tabwire").join("browsers")
}

/// Loads or atomically generates the 0600 local-auth secret for Tabwire IPC.
/// Never logs or prints the token.
pub fn load_or_create_tabwire_config() -> Result<(u16, String), String> {
    let path = tabwire_config_path();
    let mut port = TABWIRE_HUB_PORT;

    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(p) = v.get("port").and_then(|x| x.as_u64()) {
                if p > 0 && p < 65536 {
                    port = p as u16;
                }
            }
            if let Some(t) = v.get("token").and_then(|x| x.as_str()) {
                if t.len() >= 32 {
                    return Ok((port, t.to_string()));
                }
            }
        }
    }

    let mut rand_bytes = [0u8; 32];
    let mut urand =
        fs::File::open("/dev/urandom").map_err(|e| format!("urandom open failed: {e}"))?;
    urand
        .read_exact(&mut rand_bytes)
        .map_err(|e| format!("urandom read failed: {e}"))?;
    let mut token = String::with_capacity(64);
    for b in rand_bytes {
        token.push_str(&format!("{b:02x}"));
    }

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let body = serde_json::to_string_pretty(&json!({ "port": port, "token": token }))
        .map_err(|e| e.to_string())?
        + "\n";
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("config write failed: {e}"))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    f.write_all(body.as_bytes())
        .map_err(|e| format!("config write failed: {e}"))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| format!("config rename failed: {e}"))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

    Ok((port, token))
}

pub(crate) fn tokens_equal(a: &str, b: &str) -> bool {
    let ba = a.as_bytes();
    let bb = b.as_bytes();
    if ba.len() != bb.len() || ba.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ba.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn read_native_msg(reader: &mut impl Read) -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid native message size: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let val: Value = serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(val))
}

pub fn write_native_msg(writer: &mut impl Write, val: &Value) -> io::Result<()> {
    let bytes =
        serde_json::to_vec(val).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()
}

enum IpcStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl IpcStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            IpcStream::Unix(u) => Ok(IpcStream::Unix(u.try_clone()?)),
            IpcStream::Tcp(t) => Ok(IpcStream::Tcp(t.try_clone()?)),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) {
        match self {
            IpcStream::Unix(u) => {
                let _ = u.set_read_timeout(dur);
            }
            IpcStream::Tcp(t) => {
                let _ = t.set_read_timeout(dur);
                let _ = t.set_nodelay(true);
            }
        }
    }
}

impl Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            IpcStream::Unix(u) => u.read(buf),
            IpcStream::Tcp(t) => t.read(buf),
        }
    }
}

impl Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            IpcStream::Unix(u) => u.write(buf),
            IpcStream::Tcp(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            IpcStream::Unix(u) => u.flush(),
            IpcStream::Tcp(t) => t.flush(),
        }
    }
}

type PendingEntry = (Arc<Mutex<IpcStream>>, String);
type PendingMap = Arc<Mutex<HashMap<String, PendingEntry>>>;

fn detect_parent_browser() -> Option<&'static str> {
    // Walk up 3 parent processes via `ps` so privacy-hardened browsers (Zen, Floorp,
    // LibreWolf, Helium, Dia, Arc, Comet) are identified accurately even when UA is masked.
    let mut pid = std::process::id();
    for _ in 0..4 {
        let out = std::process::Command::new("ps")
            .args(["-o", "ppid=,comm=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut parts = line.splitn(2, char::is_whitespace);
        let ppid = parts.next()?.trim().parse::<u32>().ok()?;
        let comm = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        for (needle, name) in [
            ("brave", "brave"),
            ("zen", "zen"),
            ("floorp", "floorp"),
            ("librewolf", "librewolf"),
            ("helium", "helium"),
            ("comet", "comet"),
            ("vivaldi", "vivaldi"),
            ("opera", "opera"),
            ("microsoft edge", "edge"),
            ("msedge", "edge"),
            ("google chrome", "chrome"),
            ("/arc.app/", "arc"),
            ("/dia.app/", "dia"),
            ("firefox", "firefox"),
        ] {
            if comm.contains(needle) {
                return Some(name);
            }
        }
        if ppid <= 1 || ppid == pid {
            break;
        }
        pid = ppid;
    }
    None
}

fn write_browser_meta(meta_path: &Path, sock_path: &Path, hello: Option<&Value>) {
    let pid = std::process::id();
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let hello_browser = hello
        .and_then(|v| v.get("browser"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let browser = detect_parent_browser().unwrap_or(hello_browser);
    let engine = hello
        .and_then(|v| v.get("engine"))
        .and_then(|v| v.as_str())
        .unwrap_or("chromium");
    let version = hello
        .and_then(|v| v.get("version"))
        .and_then(|v| v.as_str())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let capabilities = hello
        .and_then(|v| v.get("capabilities"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let body = json!({
        "pid": pid,
        "socket": sock_path.to_string_lossy(),
        "browser": browser,
        "engine": engine,
        "version": version,
        "capabilities": capabilities,
        "started_at": started
    })
    .to_string();

    let tmp = meta_path.with_extension("json.tmp");
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
    {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        let _ = f.write_all(body.as_bytes());
        drop(f);
        let _ = fs::rename(&tmp, meta_path);
        let _ = fs::set_permissions(meta_path, fs::Permissions::from_mode(0o600));
    }
}

/// Runs Tabwire's multi-browser Native Messaging Host.
/// Binds a private per-browser 0600 Unix domain socket in `~/.tabwire/browsers/{pid}.sock`
/// so Brave, Chrome, Arc, Firefox, Zen, Edge, etc. can all stay connected simultaneously
/// with zero port collisions, plus an opportunistic loopback TCP listener on `:18766`.
pub fn run() -> i32 {
    let (mut port, token) = match load_or_create_tabwire_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("tabwire native-host config error: {e}");
            return 1;
        }
    };
    if let Ok(env_p) = std::env::var("TABWIRE_HUB_PORT") {
        if let Ok(p) = env_p.parse::<u16>() {
            if p > 0 {
                port = p;
            }
        }
    }

    let bdir = tabwire_browsers_dir();
    if let Err(e) = fs::create_dir_all(&bdir) {
        eprintln!("tabwire browsers dir error: {e}");
        return 1;
    }
    let _ = fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700));

    let pid = std::process::id();
    let sock_path = bdir.join(format!("{pid}.sock"));
    let meta_path = bdir.join(format!("{pid}.json"));
    let _ = fs::remove_file(&sock_path);

    let unix_listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tabwire unix bind {} failed: {e}", sock_path.display());
            return 1;
        }
    };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    write_browser_meta(&meta_path, &sock_path, None);

    let stdout_lock = Arc::new(Mutex::new(io::stdout()));
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let next_client = Arc::new(AtomicU64::new(1));
    let token_arc = Arc::new(token);

    // 1. Unix domain socket acceptor thread (always active — zero collisions across browsers)
    {
        let token = Arc::clone(&token_arc);
        let stdout_lock = Arc::clone(&stdout_lock);
        let pending = Arc::clone(&pending);
        let next_client = Arc::clone(&next_client);
        thread::spawn(move || {
            for incoming in unix_listener.incoming() {
                let Ok(stream) = incoming else { continue };
                let token = Arc::clone(&token);
                let stdout_lock = Arc::clone(&stdout_lock);
                let pending = Arc::clone(&pending);
                let cid = next_client.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    handle_client(IpcStream::Unix(stream), cid, &token, stdout_lock, pending);
                });
            }
        });
    }

    // 2. Opportunistic loopback TCP :18766 acceptor (non-fatal if another browser owns it)
    if let Ok(tcp_listener) = TcpListener::bind(("127.0.0.1", port)) {
        let token = Arc::clone(&token_arc);
        let stdout_lock = Arc::clone(&stdout_lock);
        let pending = Arc::clone(&pending);
        let next_client = Arc::clone(&next_client);
        thread::spawn(move || {
            for incoming in tcp_listener.incoming() {
                let Ok(stream) = incoming else { continue };
                let token = Arc::clone(&token);
                let stdout_lock = Arc::clone(&stdout_lock);
                let pending = Arc::clone(&pending);
                let cid = next_client.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    handle_client(IpcStream::Tcp(stream), cid, &token, stdout_lock, pending);
                });
            }
        });
    }

    // 3. Main Native Messaging read loop (browser extension -> Rust clients)
    let mut stdin = io::stdin().lock();
    while let Ok(Some(msg)) = read_native_msg(&mut stdin) {
        if msg.get("type").and_then(|v| v.as_str()) == Some("ext_hello") {
            write_browser_meta(&meta_path, &sock_path, Some(&msg));
            continue;
        }
        let Some(prefixed_id) = msg.get("id").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let entry = {
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&prefixed_id)
        };
        if let Some((client_writer, orig_id)) = entry {
            let mut forwarded = msg;
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("id".to_string(), Value::String(orig_id));
            }
            if let Ok(mut line) = serde_json::to_string(&forwarded) {
                line.push('\n');
                if let Ok(mut sock) = client_writer.lock() {
                    let _ = sock.write_all(line.as_bytes());
                    let _ = sock.flush();
                }
            }
        }
    }

    // Browser closed / extension disconnected: wake waiting clients & clean socket files
    let orphans: Vec<PendingEntry> = {
        let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, v)| v).collect()
    };
    for (writer, orig_id) in orphans {
        let err_line = json!({
            "id": orig_id,
            "type": "tool_error",
            "error": "Tabwire extension disconnected mid-call"
        })
        .to_string()
            + "\n";
        if let Ok(mut sock) = writer.lock() {
            let _ = sock.write_all(err_line.as_bytes());
            let _ = sock.flush();
        }
    }
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&meta_path);
    0
}

fn handle_client(
    stream: IpcStream,
    client_id: u64,
    expected_token: &str,
    native_stdout: Arc<Mutex<io::Stdout>>,
    pending: PendingMap,
) {
    stream.set_read_timeout(Some(Duration::from_secs(3)));
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(write_half));
    let mut reader = BufReader::new(stream);

    // 1. Authenticated client_hello handshake
    let mut hello_line = String::new();
    if reader.read_line(&mut hello_line).unwrap_or(0) == 0 {
        return;
    }
    let hello: Value = match serde_json::from_str(hello_line.trim()) {
        Ok(v) => v,
        Err(_) => return,
    };
    let kind = hello.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let tok = hello.get("token").and_then(|v| v.as_str()).unwrap_or("");
    if kind != "client_hello" || !tokens_equal(tok, expected_token) {
        if let Ok(mut s) = writer.lock() {
            let _ = s.write_all(b"{\"type\":\"error\",\"error\":\"unauthorized\"}\n");
            let _ = s.flush();
        }
        return;
    }
    if let Ok(mut s) = writer.lock() {
        let ack = json!({
            "type": "client_ack",
            "version": env!("CARGO_PKG_VERSION"),
            "host": "tabwire-rust"
        })
        .to_string()
            + "\n";
        if s.write_all(ack.as_bytes()).is_err() || s.flush().is_err() {
            return;
        }
    }
    reader.get_ref().set_read_timeout(None);

    // 2. Forward tool_requests over Native Messaging stdout
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if req.get("type").and_then(|v| v.as_str()) != Some("tool_request") {
            continue;
        }
        let Some(orig_id) = req.get("id").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let prefixed = format!("c{client_id}:{orig_id}");
        {
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(prefixed.clone(), (Arc::clone(&writer), orig_id.clone()));
        }

        let mut forwarded = req;
        if let Some(obj) = forwarded.as_object_mut() {
            obj.insert("id".to_string(), Value::String(prefixed.clone()));
        }
        let write_res = {
            let mut out = native_stdout.lock().unwrap_or_else(|e| e.into_inner());
            write_native_msg(&mut *out, &forwarded)
        };
        if write_res.is_err() {
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&prefixed);
            break;
        }
    }

    let prefix = format!("c{client_id}:");
    let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|k, _| !k.starts_with(&prefix));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrips_native_messaging_frames() {
        let msg = json!({ "id": "c1:7", "type": "tool_request", "tool": "nav.goto", "args": { "url": "https://example.com" } });
        let mut buf = Vec::new();
        write_native_msg(&mut buf, &msg).unwrap();
        let decoded = read_native_msg(&mut Cursor::new(&buf)).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn constant_time_token_check() {
        assert!(tokens_equal("abc123", "abc123"));
        assert!(!tokens_equal("abc123", "abc124"));
        assert!(!tokens_equal("abc", "abcd"));
        assert!(!tokens_equal("", ""));
    }

    #[test]
    fn unix_ipc_rejects_bad_token_and_accepts_valid_hello() {
        let sock = std::env::temp_dir().join(format!("tabwire_test_{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let sock_clone = sock.clone();
        let expected = "0123456789abcdef0123456789abcdef".to_string();

        let server = thread::spawn(move || {
            let stdout_lock = Arc::new(Mutex::new(io::stdout()));
            let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
            for cid in 1..=2 {
                let (stream, _) = listener.accept().unwrap();
                handle_client(
                    IpcStream::Unix(stream),
                    cid,
                    &expected,
                    Arc::clone(&stdout_lock),
                    Arc::clone(&pending),
                );
            }
        });

        // 1. Bad token gets rejected cleanly
        {
            let mut bad = UnixStream::connect(&sock_clone).unwrap();
            bad.write_all(b"{\"type\":\"client_hello\",\"token\":\"wrong\"}\n")
                .unwrap();
            bad.flush().unwrap();
            let mut r = BufReader::new(bad);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("unauthorized"));
        }

        // 2. Valid token receives client_ack
        {
            let mut good = UnixStream::connect(&sock_clone).unwrap();
            good.write_all(
                b"{\"type\":\"client_hello\",\"token\":\"0123456789abcdef0123456789abcdef\"}\n",
            )
            .unwrap();
            good.flush().unwrap();
            let mut r = BufReader::new(good);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("client_ack"));
            assert!(line.contains("tabwire-rust"));
        }

        server.join().unwrap();
        let _ = fs::remove_file(&sock);
    }
}
