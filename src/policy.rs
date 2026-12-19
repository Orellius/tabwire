use std::fs;
use std::path::{Path, PathBuf};

/// Named Hard Lock policy presets selectable in `~/.config/tabwire/policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyMode {
    /// Smooth daily default: auto-allows routine reads, navigation, search, typing, and
    /// non-risk form submits, while preserving an unbypassable Hard Lock on destructive,
    /// payment/billing/checkout, security/password, upload, eval, and WebMCP actions.
    #[default]
    TrustedNonRisk,
    /// Alias kept for explicit `policy_mode = "default"` configs (same smooth behavior).
    Default,
    /// Opt-in strict mode: also gates every routine external form submission.
    Strict,
}

impl PolicyMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase()
            .as_str()
        {
            "strict" => Some(Self::Strict),
            "default" => Some(Self::Default),
            "trusted-non-risk" | "trusted_non_risk" => Some(Self::TrustedNonRisk),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Default => "default",
            Self::TrustedNonRisk => "trusted-non-risk",
        }
    }
}

/// Hard Lock configuration enforcing mandatory human approval in an isolated UI
/// for high-risk clicks, external form submissions, uploads, and arbitrary JS eval.
/// Enabled by default; cannot be disabled via MCP/CLI parameters or env vars.
#[derive(Debug, Clone)]
pub struct HardLockConfig {
    pub enabled: bool,
    pub policy_mode: PolicyMode,
    pub gate_risk_controls: bool,
    pub gate_uploads: bool,
    pub gate_external_submits: bool,
    pub gate_eval: bool,
    pub local_dev_exempt: bool,
    pub eval_allow_origins: Vec<String>,
    pub trusted_domains: Vec<String>,
    pub timeout_secs: u64,
}

impl Default for HardLockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy_mode: PolicyMode::TrustedNonRisk,
            gate_risk_controls: true,
            gate_uploads: true,
            gate_external_submits: false,
            gate_eval: true,
            local_dev_exempt: true,
            eval_allow_origins: vec![
                "http://127.0.0.1".into(),
                "http://localhost".into(),
                "http://[::1]".into(),
            ],
            trusted_domains: Vec::new(),
            timeout_secs: 60,
        }
    }
}

/// Local security & trust-boundary policy loaded from `~/.config/tabwire/policy.toml`.
/// Enforces domain block/read-only rules, sensitive upload guards, and Hard Lock rules.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub blocked_domains: Vec<String>,
    pub readonly_domains: Vec<String>,
    pub upload_roots: Vec<PathBuf>,
    pub hard_lock: HardLockConfig,
}

impl Policy {
    pub fn config_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home)
            .join(".config")
            .join("tabwire")
            .join("policy.toml")
    }

    pub fn load_default() -> Self {
        let path = Self::config_path();
        let mut policy = match fs::read_to_string(&path) {
            Ok(raw) => Self::parse_toml(&raw),
            Err(_) => Self::default(),
        };
        // Tighten-only env hook for testing Hard Lock on localhost fixtures (never disables Hard Lock!)
        if std::env::var("TABWIRE_HARD_LOCK_STRICT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            policy.hard_lock.enabled = true;
            policy.hard_lock.local_dev_exempt = false;
            policy.hard_lock.eval_allow_origins.clear();
        }
        policy
    }

    pub fn host_matches_any(host: &str, patterns: &[String]) -> bool {
        matches_any_domain(host, patterns)
    }

    /// Minimal zero-dependency parser for flat TOML keys:
    ///   blocked_domains = ["bank.example.com", "*.chase.com"]
    ///   readonly_domains = ["mail.google.com"]
    ///   upload_roots = ["/Users/me/Documents"]
    ///   hard_lock = true
    ///   hard_lock_gate_eval = true
    ///   hard_lock_gate_uploads = true
    ///   hard_lock_gate_external_submits = true
    ///   hard_lock_local_dev_exempt = true
    ///   hard_lock_timeout_secs = 60
    ///   eval_allow_origins = ["http://127.0.0.1", "http://localhost"]
    ///   hard_lock_trusted_domains = []
    pub fn parse_toml(raw: &str) -> Self {
        let mut policy = Self::default();
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() || trimmed.starts_with('[') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "blocked_domains" => policy.blocked_domains = parse_string_list(val),
                "readonly_domains" => policy.readonly_domains = parse_string_list(val),
                "upload_roots" => {
                    policy.upload_roots = parse_string_list(val)
                        .into_iter()
                        .map(expand_tilde)
                        .collect();
                }
                "hard_lock" | "hard_lock_enabled" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.enabled = b;
                    }
                }
                "hard_lock_gate_risk_controls" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.gate_risk_controls = b;
                    }
                }
                "hard_lock_gate_uploads" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.gate_uploads = b;
                    }
                }
                "hard_lock_gate_external_submits" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.gate_external_submits = b;
                    }
                }
                "hard_lock_gate_eval" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.gate_eval = b;
                    }
                }
                "hard_lock_local_dev_exempt" => {
                    if let Some(b) = parse_bool(val) {
                        policy.hard_lock.local_dev_exempt = b;
                    }
                }
                "hard_lock_timeout_secs" => {
                    if let Ok(n) = val.parse::<u64>() {
                        policy.hard_lock.timeout_secs = n.clamp(10, 180);
                    }
                }
                "eval_allow_origins" => {
                    policy.hard_lock.eval_allow_origins = parse_string_list(val);
                }
                "policy_mode" | "hard_lock_mode" => {
                    if let Some(mode) = PolicyMode::parse(val) {
                        policy.hard_lock.policy_mode = mode;
                        match mode {
                            PolicyMode::Strict => {
                                policy.hard_lock.enabled = true;
                                policy.hard_lock.gate_risk_controls = true;
                                policy.hard_lock.gate_external_submits = true;
                            }
                            PolicyMode::Default | PolicyMode::TrustedNonRisk => {
                                policy.hard_lock.enabled = true;
                                policy.hard_lock.gate_risk_controls = true;
                                policy.hard_lock.gate_external_submits = false;
                            }
                        }
                    }
                }
                "hard_lock_trusted_domains" => {
                    policy.hard_lock.trusted_domains = parse_string_list(val);
                }
                _ => {}
            }
        }
        policy
    }

    pub fn check_url(&self, url: &str, is_mutation: bool) -> Result<(), String> {
        if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err("POLICY_MALFORMED_URL: control characters are not allowed in URLs".into());
        }
        if let Some((_, after_scheme)) = url.split_once("://") {
            let raw_auth = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if raw_auth.contains('\\') {
                return Err("POLICY_MALFORMED_URL: backslash in URL authority is forbidden".into());
            }
        }
        let Some(host) = extract_host(url) else {
            return Ok(());
        };
        if matches_any_domain(&host, &self.blocked_domains) {
            return Err(format!(
                "POLICY_BLOCKED: domain '{host}' is listed in blocked_domains (~/.config/tabwire/policy.toml)"
            ));
        }
        if is_mutation && matches_any_domain(&host, &self.readonly_domains) {
            return Err(format!(
                "POLICY_READONLY: domain '{host}' is read-only (~/.config/tabwire/policy.toml)"
            ));
        }
        Ok(())
    }

    /// Rejects uploading sensitive secret/credential files and enforces optional `upload_roots`.
    pub fn validate_upload_path(&self, path_str: &str) -> Result<String, String> {
        let p = Path::new(path_str);
        if !p.is_absolute() {
            return Err(format!("upload path must be absolute: {path_str}"));
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let cp = CString::new(p.as_os_str().as_bytes())
                .map_err(|_| "upload path contains NUL byte".to_string())?;
            // SAFETY: `cp` is NUL-terminated; O_NOFOLLOW rejects symlink upload redirection.
            let fd = unsafe {
                libc::open(
                    cp.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "upload file refused or missing (O_NOFOLLOW): {path_str}"
                ));
            }
            // SAFETY: `fd` is uniquely owned by `file` so it closes cleanly on all paths.
            let file = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) };
            let file: fs::File = file;
            // SAFETY: `libc::stat` is a plain C struct safe to zero-initialize.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file.as_raw_fd()` is open and `st` is writable.
            let rc = unsafe { libc::fstat(file.as_raw_fd(), &mut st) };
            if rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink != 1 {
                return Err(format!(
                    "upload file must be a regular non-hardlinked file: {path_str}"
                ));
            }
        }
        if !p.is_file() {
            return Err(format!("upload file does not exist: {path_str}"));
        }
        let norm = p
            .canonicalize()
            .map_err(|e| format!("canonicalize failed: {e}"))?;
        let norm_s = norm.to_string_lossy();
        let base = norm
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        if crate::grant::is_sensitive_upload_path(&norm_s) {
            return Err(format!(
                "Refused uploading sensitive/credential file: {base}"
            ));
        }

        if !self.upload_roots.is_empty() {
            let allowed = self.upload_roots.iter().any(|root| {
                root.canonicalize()
                    .map(|cr| norm.starts_with(&cr))
                    .unwrap_or(false)
            });
            if !allowed {
                return Err(format!(
                    "POLICY_UPLOAD_ROOT: '{}' is outside configured upload_roots",
                    norm.display()
                ));
            }
        }

        Ok(norm.to_string_lossy().to_string())
    }
}

pub fn extract_host(url: &str) -> Option<String> {
    if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return None;
    }
    let after_scheme = url.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    // Reject backslash host/authority obfuscation (parser confusion between browsers & tools)
    if authority.contains('\\') {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Extracts normalized `scheme://host[:port]` origin; returns `None` on malformed/obfuscated URLs.
pub fn extract_origin(url: &str) -> Option<String> {
    if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return None;
    }
    let (scheme, after_scheme) = url.trim().split_once("://")?;
    let scheme_l = scheme.to_ascii_lowercase();
    if scheme_l.is_empty()
        || !scheme_l
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'+')
    {
        return None;
    }
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.contains('\\') || authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .trim()
        .to_ascii_lowercase();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme_l}://{host_port}"))
}

fn matches_any_domain(host: &str, patterns: &[String]) -> bool {
    let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|raw| {
        let pat = raw
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .trim_start_matches("*.")
            .to_string();
        if pat.is_empty() {
            return false;
        }
        norm_host == pat || norm_host.ends_with(&format!(".{pat}"))
    })
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_string_list(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    if let (Some(inner), true) = (trimmed.strip_prefix('['), trimmed.ends_with(']')) {
        let body = &inner[..inner.len() - 1];
        return body
            .split(',')
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    let single = trimmed.trim_matches('"').trim_matches('\'').trim();
    if single.is_empty() {
        Vec::new()
    } else {
        vec![single.to_string()]
    }
}

fn expand_tilde(s: String) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(s)
}

pub fn guess_mime(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "json" => "application/json",
        "txt" | "md" => "text/plain",
        "csv" => "text/csv",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_toml_and_checks_domains() {
        let p = Policy::parse_toml(
            r#"
            # User safety rules
            blocked_domains = ["*.chase.com", "bank.example.org"]
            readonly_domains = ["mail.google.com"]
            "#,
        );
        assert!(p
            .check_url("https://secure.chase.com/login", false)
            .is_err());
        assert!(p.check_url("https://bank.example.org/pay", false).is_err());
        assert!(p.check_url("https://notbank.example.org/", false).is_ok());
        assert!(p.check_url("https://mail.google.com/mail", false).is_ok());
        assert!(p.check_url("https://mail.google.com/mail", true).is_err());
        assert!(p
            .check_url("https://create.roblox.com/dashboard", true)
            .is_ok());
        assert!(p.hard_lock.enabled);
        assert!(p.hard_lock.gate_eval);
        assert!(p.hard_lock.gate_uploads);
    }

    #[test]
    fn parses_hard_lock_policy_settings() {
        let p = Policy::parse_toml(
            r#"
            [hard_lock]
            hard_lock = true
            hard_lock_gate_eval = true
            hard_lock_local_dev_exempt = false
            hard_lock_timeout_secs = 45
            eval_allow_origins = ["http://127.0.0.1:18799"]
            hard_lock_trusted_domains = ["staging.example.dev"]
            "#,
        );
        assert!(p.hard_lock.enabled);
        assert!(p.hard_lock.gate_eval);
        assert!(!p.hard_lock.local_dev_exempt);
        assert_eq!(p.hard_lock.timeout_secs, 45);
        assert_eq!(
            p.hard_lock.eval_allow_origins,
            vec!["http://127.0.0.1:18799"]
        );
        assert_eq!(p.hard_lock.trusted_domains, vec!["staging.example.dev"]);
    }

    #[test]
    fn blocks_sensitive_files_and_enforces_upload_roots() {
        let p = Policy::default();
        let tmp_env = std::env::temp_dir().join("tabwire_test_key.pem");
        let _ = fs::write(&tmp_env, "PRIVATE");
        assert!(p.validate_upload_path(tmp_env.to_str().unwrap()).is_err());
        let _ = fs::remove_file(&tmp_env);

        let allowed_dir = std::env::temp_dir().join("tabwire_allowed_root");
        let _ = fs::create_dir_all(&allowed_dir);
        let ok_file = allowed_dir.join("banner.png");
        let _ = fs::write(&ok_file, "PNG");
        let outside_file = std::env::temp_dir().join("tabwire_outside.png");
        let _ = fs::write(&outside_file, "PNG");

        let restricted = Policy {
            upload_roots: vec![allowed_dir.clone()],
            ..Default::default()
        };
        assert!(restricted
            .validate_upload_path(ok_file.to_str().unwrap())
            .is_ok());
        assert!(restricted
            .validate_upload_path(outside_file.to_str().unwrap())
            .is_err());

        let _ = fs::remove_file(&ok_file);
        let _ = fs::remove_file(&outside_file);
        let _ = fs::remove_dir_all(&allowed_dir);
    }

    #[test]
    fn parses_trusted_non_risk_policy_mode() {
        let p = Policy::parse_toml(
            r#"
            policy_mode = "trusted-non-risk"
            "#,
        );
        assert_eq!(p.hard_lock.policy_mode, PolicyMode::TrustedNonRisk);
        assert!(p.hard_lock.enabled);
        assert!(p.hard_lock.gate_risk_controls);
        assert!(!p.hard_lock.gate_external_submits);
        assert!(p.hard_lock.gate_uploads);
        assert!(p.hard_lock.gate_eval);
    }
}
