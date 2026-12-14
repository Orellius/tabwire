use serde_json::{json, Value};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const CHROMIUM_DEV_EXT_ID: &str = "eeghcdkhmopnaampakolhjgoabhmmfoj";
const GECKO_EXT_ID: &str = "tabwire@orellius.ai";

#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    pub dry_run: bool,
    pub native_only: bool,
    pub mcp_only: bool,
    pub client_filter: Option<String>,
    pub cws_ext_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpUpdateOutcome {
    Updated,
    AlreadyConfigured,
    Skipped(String),
}

pub fn parse_setup_args(args: &[String]) -> Result<SetupOptions, String> {
    let mut opts = SetupOptions {
        cws_ext_id: env::var("TABWIRE_CWS_EXT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" | "-n" => opts.dry_run = true,
            "--native-only" => opts.native_only = true,
            "--mcp-only" => opts.mcp_only = true,
            "--client" | "-c" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --client".to_string())?;
                opts.client_filter = Some(val.to_ascii_lowercase());
                i += 1;
            }
            "--cws-id" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --cws-id".to_string())?;
                let trimmed = val.trim();
                if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_lowercase()) {
                    return Err(
                        "Invalid --cws-id: Chrome Web Store extension IDs are 32 lowercase letters"
                            .into(),
                    );
                }
                opts.cws_ext_id = Some(trimmed.to_string());
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: tabwire setup [--dry-run] [--native-only] [--mcp-only] [--client <name>] [--cws-id <32-char-id>]\n\n\
                     Clients: claude-desktop, claude-code, cursor, windsurf, codex, antigravity"
                );
                std::process::exit(0);
            }
            other => return Err(format!("Unknown setup flag: {other}")),
        }
        i += 1;
    }
    if opts.native_only && opts.mcp_only {
        return Err("Cannot pass both --native-only and --mcp-only".into());
    }
    Ok(opts)
}

pub fn run_setup(args: &[String]) -> i32 {
    let opts = match parse_setup_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Tabwire setup error: {e}");
            return 1;
        }
    };

    let home = match env::var("HOME") {
        Ok(h) if !h.trim().is_empty() => PathBuf::from(h),
        _ => {
            eprintln!("Tabwire setup error: HOME environment variable is not set");
            return 1;
        }
    };

    let bin_path = resolve_tabwire_binary(&home);
    let mode_tag = if opts.dry_run { " [dry-run]" } else { "" };
    println!(
        "Tabwire v{} setup{mode_tag} (binary: {})",
        env!("CARGO_PKG_VERSION"),
        bin_path.display()
    );

    let mut had_err = false;

    if !opts.mcp_only {
        println!("\n1. Browser Native Messaging Hosts:");
        match setup_native_messaging(&home, &bin_path, &opts) {
            Ok(registered) => {
                if registered.is_empty() {
                    println!("   (no supported browsers detected)");
                } else {
                    for p in registered {
                        println!(
                            "   {} {}",
                            if opts.dry_run {
                                "[would write]"
                            } else {
                                "[ok]"
                            },
                            p.display()
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("   [error] Native Messaging setup failed: {e}");
                had_err = true;
            }
        }
    }

    if !opts.native_only {
        println!("\n2. AI Agent MCP Clients:");
        let results = setup_mcp_clients(&home, &bin_path, &opts);
        for (name, path, outcome) in results {
            match outcome {
                Ok(McpUpdateOutcome::Updated) => println!(
                    "   {} {name} -> {}",
                    if opts.dry_run {
                        "[would update]"
                    } else {
                        "[ok]"
                    },
                    path.display()
                ),
                Ok(McpUpdateOutcome::AlreadyConfigured) => {
                    println!("   [ok] {name} (already configured) -> {}", path.display())
                }
                Ok(McpUpdateOutcome::Skipped(reason)) => {
                    println!("   [skip] {name} ({reason})")
                }
                Err(e) => {
                    eprintln!("   [error] {name} ({}) -> {e}", path.display());
                    had_err = true;
                }
            }
        }
    }

    let chromium_ext = resolve_chromium_ext_dir(&home);
    println!("\nNext steps:");
    println!(
        "  - Firefox / Zen / Floorp / LibreWolf: install from https://addons.mozilla.org/firefox/addon/tabwire/"
    );
    println!(
        "  - Brave / Chrome / Edge / Vivaldi / Opera / Arc: open chrome://extensions -> Developer mode -> Load unpacked -> {}",
        chromium_ext.display()
    );
    println!("  - Restart your AI agent client so it loads the 'tabwire' MCP server.");
    println!("  - Verify connection anytime with: tabwire status");

    if had_err {
        1
    } else {
        0
    }
}

fn resolve_tabwire_binary(home: &Path) -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(brew_bin) = resolve_homebrew_binary_for_exe(&exe) {
            return brew_bin;
        }
        let installed = home.join(".tabwire").join("bin").join("tabwire");
        if installed.is_file() {
            return installed;
        }
        return exe;
    }
    home.join(".tabwire").join("bin").join("tabwire")
}

fn resolve_homebrew_binary_for_exe(exe: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let prefix = homebrew_prefix_from_exe(&canonical)?;
    for candidate in [
        prefix.join("bin").join("tabwire"),
        prefix
            .join("opt")
            .join("tabwire")
            .join("bin")
            .join("tabwire"),
    ] {
        if candidate.is_file()
            && fs::canonicalize(&candidate)
                .map(|p| p == canonical)
                .unwrap_or(false)
        {
            return Some(candidate);
        }
    }
    Some(canonical)
}

fn homebrew_prefix_from_exe(exe: &Path) -> Option<PathBuf> {
    // Match exact Homebrew Cellar layout: <prefix>/Cellar/tabwire/<version>/bin/<exe>
    let bin_dir = exe.parent()?;
    if bin_dir.file_name()? != "bin" {
        return None;
    }
    let version_dir = bin_dir.parent()?;
    version_dir.file_name()?;
    let formula_dir = version_dir.parent()?;
    if formula_dir.file_name()? != "tabwire" {
        return None;
    }
    let cellar_dir = formula_dir.parent()?;
    if cellar_dir.file_name()? != "Cellar" {
        return None;
    }
    let prefix = cellar_dir.parent()?;
    if prefix.as_os_str().is_empty() || prefix == Path::new("/") {
        return None;
    }
    Some(prefix.to_path_buf())
}

fn resolve_chromium_ext_dir(home: &Path) -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        let canonical = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(prefix) = homebrew_prefix_from_exe(&canonical) {
            let brew_ext = prefix
                .join("share")
                .join("tabwire")
                .join("ext")
                .join("chromium");
            if brew_ext.join("manifest.json").is_file() {
                return brew_ext;
            }
        }
    }
    let user_ext = home.join(".tabwire").join("ext").join("chromium");
    if user_ext.join("manifest.json").is_file() {
        return user_ext;
    }
    PathBuf::from("dist/chromium")
}

fn build_chromium_manifest(wrapper_path: &Path, cws_ext_id: Option<&str>) -> Value {
    let mut origins = vec![format!("chrome-extension://{CHROMIUM_DEV_EXT_ID}/")];
    if let Some(cws) = cws_ext_id {
        if cws != CHROMIUM_DEV_EXT_ID {
            origins.push(format!("chrome-extension://{cws}/"));
        }
    }
    json!({
        "name": "com.tabwire.bridge",
        "description": "Tabwire Rust Native Messaging Host (Chromium)",
        "path": wrapper_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins
    })
}

fn build_gecko_manifest(wrapper_path: &Path) -> Value {
    json!({
        "name": "com.tabwire.bridge",
        "description": "Tabwire Rust Native Messaging Host (Firefox / Zen / Gecko)",
        "path": wrapper_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": [GECKO_EXT_ID]
    })
}

fn write_wrapper_script(home: &Path, bin_path: &Path, dry_run: bool) -> Result<PathBuf, String> {
    let bin_dir = home.join(".tabwire").join("bin");
    let wrapper = bin_dir.join("native-host.sh");
    let escaped_bin = bin_path.to_string_lossy().replace('\'', "'\\''");
    let content = format!(
        "#!/usr/bin/env bash\n\
         LOG=\"$HOME/.tabwire/native-host.log\"\n\
         mkdir -p \"$HOME/.tabwire\"\n\
         chmod 700 \"$HOME/.tabwire\" 2>/dev/null || true\n\
         exec '{escaped_bin}' --native-host \"$@\" 2>>\"$LOG\"\n"
    );
    if !dry_run {
        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("failed creating {}: {e}", bin_dir.display()))?;
        atomic_write(&wrapper, content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755));
        }
    }
    Ok(wrapper)
}

fn setup_native_messaging(
    home: &Path,
    bin_path: &Path,
    opts: &SetupOptions,
) -> Result<Vec<PathBuf>, String> {
    let wrapper = write_wrapper_script(home, bin_path, opts.dry_run)?;
    let chromium_json = serde_json::to_string_pretty(&build_chromium_manifest(
        &wrapper,
        opts.cws_ext_id.as_deref(),
    ))
    .map_err(|e| e.to_string())?
        + "\n";
    let gecko_json = serde_json::to_string_pretty(&build_gecko_manifest(&wrapper))
        .map_err(|e| e.to_string())?
        + "\n";

    let mut targets: Vec<(PathBuf, Option<&str>, bool, &str)> = Vec::new();
    #[cfg(target_os = "macos")]
    {
        let app_sup = home.join("Library/Application Support");
        targets.extend([
            (
                app_sup.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Some("/Applications/Brave Browser.app"),
                true,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Google/Chrome/NativeMessagingHosts"),
                Some("/Applications/Google Chrome.app"),
                true,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Google/Chrome Canary/NativeMessagingHosts"),
                Some("/Applications/Google Chrome Canary.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Chromium/NativeMessagingHosts"),
                Some("/Applications/Chromium.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Arc/User Data/NativeMessagingHosts"),
                Some("/Applications/Arc.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Dia/User Data/NativeMessagingHosts"),
                Some("/Applications/Dia.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Comet/NativeMessagingHosts"),
                Some("/Applications/Comet.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Microsoft Edge/NativeMessagingHosts"),
                Some("/Applications/Microsoft Edge.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Vivaldi/NativeMessagingHosts"),
                Some("/Applications/Vivaldi.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("com.operasoftware.Opera/NativeMessagingHosts"),
                Some("/Applications/Opera.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("net.imput.helium/NativeMessagingHosts"),
                Some("/Applications/Helium.app"),
                false,
                chromium_json.as_str(),
            ),
            (
                app_sup.join("Mozilla/NativeMessagingHosts"),
                Some("/Applications/Firefox.app"),
                true,
                gecko_json.as_str(),
            ),
            (
                app_sup.join("LibreWolf/NativeMessagingHosts"),
                Some("/Applications/LibreWolf.app"),
                false,
                gecko_json.as_str(),
            ),
        ]);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let cfg = home.join(".config");
        targets.extend([
            (
                cfg.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                None,
                true,
                chromium_json.as_str(),
            ),
            (
                cfg.join("google-chrome/NativeMessagingHosts"),
                None,
                true,
                chromium_json.as_str(),
            ),
            (
                cfg.join("chromium/NativeMessagingHosts"),
                None,
                false,
                chromium_json.as_str(),
            ),
            (
                cfg.join("microsoft-edge/NativeMessagingHosts"),
                None,
                false,
                chromium_json.as_str(),
            ),
            (
                cfg.join("vivaldi/NativeMessagingHosts"),
                None,
                false,
                chromium_json.as_str(),
            ),
            (
                home.join(".mozilla/native-messaging-hosts"),
                None,
                true,
                gecko_json.as_str(),
            ),
            (
                home.join(".librewolf/native-messaging-hosts"),
                None,
                false,
                gecko_json.as_str(),
            ),
        ]);
    }

    let mut written = Vec::new();
    for (dir, app_path, force, body) in targets {
        let parent_exists = dir.parent().map(|p| p.exists()).unwrap_or(false);
        let app_exists = app_path.map(|a| Path::new(a).exists()).unwrap_or(false);
        if force || parent_exists || app_exists {
            let file = dir.join("com.tabwire.bridge.json");
            if !opts.dry_run {
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
                atomic_write(&file, body.as_bytes())?;
            }
            written.push(file);
        }
    }
    Ok(written)
}

fn setup_mcp_clients(
    home: &Path,
    bin_path: &Path,
    opts: &SetupOptions,
) -> Vec<(String, PathBuf, Result<McpUpdateOutcome, String>)> {
    let mut out = Vec::new();
    let want = |id: &str| match opts.client_filter.as_deref() {
        Some(f) => f == id,
        None => true,
    };
    let forced = opts.client_filter.is_some();

    let claude_desktop_path = if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else {
        home.join(".config/Claude/claude_desktop_config.json")
    };

    let json_clients: [(&str, PathBuf); 4] = [
        ("claude-desktop", claude_desktop_path),
        ("claude-code", home.join(".claude.json")),
        ("cursor", home.join(".cursor/mcp.json")),
        ("windsurf", home.join(".codeium/windsurf/mcp_config.json")),
    ];

    for (name, path) in json_clients {
        if !want(name) {
            continue;
        }
        let detected = path.exists() || path.parent().map(|p| p.exists()).unwrap_or(false);
        if !detected && !forced {
            out.push((
                name.into(),
                path,
                Ok(McpUpdateOutcome::Skipped("not installed".into())),
            ));
            continue;
        }
        let res = upsert_json_mcp_file(&path, bin_path, opts.dry_run);
        out.push((name.into(), path, res));
    }

    if want("codex") {
        let codex_path = home.join(".codex/config.toml");
        let detected =
            codex_path.exists() || codex_path.parent().map(|p| p.exists()).unwrap_or(false);
        if !detected && !forced {
            out.push((
                "codex".into(),
                codex_path,
                Ok(McpUpdateOutcome::Skipped("not installed".into())),
            ));
        } else {
            let res = upsert_codex_toml_file(&codex_path, bin_path, opts.dry_run);
            out.push(("codex".into(), codex_path, res));
        }
    }

    if want("antigravity") {
        let agy_plugin = home.join(".gemini/config/plugins/tabwire");
        let agy_mcp = home.join(".gemini/antigravity/mcp_config.json");
        if agy_plugin.exists() && !forced {
            out.push((
                "antigravity".into(),
                agy_plugin,
                Ok(McpUpdateOutcome::AlreadyConfigured),
            ));
        } else {
            let detected =
                agy_mcp.exists() || agy_mcp.parent().map(|p| p.exists()).unwrap_or(false);
            if !detected && !forced {
                out.push((
                    "antigravity".into(),
                    agy_mcp,
                    Ok(McpUpdateOutcome::Skipped("not installed".into())),
                ));
            } else {
                let res = upsert_json_mcp_file(&agy_mcp, bin_path, opts.dry_run);
                out.push(("antigravity".into(), agy_mcp, res));
            }
        }
    }

    out
}

/// Safely merges `mcpServers.tabwire` into a JSON MCP client config without disturbing any other
/// top-level keys or MCP servers. Refuses to overwrite invalid JSON.
pub fn merge_mcp_json_str(existing: &str, bin_path: &Path) -> Result<(String, bool), String> {
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing)
            .map_err(|e| format!("refusing to overwrite invalid JSON config: {e}"))?
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| "MCP config root must be a JSON object".to_string())?;
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| "'mcpServers' in MCP config is not a JSON object".to_string())?;

    let desired = json!({
        "command": bin_path.to_string_lossy(),
        "args": []
    });

    if servers.get("tabwire") == Some(&desired) {
        return Ok((existing.to_string(), false));
    }

    servers.insert("tabwire".into(), desired);
    let formatted = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())? + "\n";
    Ok((formatted, true))
}

fn upsert_json_mcp_file(
    path: &Path,
    bin_path: &Path,
    dry_run: bool,
) -> Result<McpUpdateOutcome, String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let (next, changed) = merge_mcp_json_str(&existing, bin_path)?;
    if !changed {
        return Ok(McpUpdateOutcome::AlreadyConfigured);
    }
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        atomic_write(path, next.as_bytes())?;
    }
    Ok(McpUpdateOutcome::Updated)
}

/// Safely appends `[mcp_servers.tabwire]` to Codex `~/.codex/config.toml` if absent.
pub fn merge_codex_toml_str(existing: &str, bin_path: &Path) -> (String, bool) {
    let has_section = existing
        .lines()
        .any(|line| line.trim() == "[mcp_servers.tabwire]");
    if has_section {
        return (existing.to_string(), false);
    }
    let escaped = bin_path
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "[mcp_servers.tabwire]\ncommand = \"{escaped}\"\nargs = []\n"
    ));
    (out, true)
}

fn upsert_codex_toml_file(
    path: &Path,
    bin_path: &Path,
    dry_run: bool,
) -> Result<McpUpdateOutcome, String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let (next, changed) = merge_codex_toml_str(&existing, bin_path);
    if !changed {
        return Ok(McpUpdateOutcome::AlreadyConfigured);
    }
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        atomic_write(path, next.as_bytes())?;
    }
    Ok(McpUpdateOutcome::Updated)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tabwire.{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config"),
        std::process::id(),
        nonce,
        seq
    );
    let tmp = path.with_file_name(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = existing_perms
            .as_ref()
            .map(|p| p.mode() & 0o777)
            .unwrap_or(0o600);
        opts.mode(mode);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("failed creating {}: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing {}: {e}", tmp.display()));
    }
    drop(f);
    if let Some(perms) = existing_perms {
        let _ = fs::set_permissions(&tmp, perms);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing {}: {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_mcp_json_preserving_unrelated_keys_and_is_idempotent() {
        let bin = Path::new("/Users/tester/.tabwire/bin/tabwire");
        let existing = r#"{
  "theme": "dark",
  "mcpServers": {
    "github": { "command": "gh-mcp", "args": ["--stdio"] }
  }
}"#;
        let (merged, changed) = merge_mcp_json_str(existing, bin).unwrap();
        assert!(changed);
        let parsed: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["mcpServers"]["github"]["command"], "gh-mcp");
        assert_eq!(
            parsed["mcpServers"]["tabwire"]["command"],
            "/Users/tester/.tabwire/bin/tabwire"
        );

        let (_, changed_again) = merge_mcp_json_str(&merged, bin).unwrap();
        assert!(!changed_again);
    }

    #[test]
    fn refuses_corrupt_json_mcp_config() {
        let bin = Path::new("/usr/local/bin/tabwire");
        assert!(merge_mcp_json_str("{ not valid json", bin).is_err());
    }

    #[test]
    fn appends_codex_toml_section_once() {
        let bin = Path::new("/Users/tester/.tabwire/bin/tabwire");
        let existing = "model = \"gpt-5\"\n";
        let (next, changed) = merge_codex_toml_str(existing, bin);
        assert!(changed);
        assert!(next.contains("[mcp_servers.tabwire]"));
        assert!(next.contains("command = \"/Users/tester/.tabwire/bin/tabwire\""));
        let (_, changed_again) = merge_codex_toml_str(&next, bin);
        assert!(!changed_again);
    }

    #[test]
    fn validates_cws_extension_id_in_setup_args() {
        assert!(
            parse_setup_args(&["--dry-run".into(), "--cws-id".into(), "not-valid".into()]).is_err()
        );
        let ok = parse_setup_args(&[
            "--dry-run".into(),
            "--cws-id".into(),
            "eeghcdkhmopnaampakolhjgoabhmmfoj".into(),
        ])
        .unwrap();
        assert!(ok.dry_run);
        assert_eq!(
            ok.cws_ext_id.as_deref(),
            Some("eeghcdkhmopnaampakolhjgoabhmmfoj")
        );
    }

    #[test]
    fn extracts_homebrew_prefix_from_cellar_path() {
        assert_eq!(
            homebrew_prefix_from_exe(Path::new("/opt/homebrew/Cellar/tabwire/0.6.0/bin/tabwire")),
            Some(PathBuf::from("/opt/homebrew"))
        );
        assert_eq!(
            homebrew_prefix_from_exe(Path::new("/usr/local/Cellar/tabwire/0.6.0/bin/tabwire")),
            Some(PathBuf::from("/usr/local"))
        );
        assert_eq!(
            homebrew_prefix_from_exe(Path::new("/Cellar/tabwire/0.6.0/bin/tabwire")),
            None
        );
        assert_eq!(
            homebrew_prefix_from_exe(Path::new(
                "/Users/dev/Cellar/tabwire/src/target/release/tabwire"
            )),
            None
        );
        assert_eq!(
            homebrew_prefix_from_exe(Path::new("/Users/dev/.tabwire/bin/tabwire")),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_homebrew_symlink_to_stable_bin_path() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!(
            "tabwire_brew_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cellar_bin = root.join("Cellar/tabwire/0.6.0/bin/tabwire");
        let stable_bin = root.join("bin/tabwire");
        fs::create_dir_all(cellar_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(stable_bin.parent().unwrap()).unwrap();
        fs::write(&cellar_bin, b"#!/bin/sh\n").unwrap();
        symlink("../Cellar/tabwire/0.6.0/bin/tabwire", &stable_bin).unwrap();

        let expected = fs::canonicalize(&root).unwrap().join("bin/tabwire");
        assert_eq!(
            resolve_homebrew_binary_for_exe(&stable_bin),
            Some(expected.clone())
        );
        assert_eq!(resolve_homebrew_binary_for_exe(&cellar_bin), Some(expected));

        let _ = fs::remove_dir_all(&root);
    }
}
