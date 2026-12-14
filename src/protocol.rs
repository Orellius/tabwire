use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum BatchStep {
    Goto {
        url: String,
        wait: String,
    },
    WaitSelector {
        selector: String,
        timeout_ms: u64,
    },
    WaitText {
        text: String,
        timeout_ms: u64,
    },
    WaitUrl {
        substring: String,
        timeout_ms: u64,
    },
    AssertText {
        text: String,
    },
    AssertUrl {
        substring: String,
    },
    WaitMs {
        ms: u64,
    },
    Click {
        target: String,
        trusted: bool,
        natural: bool,
    },
    Fill {
        target: String,
        value: String,
        natural: bool,
    },
    Scroll {
        direction: String,
        amount: i64,
        natural: bool,
    },
    Key {
        keys: String,
    },
    Upload {
        target: String,
        files: Vec<String>,
    },
    WebMcp {
        tool: String,
        args: Value,
    },
    Eval {
        js: String,
    },
    Snap {
        diff: bool,
    },
    Shot {
        quality: u8,
    },
}

/// Parses ultra-compact Tabwire batch scripts (newline or `;` separated):
///   N / GOTO <url>                   navigate (load)
///   WS / WAIT_SELECTOR <sel> [ms]    wait for selector (server-side polled)
///   WT / WAIT_TEXT <text> [ms]       wait for text on page
///   WU / WAIT_URL <sub > [ms]        wait for URL substring
///   ASSERT_TEXT <text>               fail fast if text absent
///   ASSERT_URL <sub >                fail fast if URL mismatch
///   W / WAIT <ms>                    sleep fixed ms (capped at 10000)
///   C / CLICK <@vN:eK|css>           instant Tier-1 DOM click
///   TC / TCLICK <@vN:eK|css>         hardware-trusted Tier-2 CDP click
///   F / FILL <@vN:eK|css> <value>    framework-safe native setter fill
///   K / KEY <keys>                   press key or chord (Return, cmd+a)
///   U / UPLOAD <@vN:eK|css> <path>   attach local file (CDP or Gecko DataTransfer)
///   WEBMCP <tool> [json_args]        invoke WebMCP page tool directly
///   J / EVAL <js>                    run JS expression
///   SNAP / A                         append full versioned @vN:eK snapshot
///   DIFF / D                         append semantic DOM diff snapshot (-70..90% tokens)
///   SHOT / X [quality]               append fast JPEG screenshot
pub fn parse_batch_script(script: &str) -> Result<Vec<BatchStep>, String> {
    let mut steps = Vec::new();
    for (idx, raw) in script.split(['\n', ';']).enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let verb = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim();

        let step = match verb.as_str() {
            "N" | "GOTO" => {
                if rest.is_empty() {
                    return Err(format!("line {}: GOTO requires a URL", idx + 1));
                }
                BatchStep::Goto {
                    url: rest.to_string(),
                    wait: "load".to_string(),
                }
            }
            "WS" | "WAIT_SELECTOR" => {
                let (sel, timeout_ms) = split_trailing_timeout(rest, 5000);
                if sel.is_empty() {
                    return Err(format!("line {}: WS requires a selector", idx + 1));
                }
                BatchStep::WaitSelector {
                    selector: sel,
                    timeout_ms,
                }
            }
            "WT" | "WAIT_TEXT" => {
                let (text, timeout_ms) = split_trailing_timeout(rest, 5000);
                if text.is_empty() {
                    return Err(format!("line {}: WT requires target text", idx + 1));
                }
                BatchStep::WaitText { text, timeout_ms }
            }
            "WU" | "WAIT_URL" => {
                let (substring, timeout_ms) = split_trailing_timeout(rest, 5000);
                if substring.is_empty() {
                    return Err(format!("line {}: WU requires a URL substring", idx + 1));
                }
                BatchStep::WaitUrl {
                    substring,
                    timeout_ms,
                }
            }
            "ASSERT_TEXT" | "AT" => {
                if rest.is_empty() {
                    return Err(format!("line {}: ASSERT_TEXT requires text", idx + 1));
                }
                BatchStep::AssertText {
                    text: rest.to_string(),
                }
            }
            "ASSERT_URL" | "AU" => {
                if rest.is_empty() {
                    return Err(format!("line {}: ASSERT_URL requires substring", idx + 1));
                }
                BatchStep::AssertUrl {
                    substring: rest.to_string(),
                }
            }
            "W" | "WAIT" => {
                let ms = rest.parse::<u64>().unwrap_or(200).min(10_000);
                BatchStep::WaitMs { ms }
            }
            "C" | "CLICK" => {
                if rest.is_empty() {
                    return Err(format!(
                        "line {}: CLICK requires @vN:eK or CSS selector",
                        idx + 1
                    ));
                }
                BatchStep::Click {
                    target: rest.to_string(),
                    trusted: false,
                    natural: false,
                }
            }
            "TC" | "TCLICK" => {
                if rest.is_empty() {
                    return Err(format!(
                        "line {}: TCLICK requires @vN:eK or CSS selector",
                        idx + 1
                    ));
                }
                BatchStep::Click {
                    target: rest.to_string(),
                    trusted: true,
                    natural: false,
                }
            }
            "NC" | "NCLICK" | "NAT_CLICK" => {
                if rest.is_empty() {
                    return Err(format!(
                        "line {}: NCLICK requires @vN:eK or CSS selector",
                        idx + 1
                    ));
                }
                BatchStep::Click {
                    target: rest.to_string(),
                    trusted: true,
                    natural: true,
                }
            }
            "FILL" | "F" | "NTYPE" | "NAT_TYPE" => {
                let natural = verb == "NTYPE" || verb == "NAT_TYPE";
                let mut sp = rest.splitn(2, char::is_whitespace);
                let target = sp.next().unwrap_or("").trim();
                let val = sp.next().unwrap_or("").trim();
                if target.is_empty() {
                    return Err(format!(
                        "line {}: {verb} requires <target> <value>",
                        idx + 1
                    ));
                }
                BatchStep::Fill {
                    target: target.to_string(),
                    value: val.to_string(),
                    natural,
                }
            }
            "SCROLL" | "NSCROLL" | "NAT_SCROLL" => {
                let natural = verb != "SCROLL";
                let mut sp = rest.split_whitespace();
                let dir = sp.next().unwrap_or("down").to_string();
                let amt = sp.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(4);
                BatchStep::Scroll {
                    direction: dir,
                    amount: amt,
                    natural,
                }
            }
            "K" | "KEY" => {
                if rest.is_empty() {
                    return Err(format!("line {}: KEY requires key name", idx + 1));
                }
                BatchStep::Key {
                    keys: rest.to_string(),
                }
            }
            "UPLOAD" | "U" => {
                let mut sp = rest.splitn(2, char::is_whitespace);
                let target = sp.next().unwrap_or("").trim();
                let path = sp.next().unwrap_or("").trim();
                if target.is_empty() || path.is_empty() {
                    return Err(format!(
                        "line {}: UPLOAD requires <target> <abs_path>",
                        idx + 1
                    ));
                }
                BatchStep::Upload {
                    target: target.to_string(),
                    files: vec![path.to_string()],
                }
            }
            "WEBMCP" | "WM" => {
                let mut sp = rest.splitn(2, char::is_whitespace);
                let tool = sp.next().unwrap_or("").trim();
                let raw_json = sp.next().unwrap_or("").trim();
                if tool.is_empty() {
                    return Err(format!(
                        "line {}: WEBMCP requires <tool_name> [json_args]",
                        idx + 1
                    ));
                }
                let args = if raw_json.is_empty() {
                    json!({})
                } else {
                    serde_json::from_str::<Value>(raw_json)
                        .map_err(|e| format!("line {}: invalid WEBMCP JSON args: {e}", idx + 1))?
                };
                BatchStep::WebMcp {
                    tool: tool.to_string(),
                    args,
                }
            }
            "J" | "EVAL" => {
                if rest.is_empty() {
                    return Err(format!("line {}: EVAL requires JS expression", idx + 1));
                }
                BatchStep::Eval {
                    js: rest.to_string(),
                }
            }
            "SNAP" | "A" => BatchStep::Snap { diff: false },
            "DIFF" | "D" => BatchStep::Snap { diff: true },
            "SHOT" | "X" => {
                let q = rest.parse::<u8>().unwrap_or(72).clamp(40, 95);
                BatchStep::Shot { quality: q }
            }
            other => return Err(format!("line {}: unknown batch verb '{other}'", idx + 1)),
        };
        steps.push(step);
    }
    if steps.is_empty() {
        return Err("batch script has no steps".to_string());
    }
    Ok(steps)
}

fn split_trailing_timeout(input: &str, default_ms: u64) -> (String, u64) {
    let trimmed = input.trim();
    if let Some((head, tail)) = trimmed.rsplit_once(char::is_whitespace) {
        if let Ok(ms) = tail.trim().parse::<u64>() {
            if (100..=30_000).contains(&ms) && !head.trim().is_empty() {
                return (head.trim().to_string(), ms);
            }
        }
    }
    (trimmed.to_string(), default_ms)
}

pub fn tools_list() -> Value {
    let browser_prop = json!({
        "type": "string",
        "description": "Optional browser target: 'auto', 'cdp', 'brave', 'chrome', 'arc', 'edge', 'vivaldi', 'dia', 'comet', 'firefox', 'zen', 'floorp', 'librewolf'"
    });

    json!({
        "tools": [
            {
                "name": "tabwire_status",
                "description": "Inspect all connected browsers (Chromium & Gecko/Firefox/Zen via Unix IPC, plus Direct CDP :9222), capabilities, latency, open tabs, and promoted async jobs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "browser": browser_prop,
                        "job_action": { "type": "string", "enum": ["wait", "read", "cancel", "list"], "description": "Manage promoted async tabwire_batch / tabwire_goto jobs." },
                        "job_id": { "type": "string", "description": "Background job ID for job_action wait/read/cancel." },
                        "timeout_ms": { "type": "integer", "description": "Max wait duration in ms for job_action=wait (default 15000, max 600000)." }
                    }
                }
            },
            {
                "name": "tabwire_tabs",
                "description": "List, create (background-first, auto-grouped in a single 'Tabwire' Tab Group), focus (in-browser without stealing OS window focus unless focus_window=true), close, or close_owned tabs in any connected live browser.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["list", "create", "close", "close_owned", "focus"], "default": "list" },
                        "url": { "type": "string", "description": "Optional URL when action=create" },
                        "urls": { "type": "array", "items": { "type": "string" }, "description": "Optional list of URLs to open in parallel in one background Tabwire Tab Group when action=create (max 20)." },
                        "active": { "type": "boolean", "default": false, "description": "Whether created tab(s) should become active in the browser (default false to avoid stealing focus)." },
                        "focus_window": { "type": "boolean", "default": false, "description": "Only for action=focus: also bring the browser OS window to the front (default false)." },
                        "tabId": { "type": ["string", "integer"], "description": "Tab ID for close/focus" },
                        "browser": browser_prop
                    }
                }
            },
            {
                "name": "tabwire_goto",
                "description": "Navigate a tab to a URL (enforcing policy.toml) and optionally return a versioned @vN:eK + WebMCP snapshot in one round-trip.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "tabId": { "type": ["string", "integer"] },
                        "wait": { "type": "string", "enum": ["none", "load", "networkidle"], "default": "load" },
                        "snap": { "type": "boolean", "default": true },
                        "wait_ms": { "type": "integer", "description": "Optional grace window before promoting a slow navigation to an async background job (0 starts async immediately)." },
                        "browser": browser_prop
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "tabwire_snap",
                "description": "Ultra-fast interactive DOM + Shadow DOM + WebMCP snapshot returning versioned @vN:eK refs with [RISK] tags. Pass diff=true after actions to get only semantic DOM changes (-70..90% tokens).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tabId": { "type": ["string", "integer"] },
                        "diff": { "type": "boolean", "default": false, "description": "Return only semantic DOM delta vs previous snapshot of this tab." },
                        "viewport_only": { "type": "boolean", "default": true },
                        "max_items": { "type": "integer", "default": 120 },
                        "include_file_inputs": { "type": "boolean", "default": true },
                        "redact_secrets": { "type": "boolean", "default": true, "description": "Redact API keys, tokens, and high-entropy secrets in DOM (including <code>, <pre>, and <input readonly>) to [TABWIRE:REDACTED_SECRET#hash len=N] while preserving @vN:eK refs. Always forced on payment/security pages." },
                        "browser": browser_prop
                    }
                }
            },
            {
                "name": "tabwire_act",
                "description": "Execute one browser action (click, dblclick, hover, fill, type, key, scroll, wait_selector, wait_text, wait_url, webmcp) targeting @vN:eK ref, CSS selector, or [x,y] coordinate. Uses Zero-Infobar Tier 1 by default; pass trusted=true for hardware-trusted CDP input.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["click", "dblclick", "hover", "fill", "type", "key", "scroll", "wait_selector", "wait_text", "wait_url", "webmcp"] },
                        "target": { "type": "string", "description": "@vN:eK ref, @eK ref, or CSS selector" },
                        "value": { "type": "string", "description": "Text to fill/type, key chord (Return, cmd+a), or wait substring" },
                        "coordinate": { "type": "array", "items": { "type": "number" }, "minItems": 2, "maxItems": 2 },
                        "trusted": { "type": "boolean", "default": false, "description": "Use hardware-trusted CDP input (isTrusted=true) via lazy auto-detaching debugger" },
                        "motion": { "type": "string", "enum": ["instant", "natural"], "default": "instant", "description": "Use 'natural' for Cubic Bézier mouse curves, natural keyboard timing with thinking pauses, and realistic momentum scroll physics." },
                        "webmcpTool": { "type": "string", "description": "WebMCP tool name when action=webmcp" },
                        "webmcpArgs": { "type": "object", "description": "Arguments object when action=webmcp" },
                        "direction": { "type": "string", "enum": ["up", "down", "left", "right"], "default": "down" },
                        "amount": { "type": "integer", "default": 4 },
                        "timeout_ms": { "type": "integer", "default": 5000 },
                        "snap": { "type": "boolean", "default": false, "description": "Append full snapshot after action" },
                        "diff": { "type": "boolean", "default": false, "description": "Append semantic DOM diff snapshot after action" },
                        "tabId": { "type": ["string", "integer"] },
                        "browser": browser_prop
                    },
                    "required": ["action"]
                }
            },
            {
                "name": "tabwire_batch",
                "description": "Execute a multi-step sequence in ONE round-trip (N/GOTO, WS, WT, WU, ASSERT_TEXT, ASSERT_URL, CLICK, TCLICK, FILL, KEY, UPLOAD, WEBMCP, EVAL, W, SNAP, DIFF, SHOT). Pass tabIds to fan out the script concurrently across multiple tabs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "script": { "type": "string", "description": "Newline or semicolon separated batch commands." },
                        "wait_ms": { "type": "integer", "description": "Optional grace window before promoting a slow batch to an async background job (0 starts async immediately)." },
                        "tabId": { "type": ["string", "integer"] },
                        "tabIds": { "type": "array", "items": { "type": ["string", "integer"] }, "description": "Optional list of tab IDs to execute the script concurrently across multiple tabs in parallel (max 16)." },
                        "browser": browser_prop
                    },
                    "required": ["script"]
                }
            },
            {
                "name": "tabwire_upload",
                "description": "Attach local files to <input type=file> (Chromium lazy CDP DOM.setFileInputFiles with immediate detach, or Gecko/Firefox/Zen DataTransfer). Enforces sensitive file & upload_roots policy.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "@vN:eK ref or CSS selector of file input (or container)" },
                        "filePath": { "type": "string", "description": "Absolute local file path" },
                        "filePaths": { "type": "array", "items": { "type": "string" }, "description": "Multiple absolute local file paths" },
                        "tabId": { "type": ["string", "integer"] },
                        "browser": browser_prop
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "tabwire_shot",
                "description": "Capture a fast JPEG screenshot (Zero-Infobar captureVisibleTab on active tab, automatic lazy CDP fallback for background/full_page). Optionally diff against a baseline PNG/JPEG image to return changed_pct, diff_pixels, total_pixels, and clustered changed_boxes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tabId": { "type": ["string", "integer"] },
                        "quality": { "type": "integer", "default": 72, "minimum": 40, "maximum": 95 },
                        "max_width": { "type": "integer", "default": 1280 },
                        "full_page": { "type": "boolean", "default": false },
                        "hide_indicator": { "type": "boolean", "default": true, "description": "Temporarily hide Tabwire active overlay during capture" },
                        "diff_against": { "type": "string", "description": "Optional path to a baseline PNG/JPEG image to visually diff the captured screenshot against" },
                        "diff_threshold": { "type": "integer", "default": 18, "minimum": 0, "maximum": 255, "description": "Per-channel RGB delta threshold for visual diff (ignores minor JPEG/antialiasing noise)" },
                        "diff_out": { "type": "string", "description": "Optional output path to save an annotated visual diff PNG/JPEG highlighting changed regions" },
                        "browser": browser_prop
                    }
                }
            },
            {
                "name": "tabwire_eval",
                "description": "Evaluate a JavaScript expression in the page MAIN world (Zero-Infobar by default, auto-escalates to lazy CDP if page CSP blocks unsafe-eval).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "expression": { "type": "string" },
                        "tabId": { "type": ["string", "integer"] },
                        "browser": browser_prop
                    },
                    "required": ["expression"]
                }
            },
            {
                "name": "tabwire_text",
                "description": "Extract clean bounded plain text from the page without HTML noise or Tabwire UI chrome.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tabId": { "type": ["string", "integer"] },
                        "max_chars": { "type": "integer", "default": 15000 },
                        "offset": { "type": "integer", "default": 0 },
                        "browser": browser_prop
                    }
                }
            },
            {
                "name": "tabwire_blind_store",
                "description": "Zero-LLM-exposure bridge to blindenv: extracts a secret directly from a strictly latest-generation @vN:eK element (or opt-in clipboard copy with NSPasteboard changeCount verification) inside Rust, requires per-call HardLock approval, pipes the secret over stdin to `blindenv set`, zeroizes memory, and returns ONLY metadata JSON ({stored, key, project, bytes, source}).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Exact latest-generation @vN:eK ref of the secret element (or Copy button when source=clipboard)" },
                        "key": { "type": "string", "description": "Environment variable name matching ^[A-Z_][A-Z0-9_]{0,127}$ (e.g. STRIPE_API_KEY)" },
                        "project": { "type": "string", "description": "Optional blindenv project namespace" },
                        "policy": { "type": "string", "description": "Optional path to .blindenv.toml policy file" },
                        "source": { "type": "string", "enum": ["element", "clipboard"], "default": "element", "description": "Extraction source: 'element' reads DOM value/textContent directly (default, safest); 'clipboard' clicks Copy button, verifies NSPasteboard changeCount changed, reads, and immediately clears clipboard." },
                        "trusted": { "type": "boolean", "default": true, "description": "Use hardware-trusted click when source=clipboard (required by browser Clipboard API user-gesture check)" },
                        "tabId": { "type": ["string", "integer"] },
                        "browser": browser_prop
                    },
                    "required": ["target", "key"]
                }
            },
            {
                "name": "tabwire_debug",
                "description": "Read recent console errors or network requests across Live Chromium (lazy CDP), Live Gecko/Firefox/Zen (Tier-1 hook), and Direct CDP.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["console", "network"], "default": "console" },
                        "pattern": { "type": "string" },
                        "onlyErrors": { "type": "boolean", "default": true },
                        "limit": { "type": "integer", "default": 50 },
                        "tabId": { "type": ["string", "integer"] },
                        "browser": browser_prop
                    }
                }
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_batch_script_with_assertions_webmcp_and_diff() {
        let script = r#"
            # batch flow
            N https://example.com
            WS input[name="title"] 3000
            WT Welcome 2000
            FILL @v1:e1 AcmeApp
            TCLICK @v1:e4
            WEBMCP searchFlights {"origin":"SFO","destination":"LHR"}
            ASSERT_TEXT Confirmed
            DIFF; SHOT 70
        "#;
        let steps = parse_batch_script(script).unwrap();
        assert_eq!(steps.len(), 9);
        assert!(matches!(
            &steps[1],
            BatchStep::WaitSelector {
                selector,
                timeout_ms: 3000
            } if selector == "input[name=\"title\"]"
        ));
        assert!(matches!(
            &steps[4],
            BatchStep::Click {
                target,
                trusted: true,
                natural: false
            } if target == "@v1:e4"
        ));
        assert!(matches!(&steps[5], BatchStep::WebMcp { tool, .. } if tool == "searchFlights"));
        assert!(matches!(&steps[7], BatchStep::Snap { diff: true }));
        assert!(matches!(&steps[8], BatchStep::Shot { quality: 70 }));
    }
}
