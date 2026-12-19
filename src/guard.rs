use crate::grant::{GrantAuthorization, GrantCheckRequest, GrantVerifier};
use crate::policy::{extract_host, HardLockConfig, Policy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const SHARED_RISK_POLICY_JSON: &str = include_str!("../shared/risk-policy.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedRiskPolicyRaw {
    always_hitl_words: Vec<String>,
    action_only_hitl_words: Vec<String>,
    always_hitl_phrases: Vec<String>,
    hebrew_always_hitl_words: Vec<String>,
    hebrew_action_only_words: Vec<String>,
    hebrew_always_hitl_phrases: Vec<String>,
    payment_hosts: Vec<String>,
    sensitive_url_tokens: Vec<String>,
}

struct SharedRiskPolicy {
    always_hitl_words: HashSet<String>,
    action_only_hitl_words: HashSet<String>,
    always_hitl_phrases: Vec<String>,
    hebrew_always_hitl_words: HashSet<String>,
    hebrew_action_only_words: HashSet<String>,
    hebrew_always_hitl_phrases: Vec<String>,
    payment_hosts: Vec<String>,
    sensitive_url_tokens: HashSet<String>,
}

fn risk_policy() -> &'static SharedRiskPolicy {
    static POLICY: OnceLock<SharedRiskPolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        let raw: SharedRiskPolicyRaw = serde_json::from_str(SHARED_RISK_POLICY_JSON)
            .expect("shared/risk-policy.json must be valid JSON");
        SharedRiskPolicy {
            always_hitl_words: raw.always_hitl_words.into_iter().collect(),
            action_only_hitl_words: raw.action_only_hitl_words.into_iter().collect(),
            always_hitl_phrases: raw.always_hitl_phrases,
            hebrew_always_hitl_words: raw.hebrew_always_hitl_words.into_iter().collect(),
            hebrew_action_only_words: raw.hebrew_action_only_words.into_iter().collect(),
            hebrew_always_hitl_phrases: raw.hebrew_always_hitl_phrases,
            payment_hosts: raw.payment_hosts,
            sensitive_url_tokens: raw.sensitive_url_tokens.into_iter().collect(),
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    RiskControl,
    ExternalSubmit,
    Upload,
    Eval,
    WebMcp,
    BlindStore,
}

impl RiskCategory {
    pub fn label(self) -> &'static str {
        match self {
            RiskCategory::RiskControl => "HIGH-RISK ACTION",
            RiskCategory::ExternalSubmit => "EXTERNAL FORM SUBMIT",
            RiskCategory::Upload => "FILE UPLOAD",
            RiskCategory::Eval => "ARBITRARY JAVASCRIPT EVAL",
            RiskCategory::WebMcp => "WEBMCP TOOL EXECUTION",
            RiskCategory::BlindStore => "BLIND SECRET STORE",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetFingerprint {
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub input_type: String,
    #[serde(default)]
    pub form_action: String,
    #[serde(default)]
    pub href: String,
    #[serde(default)]
    pub is_submit: bool,
    #[serde(default)]
    pub in_form: bool,
    #[serde(default)]
    pub is_content_editable: bool,
    #[serde(default)]
    pub autocomplete: String,
    #[serde(default)]
    pub form_action_override: String,
    #[serde(default)]
    pub webmcp_toolname: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDecision {
    pub category: RiskCategory,
    pub reason: String,
    pub summary: String,
    pub allow_session_grant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionCheck {
    Allow,
    Granted(GrantAuthorization),
    Gate(GateDecision),
}

/// Blocks browser-internal, extension, and script/executable URI schemes (including WHATWG
/// control-char obfuscation like `java\tscript:` or `\x01javascript:`).
pub fn is_protected_browser_url(url: &str) -> bool {
    // Strip ASCII control characters (WHATWG URL parser strips tabs/newlines/C0 before scheme parse!)
    let stripped: String = url
        .chars()
        .filter(|c| !c.is_ascii_control())
        .collect::<String>()
        .trim()
        .to_ascii_lowercase();
    if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return true;
    }
    stripped.starts_with("chrome-extension://")
        || stripped.starts_with("chrome-untrusted://")
        || stripped.starts_with("moz-extension://")
        || stripped.starts_with("extension://")
        || stripped.starts_with("chrome://")
        || stripped.starts_with("brave://")
        || stripped.starts_with("edge://")
        || stripped.starts_with("vivaldi://")
        || stripped.starts_with("opera://")
        || stripped.starts_with("arc://")
        || stripped.starts_with("zen://")
        || stripped.starts_with("resource://")
        || stripped.starts_with("about:")
        || stripped.starts_with("devtools://")
        || stripped.starts_with("view-source:")
        || stripped.starts_with("javascript:")
        || stripped.starts_with("vbscript:")
        || stripped.starts_with("data:")
        || stripped.starts_with("blob:")
        || stripped.starts_with("file:")
}

/// Strict navigation allowlist: only `http://`, `https://`, or exact `about:blank`,
/// with zero ASCII control characters and no backslash in authority.
pub fn is_allowed_navigation_url(url: &str) -> bool {
    if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return false;
    }
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "about:blank" {
        return true;
    }
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return false;
    }
    crate::policy::extract_host(trimmed).is_some()
}

/// Exact loopback origin check (never matches `127.0.0.1.evil.com` or `localhost.attacker.org`).
pub fn is_local_dev_origin(url: &str) -> bool {
    match extract_host(url) {
        Some(h) => h == "127.0.0.1" || h == "localhost" || h == "::1",
        None => false,
    }
}

/// Returns true if `url` matches an entry in `eval_allow_origins`
/// (exact scheme+host, optional explicit port, e.g. `http://127.0.0.1` or `http://127.0.0.1:18799`).
pub fn is_eval_allowed_origin(url: &str, allowed: &[String]) -> bool {
    if url.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = url.trim().split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('\\') || authority.contains('@') {
        return false;
    }
    let host_port = authority.to_ascii_lowercase();
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
            .to_string()
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return false;
    }

    allowed.iter().any(|raw| {
        let pat = raw.trim().trim_end_matches('/').to_ascii_lowercase();
        let Some((ps, prest)) = pat.split_once("://") else {
            return false;
        };
        if ps != scheme {
            return false;
        }
        let pauth = prest.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((ph, pport)) = pauth.rsplit_once(':') {
            if pport == "*" {
                return host == ph.trim_matches(['[', ']']);
            }
            return host_port == pauth;
        }
        host == pauth.trim_matches(['[', ']'])
    })
}

pub fn hard_lock_exempt(url: &str, cfg: &HardLockConfig) -> bool {
    if !cfg.enabled {
        return true;
    }
    if cfg.local_dev_exempt && is_local_dev_origin(url) {
        return true;
    }
    if let Some(host) = extract_host(url) {
        if Policy::host_matches_any(&host, &cfg.trusted_domains) {
            return true;
        }
    }
    false
}

fn has_whole_phrase(joined: &str, phrase: &str) -> bool {
    if joined.is_empty() || phrase.is_empty() {
        return false;
    }
    if joined == phrase {
        return true;
    }
    if let Some(rest) = joined.strip_prefix(phrase) {
        if rest.starts_with(' ') {
            return true;
        }
    }
    if let Some(rest) = joined.strip_suffix(phrase) {
        if rest.ends_with(' ') {
            return true;
        }
    }
    joined.contains(&format!(" {phrase} "))
}

fn tokenize_hebrew(text: &str) -> Vec<String> {
    crate::grant::strip_invisible_and_niqqud(text)
        .split(|c: char| !('\u{05D0}'..='\u{05EA}').contains(&c))
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// True when the page URL itself belongs to a payment processor, checkout/billing flow,
/// or account-security/credential flow that MUST remain Hard-Blocked.
pub fn is_payment_or_security_url(url: &str) -> bool {
    let rp = risk_policy();
    let Some(decoded_raw) = crate::grant::percent_decode_bounded(url) else {
        return true;
    };
    let cleaned = crate::grant::strip_invisible_and_niqqud(&decoded_raw);
    let lower = cleaned.to_ascii_lowercase();
    let host = extract_host(&lower).unwrap_or_default();
    if rp
        .payment_hosts
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
    {
        return true;
    }
    let path_and_query = cleaned
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&cleaned);
    if crate::grant::contains_high_signal_compound(path_and_query) {
        return true;
    }
    for tokens in [
        crate::grant::tokenize_ascii(path_and_query),
        crate::grant::tokenize_ascii_case_only(path_and_query),
        crate::grant::tokenize_ascii_keep_digits(path_and_query),
        crate::grant::tokenize_ascii_subtokens(path_and_query),
    ] {
        if tokens.iter().any(|t| rp.sensitive_url_tokens.contains(t)) {
            return true;
        }
    }
    false
}

/// True when text matches an irreversible, destructive, financial/purchase, public-broadcast,
/// or account-security action with strict ASCII and Hebrew word boundaries.
pub fn contains_always_hitl_keyword(text: &str) -> bool {
    contains_always_hitl_keyword_scoped(text, true)
}

pub fn contains_always_hitl_keyword_scoped(text: &str, include_action_only: bool) -> bool {
    let rp = risk_policy();
    let heb_tokens = tokenize_hebrew(text);
    if !heb_tokens.is_empty() {
        if heb_tokens.iter().any(|t| {
            rp.hebrew_always_hitl_words.contains(t)
                || (include_action_only && rp.hebrew_action_only_words.contains(t))
        }) {
            return true;
        }
        let heb_joined = heb_tokens.join(" ");
        if rp
            .hebrew_always_hitl_phrases
            .iter()
            .any(|p| has_whole_phrase(&heb_joined, p))
        {
            return true;
        }
    }

    if crate::grant::contains_high_signal_compound(text) {
        return true;
    }

    for tokens in [
        crate::grant::tokenize_ascii(text),
        crate::grant::tokenize_ascii_case_only(text),
        crate::grant::tokenize_ascii_keep_digits(text),
        crate::grant::tokenize_ascii_subtokens(text),
    ] {
        if tokens.is_empty() {
            continue;
        }
        if tokens.iter().any(|t| {
            rp.always_hitl_words.contains(t)
                || (include_action_only && rp.action_only_hitl_words.contains(t))
        }) {
            return true;
        }
        let joined = tokens.join(" ");
        if rp
            .always_hitl_phrases
            .iter()
            .any(|p| has_whole_phrase(&joined, p))
        {
            return true;
        }
    }
    false
}

/// Deterministic keyword matcher mirroring shared risk policy across control label and form action.
pub fn contains_risk_keyword_scoped(text: &str, include_action_only: bool) -> bool {
    if contains_always_hitl_keyword_scoped(text, include_action_only) {
        return true;
    }
    crate::grant::tokenize_ascii(text)
        .iter()
        .any(|t| t == "submit")
}

#[cfg(test)]
pub fn classify_action(
    action: &str,
    key_value: Option<&str>,
    webmcp_tool: Option<&str>,
    fp: &TargetFingerprint,
    url: &str,
    cfg: &HardLockConfig,
) -> Option<GateDecision> {
    match classify_action_with_grant(action, key_value, webmcp_tool, fp, url, cfg, None) {
        ActionCheck::Gate(d) => Some(d),
        ActionCheck::Allow | ActionCheck::Granted(_) => None,
    }
}

pub fn classify_action_with_grant(
    action: &str,
    key_value: Option<&str>,
    webmcp_tool: Option<&str>,
    fp: &TargetFingerprint,
    url: &str,
    cfg: &HardLockConfig,
    grants: Option<&dyn GrantVerifier>,
) -> ActionCheck {
    if hard_lock_exempt(url, cfg) {
        return ActionCheck::Allow;
    }

    // Benign non-activating actions never trigger Hard Lock
    if matches!(
        action,
        "hover" | "scroll" | "locate" | "wait_selector" | "wait_text" | "wait_url"
    ) {
        return ActionCheck::Allow;
    }

    if action == "webmcp" {
        if cfg.gate_external_submits || cfg.gate_risk_controls {
            let tool = webmcp_tool.unwrap_or("unknown");
            let irreversible = contains_always_hitl_keyword(&format!("{tool} {}", fp.form_action));
            return ActionCheck::Gate(GateDecision {
                category: RiskCategory::WebMcp,
                reason: if irreversible {
                    format!(
                        "WebMCP tool '{tool}' is irreversible/high-impact and requires explicit confirmation"
                    )
                } else {
                    format!("WebMCP tool invocation '{tool}' on external origin")
                },
                summary: format!("WEBMCP {tool}"),
                allow_session_grant: !irreversible,
            });
        }
        return ActionCheck::Allow;
    }

    let is_cred_field = fp.input_type.eq_ignore_ascii_case("password");

    // Key presses gate when empty (defaults to Enter) or any chord containing Enter/Return/Space.
    // Click/dblclick always inspect; type/fill also inspect unless targeting a plain non-credential text input
    // (blocks smuggling clicks onto buttons, checkboxes, radios, password fields, or iframes).
    if action == "key" {
        let raw = key_value.unwrap_or("").trim().to_ascii_lowercase();
        let is_activate = raw.is_empty()
            || raw.split('+').any(|part| {
                let p = part.trim();
                matches!(p, "" | "enter" | "return" | "numpadenter" | "space")
            });
        if !is_activate {
            return ActionCheck::Allow;
        }
    } else if matches!(action, "type" | "fill") {
        // Opaque/cross-origin iframes MUST be gated before any text-input early return.
        if fp.tag == "iframe" && cfg.gate_risk_controls {
            return ActionCheck::Gate(GateDecision {
                category: RiskCategory::RiskControl,
                reason:
                    "Typing or filling inside an opaque/cross-origin <iframe> always requires explicit human approval"
                        .into(),
                summary: format!("{action} <iframe>"),
                allow_session_grant: false,
            });
        }
        // Password fields, payment/security URLs, credential autocomplete, and sensitive inputs
        // (CVV, OTP, 2FA, IBAN, card, password) MUST NEVER exit early as plain text inputs!
        if cfg.gate_risk_controls
            && (is_cred_field
                || crate::grant::is_sensitive_autocomplete(&fp.autocomplete)
                || crate::grant::is_hard_floor_url(url)
                || contains_always_hitl_keyword_scoped(&fp.label, false)
                || crate::grant::is_hard_floor_text(&fp.label))
        {
            let lbl = if fp.label.is_empty() {
                "sensitive field"
            } else {
                fp.label.as_str()
            };
            return ActionCheck::Gate(GateDecision {
                category: RiskCategory::RiskControl,
                reason: format!(
                    "Typing or filling into a sensitive, payment, or security field ('{lbl}') is always Hard-Blocked and requires explicit human approval"
                ),
                summary: format!("{action} <{}> \"{lbl}\"", fp.tag),
                allow_session_grant: false,
            });
        }
        let is_text_input = fp.is_content_editable
            || fp.role.eq_ignore_ascii_case("textbox")
            || fp.role.eq_ignore_ascii_case("searchbox")
            || matches!(fp.tag.as_str(), "textarea" | "select")
            || (fp.tag == "input"
                && matches!(
                    fp.input_type.as_str(),
                    "" | "text" | "search" | "email" | "url" | "tel" | "number"
                ));
        if is_text_input && !fp.is_submit {
            return ActionCheck::Allow;
        }
    } else if !matches!(action, "click" | "dblclick") {
        return ActionCheck::Allow;
    }

    // Cross-origin iframes cannot be inspected safely via elementFromPoint -> gate on external sites
    if fp.tag == "iframe" && cfg.gate_risk_controls {
        return ActionCheck::Gate(GateDecision {
            category: RiskCategory::RiskControl,
            reason:
                "Clicking inside an opaque/cross-origin <iframe> always requires explicit human approval"
                    .into(),
            summary: format!("{action} <iframe>"),
            allow_session_grant: false,
        });
    }

    // Password inputs, credential autocomplete, and payment/billing/checkout/security URLs are ALWAYS Hard-Blocked.
    if cfg.gate_risk_controls
        && (is_cred_field
            || crate::grant::is_sensitive_autocomplete(&fp.autocomplete)
            || crate::grant::is_hard_floor_url(url))
    {
        let lbl = if fp.label.is_empty() {
            fp.tag.as_str()
        } else {
            fp.label.as_str()
        };
        return ActionCheck::Gate(GateDecision {
            category: RiskCategory::RiskControl,
            reason: format!(
                "Payment, billing, or security/password flow ('{lbl}') is always Hard-Blocked and requires explicit human approval"
            ),
            summary: format!("{action} <{}> \"{lbl}\"", fp.tag),
            allow_session_grant: false,
        });
    }

    // Only include parent form_action when actually submitting the form; never scan link href
    // with ALWAYS_HITL_WORDS (prevents false positives on /releases, /merge, /upgrade, /credit links).
    let submits_form = fp.is_submit || (action == "key" && fp.in_form);
    let is_nav_link = fp.tag == "a" && !fp.is_submit && !fp.role.eq_ignore_ascii_case("button");
    let combined = if submits_form {
        format!(
            "{} {} {}",
            fp.label, fp.form_action, fp.form_action_override
        )
    } else {
        fp.label.clone()
    };
    let is_always_hitl = contains_always_hitl_keyword_scoped(&combined, !is_nav_link)
        || !fp.webmcp_toolname.is_empty();

    if cfg.gate_risk_controls && is_always_hitl {
        if let Some(verifier) = grants {
            let req = GrantCheckRequest {
                category: RiskCategory::RiskControl,
                action,
                url,
                fp: Some(fp),
                files: &[],
                now: crate::grant::now_unix_secs(),
            };
            if let Some(auth) = verifier.try_authorize_and_consume(&req) {
                return ActionCheck::Granted(auth);
            }
        }
        let lbl = if fp.label.is_empty() {
            fp.tag.as_str()
        } else {
            fp.label.as_str()
        };
        return ActionCheck::Gate(GateDecision {
            category: RiskCategory::RiskControl,
            reason: format!(
                "Control '{lbl}' is irreversible, financial, or high-impact and always requires confirmation"
            ),
            summary: format!("{action} <{}> \"{lbl}\"", fp.tag),
            allow_session_grant: false,
        });
    }

    let is_search_control =
        fp.input_type.eq_ignore_ascii_case("search") || fp.role.eq_ignore_ascii_case("searchbox");
    if cfg.gate_external_submits
        && !is_search_control
        && (submits_form || contains_risk_keyword_scoped(&combined, !is_nav_link))
    {
        if let Some(verifier) = grants {
            let req = GrantCheckRequest {
                category: RiskCategory::ExternalSubmit,
                action,
                url,
                fp: Some(fp),
                files: &[],
                now: crate::grant::now_unix_secs(),
            };
            if let Some(auth) = verifier.try_authorize_and_consume(&req) {
                return ActionCheck::Granted(auth);
            }
        }
        let lbl = if fp.label.is_empty() {
            "form submission"
        } else {
            fp.label.as_str()
        };
        return ActionCheck::Gate(GateDecision {
            category: RiskCategory::ExternalSubmit,
            reason: format!("External form submission ({lbl})"),
            summary: format!("{action} submit \"{lbl}\""),
            allow_session_grant: true,
        });
    }

    ActionCheck::Allow
}

#[cfg(test)]
pub fn classify_upload(url: &str, files: &[String], cfg: &HardLockConfig) -> Option<GateDecision> {
    match classify_upload_with_grant(url, files, cfg, None) {
        ActionCheck::Gate(d) => Some(d),
        ActionCheck::Allow | ActionCheck::Granted(_) => None,
    }
}

#[cfg(test)]
pub fn classify_upload_with_grant(
    url: &str,
    files: &[String],
    cfg: &HardLockConfig,
    grants: Option<&dyn GrantVerifier>,
) -> ActionCheck {
    classify_upload_with_grant_fp(url, files, None, cfg, grants)
}

pub fn classify_upload_with_grant_fp(
    url: &str,
    files: &[String],
    fp: Option<&TargetFingerprint>,
    cfg: &HardLockConfig,
    grants: Option<&dyn GrantVerifier>,
) -> ActionCheck {
    if hard_lock_exempt(url, cfg) || !cfg.gate_uploads {
        return ActionCheck::Allow;
    }
    if let Some(verifier) = grants {
        let req = GrantCheckRequest {
            category: RiskCategory::Upload,
            action: "upload",
            url,
            fp,
            files,
            now: crate::grant::now_unix_secs(),
        };
        if let Some(auth) = verifier.try_authorize_and_consume(&req) {
            return ActionCheck::Granted(auth);
        }
    }
    let names: Vec<String> = files
        .iter()
        .map(|f| {
            std::path::Path::new(f)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(f)
                .to_string()
        })
        .collect();
    ActionCheck::Gate(GateDecision {
        category: RiskCategory::Upload,
        reason: format!("Uploading {} file(s) to external origin", files.len()),
        summary: format!("UPLOAD {}", names.join(", ")),
        allow_session_grant: !crate::grant::is_hard_floor_url(url),
    })
}

pub fn classify_eval(url: &str, expr: &str, cfg: &HardLockConfig) -> Option<GateDecision> {
    if hard_lock_exempt(url, cfg) || !cfg.gate_eval {
        return None;
    }
    if is_eval_allowed_origin(url, &cfg.eval_allow_origins) {
        return None;
    }
    let preview: String = expr.trim().chars().take(120).collect();
    Some(GateDecision {
        category: RiskCategory::Eval,
        reason: "Arbitrary JavaScript evaluation is locked on non-allowlisted origins".into(),
        summary: format!("EVAL {preview}"),
        allow_session_grant: false,
    })
}

/// Mandatory, non-session-grantable HardLock gate for `tabwire_blind_store`.
/// Prevents silent Keychain overwrite and key poisoning by hostile pages.
pub fn classify_blind_store(
    key: &str,
    project: Option<&str>,
    source: &str,
    overwrite: bool,
    masked_preview: &str,
) -> GateDecision {
    let proj_label = project.unwrap_or("<default>");
    let warn = if overwrite {
        "OVERWRITE EXISTING KEY"
    } else {
        "NEW KEY"
    };
    GateDecision {
        category: RiskCategory::BlindStore,
        reason: format!("Writing browser-extracted secret to blindenv Keychain ({warn})"),
        summary: format!(
            "BLIND_STORE [{warn}] key={key} project={proj_label} source={source} value={masked_preview}"
        ),
        allow_session_grant: false,
    }
}

/// Anti-TOCTOU verification: target identity must remain unchanged between check and execution.
pub fn fingerprints_match(before: &TargetFingerprint, after: &TargetFingerprint) -> bool {
    before.origin == after.origin
        && before.tag == after.tag
        && before.role == after.role
        && before.label == after.label
        && before.input_type == after.input_type
        && before.form_action == after.form_action
        && before.form_action_override == after.form_action_override
        && before.href == after.href
        && before.is_submit == after.is_submit
        && before.in_form == after.in_form
        && before.is_content_editable == after.is_content_editable
        && before.autocomplete == after.autocomplete
        && before.webmcp_toolname == after.webmcp_toolname
        && before.truncated == after.truncated
}

pub fn compute_action_digest(
    category: RiskCategory,
    tab_id: &str,
    fp: &TargetFingerprint,
    payload: &str,
) -> String {
    let canonical = json!({
        "category": category,
        "tabId": tab_id,
        "origin": fp.origin,
        "tag": fp.tag,
        "role": fp.role,
        "label": fp.label,
        "inputType": fp.input_type,
        "formAction": fp.form_action,
        "href": fp.href,
        "isSubmit": fp.is_submit,
        "payload": payload,
    })
    .to_string();
    sha256_hex(canonical.as_bytes())
}

/// Cross-language canonical digest binding a host-verified scoped grant to an exact extension action.
/// Matches `computeHostGrantDigest` in `ext-src/core/approval.ts` byte-for-byte.
pub fn compute_host_grant_digest(
    category: RiskCategory,
    tab_id: &str,
    fp: &TargetFingerprint,
    payload: &str,
) -> String {
    let mut map: std::collections::BTreeMap<&'static str, serde_json::Value> =
        std::collections::BTreeMap::new();
    map.insert("autocomplete", json!(fp.autocomplete));
    map.insert("category", json!(category));
    map.insert("formAction", json!(fp.form_action));
    map.insert("formActionOverride", json!(fp.form_action_override));
    map.insert("href", json!(fp.href));
    map.insert("inForm", json!(fp.in_form));
    map.insert("inputType", json!(fp.input_type));
    map.insert("isSubmit", json!(fp.is_submit));
    map.insert("label", json!(fp.label));
    map.insert("origin", json!(fp.origin));
    map.insert("payload", json!(payload));
    map.insert("role", json!(fp.role));
    map.insert("tabId", json!(tab_id));
    map.insert("tag", json!(fp.tag));
    map.insert("webmcpToolname", json!(fp.webmcp_toolname));
    let mut buf = Vec::from(&b"tabwire-host-grant-v1\0"[..]);
    let json_bytes = serde_json::to_vec(&map).expect("canonical host-grant map serializes");
    buf.extend_from_slice(&json_bytes);
    sha256_hex(&buf)
}

/// Generates Direct-CDP JS that inspects the exact element to be acted upon
/// (supporting `@vN:eK`, `@eK`, CSS/Shadow selectors, raw `(x,y)` hit-test, activeElement, and WebMCP).
pub fn cdp_inspect_target_js(
    action: &str,
    target: Option<&str>,
    coord: Option<(f64, f64)>,
    webmcp_tool: Option<&str>,
) -> String {
    let act_s = serde_json::to_string(action).unwrap_or_else(|_| "\"click\"".into());
    let tgt_s = serde_json::to_string(target.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    let wm_s = serde_json::to_string(webmcp_tool.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    let coord_s = match coord {
        Some((x, y)) => format!("[{x}, {y}]"),
        None => "null".to_string(),
    };
    format!(
        r#"(() => {{
  const action = {act_s}, target = {tgt_s}, wmTool = {wm_s}, coord = {coord_s};
  const findInShadow = (root, sel) => {{
    try {{ const d = root.querySelector(sel); if (d) return d; }} catch {{ return null; }}
    for (const el of root.querySelectorAll('*')) {{
      if (el.shadowRoot) {{
        const h = findInShadow(el.shadowRoot, sel);
        if (h) return h;
      }}
    }}
    return null;
  }};
  let el = null;
  if (action === 'webmcp' && wmTool) {{
    el = document.querySelector(`form[toolname="${{CSS.escape(wmTool)}}"]`);
  }} else if (action === 'key') {{
    // Key presses always target the currently focused element, never a decoy target parameter
    el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) {{
      el = el.shadowRoot.activeElement;
    }}
  }} else if (target) {{
    const st = window.__tabwire_state;
    const vm = /^@?v(\d+):(e\d+)$/i.exec(target);
    const pm = /^@?(e\d+)$/i.exec(target);
    if (vm && st) {{
      const reqGen = parseInt(vm[1], 10);
      const map = st.gen === reqGen ? st.refs : (st.history && st.history[reqGen]);
      const cand = map ? map[vm[2].toLowerCase()] : null;
      el = cand && cand.isConnected ? cand : null;
    }} else if (pm && st) {{
      el = st.refs[pm[1].toLowerCase()] || null;
    }} else {{
      el = findInShadow(document, target);
    }}
  }} else if (Array.isArray(coord) && coord.length === 2) {{
    el = document.elementFromPoint(coord[0], coord[1]);
    while (el && el.shadowRoot && typeof el.shadowRoot.elementFromPoint === 'function') {{
      const inner = el.shadowRoot.elementFromPoint(coord[0], coord[1]);
      if (!inner || inner === el) break;
      el = inner;
    }}
  }}
  const nodeTypeGetter = Object.getOwnPropertyDescriptor(Node.prototype, 'nodeType')?.get;
  const tagGetter = Object.getOwnPropertyDescriptor(Element.prototype, 'tagName')?.get;
  const isElement = (node) => Boolean(node && (nodeTypeGetter ? nodeTypeGetter.call(node) : node.nodeType) === 1);
  const getAttr = (node, name) => (isElement(node) ? Element.prototype.getAttribute.call(node, name) : null);
  const safeTag = (node) => (isElement(node) ? String(tagGetter ? tagGetter.call(node) : node.tagName) : '');
  const safeClosest = (node, sel) => (isElement(node) ? Element.prototype.closest.call(node, sel) : null);
  if (action === 'upload' && isElement(el)) {{
    const rawTag = safeTag(el);
    const rawType = (getAttr(el, 'type') || '').toLowerCase();
    if (rawTag !== 'INPUT' || rawType !== 'file') {{
      const nested = Element.prototype.querySelector.call(el, 'input[type="file"]');
      if (nested) el = nested;
    }}
  }}
  const directIframe = Boolean(el && safeTag(el).toLowerCase() === 'iframe');
  const btn = directIframe
    ? el
    : (safeClosest(el, 'iframe,button,a[href],input,select,textarea,[role="button"],[role="link"],[role="menuitem"],[role="checkbox"],[role="switch"],[role="option"],[role="tab"],[contenteditable="true"],[role="textbox"],form') || el);
  const isContentEditable = Boolean((el && el.isContentEditable) || (btn && btn.isContentEditable) || (btn && getAttr(btn, 'contenteditable') === 'true'));
  const tag = btn ? safeTag(btn).toLowerCase() : '';
  const role = btn ? (getAttr(btn, 'role') || '') : '';
  const inputType = btn ? (getAttr(btn, 'type') || '').toLowerCase() : '';
  const autocomplete = btn ? String(getAttr(btn, 'autocomplete') || '') : '';
  const rawForm = btn ? ((btn.form && safeTag(btn.form) === 'FORM' ? btn.form : null) || safeClosest(btn, 'form')) : null;
  const form = rawForm && safeTag(rawForm) === 'FORM' ? rawForm : null;
  const webmcpToolname = form ? String(getAttr(form, 'toolname') || '').trim() : '';
  const webmcpDesc = form ? String(getAttr(form, 'tooldescription') || '').trim() : '';
  const isSubmit = Boolean(
    btn && (
      (tag === 'button' && inputType !== 'button' && inputType !== 'reset') ||
      (tag === 'input' && (inputType === 'submit' || inputType === 'image')) ||
      action === 'webmcp'
    ) && (form || inputType === 'submit')
  );
  let truncated = false;
  const capField = (raw, maxLen) => {{
    const s = String(raw || '').replace(/\s+/g, ' ').trim();
    if (s.length > maxLen) {{ truncated = true; return s.slice(0, maxLen); }}
    return s;
  }};
  const defaultSubmitter = (action === 'key' && form)
    ? Element.prototype.querySelector.call(form, 'button[type="submit"],button:not([type]),input[type="submit"],input[type="image"]')
    : null;
  const labelledBy = btn ? String(getAttr(btn, 'aria-labelledby') || '').split(/\s+/).filter(Boolean).map(id => {{
    const node = document.getElementById(id);
    return node ? (node.innerText || node.textContent || '') : '';
  }}).join(' ') : '';
  const childAlts = isElement(btn)
    ? Array.from(Element.prototype.querySelectorAll.call(btn, 'img[alt],area[alt]')).map(n => getAttr(n, 'alt') || '').join(' ')
    : '';
  // Put visible text + alt attributes first so long aria-label/title filler cannot truncate away destructive text!
  const labelParts = btn ? [
    btn.innerText,
    btn.textContent,
    getAttr(btn, 'alt'),
    childAlts,
    labelledBy,
    getAttr(btn, 'aria-label'),
    getAttr(btn, 'title'),
    getAttr(btn, 'value'),
    getAttr(btn, 'placeholder'),
    getAttr(btn, 'name'),
    webmcpDesc,
    defaultSubmitter ? (defaultSubmitter.innerText || defaultSubmitter.textContent || getAttr(defaultSubmitter, 'value') || getAttr(defaultSubmitter, 'aria-label')) : '',
  ].filter(Boolean).map(s => String(s).replace(/\s+/g, ' ').trim()).filter(Boolean) : [];
  const labelJoined = Array.from(new Set(labelParts)).join(' ');
  const rawFormAction = form ? (typeof getAttr(form, 'action') === 'string' ? getAttr(form, 'action') : (typeof form.action === 'string' ? form.action : '')) : '';
  const rawFormActionOverride = (btn ? (getAttr(btn, 'formaction') || '') : '')
    || (defaultSubmitter ? (getAttr(defaultSubmitter, 'formaction') || '') : '');
  const rawHref = btn ? String(getAttr(btn, 'href') || '') : '';
  return JSON.stringify({{
    origin: location.origin || location.href,
    tag,
    role,
    label: capField(labelJoined, 1024),
    inputType,
    formAction: capField(rawFormAction, 1024),
    formActionOverride: capField(rawFormActionOverride, 1024),
    href: capField(rawHref, 1024),
    isSubmit,
    inForm: Boolean(form),
    isContentEditable,
    autocomplete: capField(autocomplete, 128),
    webmcpToolname: capField(webmcpToolname, 128),
    truncated,
  }});
}})()"#
    )
}

/// Out-of-band human confirmation for Direct CDP (`:9222`) mode when no MV3 extension UI is present.
/// Always fails closed if denied, timed out, or running on an OS without an interactive dialog.
pub fn request_native_os_approval(
    decision: &GateDecision,
    origin: &str,
    digest: &str,
    timeout_secs: u64,
) -> Result<(), String> {
    let short_digest = &digest[..12.min(digest.len())];
    let hitl_note = if decision.allow_session_grant {
        "Routine external step"
    } else {
        "Irreversible / high-impact (always requires confirmation)"
    };
    #[cfg(target_os = "macos")]
    {
        let prev_app = capture_frontmost_app();
        let body = format!(
            "Tabwire Hard Lock blocked a gated action.\n\nCategory: {}\nPolicy: {}\nOrigin: {}\nAction: {}\nDigest: {}\n\nApprove this single action?",
            decision.category.label(),
            hitl_note,
            sanitize_dialog_text(origin, 120),
            sanitize_dialog_text(&decision.summary, 180),
            short_digest
        );
        let script = format!(
            "display dialog {} with title \"Tabwire Hard Lock\" buttons {{\"Deny\", \"Approve Once\"}} default button \"Deny\" cancel button \"Deny\" with icon caution giving up after {}",
            applescript_string(&body),
            timeout_secs.clamp(10, 180)
        );
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&script)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("LOCK_UNAVAILABLE: failed launching OS approval dialog: {e}"))?;
        if let Some(ref bundle) = prev_app {
            restore_frontmost_app(bundle);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success()
            && stdout.contains("button returned:Approve Once")
            && !stdout.contains("gave up:true")
        {
            return Ok(());
        }
        if stdout.contains("gave up:true") {
            return Err(format!(
                "LOCK_TIMEOUT: human approval timed out ({timeout_secs}s) for {} on {origin}",
                decision.category.label()
            ));
        }
        if decision.category == RiskCategory::BlindStore {
            return Err(format!(
                "LOCK_DENIED: human denied {} on {origin}",
                decision.category.label()
            ));
        }
        Err(format!(
            "LOCK_DENIED: human denied {} ({}) on {origin}",
            decision.category.label(),
            decision.summary
        ))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (timeout_secs, short_digest);
        Err(format!(
            "LOCK_DENIED: {} ({hitl_note}) on {origin} requires isolated extension approval UI (no Direct CDP OS dialog available on this platform)",
            decision.category.label()
        ))
    }
}

/// Strict validator for macOS `CFBundleIdentifier` strings before passing to `open -b`.
#[cfg(any(target_os = "macos", test))]
pub fn is_valid_bundle_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && trimmed.len() <= 128
        && trimmed.contains('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Parses `"CFBundleIdentifier"="com.example.App"` from `lsappinfo info -only bundleid`.
#[cfg(any(target_os = "macos", test))]
pub fn parse_lsappinfo_bundle_id(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"CFBundleIdentifier\"=") else {
            continue;
        };
        let val = rest.trim().trim_matches('"');
        if is_valid_bundle_id(val) {
            return Some(val.to_string());
        }
    }
    None
}

/// Returns true when `bundle_id` belongs to the target browser itself so we don't steal focus away
/// when the user was already interacting directly inside that browser.
pub fn is_browser_bundle_id(bundle_id: &str, target_browser: &str) -> bool {
    let b = bundle_id.to_ascii_lowercase();
    let t = target_browser.to_ascii_lowercase();
    match t.as_str() {
        "brave" => b.starts_with("com.brave.browser"),
        "chrome" | "chromium" => {
            b.starts_with("com.google.chrome") || b.starts_with("org.chromium.chromium")
        }
        "arc" => b.starts_with("company.thebrowser.browser"),
        "dia" => b.starts_with("company.thebrowser.dia"),
        "comet" => b.starts_with("ai.perplexity.comet"),
        "edge" => b.starts_with("com.microsoft.edgemac"),
        "vivaldi" => b.starts_with("com.vivaldi.vivaldi"),
        "opera" => b.starts_with("com.operasoftware.opera"),
        "helium" => b.starts_with("net.imput.helium"),
        "firefox" => b.starts_with("org.mozilla.firefox"),
        "zen" => b.starts_with("app.zen-browser.zen") || b.starts_with("io.github.zen-browser"),
        "floorp" => b.starts_with("one.ablaze.floorp"),
        "librewolf" => b.starts_with("org.mozilla.librewolf"),
        _ => false,
    }
}

/// Captures the currently frontmost macOS application bundle identifier (e.g. `com.google.antigravity`,
/// `com.roblox.RobloxStudio`) via built-in `lsappinfo` without requiring Accessibility permissions.
pub fn capture_frontmost_app() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let front = Command::new("/usr/bin/lsappinfo")
            .arg("front")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !front.status.success() {
            return None;
        }
        let asn = String::from_utf8_lossy(&front.stdout).trim().to_string();
        if asn.is_empty() {
            return None;
        }
        let info = Command::new("/usr/bin/lsappinfo")
            .args(["info", "-only", "bundleid", &asn])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !info.status.success() {
            return None;
        }
        parse_lsappinfo_bundle_id(&String::from_utf8_lossy(&info.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Smoothly returns focus to the previously active macOS application after a Hard Lock approval
/// popup closes, so closing the browser popup never leaves the browser window covering the user's IDE.
pub fn restore_frontmost_app(bundle_id: &str) {
    #[cfg(target_os = "macos")]
    {
        if !is_valid_bundle_id(bundle_id) {
            return;
        }
        let _ = Command::new("/usr/bin/open")
            .args(["-b", bundle_id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = bundle_id;
    }
}

#[cfg(target_os = "macos")]
fn sanitize_dialog_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

#[cfg(target_os = "macos")]
fn applescript_string(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\" & return & \""),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Appends a non-sensitive JSONL audit event to `~/.tabwire/audit.log` (`0600` in `0700` dir).
pub fn write_audit_entry(
    outcome: &str,
    backend: &str,
    category: &str,
    origin: &str,
    summary: &str,
    digest: &str,
) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let home_path = PathBuf::from(&home);
    if !home_path.is_absolute() || home.trim().is_empty() {
        return;
    }
    let dir = home_path.join(".tabwire");
    if dir.symlink_metadata().is_err() && fs::create_dir_all(&dir).is_err() {
        return;
    }
    let Ok(meta) = dir.symlink_metadata() else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let safe_origin = crate::policy::extract_origin(origin)
        .unwrap_or_else(|| origin.split(['?', '#']).next().unwrap_or("").to_string());
    let (safe_summary, _) = crate::blind::redact_text(summary);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rec = json!({
        "ts": ts,
        "outcome": outcome,
        "backend": backend,
        "category": category,
        "origin": safe_origin,
        "summary": safe_summary.chars().take(160).collect::<String>(),
        "digest": &digest[..16.min(digest.len())],
    });
    let path = dir.join("audit.log");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
        {
            use std::os::unix::io::AsRawFd;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `f.as_raw_fd()` is open and `st` is writable.
            if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
                return;
            }
            // SAFETY: `geteuid` has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st.st_uid != euid
                || st.st_nlink != 1
                || (st.st_mode & 0o077) != 0
            {
                return;
            }
            let _ = writeln!(f, "{rec}");
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{rec}");
        }
    }
}

/// Pure zero-dependency FIPS 180-4 SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn blocks_protected_extension_and_browser_urls() {
        assert!(is_protected_browser_url(
            "chrome-extension://eeghcdkhmopnaampakolhjgoabhmmfoj/approve.html"
        ));
        assert!(is_protected_browser_url(
            "moz-extension://1234/approve.html"
        ));
        assert!(is_protected_browser_url("chrome://extensions"));
        assert!(is_protected_browser_url("brave://settings"));
        assert!(is_protected_browser_url("about:debugging"));
        assert!(is_protected_browser_url(
            "javascript:/*://*/deleteAccount()"
        ));
        assert!(is_protected_browser_url(
            "data:text/html,<script>alert(1)</script>"
        ));
        assert!(is_protected_browser_url("file:///etc/passwd"));
        assert!(!is_protected_browser_url(
            "https://github.com/Orellius/tabwire"
        ));
        assert!(!is_protected_browser_url("http://127.0.0.1:18799/"));
    }

    #[test]
    fn red_team_regression_guards() {
        let cfg = HardLockConfig {
            policy_mode: crate::policy::PolicyMode::Strict,
            gate_external_submits: true,
            ..HardLockConfig::default()
        };
        assert!(!is_local_dev_origin("http://127.0.0.1\\@evil.com/"));
        assert!(!is_eval_allowed_origin(
            "http://evil.com\\@127.0.0.1/",
            &cfg.eval_allow_origins
        ));
        let p = Policy::parse_toml("blocked_domains = [\"chase.com\"]");
        assert!(p.check_url("https://chase.com\\login", false).is_err());

        // WHATWG control-char obfuscation & non-http(s) navigation schemes MUST be rejected
        assert!(!is_allowed_navigation_url("java\tscript:/*://*/alert(1)"));
        assert!(!is_allowed_navigation_url("java\nscript:/*://*/alert(1)"));
        assert!(!is_allowed_navigation_url("\x01javascript:/*://*/alert(1)"));
        assert!(!is_allowed_navigation_url("chrome-untrusted://print/"));
        assert!(!is_allowed_navigation_url("arc://settings"));
        assert!(!is_allowed_navigation_url("zen://settings"));
        assert!(!is_allowed_navigation_url("resource://gre/modules"));
        assert!(is_allowed_navigation_url("about:blank"));
        assert!(is_allowed_navigation_url(
            "https://github.com/Orellius/tabwire"
        ));
        assert!(is_protected_browser_url("java\tscript:/*://*/alert(1)"));
        assert!(is_protected_browser_url("chrome-untrusted://terminal"));
        assert_ne!(
            crate::policy::extract_origin("http://example.com:8080/a"),
            crate::policy::extract_origin("https://example.com/a")
        );

        // Empty key, whitespace key, and modifier chords with Enter/Space MUST be gated in form
        let form_input = TargetFingerprint {
            origin: "https://shop.example.com".into(),
            tag: "input".into(),
            in_form: true,
            ..Default::default()
        };
        assert!(classify_action(
            "key",
            None,
            None,
            &form_input,
            "https://shop.example.com",
            &cfg
        )
        .is_some());
        assert!(classify_action(
            "key",
            Some(" "),
            None,
            &form_input,
            "https://shop.example.com",
            &cfg
        )
        .is_some());
        assert!(classify_action(
            "key",
            Some("Cmd+Enter"),
            None,
            &form_input,
            "https://shop.example.com",
            &cfg
        )
        .is_some());
        assert!(classify_action(
            "key",
            Some("+Enter"),
            None,
            &form_input,
            "https://shop.example.com",
            &cfg
        )
        .is_some());

        // `type` on a risky checkbox MUST be gated (never exempted as text input)
        let cb_fp = TargetFingerprint {
            origin: "https://app.example.com".into(),
            tag: "input".into(),
            input_type: "checkbox".into(),
            label: "Confirm delete account".into(),
            ..Default::default()
        };
        assert!(classify_action(
            "type",
            Some("x"),
            None,
            &cb_fp,
            "https://app.example.com",
            &cfg
        )
        .is_some());

        // Clicking an opaque iframe on an external site MUST be gated
        let iframe_fp = TargetFingerprint {
            origin: "https://checkout.example.com".into(),
            tag: "iframe".into(),
            ..Default::default()
        };
        assert!(classify_action(
            "click",
            None,
            None,
            &iframe_fp,
            "https://checkout.example.com",
            &cfg
        )
        .is_some());
    }

    #[test]
    fn local_dev_origin_rejects_spoofed_hosts() {
        assert!(is_local_dev_origin("http://127.0.0.1:18799/"));
        assert!(is_local_dev_origin("http://localhost:3000/app"));
        assert!(!is_local_dev_origin("http://127.0.0.1.evil.com/"));
        assert!(!is_local_dev_origin("http://localhost.attacker.org/"));
        assert!(!is_local_dev_origin("http://127.0.0.1@evil.com/"));
    }

    #[test]
    fn classifies_risky_external_actions_uploads_and_eval() {
        let cfg = HardLockConfig::default();

        let del_fp = TargetFingerprint {
            origin: "https://github.com".into(),
            tag: "button".into(),
            label: "Delete this repository".into(),
            ..Default::default()
        };
        let d = classify_action(
            "click",
            None,
            None,
            &del_fp,
            "https://github.com/org/repo",
            &cfg,
        )
        .expect("delete click must be gated");
        assert_eq!(d.category, RiskCategory::RiskControl);

        // Benign search button on external site stays fast (ungated)
        let search_fp = TargetFingerprint {
            origin: "https://github.com".into(),
            tag: "button".into(),
            label: "Search code".into(),
            ..Default::default()
        };
        assert!(classify_action(
            "click",
            None,
            None,
            &search_fp,
            "https://github.com/org/repo",
            &cfg
        )
        .is_none());

        // Enter key inside external form is allowed in smooth default, gated in strict mode
        let form_input = TargetFingerprint {
            origin: "https://example.com".into(),
            tag: "input".into(),
            in_form: true,
            ..Default::default()
        };
        assert!(classify_action(
            "key",
            Some("Enter"),
            None,
            &form_input,
            "https://example.com/search",
            &cfg
        )
        .is_none());
        let strict_cfg = HardLockConfig {
            policy_mode: crate::policy::PolicyMode::Strict,
            gate_external_submits: true,
            ..cfg.clone()
        };
        let enter_d = classify_action(
            "key",
            Some("Enter"),
            None,
            &form_input,
            "https://example.com/profile",
            &strict_cfg,
        )
        .expect("Enter in external form must be gated in strict mode");
        assert_eq!(enter_d.category, RiskCategory::ExternalSubmit);

        // External eval is gated; localhost eval is allowed by default
        assert!(classify_eval("https://github.com/Orellius", "document.click()", &cfg).is_some());
        assert!(classify_eval("http://127.0.0.1:18799/", "document.title", &cfg).is_none());

        // External upload is gated; localhost upload is exempt when local_dev_exempt=true
        let files = vec!["/tmp/banner.png".into()];
        assert!(classify_upload("https://create.roblox.com/assets", &files, &cfg).is_some());
        assert!(classify_upload("http://127.0.0.1:18799/", &files, &cfg).is_none());

        // Strict mode removes local_dev_exempt
        let strict = HardLockConfig {
            local_dev_exempt: false,
            ..cfg
        };
        assert!(classify_upload("http://127.0.0.1:18799/", &files, &strict).is_some());
    }

    #[test]
    fn toctou_detects_target_mutation_between_approval_and_execution() {
        let before = TargetFingerprint {
            origin: "https://app.example.com".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Save Draft".into(),
            form_action: "/api/draft".into(),
            ..Default::default()
        };
        let mut after = before.clone();
        assert!(fingerprints_match(&before, &after));

        after.label = "Delete Everything".into();
        assert!(!fingerprints_match(&before, &after));

        let d1 = compute_action_digest(RiskCategory::RiskControl, "42", &before, "");
        let d2 = compute_action_digest(RiskCategory::RiskControl, "42", &after, "");
        assert_ne!(d1, d2);
    }

    #[test]
    fn parses_lsappinfo_bundle_id_and_identifies_browsers() {
        assert_eq!(
            parse_lsappinfo_bundle_id("\"CFBundleIdentifier\"=\"com.google.antigravity\"\n"),
            Some("com.google.antigravity".into())
        );
        assert_eq!(
            parse_lsappinfo_bundle_id("\"CFBundleIdentifier\"=\"com.roblox.RobloxStudio\""),
            Some("com.roblox.RobloxStudio".into())
        );
        // Reject malformed or shell-injection payloads
        assert!(!is_valid_bundle_id("com.evil;rm -rf /"));
        assert!(!is_valid_bundle_id("nodot"));
        assert_eq!(
            parse_lsappinfo_bundle_id("\"CFBundleIdentifier\"=\"bad id with spaces\""),
            None
        );

        assert!(is_browser_bundle_id("com.brave.Browser", "brave"));
        assert!(is_browser_bundle_id("org.mozilla.firefox", "firefox"));
        assert!(is_browser_bundle_id("app.zen-browser.zen", "zen"));
        assert!(!is_browser_bundle_id("com.google.antigravity", "brave"));
        assert!(!is_browser_bundle_id("com.roblox.RobloxStudio", "brave"));
    }

    #[test]
    fn distinguishes_routine_session_eligible_from_irreversible_hitl_and_avoids_checkbox_false_positives(
    ) {
        let cfg = HardLockConfig {
            policy_mode: crate::policy::PolicyMode::Strict,
            gate_external_submits: true,
            ..HardLockConfig::default()
        };

        // Plain non-submit checkbox inside a /submit/ form must NOT false-alarm
        let benign_cb = TargetFingerprint {
            origin: "https://addons.mozilla.org".into(),
            tag: "input".into(),
            role: "checkbox".into(),
            label: "Web Development".into(),
            input_type: "checkbox".into(),
            form_action: "https://addons.mozilla.org/addon/tabwire/submit/details".into(),
            in_form: true,
            ..Default::default()
        };
        assert!(classify_action(
            "click",
            None,
            None,
            &benign_cb,
            "https://addons.mozilla.org/addon/tabwire/submit/details",
            &cfg
        )
        .is_none());

        // Routine Continue submit & Upload are session-eligible
        let continue_btn = TargetFingerprint {
            origin: "https://addons.mozilla.org".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Continue".into(),
            input_type: "submit".into(),
            form_action: "/submit/upload".into(),
            is_submit: true,
            in_form: true,
            ..Default::default()
        };
        let cont = classify_action(
            "click",
            None,
            None,
            &continue_btn,
            "https://addons.mozilla.org/submit/upload",
            &cfg,
        )
        .unwrap();
        assert_eq!(cont.category, RiskCategory::ExternalSubmit);
        assert!(cont.allow_session_grant);

        let up = classify_upload(
            "https://addons.mozilla.org/edit",
            &["/tmp/a.png".into()],
            &cfg,
        )
        .unwrap();
        assert!(up.allow_session_grant);

        // Purchase, Delete, Publish, Eval MUST NEVER be session-eligible
        let buy_btn = TargetFingerprint {
            label: "Purchase Now".into(),
            ..continue_btn.clone()
        };
        let buy = classify_action(
            "click",
            None,
            None,
            &buy_btn,
            "https://shop.example.com/checkout",
            &cfg,
        )
        .unwrap();
        assert_eq!(buy.category, RiskCategory::RiskControl);
        assert!(!buy.allow_session_grant);

        let ev = classify_eval("https://shop.example.com", "document.title", &cfg).unwrap();
        assert!(!ev.allow_session_grant);
    }

    #[test]
    fn trusted_non_risk_allows_routine_submits_but_hard_blocks_payments_and_risks() {
        let cfg = HardLockConfig {
            policy_mode: crate::policy::PolicyMode::TrustedNonRisk,
            gate_external_submits: false,
            gate_risk_controls: true,
            ..HardLockConfig::default()
        };

        // Routine search form submit -> allowed without popup!
        let search_btn = TargetFingerprint {
            origin: "https://www.youtube.com".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Search".into(),
            input_type: "submit".into(),
            form_action: "https://www.youtube.com/results".into(),
            href: String::new(),
            is_submit: true,
            in_form: true,
            is_content_editable: false,
            ..Default::default()
        };
        assert!(classify_action(
            "click",
            None,
            None,
            &search_btn,
            "https://www.youtube.com",
            &cfg
        )
        .is_none());

        // Payment URL (Stripe / checkout) -> ALWAYS Hard-Blocked, never session-eligible!
        let pay_btn = TargetFingerprint {
            origin: "https://checkout.stripe.com".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Continue".into(),
            input_type: "button".into(),
            form_action: String::new(),
            href: String::new(),
            is_submit: false,
            in_form: false,
            is_content_editable: false,
            ..Default::default()
        };
        let pay_gate = classify_action(
            "click",
            None,
            None,
            &pay_btn,
            "https://checkout.stripe.com/c/pay/cs_live_123",
            &cfg,
        )
        .unwrap();
        assert_eq!(pay_gate.category, RiskCategory::RiskControl);
        assert!(!pay_gate.allow_session_grant);

        // Hebrew payment button -> ALWAYS Hard-Blocked!
        let hebrew_pay = TargetFingerprint {
            origin: "https://shop.co.il".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "לתשלום באשראי".into(),
            input_type: "button".into(),
            form_action: String::new(),
            href: String::new(),
            is_submit: false,
            in_form: false,
            is_content_editable: false,
            ..Default::default()
        };
        let heb_gate = classify_action(
            "click",
            None,
            None,
            &hebrew_pay,
            "https://shop.co.il/cart",
            &cfg,
        )
        .unwrap();
        assert_eq!(heb_gate.category, RiskCategory::RiskControl);
        assert!(!heb_gate.allow_session_grant);
    }

    #[test]
    fn audit_regressions_password_fill_hebrew_boundaries_href_and_contenteditable() {
        let cfg = HardLockConfig::default();

        // 1. fill/type on <input type="password"> MUST be Hard-Blocked
        let cred_fp = TargetFingerprint {
            origin: "https://app.example.com".into(),
            tag: "input".into(),
            label: "Password".into(),
            input_type: "password".into(),
            in_form: true,
            ..Default::default()
        };
        let fill_d = classify_action(
            "fill",
            Some("val"),
            None,
            &cred_fp,
            "https://app.example.com/login",
            &cfg,
        )
        .expect("fill on password input must be Hard-Blocked");
        assert_eq!(fill_d.category, RiskCategory::RiskControl);
        assert!(!fill_d.allow_session_grant);
        let type_d = classify_action(
            "type",
            Some("val"),
            None,
            &cred_fp,
            "https://app.example.com/login",
            &cfg,
        )
        .expect("type on password input must be Hard-Blocked");
        assert_eq!(type_d.category, RiskCategory::RiskControl);

        // 2. Plain nav links with /releases, /merge, /upgrade, /credit do NOT false-positive
        let link_fp = TargetFingerprint {
            origin: "https://github.com".into(),
            tag: "a".into(),
            role: "link".into(),
            label: "Releases".into(),
            href: "/Orellius/tabwire/releases".into(),
            ..Default::default()
        };
        assert!(classify_action(
            "click",
            None,
            None,
            &link_fp,
            "https://github.com/Orellius/tabwire",
            &cfg
        )
        .is_none());

        // 3. Hebrew word boundaries: zero substring false positives, catches infinitives
        assert!(!contains_always_hitl_keyword("מושלם"));
        assert!(!contains_always_hitl_keyword("התקנה מהירה"));
        assert!(!contains_always_hitl_keyword("מחקר שוק"));
        assert!(!contains_always_hitl_keyword("כרטיסייה חדשה"));
        assert!(!contains_always_hitl_keyword("הזמן שנותר 5 דקות"));
        assert!(contains_always_hitl_keyword("למחוק לצמיתות"));
        assert!(contains_always_hitl_keyword("לפרסם עכשיו"));
        assert!(contains_always_hitl_keyword("לרכוש מנוי"));
        assert!(contains_always_hitl_keyword("כרטיס אשראי"));
        assert!(contains_always_hitl_keyword("אשר הזמנה"));

        // 4. contenteditable composer allows fill/type without tripping ALWAYS_HITL_WORDS
        let composer_fp = TargetFingerprint {
            origin: "https://mail.google.com".into(),
            tag: "div".into(),
            role: "textbox".into(),
            label: "Message Body Send".into(),
            is_content_editable: true,
            ..Default::default()
        };
        assert!(classify_action(
            "type",
            Some("hello"),
            None,
            &composer_fp,
            "https://mail.google.com/mail/u/0/",
            &cfg
        )
        .is_none());
    }

    struct AllowAllMockVerifier;

    impl GrantVerifier for AllowAllMockVerifier {
        fn try_authorize_and_consume(
            &self,
            req: &GrantCheckRequest<'_>,
        ) -> Option<GrantAuthorization> {
            let (origin, actions) = crate::grant::evaluate_request_scope(req)?;
            Some(GrantAuthorization {
                grant_id: "grt_mock12345678".into(),
                category: req.category,
                origin,
                actions,
                remaining: 0,
            })
        }

        fn active_summary(&self, _now: u64) -> crate::grant::GrantSummary {
            crate::grant::GrantSummary {
                active_count: 1,
                nearest_ttl_secs: Some(300),
            }
        }
    }

    #[test]
    fn guard_respects_valid_grant_and_never_bypasses_hard_floor() {
        let cfg = HardLockConfig {
            policy_mode: crate::policy::PolicyMode::Strict,
            gate_external_submits: true,
            ..HardLockConfig::default()
        };
        let verifier = AllowAllMockVerifier;

        // Publish on allowed origin -> Granted
        let pub_fp = TargetFingerprint {
            origin: "https://x.com".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Publish".into(),
            is_submit: true,
            in_form: true,
            ..Default::default()
        };
        assert!(matches!(
            classify_action_with_grant(
                "click",
                None,
                None,
                &pub_fp,
                "https://x.com/compose",
                &cfg,
                Some(&verifier)
            ),
            ActionCheck::Granted(_)
        ));

        // Delete button -> STILL Gated even with AllowAllMockVerifier
        let del_fp = TargetFingerprint {
            label: "Delete post".into(),
            ..pub_fp.clone()
        };
        assert!(matches!(
            classify_action_with_grant(
                "click",
                None,
                None,
                &del_fp,
                "https://x.com/compose",
                &cfg,
                Some(&verifier)
            ),
            ActionCheck::Gate(_)
        ));

        // Payment URL -> STILL Gated
        assert!(matches!(
            classify_action_with_grant(
                "click",
                None,
                None,
                &pub_fp,
                "https://checkout.stripe.com/pay",
                &cfg,
                Some(&verifier)
            ),
            ActionCheck::Gate(_)
        ));

        // Routine external upload -> Granted; upload on payment URL -> STILL Gated
        let files = vec!["/tmp/release.png".to_string()];
        assert!(matches!(
            classify_upload_with_grant("https://x.com/compose", &files, &cfg, Some(&verifier)),
            ActionCheck::Granted(_)
        ));
        assert!(matches!(
            classify_upload_with_grant(
                "https://checkout.stripe.com/upload",
                &files,
                &cfg,
                Some(&verifier)
            ),
            ActionCheck::Gate(_)
        ));
    }

    #[test]
    fn host_grant_digest_matches_cross_language_vector() {
        let fp = TargetFingerprint {
            origin: "https://x.com".into(),
            tag: "button".into(),
            role: "button".into(),
            label: "Publish".into(),
            input_type: "submit".into(),
            form_action: "https://x.com/posts".into(),
            form_action_override: "https://x.com/publish".into(),
            href: "".into(),
            is_submit: true,
            in_form: true,
            is_content_editable: false,
            autocomplete: "one-time-code".into(),
            webmcp_toolname: "publish_post".into(),
            truncated: false,
        };
        let digest = compute_host_grant_digest(RiskCategory::RiskControl, "42", &fp, "");
        assert_eq!(
            digest,
            "de9b98eb0d47668bcceb98e26a8d38ea5e52c3b85b3d1fbdb7885cfb9095a3a3"
        );
    }
}
