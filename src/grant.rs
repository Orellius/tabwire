//! Hardware-backed scoped capability grants (`tabwire grant`).
//!
//! Security invariants:
//! - Grants are strictly CLI-issued (never exposed as an MCP tool).
//! - Signatures are ECDSA P-256 (SHA-256, ASN.1 DER) over canonical sorted-key UTF-8 JSON bytes.
//! - On macOS, private keys live inside the Secure Enclave (`kSecAttrTokenIDSecureEnclave`) gated
//!   by `kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence` (Touch ID / passcode).
//!   Signing never silently falls back to a software key.
//! - Exact `scheme://host[:port]` origin matching only (no wildcards, no subdomain match,
//!   no `http://` downgrade, no non-loopback `http://` grants).
//! - Strict grantable action subset only; the unbypassable Hard Floor denylist runs first and
//!   cannot be overridden by any valid signed grant.
//! - All files under `~/.config/tabwire/` are opened with `O_NOFOLLOW`, verified via `fstat`
//!   (regular file, current EUID, `nlink == 1`, mode `0600`), locked via a dedicated
//!   never-unlinked `grants.ledger.lock` (`flock(LOCK_EX)`), and updated atomically via
//!   temp-file (`O_EXCL | O_NOFOLLOW`, `0600`) + `fsync` + `rename` + dir `fsync`.
//! - `use_count` is burned under the exclusive lock BEFORE browser action dispatch (at-most-once).

use crate::guard::{
    is_payment_or_security_url, is_protected_browser_url, sha256_hex, RiskCategory,
    TargetFingerprint,
};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::Ipv6Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const GRANT_SCHEMA_VERSION: u32 = 1;
pub const MAX_GRANT_TTL_SECS: u64 = 24 * 60 * 60;
pub const MAX_GRANT_USES: u32 = 1_000;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const GRANTS_FILE: &str = "grants.json";
const LEDGER_FILE: &str = "grants.ledger.json";
const LOCK_FILE: &str = "grants.ledger.lock";
const PUBKEY_FILE: &str = "grant_key.pub";
const AUDIT_FILE: &str = "grants.audit.jsonl";

#[cfg(target_os = "macos")]
const SE_KEY_TAG: &[u8] = b"ai.orellius.tabwire.grant.p256.v1";
#[cfg(target_os = "macos")]
const SE_KEY_LABEL: &str = "Tabwire Capability Grant Key";

/// Strict grantable action subset (exact canonical tokens).
pub const GRANTABLE_ACTIONS: &[&str] = &[
    "publish", "post", "submit", "reply", "send", "upload", "release", "launch", "פרסם", "שלח",
];

const SHARED_RISK_POLICY_JSON: &str = include_str!("../shared/risk-policy.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedRiskPolicySubset {
    always_hitl_words: Vec<String>,
    action_only_hitl_words: Vec<String>,
    always_hitl_phrases: Vec<String>,
    hebrew_always_hitl_words: Vec<String>,
    hebrew_action_only_words: Vec<String>,
    hebrew_always_hitl_phrases: Vec<String>,
    payment_hosts: Vec<String>,
    sensitive_url_tokens: Vec<String>,
}

struct HardFloorLists {
    en_words: HashSet<String>,
    en_phrases: Vec<String>,
    he_words: HashSet<String>,
    he_phrases: Vec<String>,
    payment_hosts: Vec<String>,
    sensitive_url_tokens: HashSet<String>,
}

fn hard_floor_lists() -> &'static HardFloorLists {
    static LISTS: OnceLock<HardFloorLists> = OnceLock::new();
    LISTS.get_or_init(|| {
        let raw: SharedRiskPolicySubset = serde_json::from_str(SHARED_RISK_POLICY_JSON)
            .expect("shared/risk-policy.json must be valid JSON");

        // Words explicitly allowed in GRANTABLE_ACTIONS (never placed in Hard Floor word sets,
        // though combinations like "submit order", "send money", or "publish & delete" still fail!).
        let grantable_en: HashSet<&str> = [
            "publish", "post", "submit", "reply", "send", "upload", "release", "launch",
        ]
        .into_iter()
        .collect();
        let grantable_he: HashSet<&str> = ["פרסם", "לפרסם", "פרסום", "שלח", "לשלוח"]
            .into_iter()
            .collect();

        let mut en_words: HashSet<String> = raw
            .always_hitl_words
            .into_iter()
            .chain(raw.action_only_hitl_words)
            .map(|w| w.to_ascii_lowercase())
            .filter(|w| !grantable_en.contains(w.as_str()))
            .collect();

        for extra in [
            "delete",
            "destroy",
            "erase",
            "drop",
            "purge",
            "wipe",
            "pay",
            "buy",
            "purchase",
            "transfer",
            "approve",
            "authorize",
            "revoke",
            "password",
            "passwd",
            "2fa",
            "otp",
            "mfa",
            "totp",
            "cvv",
            "cvc",
            "cvn",
            "csc",
            "iban",
            "card",
            "cards",
            "creditcard",
            "cardnumber",
            "carddetails",
            "billing",
            "checkout",
            "invoice",
            "invoices",
            "refund",
            "payout",
            "payouts",
            "bank",
            "credential",
            "credentials",
            "secret",
            "secrets",
            "apikey",
            "apikeys",
            "token",
            "tokens",
            "oauth",
            "oauth2",
            "passkey",
            "keychain",
            "ssh",
            "security",
            "permission",
            "permissions",
            "sudo",
            "admin",
            "deleting",
            "removing",
            "paying",
            "buying",
            "charging",
            "transferring",
            "revoking",
            "approving",
            "authorizing",
            "reset",
            "disable",
            "invite",
            "export",
            "cancel",
            "confirm",
            "disconnect",
        ] {
            en_words.insert(extra.to_string());
        }

        let mut en_phrases: Vec<String> = raw
            .always_hitl_phrases
            .into_iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        for extra in [
            "api key",
            "api keys",
            "credit card",
            "debit card",
            "card number",
            "one time password",
            "verification code",
            "security code",
            "bank account",
            "secret key",
            "access token",
        ] {
            en_phrases.push(extra.to_string());
        }

        let mut he_words: HashSet<String> = raw
            .hebrew_always_hitl_words
            .into_iter()
            .chain(raw.hebrew_action_only_words)
            .filter(|w| !grantable_he.contains(w.as_str()))
            .collect();

        for extra in [
            "מחק",
            "למחוק",
            "מחיקה",
            "למחיקת",
            "מחיקת",
            "תמחק",
            "תשלום",
            "לתשלום",
            "תשלומים",
            "תשלם",
            "אשראי",
            "סיסמה",
            "סיסמא",
            "סיסמאות",
            "רכישה",
            "רכישת",
            "לרכוש",
            "העבר",
            "העברת",
            "בטל",
            "ביטול",
            "סגור",
            "אשר",
            "שנה",
            "אפס",
            "חיובי",
            "בנק",
            "אבטחה",
            "הרשאה",
            "הרשאות",
            "טוקן",
            "סודי",
        ] {
            he_words.insert(extra.to_string());
        }

        let mut he_phrases: Vec<String> = raw.hebrew_always_hitl_phrases;
        for extra in ["קוד אימות", "קוד חד פעמי", "הגדרות אבטחה", "מפתח סודי"]
        {
            he_phrases.push(extra.to_string());
        }

        let mut sensitive_url_tokens: HashSet<String> = raw
            .sensitive_url_tokens
            .into_iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        for extra in [
            "otp",
            "cvv",
            "cvc",
            "iban",
            "credit",
            "card",
            "cards",
            "credential",
            "credentials",
            "secret",
            "secrets",
            "apikey",
            "apikeys",
            "token",
            "tokens",
            "oauth",
            "oauth2",
            "login",
            "signin",
            "sso",
            "passkey",
            "refund",
            "payout",
            "payouts",
            "invoice",
            "invoices",
            "charge",
            "charges",
            "paynow",
            "cart",
            "buy",
            "admin",
            "bank",
            "permission",
            "permissions",
            "account",
            "settings",
            "sessions",
            "deactivate",
            "destroy",
            "remove",
            "revoke",
            "wallet",
            "wire",
            "transfer",
            "delete",
        ] {
            sensitive_url_tokens.insert(extra.to_string());
        }

        HardFloorLists {
            en_words,
            en_phrases,
            he_words,
            he_phrases,
            payment_hosts: raw
                .payment_hosts
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            sensitive_url_tokens,
        }
    })
}

/// Signed capability grant payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPayload {
    pub id: String,
    pub origins: Vec<String>,
    pub actions: Vec<String>,
    pub not_before: u64,
    pub expires_at: u64,
    pub max_uses: u32,
    pub issued_by_host: String,
}

/// Versioned grant record persisted in `~/.config/tabwire/grants.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    pub version: u32,
    pub payload: GrantPayload,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerFile {
    version: u32,
    entries: BTreeMap<String, LedgerEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerEntry {
    used: u32,
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revoked_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<u64>,
}

/// Authorization request evaluated against active grants and Hard Floor rules.
#[derive(Debug, Clone)]
pub struct GrantCheckRequest<'a> {
    pub category: RiskCategory,
    pub action: &'a str,
    pub url: &'a str,
    pub fp: Option<&'a TargetFingerprint>,
    pub files: &'a [String],
    pub now: u64,
}

/// Returned after a single grant use has been atomically burned and audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAuthorization {
    pub grant_id: String,
    pub category: RiskCategory,
    pub origin: String,
    pub actions: Vec<String>,
    pub remaining: u32,
}

/// Read-only non-sensitive summary surfaced by `tabwire_status` (zero IDs/signatures/origins).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrantSummary {
    pub active_count: usize,
    pub nearest_ttl_secs: Option<u64>,
}

/// Trait injected into `guard.rs` so Hard Lock classification remains testable without disk I/O.
pub trait GrantVerifier: Send + Sync {
    fn try_authorize_and_consume(&self, req: &GrantCheckRequest<'_>) -> Option<GrantAuthorization>;
    fn active_summary(&self, now: u64) -> GrantSummary;
}

/// View returned by `tabwire grant list` (omits signatures).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantListItem {
    pub id: String,
    pub status: &'static str,
    pub origins: Vec<String>,
    pub actions: Vec<String>,
    pub used: u32,
    pub max_uses: u32,
    pub expires_at: u64,
    pub remaining_ttl_secs: u64,
}

/// Current Unix epoch seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Default config directory (`~/.config/tabwire`), failing closed if `HOME` is unset or relative.
pub fn default_grants_dir() -> Result<PathBuf, String> {
    let home =
        std::env::var("HOME").map_err(|_| "HOME environment variable is not set".to_string())?;
    let p = PathBuf::from(&home);
    if !p.is_absolute() || home.trim().is_empty() {
        return Err("HOME environment variable must be an absolute path".into());
    }
    Ok(p.join(".config").join("tabwire"))
}

/// Parses a human TTL string (`30s`, `35m`, `2h`, `1d`) into seconds, capped at `MAX_GRANT_TTL_SECS`.
pub fn parse_ttl_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("TTL cannot be empty".into());
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400u64)
    } else {
        (s.as_str(), 1u64)
    };
    let val = num_str
        .parse::<u64>()
        .map_err(|_| format!("invalid TTL '{raw}' (expected e.g. 300s, 35m, 2h)"))?;
    let secs = val
        .checked_mul(mult)
        .ok_or_else(|| format!("TTL overflow: '{raw}'"))?;
    if secs == 0 {
        return Err("TTL must be greater than zero".into());
    }
    if secs > MAX_GRANT_TTL_SECS {
        return Err(format!(
            "TTL exceeds maximum of {MAX_GRANT_TTL_SECS}s (24h)"
        ));
    }
    Ok(secs)
}

/// Validates a grant ID (`grt_` followed by 8..=64 URL-safe identifier characters).
pub fn is_valid_grant_id(id: &str) -> bool {
    let Some(suffix) = id.strip_prefix("grt_") else {
        return false;
    };
    (8..=64).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Generates a random grant identifier (`grt_<22 URL-safe chars>`).
pub fn generate_grant_id() -> Result<String, String> {
    let mut entropy = [0u8; 16];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("failed opening CSPRNG: {e}"))?;
    f.read_exact(&mut entropy)
        .map_err(|e| format!("failed reading CSPRNG: {e}"))?;
    Ok(format!("grt_{}", B64_URL.encode(entropy)))
}

/// Normalizes a single action token and checks membership in `GRANTABLE_ACTIONS`.
pub fn normalize_grantable_action(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("grant action cannot be empty".into());
    }
    let lowered: String = trimmed
        .chars()
        .filter(|&c| !('\u{0591}'..='\u{05C7}').contains(&c))
        .collect::<String>()
        .to_ascii_lowercase();
    if GRANTABLE_ACTIONS.contains(&lowered.as_str()) {
        Ok(lowered)
    } else {
        Err(format!(
            "action '{trimmed}' is not grantable (allowed: {})",
            GRANTABLE_ACTIONS.join(", ")
        ))
    }
}

/// Extracts a strict canonical `scheme://host[:port]` origin from a URL.
/// Rejects control chars, whitespace, backslashes, userinfo (`@`), and wildcards (`*`).
pub fn canonical_origin(raw: &str, require_origin_only: bool) -> Result<String, String> {
    if raw.is_empty() {
        return Err("origin/URL is empty".into());
    }
    if raw
        .bytes()
        .any(|b| b <= 0x1f || b == 0x7f || b == b' ' || b == b'\t')
    {
        return Err("origin/URL contains control characters or whitespace".into());
    }
    let Some((scheme_raw, after_scheme)) = raw.split_once("://") else {
        return Err(format!("missing URL scheme in '{raw}'"));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported scheme '{scheme}' (only https/http)"));
    }
    let (authority, remainder) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if require_origin_only && !remainder.is_empty() && remainder != "/" {
        return Err(format!(
            "grant origin must not include path, query, or fragment: '{raw}'"
        ));
    }
    if authority.is_empty()
        || authority.contains('\\')
        || authority.contains('@')
        || authority.contains('*')
    {
        return Err(format!("invalid URL authority in '{raw}'"));
    }

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return Err(format!("unclosed IPv6 literal in '{raw}'"));
        };
        let parsed_ip =
            Ipv6Addr::from_str(ipv6).map_err(|_| format!("invalid IPv6 literal in '{raw}'"))?;
        if parsed_ip.to_ipv4_mapped().is_some() {
            return Err(format!("IPv4-mapped IPv6 origin is forbidden: '{raw}'"));
        }
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            Some(parse_strict_port(p, raw)?)
        } else {
            return Err(format!("invalid IPv6 port suffix in '{raw}'"));
        };
        (format!("[{parsed_ip}]"), port)
    } else {
        let (host_raw, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(parse_strict_port(p, raw)?)),
            None => (authority, None),
        };
        let mut h = host_raw.to_ascii_lowercase();
        if h.ends_with("..") {
            return Err(format!("invalid host in '{raw}'"));
        }
        if !require_origin_only {
            if let Some(stripped) = h.strip_suffix('.') {
                h = stripped.to_string();
            }
        }
        if h.is_empty()
            || h.starts_with('.')
            || h.ends_with('.')
            || h.contains("..")
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(format!("invalid host in '{raw}'"));
        }
        (h, port_opt)
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_suffix = match port_opt {
        Some(p) if p != default_port => format!(":{p}"),
        _ => String::new(),
    };
    Ok(format!("{scheme}://{host}{port_suffix}"))
}

fn parse_strict_port(raw: &str, full_url: &str) -> Result<u16, String> {
    if raw.is_empty()
        || raw.len() > 5
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid port '{raw}' in '{full_url}'"));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("port out of range '{raw}' in '{full_url}'"))?;
    if port == 0 {
        return Err(format!("port 0 is forbidden in '{full_url}'"));
    }
    Ok(port)
}

fn is_loopback_host(origin: &str) -> bool {
    let Some((_, rest)) = origin.split_once("://") else {
        return false;
    };
    let host = if let Some(inner) = rest.strip_prefix('[') {
        inner
            .split(']')
            .next()
            .map(|h| format!("[{h}]"))
            .unwrap_or_default()
    } else {
        rest.split(':').next().unwrap_or("").to_string()
    };
    matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

/// Validates and canonicalizes a grant origin entry.
/// Only `https://` is permitted externally; `http://` is permitted strictly on loopback.
pub fn validate_grant_origin(raw: &str) -> Result<String, String> {
    let canon = canonical_origin(raw.trim(), true)?;
    if canon.starts_with("http://") && !is_loopback_host(&canon) {
        return Err(format!(
            "insecure http:// origin is forbidden for grants (use https://): '{raw}'"
        ));
    }
    Ok(canon)
}

/// Validates all structural invariants of a `GrantPayload` before signing or accepting.
pub fn validate_payload(payload: &GrantPayload) -> Result<(), String> {
    if !is_valid_grant_id(&payload.id) {
        return Err(format!("invalid grant id '{}'", payload.id));
    }
    if payload.origins.is_empty() {
        return Err("grant must specify at least one origin".into());
    }
    let mut seen_origins = HashSet::new();
    for o in &payload.origins {
        let canon = validate_grant_origin(o)?;
        if canon != *o {
            return Err(format!(
                "grant origin '{o}' is not in canonical form '{canon}'"
            ));
        }
        if !seen_origins.insert(canon) {
            return Err(format!("duplicate grant origin '{o}'"));
        }
    }
    if !payload.origins.windows(2).all(|w| w[0] < w[1]) {
        return Err("grant origins must be strictly sorted and unique".into());
    }
    if payload.actions.is_empty() {
        return Err("grant must specify at least one action".into());
    }
    let mut seen_actions = HashSet::new();
    for a in &payload.actions {
        if !GRANTABLE_ACTIONS.contains(&a.as_str()) {
            return Err(format!(
                "action '{a}' is forbidden in grant (outside grantable subset)"
            ));
        }
        if !seen_actions.insert(a.as_str()) {
            return Err(format!("duplicate grant action '{a}'"));
        }
    }
    if !payload.actions.windows(2).all(|w| w[0] < w[1]) {
        return Err("grant actions must be strictly sorted and unique".into());
    }
    if payload.max_uses == 0 || payload.max_uses > MAX_GRANT_USES {
        return Err(format!(
            "max_uses must be in 1..={MAX_GRANT_USES}, got {}",
            payload.max_uses
        ));
    }
    if payload.expires_at <= payload.not_before {
        return Err("expires_at must be strictly greater than not_before".into());
    }
    if payload.expires_at - payload.not_before > MAX_GRANT_TTL_SECS {
        return Err(format!(
            "grant lifetime exceeds maximum {MAX_GRANT_TTL_SECS}s"
        ));
    }
    if payload.issued_by_host.len() != 64
        || !payload
            .issued_by_host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("issued_by_host must be a 64-char lowercase SHA-256 hex digest".into());
    }
    Ok(())
}

/// Deterministic domain-separated UTF-8 JSON bytes with sorted keys and schema version.
pub fn canonical_signing_bytes(payload: &GrantPayload) -> Vec<u8> {
    let mut map: BTreeMap<&'static str, Value> = BTreeMap::new();
    map.insert("actions", json!(payload.actions));
    map.insert("expires_at", json!(payload.expires_at));
    map.insert("id", json!(payload.id));
    map.insert("issued_by_host", json!(payload.issued_by_host));
    map.insert("max_uses", json!(payload.max_uses));
    map.insert("not_before", json!(payload.not_before));
    map.insert("origins", json!(payload.origins));
    map.insert("version", json!(GRANT_SCHEMA_VERSION));
    let mut out = Vec::from(&b"tabwire-grant-v1\0"[..]);
    let json_bytes =
        serde_json::to_vec(&map).expect("canonical grant map always serializes to JSON");
    out.extend_from_slice(&json_bytes);
    out
}

/// Computes `issued_by_host` fingerprint from raw 65-byte uncompressed SEC1 public key bytes.
pub fn host_key_fingerprint(pubkey_sec1: &[u8]) -> String {
    sha256_hex(pubkey_sec1)
}

/// Verifies a `GrantRecord`'s version, schema, host-key binding, and ECDSA P-256 DER signature.
pub fn verify_grant_record(record: &GrantRecord, pubkey_sec1: &[u8]) -> Result<(), String> {
    if record.version != GRANT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported grant schema version {}",
            record.version
        ));
    }
    validate_payload(&record.payload)?;
    if pubkey_sec1.len() != 65 || pubkey_sec1[0] != 0x04 {
        return Err("invalid P-256 uncompressed SEC1 public key".into());
    }
    let expected_host_fp = host_key_fingerprint(pubkey_sec1);
    if !constant_time_eq(
        record.payload.issued_by_host.as_bytes(),
        expected_host_fp.as_bytes(),
    ) {
        return Err("grant issued_by_host does not match local pinned public key".into());
    }
    let sig_bytes = B64
        .decode(&record.signature_b64)
        .map_err(|e| format!("invalid signature_b64: {e}"))?;
    let sig =
        Signature::from_der(&sig_bytes).map_err(|e| format!("invalid ECDSA DER signature: {e}"))?;
    if sig.normalize_s() != sig {
        return Err("non-canonical high-S ECDSA signature rejected".into());
    }
    let vk = VerifyingKey::from_sec1_bytes(pubkey_sec1)
        .map_err(|e| format!("invalid P-256 verifying key: {e}"))?;
    let msg = canonical_signing_bytes(&record.payload);
    vk.verify(&msg, &sig)
        .map_err(|_| "grant signature verification failed".to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn percent_decode_bounded(input: &str) -> Option<String> {
    let mut cur = input.to_string();
    // Decode up to 5 passes; if valid %XX escapes remain afterward, fail closed (None -> Hard Floor).
    for _ in 0..5 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        if !changed {
            return Some(cur);
        }
        cur = String::from_utf8_lossy(&out).into_owned();
    }
    let bytes = cur.as_bytes();
    let still_encoded = bytes
        .windows(3)
        .any(|w| w[0] == b'%' && hex_nibble(w[1]).is_some() && hex_nibble(w[2]).is_some());
    if still_encoded {
        None
    } else {
        Some(cur)
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strips Hebrew niqqud, invisible format/bidi/combining chars, and folds fullwidth/confusables.
pub(crate) fn strip_invisible_and_niqqud(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let invisible = matches!(
            c,
            '\u{0300}'..='\u{036F}'
                | '\u{0591}'..='\u{05C7}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{00AD}'
        );
        if invisible {
            continue;
        }
        let folded = match c {
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            'а' | 'А' | 'α' | 'Α' => 'a',
            'е' | 'Е' | 'ε' | 'Ε' => 'e',
            'о' | 'О' | 'ο' | 'Ο' => 'o',
            'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
            'с' | 'С' | 'ϲ' => 'c',
            'х' | 'Х' | 'χ' | 'Χ' => 'x',
            'у' | 'У' => 'y',
            'і' | 'І' | 'ι' | 'Ι' => 'i',
            'к' | 'К' | 'κ' | 'Κ' => 'k',
            'т' | 'Т' | 'τ' | 'Τ' => 't',
            'м' | 'М' | 'μ' | 'Μ' => 'm',
            _ => c,
        };
        out.push(folded);
    }
    out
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
    strip_invisible_and_niqqud(text)
        .split(|c: char| !('\u{05D0}'..='\u{05EA}').contains(&c))
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Raw lowercase ASCII alphanumeric tokens (preserves tokens such as `2fa` and `oauth2`).
pub(crate) fn tokenize_ascii(text: &str) -> Vec<String> {
    strip_invisible_and_niqqud(text)
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Split tokens strictly across `lower -> UPPER` camelCase boundaries while preserving
/// tokens like `EnableOAuth2` -> `["enable", "oauth2"]` and `userLogin` -> `["user", "login"]`.
pub(crate) fn tokenize_ascii_case_only(text: &str) -> Vec<String> {
    let norm = strip_invisible_and_niqqud(text);
    let chars: Vec<char> = norm.chars().collect();
    let mut spaced = String::with_capacity(norm.len() + 8);
    for i in 0..chars.len() {
        let c = chars[i];
        if i > 0 {
            let p = chars[i - 1];
            if p.is_ascii_lowercase() && c.is_ascii_uppercase() {
                spaced.push(' ');
            }
        }
        spaced.push(c.to_ascii_lowercase());
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Split tokens across camelCase, acronym (`DELETEAccount`), and digit/alpha (`2FADelete`) boundaries.
pub(crate) fn tokenize_ascii_subtokens(text: &str) -> Vec<String> {
    let norm = strip_invisible_and_niqqud(text);
    let chars: Vec<char> = norm.chars().collect();
    let mut spaced = String::with_capacity(norm.len() + 8);
    for i in 0..chars.len() {
        let c = chars[i];
        if i > 0 {
            let p = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if (p.is_ascii_lowercase() && c.is_ascii_uppercase())
                || (p.is_ascii_uppercase() && c.is_ascii_uppercase() && next_lower)
                || (p.is_ascii_alphabetic() && c.is_ascii_digit())
                || (p.is_ascii_digit() && c.is_ascii_alphabetic())
            {
                spaced.push(' ');
            }
        }
        spaced.push(c.to_ascii_lowercase());
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Acronym-preserving split (`2FAPublish` -> `["2fa", "publish"]`, keeping digits attached to acronyms).
pub(crate) fn tokenize_ascii_keep_digits(text: &str) -> Vec<String> {
    let norm = strip_invisible_and_niqqud(text);
    let chars: Vec<char> = norm.chars().collect();
    let mut spaced = String::with_capacity(norm.len() + 8);
    for i in 0..chars.len() {
        let c = chars[i];
        if i > 0 {
            let p = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if (p.is_ascii_lowercase() && (c.is_ascii_uppercase() || c.is_ascii_digit()))
                || ((p.is_ascii_uppercase() || p.is_ascii_digit())
                    && c.is_ascii_uppercase()
                    && next_lower)
            {
                spaced.push(' ');
            }
        }
        spaced.push(c.to_ascii_lowercase());
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn strip_hebrew_prefixes(token: &str) -> Vec<&str> {
    let mut out = vec![token];
    let mut cur = token;
    for _ in 0..2 {
        let mut chars = cur.chars();
        let Some(first) = chars.next() else {
            break;
        };
        if matches!(first, 'ו' | 'ה' | 'ב' | 'ל' | 'מ' | 'כ' | 'ש') {
            let rest = chars.as_str();
            if rest.chars().count() >= 2 {
                out.push(rest);
                cur = rest;
                continue;
            }
        }
        break;
    }
    out
}

/// High-signal compound security token check catching forms like `OAuth2Callback`,
/// `OAuth2Connect`, `ENABLE2FA`, `ENABLEOAUTH2`, `ResetTOTP`, and `DisableMFA`.
pub(crate) fn contains_high_signal_compound(text: &str) -> bool {
    let norm = strip_invisible_and_niqqud(text).to_ascii_lowercase();
    for tok in norm.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        if tok.contains("oauth2") || tok.contains("totp") {
            return true;
        }
        if tok.contains("2fa") {
            let is_embedded_num = tok
                .match_indices("2fa")
                .all(|(idx, _)| idx > 0 && tok.as_bytes()[idx - 1].is_ascii_digit());
            if !is_embedded_num {
                return true;
            }
        }
        if tok.contains("mfa")
            && (tok == "mfa"
                || tok.starts_with("mfa")
                || tok.ends_with("mfa")
                || [
                    "enable", "disable", "reset", "setup", "verify", "manage", "publish", "send",
                    "submit",
                ]
                .iter()
                .any(|p| tok.starts_with(p)))
        {
            return true;
        }
    }
    false
}

/// Returns true if `url` hits any Hard Floor URL rule (`protected`, `paymentHosts`, or
/// `sensitiveUrlTokens`, including bounded percent-decoding and decoded text checks).
pub fn is_hard_floor_url(url: &str) -> bool {
    if is_protected_browser_url(url) || is_payment_or_security_url(url) {
        return true;
    }
    let Some(decoded_raw) = percent_decode_bounded(url) else {
        return true;
    };
    let decoded_cased = strip_invisible_and_niqqud(&decoded_raw);
    let decoded = decoded_cased.to_ascii_lowercase();
    if is_protected_browser_url(&decoded) || is_payment_or_security_url(&decoded) {
        return true;
    }
    let hf = hard_floor_lists();
    if let Ok(canon) = canonical_origin(&decoded, false) {
        if let Some((_, rest)) = canon.split_once("://") {
            let host = rest.split(':').next().unwrap_or("");
            if hf
                .payment_hosts
                .iter()
                .any(|h| host == h || host.ends_with(&format!(".{h}")))
            {
                return true;
            }
        }
    }
    let after_scheme = decoded_cased
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&decoded_cased);
    for tokens in [
        tokenize_ascii(after_scheme),
        tokenize_ascii_case_only(after_scheme),
        tokenize_ascii_keep_digits(after_scheme),
        tokenize_ascii_subtokens(after_scheme),
    ] {
        if tokens
            .iter()
            .any(|tok| hf.sensitive_url_tokens.contains(tok))
        {
            return true;
        }
        if tokens.windows(2).any(|w| {
            (w[0] == "api" && (w[1] == "key" || w[1] == "keys"))
                || (w[0] == "sign" && w[1] == "in")
                || (w[0] == "log" && w[1] == "in")
                || (w[0] == "access" && w[1] == "token")
        }) {
            return true;
        }
    }
    is_hard_floor_text(after_scheme) || contains_high_signal_compound(after_scheme)
}

/// Returns true if control text matches any unbypassable Hard Floor word or phrase.
pub fn is_hard_floor_text(text: &str) -> bool {
    if contains_high_signal_compound(text) {
        return true;
    }
    let hf = hard_floor_lists();
    let heb_tokens = tokenize_hebrew(text);
    if !heb_tokens.is_empty() {
        let hit = heb_tokens.iter().any(|t| {
            strip_hebrew_prefixes(t)
                .into_iter()
                .any(|s| hf.he_words.contains(s))
        });
        if hit {
            return true;
        }
        for phrase in &hf.he_phrases {
            let p_parts: Vec<&str> = phrase.split(' ').collect();
            if p_parts.is_empty() || heb_tokens.len() < p_parts.len() {
                continue;
            }
            for win in heb_tokens.windows(p_parts.len()) {
                let matched = win
                    .iter()
                    .zip(p_parts.iter())
                    .all(|(tok, want)| strip_hebrew_prefixes(tok).into_iter().any(|s| s == *want));
                if matched {
                    return true;
                }
            }
        }
    }

    for tokens in [
        tokenize_ascii(text),
        tokenize_ascii_case_only(text),
        tokenize_ascii_keep_digits(text),
        tokenize_ascii_subtokens(text),
    ] {
        if tokens.is_empty() {
            continue;
        }
        if tokens.iter().any(|t| hf.en_words.contains(t)) {
            return true;
        }
        let en_joined = tokens.join(" ");
        if hf
            .en_phrases
            .iter()
            .any(|p| has_whole_phrase(&en_joined, p))
        {
            return true;
        }
    }
    false
}

/// Extracts all canonical grantable actions present in control text.
fn extract_grantable_actions(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for t in tokenize_ascii(text) {
        if matches!(
            t.as_str(),
            "publish" | "post" | "submit" | "reply" | "send" | "upload" | "release" | "launch"
        ) {
            found.insert(t);
        }
    }
    for t in tokenize_hebrew(text) {
        match t.as_str() {
            "פרסם" | "לפרסם" | "פרסום" => {
                found.insert("פרסם".to_string());
            }
            "שלח" | "לשלוח" => {
                found.insert("שלח".to_string());
            }
            _ => {}
        }
    }
    found
}

/// Shared credential/secret file path denylist used by both `policy.rs` and `grant.rs`.
pub(crate) fn is_sensitive_upload_path(path_str: &str) -> bool {
    let lower = path_str.to_ascii_lowercase();
    let base = Path::new(path_str)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    base == ".env"
        || base == ".envrc"
        || base.ends_with(".env")
        || (base.starts_with(".env.") && !base.ends_with(".example") && !base.ends_with(".sample"))
        || base == ".npmrc"
        || base == ".pypirc"
        || base == ".netrc"
        || base == ".git-credentials"
        || base == "authorized_keys"
        || base == "credentials.json"
        || base == "token.json"
        || base == "secrets.json"
        || base == "service-account.json"
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".kdbx")
        || base.ends_with(".jks")
        || base.ends_with(".keystore")
        || base.ends_with(".tfstate")
        || base.contains(".keychain")
        || base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.starts_with("id_dsa")
        || lower.contains("/.config/tabwire/")
        || lower.contains("/.tabwire/")
        || lower.contains("/.ssh/")
        || lower.contains("/.gnupg/")
        || lower.contains("/.aws/credentials")
        || lower.contains("/.aws/config")
        || lower.contains("/.kube/config")
        || lower.contains("/.docker/config.json")
        || lower.contains("/library/keychains/")
}

/// Checks if an HTML `autocomplete` attribute identifies a credential, card, or OTP field.
pub(crate) fn is_sensitive_autocomplete(ac: &str) -> bool {
    let lower = strip_invisible_and_niqqud(ac).to_ascii_lowercase();
    lower.split_whitespace().any(|tok| {
        matches!(
            tok,
            "current-password"
                | "new-password"
                | "one-time-code"
                | "cc-name"
                | "cc-given-name"
                | "cc-additional-name"
                | "cc-family-name"
                | "cc-number"
                | "cc-exp"
                | "cc-exp-month"
                | "cc-exp-year"
                | "cc-csc"
                | "cc-type"
        )
    })
}

fn validate_action_url_same_origin(
    raw: &str,
    page_origin: &str,
    require_same_origin: bool,
) -> bool {
    let cleaned = strip_invisible_and_niqqud(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_protected_browser_url(&lower) || lower.contains('\\') || lower.starts_with("//") {
        return false;
    }
    if is_hard_floor_url(trimmed) {
        return false;
    }
    if let Some((scheme_part, rest)) = lower.split_once(':') {
        if !scheme_part.is_empty()
            && !scheme_part.contains('/')
            && !scheme_part.contains('?')
            && !scheme_part.contains('#')
        {
            if !rest.starts_with("//") {
                return false;
            }
            let Ok(target_origin) = canonical_origin(trimmed, false) else {
                return false;
            };
            if require_same_origin && target_origin != page_origin {
                return false;
            }
        }
    }
    true
}

fn is_allowed_grant_label(label: &str) -> bool {
    label.chars().all(|c| {
        c.is_ascii_graphic()
            || matches!(
                c,
                ' ' | '\t' | '\n' | '\r' | '\u{05D0}'
                    ..='\u{05EA}' | '\u{05BE}' | '\u{05F3}' | '\u{05F4}'
            )
    })
}

/// Evaluates whether a request is strictly outside the Hard Floor and returns the required
/// `(canonical_origin, required_actions)`. Returns `None` if Hard Floor blocks or action is unmappable.
pub fn evaluate_request_scope(req: &GrantCheckRequest<'_>) -> Option<(String, Vec<String>)> {
    // Category Hard Floor: blind_store, eval, and webmcp can NEVER use a grant.
    if matches!(
        req.category,
        RiskCategory::BlindStore | RiskCategory::Eval | RiskCategory::WebMcp
    ) {
        return None;
    }

    let origin = canonical_origin(req.url, false).ok()?;
    if is_hard_floor_url(req.url) {
        return None;
    }

    match req.category {
        RiskCategory::Upload => {
            if req.files.is_empty() || req.files.iter().any(|f| is_sensitive_upload_path(f)) {
                return None;
            }
            if let Some(fp) = req.fp {
                if fp.truncated
                    || fp.tag.eq_ignore_ascii_case("iframe")
                    || fp.input_type.eq_ignore_ascii_case("password")
                    || fp.input_type.eq_ignore_ascii_case("hidden")
                    || is_sensitive_autocomplete(&fp.autocomplete)
                    || !fp.webmcp_toolname.is_empty()
                    || !is_allowed_grant_label(&fp.label)
                {
                    return None;
                }
                if fp.origin.is_empty()
                    || canonical_origin(&fp.origin, false).ok().as_deref() != Some(origin.as_str())
                    || is_hard_floor_url(&fp.origin)
                {
                    return None;
                }
                if !fp.form_action.is_empty()
                    && !validate_action_url_same_origin(&fp.form_action, &origin, true)
                {
                    return None;
                }
                if !fp.form_action_override.is_empty()
                    && !validate_action_url_same_origin(&fp.form_action_override, &origin, true)
                {
                    return None;
                }
                if is_hard_floor_text(&fp.label) {
                    return None;
                }
            }
            Some((origin, vec!["upload".to_string()]))
        }
        RiskCategory::RiskControl | RiskCategory::ExternalSubmit => {
            // Require explicit click/dblclick (refuse implicit `key` Enter form submissions).
            if !matches!(req.action, "click" | "dblclick") {
                return None;
            }
            let fp = req.fp?;
            if fp.truncated
                || fp.tag.eq_ignore_ascii_case("iframe")
                || fp.input_type.eq_ignore_ascii_case("password")
                || fp.input_type.eq_ignore_ascii_case("hidden")
                || is_sensitive_autocomplete(&fp.autocomplete)
                || !fp.webmcp_toolname.is_empty()
            {
                return None;
            }
            if fp.origin.is_empty() {
                return None;
            }
            // Allowlist characters in grant-authorized labels (printable ASCII, Hebrew letters,
            // standard whitespace/Hebrew punctuation) to eliminate math-bold/homoglyph bypasses forever.
            if !is_allowed_grant_label(&fp.label) {
                return None;
            }
            let fp_origin = canonical_origin(&fp.origin, false).ok()?;
            if fp_origin != origin || is_hard_floor_url(&fp.origin) {
                return None;
            }
            let submits_form = fp.is_submit || fp.in_form;
            let is_button_link = fp.role.eq_ignore_ascii_case("button");
            if !fp.href.is_empty()
                && !validate_action_url_same_origin(
                    &fp.href,
                    &origin,
                    is_button_link || fp.is_submit,
                )
            {
                return None;
            }
            if submits_form {
                if !validate_action_url_same_origin(&fp.form_action, &origin, true) {
                    return None;
                }
                if !validate_action_url_same_origin(&fp.form_action_override, &origin, true) {
                    return None;
                }
            }

            let combined = if submits_form {
                format!(
                    "{} {} {}",
                    fp.label, fp.form_action, fp.form_action_override
                )
            } else {
                fp.label.clone()
            };
            if is_hard_floor_text(&combined) || is_hard_floor_text(&fp.label) {
                return None;
            }

            let mut required = extract_grantable_actions(&combined);
            if req.category == RiskCategory::ExternalSubmit {
                required.insert("submit".to_string());
            }
            if required.is_empty() {
                return None;
            }
            Some((origin, required.into_iter().collect()))
        }
        RiskCategory::BlindStore | RiskCategory::Eval | RiskCategory::WebMcp => None,
    }
}

/// Checks if a single verified `GrantPayload` covers `(origin, required_actions)` at timestamp `now`.
pub fn payload_matches_request(
    payload: &GrantPayload,
    origin: &str,
    required_actions: &[String],
    now: u64,
) -> bool {
    if now < payload.not_before || now >= payload.expires_at {
        return false;
    }
    if !payload.origins.iter().any(|o| o == origin) {
        return false;
    }
    if required_actions.is_empty() {
        return false;
    }
    required_actions
        .iter()
        .all(|req_act| payload.actions.iter().any(|a| a == req_act))
}

/// Filesystem-backed grant store and atomic burn ledger under `~/.config/tabwire/`.
#[derive(Debug, Clone)]
pub struct GrantStore {
    dir: PathBuf,
}

impl GrantStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn load_default() -> Result<Self, String> {
        Ok(Self::new(default_grants_dir()?))
    }

    fn ensure_secure_dir_fd(&self) -> Result<File, String> {
        match std::fs::symlink_metadata(&self.dir) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(parent) = self.dir.parent() {
                    if let Err(pe) = std::fs::symlink_metadata(parent) {
                        if pe.kind() == ErrorKind::NotFound {
                            std::fs::create_dir_all(parent).map_err(|err| {
                                format!("failed creating {}: {err}", parent.display())
                            })?;
                        } else {
                            return Err(format!("stat failed on {}: {pe}", parent.display()));
                        }
                    }
                    verify_parent_dir_no_symlink(parent)?;
                }
                let cp = c_path(&self.dir)?;
                // SAFETY: `cp` is a valid NUL-terminated path; mode 0o700 restricts access from creation.
                if unsafe { libc::mkdir(cp.as_ptr(), 0o700) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != ErrorKind::AlreadyExists {
                        return Err(format!("failed creating {}: {err}", self.dir.display()));
                    }
                }
            }
            Err(e) => {
                return Err(format!("stat failed on {}: {e}", self.dir.display()));
            }
        }
        open_verified_dir(&self.dir)
    }

    fn open_existing_dir_fd(&self) -> Result<Option<File>, String> {
        match std::fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("stat failed on {}: {e}", self.dir.display())),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked grant dir '{}'",
                        self.dir.display()
                    ));
                }
                if let Some(parent) = self.dir.parent() {
                    verify_parent_dir_no_symlink(parent)?;
                }
                Ok(Some(open_verified_dir(&self.dir)?))
            }
        }
    }

    fn read_pubkey_at(&self, dir_fd: &File) -> Result<Vec<u8>, String> {
        let bytes = read_secure_file_at(dir_fd, PUBKEY_FILE, 1024)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "grant_key.pub is not valid UTF-8".to_string())?
            .trim();
        let raw = B64
            .decode(text)
            .map_err(|e| format!("invalid base64 in grant_key.pub: {e}"))?;
        if raw.len() != 65 || raw[0] != 0x04 {
            return Err("grant_key.pub must be a 65-byte uncompressed SEC1 P-256 key".into());
        }
        Ok(raw)
    }

    fn write_pubkey_if_missing_at(&self, dir_fd: &File, pubkey_sec1: &[u8]) -> Result<(), String> {
        match stat_name_at(dir_fd, PUBKEY_FILE) {
            Ok(_) => {
                let existing = self.read_pubkey_at(dir_fd)?;
                if existing != pubkey_sec1 {
                    return Err(
                        "grant_key.pub does not match Secure Enclave public key (refusing overwrite)"
                            .into(),
                    );
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let encoded = format!("{}\n", B64.encode(pubkey_sec1));
                atomic_write_secure_at(dir_fd, PUBKEY_FILE, encoded.as_bytes())
            }
            Err(e) => Err(format!("stat failed on {PUBKEY_FILE}: {e}")),
        }
    }

    fn read_grants_at(&self, dir_fd: &File) -> Result<Vec<GrantRecord>, String> {
        match read_secure_file_at_opt(dir_fd, GRANTS_FILE, MAX_FILE_BYTES)? {
            None => Ok(Vec::new()),
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("malformed {GRANTS_FILE}: {e}"))
            }
        }
    }

    fn read_ledger_at(&self, dir_fd: &File, allow_missing: bool) -> Result<LedgerFile, String> {
        match read_secure_file_at_opt(dir_fd, LEDGER_FILE, MAX_FILE_BYTES)? {
            None if allow_missing => Ok(LedgerFile {
                version: GRANT_SCHEMA_VERSION,
                entries: BTreeMap::new(),
            }),
            None => Err(format!(
                "missing {LEDGER_FILE} while {GRANTS_FILE} exists (failing closed against replay/un-revocation)"
            )),
            Some(bytes) => {
                let ledger: LedgerFile = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("malformed {LEDGER_FILE}: {e}"))?;
                if ledger.version != GRANT_SCHEMA_VERSION {
                    return Err(format!("unsupported ledger version {}", ledger.version));
                }
                Ok(ledger)
            }
        }
    }

    fn write_ledger_at(&self, dir_fd: &File, ledger: &LedgerFile) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(ledger)
            .map_err(|e| format!("failed serializing ledger: {e}"))?;
        atomic_write_secure_at(dir_fd, LEDGER_FILE, &bytes)
    }

    fn append_audit_at(&self, dir_fd: &File, record: &Value) -> Result<(), String> {
        let line = format!("{record}\n");
        append_secure_file_at(dir_fd, AUDIT_FILE, line.as_bytes())
    }

    /// Inserts an already-signed grant record atomically under exclusive `flock` (used by CLI & tests).
    pub fn store_signed_grant(
        &self,
        record: GrantRecord,
        pubkey_sec1: &[u8],
    ) -> Result<(), String> {
        verify_grant_record(&record, pubkey_sec1)?;
        let dir_fd = self.ensure_secure_dir_fd()?;
        let _lock = acquire_exclusive_lock_at(&dir_fd, LOCK_FILE)?;
        self.write_pubkey_if_missing_at(&dir_fd, pubkey_sec1)?;
        let mut grants = self.read_grants_at(&dir_fd)?;
        if grants.iter().any(|g| g.payload.id == record.payload.id) {
            return Err(format!("grant id '{}' already exists", record.payload.id));
        }
        let mut ledger = self.read_ledger_at(&dir_fd, grants.is_empty())?;
        let gid = record.payload.id.clone();
        let origins = record.payload.origins.clone();
        let actions = record.payload.actions.clone();
        let max_uses = record.payload.max_uses;
        let expires_at = record.payload.expires_at;
        // Initialize ledger entry before publishing the grant into grants.json (fail-closed replay guard).
        ledger
            .entries
            .entry(gid.clone())
            .or_insert_with(|| LedgerEntry {
                used: 0,
                revoked: false,
                revoked_at: None,
                last_used_at: None,
            });
        self.write_ledger_at(&dir_fd, &ledger)?;
        grants.push(record);
        let bytes = serde_json::to_vec_pretty(&grants)
            .map_err(|e| format!("failed serializing {GRANTS_FILE}: {e}"))?;
        atomic_write_secure_at(&dir_fd, GRANTS_FILE, &bytes)?;
        self.append_audit_at(
            &dir_fd,
            &json!({
                "ts": now_unix_secs(),
                "event": "created",
                "grant_id": gid,
                "origins": origins,
                "actions": actions,
                "max_uses": max_uses,
                "expires_at": expires_at,
            }),
        )?;
        Ok(())
    }

    /// Creates and signs a grant using macOS Secure Enclave + Touch ID, then stores it atomically.
    pub fn create_grant_hardware(
        &self,
        origins: Vec<String>,
        actions: Vec<String>,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<GrantRecord, String> {
        if ttl_secs == 0 || ttl_secs > MAX_GRANT_TTL_SECS {
            return Err(format!("TTL must be in 1..={MAX_GRANT_TTL_SECS}s"));
        }
        if max_uses == 0 || max_uses > MAX_GRANT_USES {
            return Err(format!("max_uses must be in 1..={MAX_GRANT_USES}"));
        }
        let mut norm_origins = BTreeSet::new();
        for o in origins {
            norm_origins.insert(validate_grant_origin(&o)?);
        }
        if norm_origins.is_empty() {
            return Err("at least one --origin is required".into());
        }
        let mut norm_actions = BTreeSet::new();
        for a in actions {
            norm_actions.insert(normalize_grantable_action(&a)?);
        }
        if norm_actions.is_empty() {
            return Err("at least one --actions entry is required".into());
        }

        let now = now_unix_secs();
        let id = generate_grant_id()?;
        let (pubkey_sec1, sig_der) = hardware_create_and_sign(
            &id,
            norm_origins.into_iter().collect(),
            norm_actions.into_iter().collect(),
            now,
            ttl_secs,
            max_uses,
        )?;
        let record = sig_der;
        self.store_signed_grant(record.clone(), &pubkey_sec1)?;
        Ok(record)
    }

    /// Lists all grants with live ledger state and status classification.
    pub fn list_grants(&self, now: u64) -> Result<Vec<GrantListItem>, String> {
        let Some(dir_fd) = self.open_existing_dir_fd()? else {
            return Ok(Vec::new());
        };
        if matches!(
            stat_name_at(&dir_fd, GRANTS_FILE),
            Err(e) if e.kind() == ErrorKind::NotFound
        ) {
            return Ok(Vec::new());
        }
        let _lock = acquire_exclusive_lock_at(&dir_fd, LOCK_FILE)?;
        let pubkey = self.read_pubkey_at(&dir_fd).ok();
        let grants = self.read_grants_at(&dir_fd)?;
        let ledger = self.read_ledger_at(&dir_fd, grants.is_empty())?;
        let mut out = Vec::with_capacity(grants.len());
        for g in grants {
            let entry = ledger.entries.get(&g.payload.id);
            let used = entry.map(|e| e.used).unwrap_or(0);
            let revoked = entry.map(|e| e.revoked).unwrap_or(false);
            let has_entry = entry.is_some();
            let sig_ok = pubkey
                .as_deref()
                .map(|pk| verify_grant_record(&g, pk).is_ok())
                .unwrap_or(false);
            let status = if !sig_ok || !has_entry {
                "invalid"
            } else if revoked {
                "revoked"
            } else if used >= g.payload.max_uses {
                "exhausted"
            } else if now < g.payload.not_before {
                "pending"
            } else if now >= g.payload.expires_at {
                "expired"
            } else {
                "active"
            };
            let rem_ttl = g.payload.expires_at.saturating_sub(now);
            out.push(GrantListItem {
                id: g.payload.id,
                status,
                origins: g.payload.origins,
                actions: g.payload.actions,
                used,
                max_uses: g.payload.max_uses,
                expires_at: g.payload.expires_at,
                remaining_ttl_secs: rem_ttl,
            });
        }
        Ok(out)
    }

    /// Immediately revokes a grant by ID under exclusive `flock`.
    pub fn revoke_grant(&self, grant_id: &str, now: u64) -> Result<(), String> {
        if !is_valid_grant_id(grant_id) {
            return Err(format!("invalid grant id '{grant_id}'"));
        }
        let Some(dir_fd) = self.open_existing_dir_fd()? else {
            return Err(format!("grant '{grant_id}' not found"));
        };
        let _lock = acquire_exclusive_lock_at(&dir_fd, LOCK_FILE)?;
        let grants = self.read_grants_at(&dir_fd)?;
        if !grants.iter().any(|g| g.payload.id == grant_id) {
            return Err(format!("grant '{grant_id}' not found"));
        }
        let mut ledger = self.read_ledger_at(&dir_fd, false)?;
        let entry = ledger.entries.entry(grant_id.to_string()).or_default();
        entry.revoked = true;
        entry.revoked_at = Some(now);
        self.write_ledger_at(&dir_fd, &ledger)?;
        self.append_audit_at(
            &dir_fd,
            &json!({
                "ts": now,
                "event": "revoked",
                "grant_id": grant_id,
            }),
        )?;
        Ok(())
    }

    /// Verifies a stored grant without burning a use.
    pub fn verify_stored(
        &self,
        grant_id: &str,
        origin_check: Option<&str>,
        action_check: Option<&str>,
        now: u64,
    ) -> Result<GrantListItem, String> {
        if !is_valid_grant_id(grant_id) {
            return Err(format!("invalid grant id '{grant_id}'"));
        }
        let Some(dir_fd) = self.open_existing_dir_fd()? else {
            return Err(format!("grant '{grant_id}' not found"));
        };
        let _lock = acquire_exclusive_lock_at(&dir_fd, LOCK_FILE)?;
        let pubkey = self.read_pubkey_at(&dir_fd)?;
        let grants = self.read_grants_at(&dir_fd)?;
        let ledger = self.read_ledger_at(&dir_fd, false)?;
        let Some(record) = grants.into_iter().find(|g| g.payload.id == grant_id) else {
            return Err(format!("grant '{grant_id}' not found"));
        };
        verify_grant_record(&record, &pubkey)?;
        let Some(entry) = ledger.entries.get(&record.payload.id) else {
            return Err("grant missing from ledger (failing closed)".into());
        };
        let used = entry.used;
        let revoked = entry.revoked;
        if revoked {
            return Err("grant is revoked".into());
        }
        if used >= record.payload.max_uses {
            return Err("grant is exhausted".into());
        }
        if now < record.payload.not_before {
            return Err("grant is not yet valid (not_before)".into());
        }
        if now >= record.payload.expires_at {
            return Err("grant is expired".into());
        }
        if let Some(raw_origin) = origin_check {
            let canon = canonical_origin(raw_origin, false)?;
            if is_hard_floor_url(raw_origin) {
                return Err("origin is blocked by Hard Floor".into());
            }
            if !record.payload.origins.iter().any(|o| o == &canon) {
                return Err(format!("origin '{canon}' is not covered by grant"));
            }
        }
        if let Some(raw_action) = action_check {
            let act = normalize_grantable_action(raw_action)?;
            if !record.payload.actions.iter().any(|a| a == &act) {
                return Err(format!("action '{act}' is not covered by grant"));
            }
        }
        let remaining_ttl_secs = record.payload.expires_at.saturating_sub(now);
        Ok(GrantListItem {
            id: record.payload.id,
            status: "active",
            origins: record.payload.origins,
            actions: record.payload.actions,
            used,
            max_uses: record.payload.max_uses,
            expires_at: record.payload.expires_at,
            remaining_ttl_secs,
        })
    }
}

impl GrantVerifier for GrantStore {
    fn try_authorize_and_consume(&self, req: &GrantCheckRequest<'_>) -> Option<GrantAuthorization> {
        let (origin, required_actions) = evaluate_request_scope(req)?;

        let dir_fd = self.open_existing_dir_fd().ok()??;
        if stat_name_at(&dir_fd, GRANTS_FILE).is_err()
            || stat_name_at(&dir_fd, PUBKEY_FILE).is_err()
            || stat_name_at(&dir_fd, LEDGER_FILE).is_err()
        {
            return None;
        }

        let _lock = acquire_exclusive_lock_at(&dir_fd, LOCK_FILE).ok()?;
        let pubkey = self.read_pubkey_at(&dir_fd).ok()?;
        let grants = self.read_grants_at(&dir_fd).ok()?;
        let mut ledger = self.read_ledger_at(&dir_fd, false).ok()?;

        for record in &grants {
            if verify_grant_record(record, &pubkey).is_err() {
                continue;
            }
            if !payload_matches_request(&record.payload, &origin, &required_actions, req.now) {
                continue;
            }
            let Some(entry) = ledger.entries.get_mut(&record.payload.id) else {
                continue;
            };
            if entry.revoked || entry.used >= record.payload.max_uses {
                continue;
            }
            // Pre-validate audit file BEFORE burning `used` so a broken audit file never wastes uses.
            let mut audit_file = open_secure_append_at(&dir_fd, AUDIT_FILE).ok()?;
            let next_used = entry.used.checked_add(1)?;
            let remaining = record.payload.max_uses.checked_sub(next_used)?;
            entry.used = next_used;
            entry.last_used_at = Some(req.now);
            // Burn MUST persist atomically on disk BEFORE returning authorization (at-most-once).
            if self.write_ledger_at(&dir_fd, &ledger).is_err() {
                return None;
            }
            let action_label = required_actions.join(",");
            let line = format!(
                "{}\n",
                json!({
                    "ts": req.now,
                    "grant_id": record.payload.id,
                    "origin": origin,
                    "action": action_label,
                    "remaining": remaining,
                })
            );
            if audit_file
                .write_all(line.as_bytes())
                .and_then(|()| audit_file.sync_all())
                .is_err()
            {
                return None;
            }
            return Some(GrantAuthorization {
                grant_id: record.payload.id.clone(),
                category: req.category,
                origin,
                actions: required_actions,
                remaining,
            });
        }
        None
    }

    fn active_summary(&self, now: u64) -> GrantSummary {
        let Ok(items) = self.list_grants(now) else {
            return GrantSummary::default();
        };
        let mut active_count = 0usize;
        let mut nearest_ttl: Option<u64> = None;
        for item in items {
            if item.status == "active" {
                active_count += 1;
                nearest_ttl = Some(match nearest_ttl {
                    Some(cur) => cur.min(item.remaining_ttl_secs),
                    None => item.remaining_ttl_secs,
                });
            }
        }
        GrantSummary {
            active_count,
            nearest_ttl_secs: nearest_ttl,
        }
    }
}

fn c_path(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains NUL byte: {}", path.display()))
}

fn verify_parent_dir_no_symlink(parent: &Path) -> Result<(), String> {
    let cp = c_path(parent)?;
    // SAFETY: `cp` is a valid NUL-terminated path pointer.
    let fd = unsafe {
        libc::open(
            cp.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "refusing parent dir '{}' (missing, symlink, or not a directory): {}",
            parent.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is uniquely owned here.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `st` is valid writable memory.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat failed on parent dir '{}': {}",
            parent.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid && st.st_uid != 0 {
        return Err(format!(
            "parent dir '{}' is not owned by current user or root",
            parent.display()
        ));
    }
    if (st.st_mode & 0o022) != 0 && (st.st_mode & libc::S_ISVTX) == 0 {
        return Err(format!(
            "parent dir '{}' must not be group- or world-writable (mode {:o})",
            parent.display(),
            st.st_mode & 0o777
        ));
    }
    Ok(())
}

fn open_verified_dir(dir: &Path) -> Result<File, String> {
    let cp = c_path(dir)?;
    // SAFETY: `cp` is a valid NUL-terminated path pointer for the duration of the syscall.
    let fd = unsafe {
        libc::open(
            cp.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "refusing grant dir '{}' (missing, symlink, or not a directory): {}",
            dir.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` was just returned by `libc::open` and is uniquely owned here.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_fd()` is open and `st` is a valid writable `stat` buffer.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat failed on '{}': {}",
            dir.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("grant dir '{}' is not a directory", dir.display()));
    }
    if st.st_uid != euid {
        return Err(format!(
            "grant dir '{}' is not owned by current user",
            dir.display()
        ));
    }
    if (st.st_mode & 0o022) != 0 {
        return Err(format!(
            "grant dir '{}' must not be group- or world-writable (mode {:o})",
            dir.display(),
            st.st_mode & 0o777
        ));
    }
    Ok(file)
}

fn c_name(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| format!("filename contains NUL byte: {name}"))
}

fn stat_name_at(dir_fd: &File, name: &str) -> std::io::Result<libc::stat> {
    let cn = CString::new(name)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "NUL byte in filename"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `cn` is NUL-terminated, `st` is writable, and AT_SYMLINK_NOFOLLOW avoids following symlinks.
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            cn.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

fn verify_regular_stat(st: &libc::stat, label: &str, require_0600: bool) -> Result<(), String> {
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("refusing non-regular file '{label}'"));
    }
    if st.st_uid != euid {
        return Err(format!("refusing file '{label}' owned by another uid"));
    }
    if st.st_nlink != 1 {
        return Err(format!(
            "refusing hard-linked file '{label}' (nlink={})",
            st.st_nlink
        ));
    }
    if require_0600 && (st.st_mode & 0o077) != 0 {
        return Err(format!(
            "insecure permissions on '{label}' (mode {:o}, expected 0600)",
            st.st_mode & 0o777
        ));
    }
    Ok(())
}

fn verify_regular_fd(file: &File, label: &str, require_0600: bool) -> Result<libc::stat, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_fd()` is open and `st` is a valid writable `stat` buffer.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat failed on '{label}': {}",
            std::io::Error::last_os_error()
        ));
    }
    verify_regular_stat(&st, label, require_0600)?;
    Ok(st)
}

fn read_secure_file_at(dir_fd: &File, name: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let cn = c_name(name)?;
    // SAFETY: `dir_fd` is open and `cn` is a valid NUL-terminated single-component filename.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cn.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed opening '{name}' safely (O_NOFOLLOW): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` was returned by `openat` and is owned solely by `file`.
    let file = unsafe { File::from_raw_fd(fd) };
    verify_regular_fd(&file, name, true)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading '{name}': {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{name}' exceeds max size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

fn read_secure_file_at_opt(
    dir_fd: &File,
    name: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    match stat_name_at(dir_fd, name) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat failed on '{name}': {e}")),
        Ok(st) => {
            verify_regular_stat(&st, name, true)?;
            read_secure_file_at(dir_fd, name, max_bytes).map(Some)
        }
    }
}

fn open_secure_append_at(dir_fd: &File, name: &str) -> Result<File, String> {
    let cn = c_name(name)?;
    // SAFETY: `dir_fd` is open and `cn` is NUL-terminated; O_NONBLOCK prevents FIFO deadlock.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cn.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_APPEND
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed opening audit file '{name}' (O_NOFOLLOW): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is uniquely owned by `file`.
    let file = unsafe { File::from_raw_fd(fd) };
    verify_regular_fd(&file, name, true)?;
    Ok(file)
}

fn append_secure_file_at(dir_fd: &File, name: &str, bytes: &[u8]) -> Result<(), String> {
    let mut file = open_secure_append_at(dir_fd, name)?;
    file.write_all(bytes)
        .map_err(|e| format!("failed appending '{name}': {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed syncing '{name}': {e}"))?;
    Ok(())
}

fn atomic_write_secure_at(dir_fd: &File, filename: &str, bytes: &[u8]) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    match stat_name_at(dir_fd, filename) {
        Ok(st) => verify_regular_stat(&st, filename, true)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat failed on '{filename}': {e}")),
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.{}.{nanos}.{seq}.tmp", std::process::id());
    let cn_tmp = c_name(&tmp_name)?;
    let cn_target = c_name(filename)?;

    // SAFETY: `dir_fd` is open; `cn_tmp` is NUL-terminated; O_EXCL|O_NOFOLLOW creates a fresh private temp file.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            cn_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed creating temp file '{tmp_name}': {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` is uniquely owned by `file`.
    let mut file = unsafe { File::from_raw_fd(fd) };
    // Ensure exact 0600 on our brand-new O_EXCL file regardless of process umask.
    // SAFETY: `file.as_raw_fd()` is open and uniquely created above.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cn_tmp.as_ptr(), 0) };
        return Err(format!("fchmod failed on '{tmp_name}': {err}"));
    }
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cn_tmp.as_ptr(), 0) };
        return Err(format!("failed writing temp file '{tmp_name}': {e}"));
    }
    drop(file);
    // SAFETY: `dir_fd` is open and both filenames are NUL-terminated single components.
    if unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            cn_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            cn_target.as_ptr(),
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cn_tmp.as_ptr(), 0) };
        return Err(format!("atomic rename to '{filename}' failed: {err}"));
    }
    dir_fd
        .sync_all()
        .map_err(|e| format!("failed syncing grant dir: {e}"))
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` holds an open valid fd for the duration of `Drop`.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn acquire_exclusive_lock_at(dir_fd: &File, lock_name: &str) -> Result<FileLockGuard, String> {
    let cn = c_name(lock_name)?;
    for _ in 0..8 {
        // Try creating atomically first so `fchmod(0o600)` only ever runs on a file we just created.
        // SAFETY: `dir_fd` is open and `cn` is NUL-terminated.
        let mut created = true;
        let mut fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                cn.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != ErrorKind::AlreadyExists {
                return Err(format!("failed creating lockfile '{lock_name}': {err}"));
            }
            created = false;
            // SAFETY: Existing lockfile must be opened without O_CREAT and verified before locking.
            fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    cn.as_ptr(),
                    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "failed opening lockfile '{lock_name}': {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        // SAFETY: `fd` is uniquely owned by `file`.
        let file = unsafe { File::from_raw_fd(fd) };
        if created {
            // SAFETY: `file` was newly created via O_CREAT|O_EXCL above.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(format!(
                    "fchmod failed on new lockfile '{lock_name}': {}",
                    std::io::Error::last_os_error()
                ));
            }
            dir_fd
                .sync_all()
                .map_err(|e| format!("failed syncing dir after lock creation: {e}"))?;
        }
        // Verify regular file, UID, nlink == 1, and strict 0600 on existing lockfiles.
        let fd_stat = verify_regular_fd(&file, lock_name, true)?;
        // SAFETY: `file.as_raw_fd()` is open and valid.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "flock(LOCK_EX) failed on '{lock_name}': {}",
                std::io::Error::last_os_error()
            ));
        }
        let guard = FileLockGuard { file };
        // Re-stat path under `dir_fd` to ensure lockfile was not unlinked/swapped while waiting.
        if let Ok(path_stat) = stat_name_at(dir_fd, lock_name) {
            if path_stat.st_dev == fd_stat.st_dev && path_stat.st_ino == fd_stat.st_ino {
                return Ok(guard);
            }
        }
        drop(guard);
    }
    Err(format!(
        "lockfile '{lock_name}' changed repeatedly while acquiring lock"
    ))
}

#[cfg(target_os = "macos")]
fn hardware_create_and_sign(
    id: &str,
    origins: Vec<String>,
    actions: Vec<String>,
    now: u64,
    ttl_secs: u64,
    max_uses: u32,
) -> Result<(Vec<u8>, GrantRecord), String> {
    let (pubkey_sec1, key) = macos_se::load_or_create_key_and_pubkey()?;
    let payload = GrantPayload {
        id: id.to_string(),
        origins,
        actions,
        not_before: now,
        expires_at: now
            .checked_add(ttl_secs)
            .ok_or_else(|| "expires_at overflow".to_string())?,
        max_uses,
        issued_by_host: host_key_fingerprint(&pubkey_sec1),
    };
    validate_payload(&payload)?;
    let signing_bytes = canonical_signing_bytes(&payload);
    let raw_der = macos_se::sign_with_key(&key, &signing_bytes)?;
    let sig = Signature::from_der(&raw_der)
        .map_err(|e| format!("Secure Enclave returned invalid DER signature: {e}"))?;
    let low_s = sig.normalize_s();
    let record = GrantRecord {
        version: GRANT_SCHEMA_VERSION,
        payload,
        signature_b64: B64.encode(low_s.to_der().as_bytes()),
    };
    Ok((pubkey_sec1, record))
}

#[cfg(not(target_os = "macos"))]
fn hardware_create_and_sign(
    _id: &str,
    _origins: Vec<String>,
    _actions: Vec<String>,
    _now: u64,
    _ttl_secs: u64,
    _max_uses: u32,
) -> Result<(Vec<u8>, GrantRecord), String> {
    Err(
        "GRANT_SIGNER_UNAVAILABLE: hardware-backed Secure Enclave signing requires macOS"
            .to_string(),
    )
}

#[cfg(target_os = "macos")]
mod macos_se {
    use super::{SE_KEY_LABEL, SE_KEY_TAG};
    use core_foundation_sys::base::{kCFAllocatorDefault, CFGetTypeID, CFRelease, CFTypeRef};
    use core_foundation_sys::data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataRef};
    use core_foundation_sys::dictionary::{
        kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreate,
        CFDictionaryRef,
    };
    use core_foundation_sys::error::{CFErrorCopyDescription, CFErrorGetCode, CFErrorRef};
    use core_foundation_sys::number::{kCFBooleanTrue, kCFNumberSInt32Type, CFNumberCreate};
    use core_foundation_sys::string::{
        kCFStringEncodingUTF8, CFStringCreateWithBytes, CFStringGetCString, CFStringGetCStringPtr,
        CFStringGetLength, CFStringGetMaximumSizeForEncoding, CFStringRef,
    };
    use security_framework_sys::access_control::{
        kSecAccessControlPrivateKeyUsage, kSecAccessControlUserPresence,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, SecAccessControlCreateWithFlags,
    };
    use security_framework_sys::base::{errSecItemNotFound, errSecSuccess, SecKeyRef};
    use security_framework_sys::item::{
        kSecAttrAccessControl, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
        kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrLabel,
        kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecMatchLimit,
        kSecPrivateKeyAttrs, kSecReturnRef, kSecUseDataProtectionKeychain,
    };
    use security_framework_sys::key::{
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256, SecKeyCopyExternalRepresentation,
        SecKeyCopyPublicKey, SecKeyCreateRandomKey, SecKeyCreateSignature, SecKeyGetTypeID,
    };
    use security_framework_sys::keychain_item::SecItemCopyMatching;
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecAttrApplicationTag: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
        static kSecUseOperationPrompt: CFStringRef;
    }

    pub(super) struct CfOwned(CFTypeRef);

    impl CfOwned {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `CfOwned` owns a +1 retained CoreFoundation object reference.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfOwned, String> {
        // SAFETY: `s.as_ptr()` and `s.len()` describe valid UTF-8 bytes copied immediately.
        let p = unsafe {
            CFStringCreateWithBytes(
                kCFAllocatorDefault,
                s.as_ptr(),
                s.len() as isize,
                kCFStringEncodingUTF8,
                0,
            )
        };
        CfOwned::new(p as CFTypeRef).ok_or_else(|| "CFStringCreateWithBytes failed".to_string())
    }

    fn cf_data(bytes: &[u8]) -> Result<CfOwned, String> {
        // SAFETY: `bytes` is valid for `bytes.len()` and copied immediately by CFDataCreate.
        let p = unsafe { CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as isize) };
        CfOwned::new(p as CFTypeRef).ok_or_else(|| "CFDataCreate failed".to_string())
    }

    fn cf_i32(val: i32) -> Result<CfOwned, String> {
        // SAFETY: `val` points to a valid `i32` matching `kCFNumberSInt32Type`.
        let p = unsafe {
            CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&val as *const i32).cast::<c_void>(),
            )
        };
        CfOwned::new(p as CFTypeRef).ok_or_else(|| "CFNumberCreate failed".to_string())
    }

    fn cf_dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Result<CfOwned, String> {
        let keys: Vec<*const c_void> = pairs.iter().map(|(k, _)| *k).collect();
        let vals: Vec<*const c_void> = pairs.iter().map(|(_, v)| *v).collect();
        // SAFETY: Both slices have equal length and valid CFTypeRef pointers retained by the dict.
        let d = unsafe {
            CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                vals.as_ptr(),
                pairs.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        CfOwned::new(d as CFTypeRef).ok_or_else(|| "CFDictionaryCreate failed".to_string())
    }

    fn cf_string_to_rust(s: CFStringRef) -> String {
        if s.is_null() {
            return String::new();
        }
        // SAFETY: `s` is a valid non-null CFStringRef.
        let direct = unsafe { CFStringGetCStringPtr(s, kCFStringEncodingUTF8) };
        if !direct.is_null() {
            // SAFETY: `direct` is NUL-terminated UTF-8 owned by `s`.
            return unsafe { std::ffi::CStr::from_ptr(direct) }
                .to_string_lossy()
                .into_owned();
        }
        // SAFETY: Querying length and max encoded size on valid CFStringRef.
        let len = unsafe { CFStringGetLength(s) };
        let max_bytes = unsafe { CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) };
        let Some(cap) = max_bytes.checked_add(1).filter(|&v| v > 0) else {
            return String::new();
        };
        let mut buf = vec![0u8; cap as usize];
        // SAFETY: `buf` has capacity `cap` matching argument.
        let ok = unsafe {
            CFStringGetCString(
                s,
                buf.as_mut_ptr().cast::<std::ffi::c_char>(),
                cap,
                kCFStringEncodingUTF8,
            )
        };
        if ok == 0 {
            return String::new();
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    fn format_cf_error(err: CFErrorRef, context: &str) -> String {
        if err.is_null() {
            return format!("{context}: unknown Security.framework error");
        }
        let _guard = CfOwned::new(err as CFTypeRef);
        // SAFETY: `err` is non-null CFErrorRef owned by `_guard`.
        let code = unsafe { CFErrorGetCode(err) };
        let desc_ref = CfOwned::new(unsafe { CFErrorCopyDescription(err) } as CFTypeRef);
        let desc = desc_ref
            .as_ref()
            .map(|d| cf_string_to_rust(d.as_ptr() as CFStringRef))
            .unwrap_or_default();
        if code == -34018 {
            return format!(
                "{context}: OSStatus -34018 (errSecMissingEntitlement). macOS Secure Enclave requires a binary signed with a Team ID and keychain-access-groups entitlement (ad-hoc signed builds cannot access Secure Enclave; refusing insecure software key fallback)."
            );
        }
        format!("{context}: OSStatus {code} ({desc})")
    }

    fn cf_data_to_vec(data: CFDataRef) -> Vec<u8> {
        // SAFETY: `data` is a valid non-null CFDataRef.
        let len = unsafe { CFDataGetLength(data) };
        if len <= 0 {
            return Vec::new();
        }
        let ptr = unsafe { CFDataGetBytePtr(data) };
        if ptr.is_null() {
            return Vec::new();
        }
        // SAFETY: `ptr` is non-null and valid for `len` bytes while `data` is alive.
        unsafe { std::slice::from_raw_parts(ptr, len as usize).to_vec() }
    }

    fn find_existing_key(prompt: Option<&str>) -> Result<Option<CfOwned>, String> {
        let tag = cf_data(SE_KEY_TAG)?;
        let prompt_cf = prompt.map(cf_string).transpose()?;
        // SAFETY: All extern statics are valid Security/CoreFoundation CFStringRefs.
        let mut pairs: Vec<(CFTypeRef, CFTypeRef)> = unsafe {
            vec![
                (kSecClass as CFTypeRef, kSecClassKey as CFTypeRef),
                (
                    kSecAttrKeyType as CFTypeRef,
                    kSecAttrKeyTypeECSECPrimeRandom as CFTypeRef,
                ),
                (
                    kSecAttrKeyClass as CFTypeRef,
                    kSecAttrKeyClassPrivate as CFTypeRef,
                ),
                (
                    kSecAttrTokenID as CFTypeRef,
                    kSecAttrTokenIDSecureEnclave as CFTypeRef,
                ),
                (kSecAttrApplicationTag as CFTypeRef, tag.as_ptr()),
                (
                    kSecUseDataProtectionKeychain as CFTypeRef,
                    kCFBooleanTrue as CFTypeRef,
                ),
                (kSecMatchLimit as CFTypeRef, kSecMatchLimitOne as CFTypeRef),
                (kSecReturnRef as CFTypeRef, kCFBooleanTrue as CFTypeRef),
            ]
        };
        if let Some(ref p) = prompt_cf {
            // SAFETY: `kSecUseOperationPrompt` is a valid Security.framework CFStringRef.
            pairs.push((unsafe { kSecUseOperationPrompt as CFTypeRef }, p.as_ptr()));
        }
        let query = cf_dict(&pairs)?;
        let mut result: CFTypeRef = ptr::null();
        // SAFETY: `query` is a valid CFDictionaryRef and `result` receives a +1 retained object on success.
        let status = unsafe { SecItemCopyMatching(query.as_ptr() as CFDictionaryRef, &mut result) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        if status == -34018 {
            return Err(
                "GRANT_SIGNER_UNAVAILABLE: OSStatus -34018 (errSecMissingEntitlement). macOS Secure Enclave requires a binary signed with a Team ID and keychain-access-groups entitlement (refusing insecure software key fallback)."
                    .to_string(),
            );
        }
        if status != errSecSuccess || result.is_null() {
            return Err(format!("SecItemCopyMatching failed with OSStatus {status}"));
        }
        // SAFETY: Verify returned CF object is actually a SecKey before treating as SecKeyRef.
        let tid = unsafe { CFGetTypeID(result) };
        let key_tid = unsafe { SecKeyGetTypeID() };
        let owned = CfOwned::new(result).ok_or_else(|| "null SecKeyRef".to_string())?;
        if tid != key_tid {
            return Err("unexpected keychain item type for grant key".into());
        }
        Ok(Some(owned))
    }

    fn load_or_create_key(prompt: Option<&str>) -> Result<CfOwned, String> {
        if let Some(existing) = find_existing_key(prompt)? {
            return Ok(existing);
        }
        let tag = cf_data(SE_KEY_TAG)?;
        let label = cf_string(SE_KEY_LABEL)?;
        let bits = cf_i32(256)?;
        let mut err: CFErrorRef = ptr::null_mut();
        // SAFETY: `protection` and flags are valid Security.framework constants; `err` is initialized null.
        let acl_raw = unsafe {
            SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly as CFTypeRef,
                kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence,
                &mut err,
            )
        };
        let Some(acl) = CfOwned::new(acl_raw as CFTypeRef) else {
            return Err(format_cf_error(err, "SecAccessControlCreateWithFlags"));
        };
        // SAFETY: Security.framework static keys/values are valid CFTypeRefs.
        let priv_attrs = cf_dict(&unsafe {
            [
                (
                    kSecAttrIsPermanent as CFTypeRef,
                    kCFBooleanTrue as CFTypeRef,
                ),
                (kSecAttrApplicationTag as CFTypeRef, tag.as_ptr()),
                (kSecAttrAccessControl as CFTypeRef, acl.as_ptr()),
                (kSecAttrLabel as CFTypeRef, label.as_ptr()),
            ]
        })?;
        // SAFETY: Security.framework static keys/values are valid CFTypeRefs.
        let params = cf_dict(&unsafe {
            [
                (
                    kSecAttrKeyType as CFTypeRef,
                    kSecAttrKeyTypeECSECPrimeRandom as CFTypeRef,
                ),
                (kSecAttrKeySizeInBits as CFTypeRef, bits.as_ptr()),
                (
                    kSecAttrTokenID as CFTypeRef,
                    kSecAttrTokenIDSecureEnclave as CFTypeRef,
                ),
                (
                    kSecUseDataProtectionKeychain as CFTypeRef,
                    kCFBooleanTrue as CFTypeRef,
                ),
                (kSecPrivateKeyAttrs as CFTypeRef, priv_attrs.as_ptr()),
            ]
        })?;
        let mut key_err: CFErrorRef = ptr::null_mut();
        // SAFETY: `params` is a valid CFDictionaryRef matching Apple's Secure Enclave P-256 spec.
        let key_raw =
            unsafe { SecKeyCreateRandomKey(params.as_ptr() as CFDictionaryRef, &mut key_err) };
        CfOwned::new(key_raw as CFTypeRef)
            .ok_or_else(|| format_cf_error(key_err, "SecKeyCreateRandomKey (Secure Enclave)"))
    }

    pub fn load_or_create_key_and_pubkey() -> Result<(Vec<u8>, CfOwned), String> {
        let priv_key =
            load_or_create_key(Some("Authorize creating a scoped Tabwire capability grant"))?;
        // SAFETY: `priv_key` is a valid SecKeyRef.
        let pub_raw = unsafe { SecKeyCopyPublicKey(priv_key.as_ptr() as SecKeyRef) };
        let pub_key = CfOwned::new(pub_raw as CFTypeRef)
            .ok_or_else(|| "SecKeyCopyPublicKey returned null".to_string())?;
        let mut err: CFErrorRef = ptr::null_mut();
        // SAFETY: Exporting the PUBLIC key (never the Secure Enclave private key) in X9.63/SEC1 format.
        let data_raw =
            unsafe { SecKeyCopyExternalRepresentation(pub_key.as_ptr() as SecKeyRef, &mut err) };
        let Some(data) = CfOwned::new(data_raw as CFTypeRef) else {
            return Err(format_cf_error(err, "SecKeyCopyExternalRepresentation"));
        };
        let bytes = cf_data_to_vec(data.as_ptr() as CFDataRef);
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(format!(
                "unexpected Secure Enclave public key length: {} bytes",
                bytes.len()
            ));
        }
        Ok((bytes, priv_key))
    }

    pub fn sign_with_key(priv_key: &CfOwned, message: &[u8]) -> Result<Vec<u8>, String> {
        let msg_cf = cf_data(message)?;
        let mut err: CFErrorRef = ptr::null_mut();
        // SAFETY: `priv_key` is a valid Secure Enclave SecKeyRef; `msg_cf` is valid CFDataRef.
        let sig_raw = unsafe {
            SecKeyCreateSignature(
                priv_key.as_ptr() as SecKeyRef,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                msg_cf.as_ptr() as CFDataRef,
                &mut err,
            )
        };
        let Some(sig) = CfOwned::new(sig_raw as CFTypeRef) else {
            return Err(format_cf_error(err, "SecKeyCreateSignature (Touch ID)"));
        };
        Ok(cf_data_to_vec(sig.as_ptr() as CFDataRef))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate as _;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn make_keypair() -> (SigningKey, Vec<u8>) {
        let sk = SigningKey::generate();
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        (sk, pk)
    }

    fn sign_grant(
        sk: &SigningKey,
        pk: &[u8],
        id: &str,
        origins: Vec<&str>,
        actions: Vec<&str>,
        window: (u64, u64),
        max_uses: u32,
    ) -> GrantRecord {
        let (not_before, expires_at) = window;
        let mut origins: Vec<String> = origins.into_iter().map(String::from).collect();
        origins.sort();
        let mut actions: Vec<String> = actions.into_iter().map(String::from).collect();
        actions.sort();
        let payload = GrantPayload {
            id: id.to_string(),
            origins,
            actions,
            not_before,
            expires_at,
            max_uses,
            issued_by_host: host_key_fingerprint(pk),
        };
        let bytes = canonical_signing_bytes(&payload);
        let sig: Signature = sk.sign(&bytes);
        let low_s = sig.normalize_s();
        GrantRecord {
            version: GRANT_SCHEMA_VERSION,
            payload,
            signature_b64: B64.encode(low_s.to_der().as_bytes()),
        }
    }

    fn temp_store_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "tabwire_grant_test_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn btn_fp(origin: &str, label: &str) -> TargetFingerprint {
        TargetFingerprint {
            origin: origin.into(),
            tag: "button".into(),
            role: "button".into(),
            label: label.into(),
            is_submit: true,
            in_form: true,
            ..Default::default()
        }
    }

    #[test]
    fn canonical_signing_bytes_sort_keys_deterministically() {
        let (_, pk) = make_keypair();
        let p = GrantPayload {
            id: "grt_test12345678".into(),
            origins: vec!["https://x.com".into()],
            actions: vec!["post".into(), "publish".into()],
            not_before: 100,
            expires_at: 200,
            max_uses: 2,
            issued_by_host: host_key_fingerprint(&pk),
        };
        let s = String::from_utf8(canonical_signing_bytes(&p)).unwrap();
        assert!(s.starts_with("tabwire-grant-v1\0{\"actions\":[\"post\",\"publish\"],\"expires_at\":200,\"id\":\"grt_test12345678\",\"issued_by_host\":\""));
        assert!(s.ends_with(
            "\",\"max_uses\":2,\"not_before\":100,\"origins\":[\"https://x.com\"],\"version\":1}"
        ));
        assert!(!s.ends_with('\n'));
    }

    #[test]
    fn strict_origin_matching_blocks_wildcards_subdomains_downgrades_and_spoofs() {
        assert_eq!(
            validate_grant_origin("https://x.com").unwrap(),
            "https://x.com"
        );
        assert_eq!(
            validate_grant_origin("https://x.com:443").unwrap(),
            "https://x.com"
        );
        assert_eq!(
            validate_grant_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(validate_grant_origin("https://*.x.com").is_err());
        assert!(validate_grant_origin("http://x.com").is_err());
        assert!(validate_grant_origin("https://x.com/path").is_err());
        assert!(validate_grant_origin("https://user@x.com").is_err());
        assert!(validate_grant_origin("https://x.com\\@evil.com").is_err());

        let (sk, pk) = make_keypair();
        let g = sign_grant(
            &sk,
            &pk,
            "grt_origin12345",
            vec!["https://x.com"],
            vec!["publish"],
            (1000, 2000),
            2,
        );
        assert!(verify_grant_record(&g, &pk).is_ok());

        let req_ok = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose/post",
            fp: Some(&btn_fp("https://x.com", "Publish")),
            files: &[],
            now: 1500,
        };
        let (orig, acts) = evaluate_request_scope(&req_ok).unwrap();
        assert!(payload_matches_request(&g.payload, &orig, &acts, 1500));

        // Exact origin rejects HTTP downgrade, subdomain, and non-default port
        assert!(!payload_matches_request(
            &g.payload,
            "http://x.com",
            &acts,
            1500
        ));
        assert!(!payload_matches_request(
            &g.payload,
            "https://api.x.com",
            &acts,
            1500
        ));
        assert!(!payload_matches_request(
            &g.payload,
            "https://x.com:8443",
            &acts,
            1500
        ));
        // Time window checks: future (`not_before`) and expired (`>= expires_at`)
        assert!(!payload_matches_request(&g.payload, &orig, &acts, 999));
        assert!(!payload_matches_request(&g.payload, &orig, &acts, 2000));
    }

    #[test]
    fn signature_tamper_wrong_key_and_non_grantable_actions_fail_closed() {
        let (sk, pk) = make_keypair();
        let (_, other_pk) = make_keypair();
        let g = sign_grant(
            &sk,
            &pk,
            "grt_tamper12345",
            vec!["https://x.com"],
            vec!["publish"],
            (100, 500),
            2,
        );
        assert!(verify_grant_record(&g, &pk).is_ok());
        assert!(verify_grant_record(&g, &other_pk).is_err());

        let mut tampered = g.clone();
        tampered.payload.max_uses = 99;
        assert!(verify_grant_record(&tampered, &pk).is_err());

        let mut tampered_origin = g.clone();
        tampered_origin
            .payload
            .origins
            .push("https://github.com".into());
        assert!(verify_grant_record(&tampered_origin, &pk).is_err());

        let bad_action = sign_grant(
            &sk,
            &pk,
            "grt_badact12345",
            vec!["https://x.com"],
            vec!["delete"],
            (100, 500),
            1,
        );
        assert!(verify_grant_record(&bad_action, &pk).is_err());
    }

    #[test]
    fn hard_floor_blocks_every_protected_host_token_control_and_keyword() {
        // Payment hosts & sensitive URL tokens (including double percent-encoding)
        for bad_url in [
            "https://checkout.stripe.com/c/pay/123",
            "https://billing.stripe.com/p/login",
            "https://paypal.com/checkout",
            "https://meshulam.co.il/pay",
            "https://example.com/checkout",
            "https://example.com/%2563%68eckout",
            "https://example.com/settings/billing",
            "https://example.com/settings/apikey",
            "https://example.com/account/2fa",
            "https://example.com/reset/password",
            "chrome-extension://abcdef/approve.html",
            "https://x.com/i/flow/login",
        ] {
            let fp = btn_fp("https://example.com", "Publish");
            let req = GrantCheckRequest {
                category: RiskCategory::RiskControl,
                action: "click",
                url: bad_url,
                fp: Some(&fp),
                files: &[],
                now: 1500,
            };
            assert!(
                evaluate_request_scope(&req).is_none(),
                "Hard Floor must block URL {bad_url}"
            );
        }

        // Credential, OTP, card, and cross-origin iframe controls
        for fp in [
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "iframe".into(),
                label: "Publish".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "input".into(),
                input_type: "password".into(),
                label: "Publish".into(),
                ..Default::default()
            },
            btn_fp("https://x.com", "Publish OTP code"),
            btn_fp("https://x.com", "Submit credit card"),
            btn_fp("https://x.com", "Publish and delete account"),
            btn_fp("https://x.com", "d\u{200B}elete post"),
            btn_fp("https://x.com", "Submit order"),
            btn_fp("https://x.com", "Send money"),
            btn_fp("https://x.com", "Approve transfer"),
            btn_fp("https://x.com", "Authorize revoke"),
            btn_fp("https://x.com", "Pay and Publish"),
            btn_fp("https://x.com", "Buy now"),
            btn_fp("https://x.com", "פרסם ומחק"),
            btn_fp("https://x.com", "שלח תשלום"),
            btn_fp("https://x.com", "כרטיס אשראי"),
            btn_fp("https://x.com", "איפוס סיסמה"),
            btn_fp("https://x.com", "רכישה"),
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                form_action: "https://checkout.stripe.com/pay".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                form_action: "https://evil.example/steal".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://evil.example".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                ..Default::default()
            },
        ] {
            let req = GrantCheckRequest {
                category: RiskCategory::RiskControl,
                action: "click",
                url: "https://x.com/compose",
                fp: Some(&fp),
                files: &[],
                now: 1500,
            };
            assert!(
                evaluate_request_scope(&req).is_none(),
                "Hard Floor must block fp={fp:?}"
            );
        }

        // BlindStore, Eval, WebMcp, and type/fill are never grantable
        let ok_fp = btn_fp("https://x.com", "Publish");
        for (cat, act) in [
            (RiskCategory::BlindStore, "click"),
            (RiskCategory::Eval, "eval"),
            (RiskCategory::WebMcp, "webmcp"),
            (RiskCategory::RiskControl, "type"),
            (RiskCategory::RiskControl, "fill"),
        ] {
            let req = GrantCheckRequest {
                category: cat,
                action: act,
                url: "https://x.com/compose",
                fp: Some(&ok_fp),
                files: &[],
                now: 1500,
            };
            assert!(
                evaluate_request_scope(&req).is_none(),
                "Hard Floor must block cat={cat:?} act={act}"
            );
        }

        // Compound grantable labels require ALL matched grantable actions
        let (sk, pk) = make_keypair();
        let only_post = sign_grant(
            &sk,
            &pk,
            "grt_onlypost123",
            vec!["https://x.com"],
            vec!["post"],
            (1000, 2000),
            2,
        );
        let req_both = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose",
            fp: Some(&btn_fp("https://x.com", "Publish Post")),
            files: &[],
            now: 1500,
        };
        let (orig, acts) = evaluate_request_scope(&req_both).unwrap();
        assert_eq!(acts, vec!["post".to_string(), "publish".to_string()]);
        assert!(!payload_matches_request(
            &only_post.payload,
            &orig,
            &acts,
            1500
        ));

        // Hebrew grantable actions work cleanly
        let heb_fp = btn_fp("https://x.com", "פרסם");
        let req_heb = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose",
            fp: Some(&heb_fp),
            files: &[],
            now: 1500,
        };
        let (_, heb_acts) = evaluate_request_scope(&req_heb).unwrap();
        assert_eq!(heb_acts, vec!["פרסם".to_string()]);
    }

    #[test]
    fn store_enforces_expiry_revocation_exhaustion_symlinks_and_permissions() {
        let dir = temp_store_dir("lifecycle");
        let store = GrantStore::new(dir.clone());
        let (sk, pk) = make_keypair();
        let now = 1_700_000_000u64;
        let rec = sign_grant(
            &sk,
            &pk,
            "grt_life1234567",
            vec!["https://x.com"],
            vec!["publish", "upload"],
            (now - 10, now + 600),
            2,
        );
        store.store_signed_grant(rec, &pk).unwrap();

        let fp = btn_fp("https://x.com", "Publish");
        // Future (before not_before)
        let early = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose",
            fp: Some(&fp),
            files: &[],
            now: now - 20,
        };
        assert!(store.try_authorize_and_consume(&early).is_none());

        // Expired
        let late = GrantCheckRequest {
            now: now + 600,
            ..early.clone()
        };
        assert!(store.try_authorize_and_consume(&late).is_none());

        // Wrong action
        let reply_fp = btn_fp("https://x.com", "Reply");
        let wrong_act = GrantCheckRequest {
            fp: Some(&reply_fp),
            now,
            ..early.clone()
        };
        assert!(store.try_authorize_and_consume(&wrong_act).is_none());

        // Valid consumption #1
        let ok = GrantCheckRequest { now, ..early };
        let a1 = store.try_authorize_and_consume(&ok).unwrap();
        assert_eq!(a1.remaining, 1);

        // Upload valid consumption #2 (exhausts grant)
        let up = GrantCheckRequest {
            category: RiskCategory::Upload,
            action: "upload",
            url: "https://x.com/compose",
            fp: None,
            files: &["/tmp/banner.png".to_string()],
            now,
        };
        let a2 = store.try_authorize_and_consume(&up).unwrap();
        assert_eq!(a2.remaining, 0);

        // Exhausted #3 fails closed
        assert!(store.try_authorize_and_consume(&ok).is_none());

        // Revocation blocks a fresh active grant
        let rec2 = sign_grant(
            &sk,
            &pk,
            "grt_revk1234567",
            vec!["https://x.com"],
            vec!["post"],
            (now - 10, now + 600),
            5,
        );
        store.store_signed_grant(rec2, &pk).unwrap();
        assert_eq!(store.active_summary(now).active_count, 1);
        store.revoke_grant("grt_revk1234567", now).unwrap();
        assert_eq!(store.active_summary(now).active_count, 0);
        let post_fp = btn_fp("https://x.com", "Post");
        let post_req = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose",
            fp: Some(&post_fp),
            files: &[],
            now,
        };
        assert!(store.try_authorize_and_consume(&post_req).is_none());

        // Loose permissions (0644) fail closed
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let rec3 = sign_grant(
                &sk,
                &pk,
                "grt_perm1234567",
                vec!["https://x.com"],
                vec!["post"],
                (now - 10, now + 600),
                3,
            );
            store.store_signed_grant(rec3, &pk).unwrap();
            std::fs::set_permissions(
                dir.join(GRANTS_FILE),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            assert!(store.try_authorize_and_consume(&post_req).is_none());
            std::fs::set_permissions(
                dir.join(GRANTS_FILE),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert!(store.try_authorize_and_consume(&post_req).is_some());

            // Symlink attack on grants.json fails closed
            let real = dir.join("grants_real.json");
            std::fs::rename(dir.join(GRANTS_FILE), &real).unwrap();
            std::os::unix::fs::symlink(&real, dir.join(GRANTS_FILE)).unwrap();
            assert!(store.try_authorize_and_consume(&post_req).is_none());
            std::fs::remove_file(dir.join(GRANTS_FILE)).unwrap();
            std::fs::rename(&real, dir.join(GRANTS_FILE)).unwrap();

            // Symlink attack on ledger fails closed and does NOT overwrite decoy target
            let decoy = dir.join("decoy.txt");
            std::fs::write(&decoy, "DO_NOT_TOUCH").unwrap();
            std::fs::remove_file(dir.join(LEDGER_FILE)).unwrap();
            std::os::unix::fs::symlink(&decoy, dir.join(LEDGER_FILE)).unwrap();
            assert!(store.try_authorize_and_consume(&post_req).is_none());
            assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "DO_NOT_TOUCH");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_double_spend_never_exceeds_max_uses() {
        let dir = temp_store_dir("concurrent");
        let store = Arc::new(GrantStore::new(dir.clone()));
        let (sk, pk) = make_keypair();
        let now = 1_700_000_000u64;
        let max_uses = 3u32;
        let rec = sign_grant(
            &sk,
            &pk,
            "grt_race1234567",
            vec!["https://news.ycombinator.com"],
            vec!["submit"],
            (now - 10, now + 600),
            max_uses,
        );
        store.store_signed_grant(rec, &pk).unwrap();

        let workers = 16usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let fp = TargetFingerprint {
                    origin: "https://news.ycombinator.com".into(),
                    tag: "input".into(),
                    input_type: "submit".into(),
                    label: "submit".into(),
                    is_submit: true,
                    in_form: true,
                    ..Default::default()
                };
                let req = GrantCheckRequest {
                    category: RiskCategory::ExternalSubmit,
                    action: "click",
                    url: "https://news.ycombinator.com/submit",
                    fp: Some(&fp),
                    files: &[],
                    now,
                };
                b.wait();
                s.try_authorize_and_consume(&req)
            }));
        }

        let mut remaining_vals = Vec::new();
        for h in handles {
            if let Some(auth) = h.join().unwrap() {
                remaining_vals.push(auth.remaining);
            }
        }
        remaining_vals.sort();
        assert_eq!(
            remaining_vals,
            vec![0, 1, 2],
            "exactly max_uses=3 concurrent callers must succeed with unique remaining counts"
        );

        let audit = std::fs::read_to_string(dir.join(AUDIT_FILE)).unwrap();
        let consumed_lines: Vec<Value> = audit
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v.get("event").is_none())
            .collect();
        assert_eq!(consumed_lines.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn red_team_audit_regressions_are_blocked() {
        // 1. formaction override, leading-whitespace //, backslash /\, empty origin, truncated, autocomplete, webmcp, key Enter
        for fp in [
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                form_action: "https://x.com/compose".into(),
                form_action_override: "https://checkout.stripe.com/pay".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                form_action: " //evil.example/steal".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                form_action: "/\\evil.example/steal".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: String::new(),
                tag: "button".into(),
                label: "Publish".into(),
                is_submit: true,
                in_form: true,
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                truncated: true,
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "input".into(),
                label: "Publish".into(),
                autocomplete: "cc-number".into(),
                ..Default::default()
            },
            TargetFingerprint {
                origin: "https://x.com".into(),
                tag: "button".into(),
                label: "Publish".into(),
                webmcp_toolname: "delete_account".into(),
                is_submit: true,
                in_form: true,
                ..Default::default()
            },
            btn_fp("https://x.com", "Publish D\u{2060}elete"),
            btn_fp("https://x.com", "Publish 𝐝𝐞𝐥𝐞𝐭𝐞"),
            btn_fp("https://x.com", "Publish ѕecret"),
            btn_fp("https://x.com", "Publish ԁelete"),
            btn_fp("https://x.com", "Publish Ｄｅｌｅｔｅ"),
            btn_fp("https://x.com", "Publish D\u{0435}lete"),
            btn_fp("https://x.com", "Publish deleteAccount"),
            btn_fp("https://x.com", "Publish DELETEAccount"),
            btn_fp("https://x.com", "Publish 2FADelete"),
            btn_fp("https://x.com", "Publish 2FA"),
            btn_fp("https://x.com", "Enable 2FA"),
            btn_fp("https://x.com", "Publish Enable2FA"),
            btn_fp("https://x.com", "Publish 2FAPublish"),
            btn_fp("https://x.com", "Publish EnableOAuth2"),
            btn_fp("https://x.com", "Publish oauth2"),
            btn_fp("https://x.com", "Publish resetPassword"),
            btn_fp("https://x.com", "פרסם והמחיקה"),
            btn_fp("https://x.com", "פרסם ובטל מנוי"),
            btn_fp("https://x.com", "פרסם וברכישה"),
        ] {
            let req = GrantCheckRequest {
                category: RiskCategory::RiskControl,
                action: "click",
                url: "https://x.com/compose",
                fp: Some(&fp),
                files: &[],
                now: 1500,
            };
            assert!(
                evaluate_request_scope(&req).is_none(),
                "must block fp={fp:?}"
            );
        }

        // 2. Implicit `key` Enter form submission refuses grants
        let pub_fp = btn_fp("https://x.com", "Publish");
        let key_req = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "key",
            url: "https://x.com/compose",
            fp: Some(&pub_fp),
            files: &[],
            now: 1500,
        };
        assert!(evaluate_request_scope(&key_req).is_none());

        // 3. Over-encoded URL fails closed (6 passes of %25)
        assert!(is_hard_floor_url("https://x.com/%252525252563heckout"));
        // 4. Percent-encoded Hebrew payment URL blocked
        assert!(is_hard_floor_url(
            "https://x.com/%D7%AA%D7%A9%D7%9C%D7%95%D7%9D"
        ));
        // 5. Invalid/mapped IPv6 and leading-zero ports rejected
        assert!(canonical_origin("https://[:::1]", true).is_err());
        assert!(canonical_origin("https://[::ffff:127.0.0.1]", true).is_err());
        assert!(canonical_origin("https://x.com:0443", true).is_err());
        // 6. Unsorted arrays & whitespace in signature_b64 rejected
        let (sk, pk) = make_keypair();
        let mut g = sign_grant(
            &sk,
            &pk,
            "grt_canon123456",
            vec!["https://x.com"],
            vec!["post", "publish"],
            (100, 500),
            1,
        );
        g.signature_b64 = format!(" {}", g.signature_b64);
        assert!(verify_grant_record(&g, &pk).is_err());
        let mut unsorted = sign_grant(
            &sk,
            &pk,
            "grt_unsort12345",
            vec!["https://x.com"],
            vec!["post", "publish"],
            (100, 500),
            1,
        );
        unsorted.payload.actions.reverse();
        assert!(verify_grant_record(&unsorted, &pk).is_err());

        // 7. Missing grants.ledger.json fails closed instead of resetting used/revoked counts!
        let dir = temp_store_dir("missing_ledger");
        let store = GrantStore::new(dir.clone());
        let now = 1_700_000_000u64;
        let rec = sign_grant(
            &sk,
            &pk,
            "grt_noleg123456",
            vec!["https://x.com"],
            vec!["publish"],
            (now - 10, now + 600),
            2,
        );
        store.store_signed_grant(rec, &pk).unwrap();
        store.revoke_grant("grt_noleg123456", now).unwrap();
        std::fs::remove_file(dir.join(LEDGER_FILE)).unwrap();
        let req = GrantCheckRequest {
            category: RiskCategory::RiskControl,
            action: "click",
            url: "https://x.com/compose",
            fp: Some(&pub_fp),
            files: &[],
            now,
        };
        assert!(
            store.try_authorize_and_consume(&req).is_none(),
            "deleting grants.ledger.json must NEVER un-revoke or reset grants"
        );
        assert!(store
            .verify_stored("grt_noleg123456", None, None, now)
            .is_err());

        // 8. Standalone `2FA` / `oauth2` and compound tokens remain caught in guard.rs and URLs too
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "Enable 2FA",
            true
        ));
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "Publish oauth2",
            true
        ));
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "Enable2FA",
            true
        ));
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "EnableOAuth2",
            true
        ));
        assert!(is_hard_floor_url("https://x.com/userLogin"));
        assert!(is_hard_floor_url("https://x.com/enableOAuth2"));
        assert!(is_hard_floor_url("https://x.com/OAuth2Callback"));
        assert!(is_hard_floor_text("OAuth2Connect"));
        assert!(is_hard_floor_text("OAuth2Consent"));
        assert!(is_hard_floor_text("ENABLE2FA"));
        assert!(is_hard_floor_text("ENABLEOAUTH2"));
        assert!(is_hard_floor_text("DisableMFA"));
        assert!(is_hard_floor_text("ResetTOTP"));
        assert!(is_hard_floor_text("2FA"));
        assert!(is_hard_floor_text("oauth2"));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/userCheckout"
        ));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/enableOAuth2"
        ));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/OAuth2Callback"
        ));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/ch%E2%80%8Beckout"
        ));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/сheckout"
        ));
        assert!(crate::guard::is_payment_or_security_url(
            "https://x.com/%6f%61%75%74%68%32"
        ));
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "OAuth2Connect",
            true
        ));
        assert!(crate::guard::contains_always_hitl_keyword_scoped(
            "ENABLE2FA",
            true
        ));

        // 9. Broken audit file (0644) fails closed WITHOUT burning `used`
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let audit_dir = temp_store_dir("bad_audit");
            let audit_store = GrantStore::new(audit_dir.clone());
            let r = sign_grant(
                &sk,
                &pk,
                "grt_audit123456",
                vec!["https://x.com"],
                vec!["publish"],
                (now - 10, now + 600),
                1,
            );
            audit_store.store_signed_grant(r, &pk).unwrap();
            std::fs::set_permissions(
                audit_dir.join(AUDIT_FILE),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            assert!(audit_store.try_authorize_and_consume(&req).is_none());
            std::fs::set_permissions(
                audit_dir.join(AUDIT_FILE),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let auth = audit_store
                .try_authorize_and_consume(&req)
                .expect("use must NOT have been burned while audit file was 0644");
            assert_eq!(auth.remaining, 0);
            let _ = std::fs::remove_dir_all(&audit_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
