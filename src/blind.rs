//! Zero-LLM-exposure secret redaction and blind storage bridge to `blindenv`.
//!
//! Design invariants:
//! - Secret bytes are wrapped in `zeroize::Zeroizing` as soon as they enter Rust.
//! - Plaintext secrets are never written to stdout, stderr, logs, `SnapCache`, or error strings.
//! - Redacted placeholders include a domain-separated 6-hex-char fingerprint and byte length
//!   (`[TABWIRE:REDACTED_SECRET#a1b2c3 len=48]`) so semantic DOM diffs still detect key rotation
//!   without exposing any plaintext character.
//! - `blindenv` binary resolution is pinned to trusted local paths with UID & permission checks;
//!   environment overrides are strictly `#[cfg(test)]`-only.

use crate::diff::SnapPayload;
use crate::guard::sha256_hex;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub const REDACTED_MARKER_PREFIX: &str = "[TABWIRE:REDACTED_SECRET";
const MAX_SECRET_BYTES: usize = 64 * 1024;
const PEM_BEGIN_MARK: &str = concat!("-----", "BEGIN ");
const PEM_END_MARK: &str = concat!("-----", "END ");
const PEM_PRIV_SUFFIX: &str = concat!("PRIVATE ", "KEY-----");

/// High-confidence secret prefixes (case-sensitive).
const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "sk_",
    "sk-proj-",
    "sk-ant-",
    "sk-",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "whsec_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "AIza",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "hf_",
    "npm_",
    "pypi-",
    "re_",
    "SG.",
];

/// Query/fragment parameter keys whose values are treated as secrets in URLs.
const SENSITIVE_URL_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "code",
    "auth",
    "sig",
    "signature",
    "password",
    "passwd",
    "session",
    "jwt",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BlindStoreMetadata {
    pub stored: bool,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub bytes: usize,
    pub source: String,
}

/// Computes a deterministic, non-reversible redaction tag that still distinguishes rotated secrets.
pub fn format_redacted_tag(secret: &str) -> String {
    let mut material = Zeroizing::new(String::with_capacity(24 + secret.len()));
    material.push_str("tabwire-redact-v1:");
    material.push_str(secret);
    let digest = sha256_hex(material.as_bytes());
    let short = &digest[..6.min(digest.len())];
    format!("{REDACTED_MARKER_PREFIX}#{short} len={}]", secret.len())
}

/// Computes a domain-separated SHA-256 fingerprint for TOCTOU verification between `snap` and `blind_store`.
pub fn secret_toctou_hash(secret: &str) -> String {
    let mut material = Zeroizing::new(String::with_capacity(24 + secret.len()));
    material.push_str("tabwire-toctou-v1:");
    material.push_str(secret);
    sha256_hex(material.as_bytes())
}

/// Formats a masked preview strictly for the local OS HardLock dialog (never sent to the LLM).
pub fn masked_dialog_preview(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() >= 12 {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}***{tail} ({} bytes)", secret.len())
    } else {
        format!("*** ({} bytes)", secret.len())
    }
}

/// Computes Shannon entropy in bits per byte for ASCII/UTF-8 strings.
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_schemeless_url(token: &str) -> bool {
    if token.contains('?') || token.contains('#') {
        return false;
    }
    let Some((host, path)) = token.split_once('/') else {
        return false;
    };
    if host.is_empty()
        || path.is_empty()
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };
    if !(2..=12).contains(&tld.len()) || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    path.split('/')
        .all(|seg| !has_known_secret_prefix(seg) && !looks_like_unprefixed_secret(seg))
}

fn is_valid_slug_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || bytes.len() > 100 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_repo_slug(token: &str) -> bool {
    let Some((owner, repo)) = token.split_once('/') else {
        return false;
    };
    if repo.contains('/') || !is_valid_slug_segment(owner) || !is_valid_slug_segment(repo) {
        return false;
    }
    let has_word_sep = owner.contains(['-', '_', '.']) || repo.contains(['-', '_', '.']);
    if !has_word_sep {
        return false;
    }
    if has_known_secret_prefix(owner)
        || has_known_secret_prefix(repo)
        || looks_like_unprefixed_secret(owner)
        || looks_like_unprefixed_secret(repo)
    {
        return false;
    }
    // Reject high-entropy unprefixed secrets that happen to contain one `/` and a
    // separator (`-`, `_`, `.`) splitting them into `<24`-char halves.
    let mut mixed_digits = 0usize;
    for sub in owner
        .split(['-', '_', '.'])
        .chain(repo.split(['-', '_', '.']))
    {
        let has_alpha = sub.bytes().any(|b| b.is_ascii_alphabetic());
        let digits = sub.bytes().filter(|b| b.is_ascii_digit()).count();
        if has_alpha && digits > 0 {
            mixed_digits += digits;
            if sub.len() >= 12 && shannon_entropy(sub) >= 3.3 {
                return false;
            }
        }
    }
    mixed_digits < 3
}

fn is_url_or_path_like(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("mailto:")
        || lower.starts_with("data:")
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with("~/")
        || (token.starts_with('/') && token.matches('/').count() >= 2)
        || is_schemeless_url(token)
        || is_repo_slug(token)
}

fn looks_like_jwt(token: &str) -> bool {
    if !token.starts_with("eyJ") || token.len() < 36 {
        return false;
    }
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None) => {
            a.len() >= 10
                && b.len() >= 10
                && c.len() >= 10
                && [a, b, c].iter().all(|p| {
                    p.bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
                })
        }
        _ => false,
    }
}

fn is_anchored_cio_token(token: &str) -> bool {
    token.starts_with("cio")
        && token.len() >= 23
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && token.bytes().any(|b| b.is_ascii_digit())
}

fn has_known_secret_prefix(token: &str) -> bool {
    if token.len() < 12 {
        return false;
    }
    if is_anchored_cio_token(token) || looks_like_jwt(token) {
        return true;
    }
    for &prefix in KNOWN_SECRET_PREFIXES {
        if let Some(rest) = token.strip_prefix(prefix) {
            if rest.len() >= 8
                && rest.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
                })
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_unprefixed_secret(token: &str) -> bool {
    if token.len() < 24 {
        return false;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'(' | b')'))
    {
        return false;
    }
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_sym = token
        .bytes()
        .any(|b| matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.'));
    let classes = usize::from(has_upper)
        + usize::from(has_lower)
        + usize::from(has_digit)
        + usize::from(has_sym);
    let entropy = shannon_entropy(token);

    (classes >= 3 && has_digit && entropy >= 3.55)
        || (token.len() >= 32 && has_digit && (has_lower || has_upper) && entropy >= 3.5)
}

/// Validates exact `[TABWIRE:REDACTED_SECRET#<6-hex> len=<digits>]` marker format so forged
/// spans like `[TABWIRE:REDACTED_SECRET sk_live_...]` cannot bypass redaction.
fn is_valid_redacted_tag(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(REDACTED_MARKER_PREFIX) else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(']') else {
        return false;
    };
    let Some((hash, len_part)) = rest.split_once(" len=") else {
        return false;
    };
    let Some(hex) = hash.strip_prefix('#') else {
        return false;
    };
    hex.len() == 6
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && !len_part.is_empty()
        && len_part.bytes().all(|b| b.is_ascii_digit())
}

/// Returns true if a single whitespace-free token looks like a secret (known prefix or high entropy).
pub fn looks_like_secret_token(token: &str) -> bool {
    if token.len() < 12 || is_valid_redacted_tag(token) {
        return false;
    }
    if is_url_or_path_like(token) {
        return false;
    }
    if has_known_secret_prefix(token) {
        return true;
    }
    looks_like_unprefixed_secret(token)
}

/// Slightly tighter check used specifically for `<code>`, `<pre>`, and `<input readonly>` values.
pub fn looks_like_secret_container_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || is_valid_redacted_tag(trimmed) {
        return false;
    }
    if looks_like_secret_token(trimmed) {
        return true;
    }
    if trimmed.len() >= 16
        && !trimmed.chars().any(char::is_whitespace)
        && !is_url_or_path_like(trimmed)
    {
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
        if has_digit && has_alpha && shannon_entropy(trimmed) >= 3.4 {
            return true;
        }
    }
    false
}

/// Redacts PEM private key blocks, `Bearer <token>`, URL secret params, and secret tokens in prose/JSON.
pub fn redact_text(input: &str) -> (String, usize) {
    if input.is_empty() {
        return (String::new(), 0);
    }

    let mut redactions = 0usize;
    let mut work = redact_pem_blocks(input, &mut redactions);
    work = redact_bearer_tokens(&work, &mut redactions);
    work = redact_urls_in_text(&work, &mut redactions);

    let mut out = String::with_capacity(work.len());
    let bytes = work.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if work[i..].starts_with(REDACTED_MARKER_PREFIX) {
            if let Some(end_rel) = work[i..].find(']') {
                let candidate = &work[i..=i + end_rel];
                if is_valid_redacted_tag(candidate) {
                    out.push_str(candidate);
                    i += end_rel + 1;
                    continue;
                }
            }
        }
        let b = bytes[i];
        if is_token_delim(b) {
            let ch = work[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_token_delim(bytes[i]) {
            let ch = work[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
        }
        let raw_tok = &work[start..i];
        let trimmed_tok = raw_tok.trim_end_matches([',', ';', '.', ':', '!', '?']);
        let suffix = &raw_tok[trimmed_tok.len()..];

        if looks_like_secret_token(trimmed_tok) {
            out.push_str(&format_redacted_tag(trimmed_tok));
            out.push_str(suffix);
            redactions += 1;
        } else {
            out.push_str(raw_tok);
        }
    }

    (out, redactions)
}

fn is_token_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'='
                | b'&'
        )
}

fn redact_pem_blocks(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find(PEM_BEGIN_MARK) {
        out.push_str(&rest[..begin_idx]);
        let after_begin = &rest[begin_idx..];
        let is_priv = after_begin
            .lines()
            .next()
            .is_some_and(|l| l.contains(PEM_PRIV_SUFFIX));
        if is_priv {
            if let Some(end_rel) = after_begin.find(PEM_END_MARK) {
                let tail = &after_begin[end_rel..];
                let end_line_len = tail.find('\n').map(|n| n + 1).unwrap_or(tail.len());
                let block = &after_begin[..end_rel + end_line_len];
                out.push_str(&format_redacted_tag(block.trim()));
                *count += 1;
                rest = &after_begin[end_rel + end_line_len..];
                continue;
            }
        }
        out.push_str(PEM_BEGIN_MARK);
        rest = &after_begin[PEM_BEGIN_MARK.len()..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = find_ascii_case_insensitive(rest, "bearer ") {
        out.push_str(&rest[..idx + 7]);
        let after = &rest[idx + 7..];
        if after.starts_with(REDACTED_MARKER_PREFIX) {
            if let Some(end_rel) = after.find(']') {
                let candidate = &after[..=end_rel];
                if is_valid_redacted_tag(candidate) {
                    out.push_str(candidate);
                    rest = &after[end_rel + 1..];
                    continue;
                }
            }
        }
        let tok_len = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ')'))
            .unwrap_or(after.len());
        let tok = &after[..tok_len];
        if tok.len() >= 16 && !is_valid_redacted_tag(tok) {
            out.push_str(&format_redacted_tag(tok));
            *count += 1;
        } else {
            out.push_str(tok);
        }
        rest = &after[tok_len..];
    }
    out.push_str(rest);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    for i in 0..=h.len() - n.len() {
        if h[i..i + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return Some(i);
        }
    }
    None
}

fn redact_urls_in_text(input: &str, count: &mut usize) -> String {
    if !input.contains("://") && !input.contains('?') && !input.contains('#') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if input[i..].starts_with("http://") || input[i..].starts_with("https://") {
            let start = i;
            while i < bytes.len() {
                if bytes[i] == b'[' && input[i..].starts_with(REDACTED_MARKER_PREFIX) {
                    if let Some(end_rel) = input[i..].find(']') {
                        if is_valid_redacted_tag(&input[i..=i + end_rel]) {
                            i += end_rel + 1;
                            continue;
                        }
                    }
                }
                if bytes[i].is_ascii_whitespace()
                    || matches!(bytes[i], b'"' | b'\'' | b'<' | b'>' | b')' | b']')
                {
                    break;
                }
                i += 1;
            }
            let (clean, n) = redact_url(&input[start..i]);
            *count += n;
            out.push_str(&clean);
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Redacts embedded credentials (`user:pass@`) and sensitive query/fragment parameters in a URL.
pub fn redact_url(url: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut s = url.to_string();

    if let Some(scheme_end) = s.find("://") {
        let auth_start = scheme_end + 3;
        let auth_end = s[auth_start..]
            .find(['/', '?', '#'])
            .map(|p| auth_start + p)
            .unwrap_or(s.len());
        if let Some(at_rel) = s[auth_start..auth_end].rfind('@') {
            let creds = &s[auth_start..auth_start + at_rel];
            if let Some(colon) = creds.find(':') {
                let pass = &creds[colon + 1..];
                if !pass.is_empty() && !is_valid_redacted_tag(pass) {
                    let tag = format_redacted_tag(pass);
                    let mut rebuilt = String::with_capacity(s.len() + 32);
                    rebuilt.push_str(&s[..auth_start + colon + 1]);
                    rebuilt.push_str(&tag);
                    rebuilt.push_str(&s[auth_start + at_rel..]);
                    s = rebuilt;
                    count += 1;
                }
            }
        }
    }

    let mut out = String::with_capacity(s.len());
    let (base, tail) = match s.find(['?', '#']) {
        Some(pos) => (&s[..pos], Some(&s[pos..])),
        None => (s.as_str(), None),
    };
    out.push_str(base);

    if let Some(tail_str) = tail {
        let mut idx = 0usize;
        let bytes = tail_str.as_bytes();
        while idx < bytes.len() {
            let delim = bytes[idx];
            if matches!(delim, b'?' | b'#' | b'&') {
                out.push(delim as char);
                idx += 1;
            }
            let seg_start = idx;
            while idx < bytes.len() {
                if bytes[idx] == b'[' && tail_str[idx..].starts_with(REDACTED_MARKER_PREFIX) {
                    if let Some(end_rel) = tail_str[idx..].find(']') {
                        if is_valid_redacted_tag(&tail_str[idx..=idx + end_rel]) {
                            idx += end_rel + 1;
                            continue;
                        }
                    }
                }
                if matches!(bytes[idx], b'&' | b'#') {
                    break;
                }
                idx += 1;
            }
            let seg = &tail_str[seg_start..idx];
            if let Some(eq) = seg.find('=') {
                let k = &seg[..eq];
                let v = &seg[eq + 1..];
                let k_low = k.to_ascii_lowercase();
                let is_sensitive_key = SENSITIVE_URL_PARAMS
                    .iter()
                    .any(|&p| k_low == p || k_low.ends_with(&format!("_{p}")));
                if !is_valid_redacted_tag(v)
                    && ((is_sensitive_key && v.len() >= 8) || looks_like_secret_token(v))
                {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(&format_redacted_tag(v));
                    count += 1;
                } else {
                    out.push_str(seg);
                }
            } else if looks_like_secret_token(seg) {
                out.push_str(&format_redacted_tag(seg));
                count += 1;
            } else {
                out.push_str(seg);
            }
        }
    }

    (out, count)
}

/// Redacts all fields of a `SnapPayload` in-place before `SnapCache::record` or formatting.
/// Returns the total number of secret redactions performed (including any already redacted in-browser).
pub fn redact_snap_payload(snap: &mut SnapPayload) -> usize {
    let mut total = 0usize;

    let (clean_url, n_url) = redact_url(&snap.url);
    snap.url = clean_url;
    total += n_url;

    let (clean_title, n_title) = redact_text(&snap.title);
    snap.title = clean_title;
    total += n_title;

    for item in &mut snap.items {
        let is_secret_container = matches!(item.tag.as_str(), "code" | "pre")
            || item.role.contains("readonly")
            || item.role.contains("secret");

        let existing_label_markers = item.label.matches(REDACTED_MARKER_PREFIX).count();
        if existing_label_markers == 0
            && is_secret_container
            && looks_like_secret_container_value(&item.label)
        {
            item.label = format_redacted_tag(item.label.trim());
            total += 1;
        } else {
            let (clean, n) = redact_text(&item.label);
            item.label = clean;
            total += existing_label_markers + n;
        }

        if let Some(ref val) = item.value {
            let existing_val_markers = val.matches(REDACTED_MARKER_PREFIX).count();
            if existing_val_markers == 0
                && is_secret_container
                && looks_like_secret_container_value(val)
            {
                item.value = Some(format_redacted_tag(val.trim()));
                total += 1;
            } else {
                let (clean, n) = redact_text(val);
                item.value = Some(clean);
                total += existing_val_markers + n;
            }
        }
    }

    total
}

/// Strict validator for `blindenv` environment variable keys (`^[A-Z_][A-Z0-9_]{0,127}$`).
pub fn validate_env_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > 128 {
        return Err("INVALID_KEY: key must be 1..=128 ASCII characters".into());
    }
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_uppercase() || bytes[0] == b'_') {
        return Err("INVALID_KEY: key must start with A-Z or '_'".into());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err("INVALID_KEY: key must match ^[A-Z_][A-Z0-9_]{0,127}$".into());
    }
    Ok(())
}

/// Strict validator for `blindenv` project namespace (`^[A-Za-z0-9._-]{1,128}$`, no `..`).
pub fn validate_project(project: &str) -> Result<(), String> {
    if project.is_empty() || project.len() > 128 || project.contains("..") {
        return Err("INVALID_PROJECT: project must be 1..=128 safe characters without '..'".into());
    }
    if !project
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("INVALID_PROJECT: project must match ^[A-Za-z0-9._-]{1,128}$".into());
    }
    Ok(())
}

/// Validates and canonicalizes an optional `--policy` path, ensuring basename is `.blindenv.toml`.
pub fn validate_policy_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("INVALID_POLICY_PATH: policy path cannot be empty".into());
    }
    let p = Path::new(trimmed);
    if p.file_name().and_then(|n| n.to_str()) != Some(".blindenv.toml") {
        return Err("INVALID_POLICY_PATH: policy file basename must be '.blindenv.toml'".into());
    }
    let canon = if p.exists() {
        std::fs::canonicalize(p)
            .map_err(|e| format!("INVALID_POLICY_PATH: failed canonicalizing policy path: {e}"))?
    } else {
        let parent = p
            .parent()
            .filter(|par| !par.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent = std::fs::canonicalize(parent).map_err(|e| {
            format!("INVALID_POLICY_PATH: policy parent directory does not exist: {e}")
        })?;
        canon_parent.join(".blindenv.toml")
    };
    if canon.file_name().and_then(|n| n.to_str()) != Some(".blindenv.toml") {
        return Err(
            "INVALID_POLICY_PATH: canonicalized policy file must be '.blindenv.toml'".into(),
        );
    }
    Ok(canon)
}

/// Validates that `target` is strictly a versioned `@vN:eK` ref (no CSS selectors or unversioned `@eK`).
pub fn parse_strict_versioned_ref(target: &str) -> Result<(u64, String), String> {
    let trimmed = target.trim();
    let rest = trimmed
        .strip_prefix("@v")
        .or_else(|| trimmed.strip_prefix('v'))
        .ok_or("INVALID_BLIND_REF: tabwire_blind_store requires an exact versioned @vN:eK ref")?;
    let (gen_s, elem_s) = rest
        .split_once(':')
        .ok_or("INVALID_BLIND_REF: tabwire_blind_store requires an exact versioned @vN:eK ref")?;
    let gen = gen_s
        .parse::<u64>()
        .map_err(|_| "INVALID_BLIND_REF: invalid generation number in @vN:eK ref")?;
    let elem_low = elem_s.to_ascii_lowercase();
    if !elem_low.starts_with('e')
        || elem_low.len() < 2
        || !elem_low[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return Err("INVALID_BLIND_REF: invalid element ref in @vN:eK".into());
    }
    Ok((gen, elem_low))
}

/// Resolves the trusted `blindenv` binary without trusting `PATH` in production builds.
pub fn resolve_blindenv_bin() -> Result<PathBuf, String> {
    #[cfg(test)]
    if let Ok(test_bin) = std::env::var("TABWIRE_BLINDENV_BIN") {
        if !test_bin.trim().is_empty() {
            return verify_trusted_binary(Path::new(test_bin.trim()));
        }
    }

    let mut candidates = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".local/bin/blindenv"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("blindenv"));
        }
    }

    for cand in candidates {
        if cand.exists() {
            return verify_trusted_binary(&cand);
        }
    }
    Err("BLINDENV_NOT_FOUND: trusted binary not found at ~/.local/bin/blindenv".into())
}

fn verify_trusted_binary(path: &Path) -> Result<PathBuf, String> {
    let canon = std::fs::canonicalize(path)
        .map_err(|_| "BLINDENV_NOT_FOUND: failed canonicalizing blindenv binary".to_string())?;
    let meta = std::fs::metadata(&canon)
        .map_err(|_| "BLINDENV_BIN_UNTRUSTED: failed reading binary metadata".to_string())?;
    if !meta.is_file() {
        return Err("BLINDENV_BIN_UNTRUSTED: blindenv path is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err("BLINDENV_BIN_UNTRUSTED: blindenv binary is not executable".into());
        }
        if mode & 0o022 != 0 {
            return Err(
                "BLINDENV_BIN_UNTRUSTED: blindenv binary is group- or world-writable".into(),
            );
        }
        let my_uid = current_unix_uid();
        if let Some(uid) = my_uid {
            if meta.uid() != uid && meta.uid() != 0 {
                return Err(
                    "BLINDENV_BIN_UNTRUSTED: blindenv binary is not owned by current user or root"
                        .into(),
                );
            }
        }
    }
    Ok(canon)
}

#[cfg(unix)]
fn current_unix_uid() -> Option<u32> {
    let out = Command::new("id")
        .arg("-u")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .ok()
}

/// Checks whether `(project, key)` already exists in macOS Keychain WITHOUT reading the secret.
pub fn keychain_key_exists(project: Option<&str>, key: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Some(proj) = project else {
            return false;
        };
        let service = format!("com.blindenv.vault.{proj}");
        Command::new("security")
            .args(["find-generic-password", "-s", &service, "-a", key])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (project, key);
        false
    }
}

/// Pipes `secret` into `blindenv set <key> [--project <project>] [--policy <policy>]` over stdin
/// without exposing any byte of the secret to stdout, stderr, logs, or error messages.
pub fn store_secret_in_blindenv(
    secret: Zeroizing<String>,
    key: &str,
    project: Option<&str>,
    policy: Option<&Path>,
    source: &str,
) -> Result<BlindStoreMetadata, String> {
    validate_env_key(key)?;
    if let Some(proj) = project {
        validate_project(proj)?;
    }

    if secret.is_empty() {
        return Err("SECRET_EMPTY: extracted secret is empty".into());
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "SECRET_TOO_LARGE: extracted secret exceeds {MAX_SECRET_BYTES} bytes"
        ));
    }
    if secret.contains('\n') || secret.contains('\r') {
        return Err(
            "MULTILINE_SECRET_UNSUPPORTED: blindenv set reads a single line from stdin; multi-line secrets (e.g. PEM) are rejected to prevent silent truncation".into(),
        );
    }

    let bin = resolve_blindenv_bin()?;
    let byte_len = secret.len();

    let mut cmd = Command::new(&bin);
    cmd.arg("set").arg(key);
    if let Some(proj) = project {
        cmd.arg("--project").arg(proj);
    }
    if let Some(pol) = policy {
        cmd.arg("--policy").arg(pol);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|_| "BLINDENV_SPAWN_FAILED: failed to start blindenv process".to_string())?;

    let write_res = if let Some(mut stdin) = child.stdin.take() {
        let mut payload = Zeroizing::new(Vec::with_capacity(byte_len + 1));
        payload.extend_from_slice(secret.as_bytes());
        payload.push(b'\n');
        let r = stdin.write_all(&payload).and_then(|()| stdin.flush());
        drop(payload);
        drop(stdin);
        r
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "missing stdin pipe",
        ))
    };

    drop(secret);

    let output = child
        .wait_with_output()
        .map_err(|_| "BLINDENV_WAIT_FAILED: failed waiting for blindenv process".to_string())?;

    if write_res.is_err() {
        return Err("BLINDENV_PIPE_FAILED: failed writing secret to blindenv stdin".into());
    }
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into());
        return Err(format!(
            "BLINDENV_SET_FAILED: blindenv set exited with status {code} (key={key})"
        ));
    }

    Ok(BlindStoreMetadata {
        stored: true,
        key: key.to_string(),
        project: project.map(ToString::to_string),
        bytes: byte_len,
        source: source.to_string(),
    })
}

/// Reads macOS `NSPasteboard.generalPasteboard.changeCount`.
#[cfg(target_os = "macos")]
pub fn macos_pasteboard_change_count() -> Result<i64, String> {
    let out = Command::new("osascript")
        .args([
            "-l",
            "JavaScript",
            "-e",
            "ObjC.import('AppKit'); $.NSPasteboard.generalPasteboard.changeCount",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| {
            "CLIPBOARD_UNAVAILABLE: failed querying NSPasteboard changeCount".to_string()
        })?;
    if !out.status.success() {
        return Err("CLIPBOARD_UNAVAILABLE: NSPasteboard changeCount query failed".into());
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<i64>()
        .map_err(|_| "CLIPBOARD_UNAVAILABLE: invalid NSPasteboard changeCount".to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn macos_pasteboard_change_count() -> Result<i64, String> {
    Err("CLIPBOARD_UNSUPPORTED: clipboard blind capture is only supported on macOS".into())
}

/// Clears macOS `NSPasteboard.generalPasteboard` ONLY if `changeCount` still matches `expected_count`.
#[cfg(target_os = "macos")]
pub fn macos_pasteboard_clear_if_matches(expected_count: i64) {
    let script = format!(
        "ObjC.import('AppKit'); var pb = $.NSPasteboard.generalPasteboard; if (pb.changeCount === {expected_count}) {{ pb.clearContents; }}"
    );
    let _ = Command::new("osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(target_os = "macos"))]
pub fn macos_pasteboard_clear_if_matches(_expected_count: i64) {}

/// RAII guard that clears the macOS clipboard on drop if its `changeCount` still matches the secret copy.
pub struct ClipboardClearGuard {
    expected_count: Option<i64>,
}

impl ClipboardClearGuard {
    pub fn armed(post_copy_count: i64) -> Self {
        Self {
            expected_count: Some(post_copy_count),
        }
    }
}

impl Drop for ClipboardClearGuard {
    fn drop(&mut self) {
        if let Some(cnt) = self.expected_count.take() {
            macos_pasteboard_clear_if_matches(cnt);
        }
    }
}

/// Reads the current macOS clipboard into a `Zeroizing<String>` via `pbpaste`.
#[cfg(target_os = "macos")]
pub fn macos_read_clipboard_zeroizing() -> Result<Zeroizing<String>, String> {
    let mut out = Command::new("pbpaste")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "CLIPBOARD_READ_FAILED: failed executing pbpaste".to_string())?;
    if !out.status.success() {
        zeroize::Zeroize::zeroize(&mut out.stdout);
        return Err("CLIPBOARD_READ_FAILED: pbpaste exited non-zero".into());
    }
    let text = String::from_utf8(std::mem::take(&mut out.stdout))
        .map_err(|_| "CLIPBOARD_READ_FAILED: clipboard did not contain valid UTF-8".to_string())?;
    let trimmed = text.trim().to_string();
    drop(Zeroizing::new(text));
    Ok(Zeroizing::new(trimmed))
}

#[cfg(not(target_os = "macos"))]
pub fn macos_read_clipboard_zeroizing() -> Result<Zeroizing<String>, String> {
    Err("CLIPBOARD_UNSUPPORTED: clipboard blind capture is only supported on macOS".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::SnapItem;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn synth_token(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn redacts_known_prefixes_and_preserves_normal_text() {
        let samples = [
            synth_token("sk_live_", "51Nx92Kj82LmPqRsTuVwXyZ0123456789"),
            synth_token("sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
            synth_token("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD"),
            synth_token("github_pat_", "11ABCDEFG0123456789_xyzABCDEFGHIJKLMN"),
            synth_token("AIza", "SyD-1234567890abcdefghijklmnopqrstuv"),
            synth_token("cio", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"),
        ];

        for tok in &samples {
            assert!(
                looks_like_secret_token(tok),
                "expected secret detection for synthetic token"
            );
            let (redacted, n) = redact_text(&format!("Your key is {tok}."));
            assert_eq!(n, 1);
            assert!(!redacted.contains(tok));
            assert!(redacted.contains(REDACTED_MARKER_PREFIX));
            assert!(redacted.ends_with('.'));
        }

        for safe in [
            "Welcome to Dashboard settings",
            "ciotola is an Italian bowl",
            "https://dashboard.stripe.com/apikeys",
            "button_submit_primary_action_handler",
            "/Users/dev/workspace/projects/tabwire",
        ] {
            let (out, n) = redact_text(safe);
            assert_eq!(n, 0, "unexpected redaction for safe text: {safe} -> {out}");
            assert_eq!(out, safe);
        }
    }

    #[test]
    fn preserves_github_urls_and_repo_slugs_while_redacting_real_secrets() {
        for safe in [
            "https://github.com/Tripo-Developer/ComfyUI-Tripo",
            "github.com/Tripo-Developer/ComfyUI-Tripo",
            "GitHub - Tripo-Developer/ComfyUI-Tripo",
            "Tripo-Developer/ComfyUI-Tripo",
            "Tripo-3D/ComfyUI-Tripo-v2",
            "github.com/Tripo-3D/ComfyUI-Tripo-v2",
            "https://github.com/Tripo-Developer/ComfyUI-Tripo#ComfyUI-Tripo-Installation",
            "Comfy-Org/ComfyUI-Manager",
            "docs.rs/tokio/1.40.0/tokio/runtime",
            "TypeScript-Compiler-Options",
        ] {
            let (out, n) = redact_text(safe);
            assert_eq!(n, 0, "false positive redaction on {safe:?} -> {out:?}");
            assert_eq!(out, safe);
        }

        let jwt = synth_token(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        );
        let hex_tok = synth_token("a3f9c281b4e7d605", "129384756abcdef012345678");
        let b64_tok = synth_token("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
        let b64_one_slash = synth_token("wJalrXUtnFEMI/", "K7MDENGbPxRfiCYEXAMPLEKEY1");
        let split_half_secret = synth_token("aB3k9-Qp2mX7vL4n/", "R8tY5wZ1cF6hJ0dE9u");
        let sk_short = synth_token("sk-", "AbCdEfGhIjKlMnOpQrStUvWx");
        let url_with_secret = format!(
            "github.com/org/{}",
            synth_token("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD")
        );

        for secret in [
            jwt.as_str(),
            hex_tok.as_str(),
            b64_tok.as_str(),
            b64_one_slash.as_str(),
            split_half_secret.as_str(),
            sk_short.as_str(),
            url_with_secret.as_str(),
        ] {
            assert!(
                looks_like_secret_token(secret),
                "expected secret detection for {secret}"
            );
            let (out, n) = redact_text(&format!("leak: {secret}"));
            assert_eq!(n, 1, "expected 1 redaction for {secret}, got {out}");
            assert!(!out.contains(secret));
        }
    }

    #[test]
    fn redacts_urls_bearer_and_pem_blocks() {
        let pass = synth_token("s3cr3t", "Pass99!");
        let tok_param = synth_token("tok_", "998877665544332211");
        let url = format!(
            "https://demo:{pass}@example.com/cb?code=abcd1234efgh5678&state=ok#{}={tok_param}",
            concat!("access", "_token")
        );
        let (clean, n) = redact_url(&url);
        assert_eq!(n, 3);
        assert!(!clean.contains(&pass));
        assert!(!clean.contains("abcd1234efgh5678"));
        assert!(!clean.contains(&tok_param));
        assert!(clean.contains("state=ok"));

        let bearer_val = synth_token("superSecret", "TokenValue1234567890");
        let bearer = format!("Authorization: Bearer {bearer_val}");
        let (clean_b, nb) = redact_text(&bearer);
        assert_eq!(nb, 1);
        assert!(!clean_b.contains(&bearer_val));

        let pem = format!(
            "Header\n{PEM_BEGIN_MARK}{PEM_PRIV_SUFFIX}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n{PEM_END_MARK}{PEM_PRIV_SUFFIX}\nFooter"
        );
        let (clean_p, np) = redact_text(&pem);
        assert_eq!(np, 1);
        assert!(!clean_p.contains("MIIEvQIBADAN"));
        assert!(clean_p.contains("Header"));
        assert!(clean_p.contains("Footer"));
    }

    #[test]
    fn rotated_secrets_produce_distinct_redaction_tags() {
        let t1 = format_redacted_tag(&synth_token("sk_live_", "aaaaaaaaaaaaaaaaaaaaaaaa"));
        let t2 = format_redacted_tag(&synth_token("sk_live_", "bbbbbbbbbbbbbbbbbbbbbbbb"));
        assert_ne!(t1, t2);
        assert!(t1.starts_with(REDACTED_MARKER_PREFIX));
        assert!(t2.starts_with(REDACTED_MARKER_PREFIX));
    }

    #[test]
    fn redact_snap_payload_redacts_url_title_and_items() {
        let title_key = synth_token("sk_live_", "51Nx92Kj82LmPqRsTuVwXyZ0123456789");
        let code_key = synth_token("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD");
        let mut snap = SnapPayload {
            gen: 1,
            url: "https://app.example.com/keys?token=tok_secret_value_123456".into(),
            title: format!("API Key {title_key}"),
            viewport: [1280, 720],
            webmcp: vec![],
            items: vec![SnapItem {
                ref_id: "@v1:e1".into(),
                tag: "code".into(),
                role: "code".into(),
                label: code_key.clone(),
                value: None,
                disabled: None,
                risk: None,
                accept: None,
                frame_id: 0,
                rect: [0, 0, 200, 24],
            }],
        };
        let n = redact_snap_payload(&mut snap);
        assert_eq!(n, 3);
        assert!(!snap.url.contains("tok_secret_value_123456"));
        assert!(!snap.title.contains(&title_key));
        assert!(!snap.items[0].label.contains(&code_key));
        assert_eq!(snap.items[0].ref_id, "@v1:e1");
    }

    #[test]
    fn validators_enforce_strict_constraints() {
        assert!(validate_env_key("STRIPE_API_KEY").is_ok());
        assert!(validate_env_key("stripe_api_key").is_err());
        assert!(validate_env_key("1BAD").is_err());
        assert!(validate_env_key("A;rm -rf /").is_err());

        assert!(validate_project("my-app_1.0").is_ok());
        assert!(validate_project("../escape").is_err());
        assert!(validate_project("a/b").is_err());

        assert!(validate_policy_path("/tmp/.blindenv.toml").is_ok());
        assert!(validate_policy_path("/tmp/evil.toml").is_err());

        assert_eq!(
            parse_strict_versioned_ref("@v3:e12").unwrap(),
            (3, "e12".to_string())
        );
        assert!(parse_strict_versioned_ref("@e12").is_err());
        assert!(parse_strict_versioned_ref("input[readonly]").is_err());
    }

    #[test]
    fn integration_pipes_secret_to_mock_blindenv_without_leaking_to_output() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("tabwire-blind-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mock_bin = dir.join("mock-blindenv.sh");
        let captured_file = dir.join("captured.txt");
        let args_file = dir.join("args.txt");
        let policy_file = dir.join(".blindenv.toml");
        std::fs::write(&policy_file, "project = \"demo\"\n").unwrap();

        let script = format!(
            "#!/bin/sh\nprintf '%s' \"$*\" > \"{}\"\ncat > \"{}\"\n",
            args_file.display(),
            captured_file.display()
        );
        std::fs::write(&mock_bin, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        std::env::set_var("TABWIRE_BLINDENV_BIN", &mock_bin);
        let secret_str = synth_token("sk_live_", "super_secret_test_value_9876543210");
        let res = store_secret_in_blindenv(
            Zeroizing::new(secret_str.clone()),
            "STRIPE_API_KEY",
            Some("demo-proj"),
            Some(&policy_file),
            "element",
        );
        std::env::remove_var("TABWIRE_BLINDENV_BIN");

        let meta = res.expect("blind store should succeed against mock blindenv");
        assert!(meta.stored);
        assert_eq!(meta.key, "STRIPE_API_KEY");
        assert_eq!(meta.project.as_deref(), Some("demo-proj"));
        assert_eq!(meta.bytes, secret_str.len());
        assert_eq!(meta.source, "element");

        let json_out = serde_json::to_string(&meta).unwrap();
        assert!(!json_out.contains(&secret_str));

        let captured = std::fs::read_to_string(&captured_file).unwrap();
        assert_eq!(captured, format!("{secret_str}\n"));

        let args = std::fs::read_to_string(&args_file).unwrap();
        assert!(args.contains("set STRIPE_API_KEY --project demo-proj --policy"));

        std::env::set_var("TABWIRE_BLINDENV_BIN", &mock_bin);
        let multi = store_secret_in_blindenv(
            Zeroizing::new("line1\nline2".to_string()),
            "PEM_KEY",
            Some("demo-proj"),
            None,
            "element",
        );
        std::env::remove_var("TABWIRE_BLINDENV_BIN");
        assert!(multi
            .unwrap_err()
            .starts_with("MULTILINE_SECRET_UNSUPPORTED"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_redacted_marker_prefix_cannot_bypass_secret_redaction() {
        let fake_tok = format!("{}{}", "ghp_", "9876543210abcdefghijklmnopqrstuvwxyzABCD");
        let forged = format!("[TABWIRE:REDACTED_SECRET {fake_tok}]");
        let (clean, n) = redact_text(&forged);
        assert!(n >= 1, "forged marker span must still be redacted: {clean}");
        assert!(!clean.contains(&fake_tok));

        let legitimate = format_redacted_tag(&fake_tok);
        assert!(is_valid_redacted_tag(&legitimate));
        assert!(!is_valid_redacted_tag(&forged));
        let (idempotent, n2) = redact_text(&legitimate);
        assert_eq!(n2, 0);
        assert_eq!(idempotent, legitimate);

        // Idempotency on Bearer and URL query param redactions (tags contain a space before `len=`)
        let (b1, nb1) = redact_text(&format!("Authorization: Bearer {fake_tok}"));
        assert_eq!(nb1, 1);
        let (b2, nb2) = redact_text(&b1);
        assert_eq!(nb2, 0);
        assert_eq!(b2, b1);

        let (u1, nu1) = redact_text(&format!("https://example.com/cb?token={fake_tok}&ok=1"));
        assert_eq!(nu1, 1);
        let (u2, nu2) = redact_text(&u1);
        assert_eq!(nu2, 0);
        assert_eq!(u2, u1);

        // Non-ASCII UTF-8 URL (e.g. Hebrew path/query) must never panic on byte boundary
        let (he1, nhe1) = redact_text(&format!(
            "https://example.com/שלום?q=עברית&token={fake_tok}"
        ));
        assert_eq!(nhe1, 1);
        assert!(!he1.contains(&fake_tok));
        let (he2, nhe2) = redact_text(&he1);
        assert_eq!(nhe2, 0);
        assert_eq!(he2, he1);
    }
}
