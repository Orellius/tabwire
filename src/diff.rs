use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebMcpParam {
    pub name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebMcpTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, rename = "autoSubmit")]
    pub auto_submit: bool,
    #[serde(default)]
    pub params: Vec<WebMcpParam>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapItem {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub tag: String,
    pub role: String,
    pub label: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub risk: Option<bool>,
    #[serde(default)]
    pub accept: Option<String>,
    #[serde(default, rename = "frameId")]
    pub frame_id: i64,
    #[serde(default)]
    pub rect: [i64; 4],
}

impl SnapItem {
    pub fn format_line(&self) -> String {
        let cx = self.rect[0] + self.rect[2] / 2;
        let cy = self.rect[1] + self.rect[3] / 2;
        let mut s = format!("[{}] {} \"{}\"", self.ref_id, self.role, self.label);
        if let Some(acc) = &self.accept {
            s.push_str(&format!(" accept={acc}"));
        } else if let Some(val) = &self.value {
            if !val.is_empty() {
                s.push_str(&format!(" val=\"{val}\""));
            }
        }
        if self.disabled == Some(true) {
            s.push_str(" [disabled]");
        }
        if self.risk == Some(true) {
            s.push_str(" [RISK]");
        }
        s.push_str(&format!(" @({cx},{cy})"));
        s
    }

    fn structural_key(&self) -> (String, String, String, i64) {
        (
            self.tag.clone(),
            self.role.clone(),
            self.label.clone(),
            self.frame_id,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapPayload {
    pub gen: u64,
    pub url: String,
    pub title: String,
    pub viewport: [u64; 2],
    #[serde(default)]
    pub webmcp: Vec<WebMcpTool>,
    #[serde(default)]
    pub items: Vec<SnapItem>,
}

/// Per-tab snapshot cache supporting versioned refs and O(N) semantic DOM diffs.
#[derive(Default)]
pub struct SnapCache {
    by_tab: HashMap<String, SnapPayload>,
}

impl SnapCache {
    pub fn record(&mut self, cache_key: &str, snap: SnapPayload) -> Option<SnapPayload> {
        self.by_tab.insert(cache_key.to_string(), snap)
    }

    pub fn last_gen(&self, cache_key: &str) -> Option<u64> {
        self.by_tab.get(cache_key).map(|s| s.gen)
    }

    pub fn next_gen(&self, cache_key: &str) -> u64 {
        self.last_gen(cache_key).unwrap_or(0) + 1
    }
}

pub fn format_full_snap(snap: &SnapPayload, elapsed_ms: u128, backend: &str) -> String {
    let mut out = Vec::with_capacity(snap.items.len() + snap.webmcp.len() + 3);
    out.push(format!(
        "SNAP v{} ({}ms | {} | {} items | vp={}x{}) {} — {}",
        snap.gen,
        elapsed_ms,
        backend,
        snap.items.len(),
        snap.viewport[0],
        snap.viewport[1],
        snap.title,
        snap.url
    ));

    if !snap.webmcp.is_empty() {
        out.push(format!("[WEBMCP {} tools]", snap.webmcp.len()));
        for t in &snap.webmcp {
            let params: Vec<String> = t
                .params
                .iter()
                .map(|p| {
                    let req = if p.required { "*" } else { "" };
                    format!("{}{}:{}", p.name, req, p.r#type)
                })
                .collect();
            out.push(format!(
                "  webmcp:{} ({}) [{}] — {}",
                t.name,
                t.source,
                params.join(", "),
                t.description
            ));
        }
    }

    for item in &snap.items {
        out.push(item.format_line());
    }
    out.join("\n")
}

/// Computes a compact semantic diff between two snapshots of the same tab.
/// Falls back to a full snapshot if the page navigated to a different path or no previous snap exists.
pub fn format_diff_snap(
    prev: Option<&SnapPayload>,
    curr: &SnapPayload,
    elapsed_ms: u128,
    backend: &str,
) -> String {
    let Some(prev) = prev else {
        return format_full_snap(curr, elapsed_ms, backend);
    };

    if url_base(&prev.url) != url_base(&curr.url) {
        return format!(
            "[ROUTE CHANGED {} -> {} — returning full snap]\n{}",
            prev.url,
            curr.url,
            format_full_snap(curr, elapsed_ms, backend)
        );
    }

    let mut prev_map: HashMap<(String, String, String, i64, usize), &SnapItem> = HashMap::new();
    let mut prev_occ: HashMap<(String, String, String, i64), usize> = HashMap::new();
    for item in &prev.items {
        let sk = item.structural_key();
        let n = prev_occ.entry(sk.clone()).or_insert(0);
        *n += 1;
        prev_map.insert((sk.0, sk.1, sk.2, sk.3, *n), item);
    }

    let mut curr_occ: HashMap<(String, String, String, i64), usize> = HashMap::new();
    let mut matched_prev = std::collections::HashSet::new();
    let mut added: Vec<String> = Vec::new();
    let mut changed: Vec<String> = Vec::new();

    for item in &curr.items {
        let sk = item.structural_key();
        let n = curr_occ.entry(sk.clone()).or_insert(0);
        *n += 1;
        let full_key = (sk.0, sk.1, sk.2, sk.3, *n);
        if let Some(old) = prev_map.get(&full_key) {
            matched_prev.insert(full_key);
            if old.value != item.value || old.disabled != item.disabled || old.risk != item.risk {
                let prev_v = old.value.as_deref().unwrap_or("");
                changed.push(format!("~ {} (was val=\"{prev_v}\")", item.format_line()));
            }
        } else {
            added.push(format!("+ {}", item.format_line()));
        }
    }

    let mut removed: Vec<String> = Vec::new();
    let mut rem_occ: HashMap<(String, String, String, i64), usize> = HashMap::new();
    for item in &prev.items {
        let sk = item.structural_key();
        let n = rem_occ.entry(sk.clone()).or_insert(0);
        *n += 1;
        let full_key = (sk.0, sk.1, sk.2, sk.3, *n);
        if !matched_prev.contains(&full_key) {
            removed.push(format!("- {} \"{}\"", item.role, item.label));
        }
    }

    let mut lines: Vec<String> = Vec::new();
    if prev.url != curr.url {
        lines.push(format!("URL: {} -> {}", prev.url, curr.url));
    }
    if prev.title != curr.title {
        lines.push(format!("TITLE: {} -> {}", prev.title, curr.title));
    }
    lines.extend(added.iter().cloned());
    lines.extend(changed.iter().cloned());
    lines.extend(removed.iter().cloned());

    let full_len = format_full_snap(curr, elapsed_ms, backend).len().max(1);
    let body = if lines.is_empty() {
        "(no interactive DOM changes; prior refs remain valid)".to_string()
    } else {
        lines.join("\n")
    };
    let saved_pct = 100usize.saturating_sub((body.len() * 100) / full_len);

    format!(
        "SNAP DIFF v{}->v{} ({}ms | {} | +{} -{} ~{} | -{}% chars | {} total items)\n{}",
        prev.gen,
        curr.gen,
        elapsed_ms,
        backend,
        added.len(),
        removed.len(),
        changed.len(),
        saved_pct,
        curr.items.len(),
        body
    )
}

fn url_base(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_item(ref_id: &str, role: &str, label: &str, val: Option<&str>) -> SnapItem {
        SnapItem {
            ref_id: ref_id.into(),
            tag: "button".into(),
            role: role.into(),
            label: label.into(),
            value: val.map(String::from),
            disabled: None,
            risk: None,
            accept: None,
            frame_id: 0,
            rect: [10, 20, 100, 30],
        }
    }

    #[test]
    fn computes_compact_dom_diff_and_saves_tokens() {
        let mut items1 = Vec::new();
        for i in 1..=20 {
            items1.push(mk_item(
                &format!("@v1:e{i}"),
                "button",
                &format!("Item {i}"),
                None,
            ));
        }
        items1.push(mk_item("@v1:e21", "input:text", "Title", Some("Old")));

        let mut items2 = items1.clone();
        for (idx, it) in items2.iter_mut().enumerate() {
            it.ref_id = format!("@v2:e{}", idx + 1);
        }
        items2[20].value = Some("AcmeApp".into());
        items2.remove(0); // removed Item 1
        items2.push(mk_item("@v2:e22", "button", "Saved Toast", None));

        let s1 = SnapPayload {
            gen: 1,
            url: "https://app.example.com/dashboard".into(),
            title: "Workspace Hub".into(),
            viewport: [1440, 900],
            webmcp: vec![],
            items: items1,
        };
        let s2 = SnapPayload {
            gen: 2,
            url: "https://app.example.com/dashboard".into(),
            title: "Workspace Hub".into(),
            viewport: [1440, 900],
            webmcp: vec![],
            items: items2,
        };

        let diff = format_diff_snap(Some(&s1), &s2, 14, "brave/tier1");
        assert!(diff.contains("SNAP DIFF v1->v2"));
        assert!(diff.contains("+ [@v2:e22] button \"Saved Toast\""));
        assert!(diff.contains("- button \"Item 1\""));
        assert!(diff.contains("~ [@v2:e21] input:text \"Title\" val=\"AcmeApp\""));
        assert!(diff.contains("(was val=\"Old\")"));
        assert!(diff.len() < format_full_snap(&s2, 14, "brave/tier1").len() / 2);
    }

    #[test]
    fn returns_full_snap_on_route_change() {
        let s1 = SnapPayload {
            gen: 1,
            url: "https://example.com/a".into(),
            title: "A".into(),
            viewport: [1280, 720],
            webmcp: vec![],
            items: vec![mk_item("@v1:e1", "button", "Next", None)],
        };
        let s2 = SnapPayload {
            gen: 2,
            url: "https://example.com/b".into(),
            title: "B".into(),
            viewport: [1280, 720],
            webmcp: vec![],
            items: vec![mk_item("@v2:e1", "button", "Done", None)],
        };
        let out = format_diff_snap(Some(&s1), &s2, 10, "zen/tier1");
        assert!(out.contains("ROUTE CHANGED"));
        assert!(out.contains("[@v2:e1] button \"Done\""));
    }
}
