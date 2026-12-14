//! Direct-CDP injected JavaScript snippets mirroring `ext-src/core/dom-engine.ts`
//! and `ext-src/core/indicator.ts` so Direct CDP (`:9222`) and Live Extension modes
//! share identical `@vN:eK` versioned refs, Shadow DOM piercing, WebMCP discovery,
//! `[RISK]` tagging, and visual Agent-Active indication.

const SHARED_RISK_POLICY_JSON: &str = include_str!("../shared/risk-policy.json");

pub fn cdp_snap_js(
    gen: u64,
    viewport_only: bool,
    max_items: usize,
    include_files: bool,
    redact_secrets: bool,
) -> String {
    format!(
        r#"(() => {{
  const INTERACTIVE_SEL = 'a[href],button,input,textarea,select,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="checkbox"],[role="switch"],[role="combobox"],[role="textbox"],[role="option"],[contenteditable="true"]';
  const RP = {rp_json};
  const alwaysWords = new Set(RP.alwaysHitlWords || []);
  const actionWords = new Set(RP.actionOnlyHitlWords || []);
  const alwaysPhrases = RP.alwaysHitlPhrases || [];
  const hebAlwaysWords = new Set(RP.hebrewAlwaysHitlWords || []);
  const hebActionWords = new Set(RP.hebrewActionOnlyWords || []);
  const hebPhrases = RP.hebrewAlwaysHitlPhrases || [];
  const hasWholePhrase = (joined, phrase) => Boolean(joined && phrase && (joined === phrase || joined.startsWith(phrase + ' ') || joined.endsWith(' ' + phrase) || joined.includes(' ' + phrase + ' ')));
  const isRiskLabel = (text, includeActionOnly) => {{
    if (!text) return false;
    const hebTokens = text.replace(/[\u0591-\u05C7]/g, '').split(/[^\u05D0-\u05EA]+/).filter(Boolean);
    if (hebTokens.length > 0) {{
      if (hebTokens.some((t) => hebAlwaysWords.has(t) || (includeActionOnly && hebActionWords.has(t)))) return true;
      const hebJoined = hebTokens.join(' ');
      if (hebPhrases.some((p) => hasWholePhrase(hebJoined, p))) return true;
    }}
    const asciiTokens = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    if (asciiTokens.length === 0) return false;
    if (asciiTokens.some((t) => alwaysWords.has(t) || (includeActionOnly && actionWords.has(t)))) return true;
    const asciiJoined = asciiTokens.join(' ');
    return alwaysPhrases.some((p) => hasWholePhrase(asciiJoined, p));
  }};
  const vpOnly = {vp};
  const maxItems = {max};
  const includeFiles = {files};
  const redactSecrets = {redact};
  const gen = {gen};
  const vw = window.innerWidth, vh = window.innerHeight;
  const refs = Object.create(null);
  const digests = Object.create(null);
  const KNOWN_PREFIXES = [
    'sk_live_', 'sk_test_', 'sk_', 'sk-proj-', 'sk-ant-', 'sk-',
    'rk_live_', 'rk_test_', 'pk_live_', 'whsec_',
    'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_', 'glpat-',
    'AIza', 'AKIA', 'ASIA', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-',
    'hf_', 'npm_', 'pypi-', 're_', 'SG.'
  ];
  const digestStr = (s) => {{
    let h1 = 0x811c9dc5, h2 = 0x9e3779b1;
    for (let i = 0; i < s.length; i++) {{
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ ((c + i) & 0xff), 0x85ebca6b) >>> 0;
    }}
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  }};
  const shannon = (s) => {{
    if (!s) return 0;
    const freq = Object.create(null);
    for (let i = 0; i < s.length; i++) freq[s[i]] = (freq[s[i]] || 0) + 1;
    let ent = 0;
    for (const k of Object.keys(freq)) {{ const p = freq[k] / s.length; ent -= p * Math.log2(p); }}
    return ent;
  }};
  const hasKnownPrefix = (tok) => {{
    if (!tok || tok.length < 12) return false;
    if (tok.startsWith('cio') && tok.length >= 23 && /^[A-Za-z0-9_-]+$/.test(tok) && /\d/.test(tok)) return true;
    if (tok.startsWith('eyJ') && tok.length >= 36 && /^eyJ[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}}$/.test(tok)) return true;
    for (const p of KNOWN_PREFIXES) {{
      if (tok.startsWith(p) && tok.length - p.length >= 8 && /^[A-Za-z0-9_.\-+/=]+$/.test(tok.slice(p.length))) return true;
    }}
    return false;
  }};
  const looksLikeUnprefixedSecret = (tok, container) => {{
    const minLen = container ? 16 : 24;
    if (!tok || tok.length < minLen || /\s/.test(tok)) return false;
    const hasU = /[A-Z]/.test(tok), hasL = /[a-z]/.test(tok), hasD = /\d/.test(tok), hasS = /[_\-+/=.]/.test(tok);
    const classes = Number(hasU) + Number(hasL) + Number(hasD) + Number(hasS);
    const ent = shannon(tok);
    if (container && hasD && (hasU || hasL) && ent >= 3.4) return true;
    return (classes >= 3 && hasD && ent >= 3.55) || (tok.length >= 32 && hasD && (hasU || hasL) && ent >= 3.5);
  }};
  const isSchemelessUrl = (t) => {{
    if (t.includes('?') || t.includes('#')) return false;
    const slash = t.indexOf('/');
    if (slash <= 0 || slash === t.length - 1) return false;
    const host = t.slice(0, slash), path = t.slice(slash + 1);
    if (!/^[a-z0-9.-]+$/.test(host) || !host.includes('.') || host.startsWith('.') || host.endsWith('.') || host.startsWith('-') || host.endsWith('-') || host.includes('..')) return false;
    const tld = host.slice(host.lastIndexOf('.') + 1);
    if (!/^[a-z]{{2,12}}$/.test(tld)) return false;
    return path.split('/').every((seg) => !hasKnownPrefix(seg) && !looksLikeUnprefixedSecret(seg, false));
  }};
  const isRepoSlug = (t) => {{
    const parts = t.split('/');
    if (parts.length !== 2) return false;
    const [owner, repo] = parts;
    const segRe = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{{0,98}}[A-Za-z0-9])?$/;
    if (!segRe.test(owner) || !segRe.test(repo)) return false;
    if (!/[-_.]/.test(owner) && !/[-_.]/.test(repo)) return false;
    if (hasKnownPrefix(owner) || hasKnownPrefix(repo) || looksLikeUnprefixedSecret(owner, false) || looksLikeUnprefixedSecret(repo, false)) return false;
    let mixedDigits = 0;
    for (const sub of [...owner.split(/[-_.]/), ...repo.split(/[-_.]/)]) {{
      const d = (sub.match(/\d/g) || []).length;
      if (d > 0 && /[A-Za-z]/.test(sub)) {{
        mixedDigits += d;
        if (sub.length >= 12 && shannon(sub) >= 3.3) return false;
      }}
    }}
    return mixedDigits < 3;
  }};
  const isUrlOrPath = (t) => {{
    const low = t.toLowerCase();
    return low.startsWith('http://') || low.startsWith('https://') || low.startsWith('file://') ||
      low.startsWith('mailto:') || t.startsWith('./') || t.startsWith('../') || t.startsWith('~/') ||
      (t.startsWith('/') && t.split('/').length >= 3) || isSchemelessUrl(t) || isRepoSlug(t);
  }};
  const looksLikeSecretToken = (tok, container) => {{
    if (!tok || tok.length < 12 || tok.startsWith('[TABWIRE:REDACTED_SECRET') || isUrlOrPath(tok)) return false;
    if (hasKnownPrefix(tok)) return true;
    return looksLikeUnprefixedSecret(tok, container);
  }};
  const makeTag = (secret) => '[TABWIRE:REDACTED_SECRET#' + digestStr(secret).slice(0, 6) + ' len=' + secret.length + ']';
  const redactText = (raw, container) => {{
    if (!redactSecrets || !raw) return raw;
    const trimmed = raw.trim();
    if (container && looksLikeSecretToken(trimmed, true)) return makeTag(trimmed);
    return raw.replace(/[^\s"'`<>()[\]{{}}=&]+/g, (m) => {{
      const clean = m.replace(/[,;.:!?]+$/, '');
      const tail = m.slice(clean.length);
      return looksLikeSecretToken(clean, false) ? makeTag(clean) + tail : m;
    }});
  }};
  const prevState = window.__tabwire_state;
  const history = Object.create(null);
  if (prevState && prevState.history) {{
    const gens = Object.keys(prevState.history).map(k => parseInt(k, 10)).filter(Number.isFinite).sort((a, b) => a - b).slice(-7);
    for (const g of gens) history[g] = prevState.history[g];
  }} else if (prevState && prevState.refs) {{
    history[prevState.gen] = prevState.refs;
  }}
  history[gen] = refs;
  window.__tabwire_state = {{ gen, refs, digests, history }};

  const collected = [];
  const walk = (root) => {{
    const w = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let n = w.nextNode();
    while (n) {{
      if (n.getAttribute && n.getAttribute('data-tabwire-ui') === '1') {{ n = w.nextNode(); continue; }}
      const tagLow = n.tagName ? n.tagName.toLowerCase() : '';
      if (n.matches && n.matches(INTERACTIVE_SEL)) {{
        collected.push(n);
      }} else if (redactSecrets && (tagLow === 'code' || tagLow === 'pre')) {{
        const skipPre = tagLow === 'pre' && Boolean(n.querySelector('code'));
        const txt = (n.textContent || '').trim();
        if (!skipPre && txt.length >= 12 && looksLikeSecretToken(txt, true)) collected.push(n);
      }}
      if (n.shadowRoot) walk(n.shadowRoot);
      n = w.nextNode();
    }}
  }};
  walk(document);

  const items = [];
  let idx = 0;
  for (const el of collected) {{
    if (items.length >= maxItems) break;
    const tag = el.tagName.toLowerCase();
    const typ = (el.getAttribute('type') || '').toLowerCase();
    const isFile = tag === 'input' && typ === 'file';
    const cs = window.getComputedStyle(el);
    if (!isFile) {{
      if (cs.visibility === 'hidden' || cs.display === 'none' || cs.opacity === '0') continue;
    }} else if (!includeFiles) continue;

    const r = el.getBoundingClientRect();
    if (!isFile && (r.width < 2 || r.height < 2)) continue;
    const hasVp = vw >= 200 && vh >= 200;
    if (!isFile && vpOnly && hasVp && (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw)) continue;

    idx++;
    const key = 'e' + idx;
    refs[key] = el;
    const isReadonly = el.hasAttribute('readonly') || el.getAttribute('aria-readonly') === 'true';
    const isSecretContainer = tag === 'code' || tag === 'pre' || isReadonly;
    const role = el.getAttribute('role') || (isFile ? 'file-input' : (typ ? tag + ':' + typ : tag));
    const normLabel = (
      el.getAttribute('aria-label') || el.getAttribute('placeholder') ||
      el.getAttribute('title') || el.getAttribute('name') ||
      (el.innerText || el.textContent || '')
    ).replace(/\s+/g, ' ').trim();
    const label = redactText(normLabel, isSecretContainer).slice(0, 80);
    let val = '';
    if ((tag === 'input' || tag === 'textarea' || tag === 'select') && !isFile && typ !== 'password') {{
      const rawVal = String(el.value || '');
      if (rawVal) {{
        digests[key] = digestStr(rawVal.trim());
        val = redactText(rawVal, isSecretContainer).slice(0, 64);
      }}
    }} else if (tag === 'code' || tag === 'pre') {{
      const rawTxt = (el.textContent || '').trim();
      if (rawTxt) digests[key] = digestStr(rawTxt);
    }}
    const disabled = el.disabled || el.getAttribute('aria-disabled') === 'true' ? true : undefined;
    const isLink = tag === 'a' && typ !== 'submit';
    const risk = ((tag === 'input' && typ === 'password') || isRiskLabel(label, !isLink)) ? true : undefined;

    items.push({{
      ref: '@v' + gen + ':' + key,
      tag, role, label,
      value: val || undefined,
      disabled, risk,
      accept: isFile ? (el.getAttribute('accept') || '*') : undefined,
      frameId: 0,
      rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]
    }});
  }}

  const webmcp = [];
  for (const f of document.querySelectorAll('form[toolname]')) {{
    const name = (f.getAttribute('toolname') || '').trim();
    if (!name) continue;
    const params = [];
    for (const fld of f.querySelectorAll('input[name],textarea[name],select[name]')) {{
      const fn = fld.getAttribute('name') || '';
      if (!fn) continue;
      params.push({{
        name: fn,
        type: (fld.getAttribute('type') || fld.tagName.toLowerCase()).toLowerCase(),
        required: fld.hasAttribute('required'),
        description: fld.getAttribute('toolparamdescription') || fld.getAttribute('placeholder') || undefined
      }});
    }}
    webmcp.push({{
      name,
      description: (f.getAttribute('tooldescription') || '').trim(),
      source: 'declarative',
      autoSubmit: f.hasAttribute('toolautosubmit'),
      params
    }});
  }}
  try {{
    const mc = document.modelContext || navigator.modelContext;
    if (mc && typeof mc.getTools === 'function') {{
      for (const t of mc.getTools() || []) {{
        if (typeof t.name === 'string') {{
          webmcp.push({{ name: t.name, description: t.description || '', source: 'imperative', autoSubmit: false, params: [] }});
        }}
      }}
    }}
  }} catch {{}}

  return JSON.stringify({{
    gen, url: location.href, title: ((window.__tw_cdp_titled && (document.title || '').startsWith('● ')) ? document.title.slice(2) : (document.title || '')).slice(0, 140),
    viewport: [vw, vh], webmcp, items
  }});
}})()"#,
        rp_json = SHARED_RISK_POLICY_JSON,
        vp = if viewport_only { "true" } else { "false" },
        max = max_items.clamp(10, 400),
        files = if include_files { "true" } else { "false" },
        redact = if redact_secrets { "true" } else { "false" },
    )
}

pub fn cdp_act_js(
    action: &str,
    target: Option<&str>,
    value: Option<&str>,
    webmcp_tool: Option<&str>,
    webmcp_args: Option<&serde_json::Value>,
) -> String {
    let act_j = serde_json::to_string(action).unwrap_or_else(|_| "\"\"".into());
    let tgt_j = serde_json::to_string(target.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    let val_j = serde_json::to_string(value.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    let wm_tool_j =
        serde_json::to_string(webmcp_tool.unwrap_or("")).unwrap_or_else(|_| "\"\"".into());
    let wm_args_j = webmcp_args
        .and_then(|v| serde_json::to_string(v).ok())
        .unwrap_or_else(|| "{}".into());

    format!(
        r#"(() => {{
  const action = {act_j};
  const target = {tgt_j};
  const value = {val_j};
  const wmTool = {wm_tool_j};
  const wmArgs = {wm_args_j};
  const state = window.__tabwire_state;

  if (action === 'webmcp') {{
    const form = document.querySelector('form[toolname="' + CSS.escape(wmTool) + '"]');
    if (!form) return JSON.stringify({{ ok: false, code: 'WEBMCP_NOT_FOUND', error: 'WebMCP form not found: ' + wmTool }});
    for (const [k, v] of Object.entries(wmArgs || {{}})) {{
      const fld = form.querySelector('[name="' + CSS.escape(k) + '"]');
      if (!fld) continue;
      const proto = fld.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype
        : fld.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
      const d = Object.getOwnPropertyDescriptor(proto, 'value');
      if (d && d.set) d.set.call(fld, String(v ?? '')); else fld.value = String(v ?? '');
      fld.dispatchEvent(new Event('input', {{ bubbles: true }}));
      fld.dispatchEvent(new Event('change', {{ bubbles: true }}));
    }}
    if (typeof form.requestSubmit === 'function') form.requestSubmit(); else form.submit();
    return JSON.stringify({{ ok: true, tier: 'webmcp', action: 'webmcp', value: wmTool }});
  }}

  const findShadow = (root, sel) => {{
    try {{ const hit = root.querySelector(sel); if (hit) return hit; }} catch {{ return null; }}
    for (const node of root.querySelectorAll('*')) {{
      if (node.shadowRoot) {{ const r = findShadow(node.shadowRoot, sel); if (r) return r; }}
    }}
    return null;
  }};

  let el = null;
  const vm = /^@?v(\d+):(e\d+)$/i.exec(target);
  const pm = /^@?(e\d+)$/i.exec(target);
  if (vm) {{
    const reqGen = parseInt(vm[1], 10);
    const key = vm[2].toLowerCase();
    if (!state) {{
      return JSON.stringify({{ ok: false, code: 'STALE_REF', error: 'Stale ref ' + target + ' (tab at v0)', currentGen: 0, requestedGen: reqGen }});
    }}
    const genMap = state.gen === reqGen ? state.refs : (state.history && state.history[reqGen]);
    const c = genMap && genMap[key];
    if (c && c.isConnected) {{
      el = c;
    }} else if (state.gen !== reqGen) {{
      return JSON.stringify({{ ok: false, code: 'STALE_REF', error: 'Stale ref ' + target + ' (tab at v' + state.gen + ')', currentGen: state.gen, requestedGen: reqGen }});
    }}
  }} else if (pm) {{
    const c = state?.refs[pm[1].toLowerCase()];
    if (c && c.isConnected) el = c;
  }} else if (target) {{
    el = findShadow(document, target);
  }}

  if (!el) return JSON.stringify({{ ok: false, code: 'NOT_FOUND', error: 'Element not found: ' + target }});
  el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }});
  const r = el.getBoundingClientRect();
  const cx = Math.round(r.left + r.width / 2);
  const cy = Math.round(r.top + r.height / 2);
  const tag = el.tagName.toLowerCase();

  if (action === 'locate') return JSON.stringify({{ ok: true, x: cx, y: cy, tag }});
  if (action === 'click' || action === 'dblclick') {{
    el.focus?.({{ preventScroll: true }});
    const ev = {{ bubbles: true, cancelable: true, clientX: cx, clientY: cy, view: window }};
    el.dispatchEvent(new PointerEvent('pointerdown', ev));
    el.dispatchEvent(new MouseEvent('mousedown', ev));
    el.dispatchEvent(new PointerEvent('pointerup', ev));
    el.dispatchEvent(new MouseEvent('mouseup', ev));
    el.click();
    if (action === 'dblclick') el.dispatchEvent(new MouseEvent('dblclick', ev));
    return JSON.stringify({{ ok: true, action, x: cx, y: cy, tag }});
  }}
  if (action === 'hover') {{
    const ev = {{ bubbles: true, cancelable: true, clientX: cx, clientY: cy, view: window }};
    el.dispatchEvent(new PointerEvent('pointerover', ev));
    el.dispatchEvent(new MouseEvent('mouseover', ev));
    el.dispatchEvent(new MouseEvent('mouseenter', ev));
    return JSON.stringify({{ ok: true, action, x: cx, y: cy, tag }});
  }}
  if (action === 'fill') {{
    el.focus?.({{ preventScroll: true }});
    if (el.isContentEditable) {{
      el.textContent = value;
    }} else {{
      const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype
        : tag === 'select' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
      const d = Object.getOwnPropertyDescriptor(proto, 'value');
      if (d && d.set) d.set.call(el, value); else el.value = value;
    }}
    el.dispatchEvent(new InputEvent('input', {{ bubbles: true, data: value, inputType: 'insertText' }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return JSON.stringify({{ ok: true, action, tag, len: value.length }});
  }}
  return JSON.stringify({{ ok: false, error: 'unsupported_dom_action: ' + action }});
}})()"#
    )
}

pub fn cdp_probe_js(kind: &str, value: &str) -> String {
    let k = serde_json::to_string(kind).unwrap_or_else(|_| "\"selector\"".into());
    let v = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(() => {{
  const kind = {k}, val = {v};
  if (kind === 'url') return JSON.stringify({{ matched: location.href.includes(val), currentUrl: location.href }});
  if (kind === 'text') return JSON.stringify({{ matched: (document.body?.innerText || '').includes(val) }});
  const m = /^@?(?:v\d+:)?(e\d+)$/i.exec(val);
  if (m) {{
    const el = window.__tabwire_state?.refs?.[m[1].toLowerCase()];
    return JSON.stringify({{ matched: Boolean(el && el.isConnected) }});
  }}
  try {{ return JSON.stringify({{ matched: Boolean(document.querySelector(val)) }}); }}
  catch {{ return JSON.stringify({{ matched: false }}); }}
}})()"#
    )
}

pub fn cdp_tag_upload_js(target: &str, marker: &str) -> String {
    let t = serde_json::to_string(target).unwrap_or_else(|_| "\"\"".into());
    let m = serde_json::to_string(marker).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(() => {{
  const t = {t}, m = {m};
  const state = window.__tabwire_state;
  let el = null;
  const vm = /^@?v(\d+):(e\d+)$/i.exec(t);
  const pm = /^@?(e\d+)$/i.exec(t);
  if (vm) {{
    if (!state || state.gen !== parseInt(vm[1], 10)) return JSON.stringify({{ ok: false, error: 'STALE_REF: ' + t }});
    el = state.refs[vm[2].toLowerCase()] || null;
  }} else if (pm) {{
    el = state?.refs?.[pm[1].toLowerCase()] || null;
  }} else {{
    el = document.querySelector(t);
  }}
  if (!el) return JSON.stringify({{ ok: false, error: 'upload_target_not_found: ' + t }});
  if (el.tagName !== 'INPUT' || (el.type || '').toLowerCase() !== 'file') {{
    const inner = el.querySelector && el.querySelector('input[type="file"]');
    if (inner) el = inner;
  }}
  if (!el || el.tagName !== 'INPUT' || (el.type || '').toLowerCase() !== 'file') {{
    return JSON.stringify({{ ok: false, error: 'not_a_file_input: ' + t }});
  }}
  el.setAttribute('data-tabwire-upload', m);
  return JSON.stringify({{ ok: true, selector: 'input[data-tabwire-upload="' + m + '"]' }});
}})()"#
    )
}

/// Shows or hides the sleek Tabwire active indicator in Direct CDP mode too.
pub fn cdp_indicator_js(show: bool, label: &str) -> String {
    let lbl = serde_json::to_string(label).unwrap_or_else(|_| "\"CDP Active\"".into());
    let is_natural = label.to_ascii_lowercase().contains("natural");
    if !show {
        return r#"(() => {
  clearTimeout(window.__tw_cdp_tm);
  window.__tw_cdp_tm = null;
  const h = document.getElementById('__tabwire_indicator_host__');
  if (h) h.style.display = 'none';
  const b = document.querySelector('link[data-tabwire-favicon="1"]');
  if (b) b.remove();
  for (const l of document.querySelectorAll('link[data-tabwire-saved-rel]')) {
    const o = l.getAttribute('data-tabwire-saved-rel');
    if (o) l.setAttribute('rel', o);
    l.removeAttribute('data-tabwire-saved-rel');
  }
  if (window.__tw_cdp_titled && document.title.startsWith('● ')) {
    document.title = document.title.slice(2);
  }
  window.__tw_cdp_titled = false;
})()"#
            .into();
    }
    let accent = if is_natural { "#F59E0B" } else { "#38BDF8" };
    let border = if is_natural {
        "rgba(245,158,11,.85)"
    } else {
        "rgba(56,189,248,.8)"
    };
    let glow = if is_natural {
        "rgba(245,158,11,.24)"
    } else {
        "rgba(56,189,248,.22)"
    };
    let chip_border = if is_natural {
        "rgba(245,158,11,.65)"
    } else {
        "rgba(56,189,248,.48)"
    };
    let status_color = if is_natural { "#FCD34D" } else { "#93C5FD" };
    let accent_enc = if is_natural { "%23F59E0B" } else { "%2338BDF8" };
    format!(
        r#"(() => {{
  const ID = '__tabwire_indicator_host__';
  let host = document.getElementById(ID);
  if (host && !window.__tw_cdp_sh) {{
    host.remove();
    host = null;
  }}
  if (!host) {{
    host = document.createElement('div');
    host.id = ID;
    host.setAttribute('data-tabwire-ui', '1');
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
    const sh = host.attachShadow({{ mode: 'closed' }});
    sh.innerHTML = `<style>
      .f{{position:fixed;inset:0;border:2px solid {border};box-shadow:inset 0 0 18px {glow};transition:border-color 180ms ease,box-shadow 180ms ease;}}
      .p{{position:fixed;top:12px;right:14px;display:inline-flex;align-items:center;gap:8px;padding:6px 10px;border-radius:7px;background:rgba(9,9,11,.92);border:1px solid {chip_border};color:#fafafa;font:600 12px/1 -apple-system,system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.42);}}
      .d{{width:7px;height:7px;border-radius:2px;background:{accent};box-shadow:0 0 8px {accent};}}
      .sep{{color:rgba(161,161,170,.55);}}
      .s{{color:{status_color};font-weight:500;}}
    </style><div class="f"></div><div class="p"><span class="d"></span><span>Tabwire</span><span class="sep">•</span><span class="s"></span></div>`;
    (document.documentElement || document.body).appendChild(host);
    window.__tw_cdp_sh = sh;
  }}
  const sh = window.__tw_cdp_sh;
  if (sh) {{
    const f = sh.querySelector('.f'), p = sh.querySelector('.p'), d = sh.querySelector('.d'), s = sh.querySelector('.s');
    if (f) {{ f.style.borderColor = '{border}'; f.style.boxShadow = 'inset 0 0 18px {glow}'; }}
    if (p) p.style.borderColor = '{chip_border}';
    if (d) {{ d.style.background = '{accent}'; d.style.boxShadow = '0 0 8px {accent}'; }}
    if (s) {{ s.style.color = '{status_color}'; s.textContent = {lbl}; }}
  }}
  host.style.display = 'block';
  for (const l of document.querySelectorAll('link[rel*="icon"]')) {{
    if (l.hasAttribute('data-tabwire-favicon') || l.hasAttribute('data-tabwire-saved-rel')) continue;
    l.setAttribute('data-tabwire-saved-rel', l.getAttribute('rel') || 'icon');
    l.setAttribute('rel', 'tabwire-saved-icon');
  }}
  let badge = document.querySelector('link[data-tabwire-favicon="1"]');
  if (!badge) {{
    badge = document.createElement('link');
    badge.setAttribute('data-tabwire-favicon', '1');
    badge.setAttribute('rel', 'icon');
    badge.setAttribute('type', 'image/svg+xml');
    (document.head || document.documentElement).appendChild(badge);
  }}
  badge.setAttribute('href', "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect x='1' y='1' width='30' height='30' rx='7' fill='%2309090B' stroke='{accent_enc}' stroke-width='2.2'/><path d='M7 10h7l5 12h6' fill='none' stroke='%23FAFAFA' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/><circle cx='24' cy='9' r='4.2' fill='{accent_enc}'/></svg>");
  if (document.title && !document.title.startsWith('● ')) {{
    document.title = '● ' + document.title;
    window.__tw_cdp_titled = true;
  }}
  clearTimeout(window.__tw_cdp_tm);
  window.__tw_cdp_tm = setTimeout(() => {{
    host.style.display = 'none';
    const b = document.querySelector('link[data-tabwire-favicon="1"]');
    if (b) b.remove();
    for (const l of document.querySelectorAll('link[data-tabwire-saved-rel]')) {{
      const o = l.getAttribute('data-tabwire-saved-rel');
      if (o) l.setAttribute('rel', o);
      l.removeAttribute('data-tabwire-saved-rel');
    }}
    if (window.__tw_cdp_titled && document.title.startsWith('● ')) {{
      document.title = document.title.slice(2);
    }}
    window.__tw_cdp_titled = false;
  }}, 8000);
}})()"#
    )
}

/// Generates Direct-CDP ISOLATED-world JS to extract the full untruncated secret from a strictly
/// latest-generation `@vN:eK` ref with TOCTOU digest verification.
pub fn cdp_extract_secret_js(target: &str, expected_gen: u64) -> String {
    let tgt_j = serde_json::to_string(target).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(() => {{
  const target = {tgt_j};
  const expectedGen = {expected_gen};
  const digestStr = (s) => {{
    let h1 = 0x811c9dc5, h2 = 0x9e3779b1;
    for (let i = 0; i < s.length; i++) {{
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ ((c + i) & 0xff), 0x85ebca6b) >>> 0;
    }}
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  }};
  const state = window.__tabwire_state;
  const m = /^@?v(\d+):(e\d+)$/i.exec((target || '').trim());
  if (!m) return JSON.stringify({{ ok: false, code: 'INVALID_BLIND_REF', error: 'Exact @vN:eK ref required' }});
  const reqGen = parseInt(m[1], 10);
  const key = m[2].toLowerCase();
  if (!state || state.gen !== reqGen || state.gen !== expectedGen) {{
    return JSON.stringify({{ ok: false, code: 'STALE_REF', error: 'Ref must match latest snapshot generation v' + (state ? state.gen : 0) }});
  }}
  const el = state.refs && state.refs[key];
  if (!el || !el.isConnected) return JSON.stringify({{ ok: false, code: 'NOT_FOUND', error: 'Target ref is no longer connected' }});
  const tag = el.tagName.toLowerCase();
  const role = (el.getAttribute('role') || '').toLowerCase();
  const isButton = tag === 'button' || role === 'button' || (tag === 'input' && ['button', 'submit'].includes((el.getAttribute('type') || '').toLowerCase()));
  let raw = '';
  if (tag === 'input' || tag === 'textarea' || tag === 'select') {{
    raw = String(el.value || '').trim();
  }} else {{
    raw = (el.textContent || '').trim();
  }}
  if (!isButton && state.digests && state.digests[key]) {{
    if (digestStr(raw) !== state.digests[key]) {{
      return JSON.stringify({{ ok: false, code: 'BLIND_TOCTOU_MISMATCH', error: 'Element content changed since snapshot; re-snap and verify before storing' }});
    }}
  }}
  return JSON.stringify({{ ok: true, value: raw, tag, isButton, origin: location.origin }});
}})()"#
    )
}
