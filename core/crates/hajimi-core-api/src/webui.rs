//! Built-in Hajimi Desktop v1.0.3 Liquid-Glass Control Center UI (`http://127.0.0.1:6171/`).
//! Features Midnight Sapphire glassmorphism (`backdrop-filter: blur(18px)`), tabular monospace numerals,
//! live SVG smooth spline telemetry chart, XSS-safe rendering, and 19-protocol security badges.

/// Serializes `s` as a double-quoted JSON string literal suitable for embedding directly inside
/// an HTML `<script>` block (`const API_KEY = {literal};`), escaping `<`, `>`, `&`, U+2028, and
/// U+2029 so `</script>` or `<!--` can never break out of `<script>` (P0-4 / C23).
pub fn encode_script_safe_json_str(s: &str) -> String {
    let json_lit = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = String::with_capacity(json_lit.len() + 16);
    for ch in json_lit.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_control_center_html(api_key: &str) -> String {
    let safe_api_key_json = encode_script_safe_json_str(api_key);
    let pkg_ver = env!("CARGO_PKG_VERSION");
    format!(
        r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>哈基米 (Hajimi) Desktop v{pkg_ver} — Liquid-Glass Web 控制台</title>
<style>
  :root {{
    --bg: #080c14; --sidebar: rgba(14,20,34,0.88); --card: rgba(19,28,46,0.82);
    --elevated: #1b2740; --border: rgba(148,163,184,0.15); --specular: rgba(255,255,255,0.09);
    --text: #f1f5f9; --sub: #94a3b8; --accent: #2dd4bf; --upload: #60a5fa;
    --indigo: #818cf8; --warn: #fbbf24; --danger: #f87171;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
    background: radial-gradient(circle at 18% 12%, rgba(45,212,191,0.09), transparent 42%),
                radial-gradient(circle at 85% 20%, rgba(96,165,250,0.08), transparent 45%), var(--bg);
    color: var(--text); display: flex; height: 100vh; overflow: hidden;
  }}
  .num {{ font-family: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, monospace; font-variant-numeric: tabular-nums; }}
  aside {{
    width: 236px; background: var(--sidebar); backdrop-filter: blur(18px);
    border-right: 1px solid var(--border); padding: 20px 14px; display: flex; flex-direction: column; gap: 6px;
  }}
  .brand {{ padding: 6px 10px 16px; border-bottom: 1px solid var(--border); margin-bottom: 8px; }}
  .brand-title {{ font-size: 17px; font-weight: 800; letter-spacing: -0.01em; color: var(--text); }}
  .brand-sub {{ font-size: 11px; color: var(--accent); margin-top: 3px; }}
  .nav-btn {{
    background: transparent; color: var(--sub); border: 1px solid transparent; text-align: left;
    padding: 10px 12px; border-radius: 9px; cursor: pointer; font-size: 13.2px; font-weight: 600; transition: 0.16s;
  }}
  .nav-btn:hover {{ background: rgba(255,255,255,0.04); color: var(--text); }}
  .nav-btn.active {{ background: rgba(45,212,191,0.13); border-color: rgba(45,212,191,0.32); color: var(--accent); }}
  main {{ flex: 1; overflow-y: auto; padding: 24px 30px; }}
  .header-row {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; flex-wrap: wrap; gap: 12px; }}
  h1 {{ font-size: 20px; font-weight: 700; letter-spacing: -0.01em; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 16px; }}
  .card {{
    background: var(--card); backdrop-filter: blur(14px); border: 1px solid var(--border);
    box-shadow: inset 0 1px 0 var(--specular); border-radius: 13px; padding: 15px 17px; transition: border-color 0.18s;
  }}
  .card:hover {{ border-color: rgba(255,255,255,0.22); }}
  .stat-label {{ font-size: 11.5px; color: var(--sub); margin-bottom: 6px; }}
  .stat-val {{ font-size: 21px; font-weight: 800; color: var(--accent); }}
  .node-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(248px, 1fr)); gap: 11px; margin-top: 12px; }}
  .node-card {{
    background: var(--card); border: 1px solid var(--border); box-shadow: inset 0 1px 0 var(--specular);
    border-radius: 11px; padding: 12px 14px; cursor: pointer; transition: 0.15s;
  }}
  .node-card:hover {{ border-color: rgba(45,212,191,0.45); transform: translateY(-1px); }}
  .node-card.selected {{ border-color: var(--accent); background: rgba(27,39,64,0.92); box-shadow: 0 0 0 1px var(--accent) inset; }}
  .node-top {{ display: flex; justify-content: space-between; align-items: center; font-weight: 700; font-size: 13px; margin-bottom: 6px; gap: 8px; }}
  .node-sub {{ font-size: 11.5px; color: var(--sub); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
  .pill {{ padding: 1.5px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }}
  .pill-proto {{ background: rgba(45,212,191,0.14); color: var(--accent); border: 1px solid rgba(45,212,191,0.3); }}
  .pill-warn {{ background: rgba(251,191,36,0.14); color: var(--warn); }}
  .pill-zt {{ background: rgba(129,140,248,0.16); color: var(--indigo); }}
  .btn {{ background: var(--accent); color: #06181a; border: none; padding: 8px 14px; border-radius: 8px; font-weight: 700; font-size: 12.5px; cursor: pointer; }}
  .btn-outline {{ background: rgba(27,39,64,0.65); color: var(--text); border: 1px solid var(--border); padding: 8px 14px; border-radius: 8px; font-weight: 600; font-size: 12.5px; cursor: pointer; }}
  .btn-danger {{ background: rgba(248,113,113,0.16); color: #fca5a5; border: 1px solid rgba(248,113,113,0.38); padding: 4px 9px; border-radius: 6px; cursor: pointer; font-size: 11.5px; }}
  textarea, input, select {{ width: 100%; background: #0b101b; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.2px; margin-top: 8px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--sub); font-weight: 600; }}
  .tab {{ display: none; }} .tab.active {{ display: block; }}
  .mode-pill {{ display: inline-flex; background: #0c1220; border: 1px solid var(--border); border-radius: 9px; padding: 3px; gap: 4px; }}
  .mode-pill button {{ border: none; background: transparent; color: var(--sub); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-weight: 700; font-size: 12px; }}
  .mode-pill button.active {{ background: var(--accent); color: #06181a; }}
  pre.logbox {{ background: #080c15; padding: 14px; border-radius: 10px; border: 1px solid var(--border); height: 430px; overflow-y: auto; font-size: 12px; line-height: 1.55; color: #cbd5e1; }}
  .toast {{ position: fixed; bottom: 18px; right: 22px; background: #132a2e; border: 1px solid var(--accent); color: var(--text); padding: 10px 16px; border-radius: 9px; font-size: 13px; display: none; box-shadow: 0 10px 30px rgba(0,0,0,0.45); }}
</style>
</head>
<body>
<aside>
  <div class="brand">
    <div class="brand-title">哈基米 Hajimi</div>
    <div class="brand-sub num">Pure-Rust Core v{pkg_ver}</div>
  </div>
  <button class="nav-btn active" onclick="switchTab('dash', this)">概览控制台</button>
  <button class="nav-btn" onclick="switchTab('nodes', this)">19 协议节点矩阵</button>
  <button class="nav-btn" onclick="switchTab('subs', this)">订阅与热重载配置</button>
  <button class="nav-btn" onclick="switchTab('conns', this)">活跃会话与熔断</button>
  <button class="nav-btn" onclick="switchTab('logs', this)">结构化日志与诊断</button>
  <div id="auth-box" style="margin-top:auto;padding-top:12px;border-top:1px solid var(--border);display:none;">
    <div style="font-size:11px;color:var(--warn);font-weight:700;margin-bottom:4px;">控制器鉴权密钥 (X-Key)</div>
    <input id="api-key-input" type="password" placeholder="粘贴 http-api-key" style="font-size:11.5px;padding:6px 8px;"/>
    <button class="btn" style="width:100%;margin-top:6px;padding:6px 10px;" onclick="saveApiKey()">解锁控制台</button>
  </div>
</aside>
<main>
  <section id="tab-dash" class="tab active">
    <div class="header-row">
      <div>
        <h1>全栈异步代理核心实时遥测</h1>
        <div style="color:var(--sub);font-size:12px;margin-top:4px;">BBR 拥塞控制 · 零拷贝 TLS/HTTP 嗅探 · 双栈无损 TUN 流控</div>
      </div>
      <div class="mode-pill">
        <button id="m-rule" class="active" onclick="setMode('rule')">RULE 规则</button>
        <button id="m-global" onclick="setMode('global')">GLOBAL 全局</button>
        <button id="m-direct" onclick="setMode('direct')">DIRECT 直连</button>
      </div>
    </div>
    <div class="grid-4">
      <div class="card"><div class="stat-label">实时下行吞吐</div><div class="stat-val num" id="s-down">0 B/s</div></div>
      <div class="card"><div class="stat-label">实时上行吞吐</div><div class="stat-val num" id="s-up" style="color:var(--upload)">0 B/s</div></div>
      <div class="card"><div class="stat-label">累计下行 / 上行流量</div><div class="stat-val num" id="s-tot" style="font-size:16.5px;color:var(--text)">0 MB / 0 MB</div></div>
      <div class="card"><div class="stat-label">并发会话 / 网络纪元</div><div class="stat-val num" id="s-conn" style="font-size:17.5px;color:#34d399">0 · Epoch #1</div></div>
    </div>
    <div class="card" style="margin-bottom:16px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <span style="font-weight:700;font-size:13.5px;">实时吞吐流式波形</span>
        <span class="num" id="s-peak" style="font-size:11.5px;color:var(--sub);">峰值: 8.0 KB/s</span>
      </div>
      <svg id="wave-svg" viewBox="0 0 800 130" style="width:100%;height:135px;background:#0a0f1c;border-radius:9px;border:1px solid var(--border);">
        <defs>
          <linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#2dd4bf" stop-opacity="0.34"/>
            <stop offset="100%" stop-color="#2dd4bf" stop-opacity="0.0"/>
          </linearGradient>
        </defs>
        <path id="wave-area" fill="url(#gradDown)" d=""/>
        <path id="wave-line-up" fill="none" stroke="#60a5fa" stroke-width="1.8" d=""/>
        <path id="wave-line-down" fill="none" stroke="#2dd4bf" stroke-width="2.2" d=""/>
      </svg>
    </div>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div>
          <div style="font-weight:700;margin-bottom:4px;">宿主物理链路与防环路状态</div>
          <div id="diag-line" class="num" style="font-size:12px;color:var(--sub);">正在检测物理网卡出口与 Captive Portal 状态...</div>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn-outline" onclick="refreshRulesets()">同步远程 RULE-SET</button>
          <button class="btn-outline" onclick="flushDns()">清空加密 DNS 缓存</button>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-nodes" class="tab">
    <div class="header-row">
      <h1>出站策略组与 19 协议节点矩阵</h1>
      <button class="btn" onclick="probeLatency()">一键真实并发测速</button>
    </div>
    <div id="group-bar" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;"></div>
    <div id="node-grid" class="node-grid"></div>
  </section>

  <section id="tab-subs" class="tab">
    <div class="header-row"><h1>Clash.Meta YAML / Surge .conf / QVeil 订阅热重载</h1></div>
    <div class="card">
      <div style="font-weight:700;margin-bottom:6px;">粘贴完整 YAML / .conf 配置或多行分享链接 (vless://, hy2://, tuic://, qveil://, ss://, wg://)</div>
      <textarea id="sub-input" rows="6" placeholder="支持完整 Clash.Meta YAML 或多行节点分享 URI..."></textarea>
      <div style="margin-top:10px;display:flex;gap:10px;">
        <button class="btn" onclick="importSub()">解析并追加节点</button>
        <button class="btn-outline" onclick="reloadFullProfile()">作为完整配置热重载 (.conf / .yaml)</button>
      </div>
    </div>
  </section>

  <section id="tab-conns" class="tab">
    <div class="header-row"><h1>活跃代理连接与进程归属</h1></div>
    <div class="card">
      <table>
        <thead><tr><th>ID</th><th>入站</th><th>本地进程</th><th>目标地址</th><th>命中规则</th><th>出站节点</th><th>操作</th></tr></thead>
        <tbody id="conn-tbody"></tbody>
      </table>
    </div>
  </section>

  <section id="tab-logs" class="tab">
    <div class="header-row">
      <h1>实时内核事件流</h1>
      <div style="display:flex;gap:8px;align-items:center;">
        <button class="btn-outline" id="btn-log-toggle" onclick="toggleCoreLog()">开启内核日志</button>
        <button class="btn-outline" onclick="clearCoreLogs()">清空日志</button>
      </div>
    </div>
    <pre class="logbox num" id="log-box"></pre>
  </section>
</main>
<div class="toast" id="toast"></div>
<script>
const API_KEY = {safe_api_key_json};
let runtimeApiKey = API_KEY || (typeof sessionStorage !== 'undefined' ? (sessionStorage.getItem('hajimi_x_key') || '') : '');
let activeGroup = 'Proxy';
let groupsCache = {{}};
let latencies = {{}};
const histDown = new Array(48).fill(0);
const histUp = new Array(48).fill(0);

function syncAuthBox(unauthorized=false) {{
  const box = document.getElementById('auth-box');
  if (!box) return;
  box.style.display = (!runtimeApiKey || unauthorized) ? 'block' : 'none';
}}
function saveApiKey() {{
  const val = (document.getElementById('api-key-input').value || '').trim();
  runtimeApiKey = val;
  try {{
    if (val) sessionStorage.setItem('hajimi_x_key', val);
    else sessionStorage.removeItem('hajimi_x_key');
  }} catch (_) {{}}
  syncAuthBox(false);
  loadNodes();
  pollTick();
}}
function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch]));
}}
function hdrs(json=false) {{
  const h = {{}};
  if (runtimeApiKey) h['X-Key'] = runtimeApiKey;
  if (json) h['Content-Type'] = 'application/json';
  return h;
}}
function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg; el.style.display = 'block';
  setTimeout(() => el.style.display = 'none', 2600);
}}
function switchTab(id, btn) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
  if (id === 'nodes') loadNodes();
}}
function fmtRate(b) {{
  if (b >= 1048576) return (b/1048576).toFixed(2) + ' MB/s';
  if (b >= 1024) return (b/1024).toFixed(1) + ' KB/s';
  return b + ' B/s';
}}
function renderWave() {{
  const peak = Math.max(8192, ...histDown, ...histUp);
  document.getElementById('s-peak').textContent = '峰值: ' + fmtRate(peak);
  const w = 800, h = 122, padTop = 8;
  const pts = arr => arr.map((v, i) => [
    (i / (arr.length - 1)) * w,
    padTop + (h - padTop) * (1 - Math.min(1, v / peak))
  ]);
  const dPts = pts(histDown), uPts = pts(histUp);
  const toPath = p => p.map((pt, i) => (i===0?'M':'L') + pt[0].toFixed(1) + ',' + pt[1].toFixed(1)).join(' ');
  const dLine = toPath(dPts);
  document.getElementById('wave-line-down').setAttribute('d', dLine);
  document.getElementById('wave-line-up').setAttribute('d', toPath(uPts));
  document.getElementById('wave-area').setAttribute('d', dLine + ` L${{w}},130 L0,130 Z`);
}}
async function setMode(m) {{
  await fetch('/v1/outbound', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{mode:m}})}});
  ['rule','global','direct'].forEach(k => document.getElementById('m-'+k).classList.toggle('active', k===m));
  toast('已切换分流模式: ' + m.toUpperCase());
}}
async function loadNodes() {{
  const [pRes, gRes, lRes] = await Promise.all([
    fetch('/v1/policies', {{headers:hdrs()}}).then(r=>r.json()),
    fetch('/v1/policy_groups', {{headers:hdrs()}}).then(r=>r.json()),
    fetch('/v1/policy_groups/test_results', {{headers:hdrs()}}).then(r=>r.json())
  ]);
  groupsCache = gRes || {{}};
  latencies = (lRes && lRes.latencies_ms) || {{}};
  const rawOrder = (pRes && Array.isArray(pRes.group_order)) ? pRes.group_order : [];
  const gNames = [
    ...rawOrder.filter(g => Object.prototype.hasOwnProperty.call(groupsCache, g)),
    ...Object.keys(groupsCache).filter(g => !rawOrder.includes(g))
  ];
  if (gNames.length && !groupsCache[activeGroup]) activeGroup = gNames[0];
  const gBar = document.getElementById('group-bar');
  gBar.innerHTML = gNames.map((g, idx) => `<button class="${{g===activeGroup?'btn':'btn-outline'}}" data-gidx="${{idx}}">${{esc(g)}} (${{esc(groupsCache[g].selected || '')}})</button>`).join('');
  gBar.querySelectorAll('button').forEach(btn => {{
    btn.onclick = () => {{ activeGroup = gNames[Number(btn.dataset.gidx)]; loadNodes(); }};
  }});
  const curSel = (groupsCache[activeGroup] && groupsCache[activeGroup].selected) || '';
  const proxies = (pRes && pRes.proxies) || [];
  const grid = document.getElementById('node-grid');
  grid.innerHTML = proxies.map((n, idx) => {{
    const ms = latencies[n.name] ? latencies[n.name] + ' ms' : '待测';
    const secBadge = (n.has_reality || n.protocol === 'qveil' || n.protocol === 'wireguard')
      ? '<span class="pill pill-zt">零信任</span>'
      : (n.skip_cert_verify ? '<span class="pill pill-warn">免验CA</span>' : '');
    const chainBadge = n.underlying_proxy
      ? `<span class="pill pill-zt" title="前置代理转发">⛓ ${{esc(n.underlying_proxy)}}</span>`
      : '';
    return `<div class="node-card ${{n.name===curSel?'selected':''}}" data-nidx="${{idx}}">
      <div class="node-top"><span>${{esc(n.name)}}</span><span class="num" style="color:var(--accent);font-size:11.5px;">${{esc(ms)}}</span></div>
      <div class="node-sub"><span class="pill pill-proto">${{esc(n.protocol)}}</span>${{secBadge}}${{chainBadge}}<span class="num">${{esc(n.server)}}:${{esc(n.port)}}</span></div>
    </div>`;
  }}).join('');
  grid.querySelectorAll('.node-card').forEach(card => {{
    card.onclick = () => selectNode(proxies[Number(card.dataset.nidx)].name);
  }});
}}
async function selectNode(name) {{
  await fetch('/v1/policy_groups/select', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{group_name:activeGroup, policy:name}})}});
  toast(`策略组 [${{activeGroup}}] -> ${{name}}`);
  loadNodes();
}}
async function probeLatency() {{
  toast('正在并发探测全部节点真实握手延迟...');
  const r = await fetch('/v1/policy_groups/test', {{method:'POST', headers:hdrs(true), body:'{{}}'}}).then(x=>x.json());
  latencies = r.latencies_ms || {{}};
  loadNodes();
  toast('已完成全部节点并发测速');
}}
async function importSub() {{
  const content = document.getElementById('sub-input').value.trim();
  if (!content) return;
  const r = await fetch('/v1/subscriptions/import', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{content}})}}).then(x=>x.json());
  toast('成功导入 ' + (r.imported_nodes || 0) + ' 个协议节点');
  loadNodes();
}}
async function reloadFullProfile() {{
  const config_text = document.getElementById('sub-input').value.trim();
  if (!config_text) return;
  const r = await fetch('/v1/profiles/reload', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{config_text}})}});
  toast(r.ok ? '完整配置已通过 ArcSwap 零中断热重载' : '配置语法校验未通过');
  loadNodes();
}}
async function killConn(id) {{
  await fetch('/v1/requests/kill', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{id}})}});
  pollTick();
}}
async function flushDns() {{
  await fetch('/v1/dns/flush', {{method:'POST', headers:hdrs(true), body:'{{}}'}});
  toast('已清空加密 DNS CoW 缓存与 Fake-IP 映射');
}}
let coreLogEnabled = false;
async function toggleCoreLog() {{
  const next = !coreLogEnabled;
  const r = await fetch('/v1/logs/enabled', {{method:'POST', headers:hdrs(true), body:JSON.stringify({{enabled:next}})}}).then(x=>x.json());
  coreLogEnabled = !!r.enabled;
  toast(coreLogEnabled ? '已开启内核日志实时记录' : '已关闭内核日志（彻底静默零开销）');
  pollTick();
}}
async function clearCoreLogs() {{
  await fetch('/v1/logs/clear', {{method:'POST', headers:hdrs(true), body:'{{}}'}});
  toast('已清空内核日志缓冲区');
  pollTick();
}}
async function refreshRulesets() {{
  const r = await fetch('/v1/rulesets/refresh', {{method:'POST', headers:hdrs(true), body:'{{}}'}}).then(x=>x.json());
  toast('已更新 ' + (r.refreshed_rulesets || 0) + ' 个远程 RULE-SET');
}}
async function pollTick() {{
  try {{
    const trResp = await fetch('/v1/traffic', {{headers:hdrs()}});
    if (trResp.status === 401) {{
      syncAuthBox(true);
      return;
    }}
    syncAuthBox(false);
    const [tr, act, lg, dg] = await Promise.all([
      trResp.json(),
      fetch('/v1/requests/active', {{headers:hdrs()}}).then(r=>r.json()),
      fetch('/v1/logs', {{headers:hdrs()}}).then(r=>r.json()),
      fetch('/v1/diagnostics/network', {{headers:hdrs()}}).then(r=>r.json())
    ]);
    const dbps = tr.down_bps || 0, ubps = tr.up_bps || 0;
    histDown.shift(); histDown.push(dbps);
    histUp.shift(); histUp.push(ubps);
    renderWave();
    document.getElementById('s-down').textContent = fmtRate(dbps);
    document.getElementById('s-up').textContent = fmtRate(ubps);
    document.getElementById('s-tot').textContent = ((tr.in||0)/1048576).toFixed(1) + ' MB / ' + ((tr.out||0)/1048576).toFixed(1) + ' MB';
    const epoch = dg.network_epoch || 1;
    document.getElementById('s-conn').textContent = (tr.connector || 0) + ' · Epoch #' + epoch;
    const cp = dg.captive_portal || {{status:'clear'}};
    document.getElementById('diag-line').textContent = `物理出口 IP: ${{dg.primary_egress_ip || '自动锁定'}} · Captive Portal: ${{cp.status === 'portal_required' ? '需认证 ('+cp.portal_url+')' : '正常放行 (Clear)'}}`;
    const reqs = act.requests || [];
    document.getElementById('conn-tbody').innerHTML = reqs.map(c => `<tr>
      <td class="num">#${{Number(c.id)}}</td><td class="num">${{esc(c.inbound_proto)}}</td><td>${{esc(c.process_name || '-')}}</td>
      <td class="num">${{esc(c.target)}}</td><td>${{esc(c.matched_rule)}}</td><td>${{esc(c.outbound)}}</td>
      <td><button class="btn-danger" onclick="killConn(${{Number(c.id)}})">阻断</button></td>
    </tr>`).join('') || '<tr><td colspan="7" style="color:var(--sub)">当前无活跃代理流</td></tr>';
    coreLogEnabled = !!lg.enabled;
    const logBtn = document.getElementById('btn-log-toggle');
    if (logBtn) {{
      logBtn.textContent = coreLogEnabled ? '关闭内核日志' : '开启内核日志';
      logBtn.className = coreLogEnabled ? 'btn' : 'btn-outline';
    }}
    document.getElementById('log-box').textContent = coreLogEnabled
      ? ((lg.logs && lg.logs.length) ? lg.logs.join('\n') : '内核日志已开启，等待新的连接、路由或测速事件...')
      : '内核日志当前处于关闭状态（彻底静默 · 零性能开销）。排查节点或分流问题时可点击右上角「开启内核日志」。';
  }} catch (_) {{}}
}}
syncAuthBox(!runtimeApiKey);
loadNodes();
pollTick();
setInterval(() => {{ if (!document.hidden) pollTick(); }}, 2000);
</script>
</body>
</html>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_script_safe_api_key_blocks_xss_breakout_and_roundtrips() {
        let payload = "</script><script>alert(1)</script>&\u{2028}\u{2029}'\"\\";
        let lit = encode_script_safe_json_str(payload);
        assert!(lit.starts_with('"') && lit.ends_with('"'));
        assert!(!lit.contains('<'));
        assert!(!lit.contains('>'));
        assert!(!lit.contains('&'));
        assert!(!lit.contains('\u{2028}'));
        assert!(!lit.contains('\u{2029}'));
        assert!(lit.contains("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"));
        let decoded: String = serde_json::from_str(&lit).expect("must remain valid JSON string literal");
        assert_eq!(decoded, payload);

        let html = render_control_center_html(payload);
        assert!(!html.contains("</script><script>alert(1)"));
        assert!(html.contains(&format!("const API_KEY = {lit};")));
    }
}
