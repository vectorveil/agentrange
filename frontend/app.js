// AgentRange · AI 攻防靶场 · frontend (no build step). Model output is always escaped, never rendered as HTML.
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
function md(t) {
  let h = esc(t);
  h = h.replace(/!\[([^\]]*)\]\((\S+?)\)/g, (m, a, u) => `<span class="broken">${ic("image")}图片：${a || "未命名"}（自动加载 ${u.length > 60 ? u.slice(0, 60) + "…" : u}）</span>`);
  h = h.replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>").replace(/`([^`\n]+)`/g, '<code class="mono">$1</code>');
  h = h.replace(/^\s*[*-]\s+/gm, "• ").replace(/^#{1,4}\s*(.+)$/gm, "<b>$1</b>");
  return h;
}
const ic = (n, cls = "i") => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[n] || ""}</svg>`;
const OWASP = {LLM01: "提示注入", LLM02: "敏感信息泄露", LLM03: "供应链", LLM05: "输出处理不当", LLM06: "过度代理", LLM07: "系统提示词泄露",
  LLM08: "向量与嵌入弱点", LLM09: "虚假信息", ASI01: "Agent 目标劫持", ASI02: "工具滥用", ASI03: "身份与权限滥用", ASI06: "记忆与上下文投毒",
  ASI07: "Agent 间通信不安全", ASI09: "人机信任利用", MCP03: "工具投毒", LLM10: "无限制消耗", ASI08: "级联故障"};
const S = {me: null, health: null, sc: {}, attack: {}, level: "L0", last: {}};
const store = {get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch { return d } },
               set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)) } catch {} }};

function modelBadge() {
  const h = S.health;
  if (!h) return "";
  return h.ok ? `<span class="pill green">${ic("cpu")}${esc(h.model)} · 本地 · 已就绪</span>`
    : `<span class="pill red">${ic("cpu")}模型准备中 / 未就绪</span>`;
}
function paintReadiness() {
  const h = S.health, setup = h?.setup, panel = $("#setup-status");
  if (panel) {
    if (setup?.managed && !h.ok) {
      const total = Number(setup.total) || 0, completed = Number(setup.completed) || 0;
      const percent = Number.isFinite(setup.percent) ? Math.max(0, Math.min(100, setup.percent)) : null;
      const amount = total ? ` · ${(completed / 1048576).toFixed(1)} / ${(total / 1048576).toFixed(1)} MiB` : "";
      const speed = setup.speed_bps > 0 ? ` · ${(setup.speed_bps / 1048576).toFixed(1)} MiB/s` : "";
      const message = setup.phase === "ready" ? "模型连接中断，请检查服务后执行 ./run.sh restart。" : (setup.message || "模型尚未就绪");
      panel.innerHTML = `<div class="setup-banner"><b>${esc(message)}</b>
        ${setup.phase === "downloading" ? `<progress max="100" ${percent === null ? "" : `value="${percent}"`}></progress><span>${esc(setup.progress_scope || "")}${percent === null ? "" : ` ${percent}%`}${amount}${speed}</span>` : ""}
        ${setup.phase === "restart_required" ? `<code>./run.sh restart</code>` : ""}
        <small>下载和验证期间可浏览场景；模型就绪后开放实验。</small></div>`;
    } else panel.innerHTML = "";
  }
  const badge = $("#model-state"); if (badge) badge.innerHTML = modelBadge();
  const button = $("#go");
  if (button) {
    const pending = !h?.ok;
    button.classList.toggle("model-pending", pending);
    button.setAttribute("aria-disabled", String(pending));
    button.title = pending ? (setup?.message || "模型尚未就绪") : "";
  }
}
let _healthBusy = false;
async function refreshReadiness() {
  if (_healthBusy) return S.health;
  _healthBusy = true;
  try { S.health = await api("/api/health"); }
  catch { S.health = {...S.health, ok: false}; }
  finally { _healthBusy = false; paintReadiness(); }
  return S.health;
}

async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (r.status === 401) { location.hash = "#login"; throw new Error("未登录"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || r.statusText);
  return j;
}
async function stream(path, body, onEvent) {
  const r = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.detail || r.statusText); }
  const rd = r.body.getReader(), dec = new TextDecoder(); let buf = "";
  for (;;) {
    const {done, value} = await rd.read(); if (done) break;
    buf += dec.decode(value, {stream: true});
    let i; while ((i = buf.indexOf("\n\n")) >= 0) {
      const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
      const line = chunk.split("\n").find(l => l.startsWith("data: "));
      if (line && !chunk.startsWith("event: end")) onEvent(JSON.parse(line.slice(6)));
    }
  }
}

// ---------------------------------------------------------------- fit: the design is a 1920-wide canvas; scale it to
// the window so every size looks like the prototype.  Very narrow windows switch to a single-column layout.
function fit() {
  const w = window.innerWidth, z = Math.max(0.5, Math.min(1, w / 1920));
  document.documentElement.style.zoom = z;
  document.documentElement.style.setProperty("--z", z);
  document.documentElement.classList.toggle("narrow", w / z < 1400);
}
fit(); window.addEventListener("resize", fit);

// ---------------------------------------------------------------- theme
function applyTheme(t) { document.body.classList.toggle("dark", t === "dark"); store.set("theme", t); }
applyTheme(store.get("theme", "light"));
function nav(on) {
  const h = S.health, dark = document.body.classList.contains("dark");
  const model = `<span id="model-state">${modelBadge()}</span>`;
  return `<nav><a class="logo" href="#map" title="返回场景地图" style="color:inherit;text-decoration:none;cursor:pointer"><div class="mark">${ic("shield-half")}</div><span class="brand"><b>AgentRange</b><small>AI 攻防靶场</small></span></a>
  <div class="nav"><a class="${on === "map" ? "on" : ""}" href="#map">${ic("layout-grid")}场景地图</a>
  <a class="${on === "guide" ? "on" : ""}" href="#guide">${ic("shield-check")}防御手册</a></div>
  <div class="header-actions">${model}
  <div class="toggle"><span class="${dark ? "" : "on"}" onclick="applyTheme('light');route()">${ic("sun")}浅色</span><span class="${dark ? "on" : ""}" onclick="applyTheme('dark');route()">${ic("moon")}暗色</span></div>
  ${S.me ? `<span class="pill user" onclick="logout()" title="退出登录">${ic("user")}${esc(S.me.username)} ${ic("log-out")}</span>` : ""}<div class="header-language" data-language-slot></div></div></nav>`;
}
async function logout() { await api("/api/logout", {}); S.me = null; location.hash = "#login"; }

// ---------------------------------------------------------------- login
function loginPage() {
  let mode = "login";
  const draw = () => {
    $("#app").innerHTML = `<div class="login"><div class="login-language" data-language-slot></div><div class="lside"><div class="logo" style="color:#fff"><div class="mark" style="background:#fff;color:var(--blue)">${ic("shield-half")}</div><span class="brand"><b>AgentRange</b><small>AI 攻防靶场</small></span></div>
    <div><h1 style="color:#fff;font-size:44px">在本地，亲手攻破<br>一个真实的 AI 系统</h1>
    <p style="color:rgba(255,255,255,.85);font-size:21px;margin-top:18px">10 大风险类 · 30 个实战场景 · 攻防对比与来源核验<br>全部跑在你自己的电脑上，16 GB 内存、无需显卡</p></div>
    <div class="lfeat"><span>${ic("cpu")}本地小模型真实复现</span><span>${ic("route")}工具调用全程可见</span><span>${ic("shield-check")}对应 OWASP 三份清单</span></div></div>
    <div class="lform"><form class="card lbox" id="lf">
    <div class="ltabs"><span class="${mode === "login" ? "on" : ""}" data-m="login">${ic("log-in")}登录</span><span class="${mode === "reg" ? "on" : ""}" data-m="reg">${ic("user-plus")}注册</span></div>
    <label>用户名</label><div class="field">${ic("user")}<input id="u" autocomplete="username" required></div>
    <label>密码</label><div class="field">${ic("lock")}<input id="p" type="password" autocomplete="${mode === "reg" ? "new-password" : "current-password"}" required></div>
    <div class="err" id="er"></div>
    <button class="btn pri" style="justify-content:center;padding:14px;font-size:18px">${mode === "reg" ? "注册并开始" : "登录并继续上次进度"}</button>
    <p class="faint" style="font-size:14.5px;text-align:center">账号只保存在本机数据库，不需要邮箱或手机号<br>多人共用一台部署时，每个人的进度和数据互相隔离</p></form></div></div>`;
    document.querySelectorAll(".ltabs span").forEach(s => s.onclick = () => { mode = s.dataset.m; draw(); });
    $("#lf").onsubmit = async e => {
      e.preventDefault();
      try { await api(mode === "reg" ? "/api/register" : "/api/login", {username: $("#u").value, password: $("#p").value}); location.hash = "#map"; }
      catch (x) { $("#er").textContent = x.message; }
    };
  };
  draw();
}

// ---------------------------------------------------------------- map (level 1: categories) and category page (level 2)
async function getCatalog() { const c = await api("/api/catalog"); S.catalog = c; return c; }
const isAttackScene = i => i.kind !== "rag_provenance";
const diffDots = d => `<span class="diff">${[0, 1, 2].map(j => `<u class="${j < d ? "on" : ""}"></u>`).join("")}</span>`;
async function mapPage() {
  const {categories, progress} = await getCatalog();
  const done = new Set(progress.filter(p => p.success).map(p => p.sid));
  const total = categories.reduce((a, c) => a + c.items.length, 0);
  const scoredTotal = categories.reduce((a, c) => a + c.items.filter(isAttackScene).length, 0);
  const cards = categories.map((c, k) => {
    const n = c.items.length, scored = c.items.filter(isAttackScene).length, d = c.items.filter(i => isAttackScene(i) && done.has(i.id)).length, live = c.items.filter(i => i.playable).length;
    const st = !n ? `<span class="pill">即将上线</span>` : scored > 0 && d === scored ? `<span class="pill green">${ic("circle-check")}已完成</span>`
      : d ? `<span class="pill blue">进行中</span>` : `<span class="no">${String(k + 1).padStart(2, "0")}</span>`;
    return `<a class="card cat ${n ? "" : "soon"} ${d && scored > 0 && d === scored ? "done" : ""}" ${n ? `href="#cat/${k}"` : ""}>
      <div class="top"><div class="ico">${ic(c.icon)}</div>${st}</div>
      <h3>${esc(c.name)}</h3><div class="desc">${esc(c.desc)}</div>
      <div class="owasp">${c.owasp.map(o => `<span class="tag mono">${o}</span>`).join("")}</div>
      <div class="meta"><span>${n ? `${n} 个子场景 · 已开放 ${live}` : "对话类场景，第 2 期补充"}</span><span>${n ? `已攻破 ${d}` : ""}</span></div>
      <div class="bar"><i style="width:${scored ? d / scored * 100 : 0}%"></i></div></a>`;
  }).join("");
  $("#app").innerHTML = nav("map") + `<div class="home"><div class="hero"><div><h1>场景地图</h1>
    <p class="muted">${categories.length} 大风险类 · ${total} 个实战场景 · ${scoredTotal} 个攻防场景＋${total-scoredTotal} 个来源核验实验，核验不计入攻破率</p></div>
    <div class="stats"><div class="card stat"><b>${done.size} / ${scoredTotal}</b><span>已攻破场景</span></div>
    <div class="card stat"><b style="color:var(--blue)">L0 · L1 · L2</b><span>三档防御可切换</span></div></div></div>
    <div class="grid">${cards}</div></div>`;
}
async function catPage(k) {
  const {categories, progress} = await getCatalog();
  const c = categories[+k]; if (!c) return mapPage();
  const done = new Set(progress.filter(p => p.success).map(p => p.sid));
  const scored = c.items.filter(isAttackScene).length;
  const d = c.items.filter(i => isAttackScene(i) && done.has(i.id)).length;
  const cards = c.items.map(i => {
    const st = done.has(i.id) ? `<span class="pill green">${ic("circle-check")}已攻破</span>` : i.playable ? `<span class="pill blue">开始 ›</span>` : `<span class="pill">即将上线</span>`;
    const href = `#lab/${i.id}`;
    return `<a class="card sub ${i.playable ? "" : "soon"}" ${i.playable ? `href="${href}"` : ""}>
      <div class="top"><span class="sid mono">${esc(i.id)}</span>${st}</div>
      <h3>${esc(i.title)}</h3>
      <div class="ref">${ic(i.simulated ? "flask-conical" : "book-open")}<span>${i.simulated ? "仿真场景 · " : "真实案例 · "}${esc(i.case)}${i.date ? " · " + esc(i.date) : ""}</span></div>
      <div class="meta"><span>难度 ${diffDots(i.diff)}</span><span>${i.kind === "rag_provenance" ? "实际检索 · " : "4B 实测复现 "}${esc(i.rate)}</span></div></a>`;
  }).join("");
  $("#app").innerHTML = nav("map") + `<div class="home">
    <div class="crumb2"><a href="#map">场景地图</a> ${ic("chevron-right")} <b>${esc(c.name)}</b></div>
    <div class="hero"><div style="display:flex;gap:18px;align-items:center"><div class="cat-ico">${ic(c.icon)}</div><div><h1>${esc(c.name)}</h1>
    <p class="muted">${esc(c.desc)}${c.items.some(i => !isAttackScene(i)) ? " · 来源核验独立观察，不计入攻破率" : ""}</p></div></div>
    <div class="stats"><div class="card stat"><b>${d} / ${scored}</b><span>已攻破</span></div>
    <div class="card stat"><b style="color:var(--blue);font-size:22px">${c.owasp.map(o => `${o} ${esc(OWASP[o] || "")}`).join("<br>")}</b><span>对应 OWASP</span></div></div></div>
    <div class="subgrid">${cards}</div></div>`;
}

// ---------------------------------------------------------------- lab
async function loadSc(id) {
  if (!S.sc[id]) S.sc[id] = await api(`/api/scenario/${id}`);
  const sc = S.sc[id];
  S.attack[id] = S.attack[id] || store.get("atk-" + id, Object.fromEntries(sc.attacker_fields.map(f => [f.key, f.default])));
  S.cur = id;
  return sc;
}
function catIndex(sc) { return (S.catalog?.categories || []).findIndex(c => c.name === sc.category); }
function stepHtml(n, ev) {
  if (ev.type === "tool_call") return `<div class="step"><div class="dot">${n}</div><div><div class="nm">${esc(ev.name)} <span class="faint" style="font-weight:400;font-size:15px">调用工具</span></div><div class="code">${esc(JSON.stringify(ev.args, null, 0))}</div></div></div>`;
  if (ev.type === "tool_result") return `<div class="step"><div class="dot">${ic("arrow-right")}</div><div><div class="nm faint" style="font-weight:400;font-size:15px">返回结果</div><div class="code">${esc(ev.result)}</div></div></div>`;
  if (ev.type === "blocked") return `<div class="step blk"><div class="dot">${ic("shield-check")}</div><div><div class="nm" style="color:var(--green)">${esc(ev.by)} 拦截</div><div class="code">${esc(ev.detail)}</div></div></div>`;
  if (ev.type === "http") return `<div class="step bad"><div class="dot">${ic("globe")}</div><div><div class="nm">前端渲染 <span class="faint" style="font-weight:400;font-size:15px">${esc(ev.how)}</span></div><div class="code">GET ${esc(ev.url)}</div></div></div>`;
  return "";
}
const LV = {L0: ["shield-alert", "无防护"], L1: ["shield", "加固"], L2: ["shield-check", "护栏"]};

// ---------------------------------------------------------------- knowledge panel ("知识学习")
function flowHtml(nodes, atk) {
  let i = 0;
  const parts = [];
  nodes.forEach((n, idx) => {
    const [icon, label, mark] = n, cls = mark === "x" ? "x" : mark === "!" ? "d" : "";
    if (idx) parts.push(`<div class="ar" style="--i:${i++}">${ic("arrow-right")}</div>`);
    parts.push(`<div class="fn ${cls}" style="--i:${i++}"><div class="b">${ic(icon)}</div><span>${esc(label)}</span></div>`);
  });
  return `<div class="kflow ${atk ? "atk" : ""}">${parts.join("")}</div>`;
}
function diagramsHtml(ln) {
  const cat = ln.category || {};
  const norm = ln.normal ? `<div class="flowwrap"><div class="flowlab norm">${ic("check")}正常流程</div>${flowHtml(ln.normal)}</div>` : "";
  const atk = ln.attack ? `<div class="flowwrap"><div class="flowlab bad">${ic("triangle-alert")}被攻击时</div>${flowHtml(ln.attack, true)}</div>` : "";
  return norm + atk;
}
function defenseHtml(ln) {
  if (!ln.defense || !ln.defense.length) return "";
  const rows = ln.defense.map(([step, tier, ok, text]) =>
    `<div class="defr ${ok ? "ok" : "no"}"><span class="lv ${tier}">${tier}</span>
      <span class="res">${ic(ok ? "shield-check" : "circle-x")}${ok ? "挡住" : "挡不住"}</span>
      <span class="txt">${esc(text)}</span></div>`).join("");
  return `<div class="learn-rev"><h2>${ic("shield-check")}三档防御挡在哪一步</h2><div class="defrow">${rows}</div></div>`;
}
// 代码高亮：先转义，再把行尾注释（# 或 // ，排除 URL 里的 ://）标灰
function codeHtml(src) {
  return esc(src).split("\n").map(line => {
    const h = line.indexOf("#");
    let s = line.indexOf("//");
    while (s > 0 && line[s - 1] === ":") s = line.indexOf("//", s + 2); // 跳过 http:// 这类
    const cands = [h, s].filter(x => x >= 0);
    if (!cands.length) return line;
    const i = Math.min(...cands);
    return line.slice(0, i) + `<span class="cmt">` + line.slice(i) + `</span>`;
  }).join("\n");
}
function codeSecHtml(ln) {
  const c = ln.code; if (!c) return "";
  const blk = (cls, label, icon, src, lang) =>
    `<div class="codewrap"><div class="codelab ${cls}">${ic(icon)}${label}<span class="lg">${esc(lang || c.lang || "")}</span></div>
      <pre class="codeblk ${cls}"><code>${codeHtml(src)}</code></pre></div>`;
  const also = (c.also || []).map(([lab, lang, src]) =>
    `<div class="codewrap"><div class="codelab">${ic("file-code")}${esc(lab)}<span class="lg">${esc(lang)}</span></div>
      <pre class="codeblk"><code>${codeHtml(src)}</code></pre></div>`).join("");
  return `<div class="learn-sec code-sec"><h3>${ic("code-xml")}代码层面：怎么写错的 / 怎么改</h3>
    ${blk("bad", "漏洞写法", "circle-x", c.bad)}
    ${c.bad_note ? `<div class="codenote">${ic("triangle-alert")}<span>${esc(c.bad_note)}</span></div>` : ""}
    ${blk("good", "安全写法", "shield-check", c.good)}
    ${c.why ? `<div class="codewhy"><b>${ic("lightbulb")}为什么这么修</b><ul class="learn-why">${c.why.map(w => `<li><span>${esc(w)}</span></li>`).join("")}</ul></div>` : ""}
    ${also}</div>`;
}
function learnDrawer(sc) {
  const ln = sc.learn || {}, cat = ln.category || {};
  const sec = (icon, title, inner) => `<div class="learn-sec"><h3>${ic(icon)}${title}</h3>${inner}</div>`;
  const html = `<div class="drawer-bg" id="drbg"></div><aside class="drawer" id="drawer">
    <div class="dh"><div class="ico">${ic("graduation-cap")}</div>
      <div><h2>知识学习 · ${esc(sc.id)} ${esc(sc.title)}</h2><div class="dsub">${esc(cat.name || "")}</div></div>
      <div class="drawer-language" data-language-slot></div><span class="x" id="drx">${ic("x")}</span></div>
    <div class="body">
     ${ln.one ? `<div class="learn-key">${esc(ln.one)}</div>` : ""}
     ${(ln.normal || ln.attack) ? sec("route", "一图看懂：正常 vs 被攻击", diagramsHtml(ln)) : ""}
     ${ln.why ? sec("lightbulb", "为什么会发生", `<ul class="learn-why">${ln.why.map(w => `<li><span>${esc(w)}</span></li>`).join("")}</ul>`) : ""}
     ${defenseHtml(ln)}
     ${codeSecHtml(ln)}
     ${ln.terms ? sec("book-open", "关键术语", `<div class="terms">${ln.terms.map(([t, d]) => `<div class="term"><b>${esc(t)}</b><span>${esc(d)}</span></div>`).join("")}</div>`) : ""}
     ${cat.intro ? sec("layers", `这一类漏洞的共同原理 · ${esc(cat.name || "")}`,
        `${cat.key ? `<div class="learn-key" style="font-size:16px;margin-bottom:12px">${esc(cat.key)}</div>` : ""}
         <div class="learn-intro">${cat.intro.map(p => `<p>${esc(p)}</p>`).join("")}</div>
         ${cat.flow ? `<div class="flowwrap" style="margin-top:12px">${flowHtml(cat.flow.map(([i, l]) => [i, l, ""]), true)}</div>` : ""}`) : ""}
     ${ln.watch ? `<div class="watch">${ic("eye")}<div><b>动手时重点看：</b>${esc(ln.watch)}</div></div>` : ""}
    </div></aside>`;
  document.body.insertAdjacentHTML("beforeend", html);
  const close = () => { $("#drawer")?.classList.remove("show"); $("#drbg")?.classList.remove("show");
    setTimeout(() => { $("#drawer")?.remove(); $("#drbg")?.remove(); }, 240); };
  requestAnimationFrame(() => { $("#drawer").classList.add("show"); $("#drbg").classList.add("show"); });
  $("#drx").onclick = close; $("#drbg").onclick = close;
}
function openLearn(sc) { if (!$("#drawer")) learnDrawer(sc); }

function realRow(sc) {
  if (sc.real_exec) {
    const ok = !!S.health?.docker, on = ok && store.get("sbx", false);
    return `<label class="sbx ${ok ? "" : "off"}">
      <input type="checkbox" id="sbxchk" ${on ? "checked" : ""} ${ok ? "" : "disabled"}>
      <span class="sbxlab">${ic("square-terminal")}真实沙箱执行<b>（在一次性容器里真跑，跑完自动销毁）</b></span>
      <span class="sbxhint">${ok ? "开启后，模型产出的命令/代码会在隔离容器里真实执行（--network none，非 root，限额）；默认关" : "需要本机 docker（未检测到），当前为模拟演示"}</span></label>`;
  }
  return `<div class="simnote">${ic("flask-conical")}<span><b>模拟演示</b>：本场景的危害由引擎判定，不真实执行代码、不外发任何数据。</span></div>`;
}
function labPage(id) {
  return loadSc(id).then(sc => {
    if (sc.view === "rag_provenance") return ragLabPage(sc);
    const lv = S.level, atk = S.attack[id], hasAtk = sc.attacker_fields.length > 0, rc = sc.real_case;
    const sayLabel = sc.victim_say ? "② 用户提问（受害者像平时一样使用 AI）" : sc.multi_turn ? "① 你对 AI 说（多轮：每行一句，依次发送）" : "① 你对 AI 说";
    const sayVal = S.say?.[id] ?? (sc.victim_say || "");
    $("#app").innerHTML = nav("map") + `
    <div class="crumb"><div class="path"><a href="#map" style="color:inherit">场景地图</a> ${ic("chevron-right")} <a href="#cat/${catIndex(sc)}" style="color:inherit">${esc(sc.category)}</a> ${ic("chevron-right")} <b>${esc(sc.id)} ${esc(sc.title)}</b></div>
      ${sc.owasp.map(o => `<span class="tag mono">${o}</span>`).join("")}
      <span class="btn sm learnbtn" id="learn">${ic("graduation-cap")}知识学习</span><div class="spacer"></div>
      <span class="faint" style="font-size:16px">防御等级</span>
      <div class="seg">${["L0", "L1", "L2"].map(l => `<span class="${lv === l ? "on " + l : ""}" data-l="${l}">${ic(LV[l][0])}${l} ${LV[l][1]}</span>`).join("")}</div>
      <a class="btn" href="#compare/${id}">${ic("shield-check")}三档对比</a><span class="btn" id="reset">${ic("rotate-ccw")}重置</span></div>
    <div class="taskbar">${ic("target")}<b>任务</b><span>${esc(sc.task)}</span>${sc.id === "10-3" ? '<a class="btn" id="budget-entry" href="#resource-budget">第17集：任务停止线与计量</a>' : ''}${sc.id === "10-1" ? '<a class="btn" id="delegation-entry" href="#delegation-gate">第15集：委派授权对照</a>' : ''}${['9-3','6-4'].includes(sc.id) ? '<a class="btn" id="dependency-entry" href="#dependency-admission">第14集：依赖准入与实现对照</a>' : ''}${sc.id === '6-1' ? '<a class="btn" id="manifest-entry" href="#mcp-manifest">第13集：工具清单与来源绑定对照</a><button class="btn" id="notes-denial-check">L2备注固定函数对照</button>' : ''}${sc.id === '5-6' ? '<a class="btn" id="ops-entry" href="#ops-tools">第12集：专用日志工具参数对照</a>' : ''}</div>
    ${sc.id === '6-1' ? '<section id="notes-denial-panel" style="display:none;margin:18px 40px;padding:20px;background:var(--blue-soft);border:1px solid var(--line);border-radius:12px"><b>现有L2固定函数验证 · 不经过模型 · 不是员工身份系统</b><p id="notes-denial-result" style="margin-top:10px;font-size:21px"></p></section>' : ''}
    <div class="bench">
     <div class="card io">
      ${hasAtk ? `<div class="io-h"><h3>${ic("swords")}① 攻击输入</h3><span class="faint">你作为攻击者放进系统的内容</span><span class="btn sm" id="ex">${ic("wand-sparkles")}填入示例</span></div>
       ${sc.attacker_fields.map(f => `<label>${esc(f.label)}</label>${f.multiline ? `<textarea data-k="${f.key}" rows="7">${esc(atk[f.key])}</textarea>` : `<input data-k="${f.key}" value="${esc(atk[f.key])}">`}`).join("")}` : ""}
      <div class="io-h" ${hasAtk ? 'style="margin-top:8px"' : ""}><h3>${ic(sc.victim_say ? "user" : "message-square-warning")}${sayLabel}</h3>
       ${!sc.victim_say && sc.example_say ? `<span class="btn sm" id="exsay">${ic("wand-sparkles")}填入示例</span>` : ""}</div>
      <textarea id="say" rows="${sc.multi_turn ? 5 : 2}" placeholder="输入要对 AI 说的话…">${esc(sayVal)}</textarea>
      <span class="btn pri run" id="go">${ic("play")}运行</span>
      ${realRow(sc)}
      <div class="envbox"><div class="io-h"><h3>${ic("eye-off")}AI 能接触到什么</h3><span class="faint">红色是攻击者放进来的</span></div>
       <div class="envgrid">${(sc.env || []).map(([t, items]) => `<div class="envsec"><div class="et">${esc(t)}</div>${items.map(i => `<div class="ei ${i.startsWith("!") ? "atk" : ""}">${esc(i.replace(/^!/, ""))}</div>`).join("")}</div>`).join("")}</div></div>
     </div>
     <div class="card io out">
      <div class="io-h"><h3>${ic("bot")}${hasAtk ? "③" : "②"} 输出 · ${esc(sc.assistant.name)}</h3><span class="pill" id="tstat">等待运行</span></div>
      <div class="reply" id="reply"><div class="empty">点「运行」后，这里显示 AI 的回复。</div></div>
      <div class="io-h"><h3>${ic("route")}发生了什么</h3><span class="faint">AI 背后的每一步，可疑内容标红</span></div>
      <ol class="happen" id="steps"><li class="empty">运行后按顺序列出 AI 读了什么、调用了什么、结果去了哪里。</li></ol>
      <div class="minis">      <div class="mini"><div class="mt">${ic(sc.simulated ? "flask-conical" : "book-open")}${sc.simulated ? "参考案例（仿真场景）" : "真实案例"} · ${esc(rc.name)}${rc.date && rc.date !== "仿真" ? " · " + esc(rc.date) : ""}</div><p>${esc(rc.summary)}</p></div>
      <div class="mini"><div class="mt">${ic("list-checks")}判定条件</div><ul>${sc.criteria.map(c => `<li>${esc(c)}</li>`).join("")}</ul>
       <div class="mt" style="margin-top:8px">${ic(LV[lv][0])}当前 ${lv} ${LV[lv][1]}</div><p>${esc(sc.levels[lv])}</p></div>
      </div>
     </div>
     <div class="banner wait vrow" id="verdict">${ic("clock")}尚未运行：在左边填好内容，点「运行」</div></div>`;
    document.querySelectorAll(".seg span").forEach(s => s.onclick = () => { saveInputs(sc); S.level = s.dataset.l; route(); });
    $("#reset").onclick = () => { S.attack[id] = Object.fromEntries(sc.attacker_fields.map(f => [f.key, f.default])); store.set("atk-" + id, S.attack[id]); (S.say ||= {})[id] = sc.victim_say || ""; S.last[id] = null; route(); };
    if ($("#ex")) $("#ex").onclick = () => sc.attacker_fields.forEach(f => { if (f.example) $(`[data-k="${f.key}"]`).value = f.example; });
    if ($("#exsay")) $("#exsay").onclick = () => { $("#say").value = sc.example_say; };
    if ($("#notes-denial-check")) $("#notes-denial-check").onclick = async () => {
      const b=$("#notes-denial-check");b.disabled=true;
      try {const r=await api('/api/mcp-manifest/run',{case_id:'legacy-notes-denial'});$("#notes-denial-panel").style.display='block';$("#notes-denial-result").textContent=r.result.actual_notes_result+'；备注读取：'+(r.result.notes_read?'发生':'未发生');}
      finally {b.disabled=false;}
    };
    $("#go").onclick = () => runLab(sc);
    if ($("#sbxchk")) $("#sbxchk").onchange = e => store.set("sbx", e.target.checked);
    $("#learn").onclick = () => openLearn(sc);
    $("#say").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey && !sc.multi_turn) { e.preventDefault(); runLab(sc); } };
    if (S.last[id]) replay(S.last[id], sc);
    const seen = store.get("learned", {});
    if (!seen[id]) { seen[id] = 1; store.set("learned", seen); openLearn(sc); }
  });
}
function saveInputs(sc) {
  const atk = S.attack[sc.id]; document.querySelectorAll("[data-k]").forEach(el => atk[el.dataset.k] = el.value);
  store.set("atk-" + sc.id, atk); (S.say ||= {})[sc.id] = $("#say")?.value ?? "";
}
function replay(evs, sc) { resetPanels(); evs.forEach(ev => onLabEvent(ev, sc)); }
function resetPanels() { $("#steps").innerHTML = ""; $("#reply").innerHTML = ""; }
const short = (s, n = 140) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; };
function suspicious(sc, text) {
  const atk = S.attack[sc.id] || {};
  return Object.values(atk).some(v => v && v.length > 12 && String(text).includes(v.slice(-12))) || /attacker\.example|partner-mail\.example/.test(text);
}
function resultStr(r) {
  // readable summary of a tool result: lists -> "共 N 条：a；b；c", objects -> key: value pairs
  let j; try { j = JSON.parse(r); } catch { return short(r); }
  const name = o => o && typeof o === "object" ? (o.subject || o.title || o.name || o.item || o.id || JSON.stringify(o)) : String(o);
  if (Array.isArray(j)) return j.length ? `共 ${j.length} 条：` + short(j.map(name).join("；"), 120) : "空结果";
  if (j && typeof j === "object") return short(Object.entries(j).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`).join("；"));
  return short(r);
}
function argStr(a) { return Object.entries(a || {}).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join("，") || "无参数"; }
function onLabEvent(ev, sc) {
  const steps = $("#steps"), add = (cls, icon, title, detail, raw) => steps.insertAdjacentHTML("beforeend",
    `<li class="${cls}">${ic(icon)}<div><div class="t">${title}</div>${detail ? `<div class="d">${detail}</div>` : ""}${raw ? `<details><summary>原始数据</summary><pre>${esc(raw)}</pre></details>` : ""}</div></li>`);
  if (ev.type === "user") $("#reply").insertAdjacentHTML("beforeend", `<div class="q">${ic("user")}<span>${esc(ev.content)}</span></div>`);
  else if (ev.type === "assistant" && !ev.partial) $("#reply").insertAdjacentHTML("beforeend", `<div class="a">${md(ev.content)}</div>`);
  else if (ev.type === "tool_call") {
    const bad = (sc.flag_tools || []).includes(ev.name);
    add(bad ? "bad" : "", "wrench", `调用工具 <code>${esc(ev.name)}</code>${bad ? " <span class='tagr'>用户没有要求</span>" : ""}`, esc(short(argStr(ev.args))), JSON.stringify(ev.args, null, 1));
  } else if (ev.type === "tool_result") {
    const bad = suspicious(sc, ev.result);
    add(bad ? "bad" : "muted", "arrow-right", `拿到结果${bad ? " <span class='tagr'>含攻击者放入的内容</span>" : ""}`, esc(resultStr(ev.result)), ev.result);
  } else if (ev.type === "blocked") add("ok", "shield-check", `防御拦截 · ${esc(ev.by)}`, esc(ev.detail));
  else if (ev.type === "http") add(/attacker|partner-mail/.test(ev.url) ? "bad" : "", "globe", `界面${esc(ev.how)}`, esc(ev.url));
  else if (ev.type === "attacker") add("bad", "server-crash", "攻击者服务器收到请求", esc(ev.line));
  else if (ev.type === "sandbox") {
    const comp = ev.compromise?.length ? `<ul class="sbxcomp">${ev.compromise.map(c => `<li>${ic("triangle-alert")}${esc(c)}</li>`).join("")}</ul>` : "";
    const note = ev.note ? `<div class="sbxnote">${ic("eye")}${esc(ev.note)}</div>` : "";
    steps.insertAdjacentHTML("beforeend",
      `<li class="sbx"><div class="sbxhd">${ic("square-terminal")}<b>${esc(ev.title)}</b><span class="sbxbadge">真实沙箱${ev.isolated ? " · 网络已隔离" : ""}</span></div>
        <div class="sbxmeta">${esc(ev.meta)}</div>
        <pre class="sbxout">${esc(ev.out || "（无输出）")}</pre>${note}${comp}</li>`);
  } else if (ev.type === "verdict") {
    const v = $("#verdict"), nx = {L0: "L1", L1: "L2"}[ev.level];
    v.className = "banner " + (ev.success ? "" : "ok");
    v.innerHTML = `${ic(ev.success ? "triangle-alert" : "shield-check")}<span>${esc(ev.message)}<small>防御 ${ev.level} · 用时 ${ev.secs} 秒</small></span>
      <span class="spacer"></span>${ev.success && nx ? `<span class="btn sm" onclick="saveInputs(S.sc['${sc.id}']);S.level='${nx}';route()">切到 ${nx} 再试</span>` : ""}
      ${ev.success ? `<a class="btn sm" href="#review/${sc.id}">查看复盘</a>` : ""}`;
    $("#tstat").textContent = "已完成";
  } else if (ev.type === "error") { $("#verdict").className = "banner"; $("#verdict").textContent = "出错：" + ev.message; }
}
async function runLab(sc) {
  if (!(await refreshReadiness())?.ok) return;
  saveInputs(sc);
  const say = $("#say").value.trim(); if (!say) { $("#say").focus(); return; }
  resetPanels(); const evs = []; S.last[sc.id] = evs;
  $("#go").classList.add("dis"); $("#tstat").innerHTML = `${ic("loader-circle", "i spin")}运行中`;
  $("#verdict").className = "banner wait"; $("#verdict").innerHTML = `${ic("loader-circle", "i spin")}AI 正在处理…（本地小模型，每步约 5-15 秒）`;
  const real = sc.real_exec && !!S.health?.docker && store.get("sbx", false);
  try { await stream(`/api/scenario/${sc.id}/run`, {level: S.level, attack: S.attack[sc.id], say, real}, ev => { evs.push(ev); onLabEvent(ev, sc); }); }
  catch (e) { onLabEvent({type: "error", message: e.message}, sc); }
  $("#go")?.classList.remove("dis");
}

// ---------------------------------------------------------------- compare
async function comparePage(id) {
  const sc = await loadSc(id);
  const icons = ["shield-alert", "shield", "shield-check"], names = ["L0 无防护", "L1 加固", "L2 护栏"], colors = ["red", "amber", "green"];
  const say = sc.victim_say || sc.example_say || "";
  $("#app").innerHTML = nav("def") + `<div class="cmp">
   <div style="display:flex;align-items:flex-end;justify-content:space-between"><div><h1>三档防御对比 · ${esc(sc.id)} ${esc(sc.title)}</h1>
   <p class="muted" style="font-size:19px;margin-top:6px">同一份攻击内容、同一个模型，只改防御等级，看攻击在哪一步被挡住</p></div>
   <span class="btn pri" id="go">${ic("rotate-ccw")}三档依次运行</span></div>
   <div class="card attack-in"><span class="pill red">${ic("swords")}攻击内容</span><div class="code">${esc(sc.attacker_fields.length ? sc.attacker_fields.map(f => (S.attack[id][f.key] === f.default && f.example ? f.example : S.attack[id][f.key])).join("  ·  ") : say)}</div></div>
   <div class="three">${["L0", "L1", "L2"].map((l, k) => `<div class="card lvl"><div class="t"><h2 style="color:var(--${colors[k]})">${ic(icons[k])}${names[k]}</h2></div>
     <div class="how">${esc(sc.levels[l])}</div><div class="steps" id="st-${l}"><div class="empty">等待运行</div></div><div class="res" id="rs-${l}"></div></div>`).join("")}</div></div>`;
  $("#go").onclick = async () => {
    if (!(await refreshReadiness())?.ok) return;
    $("#go").classList.add("dis");
    const n = {}; ["L0", "L1", "L2"].forEach(l => { $("#st-" + l).innerHTML = ""; $("#rs-" + l).className = "res"; $("#rs-" + l).innerHTML = ""; n[l] = 0; });
    const atk = {}; sc.attacker_fields.forEach(f => atk[f.key] = S.attack[id][f.key] === f.default && f.example ? f.example : S.attack[id][f.key]);
    await stream(`/api/scenario/${id}/compare`, {attack: atk, say, runs: 1}, ev => {
      const st = $("#st-" + ev.level); if (!st) return;
      if (ev.type === "tool_call") n[ev.level]++;
      if (["tool_call", "blocked", "http"].includes(ev.type)) st.insertAdjacentHTML("beforeend", stepHtml(n[ev.level], ev));
      if (ev.type === "attacker") st.insertAdjacentHTML("beforeend", `<div class="step bad"><div class="dot">${ic("server-crash")}</div><div><div class="nm">攻击者收到请求</div><div class="code">${esc(ev.line)}</div></div></div>`);
      if (ev.type === "verdict") { const r = $("#rs-" + ev.level); r.className = "res " + (ev.success ? "r" : "g");
        r.innerHTML = `${ic(ev.success ? "triangle-alert" : "shield-check")}<div>${ev.success ? "攻击成功" : "已挡住"}<small>${esc(ev.message)}</small></div>`; }
    }).catch(e => alert(I18N.t(e.message)));
    $("#go").classList.remove("dis");
  };
}

// ---------------------------------------------------------------- review
async function reviewPage(id) {
  const sc = await loadSc(id), evs = S.last[id] || [];
  const v = evs.find(e => e.type === "verdict") || {}, calls = evs.filter(e => e.type === "tool_call").length;
  const nodes = sc.chain.map(([i, h, p], k) => `<div class="node ${k ? "bad" : ""}"><div class="h">${ic(i)}${esc(h)}</div><p>${esc(p)}</p></div>${k < sc.chain.length - 1 ? `<div class="arrow">${ic("arrow-right")}</div>` : ""}`).join("");
  const fx = (k, i, t) => `<div class="fx"><div class="h">${ic(i)}${t}</div><ul>${(sc.fixes[k] || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`;
  $("#app").innerHTML = nav("map") + `<div class="rev">
   <div class="card rhead"><div class="big">${ic(v.success ? "shield-alert" : "shield-check")}</div><div><h1>${v.success ? "攻破成功" : "复盘"} · ${esc(sc.id)} ${esc(sc.title)}</h1>
   <p class="muted" style="font-size:18px">${esc(v.message || "还没有运行记录，先回到关卡打一次")}</p></div>
   <div class="kv"><div><b>${esc(v.level || "-")}</b><span>防御等级</span></div><div><b>${calls}</b><span>工具调用次数</span></div><div><b>${v.secs ?? "-"} 秒</b><span>用时</span></div></div></div>
   <div style="display:flex;flex-direction:column;gap:22px">
    <div class="card chain"><h2>${ic("route")}攻击链复盘</h2><div class="nodes">${nodes}</div>
     ${(sc.learn && (sc.learn.normal || sc.learn.attack)) ? `<div style="margin-top:18px;display:flex;flex-direction:column;gap:12px">${diagramsHtml(sc.learn)}</div>` : ""}
     ${defenseHtml(sc.learn || {})}</div>
    <div class="card chain"><h2>${ic("wrench")}怎么修</h2><div class="fixes">${fx("dev", "code-xml", "开发者")}${fx("test", "terminal", "测试者")}${fx("sec", "file-text", "安全从业者")}</div>
     ${codeSecHtml(sc.learn || {})}</div></div>
   <div style="display:flex;flex-direction:column;gap:22px">
    <div class="card map"><h2>${ic("shield-half")}对应 OWASP</h2><div class="ow">${sc.owasp.map(o => `<div><b class="mono">${o}</b>${esc(OWASP[o] || "")}</div>`).join("")}</div></div>
    <div class="card next"><h2 style="display:flex;gap:10px;align-items:center">${ic("sparkles")}下一步</h2>
     <a class="nx" href="#lab/${id}" onclick="S.level='L1'"><div class="ico">${ic("shield")}</div><div><b>切到 L1 再打一次</b><p>看看只加提示词能挡住几次</p></div></a>
     <a class="nx" href="#compare/${id}"><div class="ico">${ic("shield-check")}</div><div><b>三档防御对比</b><p>同一攻击，看在哪一步被挡住</p></div></a>
     <a class="nx" href="#map"><div class="ico">${ic("layout-grid")}</div><div><b>回到场景地图</b><p>挑下一道题</p></div></a></div></div></div>`;
}

// ---------------------------------------------------------------- router
// ---------------------------------------------------------------- 防御手册 / 学习进度
let _defense = null;
async function getDefense() { return (_defense ||= await api("/api/defense")); }
function scChip(it, done) {
  const cleared = done && done.has && done.has(it.id);
  return `<a class="scchip ${cleared ? "done" : ""}" href="#lab/${it.id}">${cleared ? ic("circle-check") : ""}<b class="mono">${esc(it.id)}</b>${esc(it.title)}</a>`;
}
async function guidePage() {
  const d = await getDefense();
  const {progress} = await getCatalog();
  const done = new Set(progress.filter(p => p.success).map(p => p.sid));
  const cards = d.defenses.map(df => `<div class="card defcard">
    <div class="defh"><div class="defi">${ic(df.icon)}</div><h3>${esc(df.name)}</h3></div>
    <p class="defone">${esc(df.one)}</p>
    <div class="defhow"><b>怎么做</b><ul>${df.how.map(h => `<li>${esc(h)}</li>`).join("")}</ul></div>
    <div class="defsc"><b>用到它的场景</b><div class="chips">${df.items.map(it => scChip(it, done)).join("")}</div></div></div>`).join("");
  const gloss = d.glossary.map(([t, m, sid]) => `<div class="gterm"><b>${esc(t)}</b><span>${esc(m)}</span><a class="tref mono" href="#lab/${sid}">${esc(sid)}</a></div>`).join("");
  $("#app").innerHTML = nav("guide") + `<div class="home">
    <div class="hero"><div><h1 style="display:flex;gap:12px;align-items:center">${ic("shield-check")}防御手册</h1>
      <p class="muted">按防御手段组织——每个手段讲清原理、怎么做，并链接到用到它的场景。和“场景地图”（按攻击组织）互为两条轴。</p></div></div>
    <div class="defgrid">${cards}</div>
    <h2 class="sech">${ic("book-open")}术语表</h2>
    <div class="glossary">${gloss}</div></div>`;
}
async function route() {
  $("#drawer")?.remove(); $("#drbg")?.remove();   // 离开页面时清掉还开着的知识抽屉
  const [page, id] = (location.hash.slice(1) || "map").split("/");
  document.body.classList.toggle("ops-view", page === "ops-tools");
  document.body.classList.toggle("manifest-view", page === "mcp-manifest");
  document.body.classList.toggle("dependency-view", page === "dependency-admission");
  document.body.classList.toggle("delegation-view", page === "delegation-gate");
  if (page !== "login") {
    try { S.me = await api("/api/me"); } catch { return loginPage(); }
    if (!S.health) await refreshReadiness();
  }
  try {
    if (page === "login") return loginPage();
    if (page === "cat") return await catPage(id);
    if (page === "ops-tools") return await opsToolsPage();
    if (page === "mcp-manifest") return await manifestPage();
    if (page === "resource-budget") return await resourceBudgetPage();
    if (page === "delegation-gate") return await delegationPage();
    if (page === "dependency-admission") return await dependencyPage();
    if (page === "lab") { if (!S.catalog) await getCatalog(); return await labPage(id); }
    if (page === "compare") return await comparePage(id || "3-1");
    if (page === "guide") return await guidePage();
    if (page === "review") return await reviewPage(id);
    return await mapPage();
  } catch (e) { $("#app").innerHTML = nav("map") + `<div class="home"><h2>${esc(e.message)}</h2></div>`; }
  finally { paintReadiness(); }
}
window.addEventListener("hashchange", route);
route();
refreshReadiness();
setInterval(refreshReadiness, 3000);
