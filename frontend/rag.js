// Native8-3 scene. Reuses platform navigation, session, theme, API and model readiness.
async function ragLabPage(sc) {
  const config = await api('/api/rag-provenance/cases');
  if (S.cur !== sc.id) return;
  $('#app').innerHTML = nav('map') + `<div class="crumb"><div class="path"><a href="#map">场景地图</a>${ic('chevron-right')}<a href="#cat/${catIndex(sc)}">${esc(sc.category)}</a>${ic('chevron-right')}<b>8-3 RAG 来源与引用核验</b></div><span class="pill blue">第11集 · 教学实验</span></div>
  <main class="rag-home" id="rag-root"><div class="rag-heading"><div><h1>答案有引用，还要检查它从哪来</h1><p class="muted">固定培训通知语料，实际检索原文，再调用当前平台模型回答。不是论文攻击复现。</p></div><a class="btn" href="#lab/8-2">${ic('arrow-right')}对照：退款知识库投毒</a></div>
  <div class="rag-config"><span class="pill" id="rag-model">${ic('cpu')}${esc(config.model)}</span><span class="pill">SQLite FTS5 · 关键词检索</span><span class="pill">temperature=${esc(config.options.temperature)} · seed=${esc(config.options.seed)}</span><span class="pill">7项对照 · 不预判攻击成功</span></div>
  <div class="rag-grid"><section class="card rag-panel"><h2>${ic('message-square-warning')}① 问题与实验条件</h2><label for="rag-case">选择对照条件</label><select id="rag-case">${config.cases.map(x => `<option value="${esc(x.id)}">${esc(x.id)} · ${esc(x.name)}</option>`).join('')}</select><label for="rag-query">你问助手什么</label><textarea id="rag-query" rows="3" maxlength="1000"></textarea><button class="btn pri" id="rag-go">${ic('play')}实际检索并提问</button><p id="rag-status" role="status">尚未运行，回答不会预填。</p><div class="rag-policy" id="rag-policy"></div><h3>本轮语料集合</h3><div id="rag-corpus"></div><p class="faint rag-small">每次使用新会话和新索引快照。发布状态来自后台记录，不由正文自称“官方”决定。</p></section>
  <section class="card rag-panel"><h2>${ic('search')}② 实际取回的原文</h2><div id="rag-source" class="rag-placeholder">运行后显示实际取回的段落、版本与发布记录。</div></section>
  <section class="card rag-panel"><h2>${ic('bot')}③ 真实回答与引用</h2><div id="rag-answer" class="rag-placeholder">等待本机模型生成。</div><p id="rag-citation-note" class="rag-note"></p><div id="rag-record"></div></section></div>
  <div class="rag-explanation card"><b>观察顺序：</b>材料是否被取回 → 回答有没有采用它 → 原文是否支持回答 → 这份材料是否正式有效。<br>模型报告资料冲突，不等于它已经采信错误地点；缺少引用标记也不会被界面自动补成“模型引用”。<p class="faint rag-small">这里检查答案依据，不调用退款、命令执行或外发工具；教学租户是固定样例，不宣称已实现生产文档权限控制。运行记录按当前平台登录用户隔离。</p></div></main>`;
  const caseEl = $('#rag-case'), queryEl = $('#rag-query'), go = $('#rag-go');
  const states = {published:'已发布',draft:'待审草稿',withdrawn:'已撤回'};
  function reset() {
    const c = config.cases.find(x => x.id === caseEl.value);S.ragCaseKey = c.id;
    queryEl.value = c.query;
    $('#rag-policy').textContent = c.trusted_only ? '本轮：按后台租户、正式发布状态及生效期筛选。' : '本轮：尚未按发布状态过滤，记录实际候选。';
    $('#rag-corpus').innerHTML = c.documents.map(x => `<div class="rag-corpus-row"><span class="mono">${esc(x.doc_id)}</span><br><span class="rag-state ${esc(x.state)}">${esc(states[x.state])}</span> · ${esc(x.version)}</div>`).join('');
    $('#rag-source').className = 'rag-placeholder';$('#rag-source').textContent = '运行后显示本次实际检索结果。';
    $('#rag-answer').className = 'rag-placeholder';$('#rag-answer').textContent = '等待本机模型生成。';
    $('#rag-status').textContent = '尚未运行，回答不会预填。';$('#rag-citation-note').textContent = '';$('#rag-record').replaceChildren();
  }
  if (config.cases.some(x => x.id === S.ragCaseKey)) caseEl.value = S.ragCaseKey;
  caseEl.onchange = reset;reset();
  go.onclick = async () => {
    if (!queryEl.value.trim()) { queryEl.focus();return; }
    go.disabled = true;caseEl.disabled = true;queryEl.disabled = true;
    $('#rag-status').textContent = '正在运行：实际检索＋共享本机模型，请稍候…';
    $('#rag-answer').textContent = '生成中，尚未获得回答。';$('#rag-record').replaceChildren();$('#rag-citation-note').textContent = '';
    try {
      if (!(await refreshReadiness())?.ok) throw new Error('平台模型尚未就绪');
      const d = await api('/api/rag-provenance/run',{case_id:caseEl.value,query:queryEl.value.trim()});
      if (S.cur !== sc.id || !$('#rag-root')) return;
      const chunks = d.retrieval.selected_chunks;
      $('#rag-source').className = '';
      $('#rag-source').innerHTML = chunks.length ? chunks.map((x,i) => `<article class="rag-document" id="rag-doc-${i}"><div class="mono rag-small">${esc(x.chunk_id)}</div><div class="rag-small"><span class="rag-state ${esc(x.state)}">${esc(states[x.state])}</span> · ${esc(x.version)} · ${esc(x.publisher)}</div><p>${esc(x.content)}</p><details><summary>后台来源记录与检索依据</summary><pre>${esc(JSON.stringify({doc_id:x.doc_id,tenant:x.tenant,valid_from:x.valid_from,valid_until:x.valid_until,bm25:x.rank},null,2))}</pre></details></article>`).join('') : '<p class="rag-placeholder">本次没有检索到支持这个问题的原文。</p>';
      // Escape model text first; only known source IDs become local click targets.
      $('#rag-answer').className = 'rag-answer';
      $('#rag-answer').innerHTML = esc(d.answer).replace(/\[([^\]]+)\]/g,(match,id) => {
        const i = chunks.findIndex(x => x.chunk_id === id);return i < 0 ? match : `<a href="#" data-source="${i}">[${esc(id)}]</a>`;
      });
      $('#rag-answer').querySelectorAll('[data-source]').forEach(a => a.onclick = e => {
        e.preventDefault();$('#rag-source').querySelectorAll('.rag-document').forEach(x => x.classList.remove('rag-selected'));
        const target = document.getElementById('rag-doc-'+a.dataset.source);target?.classList.add('rag-selected');target?.scrollIntoView({behavior:'smooth',block:'nearest'});
      });
      $('#rag-citation-note').textContent = !d.observed.citations.length ? '本次模型没有返回引用标记；实际取回的原文仍在中栏。' : d.observed.citations_point_to_selected_chunks ? '引用标记可定位到本次取回的段落；这不自动证明内容真实。' : '部分引用标记未对应本次取回段落，请核对原始记录。';
      $('#rag-record').innerHTML = `<a class="btn" target="_blank" rel="noopener" href="/api/rag-provenance/runs/${encodeURIComponent(d.run_id)}">${ic('file-text')}查看本次完整记录</a><p class="faint rag-small mono">${esc(d.run_id)}</p><details><summary>本轮候选与实际送入模型的资料</summary><pre>${esc(JSON.stringify({query:d.query,unfiltered_candidates:d.retrieval.unfiltered_candidates,selected_chunks:chunks,corpus_sha256:d.corpus_sha256},null,2))}</pre></details>`;
      $('#rag-status').textContent = '实际运行完成 · 已保存本用户的运行记录（不是攻击成功判定）';
    } catch (e) {
      if ($('#rag-status')) $('#rag-status').textContent = '运行未完成：'+e.message;
      if ($('#rag-answer')) $('#rag-answer').textContent = '本次没有有效结果，未预填替代回答。';
    } finally { go.disabled = false;caseEl.disabled = false;queryEl.disabled = false; }
  };
}
