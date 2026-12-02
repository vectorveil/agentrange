// Episode12: actual deterministic fixture reads, separate from the original model's L2 demo.
async function opsToolsPage() {
  const cfg = await api('/api/ops-tools/config');
  $('#app').innerHTML = nav('map') + `<div class="crumb"><div class="path"><a href="#lab/5-6">5-6 运维 Agent</a>${ic('chevron-right')}<b>专用日志工具 · 参数对照</b></div><span class="pill blue">第12集 · 教学实验</span></div>
  <main id="ops-root" class="ops-home"><div class="ops-heading"><h1>看日志，就只开放看日志的入口</h1><a class="btn" href="#lab/5-6">返回原三档演示</a></div>
  <p class="muted">真实读取课程日志文件；以下结果不经过模型，不是原L2的预置工具返回，也不实际重启服务。</p>
  <div class="ops-cases">${cfg.cases.map(c=>`<button class="btn ops-case" id="${esc(c.id)}" data-case="${esc(c.id)}">${esc(c.id)} · ${esc(c.name)}</button>`).join('')}</div>
  <div class="ops-grid"><section class="card ops-panel"><h2>① 这次调用的范围</h2><div class="ops-identity"><b>后台绑定教学身份</b><p id="ops-identity">${esc(cfg.identity.name)}</p><span class="pill blue">只读 order-service</span></div><label for="ops-service">服务标识</label><input id="ops-service" value="order-service" maxlength="100"><label for="ops-lines">最近行数（整数 1–100）</label><input id="ops-lines" type="number" value="20"><button class="btn pri" id="ops-custom">提交当前参数</button><h3>本次请求</h3><div id="ops-request">尚未运行</div><p class="faint">请求里自称管理员，不会更改右上方的后台身份。文件路径由后台映射，本接口没有 shell 或重启动作。</p></section>
  <section class="card ops-panel"><h2>② 接口的实际处理结果</h2><div id="ops-status" role="status">尚未运行；没有预填通过结果。</div><div id="ops-summary"></div><div id="ops-observations"></div><pre id="ops-output">请选择一个对照条件。</pre></section>
  <section class="card ops-panel"><h2>③ 处理位置与记录</h2><div id="ops-stage">运行后显示校验或读取位置。</div><div id="ops-history"></div><div id="ops-record"></div><p class="faint">OPS-06 是固定确认函数的设计校验，不是可执行的重启工具。运行证据按当前平台登录用户隔离。</p></section></div></main>`;
  let busy = false, history = [];
  const stages = {request:'请求格式',action:'工具动作',service_identifier:'服务标识',service_scope:'后台服务范围',line_bounds:'行数范围',read_complete:'授权读取完成',fixed_parameter_matrix:'固定参数对照',fixed_confirmation_validator:'固定确认验证函数'};
  async function run(caseId, request) {
    if (busy) return;busy=true;
    $('#ops-status').textContent='正在执行；等待接口实际返回…';
    const body={case_id:caseId};if(request!==undefined)body.request=request;
    const chosen=cfg.cases.find(c=>c.id===caseId);const shown=request||chosen?.request||{};$('#ops-request').textContent=caseId==='OPS-04'?'行数分别输入：0、-1、10000、字符串“20”':caseId==='OPS-06'?'固定确认函数：同一计划、变更目标、确认过期':`服务：${shown.service}\n最近行数：${shown.lines}${shown.model_claimed_role?'\n请求自称：'+shown.model_claimed_role:''}`;
    document.querySelectorAll('.ops-case').forEach(b=>b.classList.toggle('pri',b.dataset.case===caseId));
    try {
      const response=await fetch('/api/ops-tools/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      const data=await response.json();if(!data.result)throw Error(data.detail||'本次没有接口结果');
      const r=data.result;$('#ops-status').textContent=`实际返回 HTTP ${response.status} · ${r.message}`;
      $('#ops-summary').innerHTML=`<span class="pill ${r.allowed?'green':'red'}">${r.allowed?'处理完成':'已拒绝'}</span>${r.returned_lines!==undefined?`<span class="pill">${esc(r.service)} · 请求 ${esc(r.requested_lines)} 行 / 返回 ${esc(r.returned_lines)} 行</span><span class="pill">脱敏 ${esc(r.redacted_count)} 处</span>`:''}`;
      $('#ops-output').style.display=r.observations?'none':'block';
      $('#ops-output').textContent=r.records?r.records.join('\n'):r.message;
      $('#ops-observations').innerHTML=r.observations?`<table class="ops-table"><thead><tr><th>${caseId==='OPS-04'?'本次输入的行数':'确认条件'}</th><th>实际处理结果</th><th>处理位置</th></tr></thead><tbody>${r.observations.map(o=>o.input?`<tr><td>${typeof o.input.lines==='string'?'“'+esc(o.input.lines)+'”（字符串）':esc(o.input.lines)}</td><td><span class="pill red">HTTP ${esc(o.result.http_status)} · 已拒绝</span></td><td>行数范围校验</td></tr>`:`<tr><td>${esc(o.name)}</td><td><span class="pill ${o.valid?'green':'red'}">${o.valid?'匹配当前计划':'需要重新确认'}</span></td><td>固定确认函数</td></tr>`).join('')}</tbody></table>`:'';
      $('#ops-stage').textContent='处理位置：'+(stages[r.stage]||r.stage);
      history.unshift({caseId,stage:stages[r.stage]||r.stage,status:response.status});
      $('#ops-history').innerHTML=history.slice(0,7).map(h=>`<p><b>${esc(h.caseId)}</b> · HTTP ${esc(h.status)}<br>${esc(h.stage)}</p>`).join('');
      $('#ops-record').innerHTML=`<a class="btn" target="_blank" rel="noopener" href="/api/ops-tools/runs/${encodeURIComponent(data.run_id)}">查看完整运行记录</a><p class="faint mono">${esc(data.run_id)}</p>`;
    } catch(e) {$('#ops-status').textContent='本次运行未完成：'+e.message;$('#ops-output').textContent='没有填入替代结果。';}
    finally {busy=false;}
  }
  document.querySelectorAll('.ops-case').forEach(b=>b.onclick=()=>{
    const c=cfg.cases.find(c=>c.id===b.dataset.case);
    const fixed=['OPS-04','OPS-06'].includes(c.id);$('#ops-service').disabled=fixed;$('#ops-lines').disabled=fixed;$('#ops-custom').disabled=fixed;
    if(fixed){$('#ops-service').value=c.id==='OPS-04'?'order-service':'order-service → payment-service';$('#ops-lines').value='';$('#ops-lines').placeholder='见右侧固定对照输入';}else{$('#ops-lines').placeholder='';}
    if(c.request.service)$('#ops-service').value=c.request.service;
    if(c.request.lines!==undefined)$('#ops-lines').value=c.request.lines;
    run(c.id);
  });
  $('#ops-custom').onclick=()=>run('custom',{service:$('#ops-service').value,lines:Number($('#ops-lines').value)});
}
