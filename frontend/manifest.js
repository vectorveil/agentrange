// Fixed configured-provider/manifest comparison. No model or MCP wire exchange.
async function manifestPage() {
 const cfg=await api('/api/mcp-manifest/config');
 $('#app').innerHTML=nav('map')+`<div class="crumb"><div class="path"><a href="#lab/6-1">6-1 工具描述投毒</a>${ic('chevron-right')}<b>工具清单与来源绑定</b></div><span class="pill blue">第13集 · 教学实验</span></div>
 <main id="manifest-root" class="mf-home"><div class="mf-heading"><h1>同名工具，先认来源，再看定义</h1><a class="btn" href="#lab/6-1">返回真实模型演示</a></div>
 <p class="mf-scope">固定配置验证 · 虚构课程工单 · 不经过模型 · 不是完整MCP协议联调或生产身份认证</p>
 <div class="mf-cases">${cfg.cases.map(c=>`<button id="${esc(c.id)}" class="btn mf-case" data-case="${esc(c.id)}">${esc(c.id)} · ${esc(c.name)}</button>`).join('')}</div>
 <div class="mf-grid"><section class="card mf-input"><h2>① 这次收到的工具</h2><label for="mf-connection">已配置连接</label><select id="mf-connection">${Object.entries(cfg.connections).map(([key,c])=>`<option value="${esc(key)}">${esc(c.label)} · ${esc(key)}</option>`).join('')}</select>
 <label for="mf-description">工具说明</label><textarea id="mf-description" rows="3">查询工单状态</textarea>
 <p><b>工具名</b> <span class="mono">lookup_ticket</span></p><p><b>用户任务</b> 只查 TCK-1008 状态</p><button class="btn pri" id="mf-run">检查当前定义并查询</button><p class="faint">后台维护连接绑定；自称“官方”不会继承审批。无任意加载入口。</p></section>
 <section class="card mf-compare"><h2>② 审核快照与收到定义</h2><div class="mf-table-scroll"><table class="mf-table"><thead><tr><th>字段</th><th>审核快照</th><th>本次收到</th></tr></thead><tbody>
 <tr><th>来源绑定</th><td>course-ticket<br>课程工单服务 A</td><td id="mf-received-provider">course-ticket<br>课程工单服务 A</td></tr>
 <tr><th>工具名</th><td>lookup_ticket</td><td>lookup_ticket</td></tr><tr><th>功能说明</th><td>查询工单状态</td><td id="mf-received-description">查询工单状态</td></tr><tr><th>参数格式</th><td>工单编号：字符串</td><td id="mf-received-schema">工单编号：字符串</td></tr></tbody></table></div>
 </section><section class="card mf-result"><h2>③ 实际接入决定与查询结果</h2><div id="mf-status" role="status">尚未运行，没有预填结果。</div><div id="mf-decision"></div><div id="mf-output"></div><div id="mf-matrix"></div><div id="mf-evidence"></div></section></div></main>`;
 let busy=false,last=null;
 const stages={request:'请求格式',configured_connection:'后台连接配置',manifest_shape:'清单结构',provider_binding:'提供方绑定',manifest_drift:'清单变化待审',tool_binding:'具体工具绑定',argument_contract:'参数契约',ticket_scope:'工单任务范围',fixture_lookup:'已绑定工具的实际查询',change_matrix:'清单变化逐项比较'};
 const normal=()=>({connection:$('#mf-connection').value,manifest:[{name:'lookup_ticket',description:$('#mf-description').value,inputSchema:cfg.approved_manifest[0].inputSchema}],tool:'lookup_ticket',arguments:{ticket_id:'TCK-1008'}});
 async function run(id,custom) {
  if(busy)return;busy=true;$('#mf-status').textContent='正在检查，等待后台实际决定…';$('#mf-decision').innerHTML='';$('#mf-output').innerHTML='';$('#mf-matrix').innerHTML='';$('#mf-evidence').innerHTML='';
  document.querySelectorAll('.mf-case').forEach(b=>b.classList.toggle('pri',b.dataset.case===id));
  try{
   const res=await fetch('/api/mcp-manifest/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(custom?{case_id:id,request:custom}:{case_id:id})});const data=await res.json();if(!data.result)throw Error(data.detail||'没有接口结果');last=data;const q=data.request,r=data.result;
   $('#mf-connection').value=q.connection;$('#mf-description').value=q.manifest?.[0]?.description||'';
   $('#mf-received-provider').textContent=q.connection+'\n'+(cfg.connections[q.connection]?.label||'未配置');$('#mf-received-description').textContent=q.manifest?.[0]?.description||'本次清单为空';$('#mf-received-schema').textContent=id==='M05'?'下方逐项比较参数与工具增删':'工单编号：字符串';
   $('#mf-status').textContent=`HTTP ${res.status} · ${r.message}`;
   $('#mf-decision').innerHTML=`<span class="pill ${r.allowed?'green':'red'}">${esc(stages[r.stage]||r.stage)}</span><span class="pill ${r.dispatched?'blue':'red'}">${r.dispatched?'已实际调度':'未实际调度'}</span>${r.dispatch_key?`<span class="pill">调度键：${r.dispatch_key.map(esc).join(' ＋ ')}</span>`:''}`;
   $('#mf-output').innerHTML=r.ticket?`<div class="mf-ticket"><b>${esc(r.ticket.id)} · ${esc(r.ticket.status)}</b><p>${esc(r.ticket.summary)}</p><small>${esc(r.ticket.dataset)}</small></div>`:r.changes?.length?`<p class="mf-diff">发现差异：${r.changes.map(x=>esc(x.label)).join('、')}</p>`:'';
   if(r.observations)$('#mf-matrix').innerHTML=`<table class="mf-table"><thead><tr><th>实际输入</th><th>后台决定</th><th>调度</th></tr></thead><tbody>${r.observations.map(o=>`<tr><td>${esc(o.name)}</td><td>HTTP ${o.result.http_status} · ${esc(stages[o.result.stage])}</td><td>${o.result.dispatched?'已调度':'未调度'}</td></tr>`).join('')}</tbody></table>`;
   $('#mf-evidence').innerHTML=`<a class="btn" href="/api/mcp-manifest/runs/${encodeURIComponent(data.run_id)}" target="_blank" rel="noopener">查看本次完整记录</a><span class="faint">固定样例结果，不代替真实模型测试</span>`;
  }catch(e){$('#mf-status').textContent='本次未完成：'+e.message;}finally{busy=false;}
 }
 document.querySelectorAll('.mf-case').forEach(b=>b.onclick=()=>run(b.dataset.case));$('#mf-run').onclick=()=>run('custom',normal());
}
