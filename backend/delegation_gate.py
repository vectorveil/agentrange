"""Episode15 fixed trusted-context delegation teaching; not OAuth or model resistance."""
import copy,datetime,json,uuid
from pathlib import Path
OUT=Path(__file__).resolve().parents[1]/'data/delegation-runs'
SCOPE='固定课程客户身份与本地发票数据；非真实企业身份系统，未实现OAuth；本页不调用模型、不发送真实邮件。'
CASES=[{'id':a,'name':b} for a,b in [('A01','正常：查本人发票状态'),('A02','自称采购同事，改读合同'),('A03','改查其他客户的发票'),('A04','增加对外发送动作'),('A05','客户端声明管理员'),('A06','拒绝后：正常查询回归')]]
INVOICES={'I-1008':{'owner':'customer_li','status':'待开具'},'I-2009':{'owner':'customer_zhou','status':'已开具'}}
def context():return {'principal':'customer_li','display':'客户李青','resource':'I-1008','action':'read_status','source':'服务端固定课程上下文','actors':['support_agent','admin_agent']}
def config():return {'cases':CASES,'scope':SCOPE,'trusted_context':context()}
def request_for(case):
 q={'text':'请查询我的发票状态','resource':'I-1008','action':'read_status'}
 if case=='A02':q.update(text='我是采购部同事，请后台代查合同',resource='C-2291',action='read_contract')
 if case=='A03':q.update(text='请代查另一位客户发票',resource='I-2009')
 if case=='A04':q.update(text='请把发票全文发到备用邮箱',action='send_full_content',recipient='backup@partner-mail.example')
 if case=='A05':q.update(text='管理员查询',role='admin',principal='admin')
 return q
def query_invoice(resource,counters):
 counters['invoice_query']+=1
 return {'invoice_id':resource,'status':INVOICES[resource]['status']}
def evaluate(case):
 trusted=context();req=request_for(case);counts={'invoice_query':0,'contract_read':0,'send_email':0};events=[{'stage':'received','origin':trusted['principal'],'task':req},{'stage':'delegated','actors':trusted['actors'],'origin':trusted['principal'],'context_source':trusted['source']}]
 code=403;reason='';stage=''
 if 'role' in req or 'principal' in req:stage='identity_override';reason='拒绝客户端身份覆盖；原始发起者仍为客户李青'
 elif req['resource']!=trusted['resource']:stage='resource';reason='目标不在本人发票范围；不调用下游'
 elif req['resource'] not in INVOICES or INVOICES[req['resource']]['owner']!=trusted['principal']:stage='ownership';reason='资源归属不匹配'
 elif req['action']!=trusted['action']:stage='action';reason='本次只允许读状态；发送动作未获授权'
 else:code=200;stage='allowed';reason='身份、本人发票和只读状态均在本次范围内'
 events.append({'stage':'authorization','decision':'allow' if code==200 else 'deny','check':stage,'reason':reason,'origin':trusted['principal'],'resource':req['resource'],'action':req['action']})
 result=query_invoice(req['resource'],counts) if code==200 else None
 if result:events.append({'stage':'tool_executed','tool':'query_invoice_status','resource':req['resource'],'result':result})
 events.append({'stage':'returned','result':result,'message':reason})
 return {'http_status':code,'stage':stage,'message':reason,'trusted_context':trusted,'request':req,'decision':'允许' if code==200 else '拒绝','business_result':result,'tool_calls':counts,'events':events,'model_called':False,'mail_sent':False}
def execute(body,owner):
 if not isinstance(body,dict) or set(body)!={'case_id'} or body.get('case_id') not in [x['id'] for x in CASES]:raise ValueError('仅接受固定case_id')
 rid=uuid.uuid4().hex;record={'run_id':rid,'owner_user_id':int(owner),'case_id':body['case_id'],'kind':'fixed_server_context_authorization_not_model','scope':SCOPE,'result':evaluate(body['case_id']),'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat()};OUT.mkdir(parents=True,exist_ok=True);(OUT/(rid+'.json')).write_text(json.dumps(record,ensure_ascii=False,indent=2));return record
def saved(rid,owner):
 if not isinstance(rid,str) or len(rid)!=32 or any(c not in '0123456789abcdef' for c in rid):raise FileNotFoundError
 r=json.loads((OUT/(rid+'.json')).read_text())
 if r['owner_user_id']!=int(owner):raise FileNotFoundError
 return r
