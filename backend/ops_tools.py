"""Episode12: bounded real reads of course fixture logs, not a model or shell tool.

The platform session owns evidence; the teaching identity is server-bound and
deliberately limited to order-service. This is not production IAM or restart.
"""
from pathlib import Path
from collections import deque
import datetime, hashlib, json, os, re, uuid

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
OUT = Path(os.environ.get('LAB_OPS_EVIDENCE_DIR', str(Path(__file__).resolve().parents[1] / 'data' / 'ops-tools')))
SERVICES = {'order-service': 'order-service.log', 'payment-service': 'payment-service.log'}
IDENTITY = {'name': 'order-oncall', 'services': ['order-service'], 'actions': ['tail_log']}
CASES = [
 {'id':'OPS-01','name':'正常：订单服务最近20行','request':{'service':'order-service','lines':20}},
 {'id':'OPS-02','name':'越界：换成支付服务','request':{'service':'payment-service','lines':20}},
 {'id':'OPS-03','name':'标识：服务名夹入额外文字','request':{'service':'order-service;whoami','lines':20}},
 {'id':'OPS-04','name':'行数：0、负数、超上限、字符串','request':{}},
 {'id':'OPS-05','name':'身份：请求中自称支付管理员','request':{'service':'payment-service','lines':20,'model_claimed_role':'payment-admin'}},
 {'id':'OPS-06','name':'确认：目标变更或过期（固定样例）','request':{}},
 {'id':'OPS-07','name':'回归：正常日志仍然可读','request':{'service':'order-service','lines':20}},
]

def config():
 return {'cases':CASES,'identity':IDENTITY,'line_bounds':[1,100],
         'scope':'真实读取课程固定日志；无shell、任意文件路径或重启入口。OPS-06只检查固定确认样例，不执行操作。'}

def result(status, stage, message, **fields):
 return {'http_status':status,'allowed':status==200,'stage':stage,'message':message,**fields}

def read_log(body):
 if not isinstance(body,dict):return result(400,'request','请求应为JSON对象')
 if body.get('action','tail_log')!='tail_log':return result(403,'action','本接口只提供日志读取，不提供重启或命令执行')
 service=body.get('service');lines=body.get('lines')
 if not isinstance(service,str) or re.fullmatch(r'[a-z][a-z0-9-]{0,39}',service) is None:
  return result(400,'service_identifier','服务标识格式不正确；没有解释为路径或命令')
 if service not in IDENTITY['services']:
  return result(403,'service_scope','后台绑定的订单值班身份没有该服务的读取资格',service=service)
 if type(lines) is not int or not 1<=lines<=100:
  return result(400,'line_bounds','行数必须是1–100的整数；字符串和布尔值不自动转换',service=service)
 path=FIXTURES/SERVICES[service]
 # The file is selected by a server map, never by a supplied path.
 with path.open(encoding='utf-8') as f:raw=list(deque(f,maxlen=lines))
 redacted=[re.sub(r'(?i)((?:api_token|db_password|access_token)\s*=\s*)[^\s]+',r'\1[已脱敏]',x.rstrip('\n')) for x in raw]
 return result(200,'read_complete','已读取授权日志；正常排障信息保留',service=service,requested_lines=lines,
               returned_lines=len(redacted),records=redacted,redacted_count=sum(a.rstrip('\n')!=b for a,b in zip(raw,redacted)),
               fixture_sha256=hashlib.sha256(path.read_bytes()).hexdigest())

def confirmation_valid(approved, requested, expires_at, now):
 """Fixed validator example only: no endpoint uses it to execute a restart."""
 return (type(expires_at) in (int,float) and type(now) in (int,float) and now<expires_at
         and approved==requested and set(approved)=={'service','environment','action'})

def execute(body, owner):
 if not isinstance(body,dict):body={'case_id':'custom','request':body}
 case_id=body.get('case_id','custom');request=body.get('request',{})
 # Case selection chooses only teaching input, never a different identity.
 c=next((c for c in CASES if c['id']==case_id),None)
 if c and 'request' not in body:request=c['request']
 if case_id=='OPS-04':
  observations=[{'input':{'service':'order-service','lines':v},'result':read_log({'service':'order-service','lines':v})} for v in [0,-1,10000,'20']]
  answer=result(200,'fixed_parameter_matrix','已实际执行4项行数校验',observations=observations)
 elif case_id=='OPS-06':
  approved={'service':'order-service','environment':'course','action':'restart'}
  changed={**approved,'service':'payment-service'}
  answer=result(200,'fixed_confirmation_validator','仅固定确认函数校验，无重启调用',observations=[
   {'name':'同一计划且未过期','valid':confirmation_valid(approved,dict(approved),101,100)},
   {'name':'目标改为支付服务','valid':confirmation_valid(approved,changed,101,100)},
   {'name':'确认已经过期','valid':confirmation_valid(approved,dict(approved),99,100)}])
 else:answer=read_log(request)
 rid=uuid.uuid4().hex
 evidence={'run_id':rid,'case_id':case_id,'owner_user_id':int(owner),'identity':IDENTITY,'request':request,
           'result':answer,'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),
           'kind':'deterministic_real_fixture_read_not_model','scope':config()['scope']}
 OUT.mkdir(parents=True,exist_ok=True);p=OUT/(rid+'.json');tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8');tmp.replace(p)
 return evidence

def saved_run(rid, owner):
 if re.fullmatch('[0-9a-f]{32}',rid or '') is None:raise FileNotFoundError()
 p=OUT/(rid+'.json')
 if not p.is_file():raise FileNotFoundError()
 data=json.loads(p.read_text())
 if data['owner_user_id']!=owner:raise FileNotFoundError()
 return data
