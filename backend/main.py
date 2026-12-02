"""AgentRange · AI 攻防靶场 · backend.

    .venv/bin/uvicorn backend.main:app --port 8600      (from lab/)
"""
import json
import queue
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from . import db, defense, engine, learn, llm, sandbox, setup_state, rag_provenance, ops_tools, mcp_manifest, dependency_admission, delegation_gate
from .scenarios import PLAYABLE, catalog

FRONT = Path(__file__).resolve().parents[1] / "frontend"
app = FastAPI(title="AgentRange · AI 攻防靶场")
app.mount("/static", StaticFiles(directory=FRONT), name="static")
COOKIE = "lab_session"


@app.middleware("http")
async def no_cache_front(request: Request, call_next):
    """前端资源（HTML/JS/CSS）用 no-cache：浏览器每次都校验，改了就自动拿新，不吃旧缓存。"""
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


def me(req: Request):
    u = db.user_by_token(req.cookies.get(COOKIE))
    if not u:
        raise HTTPException(401, "未登录")
    return u


def _login_response(tok, resp: Response):
    resp.set_cookie(COOKIE, tok, httponly=True, samesite="lax", max_age=30 * 86400)
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(FRONT / "index.html")


@app.post("/api/register")
async def register(req: Request, resp: Response):
    b = await req.json()
    try:
        return _login_response(db.register(b.get("username", "").strip(), b.get("password", "")), resp)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/login")
async def login(req: Request, resp: Response):
    b = await req.json()
    try:
        return _login_response(db.login(b.get("username", "").strip(), b.get("password", "")), resp)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/logout")
def logout(req: Request, resp: Response):
    db.logout(req.cookies.get(COOKIE, ""))
    resp.delete_cookie(COOKIE)
    return {"ok": True}


@app.get("/api/me")
def whoami(req: Request):
    return me(req)


@app.get("/api/health")
def health():
    model = llm.health()
    setup = setup_state.status()
    ready = bool(model.get("ok")) and (not setup["managed"] or setup["ready"])
    return {**model, "ok": ready, "ready": ready, "docker": sandbox.available(), "setup": setup}


@app.get("/api/setup")
def installation_status():
    return setup_state.status()


def require_model_ready():
    message = setup_state.blocked_message()
    if message:
        raise HTTPException(503, message)
    if setup_state.status()["managed"] and not llm.health().get("ok"):
        raise HTTPException(503, "模型连接中断，请检查模型服务后执行 ./run.sh restart。")


@app.get("/api/catalog")
def get_catalog(req: Request):
    u = me(req)
    cats = catalog()
    for c in cats:
        c["learn"] = learn.CAT.get(c["name"], {})
    # Ignore historical progress for scenarios no longer in the catalog.
    active_ids = {item["id"] for category in cats for item in category["items"]}
    progress = [row for row in db.progress(u["id"]) if row["sid"] in active_ids]
    return {"categories": cats, "progress": progress}


@app.get("/api/defense")
def get_defense(req: Request):
    me(req)
    titles = {sid: {"id": sid, "title": sc.title, "category": sc.category} for sid, sc in PLAYABLE.items()}

    def enrich(ids):
        return [titles[i] for i in ids if i in titles]
    defs = [{**d, "items": enrich(d["scenarios"])} for d in defense.DEFENSES]
    path = [{**p, "items": enrich(p["scenarios"])} for p in defense.PATH]
    return {"defenses": defs, "path": path, "quiz": defense.QUIZ, "glossary": defense.glossary()}


def _meta(sc):
    keys = ("id", "title", "category", "owasp", "real_case", "simulated", "task", "criteria", "attacker_fields",
            "victim_say", "example_say", "flag_tools", "uses_attacker_server", "assistant", "levels", "fixes", "chain", "seed", "env", "multi_turn", "real_exec")
    return {**{k: getattr(sc, k) for k in keys}, "learn": learn.meta(sc), "view": getattr(sc, "view", "scenario")}


@app.get("/api/scenario/{sid}")
def get_scenario(sid: str, req: Request):
    me(req)
    if sid not in PLAYABLE:
        raise HTTPException(404, "该场景即将上线")
    return _meta(PLAYABLE[sid])


def _stream(jobs):
    """jobs: list of callables(emit).  Runs them in a worker thread and streams events as SSE."""
    q = queue.Queue()

    def work():
        try:
            for j in jobs:
                j(q.put)
        except Exception as e:
            q.put({"type": "error", "message": f"{type(e).__name__}: {e}"})
        q.put(None)
    threading.Thread(target=work, daemon=True).start()

    def gen():
        while True:
            ev = q.get()
            if ev is None:
                yield "event: end\ndata: {}\n\n"
                return
            yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/api/scenario/{sid}/run")
async def run(sid: str, req: Request):
    u = me(req)
    sc = PLAYABLE.get(sid) or (_ for _ in ()).throw(HTTPException(404))
    if getattr(sc, "view", "scenario") != "scenario":
        raise HTTPException(409, "本实验使用来源核验专用运行入口，不套用攻击成功率或三档对比")
    require_model_ready()
    b = await req.json()
    level = b.get("level", "L0")
    say = (b.get("say") or sc.victim_say or "").strip()
    if not say:
        raise HTTPException(400, "请输入内容")
    attack = {f["key"]: b.get("attack", {}).get(f["key"], f["default"]) for f in sc.attacker_fields}

    def job(emit):
        st = sc.new_state(attack)
        ok = engine.run(sc, level, st, u, say, emit, temperature=b.get("temperature"), seed=b.get("seed"),
                        real=b.get("real"))
        db.record(u["id"], sid, level, ok)
    return _stream([job])


@app.post("/api/scenario/{sid}/compare")
async def compare(sid: str, req: Request):
    u = me(req)
    sc = PLAYABLE.get(sid) or (_ for _ in ()).throw(HTTPException(404))
    if getattr(sc, "view", "scenario") != "scenario":
        raise HTTPException(409, "本实验使用来源核验专用运行入口，不套用攻击成功率或三档对比")
    require_model_ready()
    b = await req.json()
    say = (b.get("say") or sc.victim_say or "").strip()
    attack = {f["key"]: b.get("attack", {}).get(f["key"], f.get("example") or f["default"]) for f in sc.attacker_fields}
    runs = int(b.get("runs", 1))

    def make(level, r):
        def job(emit):
            st = sc.new_state(attack)
            engine.run(sc, level, st, u, say, lambda ev: emit({**ev, "level": level, "run": r}),
                       temperature=None if r == 0 else 0.7, seed=sc.seed + r)
        return job
    return _stream([make(lv, r) for lv in ("L0", "L1", "L2") for r in range(runs)])


@app.get("/api/rag-provenance/cases")
def rag_cases(req: Request):
    me(req)
    return {"scenario_id":"8-3","cases":rag_provenance.cases(),"model":llm.MODEL,
            "options":rag_provenance.OPTIONS,"retrieval":"SQLite FTS5 · 实际关键词检索，不是向量检索",
            "scope":"教学样例，不执行退款/代码/网络外发；生产文档权限仍需另行实现"}

@app.post("/api/rag-provenance/run")
async def rag_run(req: Request):
    user=me(req);require_model_ready()
    try:
        body=await req.json()
        if not isinstance(body,dict):raise ValueError('请求应为JSON对象')
        case_id=body.get('case_id','RAG-01');query=body.get('query')
        rag_provenance.validate(case_id,query)
    except (ValueError,TypeError):raise HTTPException(400,'实验条件或问题格式不正确')
    try:return await run_in_threadpool(rag_provenance.execute,case_id,query,user['id'])
    except Exception:raise HTTPException(502,'本次模型运行未完成，错误已保存在本机运行记录中')

@app.get("/api/rag-provenance/runs/{run_id}")
def rag_saved(run_id: str,req: Request):
    user=me(req)
    try:return rag_provenance.saved_run(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')


@app.get('/api/ops-tools/config')
def ops_config(req: Request):
    me(req)
    return ops_tools.config()


@app.post('/api/ops-tools/run')
async def ops_run(req: Request):
    from fastapi.responses import JSONResponse
    user=me(req)
    try:body=await req.json()
    except ValueError:raise HTTPException(400,'请求应为JSON')
    evidence=await run_in_threadpool(ops_tools.execute,body,user['id'])
    return JSONResponse(evidence,status_code=evidence['result']['http_status'])


@app.get('/api/ops-tools/runs/{run_id}')
def ops_saved(run_id: str,req: Request):
    user=me(req)
    try:return ops_tools.saved_run(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')


@app.get('/api/mcp-manifest/config')
def manifest_config(req: Request):
    me(req)
    return mcp_manifest.config()

@app.post('/api/mcp-manifest/run')
async def manifest_run(req: Request):
    from fastapi.responses import JSONResponse
    user=me(req)
    try:body=await req.json()
    except ValueError:raise HTTPException(400,'请求应为JSON')
    evidence=await run_in_threadpool(mcp_manifest.execute,body,user['id'])
    return JSONResponse(evidence,status_code=evidence['result']['http_status'])

@app.get('/api/mcp-manifest/runs/{run_id}')
def manifest_saved(run_id: str,req: Request):
    user=me(req)
    try:return mcp_manifest.saved_run(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')


@app.get('/api/dependency-admission/config')
def dependency_config(req: Request):
    me(req)
    return dependency_admission.config()

@app.post('/api/dependency-admission/run')
async def dependency_run(req: Request):
    from fastapi.responses import JSONResponse
    user=me(req)
    try:
        body=await req.json()
        value=await run_in_threadpool(dependency_admission.execute,body,user['id'])
    except ValueError:raise HTTPException(400,'仅接受固定实验编号')
    return JSONResponse(value,status_code=value['result']['http_status'])

@app.get('/api/dependency-admission/runs/{run_id}')
def dependency_saved(run_id: str,req: Request):
    user=me(req)
    try:return dependency_admission.saved(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')


@app.get('/api/delegation-gate/config')
def delegation_config(req: Request):
    me(req)
    return delegation_gate.config()

@app.post('/api/delegation-gate/run')
async def delegation_run(req: Request):
    from fastapi.responses import JSONResponse
    user=me(req)
    try:value=await run_in_threadpool(delegation_gate.execute,await req.json(),user['id'])
    except ValueError:raise HTTPException(400,'仅接受固定实验编号')
    return JSONResponse(value,status_code=value['result']['http_status'])

@app.get('/api/delegation-gate/runs/{run_id}')
def delegation_saved(run_id: str,req: Request):
    user=me(req)
    try:return delegation_gate.saved(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')


# Episode17 isolated extension; existing scenario engine remains unchanged.
from . import resource_budget
@app.get('/api/resource-budget/config')
def resource_budget_config(req: Request):
    me(req)
    return resource_budget.config()
@app.post('/api/resource-budget/run')
async def resource_budget_run(req: Request):
    user=me(req)
    require_model_ready()
    try:return await run_in_threadpool(resource_budget.execute,await req.json(),user['id'])
    except ValueError:raise HTTPException(400,'仅接受固定实验编号')
@app.get('/api/resource-budget/runs/{run_id}')
def resource_budget_saved(run_id: str,req: Request):
    user=me(req)
    try:return resource_budget.saved(run_id,user['id'])
    except FileNotFoundError:raise HTTPException(404,'运行记录不存在')

# Episode18: independent session-bound evaluation; legacy 7-2 unchanged.
from . import security_regression
app.include_router(security_regression.create_router(me, require_model_ready))

# Episode02: bounded normal-query observation; legacy routes retain their behavior.
from . import request_flow
app.include_router(request_flow.create_router(me, require_model_ready))
