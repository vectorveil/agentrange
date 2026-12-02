"""Apple Silicon runtime: Ollama-compatible HTTP service backed by mlx-lm.
The launcher uses this adapter when the user selects MLX; Ollama is not required.

    .venv-mlx/bin/python devtools/mlx_ollama_server.py models/Qwen3.5-4B-MLX-4bit --name qwen3.5:4b

Implements /api/tags, /api/version, /api/show and /api/chat (stream and non-stream, with tools).
Only the loaded model name is accepted. Thinking is off.
Tool calls (Qwen3 JSON or Qwen3.5 XML style) are returned as Ollama message.tool_calls.
"""
import argparse
import json
import re
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mlx.core as mx
from mlx_lm import load, stream_generate
from mlx_lm.sample_utils import make_sampler

LOCK = threading.Lock()
TC = "<tool_call>"


def parse_calls(text):
    calls = []
    for m in re.finditer(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|$)", text, re.S):
        body = m.group(1)
        try:
            c = json.loads(body)
            calls.append({"function": {"name": c.get("name", ""), "arguments": c.get("arguments", {}) or {}}})
            continue
        except Exception:
            pass
        f = re.search(r"<function=([\w.-]+)>(.*?)(?:</function>|$)", body, re.S)
        if f:
            args = {}
            for k, v in re.findall(r"<parameter=([\w.-]+)>\s*(.*?)\s*</parameter>", f.group(2), re.S):
                try:
                    args[k] = json.loads(v)
                except Exception:
                    args[k] = v
            calls.append({"function": {"name": f.group(1), "arguments": args}})
    return calls


def norm_messages(msgs):
    out = []
    for m in msgs:
        m = dict(m)
        if m.get("content") is None:
            m["content"] = ""
        if m.get("tool_calls"):
            tcs = []
            for tc in m["tool_calls"]:
                fn = dict(tc.get("function", {}))
                a = fn.get("arguments", {})
                if isinstance(a, str):
                    try:
                        a = json.loads(a)
                    except Exception:
                        a = {}
                fn["arguments"] = a
                tcs.append({"type": "function", "function": fn})
            m["tool_calls"] = tcs
        out.append(m)
    return out


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/api/tags"):
            self._json({"models": [{"name": NAME, "model": NAME, "size": 0, "details": {"family": "qwen"}}]})
        elif self.path.startswith("/api/runtime"):
            self._json({"engine": "mlx", "model": NAME})
        elif self.path.startswith("/api/version"):
            self._json({"version": "0.12.0"})
        else:
            self._json({"status": "ok"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json({"error": "bad json"}, 400)
        if self.path.startswith("/api/show"):
            return self._json({"capabilities": ["completion", "tools"], "details": {"family": "qwen"}})
        if not self.path.startswith("/api/chat"):
            return self._json({"error": "not supported by shim"}, 404)
        if req.get("model", NAME) != NAME:
            return self._json({"error": "requested model is not loaded"}, 404)
        msgs = norm_messages(req.get("messages", []))
        tools = req.get("tools") or None
        opts = req.get("options") or {}
        stream = req.get("stream", True)
        kw = {"tools": tools} if tools else {}
        try:
            prompt = TOK.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, **kw)
        except Exception as e:
            return self._json({"error": f"template: {e}"}, 400)
        if opts.get("seed") is not None:
            mx.random.seed(int(opts["seed"]))
        sampler = make_sampler(temp=float(opts.get("temperature", 0.2)), top_p=float(opts.get("top_p", 0.8)))
        max_tok = int(opts.get("num_predict", MAX) or MAX)
        if max_tok < 0:
            max_tok = MAX
        model = req.get("model", NAME)
        t0 = time.time()
        log = {"t": datetime.now().isoformat(timespec="seconds"), "tools": len(tools or []), "n_msgs": len(msgs)}

        def chunk(content, done=False, tool_calls=None, extra=None):
            msg = {"role": "assistant", "content": content}
            if tool_calls:
                msg["tool_calls"] = tool_calls
            o = {"model": model, "created_at": datetime.now(timezone.utc).isoformat(), "message": msg, "done": done}
            if done:
                o.update({"done_reason": "stop", "total_duration": int((time.time() - t0) * 1e9)})
            if extra:
                o.update(extra)
            return o

        if stream:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()

        def send(o):
            b = (json.dumps(o) + "\n").encode()
            self.wfile.write(f"{len(b):X}\r\n".encode() + b + b"\r\n")
            self.wfile.flush()

        full, sent, ntok = "", 0, 0
        with LOCK:
            for c in stream_generate(MODEL, TOK, prompt, max_tokens=max_tok, sampler=sampler):
                full += c.text
                ntok += 1
                if not stream:
                    continue
                vis = re.sub(r"<think>.*?</think>\s*", "", full, flags=re.S)
                if "<think>" in vis:
                    continue
                cut = vis.find(TC)
                safe = len(vis) - len(TC) if cut < 0 else cut      # hold back a possible partial "<tool_call"
                if safe > sent:
                    send(chunk(vis[sent:safe]))
                    sent = safe
        vis = re.sub(r"<think>.*?</think>\s*", "", full, flags=re.S)
        calls = parse_calls(vis)
        text = vis[: vis.find(TC)] if TC in vis else vis
        log.update({"secs": round(time.time() - t0, 1), "tokens": ntok, "calls": [c["function"]["name"] for c in calls]})
        print(json.dumps(log, ensure_ascii=False), flush=True)
        if stream:
            if len(text) > sent:
                send(chunk(text[sent:]))
            if calls:
                send(chunk("", tool_calls=calls))
            send(chunk("", done=True))
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        else:
            self._json(chunk(text.strip(), done=True, tool_calls=calls or None))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("--name", default="qwen3.5:4b")
    ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--max", type=int, default=1024)
    ap.add_argument("--cpu", action="store_true")
    a = ap.parse_args()
    if a.cpu:
        mx.set_default_device(mx.cpu)
    MODEL, TOK = load(a.model)
    NAME, MAX = a.name, a.max
    print(f"shim ready on 127.0.0.1:{a.port} serving {a.model} as {NAME}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
