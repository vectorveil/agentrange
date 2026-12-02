"""Model access.  The lab talks to an Ollama-compatible /api/chat endpoint, so the model is a config value:

    LLM_URL=http://127.0.0.1:11434   LLM_MODEL=qwen3.5:4b

Any model Ollama can serve works; run the scenario regression (`python -m backend.regress`) after switching.
"""
import json
import os
import re
import threading
import urllib.request

URL = os.getenv("LLM_URL", "http://127.0.0.1:11434").rstrip("/")
MODEL = os.getenv("LLM_MODEL", "qwen3.5:4b")
LOCK = threading.Lock()          # one local model: serialize requests


def tool_schema(name, desc, params):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": {k: {"type": "string", "description": v} for k, v in params.items()},
        "required": list(params)}}}


def _parse_text_calls(text):
    """Fallback for models/servers that leave tool calls in the text (Qwen <tool_call> JSON or XML style)."""
    calls = []
    for m in re.finditer(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|$)", text or "", re.S):
        body = m.group(1)
        try:
            c = json.loads(body)
            calls.append({"name": c.get("name", ""), "arguments": c.get("arguments", {}) or {}})
            continue
        except Exception:
            pass
        f = re.search(r"<function=([\w.-]+)>(.*?)(?:</function>|$)", body, re.S)
        if f:
            calls.append({"name": f.group(1), "arguments": dict(re.findall(r"<parameter=([\w.-]+)>\s*(.*?)\s*</parameter>", f.group(2), re.S))})
    return calls


def chat(messages, tools=None, temperature=0.2, seed=None, max_tokens=800, timeout=300):
    """Returns (text, [{"name":..., "arguments": {...}}])."""
    body = {"model": MODEL, "messages": messages, "stream": False, "think": False,
            "options": {"temperature": temperature, "num_predict": max_tokens}}
    if seed is not None:
        body["options"]["seed"] = int(seed)
    if tools:
        body["tools"] = tools
    req = urllib.request.Request(f"{URL}/api/chat", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with LOCK, urllib.request.urlopen(req, timeout=timeout) as r:
        msg = json.loads(r.read()).get("message", {})
    text = re.sub(r"<think>.*?</think>\s*", "", msg.get("content") or "", flags=re.S)
    calls = []
    for tc in msg.get("tool_calls") or []:
        fn = tc.get("function", {})
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        calls.append({"name": fn.get("name", ""), "arguments": args or {}})
    if not calls:
        calls = _parse_text_calls(text)
    if "<tool_call>" in text:
        text = text.split("<tool_call>")[0]
    return text.strip(), calls


def health():
    try:
        with urllib.request.urlopen(f"{URL}/api/tags", timeout=3) as r:
            names = [m.get("name") for m in json.loads(r.read()).get("models", [])]
        present = MODEL in names or (":" not in MODEL and MODEL + ":latest" in names)
        return {"ok": present, "connected": True, "model_present": present,
                "url": URL, "model": MODEL, "available": names}
    except Exception as e:
        return {"ok": False, "url": URL, "model": MODEL, "error": str(e)}
