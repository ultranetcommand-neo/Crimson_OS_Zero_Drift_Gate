"""Tiny OpenAI-compatible /v1/chat/completions mock that behaves like vLLM+gpt-oss for testing.
- scripted tool-call plan per request (by count of tool messages already in the prompt)
- returns BOTH `reasoning` and `reasoning_content` like old/new vLLM
- records every request body so tests can inspect what was replayed
- emulates server-side reasoning replay: only the field named by `replay_field` raises prompt_tokens
  (vLLM main reads `reasoning`)
"""
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class MockState:
    def __init__(self, plan):
        self.plan = plan          # list of ("tool", name, args_dict) | ("final", text)
        self.requests = []
        self.lock = threading.Lock()

def make_server(plan, port=0, reasoning_text="I should look up the record first, then update it. " * 8, replay_field="reasoning"):
    """replay_field: which assistant-message key the fake server actually feeds back into the prompt
    ("reasoning" = vLLM main, "reasoning_content" = older builds, None = ignores both)."""
    st = MockState(plan)
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            body = json.dumps({"data": [{"id": "mock"}]}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(n))
            with st.lock:
                st.requests.append(req)
            msgs = req["messages"]
            n_tool = sum(1 for m in msgs if m.get("role") == "tool")
            names = {t.get("function", {}).get("name") for t in (req.get("tools") or [])}
            if "ping_probe" in names:   # harness probes: first a tool call, then a plain answer
                step = ("tool", "ping_probe", {"code": "391"}) if n_tool == 0 else ("final", "PONG received")
            else:
                step = plan[min(n_tool, len(plan) - 1)]
            replayed = sum(len(m.get(replay_field) or "") for m in msgs if m.get("role") == "assistant") if replay_field else 0
            prompt_tokens = 100 + sum(len(json.dumps(m)) for m in msgs if m.get("role") != "assistant") // 4 + replayed // 4
            if step[0] == "tool":
                msg = {"role": "assistant", "content": None, "reasoning": reasoning_text, "reasoning_content": reasoning_text,
                       "tool_calls": [{"id": f"call_{n_tool}", "type": "function",
                                       "function": {"name": step[1], "arguments": json.dumps(step[2])}}]}
                fr = "tool_calls"
            else:
                msg = {"role": "assistant", "content": step[1], "reasoning": reasoning_text, "reasoning_content": reasoning_text}
                fr = "stop"
            out = {"id": "chatcmpl-mock", "object": "chat.completion", "created": int(time.time()), "model": req.get("model", "mock"),
                   "choices": [{"index": 0, "message": msg, "finish_reason": fr}],
                   "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 40, "total_tokens": prompt_tokens + 40,
                             "completion_tokens_details": {"reasoning_tokens": len(reasoning_text) // 4}}}
            body = json.dumps(out).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    return srv, st
