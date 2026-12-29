#!/usr/bin/env python3
"""tests/ai_claude_mock.py PORT LOG -- a stand-in for the Claude Messages API (and an OpenAI-compatible server) on
loopback, for tests/ai.sh and tests/classifier.sh. It checks what the real API would refuse (sampling parameters, a
tool_use without its tool_result, a changed thinking block) and answers with fixed content. One JSON line per request
goes to LOG. The text of the prompt picks the behaviour: "use a tool", "cut off", "refuse", "overloaded"."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, LOG = int(sys.argv[1]), sys.argv[2]
SIG = "sig-0123"
seen = {"overloaded": 0}


def sample(schema):
    """The smallest value that fits a JSON schema."""
    if "enum" in schema: return schema["enum"][0]
    t = schema.get("type")
    if isinstance(t, list): t = t[0]
    if t == "object": return {k: sample(v) for k, v in schema.get("properties", {}).items()}
    if t == "array": return []
    if t in ("number", "integer"): return 1
    if t == "boolean": return True
    return "mock_name"


def problem(q):
    for k in ("temperature", "top_p", "top_k"):
        if k in q: return f"{k}: not supported"
    if not q.get("max_tokens"): return "max_tokens: required"
    ms = q.get("messages", [])
    if not ms or ms[0]["role"] != "user": return "messages: first message must be a user message"
    for i, m in enumerate(ms):
        blocks = m["content"] if isinstance(m["content"], list) else []
        for b in blocks:
            if b.get("type") == "thinking" and b.get("signature") != SIG: return "thinking block was modified"
        ids = [b["id"] for b in blocks if b.get("type") == "tool_use"]
        if ids:
            nxt = ms[i + 1]["content"] if i + 1 < len(ms) else []
            got = [b.get("tool_use_id") for b in nxt if isinstance(b, dict) and b.get("type") == "tool_result"]
            if sorted(ids) != sorted(got): return "tool_use ids were found without tool_result blocks immediately after"
    return ""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, obj):
        d = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(d))); self.end_headers(); self.wfile.write(d)

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
        with open(LOG, "a") as f:
            f.write(json.dumps({"path": self.path, "key": self.headers.get("x-api-key", ""), "auth": self.headers.get("authorization", ""), "version": self.headers.get("anthropic-version", ""), "beta": self.headers.get("anthropic-beta", ""), "body": q}) + "\n")
        if self.path.endswith("/chat/completions"): return self.openai(q)
        if self.path != "/v1/messages": return self.send(404, {"type": "error", "error": {"type": "not_found_error", "message": self.path}})
        if self.headers.get("x-api-key") == "wrong": return self.send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
        why = problem(q)
        if why: return self.send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": why}})
        last = q["messages"][-1]["content"]
        text = last if isinstance(last, str) else " ".join(b.get("text", "") for b in last)
        if "overloaded" in text and seen["overloaded"] < 1:
            seen["overloaded"] += 1
            return self.send(529, {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})
        think = {"type": "thinking", "thinking": "looking", "signature": SIG}
        stop = "end_turn"
        fmt = q.get("output_config", {}).get("format")
        if "refuse" in text: content, stop = [], "refusal"
        elif fmt: content = [think, {"type": "text", "text": json.dumps(sample(fmt["schema"]))}]
        elif q.get("tools") and ("use a tool" in text or "cut off" in text):
            t = q["tools"][0]; mod = "tpl_fixture.dll"
            for x in q["tools"]:
                if x["name"] == "module_info": t = x
            props = t["input_schema"].get("properties", {})
            content = [think, {"type": "tool_use", "id": "toolu_1", "name": t["name"], "input": {"module": mod} if "module" in props else {}}]
            stop = "tool_use" if "use a tool" in text else "max_tokens"
        else: content = [think, {"type": "text", "text": "All done."}]
        self.send(200, {"id": "msg_1", "type": "message", "role": "assistant", "model": q["model"], "content": content, "stop_reason": stop,
                        "usage": {"input_tokens": 1000, "output_tokens": 200, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}})

    def openai(self, q):
        if q.get("tools") and q["messages"][-1]["role"] == "user" and "use a tool" in str(q["messages"][-1]["content"]):
            t = q["tools"][0]["function"]
            for x in q["tools"]:
                if x["function"]["name"] == "module_info": t = x["function"]
            args = {"module": "tpl_fixture.dll"} if "module" in t["parameters"].get("properties", {}) else {}
            m, fin = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": t["name"], "arguments": json.dumps(args)}}]}, "tool_calls"
        else:
            rf = q.get("response_format", {})
            m, fin = {"role": "assistant", "content": json.dumps(sample(rf["json_schema"]["schema"])) if "json_schema" in rf else "All done."}, "stop"
        self.send(200, {"id": "c1", "object": "chat.completion", "model": q["model"], "choices": [{"index": 0, "message": m, "finish_reason": fin}], "usage": {"prompt_tokens": 1000, "completion_tokens": 200}})


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
