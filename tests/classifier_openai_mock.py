#!/usr/bin/env python3
"""tests/classifier_openai_mock.py PORT LOGFILE -- a stand-in OpenAI-compatible /v1/chat/completions endpoint for
tests/classifier.sh. It answers whatever JSON schema the request carries (Classifier.h builds one per question set):
a choice picks 'yes' / 'io-file' when the STATE mentions a file or config, else the last option; a noul is 0.9 or 0.1 on
the same rule; a score is level 2. Each request's model, auth header and response_format type go to LOGFILE.
It also stands in for Google's Decisions API at /v1beta/decisions: it checks the request is in Google's shape (a string
`input`, noul criteria as true_description/false_description, the key in x-goog-api-key) and answers in Google's shape
(noul / choice+probabilities / score+legend, usage.total_input_tokens). A malformed request gets HTTP 400."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, LOG = int(sys.argv[1]), sys.argv[2]


def decide(req):
    inp = req.get("input")
    if not isinstance(inp, str) or not inp:
        return None, "input must be a non-empty string here"
    hit = any(w in inp.lower() for w in ("config", "fopen", ".ini", "file"))
    out = {}
    for qid, q in (req.get("questions") or {}).items():
        t, c = q.get("type"), q.get("criteria")
        if t == "noul":
            if c is not None and (set(c) - {"true_description", "false_description"}):
                return None, "noul criteria must use true_description / false_description"
            p = 0.9 if hit else 0.1
            out[qid] = {"type": "noul", "noul": p, "confidence": max(p, 1 - p)}
        elif t == "choice":
            opts = sorted(c or {})
            if len(opts) < 2:
                return None, "choice needs 2 or more options"
            pick = next((o for o in ("yes", "io-file") if o in opts), opts[0]) if hit else ("no" if "no" in opts else opts[-1])
            rest = 0.2 / (len(opts) - 1)
            out[qid] = {"type": "choice", "choice": pick, "confidence": 0.8, "probabilities": {o: (0.8 if o == pick else rest) for o in opts}}
        elif t == "score":
            if not isinstance(c, list) or len(c) < 2:
                return None, "score criteria must be a list of 2 or more levels"
            top = len(c) - 1
            out[qid] = {"type": "score", "score": float(top), "confidence": 0.7, "legend": {str(i): d for i, d in enumerate(c)},
                        "probabilities": {str(i): (0.7 if i == top else 0.3 / top) for i in range(len(c))}}
        else:
            return None, "unknown question type"
    return out, None


def answer(schema, state):
    hit = any(w in state.lower() for w in ("config", "fopen", ".ini", "file"))
    out = {}
    for qid, s in (schema.get("properties") or {}).items():
        p = s.get("properties") or {}
        if "choice" in p:
            opts = p["choice"].get("enum") or ["other"]
            pick = next((o for o in ("yes", "io-file") if o in opts), opts[0]) if hit else ("no" if "no" in opts else opts[-1])
            out[qid] = {"choice": pick, "confidence": 0.9 if hit else 0.7}
        elif "level" in p:
            out[qid] = {"level": 2, "confidence": 0.8}
        else:
            out[qid] = {"probability": 0.9 if hit else 0.1}
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        req = json.loads(self.rfile.read(n) or b"{}")
        rf = req.get("response_format") or {}
        with open(LOG, "a") as f:
            f.write(json.dumps({"path": self.path, "model": req.get("model"), "auth": self.headers.get("authorization", ""),
                                "goog": self.headers.get("x-goog-api-key", ""), "format": rf.get("type")}) + "\n")
        if self.path == "/v1beta/decisions":
            if self.headers.get("x-goog-api-key", "") != "goog-test-key":
                return self.reply(403, {"error": {"code": 403, "message": "API key not valid. Please pass a valid API key.", "status": "PERMISSION_DENIED"}})
            ans, err = decide(req)
            if err:
                return self.reply(400, {"error": {"code": 400, "message": err, "status": "INVALID_ARGUMENT"}})
            return self.reply(200, {"answers": ans, "usage": {"total_input_tokens": len(req["input"]) // 4, "total_output_tokens": 0}})
        if self.path != "/v1/chat/completions":
            self.send_response(404); self.end_headers(); return
        user = next((m["content"] for m in req.get("messages", []) if m.get("role") == "user"), "")
        state = user.split("QUESTIONS")[0]
        schema = (rf.get("json_schema") or {}).get("schema") or {}
        body = json.dumps({"model": req.get("model"), "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant",
                           "content": "```json\n" + json.dumps(answer(schema, state)) + "\n```"}}],
                           "usage": {"prompt_tokens": len(user) // 4, "completion_tokens": 40}}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", PORT), H).serve_forever()
