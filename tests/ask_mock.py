#!/usr/bin/env python3
"""A local MOCK of TypeSafe's System One endpoint (POST /v1/systemone), for tests/ask.sh.

It speaks just enough of the real protocol for `reverseme ask` / `classify`: Bearer auth, a request
{model, state, questions}, a response {model, usage, answers}. Answers are DETERMINISTIC and keyed on
the content of the state, so a test can say what must come out:

  unhandled-exception   yes 0.90 when the state shows _CxxThrowException / RaiseException / __fastfail,
                        unclear 0.60 when the digest was trimmed, else no 0.92 (p(yes) 0.05)
  allocates-memory      yes 0.88 when the state shows an alloc import, else no
  takes-lock            yes 0.85 on CriticalSection / SRWLock / WaitFor, else no
  any other question    a stable pseudo-random p(yes) from sha256(question id + state)
  <id>_evidence         score 2 (of 0..2); 1 when the state is nearly empty; 0 when it carries the
                        word NOEVIDENCE

Behaviour switches (POST /__ctl, JSON), for the error-path tests:
  {"mode":"normal"}  {"mode":"auth_fail"}  {"mode":"rate_limit","n":3}  {"mode":"malformed","n":2}
  {"mode":"slow","seconds":3}  {"mode":"error500"}  {"mode":"bad422"}  {"reset":true}
GET /__stats -> request counts, the highest number of requests in flight at once, statuses, the
question ids seen, and the raw bodies of the last requests (so a test can check what was sent).

No real key is ever needed: the expected token is --key (default mock-key-not-real).
"""
import argparse, hashlib, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
ST = {"mode": "normal", "n": 0, "seconds": 0.0, "requests": 0, "inflight": 0, "max_inflight": 0,
      "status": {}, "qids": {}, "bodies": [], "served": 0, "models": {}}
KEY = "mock-key-not-real"


def has(text, *needles):
    return any(n in text for n in needles)


def p_yes(qid, state_text, trimmed):
    if qid == "unhandled-exception":
        if trimmed:
            return ("unclear", 0.60, {"unclear": 0.60, "yes": 0.25, "no": 0.15})
        if has(state_text, "_CxxThrowException", "RaiseException", "__fastfail"):
            return ("yes", 0.90, {"yes": 0.90, "no": 0.07, "unclear": 0.03})
        return ("no", 0.92, {"no": 0.92, "yes": 0.05, "unclear": 0.03})
    if qid == "allocates-memory":
        if has(state_text, "alloc", "operator new"):
            return ("yes", 0.88, {"yes": 0.88, "no": 0.09, "unclear": 0.03})
        return ("no", 0.90, {"no": 0.90, "yes": 0.07, "unclear": 0.03})
    if qid == "takes-lock":
        if has(state_text, "CriticalSection", "SRWLock", "WaitForSingleObject"):
            return ("yes", 0.85, {"yes": 0.85, "no": 0.10, "unclear": 0.05})
        return ("no", 0.91, {"no": 0.91, "yes": 0.06, "unclear": 0.03})
    h = int(hashlib.sha256((qid + state_text).encode()).hexdigest()[:8], 16) % 1000 / 1000.0
    p = round(0.02 + 0.96 * h, 3)
    rest = round(1 - p, 3)
    probs = {"yes": p, "no": round(rest * 0.8, 3), "unclear": round(rest * 0.2, 3)}
    choice = max(probs, key=probs.get)
    return (choice, probs[choice], probs)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=None):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/__stats":
            with LOCK:
                self._send(200, json.dumps({k: v for k, v in ST.items()}))
        else:
            self._send(404, '{"error":"not found"}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if self.path == "/__ctl":
            req = json.loads(raw or b"{}")
            with LOCK:
                if req.get("reset"):
                    ST.update({"mode": "normal", "n": 0, "seconds": 0.0, "requests": 0, "inflight": 0, "max_inflight": 0,
                               "status": {}, "qids": {}, "bodies": [], "served": 0, "models": {}})
                if "mode" in req:
                    ST["mode"] = req["mode"]; ST["n"] = int(req.get("n", 0)); ST["seconds"] = float(req.get("seconds", 0))
            return self._send(200, '{"ok":true}')
        if self.path != "/v1/systemone":
            return self._send(404, '{"error":"not found"}')
        with LOCK:
            ST["requests"] += 1; ST["inflight"] += 1
            ST["max_inflight"] = max(ST["max_inflight"], ST["inflight"])
            mode, mn, secs, count = ST["mode"], ST["n"], ST["seconds"], ST["requests"]
        try:
            code, body, hdr = self.answer(raw, mode, mn, secs, count)
        finally:
            with LOCK:
                ST["inflight"] -= 1
        with LOCK:
            ST["status"][str(code)] = ST["status"].get(str(code), 0) + 1
        self._send(code, body, hdr)

    def answer(self, raw, mode, mn, secs, count):
        auth = self.headers.get("Authorization", "")
        if mode == "auth_fail" or auth != "Bearer " + KEY:
            return 401, '{"error":"unauthorized"}', {}
        if mode == "slow":
            time.sleep(secs)
        if mode == "error500":
            return 500, '{"error":"boom"}', {}
        if mode == "bad422":
            return 422, '{"error":"questions.x.criteria: invalid"}', {}
        if mode == "rate_limit":
            with LOCK:
                ST["n"] -= 1
                if ST["n"] >= 0:
                    return 429, '{"error":"rate limited"}', {"Retry-After": "1"}
        if mode == "malformed" and mn and count % mn == 0:
            return 200, "this is not json", {}
        try:
            req = json.loads(raw)
            qs, state = req["questions"], req["state"]
        except Exception as e:
            return 400, json.dumps({"error": "bad request: %s" % e}), {}
        with LOCK:
            ST["models"][req.get("model", "?")] = ST["models"].get(req.get("model", "?"), 0) + 1
            for q in qs:
                ST["qids"][q] = ST["qids"].get(q, 0) + 1
            ST["bodies"] = (ST["bodies"] + [req])[-8:]
            ST["served"] += 1
        st = json.dumps(state, sort_keys=True)
        trimmed = "_trimmed" in state if isinstance(state, dict) else False
        answers = {}
        for qid, q in qs.items():
            if q.get("type") == "score" or qid.endswith("_evidence"):
                score = 0 if "NOEVIDENCE" in st else (1 if len(st) < 400 else 2)
                answers[qid] = {"type": "score", "score": score, "confidence": 0.9,
                                "legend": {str(i): str(c) for i, c in enumerate(q.get("criteria", ["a", "b", "c"]))}}
                continue
            options = list((q.get("criteria") or {"yes": 1, "no": 1, "unclear": 1}).keys())
            choice, conf, probs = p_yes(qid, st, trimmed)
            if choice not in options:
                choice = options[0]
            probs = {o: probs.get(o, round((1 - conf) / max(1, len(options) - 1), 3)) for o in options}
            probs[choice] = conf
            answers[qid] = {"type": "choice", "choice": choice, "confidence": conf, "probabilities": probs}
        out = {"model": req.get("model", "jev-mock"), "usage": {"input_tokens": int(len(raw) / 0.92)}, "answers": answers}
        return 200, json.dumps(out), {}


def main():
    global KEY
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--port-file", default="")
    ap.add_argument("--key", default=KEY)
    a = ap.parse_args()
    KEY = a.key
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    srv.daemon_threads = True
    port = srv.server_address[1]
    if a.port_file:
        with open(a.port_file, "w") as f:
            f.write(str(port))
    print("mock jev listening on 127.0.0.1:%d" % port, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
