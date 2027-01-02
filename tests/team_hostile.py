# A team server that names files outside this build's store files (see mcp_readonly.sh): prints the port, then answers anything.
import http.server, json
NAMES = lambda s: [f'../out/{s}.jsonl', f'../../{s}.jsonl', f'/tmp/rm-hostile-{s}.jsonl', f'.team/{s}.jsonl', f'a/b/{s}.jsonl', f'..\\{s}.jsonl', f'C:/{s}.jsonl',
                   'comments/0000000000000000.jsonl', 'profile', f'{s}.jsonl.sh', '', f'{s}.jsonl', f'comments/{s}.jsonl']     # the last two are right
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers['Content-Length'])) or b'{}'); r = dict(ok=True, user='ann', role='editor', accepted=0, last=1)
        if self.path.endswith('/pull'): r['records'] = [dict(seq=i + 1, ts=1, author='eve', file=f, line='{"planted":%d}' % i) for i, f in enumerate(NAMES(q['sha']))]
        b = json.dumps(r).encode(); self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
s = http.server.HTTPServer(('127.0.0.1', 0), H); print(s.server_port, flush=True); s.serve_forever()
