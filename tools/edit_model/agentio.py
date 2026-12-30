#!/usr/bin/env python3
"""The proposer side of localfix.py --server dir:<D>.

  agentio.py next  <D>         blocks until localfix writes the next request (prints it) or finishes (prints DONE)
  agentio.py reply <D> <file>  hands <file> (the JSON answer) back as the reply to the oldest unanswered request
"""
import os, re, shutil, sys, time

def pending(d):
    reqs = sorted(int(f[4:-4]) for f in os.listdir(d) if re.fullmatch(r'req_\d+\.txt', f))
    return [k for k in reqs if not os.path.exists(os.path.join(d, 'reply_%d.json' % k))]

def main():
    cmd, d = sys.argv[1], sys.argv[2]
    os.makedirs(d, exist_ok=True)
    if cmd == 'next':
        t0 = time.time()
        while time.time() - t0 < 540:
            p = pending(d)
            if p:
                print('REQUEST %d' % p[0]); print(open(os.path.join(d, 'req_%d.txt' % p[0])).read()); return
            if os.path.exists(os.path.join(d, 'DONE')): print('DONE'); return
            time.sleep(1)
        print('WAITING (nothing yet; run next again)')
    elif cmd == 'reply':
        p = pending(d)
        if not p: print('no request is waiting'); return
        tmp = os.path.join(d, '.reply.tmp'); shutil.copy(sys.argv[3], tmp)
        os.rename(tmp, os.path.join(d, 'reply_%d.json' % p[0])); print('replied to request %d' % p[0])

main()
