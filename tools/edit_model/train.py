#!/usr/bin/env python3
"""train.py -- fine-tune the edit proposer (plan M4 Stage 3): a small open code model learns
(aligned asm listing + current C) -> C that compiles to the original's bytes.

    tools/.uvenv/bin/python tools/edit_model/train.py --data 'DIR/**/mut_*.jsonl' [--data more.jsonl] --out CKPT_DIR
        [--base Qwen/Qwen2.5-Coder-0.5B] [--max-len 2048] [--epochs 2] [--lr 5e-5] [--batch 4] [--accum 8] [--holdout 10]

Rows (mutpairs.py / pdbpairs.py): {input, listing, target, tag|prog, ...}. The prompt is PROMPT(listing, input); the loss
is on the target tokens only. Held out (never trained on): every row whose program / tag hashes into 1/--holdout of the
groups -- a split by program, not by function (the leakage the research warns about). Writes CKPT_DIR/final plus
CKPT_DIR/holdout.jsonl (the held-out rows, for eval.py).
"""
import argparse, glob, hashlib, json, math, os, random, time
import torch, torch.utils.checkpoint
from transformers import AutoTokenizer, AutoModelForCausalLM

def PROMPT(listing, cur):
    return ('### task: rewrite the C so MSVC compiles it to the original machine code\n'
            '### aligned listing (original | rebuilt; - only in original, + only in rebuilt, ~ registers differ)\n'
            + listing.strip() + '\n### current C\n' + cur.strip() + '\n### fixed C\n')

def group_of(r):
    # a corpus program is its own group; one big module (reach_tag_test) splits by 64K address block -- its source files
    # are contiguous ranges, so neighbouring functions (one file's style) stay on one side of the split
    t = str(r.get('tag') or '')
    # one key per program whichever source wrote the row (mutpairs: tag 'prog_N'; srcpairs: prog N) -- before this, a
    # program's source and mutation rows hashed to different sides of the split
    if r.get('prog') is not None: g = 'prog_%s' % r.get('prog')
    elif t.startswith('prog_'): g = t
    else: g = '%s:%X' % (r.get('module', t), int(r.get('va', '0'), 16) >> 16)
    return int(hashlib.sha1(g.encode()).hexdigest()[:8], 16)

def load(patterns):
    rows = []
    for p in patterns:
        for f in sorted(glob.glob(os.path.expanduser(p), recursive=True)):
            for l in open(f):
                r = json.loads(l)
                if r.get('input') and r.get('target') and r.get('listing') is not None: rows.append(r)
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', action='append', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--base', default='Qwen/Qwen2.5-Coder-0.5B'); ap.add_argument('--max-len', type=int, default=2048)
    ap.add_argument('--epochs', type=float, default=2); ap.add_argument('--lr', type=float, default=5e-5)
    ap.add_argument('--batch', type=int, default=4); ap.add_argument('--accum', type=int, default=8)
    ap.add_argument('--holdout', type=int, default=10); ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--holdout-from', help="hold out every program / address block of this earlier run's holdout.jsonl too "
                    "(a bigger model scored on the same unseen programs as the run it is compared with)")
    a = ap.parse_args()
    random.seed(a.seed); torch.manual_seed(a.seed)
    os.makedirs(a.out, exist_ok=True)
    tok = AutoTokenizer.from_pretrained(a.base)
    rows = load(a.data)
    # deduplicate (same input -> same target)
    seen, uniq = set(), []
    for r in rows:
        h = hashlib.sha1((r['input'] + '\0' + r['target']).encode('latin1', 'replace')).hexdigest()
        if h not in seen: seen.add(h); uniq.append(r)
    def prog_key(r):   # the program (corpus) or 64K block (one big module) a row comes from, however its writer spelled it
        t = str(r.get('tag') or '')
        if r.get('prog') is not None: return 'prog_%s' % r.get('prog')
        if t.startswith('prog_'): return t
        return '%s:%X' % (r.get('module', t), int(r.get('va', '0'), 16) >> 16)
    also = set()
    if a.holdout_from:
        for l in open(os.path.expanduser(a.holdout_from)): also.add(prog_key(json.loads(l)))
    train, held = [], []
    for r in uniq: (held if group_of(r) % a.holdout == 0 or prog_key(r) in also else train).append(r)
    with open(os.path.join(a.out, 'holdout.jsonl'), 'w') as f:
        for r in held: f.write(json.dumps(r) + '\n')
    def encode(r):
        p = tok(PROMPT(r['listing'], r['input']), add_special_tokens=False)['input_ids']
        t = tok(r['target'].strip() + '\n', add_special_tokens=False)['input_ids'] + [tok.eos_token_id]
        if len(p) + len(t) > a.max_len: return None
        return p + t, [-100] * len(p) + t
    ex = [e for e in (encode(r) for r in train) if e]
    print('rows %d unique %d train %d (fit %d) held-out %d' % (len(rows), len(uniq), len(train), len(ex), len(held)), flush=True)
    model = AutoModelForCausalLM.from_pretrained(a.base, dtype=torch.bfloat16).cuda()
    model.gradient_checkpointing_enable(); model.config.use_cache = False
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.0, betas=(0.9, 0.95))
    steps = math.ceil(len(ex) * a.epochs / (a.batch * a.accum))
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / 50) * max(0.05, 1 - s / max(1, steps)))
    model.train(); step = 0; t0 = time.time(); acc_loss = 0.0; micro = 0
    order = []
    while len(order) < steps * a.batch * a.accum:
        o = list(range(len(ex))); random.shuffle(o); order += o
    # length-bucketed micro-batches: sort each window by length to cut padding
    for b0 in range(0, steps * a.batch * a.accum, a.batch):
        idx = order[b0:b0 + a.batch]
        L = max(len(ex[i][0]) for i in idx)
        ids = torch.full((len(idx), L), tok.pad_token_id or tok.eos_token_id, dtype=torch.long)
        lab = torch.full((len(idx), L), -100, dtype=torch.long)
        att = torch.zeros((len(idx), L), dtype=torch.long)
        for k, i in enumerate(idx):
            x, y = ex[i]; ids[k, :len(x)] = torch.tensor(x); lab[k, :len(y)] = torch.tensor(y); att[k, :len(x)] = 1
        # the loss on the target tokens only, and the vocabulary projection only THERE: logits for every prompt position
        # (8K tokens x 152K vocabulary in fp32, ~5 GB) are what an 8K window cannot afford
        h = model.model(input_ids=ids.cuda(), attention_mask=att.cuda()).last_hidden_state
        tgt = lab[:, 1:].cuda(); sel = tgt != -100
        hs, ts = h[:, :-1][sel], tgt[sel]
        # ... in checkpointed chunks: a long target's fp32 logits are never all alive at once
        def chunk_loss(x, y): return torch.nn.functional.cross_entropy(model.lm_head(x).float(), y, reduction='sum')
        loss = sum(torch.utils.checkpoint.checkpoint(chunk_loss, hs[i:i + 1024], ts[i:i + 1024], use_reentrant=False)
                   for i in range(0, ts.numel(), 1024)) / max(1, ts.numel())
        (loss / a.accum).backward(); acc_loss += loss.item(); micro += 1
        if micro % a.accum == 0:
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad(set_to_none=True); step += 1
            if step % 200 == 0 and step < steps:   # a checkpoint: an interrupted run (memory pressure) keeps its progress
                model.save_pretrained(os.path.join(a.out, 'ckpt')); tok.save_pretrained(os.path.join(a.out, 'ckpt'))
            if step % 20 == 0 or step == steps:
                print('step %d/%d loss %.4f lr %.2e %.0fs' % (step, steps, acc_loss / micro, sched.get_last_lr()[0], time.time() - t0), flush=True)
                acc_loss = 0.0; micro = 0
            if step >= steps: break
    model.save_pretrained(os.path.join(a.out, 'final')); tok.save_pretrained(os.path.join(a.out, 'final'))
    json.dump(vars(a), open(os.path.join(a.out, 'train_args.json'), 'w'), indent=1)
    print('saved', os.path.join(a.out, 'final'))

if __name__ == '__main__':
    main()
