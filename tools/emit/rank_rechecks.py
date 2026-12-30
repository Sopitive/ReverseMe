#!/usr/bin/env python3
"""CPU-only review prioritization for MSVC rebuilds. Requires NumPy.

train TREE LABELED_BYTECMP_JSON MODEL_JSON REPORT_JSON
rank  TREE BYTECMP_JSON MODEL_JSON [--top N]

Labels come from behavecmp. Predictions are review priorities, not equivalence verdicts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

import numpy as np


BODY_PATTERNS = {
    'calls': r'\bsub_[0-9a-fA-F]+\s*\(',
    'indirect_calls': r'\)\s*\)\s*\(',
    'branches': r'\b(?:if|switch)\s*\(',
    'loops': r'\b(?:while|for)\s*\(',
    'gotos': r'\bgoto\b',
    'float_ops': r'\b(?:float|double|__m128d?|_mm_\w+|__rm_\w+_[fd])\b',
    'width_casts': r'\((?:unsigned )?(?:char|short|__int16|__int64)\)',
    'variable_shifts': r'<<|>>',
    'dereferences': r'\*\s*\(',
    'addresses_of_locals': r'&\s*v\d+\b',
    'stack_arrays': r'\bv\d+(?:_al)?\[\d+\]\s*[;=]',
    'returns': r'\breturn\b',
}
PATTERNS = {k: re.compile(v) for k, v in BODY_PATTERNS.items()}
FEATURES = ['log_orig_instructions', 'log_rebuilt_instructions', 'log_orig_bytes',
            'size_growth', 'instruction_growth', 'dissimilarity', *PATTERNS]
CLONE_NAMES = re.compile(r'\b(?:[A-Za-z_]\w*_[0-9A-Fa-f]{6,}|0[xX][0-9A-Fa-f]{8,}|(?:a|v)\d+)\b')


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def observed(row):
    verdict = row.get('behave')
    if verdict == 'differs' and 'limit' not in row.get('behave_why', ''):
        return 1
    if verdict == 'ok' and row.get('behave_cov', 0) >= 80:
        return 0
    return None


def collect(tree, rows, training):
    manifest = {int(r['va'], 16): r for line in (tree/'manifest.jsonl').open()
                if (r := json.loads(line))['emitted']}
    data = []
    for r in rows:
        va = r['va']
        if r['exact_reloc'] or r['regs_only'] or va not in manifest:
            continue
        label = observed(r) if training else None
        if training and label is None:
            continue
        m = manifest[va]
        path = tree/'fn'/('%08X.c' % int(m['rva'], 16))
        body = path.read_text().partition('{')[2]
        x = [np.log1p(r['ni_orig']), np.log1p(r['ni_new']), np.log1p(r['orig']),
             np.log((1+r['new'])/(1+r['orig'])), np.log((1+r['ni_new'])/(1+r['ni_orig'])),
             1-r['sim'], *(np.log1p(len(p.findall(body))) for p in PATTERNS.values())]
        clone = digest(''.join(CLONE_NAMES.sub('ID', body).split())) if training else ''
        data.append((va, m['name'], x, label, m['file'], clone))
    if len({r[0] for r in data}) != len(data):
        raise ValueError('duplicate eligible function address in byte-comparison rows')
    return sorted(data, key=lambda d: d[0])


def fit(x, y, regularization=0.02):
    if len(set(y)) != 2:
        raise ValueError('both clean passes and mismatches are required in the training partition')
    mean, scale = x.mean(axis=0), x.std(axis=0)
    scale[scale < 1e-8] = 1
    design = np.column_stack((np.ones(len(x)), (x-mean)/scale))
    # Class balancing gives the small failure class equal weight in the loss.
    weights = np.where(y == 1, .5/y.sum(), .5/(len(y)-y.sum()))
    coef = np.zeros(design.shape[1])
    penalty = np.diag([0, *([regularization] * x.shape[1])])
    for _ in range(40):
        p = 1/(1+np.exp(-np.clip(design @ coef, -35, 35)))
        grad = design.T @ ((p-y)*weights) + penalty @ coef
        hess = design.T @ ((p*(1-p)*weights)[:, None]*design) + penalty
        step = np.linalg.solve(hess, grad)
        coef -= step
        if np.max(np.abs(step)) < 1e-7:
            break
    return dict(features=FEATURES, mean=mean.tolist(), scale=scale.tolist(),
                intercept=coef[0], coefficients=coef[1:].tolist())


def score(x, model):
    return ((x-model['mean'])/model['scale']) @ model['coefficients'] + model['intercept']


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('train', 'rank'):
        sub = commands.add_parser(command)
        for arg in ('tree', 'rows', 'model'):
            sub.add_argument(arg, type=Path)
        if command == 'train':
            sub.add_argument('report', type=Path)
        else:
            sub.add_argument('--top', type=int, default=25)
    args = parser.parse_args()
    training = args.command == 'train'
    data = collect(args.tree, json.loads(args.rows.read_text()), training)
    if not data:
        parser.error('no eligible byte-comparison rows')
    x = np.array([r[2] for r in data])
    if not training:
        model = json.loads(args.model.read_text())
        if model['features'] != FEATURES or args.top < 1:
            parser.error('feature schema mismatch or nonpositive --top')
        priority = score(x, model)
        contributions = ((x-model['mean'])/model['scale']) * model['coefficients']
        hits = []
        for i in np.argsort(-priority, kind='stable')[:args.top]:
            drivers = [FEATURES[j] for j in np.argsort(-contributions[i], kind='stable')
                       if contributions[i, j] > 0][:3]
            hits.append(dict(va=data[i][0], name=data[i][1], priority=round(float(priority[i]), 5),
                             leading_features=drivers))
            if "review_threshold" in model:
                hits[-1]["flagged"] = bool(priority[i] >= model["review_threshold"])
        print(json.dumps(hits, indent=2))
        return

    y = np.array([r[3] for r in data])
    # Entire emitted source files stay together. Remove normalized body duplicates
    # from training whenever their counterpart is in the held-out partition.
    folds = np.array([int(digest(r[4])[:8], 16) % 5 for r in data])
    report = dict(functions=len(y), mismatches=int(y.sum()), folds=[])
    for fold in range(5):
        test = np.flatnonzero(folds == fold)
        clones = {data[i][5] for i in test}
        train = [i for i in np.flatnonzero(folds != fold) if data[i][5] not in clones]
        if len(test) < 20:
            parser.error('five source-file folds with at least 20 evaluation functions each are required')
        model = fit(x[train], y[train])
        methods = {'model': score(x[test], model), 'lowest_similarity': x[test, 5], 'largest_original': x[test, 0]}
        record = dict(fold=fold, train=len(train), test=len(test), mismatches=int(y[test].sum()),
                      average_precision={}, reviews={})
        for name, values in methods.items():
            ordered = test[np.argsort(-values, kind='stable')]
            relevance = y[ordered]
            precision = relevance.cumsum() / np.arange(1, len(ordered)+1)
            record['average_precision'][name] = float(precision[relevance == 1].mean()) if relevance.any() else None
            picked = ordered[:20]
            record['reviews'][name] = [dict(va=data[i][0], name=data[i][1], differs=bool(y[i])) for i in picked]
        report['folds'].append(record)
    report['found_in_100_reviews'] = {
        method: sum(r['differs'] for f in report['folds'] for r in f['reviews'][method])
        for method in methods}
    args.model.write_text(json.dumps(fit(x, y), indent=2)+'\n')
    args.report.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='folds'}, indent=2))


if __name__ == '__main__':
    main()
