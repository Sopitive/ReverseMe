"""Fit on examples, select thresholds on calibration, then score the test DLL."""
import argparse
import csv
import json
import math
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools/xmatch'))
sys.path.insert(0, str(ROOT / 'tools/emit'))
import pattern_search as search
import rank_rechecks as triage


def write(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')


def load(directory):
    truth = json.loads((directory / 'truth.json').read_text())
    with (directory / 'oracle.tsv').open() as f:
        oracle = {r['name']: int(r['differences']) for r in csv.DictReader(f, delimiter='\t')}
    if set(oracle) != {r['name'] for r in truth} or len(oracle) != len(truth):
        raise ValueError('incomplete oracle output')
    bodies = []
    for item in truth:
        text = (directory / 'tree/fn' / ('%08X.c' % item['rva'])).read_text()
        lines = [(n, terms) for n, tokens in search.body_lines(text)
                 if (terms := search.line_terms(tokens, True))]
        bodies.append((item['family'], lines))
    rows = json.loads((directory / 'rows.json').read_text())
    data = triage.collect(directory / 'tree', rows, False)
    x = np.array([r[2] for r in data])
    y = np.array([oracle[r[1]] > 0 for r in data])
    return bodies, x, y, dict(total=len(truth), differences=sum(v > 0 for v in oracle.values()),
                              eligible=len(y), eligible_differences=int(y.sum()))


def region_pairs(seeds, candidates, gap):
    labels, scores = [], []
    for family, lines in seeds:
        query = [(terms, math.log2(1 + len(terms))) for _, terms in lines]
        total = sum(weight for _, weight in query)
        for candidate, target in candidates:
            score, _, _ = search.best_region(query, target, gap)
            labels.append(candidate == family)
            scores.append(score / total)
    return np.array(labels), np.array(scores)


def metrics(labels, scores, threshold):
    predicted = scores >= threshold
    tp = int(sum(predicted & labels))
    fp = int(sum(predicted & ~labels))
    fn = int(sum(~predicted & labels))
    tn = len(labels) - tp - fp - fn
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=tp/max(1,tp+fp),
                recall=tp/max(1,tp+fn), f1=2*tp/max(1,2*tp+fp+fn))


def cutoff(labels, scores, positive_only=False):
    # Maximize micro-F1, preferring the higher threshold when tied.
    thresholds = np.unique(scores)
    if positive_only:
        thresholds = thresholds[thresholds > 0]
    return max((metrics(labels, scores, t)['f1'], float(t)) for t in thresholds)


def average_precision(labels, scores):
    # Evaluate tied scores at one common threshold, independent of RVA/order.
    order = np.argsort(-scores)
    y, s = labels[order], scores[order]
    ends = np.r_[np.flatnonzero(s[:-1] != s[1:]), len(y)-1]
    hits = np.cumsum(y)[ends]
    return float(np.sum(np.diff(np.r_[0,hits])*hits/(1+ends))/max(1,sum(y)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--prior', type=Path, help='previous review model for baseline comparison')
    args = parser.parse_args()
    dest = args.directory
    seeds, train_x, train_y, train_counts = load(dest/'examples')
    validation, val_x, val_y, val_counts = load(dest/'calibration')
    trials = []
    for gap in (1.0, 0.5, 2.0):
        labels, scores = region_pairs(seeds, validation, gap)
        f1, threshold = cutoff(labels, scores, positive_only=True)
        trials.append((f1, gap, threshold))
    _, gap, minimum = max(trials, key=lambda trial: trial[0])
    write(dest/'region-profile.json', dict(gap_cost=gap, minimum_score=minimum))
    model = triage.fit(train_x, train_y)
    _, model['review_threshold'] = cutoff(val_y, triage.score(val_x, model))
    write(dest/'review-model.json', model)
    test, test_x, test_y, test_counts = load(dest/'test')
    report = dict(corpus=dict(examples=train_counts, calibration=val_counts, test=test_counts),
                  validation_region_trials=trials)
    region = {}
    for stage, pool in [('calibration',validation), ('test',test)]:
        labels, scores = region_pairs(seeds, pool, gap)
        groups = zip(np.split(labels,len(seeds)), np.split(scores,len(seeds)))
        region[stage] = dict(**metrics(labels,scores,minimum),
                             mean_query_average_precision=float(np.mean([average_precision(y,s) for y,s in groups])))
    report['region'] = region
    review = {}
    for stage,x,y in [('calibration',val_x,val_y), ('test',test_x,test_y)]:
        scores = triage.score(x,model)
        review[stage] = dict(**metrics(y,scores,model['review_threshold']),
                             average_precision=average_precision(y,scores),
                             byte_dissimilarity_ap=average_precision(y,x[:,5]))
    if args.prior:
        prior = json.loads(args.prior.read_text())
        if prior['features'] != triage.FEATURES:
            raise ValueError('incompatible prior')
        review['test']['previous_model_ap'] = average_precision(test_y, triage.score(test_x,prior))
    report['review'] = review
    write(dest/'calibration-report.json', report)
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
