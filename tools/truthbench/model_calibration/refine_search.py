"""Fit term rarity on the example DLL, tune on calibration, evaluate frozen profiles."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path

import numpy as np

from calibrate import average_precision, cutoff, load, metrics, region_pairs, search, write


def compare(seeds, pool, profile):
    if 'term_weights' not in profile:
        return region_pairs(seeds, pool, profile['gap_cost'])
    scores = [search.window_match(query, candidate, profile['term_weights'])[0]
              for _, query in seeds for _, candidate in pool]
    labels = [a == b for a, _ in seeds for b, _ in pool]
    return np.array(labels), np.array(scores)


def evaluate(seeds, pool, profile):
    labels, scores = compare(seeds, pool, profile)
    result = metrics(labels, scores, profile['minimum_score'])
    result['mean_query_ap'] = float(np.mean([
        average_precision(y, s) for y, s in zip(labels.reshape(len(seeds), -1),
                                                scores.reshape(len(seeds), -1))]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path)
    parser.add_argument('output', type=Path, help='directory containing the fresh challenge build')
    args = parser.parse_args()
    seeds = load(args.corpus/'examples')[0]
    calibration = load(args.corpus/'calibration')[0]
    baseline = json.loads((args.corpus/'region-profile.json').read_text())
    frequency = Counter()
    for _, lines in seeds:
        frequency.update(set().union(*(terms for _, terms in lines)))
    best = baseline
    best_f1 = evaluate(seeds, calibration, baseline)['f1']
    trials = {}
    for exponent in (1, 2, 3):
        weights = {t: (1 + math.log((1+len(seeds))/(1+n)))**exponent
                   for t, n in sorted(frequency.items())}
        profile = dict(term_weights=weights)
        labels, scores = compare(seeds, calibration, profile)
        f1, profile['minimum_score'] = cutoff(labels, scores, positive_only=True)
        trials[exponent] = f1
        if f1 > best_f1:
            best, best_f1 = profile, f1
    write(args.output/'region-profile.json', best)
    report = dict(validation_f1_by_exponent=trials)
    for name, directory in [('calibration',args.corpus), ('test',args.corpus), ('challenge',args.output)]:
        pool, _, _, counts = load(directory/name)
        report[name] = dict(corpus=counts, previous=evaluate(seeds,pool,baseline),
                            refined=evaluate(seeds,pool,best))
    write(args.output/'comparison.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
