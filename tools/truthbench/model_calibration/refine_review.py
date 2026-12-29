"""Select regularization on calibration data subject to finding every observed failure."""
import argparse
import json
from pathlib import Path

from calibrate import average_precision, load, metrics, triage, write


def evaluate(x, y, model):
    scores = triage.score(x, model)
    return dict(**metrics(y, scores, model['review_threshold']),
                average_precision=average_precision(y, scores))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    _, x, y, _ = load(args.corpus/'examples')
    _, val_x, val_y, _ = load(args.corpus/'calibration')
    previous = json.loads((args.corpus/'review-model.json').read_text())
    models = [previous]
    for penalty in (0.001, 0.005, 0.05, 0.2, 1.0):
        model = triage.fit(x, y, regularization=penalty)
        model['review_threshold'] = float(min(triage.score(val_x, model)[val_y]))
        model['regularization'] = penalty
        models.append(model)
    def quality(model):
        m = evaluate(val_x, val_y, model)
        return -m['fn'], -m['fp'], m['average_precision']
    winner = max(models, key=quality)
    write(args.output/'review-model.json', winner)
    report = {}
    for stage, parent in [('calibration',args.corpus), ('test',args.corpus), ('challenge',args.output)]:
        _, x, y, _ = load(parent/stage)
        report[stage] = dict(previous=evaluate(x,y,previous), refined=evaluate(x,y,winner))
    write(args.output/'review-comparison.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
