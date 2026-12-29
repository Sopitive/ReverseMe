#!/usr/bin/env python3
"""Rank functions in a decompile-all tree by similarity to known examples.

python3 tools/xmatch/pattern_search.py TREE --example 0xDCFC4 --example 0x397E78
Use --lines 7-17 with one example to search for its operation inside other functions.
Add --evaluate to hide each whole-function example in turn. Inputs are module-relative RVAs.
"""
import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path


TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*|>>|<<|->|==|!=|<=|>=|&&|\|\||\+\+|--|[^\s]', re.S)
KEYWORDS = set("if else do while for return switch case default goto break continue sizeof char short int long float double signed unsigned void const struct".split())


def normalize(tokens, structure_only):
    calls = set()
    normalized = []
    for i, t in enumerate(tokens):
        if t.startswith(('"', "'")):
            t = 'literal'
        elif t[0].isdigit():
            n = int(t, 16 if t.lower().startswith('0x') else 10)
            t = str(n) if n <= 256 else 'large'
        elif t.isidentifier() and t not in KEYWORDS:
            if i + 1 < len(tokens) and tokens[i + 1] == '(':
                if not structure_only and t.startswith('sub_'):
                    calls.add('callee ' + t)
                t = 'call'
            elif re.fullmatch(r'a\d+', t):
                t = 'arg'
            elif t in ('_BYTE', '_WORD', '_DWORD', '_QWORD', '__int64', '__int16', '__m128'):
                pass
            else:
                t = 'var'
        normalized.append(t)
    return normalized, calls


def features(source, structure_only):
    body = source.partition('{')[2]
    tokens = [t for t in TOKEN.findall(body) if not t.startswith(('/*', '//'))]
    normalized, result = normalize(tokens, structure_only)
    result.update(' '.join(group) for group in zip(normalized, normalized[1:], normalized[2:]))
    return result, len(tokens)


def body_lines(source):
    # Keep source line numbers while ignoring braces, comments, and whitespace.
    before, _, body = source.partition('{')
    number = before.count('\n') + 1
    current = []
    for match in re.finditer(TOKEN.pattern + r'|\n', body, TOKEN.flags):
        token = match.group()
        breaks = token.count('\n')
        if token != '\n' and not token.startswith(('/*', '//')):
            current.append(token)
        if breaks:
            if current:
                yield number, current
                current = []
            number += breaks
    if current:
        yield number, current


def line_terms(tokens, structure_only):
    normalized, calls = normalize(tokens, structure_only)
    if not any(t.isidentifier() or t[0].isdigit() for t in normalized):
        return set()
    # Include the ends of short statements as well as their internal structure.
    seq = ['^', *normalized, '$']
    return calls | {' '.join(group) for group in zip(seq, seq[1:], seq[2:])}


def best_region(query, candidates, gap_cost=1.0):
    # Local alignment rewards ordered matching statements. An extra or missing
    # statement costs one unit, so an insertion need not split a larger match.
    width = len(query)
    previous = [(0.0, 0)] * (width + 1)
    best = (0.0, 0, 0)
    for number, terms in candidates:
        row = [(0.0, number)]
        for j, (target, weight) in enumerate(query, 1):
            overlap = len(target & terms)
            similarity = 2 * overlap / (len(target) + len(terms))
            score, start = previous[j - 1]
            diagonal = (score + weight * (2 * similarity - 1), start if score else number)
            up, left = previous[j], row[-1]
            entry = max((0.0, number), diagonal, (up[0] - gap_cost, up[1]), (left[0] - gap_cost, left[1]))
            row.append(entry)
            if entry[0] > best[0]:
                best = (entry[0], entry[1], number)
        previous = row
    return best


def window_match(query, candidates, weights):
    """Score contiguous windows by cosine similarity of weighted term sets."""
    target = set().union(*(terms for _, terms in query))
    target_mass = sum(weights.get(t, 1.0) for t in sorted(target))
    candidates = list(candidates)
    best = (0.0, 0, 0)
    # Allow an operation to be folded into fewer lines or split across more.
    for width in sorted({min(len(candidates), w) for w in
                         (1, max(1, len(query)//2), len(query), 2*len(query))} - {0}):
        counts = Counter()
        mass = overlap = 0.0
        for i, (line, terms) in enumerate(candidates):
            if i >= width:
                for term in candidates[i-width][1]:
                    counts[term] -= 1
                    if counts[term] == 0:
                        weight = weights.get(term, 1.0)
                        mass -= weight
                        if term in target:
                            overlap -= weight
            for term in terms:
                if counts[term] == 0:
                    weight = weights.get(term, 1.0)
                    mass += weight
                    if term in target:
                        overlap += weight
                counts[term] += 1
            if i+1 >= width:
                score = round(overlap / math.sqrt(target_mass * mass), 12)
                if score > best[0]:
                    best = (score, candidates[i+1-width][0], line)
    return best


def search_region(args, names, example, limits):
    profile = json.loads(args.profile.read_text()) if args.profile else {}
    gap = profile.get('gap_cost', 1.0)
    minimum = profile.get('minimum_score', 0.0)
    if not math.isfinite(gap) or gap <= 0 or not 0 <= minimum <= 1:
        raise ValueError('invalid region calibration parameters')
    files = sorted((args.tree / 'fn').glob('*.c'))
    paths = {int(path.stem, 16): path for path in files}
    if example not in paths:
        raise ValueError('example has no decompiled body')
    source = paths[example].read_text(errors='replace')
    first, last = limits
    if not 1 <= first <= last <= len(source.splitlines()):
        raise ValueError('line range is outside the example file')

    def statements(text):
        for number, tokens in body_lines(text):
            terms = line_terms(tokens, args.structure_only)
            if terms:
                yield number, terms

    selected = [(number, terms) for number, terms in statements(source) if first <= number <= last]
    query = [(terms, math.log2(1 + len(terms))) for _, terms in selected]
    if not query:
        raise ValueError('selected lines contain no searchable statements')
    possible = sum(weight for _, weight in query)
    hits = []
    for rva, path in paths.items():
        if rva == example:
            continue
        lines = statements(path.read_text(errors='replace'))
        if 'term_weights' in profile:
            score, start, end = window_match(selected, lines, profile['term_weights'])
        else:
            score, start, end = best_region(query, lines, gap)
            score /= possible
        if score and score >= minimum:
            hits.append((score, rva, start, end))
    hits.sort(key=lambda h: (-h[0], h[1]))
    results = []
    for score, rva, start, end in hits[:args.top]:
        path = paths[rva]
        results.append(dict(rva=hex(rva), name=names.get(rva), score=round(score, 5),
                            file=str(path), start_line=start, end_line=end,
                            snippet='\n'.join(path.read_text(errors='replace').splitlines()[start-1:end])))
    return dict(functions=len(files), example=hex(example), example_lines=[first, last], hits=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tree', type=Path)
    parser.add_argument('--example', action='append', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--top', type=int, default=10)
    parser.add_argument('--structure-only', action='store_true')
    parser.add_argument('--evaluate', action='store_true')
    parser.add_argument('--lines', metavar='FIRST-LAST', help='match the selected 1-based inclusive source lines')
    parser.add_argument('--profile', type=Path, help='calibrated gap cost and score cutoff for --lines')
    args = parser.parse_args()
    if args.profile and not args.lines:
        parser.error('--profile requires --lines')
    examples = sorted(set(args.example))
    if args.top < 1 or (args.evaluate and len(examples) < 2):
        parser.error('use a positive --top and at least two distinct examples for evaluation')

    names = {}
    manifest = args.tree / 'manifest.jsonl'
    if manifest.is_file():
        for line in manifest.read_text().splitlines():
            r = json.loads(line)
            names[int(r['rva'], 16)] = r['name']

    if args.lines:
        match = re.fullmatch(r'(\d+)-(\d+)', args.lines)
        if not match or len(examples) != 1 or args.evaluate:
            parser.error('--lines requires FIRST-LAST, one example, and no --evaluate')
        try:
            report = search_region(args, names, examples[0], tuple(map(int, match.groups())))
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps(report, indent=2))
        return

    vocab, documents, lengths = {}, {}, {}
    df = Counter()
    for path in sorted((args.tree / 'fn').glob('*.c')):
        rva = int(path.stem, 16)
        terms, lengths[rva] = features(path.read_text(errors='replace'), args.structure_only)
        doc = {vocab.setdefault(t, len(vocab)) for t in terms}
        documents[rva] = doc
        df.update(doc)
    if any(not documents.get(e) for e in examples):
        parser.error('an example has no usable body in this tree')
    n = len(documents)
    weights = {t: (1 + math.log((n + 1) / (count + 1))) ** 2 for t, count in df.items()}
    norms = {r: math.sqrt(sum(weights[t] for t in doc)) for r, doc in documents.items()}
    similarities = {}
    for e in examples:
        similarities[e] = {r: sum(weights[t] for t in doc & documents[e]) / (norms[e] * norms[r])
                           if norms[r] else 0 for r, doc in documents.items()}

    def ranking(seeds):
        # Each example can describe a different implementation of the family.
        return sorted((r for r in documents if r not in seeds),
                      key=lambda r: (-max(similarities[e][r] for e in seeds), r))

    report = {'functions': n, 'examples': list(map(hex, examples)), 'hits': []}
    for r in ranking(examples)[:args.top]:
        e = max(examples, key=lambda v: similarities[v][r])
        report['hits'].append(dict(rva=hex(r), name=names.get(r), score=round(similarities[e][r], 5),
                                   closest_example=hex(e)))
    if args.evaluate:
        report['held_out'] = []
        for h in examples:
            seeds = [e for e in examples if e != h]
            ranked = ranking(seeds)
            baseline = sorted(ranked, key=lambda r: (min(abs(math.log1p(lengths[r]) - math.log1p(lengths[e])) for e in seeds), r))
            report['held_out'].append(dict(rva=hex(h), name=names.get(h), rank=ranked.index(h) + 1,
                                           length_only_rank=baseline.index(h) + 1))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
