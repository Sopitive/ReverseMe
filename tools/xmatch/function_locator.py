#!/usr/bin/env python3
"""Locate functions by intent in a ReverseMe analysis database, offline.

rm db game.dll --out game.sqlite
python3 tools/xmatch/function_locator.py game.sqlite "which function creates a crash report?"
Add --tree DIR from decompile-all to include printable file signatures in comparisons.
--examples adds JSONL description/evidence training pairs to the bundled vocabulary.
"""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
import sqlite3


STOP = set("a an the to from when or and that of for in on it which where who what does do "
           "is this by can could would i we me my please find locate function functions "
           "game application specific file files".split())
WORDS = re.compile(r'[A-Za-z]+[0-9]*|[0-9]+')
CAMEL = re.compile(r'([a-z])([A-Z])|([A-Z])(?=[A-Z][a-z])')
COMPARE = re.compile(r'(?:==|!=)\s*(0[xX][0-9A-Fa-f]{6,16}|\d{6,20})\b')


def words(text):
    result = set()
    for symbol in WORDS.findall(text):
        split = CAMEL.sub(lambda m: (m[1]+' '+m[2]) if m[1] else m[3]+' ', symbol)
        for word in [symbol.lower(), *split.lower().split()]:
            if len(word) > 1 and word not in STOP:
                result.add(word)
                if word.endswith(('ches','shes','xes','sses','zes')):
                    result.add(word[:-2])
                if word.endswith('s'):
                    result.add(word[:-1])
    return result


def query_weights(query, examples):
    """Translate descriptions to evidence terms by cosine against labeled examples."""
    pairs = []
    df = Counter()
    for path in examples:
        for line in path.read_text().splitlines():
            row = json.loads(line)
            description = words(row['description'])
            pairs.append((description, words(row['evidence'])))
            df.update(description)
    tokens = words(query)
    weights = dict.fromkeys(tokens, 1.5)
    idf = {t: 1 + math.log((1+len(pairs))/(1+n)) for t,n in df.items()}
    def norm(terms):
        return math.sqrt(sum(idf.get(t, 1)**2 for t in terms)) or 1
    for description, evidence in pairs:
        sim = sum(idf[t]**2 for t in tokens & description) / (norm(tokens)*norm(description))
        if sim:
            for t in evidence:
                weights[t] = max(weights.get(t, 0), 0.85*sim)
    return weights


def signatures(tree):
    for path in (tree/'fn').glob('*.c'):
        rva = int(path.stem, 16)
        for lineno,line in enumerate(path.read_text(errors='replace').splitlines(), 1):
            for m in COMPARE.finditer(line):
                number = int(m[1], 16 if m[1].lower().startswith('0x') else 10)
                if not 0 < number < 2**64:
                    continue
                raw = number.to_bytes((number.bit_length()+7)//8, 'little')
                if all(32 <= c < 127 for c in raw) and sum(chr(c).isalpha() for c in raw) >= 2:
                    value = raw.decode('ascii')
                    yield rva, 'comparison', f'{m[1]} ({value!r} little-endian), {path.name}:{lineno}', words(value) | {'signature'}


def locate(db, tree, query, examples, limit):
    if tree and (tree/'meta.json').is_file():
        module = db.execute("SELECT value FROM meta WHERE key='module'").fetchone()
        tree_module = json.loads((tree/'meta.json').read_text()).get('module')
        if module and tree_module and tree_module.casefold() != module[0].casefold():
            raise ValueError('decompile tree and database refer to different modules')
    weights = query_weights(query, examples)
    names = dict(db.execute('SELECT rva,display FROM functions'))
    matches = defaultdict(list)
    by_term = defaultdict(set)
    def add(rva, kind, value, terms):
        overlap = terms & weights.keys()
        if rva in names and overlap:
            matches[rva].append((kind,value,overlap))
            for t in overlap:
                by_term[t].add(rva)
    for rva, name in names.items():
        if name and not name.startswith('sub_'):
            add(rva, 'name', name, words(name))
    for kind, sql in [
        ('string','SELECT DISTINCT func,text FROM string_users_v WHERE text IS NOT NULL'),
        ('import','SELECT DISTINCT func,import FROM import_calls_v WHERE import IS NOT NULL'),
        ('callee',"""SELECT DISTINCT x.src_func,f.name FROM xrefs x JOIN functions f ON f.rva=x.dst
                     WHERE x.kind IN ('call','tail') AND f.name IS NOT NULL""")]:
        for rva, value in db.execute(sql):
            add(rva, kind, value, words(value))
    if tree:
        for record in signatures(tree):
            add(*record)
    scores = {t: w * (1 + math.log((1+len(names))/(1+len(by_term[t])))) for t,w in weights.items()}
    hits = []
    for rva, records in matches.items():
        strongest = Counter()
        evidence = []
        for kind,value,terms in records:
            factor = {'comparison':1.25, 'callee':0.65}.get(kind,1)
            contribution = {t: scores[t]*factor for t in terms}
            for t,v in contribution.items():
                strongest[t] = max(strongest[t],v)
            evidence.append((sum(contribution.values()), kind, value, sorted(terms)))
        hits.append(dict(rva=hex(rva), name=names[rva], score=round(sum(strongest.values()),5),
                         evidence=[dict(kind=k, value=v, terms=t)
                                   for _,k,v,t in sorted(evidence,reverse=True)[:5]]))
    return sorted(hits,key=lambda h:(-h['score'],int(h['rva'],16)))[:limit]


def main():
    parser = argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('database',type=Path)
    parser.add_argument('query')
    parser.add_argument('--tree',type=Path)
    parser.add_argument('--examples',type=Path,action='append',default=[])
    parser.add_argument('--top',type=int,default=10)
    args = parser.parse_args()
    if args.top < 1 or (args.tree and not (args.tree/'fn').is_dir()):
        parser.error('expected a positive result limit and a decompile-all tree containing fn/')
    examples = [Path(__file__).with_name('locator_examples.jsonl'), *args.examples]
    try:
        with sqlite3.connect(args.database.resolve().as_uri()+'?mode=ro',uri=True) as db:
            hits = locate(db,args.tree,args.query,examples,args.top)
    except (sqlite3.Error,OSError,ValueError,KeyError) as error:
        parser.error(str(error))
    print(json.dumps(hits,indent=2))


if __name__ == '__main__':
    main()
