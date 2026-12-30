#!/usr/bin/env python3
"""Rank bytecmp misses for a per-function MSVC #pragma optimize("s", on) trial.

Run with tools/.uvenv/bin/python. Train on paired builds of the SAME emitted C.
The alternate build changes only the optimization pragma. Predict needs only a PE
and the normal bytecmp rows. It never edits source or accepts an unverified trial.
"""
import argparse
import collections
import json
import math
from pathlib import Path

import capstone
import numpy as np
import pefile
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP


def rows(path):
    data = json.loads(path.read_text())
    indexed = {r["va"]: r for r in data}
    if len(indexed) != len(data):
        raise ValueError(f"duplicate address in {path}")
    return indexed


def examples(pe_path, baseline):
    pe = pefile.PE(str(pe_path), fast_load=True)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if pe.FILE_HEADER.Machine != 0x8664:
        raise ValueError("requires an x64 PE")
    dis.detail = True
    for va, row in baseline.items():
        if row["exact_reloc"]:
            continue
        code = pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, row["orig"])
        ops = []
        external_ref = False
        for ins in dis.disasm(code, va):
            kinds = []
            for op in ins.operands:
                if op.type == X86_OP_REG:
                    kinds.append("r")
                elif op.type == X86_OP_MEM:
                    kinds.append("m")
                    if op.mem.base == X86_REG_RIP:
                        target = ins.address + ins.size + op.mem.disp
                        external_ref |= not va <= target < va + len(code)
                elif op.type == X86_OP_IMM:
                    kinds.append("i")
                    if ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP):
                        external_ref |= not va <= op.imm < va + len(code)
            ops.append(ins.mnemonic + "." + "".join(kinds))
        if not ops:
            continue
        # No address, symbol, source family, literal, or alternative-build information.
        feats = set(ops)
        # External PC-relative references usually require a linker relocation.
        feats.add("external-reference=" + str(external_ref))
        feats.update(a + "/" + b for a, b in zip(ops, ops[1:]))
        feats.add("length-bin=" + str(len(ops).bit_length()))
        delta = row["new"] - row["orig"]
        feats.add("size-delta=" + str(int(np.sign(delta)) * abs(delta).bit_length()))
        yield va, feats


def fit(records, balanced=False):
    if not records or len({y for _, y in records}) != 2:
        raise ValueError("training requires both successful and unsuccessful trials")
    counts = collections.Counter(f for features, _ in records for f in features)
    vocab = sorted(f for f, count in counts.items() if count >= 2)
    index = {f: i for i, f in enumerate(vocab)}
    # Sparse binary design matrix. Keep only the (example, feature) coordinates.
    coords = [(i, index[f]) for i, (fs, _) in enumerate(records) for f in sorted(fs) if f in index]
    coords.extend((i, len(vocab)) for i in range(len(records)))
    row, col = np.array(coords, dtype=np.intp).T
    y = np.array([int(label) for _, label in records])
    weight = len(y) / (2 * np.bincount(y)[y]) if balanced else np.ones(len(y))
    w = np.zeros(len(vocab) + 1)
    # Largest row sum of the absolute Hessian bounds its spectral norm.
    active = np.bincount(row)
    curvature = np.bincount(col, weights=(weight * active)[row]).max() / 4 + 1
    for _ in range(500):
        z = np.bincount(row, weights=w[col], minlength=len(y))
        p = 1 / (1 + np.exp(-np.clip(z, -40, 40)))
        error = (p - y) * weight
        gradient = np.bincount(col, weights=error[row], minlength=len(w))
        gradient[:-1] += w[:-1]
        w -= gradient / curvature
    return dict(weights=dict(zip(vocab, w[:-1].tolist())), bias=w[-1],
                balanced=balanced, examples=len(records), successes=int(y.sum()))


def score(model, features):
    weights = model["weights"]
    z = model["bias"] + math.fsum(weights.get(f, 0) for f in features)
    return float(1 / (1 + np.exp(-np.clip(z, -40, 40))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    train = subs.add_parser("train")
    train.add_argument("pe", type=Path)
    train.add_argument("baseline", type=Path)
    train.add_argument("favor_size", type=Path)
    train.add_argument("model", type=Path)
    train.add_argument("--balanced", action="store_true", help="weight successes and misses equally during training")
    predict = subs.add_parser("predict")
    predict.add_argument("pe", type=Path)
    predict.add_argument("baseline", type=Path)
    predict.add_argument("model", type=Path)
    args = parser.parse_args()
    base = rows(args.baseline)
    features = examples(args.pe, base)
    if args.command == "train":
        alt = rows(args.favor_size)
        if base.keys() != alt.keys() or any(r["orig"] != alt[v]["orig"] for v, r in base.items()):
            raise ValueError("paired builds must cover the same original functions")
        model = fit([(f, alt[va]["exact"]) for va, f in features], args.balanced)
        args.model.write_text(json.dumps(model, indent=2) + "\n")
    else:
        model = json.loads(args.model.read_text())
        ranked = sorted(((score(model, f), va) for va, f in features), reverse=True)
        for value, va in ranked:
            print(json.dumps(dict(va=hex(va), name=base[va]["name"],
                                  score=round(value, 6), trial='favor-size')))


if __name__ == "__main__":
    main()
