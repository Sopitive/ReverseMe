#!/usr/bin/env python3
"""Generate replacements for a selected range of C lines with a local checkpoint.

Use --samples to return a single batch as a JSON array. With --cap, --module,
--tree and --va, recompile each batch and print progress as JSON lines to stderr.
The final JSON object on stdout includes the exact replacement when one is found.
first_exact is a one-based sample index (zero if the input already matches).
"""
import argparse
import json
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer


def span_prompt(source, listing, start, end, same_height=False, marked=False):
    lines = source.splitlines(keepends=True)
    if not 1 <= start <= end <= len(lines):
        raise ValueError("line range must lie within the function (one-based, inclusive)")
    if marked:
        before = ''.join(lines[:start - 1])
        selected = ''.join(lines[start - 1:end]).rstrip('\r\n')
        after = ''.join(lines[end:])
        from train import PROMPT
        marked_source = before + "/* BEGIN EDIT */\n" + selected + "\n/* END EDIT */\n" + after
        # The fixed-C prefix stays in the input. Only newly emitted tokens are returned.
        return PROMPT(listing, marked_source) + before
    if same_height:
        from train import PROMPT
        return PROMPT(listing, source) + ''.join(lines[:start - 1])
    selected = ''.join(lines[start - 1:end])
    prompt = (
        "Rewrite the selected C lines so MSVC reproduces the original instructions. "
        "Preserve identifiers and side effects. Output only the replacement C.\n"
        "### Original | rebuilt assembly\n" + listing.rstrip() +
        "\n### C before selection\n" + ''.join(lines[:start - 1]) +
        "\n### Selected C\n" + selected +
        "\n### C after selection\n" + ''.join(lines[end:]) +
        "\n### Replacement C\n```c\n"
    )
    return prompt


def surrounding_context(source, start, end, radius, hunks, tokenizer, budget=384):
    """Add numbered C near the span and the closest compiler-mapped mismatch."""
    lines = source.splitlines()
    lo, hi = max(1, start - radius), min(len(lines), end + radius)
    numbered = [f"L{i} {lines[i-1]}" for i in range(lo, hi + 1)]
    mapped = [h for h in hunks if h.get('lo') and h.get('hi') and h.get('listing')]
    assembly = []
    if mapped:
        closest = min(mapped, key=lambda h: max(0, start - h['hi'], h['lo'] - end))
        assembly = closest['listing'].rstrip().splitlines()
    # Keep the base prompt intact. Bound the extra input even for very long lines.
    parts = []
    for label, body, limit in [('C around selected lines', numbered, budget // 2),
                               ('Closest line-mapped assembly difference', assembly, budget // 2)]:
        if body:
            tokens = tokenizer.encode('### ' + label + '\n' + '\n'.join(body) + '\n',
                                      add_special_tokens=False)
            parts.append(tokenizer.decode(tokens[:limit]))
    return '\n'.join(parts) + '\n'


def generate_spans(model, tokenizer, prompts, samples, seed, max_new_tokens, line_counts=None, eos_only=False):
    inputs = tokenizer(prompts, padding=True, return_tensors='pt',
                       add_special_tokens=False).to(model.device)
    input_tokens = inputs.input_ids.shape[1]
    window = model.config.max_position_embeddings
    if input_tokens + max_new_tokens > window:
        raise ValueError(f"full input ({input_tokens}) and output allowance ({max_new_tokens}) "
                         f"exceed the checkpoint window ({window})")
    torch.manual_seed(seed)
    with torch.inference_mode():
        outputs = model.generate(**inputs, use_cache=True, do_sample=True,
                                 temperature=0.8, top_p=0.97, num_return_sequences=samples,
                                 max_new_tokens=max_new_tokens, pad_token_id=tokenizer.pad_token_id)
    results = []
    for i, output in enumerate(outputs[:, inputs.input_ids.shape[1]:]):
        reply = tokenizer.decode(output, skip_special_tokens=True)
        if eos_only:
            complete = tokenizer.eos_token_id in output.tolist()
            replacement = reply if not reply or reply.endswith('\n') else reply + '\n'
            results.append(replacement if complete else None)
            continue
        if line_counts is not None:
            count = line_counts[i // samples]
            lines = reply.splitlines(keepends=True)
            if len(lines) < count:
                results.append(None)
                continue
            replacement = ''.join(lines[:count])
            if replacement.endswith('\n'):
                results.append(replacement)
            elif tokenizer.eos_token_id in output.tolist():
                results.append(replacement + '\n')
            else:
                results.append(None)
            continue
        text, fence, _ = reply.partition('```')
        complete = bool(fence) or tokenizer.eos_token_id in output.tolist()
        results.append(text.rstrip('\n') + '\n' if complete and text.strip() else None)
    return [results[i:i + samples] for i in range(0, len(results), samples)]


def scoped_replacements(replies, source, start, end):
    """Discard visible prompt markers or a copied tail extending into following code."""
    lines = source.splitlines()
    following = [line.strip() for line in lines[end:] if line.strip()]
    selected_height = end - start + 1
    checked = []
    for reply in replies:
        if reply is None or any(marker in reply for marker in
                                ('/* BEGIN EDIT */', '/* END EDIT */', '/* RM:fn ')):
            checked.append(None)
            continue
        generated = [line.strip() for line in reply.splitlines() if line.strip()]
        # A brace alone is ambiguous. Check extra lines for a repeated statement.
        extra = len(generated) - selected_height
        echoes_tail = any(generated[-n:] == following[:n] and
                          any(line not in ('{', '}', '};') for line in following[:n])
                          for n in range(1, min(extra, len(following)) + 1))
        checked.append(None if echoes_tail else reply)
    return checked


def feedback_prompt(prompt, history, tokenizer, available_tokens):
    """Describe recent, distinct compiler-tested edits to this function only."""
    if not history:
        return prompt
    budget = min(384, available_tokens - len(tokenizer.encode(prompt, add_special_tokens=False)))
    if budget < 48:
        return prompt
    header = "### Previous attempts at this section. Try a different replacement.\n"
    chunks = []
    # Give each entry room for both the verdict and some of its replacement.
    entries = history[-3:]
    per_entry = (budget - len(tokenizer.encode(header, add_special_tokens=False))) // len(entries)
    for replacement, result in entries:
        verdict = result['verdict']
        detail = (result.get('error') or '').splitlines()[:1] if verdict == 'compile-error' else []
        score = ''
        if verdict != 'compile-error' and result.get('edits') is not None:
            score = f", {result['edits']} instruction differences"
        snippet = f"{verdict}{score}: " + repr(replacement)
        if detail:
            snippet = f"compile-error ({detail[0][:90]}): " + repr(replacement)
        if result.get('starting_point'):
            snippet = 'Starting span: ' + snippet
        tokens = tokenizer.encode(snippet, add_special_tokens=False)[:per_entry - 2]
        chunks.append(tokenizer.decode(tokens))
    return header + '\n'.join(chunks) + '\n' + prompt


def search_span(source, start, end, cap, batch_size, sample, compile_candidates, on_batch=None, sample_with_history=None):
    """Sample the same span until an independently compiled candidate is byte-exact."""
    if cap < 1 or batch_size < 1:
        raise ValueError("cap and batch size must be positive")
    lines = source.splitlines(keepends=True)
    if not 1 <= start <= end <= len(lines):
        raise ValueError("invalid source span")
    prefix, suffix = ''.join(lines[:start - 1]), ''.join(lines[end:])
    baseline, = compile_candidates([source])
    if not baseline or baseline['verdict'] in ('compile-error', 'no-result'):
        raise RuntimeError(f"starting function did not compile: {baseline}")
    report = dict(attempts=0, unique_candidates=0, incomplete=0, repeats=0,
                  first_exact=None, replacement=None, verdict=baseline['verdict'])
    if baseline['verdict'] == 'exact':
        report.update(first_exact=0, replacement=''.join(lines[start - 1:end]))
        return report

    seen = {source}
    history = [(''.join(lines[start - 1:end]), dict(baseline, starting_point=True))]
    while report['attempts'] < cap:
        offset = report['attempts']
        count = min(batch_size, cap - offset)
        if offset and sample_with_history is not None:
            replacements = sample_with_history(count, offset, history)
        else:
            replacements = sample(count, offset)
        if len(replacements) != count:
            raise RuntimeError("unexpected number of samples")
        candidates = []
        for i, replacement in enumerate(replacements, offset + 1):
            if replacement is None:
                report['incomplete'] += 1
                continue
            candidate = prefix + replacement + suffix
            if candidate in seen:
                report['repeats'] += 1
                continue
            seen.add(candidate)
            candidates.append((i, replacement, candidate))
        report['attempts'] += count
        report['unique_candidates'] += len(candidates)
        if candidates:
            texts = [c for _, _, c in candidates]
            results = compile_candidates(texts)
            if len(results) != len(texts) or not all(results):
                raise RuntimeError("compiler returned an incomplete batch")
            for (i, replacement, candidate), result in zip(candidates, results):
                if sample_with_history is not None and result['verdict'] != 'exact':
                    history.append((replacement, result))
                    history = history[-3:]
                if result['verdict'] == 'exact':
                    if len(texts) > 1:
                        confirmed, = compile_candidates([candidate])
                        if not confirmed:
                            raise RuntimeError("missing verification result")
                        if confirmed['verdict'] != 'exact':
                            continue
                    report.update(first_exact=i, replacement=replacement, verdict='exact')
                    break
        if on_batch:
            on_batch(report.copy())
        if report['first_exact'] is not None:
            break
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ckpt', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--listing', type=Path, required=True)
    parser.add_argument('--start', type=int, required=True)
    parser.add_argument('--end', type=int, required=True)
    parser.add_argument('--samples', type=int, default=3)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--max-new-tokens', type=int, default=120)
    formatting = parser.add_mutually_exclusive_group()
    formatting.add_argument('--marked-span', action='store_true',
                            help='provide the whole marked function and read replacement C through EOS')
    formatting.add_argument('--same-height', action='store_true',
                        help='generate exactly as many lines as selected, using the native edit prompt')
    parser.add_argument('--feedback', action='store_true',
                        help='include up to three recent distinct compiled attempts on each retry')
    parser.add_argument('--cap', type=int, help='compile batches until exact or this many samples')
    parser.add_argument('--batch-size', type=int, default=24, help='samples per compile-and-check round')
    parser.add_argument('--module', help='module name for recomp1')
    parser.add_argument('--tree', type=Path, help='emitted recompile tree')
    parser.add_argument('--va', type=lambda value: int(value, 0), help='function address')
    parser.add_argument('--context-lines', type=int, default=0,
                        help='add nearby numbered C lines and a source-mapped compiler mismatch')
    args = parser.parse_args()
    if args.feedback and args.cap is None:
        parser.error('--feedback requires --cap')
    if args.context_lines < 0:
        parser.error('--context-lines must be nonnegative')
    if args.context_lines and (not args.module or not args.tree or args.va is None):
        parser.error('--context-lines requires --module, --tree and --va')
    if args.cap is not None and (not args.module or not args.tree or args.va is None):
        parser.error('--cap requires --module, --tree and --va')
    if min(args.samples, args.max_new_tokens, args.batch_size) < 1 or (args.cap is not None and args.cap < 1):
        parser.error('sample, batch, cap and token counts must be positive')
    source = args.source.read_text(encoding='latin1')
    prompt = span_prompt(source, args.listing.read_text(),
                         args.start, args.end, args.same_height, args.marked_span)
    tok = AutoTokenizer.from_pretrained(args.ckpt, padding_side='left')
    tok.pad_token = tok.eos_token
    if args.context_lines:
        from localfix import recomp as compile_with_lines
        result, = compile_with_lines(args.module, str(args.tree.resolve()), args.va, [source])
        if not result or result['verdict'] == 'compile-error':
            raise RuntimeError(f"could not map source lines: {result}")
        prompt = surrounding_context(source, args.start, args.end, args.context_lines,
                                     result.get('hunks', []), tok) + prompt
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    model = AutoModelForCausalLM.from_pretrained(args.ckpt, dtype=torch.bfloat16).to(device).eval()
    def sample(count, offset, history=None):
        text = prompt
        if history:
            available = model.config.max_position_embeddings - args.max_new_tokens
            text = feedback_prompt(prompt, history, tok, available)
        spans, = generate_spans(model, tok, [text], count, args.seed + offset, args.max_new_tokens,
                                [args.end - args.start + 1] if args.same_height else None,
                                eos_only=args.marked_span)
        return scoped_replacements(spans, source, args.start, args.end) if args.marked_span else spans

    if args.cap is None:
        print(json.dumps(sample(args.samples, 0)))
    else:
        import sys
        from fix import recomp

        def compile_candidates(texts):
            return recomp(args.module, str(args.tree.resolve()), args.va, texts, False)

        report = search_span(source, args.start, args.end, args.cap, args.batch_size,
                             sample, compile_candidates,
                             lambda row: print(json.dumps(row), file=sys.stderr, flush=True),
                             sample_with_history=sample if args.feedback else None)
        print(json.dumps(report))


if __name__ == '__main__':
    main()
