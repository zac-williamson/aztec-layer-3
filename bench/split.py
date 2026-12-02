#!/usr/bin/env python3
"""Splits bb's per-command BB_BENCH trees (bb built with the L3X_BENCH_DIR hook, P2.30) into the
time a faster core prover would shorten and the time it would not.

  C  circuit construction: ACIR to a circuit (create_circuit, create_mega_circuit), loading
     bytecode (ChonkLoad), and the rest of the command outside the named phases;
  T  the trace: ProverInstance (wires, selectors, permutation and lookup polynomials);
  P  proving proper: Oink, sumcheck, PCS, HyperNova folding, the decider, ECCVM, Translator;
  V  native verification of the proof just made.

Usage: bench/split.py <bench-*.txt>... ; prints a row per command kind and a total.
"""
import re
import sys
from collections import defaultdict

UNIT = {'s': 1.0, 'ms': 1e-3, 'μs': 1e-6, 'µs': 1e-6, 'us': 1e-6, 'ns': 1e-9}
ANSI = re.compile(r'\x1b\[[0-9;]*m')
NODE = re.compile(r'^(\s*)(?:├─|└─)?\s*(.+?)\s+\[(\d+)\]\s+(?:[\d.]+\s*%)?\s*([\d.]+)(s|ms|μs|µs|us|ns)\b')
HEAD = re.compile(r'^=== (\S+) ([\d.]+) ms')


def parse(paths):
    cmds = []
    for path in paths:
        cur = None
        for raw in open(path, encoding='utf-8', errors='replace'):
            line = ANSI.sub('', raw.rstrip('\n'))
            h = HEAD.match(line)
            if h:
                cur = {'kind': h.group(1), 'wall': float(h.group(2)) / 1e3, 'nodes': []}
                cmds.append(cur)
                continue
            m = NODE.match(line)
            if m and cur is not None:
                name, level = m.group(2).strip(), int(m.group(3))
                cur['nodes'].append((level, name, float(m.group(4)) * UNIT[m.group(5)]))
    return cmds


def split(cmd):
    out = defaultdict(float)
    nodes = cmd['nodes']
    for i, (level, name, t) in enumerate(nodes):
        if level != 1:
            continue
        if name in ('create_circuit', 'create_mega_circuit'):
            out['C'] += t
        elif name == 'ProverInstance(Circuit&)':
            out['T'] += t
        elif name in ('UltraProver::construct_proof', 'Chonk::prove'):
            out['P'] += t
        elif name in ('UltraVerifier::verify_proof', 'ChonkVerifier::verify'):
            out['V'] += t
        elif name == 'Chonk::accumulate':
            # Its ProverInstance children (level 3) build the trace; the rest folds or decides.
            trace = 0.0
            for level2, name2, t2 in nodes[i + 1:]:
                if level2 <= 1:
                    break
                if level2 == 3 and name2 == 'ProverInstance(Circuit&)':
                    trace += t2
            out['T'] += trace
            out['P'] += t - trace
    out['C'] += max(0.0, cmd['wall'] - sum(out.values()))
    return out


def main():
    cmds = parse(sys.argv[1:])
    rows = defaultdict(lambda: defaultdict(float))
    for c in cmds:
        kind = c['kind']
        if kind == 'CircuitProve':
            kind = f"CircuitProve {'large' if c['wall'] > 20 else 'medium' if c['wall'] > 2 else 'small'}"
        r = rows[kind]
        r['n'] += 1
        r['wall'] += c['wall']
        for k, v in split(c).items():
            r[k] += v
    total = defaultdict(float)
    print(f"{'command':24} {'n':>4} {'wall s':>8} {'C':>7} {'T':>7} {'P':>7} {'V':>6}  P share")
    for kind, r in sorted(rows.items(), key=lambda kv: -kv[1]['wall']):
        for k, v in r.items():
            total[k] += v
        share = r['P'] / r['wall'] if r['wall'] else 0
        print(f"{kind:24} {int(r['n']):>4} {r['wall']:>8.2f} {r['C']:>7.2f} {r['T']:>7.2f} {r['P']:>7.2f} {r['V']:>6.2f}  {share:5.0%}")
    share = total['P'] / total['wall'] if total['wall'] else 0
    print(f"{'total':24} {int(total['n']):>4} {total['wall']:>8.2f} {total['C']:>7.2f} {total['T']:>7.2f} {total['P']:>7.2f} {total['V']:>6.2f}  {share:5.0%}")


if __name__ == '__main__':
    main()
