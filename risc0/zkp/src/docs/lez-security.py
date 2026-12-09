#!/usr/bin/env python3
"""Reproduce the LEZ parameter ledger with exact rational arithmetic (Python 3.10+)."""
import argparse
import math
import re
from collections import Counter
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
ZKP = ROOT / "risc0/zkp/src/lib.rs"
RECURSION = ROOT / "risc0/circuit/recursion/src"
BABY_BEAR = ROOT / "risc0/core/src/field/baby_bear.rs"


def constant(source, name):
    match = re.search(rf'\bconst {name}: (?:usize|u32) = ([\d_]+);', source.read_text())
    if not match:
        raise ValueError(f"unrecognized {name} in {source}")
    return int(match[1].replace("_", ""))


def circuit(directory):
    taps = (directory / "taps.rs").read_text()
    cols = [set() for _ in range(3)]
    heights = []
    for offset, group, skip in re.findall(
        r'TapData\s*\{\s*offset: (\d+),\s*back: \d+,\s*group: (\d+),\s*combo: \d+,\s*skip: (\d+),', taps
    ):
        cols[int(group)].add(int(offset))
        heights.append(int(skip))
    widths = [len(group) for group in cols]
    assert sum(widths) == int(re.search(r'reg_count: (\d+)', taps)[1])

    # Interpret degrees through the generated verifier's indexed DAG. Globals are
    # constant in the trace variable. Count powers of the mixing challenge along
    # the actual selected MixState, including the shifts introduced by AndCond.
    fp, mix = [], []
    program = (directory / "poly_ext.rs").read_text()
    for op, operands in re.findall(r'PolyExtStep::(\w+)(?:\(([\d, ]+)\))?', program):
        args = [int(i) for i in re.findall(r'\d+', operands)]
        if op in ("Const", "ConstExt", "GetGlobal", "Get"):
            fp.append(int(op == "Get"))
        elif op in ("Add", "Sub", "Mul"):
            a, b = (fp[i] for i in args)
            fp.append(a + b if op == "Mul" else max(a, b))
        elif op == "True":
            mix.append((0, 0))
        elif op == "AndEqz":
            degree, count = mix[args[0]]
            mix.append((max(degree, fp[args[1]]), count + 1))
        elif op == "AndCond":
            degree, count = mix[args[0]]
            sub_degree, sub_count = mix[args[2]]
            mix.append((max(degree, fp[args[1]] + sub_degree), count + sub_count))
        else:
            raise ValueError(op)
    degree, count = mix[int(re.search(r'\bret: (\d+)', program)[1])]
    return widths, max(heights), len(heights), degree, count - 1


def bits(p):
    return -math.log2(p)


def profile(name, directory, po2, full):
    widths, taps, tap_count, air_degree, mix_degree = circuit(directory)
    h = 1 << po2
    rate_inv = constant(ZKP, "INV_RATE")
    n = h * rate_inv
    ext = constant(BABY_BEAR, "EXT_SIZE")
    prime_parts = re.search(r'const P: u32 = (\d+) \* \(1 << (\d+)\) \+ (\d+);', BABY_BEAR.read_text())
    prime = int(prime_parts[1]) * (1 << int(prime_parts[2])) + int(prime_parts[3])
    field = prime**ext
    fold = 1 << constant(ZKP, "FRI_FOLD_PO2")
    queries = constant(ZKP, "QUERIES")
    chunks = rate_inv
    check_width = ext * chunks
    assert air_degree <= chunks + 1
    stages = []

    def add(label, error, grind):
        stages.append((label, error, constant(ZKP, f"GRIND_{grind}_BITS")))

    # RAP degree is the upstream accumulator estimate, rounded up to whole
    # extension registers. Its applicability to each compiled lookup is open.
    rap_degree = math.ceil(widths[0] / ext) * (air_degree - 2) * h
    add("lookup (degree hypothesis)", Fraction(rap_degree, field), "LOOKUP")
    add("constraint mixing", Fraction(mix_degree, field), "POLY_MIX")
    add("DEEP (list size one)", Fraction(chunks * (h + taps - 1) + h - 1, field - h - n), "DEEP")
    # Zero, the shifted trace, and preimages of the query domain under z -> z^chunks.
    add("exceptional DEEP points", Fraction(1 + h + chunks * n, field), "DEEP")
    add("ALI mixing (upstream term)", Fraction(sum(widths), field), "POLY_MIX")

    def powers(domain, dimension, count):
        return Fraction((domain - dimension + 2) * (count - 1), 2 * field)

    add("DEEP quotient power batching", powers(n, h, sum(widths) + check_width), "FRI_MIX")
    dim, rounds = h, 0
    while dim > constant(ZKP, "FRI_MIN_DEGREE"):
        dim //= fold
        rounds += 1
        add(f"FRI fold {rounds}", powers(dim * rate_inv, dim, fold), "FRI_FOLD")
    agreement = (1 + Fraction(h + taps, n)) / 2
    # Poseidon2 draws up to four base elements to obtain a nonzero sample.
    add("FRI queries", (agreement + Fraction(1, field)) ** queries, "QUERY")
    raw = sum(p for _, p, _ in stages)
    weighted = sum(p / (1 << g) for _, p, g in stages)
    print(f"{name} 2^{po2}: widths={widths} taps={tap_count} max_taps={taps} "
          f"AIR_degree={air_degree} mix_degree={mix_degree} folds={rounds} final={dim}")
    if full:
        for label, error, grind in stages:
            print(f"  {label:29} {bits(error):7.3f} raw bits  {grind:2} work bits")
    print(f"  modeled sums: {bits(raw):.3f} raw bits, {bits(weighted):.3f} work-weighted bits")
    if name == "recursion":
        # All aggregate field payloads plus the directly opened rows of ONE
        # private column. This is an observation count, not a masking-rank proof.
        aggregate = check_width * queries + ext * (tap_count + check_width + rounds * queries * fold + dim)
        blinding = constant(RECURSION / "lib.rs", "RECURSION_ZK_CYCLES")
        print(f"  scalar observations: {queries} direct per column + {aggregate} aggregate; "
              f"{blinding} random cells per private column")
        assert blinding >= queries + aggregate
    return raw, weighted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sizes = parser.add_mutually_exclusive_group()
    sizes.add_argument("--po2", type=int, default=22, help="RV32IM segment height")
    sizes.add_argument("--heights", type=int, nargs="+", help="actual RV32IM heights, one per segment")
    parser.add_argument("--keccak-heights", type=int, nargs="+", default=[],
                        help="actual Keccak heights, one per accelerator batch")
    parser.add_argument("--segments", type=int, default=1, help="total RV32IM proofs in the receipt DAG")
    parser.add_argument("--recursions", type=int, default=1, help="total recursion proofs in the receipt DAG")
    parser.add_argument("--wrap", action="store_true", help="add the identity wrap at its own height")
    parser.add_argument("--terms", action="store_true")
    args = parser.parse_args()
    if args.heights and args.segments != 1:
        parser.error("--heights already specifies the number of segments")
    heights = Counter(args.heights) if args.heights else {args.po2: args.segments}
    if (min(heights) < 14 or max(heights) > constant(ZKP, "MAX_CYCLES_PO2")
            or min(args.segments, args.recursions) < 1):
        parser.error("use segment heights 14..24 and positive proof counts")
    if any(height not in range(14, 19) for height in args.keccak_heights):
        parser.error("use Keccak heights 14..18")
    segments = [
        (count, profile("rv32im", ROOT / "risc0/circuit/rv32im/src/zirgen", height, args.terms))
        for height, count in sorted(heights.items())
    ]
    keccak = [
        (count, profile("keccak", ROOT / "risc0/circuit/keccak/src/zirgen", height, args.terms))
        for height, count in sorted(Counter(args.keccak_heights).items())
    ]
    rec = profile("recursion", RECURSION, constant(RECURSION / "lib.rs", "RECURSION_PO2"), args.terms)
    wrap = (profile("recursion", RECURSION, constant(RECURSION / "lib.rs", "RECURSION_WRAP_PO2"), args.terms)
            if args.wrap else (0, 0))
    for i, label in enumerate(("raw", "work-weighted")):
        total = (sum(count * proof[i] for count, proof in segments + keccak)
                 + args.recursions * rec[i] + wrap[i])
        print(f"{sum(heights.values())} segments + {len(args.keccak_heights)} Keccak + "
              f"{args.recursions} recursions{' + wrap' if args.wrap else ''}: {bits(total):.3f} {label} bits")
    print("Conditional arithmetic ledger only. See lez-security.md for outstanding reductions and ZK.")


if __name__ == "__main__":
    main()
