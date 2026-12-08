#!/usr/bin/env python3
"""Build the gate against this fork and the actual proof_verdict in a supplied LEZ checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("lez", type=Path)
parser.add_argument("upstream", type=Path, help="bincode upstream 3.1.0 succinct receipt on the same input")
parser.add_argument("po2", type=int, help="segment limit small enough to require a join")
parser.add_argument("receipt", type=Path, help="save or recheck a bincode fork receipt")
parser.add_argument("--input", type=Path, default=Path(__file__).with_name("transfer.input"),
                    help="framed transfer input, defaults to the checked-in test fixture")
parser.add_argument("--guest", type=Path, required=True, help="guest binary built with the fork's Keccak root")
parser.add_argument("--upstream-guest", type=Path, help="upstream guest binary used for the comparison receipt")
parser.add_argument("--compare-fork", type=Path,
                    help="check that another honest fork receipt has the same public data and a different seal")
args = parser.parse_args()
installed_guest = args.lez / "artifacts/lee/privacy_preserving_circuit/privacy_preserving_circuit.bin"
upstream_guest = args.upstream_guest or installed_guest
with tempfile.TemporaryDirectory(prefix="lez-receipt-gate-") as tmp:
    manifest = Path(tmp) / "Cargo.toml"
    quote = lambda path: json.dumps(str(path.resolve()))
    manifest.write_text(f'''[package]
name = "lez-receipt-gate"
version = "0.1.0"
edition = "2024"
[profile.release]
lto = true
[[bin]]
name = "lez-receipt-gate"
path = {quote(Path(__file__).with_suffix(".rs"))}
[dependencies]
anyhow = "1"
borsh = "1"
bincode = "1.3"
proof_verdict = {{ path = {quote(args.lez / "lee/proof_verdict")} }}
risc0-circuit-recursion = {{ path = {quote(root / "risc0/circuit/recursion")}, default-features = false }}
risc0-circuit-keccak = {{ path = {quote(root / "risc0/circuit/keccak")}, default-features = false }}
risc0-zkp = {{ path = {quote(root / "risc0/zkp")}, default-features = false }}
risc0-zkvm = {{ path = {quote(root / "risc0/zkvm")}, features = ["prove"] }}
[patch.crates-io]
risc0-zkvm = {{ path = {quote(root / "risc0/zkvm")} }}
''')
    shutil.copyfile(root / "Cargo.lock", Path(tmp) / "Cargo.lock")
    env = os.environ.copy()
    env.pop("RISC0_DEV_MODE", None)
    env["RISC0_PROVER"] = "local"
    env["RISC0_EXECUTOR"] = "local"
    env.setdefault("CARGO_TARGET_DIR", str(root / "target"))
    command = ["cargo", "run", "--release", "--manifest-path", str(manifest), "--",
               args.guest.resolve(), args.input.resolve(), args.upstream.resolve(), str(args.po2),
               args.receipt.resolve(), upstream_guest.resolve()]
    if args.compare_fork:
        command.append(args.compare_fork.resolve())
    subprocess.run(command, cwd=root, env=env, check=True)
