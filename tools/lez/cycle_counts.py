#!/usr/bin/env python3
"""Count the padded trace rows of one execution under a segment limit. Nothing is proved."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("guest", type=Path, help="guest binary")
parser.add_argument("po2", type=int, help="segment limit")
parser.add_argument("--input", type=Path, default=Path(__file__).with_name("transfer.input"),
                    help="framed transfer input, defaults to the checked-in test fixture")
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix="lez-cycle-counts-") as tmp:
    manifest = Path(tmp) / "Cargo.toml"
    quote = lambda path: json.dumps(str(path.resolve()))
    manifest.write_text(f'''[package]
name = "lez-cycle-counts"
version = "0.1.0"
edition = "2024"
[[bin]]
name = "lez-cycle-counts"
path = {quote(Path(__file__).with_suffix(".rs"))}
[dependencies]
anyhow = "1"
risc0-circuit-recursion = {{ path = {quote(root / "risc0/circuit/recursion")}, default-features = false }}
risc0-zkvm = {{ path = {quote(root / "risc0/zkvm")}, features = ["prove"] }}
''')
    shutil.copyfile(root / "Cargo.lock", Path(tmp) / "Cargo.lock")
    env = os.environ.copy()
    env["RISC0_EXECUTOR"] = "local"
    env.setdefault("CARGO_TARGET_DIR", str(root / "target"))
    command = ["cargo", "run", "--release", "--manifest-path", str(manifest), "--",
               args.guest.resolve(), args.input.resolve(), str(args.po2)]
    subprocess.run(command, cwd=root, env=env, check=True)
