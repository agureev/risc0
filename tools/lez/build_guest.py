#!/usr/bin/env python3
"""Build the transfer guest from a clean copy of the LEZ reference revision."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("lez", type=Path, help="LEZ git checkout")
parser.add_argument("output", type=Path, help="destination for the combined guest and kernel binary")
parser.add_argument("--upstream", action="store_true", help="use the original crates.io RISC Zero dependency")
args = parser.parse_args()
fork = Path(__file__).resolve().parents[2]
revision = "c0f9197e6a6e0e1b5bb90012cdde18ed6d3b7745"

with tempfile.TemporaryDirectory(prefix="lez-guest-") as tmp:
    src = Path(tmp)
    archive = src / "source.tar"
    subprocess.run(["git", "-C", args.lez, "archive", "-o", archive, revision], check=True)
    subprocess.run(["tar", "-xf", archive, "-C", src], check=True)
    if not args.upstream:
        manifest = src / "Cargo.toml"
        original = manifest.read_text()
        marker = "[patch.crates-io]\n"
        if original.count(marker) != 1:
            raise ValueError("expected one crates.io patch table in the LEZ manifest")
        patches = {"risc0-zkvm": fork / "risc0/zkvm", "risc0-zkvm-platform": fork / "risc0/zkvm/platform"}
        entries = "".join(f"{name} = {{ path = {json.dumps(str(path))} }}\n" for name, path in patches.items())
        manifest.write_text(original.replace(marker, marker + entries))

    # cargo risczero bake selects binary packages with this metadata table.
    guest = src / "lee/privacy_preserving_circuit"
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    prefixes = [(src, "/build/lez"), (fork, "/build/risc0"), (cargo_home, "/build/cargo")]
    flags = [f"--remap-path-prefix={path}={prefix}" for path, prefix in prefixes]
    with (guest / "Cargo.toml").open("a") as manifest:
        manifest.write("\n[package.metadata.risc0]\n")
        manifest.write(f"rustc-flags = {json.dumps(flags)}\n")
    subprocess.run(["cargo", "risczero", "bake", "-p", "privacy_preserving_circuit_program"], cwd=src, check=True)
    shutil.copyfile(guest / "elfs/privacy_preserving_circuit.elf", args.output)
    image = (guest / "elfs/privacy_preserving_circuit.iid").read_bytes()
    print(f"image={image.hex()} guest={args.output}")
