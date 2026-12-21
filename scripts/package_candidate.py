"""Build a reproducible native release/candidate archive; never publish or include runtime secrets.

Usage:
    python scripts/package_candidate.py [--no-build] [--target TRIPLE] [--output-dir DIR] [--name STEM]

Produces a deterministic ZIP archive, adjacent `.sha256`, member `SHA256SUMS`,
dependency inventory (`dependencies.json`), and build provenance (`provenance.json`).
Dirty checkouts are labeled `-dev-` unless `--name` is specified explicitly.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.check_output(args, cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument(
        "--target",
        default=None,
        help="Optional cargo target triple (binaries read from target/<triple>/release)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts",
        help="Directory where archive and .sha256 are written (default: artifacts/)",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="Explicit archive stem (without .zip); defaults to spine-<version>[-dev]-<target>",
    )
    args = parser.parse_args()

    build_cmd = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "spine-core",
        "-p",
        "spine-cli",
        "-p",
        "spine-gateway",
    ]
    if args.target:
        build_cmd.extend(["--target", args.target])
    if not args.no_build:
        subprocess.run(build_cmd, cwd=ROOT, check=True)

    metadata = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))
    version = next(p["version"] for p in metadata["packages"] if p["name"] == "spine-core")
    rustc = run("rustc", "-vV").decode().strip()
    host_target = next(
        line.split(": ", 1)[1] for line in rustc.splitlines() if line.startswith("host:")
    )
    target = args.target or host_target
    commit = run("git", "rev-parse", "HEAD").decode().strip()
    status = run("git", "status", "--porcelain").decode().strip()

    target_root = Path(metadata["target_directory"])
    bin_dir = (target_root / args.target / "release") if args.target else (target_root / "release")
    suffix = ".exe" if "windows" in target else ""

    entries = {}
    for name in ("spine", "spine-core", "spine-gateway"):
        entries["bin/" + name + suffix] = (bin_dir / (name + suffix)).read_bytes()
    for name in (
        "LICENSE",
        "Cargo.lock",
        "README.md",
        "ARCHITECTURE.md",
        "THREAT_MODEL.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "docs/AGENT_WEB_QUICKSTART.md",
        "docs/COMPLETION_STATUS.md",
        "docs/NATIVE_OPERATIONS.md",
        "docs/SEED_RUNBOOK.md",
        "docs/CRYPTO_REVIEW_PACKET.md",
        "docs/DEPENDENCY_EXCEPTIONS.md",
        "docs/UNSAFE_AUDIT.md",
    ):
        entries[name] = (ROOT / name).read_bytes()
    for path in sorted((ROOT / "examples/config").glob("*.toml")):
        entries["examples/" + path.name] = path.read_bytes()

    inventory = [
        {
            "name": p["name"],
            "version": p["version"],
            "license": p["license"],
            "source": p["source"],
        }
        for p in metadata["packages"]
    ]
    entries["dependencies.json"] = json.dumps(inventory, indent=2, sort_keys=True).encode()

    # Hash actual repository inputs, including untracked source; do not archive them.
    sources = run(
        "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"
    ).split(b"\0")
    source_hash = hashlib.sha256()
    for raw in sorted(set(sources)):
        if not raw:
            continue
        path = ROOT / os.fsdecode(raw)
        if path.is_file():
            source_hash.update(raw + b"\0" + hashlib.sha256(path.read_bytes()).digest())

    release_status = (
        "dirty local candidate; not a tagged release"
        if status
        else "release candidate artifact; external cryptographic review and tag authorization remain separate"
    )
    entries["provenance.json"] = json.dumps(
        {
            "version": version,
            "target": target,
            "base_commit": commit,
            "dirty_checkout": bool(status),
            "source_digest_sha256": source_hash.hexdigest(),
            "rustc": rustc,
            "status": release_status,
            "build_command": " ".join(build_cmd),
        },
        indent=2,
        sort_keys=True,
    ).encode()
    entries["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(entries.items())
    ).encode()

    output = args.output_dir
    output.mkdir(parents=True, exist_ok=True)
    if args.name:
        stem = args.name
    elif status:
        stem = f"spine-{version}-dev-{target}"
    else:
        stem = f"spine-{version}-{target}"
    archive = output / f"{stem}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for name, data in sorted(entries.items()):
            entry = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o755 if name.startswith("bin/") else 0o644) << 16
            bundle.writestr(entry, data)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="utf-8"
    )
    print(archive)


if __name__ == "__main__":
    main()
