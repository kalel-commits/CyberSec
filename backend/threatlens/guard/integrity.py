"""OWASP LLM04 Data Poisoning / LLM08 Vector Weaknesses: knowledge-base integrity.

Each corpus file's SHA-256 is recorded in manifest.json. At load time a file
whose hash doesn't match is refused, so a tampered document never reaches the
index. Regenerate after an intended edit with:

    python -m threatlens.guard.integrity --write
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from ..config import CORPUS_DIR

MANIFEST = "manifest.json"


def sha256(path: Path) -> str:
    # Normalise line endings so a Windows checkout hashes the same as Linux.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def corpus_files(corpus_dir: Path = CORPUS_DIR) -> list[Path]:
    return sorted(p for p in corpus_dir.glob("*.json") if p.name != MANIFEST)


def write_manifest(corpus_dir: Path = CORPUS_DIR) -> dict[str, str]:
    manifest = {p.name: sha256(p) for p in corpus_files(corpus_dir)}
    (corpus_dir / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify(corpus_dir: Path = CORPUS_DIR) -> tuple[list[Path], list[str]]:
    """Return (trusted_files, problems). Unlisted or modified files are not trusted."""
    manifest_path = corpus_dir / MANIFEST
    if not manifest_path.exists():
        return [], [f"{MANIFEST} missing: no corpus file is trusted"]
    manifest: dict[str, str] = json.loads(manifest_path.read_text(encoding="utf-8"))
    trusted, problems = [], []
    for path in corpus_files(corpus_dir):
        expected = manifest.get(path.name)
        if expected is None:
            problems.append(f"{path.name}: not in manifest (refused)")
        elif sha256(path) != expected:
            problems.append(f"{path.name}: hash mismatch, possible tampering (refused)")
        else:
            trusted.append(path)
    for name in manifest:
        if not (corpus_dir / name).exists():
            problems.append(f"{name}: listed in manifest but missing")
    return trusted, problems


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite the manifest from current files")
    args = parser.parse_args()
    if args.write:
        print(json.dumps(write_manifest(), indent=2))
    else:
        files, issues = verify()
        print(f"trusted: {[p.name for p in files]}")
        print("problems:", issues or "none")
        raise SystemExit(1 if issues else 0)
