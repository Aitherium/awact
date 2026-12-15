#!/usr/bin/env python3
"""Publish-time moat guard for awact wheel and sdist artifacts."""
from __future__ import annotations

import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable, List, Tuple

_MONOREPO_RE = re.compile(
    r"^\s*(?:from|import)\s+(?:lib|services|apps|AitherOS)\b",
    re.MULTILINE,
)
_INTERNAL_RE = re.compile(
    r"\b(?:D-\d{3,5}|HKP\d{3}|VFY\d{3}|SHW\d{3}|EC\d{3}|AWP\d{3})\b|"
    r"[A-Za-z]:\\AitherOS-Fresh"
)
_KEYSTONE = ("awact/__init__.py", "awact/engine.py", "awact/cli.py")


def _iter_members(archive: Path) -> Iterable[Tuple[str, str]]:
    if archive.suffix == ".whl":
        with zipfile.ZipFile(archive) as zf:
            for name in zf.namelist():
                if name.endswith((".py", ".md", ".toml", ".json")):
                    yield name, zf.read(name).decode("utf-8", errors="replace")
    else:
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and member.name.endswith((".py", ".md", ".toml", ".json")):
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        yield member.name, fobj.read().decode("utf-8", errors="replace")


def check_archive(archive: Path) -> List[str]:
    findings: List[str] = []
    seen: List[str] = []
    for name, text in _iter_members(archive):
        seen.append(name)
        if name.endswith("check_moat_boundary.py"):
            continue
        if name.endswith(".py") and _MONOREPO_RE.search(text):
            findings.append(f"MOAT001 {archive.name}:{name}: monorepo import")
        if _INTERNAL_RE.search(text):
            findings.append(f"MOAT002 {archive.name}:{name}: internal identifier or drive path")
    for req in _KEYSTONE:
        if not any(s.endswith(req) for s in seen):
            findings.append(f"MOAT003 {archive.name}: missing keystone module {req}")
    return findings


def main(argv: List[str]) -> int:
    paths = [Path(a) for a in argv[1:]]
    if not paths:
        dist = Path(__file__).resolve().parents[1] / "dist"
        whls = sorted(dist.glob("awact-*.whl"))
        sdists = sorted(dist.glob("awact-*.tar.gz"))
        if whls:
            paths.append(whls[-1])
        if sdists:
            paths.append(sdists[-1])
    if not paths:
        print("check_moat_boundary: no built artifacts found in dist/", file=sys.stderr)
        return 2
    bad: List[str] = []
    for p in paths:
        if not p.is_file():
            print(f"check_moat_boundary: unreadable {p}", file=sys.stderr)
            return 2
        bad.extend(check_archive(p))
    for item in bad:
        print(f"FAIL {item}")
    if bad:
        return 1
    print(f"moat guard OK ({len(paths)} artifact(s) verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
