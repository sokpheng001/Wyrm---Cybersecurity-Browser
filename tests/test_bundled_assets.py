#------------------------------------------------------------------------------
# Wyrm — tests/test_bundled_assets.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Guard: every asset loaded at runtime via scripts._load("name") must be bundled in wyrm.spec, and must exist
on disk. This catches the 'works in dev (reads from the source tree) but missing from the built app' crash class
(e.g. reader.js, which shipped unbundled until this guard)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _loaded_names() -> set[str]:
    names = set()
    for py in (ROOT / "wyrm").rglob("*.py"):
        for m in re.finditer(r"""_load\(\s*["']([^"']+)["']""", py.read_text(encoding="utf-8")):
            names.add(m.group(1))
    return names


def test_every_loaded_asset_exists_and_is_bundled():
    spec = (ROOT / "wyrm.spec").read_text(encoding="utf-8")
    loaded = _loaded_names()
    assert loaded, "expected to find at least one _load(...) call"
    missing_disk, missing_spec = [], []
    for name in sorted(loaded):
        if not (ROOT / "wyrm" / name).is_file():
            missing_disk.append(name)
        # wyrm.spec lists the source as "wyrm/<name>" (forward slashes)
        if f"wyrm/{name}" not in spec:
            missing_spec.append(name)
    assert not missing_disk, f"_load() references missing files: {missing_disk}"
    assert not missing_spec, f"_load()-ed assets not bundled in wyrm.spec (will crash in the built app): {missing_spec}"
