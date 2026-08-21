"""Check the local wheel contains public source and excludes development-only files."""

from __future__ import annotations

from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
WHEELS = sorted((ROOT / "dist").glob("ccm_core-*.whl"))


def main() -> None:
    if len(WHEELS) != 1:
        raise SystemExit("expected exactly one ccm-core wheel")
    with ZipFile(WHEELS[0]) as archive:
        contents = set(archive.namelist())
    required = {
        "ccm_core/__init__.py",
        "ccm_core/canonical.py",
        "ccm_core/cli.py",
        "ccm_core/journal.py",
        "ccm_core/models.py",
    }
    missing = sorted(required - contents)
    prohibited_prefixes = ("tests/", "fixtures/", ".github/")
    prohibited = sorted(item for item in contents if item.startswith(prohibited_prefixes))
    if missing or prohibited:
        message = f"wheel content validation failed: missing={missing}, prohibited={prohibited}"
        raise SystemExit(message)
    print(f"VALID wheel={WHEELS[0].name} files={len(contents)}")


if __name__ == "__main__":
    main()
