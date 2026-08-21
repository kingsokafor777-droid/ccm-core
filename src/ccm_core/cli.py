"""Local contract validation and journal verification CLI for ccm-core."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from .journal import JournalEntry, verify_journal
from .models import (
    Assessment,
    AuditPackage,
    ControlException,
    EvidenceItem,
    RemediationItem,
    TechnicalControl,
)

T = TypeVar("T", bound=BaseModel)
MODEL_KINDS: dict[str, type[BaseModel]] = {
    "assessment": Assessment,
    "audit-package": AuditPackage,
    "control": TechnicalControl,
    "evidence": EvidenceItem,
    "exception": ControlException,
    "remediation": RemediationItem,
}


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read valid JSON from {path}") from exc


def _validate(model: type[T], source: Any) -> T:
    try:
        return model.model_validate_json(json.dumps(source))
    except ValidationError as exc:
        raise ValueError(exc.json()) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ccm-core",
        description="Validate deterministic ccm-core records.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate", help="Validate one ccm-core JSON record.")
    validate.add_argument("kind", choices=sorted(MODEL_KINDS))
    validate.add_argument("path", type=Path)
    journal = subparsers.add_parser(
        "verify-journal",
        help="Verify a JSON array of journal entries.",
    )
    journal.add_argument("path", type=Path)
    journal.add_argument("--expected-head-hash")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            record = _validate(MODEL_KINDS[args.kind], _load_json(args.path))
            payload = {"valid": True, "kind": args.kind, "record": record.model_dump(mode="json")}
        else:
            raw_entries = _load_json(args.path)
            if not isinstance(raw_entries, list):
                raise ValueError("journal input must be a JSON array")
            entries = tuple(_validate(JournalEntry, value) for value in raw_entries)
            result = verify_journal(entries, expected_head_hash=args.expected_head_hash)
            payload = result.model_dump(mode="json")
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
        return 0 if payload.get("valid", True) else 1
    except ValueError as exc:
        error = {"valid": False, "error": str(exc)}
        print(json.dumps(error, sort_keys=True, separators=(",", ":")))
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
