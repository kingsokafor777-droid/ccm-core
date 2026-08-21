"""Export stable JSON Schema documents for the public ccm-core v1 contract surface."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ccm_core.journal import JournalEntry
from ccm_core.models import (
    Assessment,
    AuditPackage,
    ControlException,
    EvidenceItem,
    RemediationItem,
    TechnicalControl,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOT = ROOT / "schemas" / "v1"
MODELS: dict[str, type[Any]] = {
    "assessment": Assessment,
    "audit-package": AuditPackage,
    "control-exception": ControlException,
    "evidence-item": EvidenceItem,
    "journal-entry": JournalEntry,
    "remediation-item": RemediationItem,
    "technical-control": TechnicalControl,
}


def main() -> None:
    SCHEMA_ROOT.mkdir(parents=True, exist_ok=True)
    for name, model in MODELS.items():
        target = SCHEMA_ROOT / f"{name}.schema.json"
        schema = json.dumps(
            model.model_json_schema(),
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        target.write_text(
            schema + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
