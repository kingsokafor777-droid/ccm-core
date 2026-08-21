from __future__ import annotations

import json
from pathlib import Path

from ccm_core.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_cli_validates_fixture_and_verifies_journal(capsys: object) -> None:
    evidence = ROOT / "fixtures" / "safe-evidence.json"
    journal = ROOT / "fixtures" / "safe-journal.json"
    assert main(["validate", "evidence", str(evidence)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True  # type: ignore[attr-defined]
    assert main(["verify-journal", str(journal)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True  # type: ignore[attr-defined]


def test_cli_rejects_invalid_json_and_schema_exports_exist(capsys: object, tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{", encoding="utf-8")
    assert main(["validate", "evidence", str(invalid)]) == 2
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]
    journal_object = tmp_path / "journal-object.json"
    journal_object.write_text("{}", encoding="utf-8")
    assert main(["verify-journal", str(journal_object)]) == 2
    assert json.loads(capsys.readouterr().out)["valid"] is False  # type: ignore[attr-defined]
    schemas = ROOT / "schemas" / "v1"
    assert {path.name for path in schemas.glob("*.schema.json")} == {
        "assessment.schema.json",
        "audit-package.schema.json",
        "control-exception.schema.json",
        "evidence-item.schema.json",
        "journal-entry.schema.json",
        "remediation-item.schema.json",
        "technical-control.schema.json",
    }
