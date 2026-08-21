"""Build sealed, deterministic public fixtures without clocks, networks, or credentials."""

from __future__ import annotations

import json
from pathlib import Path

from ccm_core import (
    Assessment,
    AssessmentStatus,
    AssetRef,
    CollectorProvenance,
    EvidenceItem,
    EvidenceKind,
    JournalEntry,
    Provider,
    RiskLevel,
    Sensitivity,
    sha256_digest,
)
from ccm_core.journal import GENESIS_HASH

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
TIMESTAMP = "2026-08-21T17:42:00Z"


def dump(name: str, payload: object) -> None:
    (FIXTURES / name).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> None:
    FIXTURES.mkdir(exist_ok=True)
    asset = AssetRef(
        provider=Provider.AWS,
        tenant_id="tenant_demo",
        account_or_subscription_id="111122223333",
        asset_type="iam_identity",
        asset_id="alice-example",
        region="us-east-1",
    )
    evidence = EvidenceItem(
        evidence_id="evidence_iam_mfa_001",
        tenant_id="tenant_demo",
        kind=EvidenceKind.CONFIGURATION,
        asset=asset,
        provenance=CollectorProvenance(
            collector_id="aws_identity_collector",
            collector_version="0.1.0",
            source_type="aws_iam_list_users",
            source_api_version="2010-05-08",
            scope={"account": "111122223333", "region": "us-east-1"},
            query_hash=sha256_digest({"operation": "ListUsers"}),
        ),
        collected_at=TIMESTAMP,
        sensitivity=Sensitivity.INTERNAL,
        content_type="application/json",
        payload_reference="fixture://aws/iam/alice-example.json",
        payload_hash=sha256_digest({"identity": "alice-example", "mfa": False}),
        labels=("identity", "mfa"),
    ).seal()
    assessment = Assessment(
        assessment_id="assessment_mfa_001",
        tenant_id="tenant_demo",
        control_id="iam_mfa_required",
        control_version="1.0.0",
        status=AssessmentStatus.PARTIAL,
        risk=RiskLevel.HIGH,
        assessed_at=TIMESTAMP,
        evidence_ids=(evidence.evidence_id,),
        evidence_hashes=(evidence.content_hash or "",),
        affected_assets=(asset,),
        coverage_percent=86,
        summary="One privileged identity lacks MFA in the assessed scope.",
        explanation_code="mfa_missing",
        owner_team="cloud_security",
        remediation_sla_days=14,
    )
    first = JournalEntry(
        journal_entry_id="journal_entry_001",
        sequence=1,
        recorded_at=TIMESTAMP,
        actor_id="collector_service",
        action="evidence_recorded",
        subject_type="evidence_item",
        subject_id=evidence.evidence_id,
        reason="deterministic_fixture",
        previous_entry_hash=GENESIS_HASH,
    ).seal()
    second = JournalEntry(
        journal_entry_id="journal_entry_002",
        sequence=2,
        recorded_at="2026-08-21T17:43:00Z",
        actor_id="assessor_service",
        action="assessment_recorded",
        subject_type="assessment",
        subject_id=assessment.assessment_id,
        reason="deterministic_fixture",
        previous_entry_hash=first.entry_hash or "",
    ).seal()
    dump("safe-evidence.json", evidence.model_dump(mode="json"))
    dump("safe-assessment.json", assessment.model_dump(mode="json"))
    dump("safe-journal.json", [first.model_dump(mode="json"), second.model_dump(mode="json")])


if __name__ == "__main__":
    main()
