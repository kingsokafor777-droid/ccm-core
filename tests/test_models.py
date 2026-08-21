from __future__ import annotations

import pytest
from pydantic import ValidationError

from ccm_core import (
    Assessment,
    AssessmentStatus,
    AuditPackage,
    CollectorProvenance,
    ControlException,
    EvidenceItem,
    EvidenceKind,
    ExceptionStatus,
    RemediationItem,
    RemediationStatus,
    RiskLevel,
    TechnicalControl,
)

from .helpers import TIMESTAMP, asset, evidence


def test_evidence_seals_and_detects_change() -> None:
    sealed = evidence().seal()
    assert sealed.verify_integrity()
    changed = sealed.model_copy(update={"payload_reference": "fixture://changed"})
    assert not changed.verify_integrity()
    with pytest.raises(ValidationError):
        EvidenceItem.model_validate({**sealed.model_dump(), "unexpected": "field"})


def test_assessment_enforces_coverage_and_evidence_cardinality() -> None:
    sealed = evidence().seal()
    assessment = Assessment(
        assessment_id="assessment_mfa_001",
        tenant_id="tenant_demo",
        control_id="iam_mfa_required",
        control_version="1.0.0",
        status=AssessmentStatus.PARTIAL,
        risk=RiskLevel.HIGH,
        assessed_at=TIMESTAMP,
        evidence_ids=(sealed.evidence_id,),
        evidence_hashes=(sealed.content_hash or "",),
        affected_assets=(asset(),),
        coverage_percent=86,
        summary="One privileged identity lacks MFA in the assessed scope.",
        explanation_code="mfa_missing",
        owner_team="cloud_security",
        remediation_sla_days=14,
    )
    assert assessment.status == AssessmentStatus.PARTIAL
    with pytest.raises(ValidationError):
        Assessment.model_validate({**assessment.model_dump(), "evidence_hashes": ()})
    with pytest.raises(ValidationError):
        Assessment.model_validate(
            {
                **assessment.model_dump(),
                "status": AssessmentStatus.NOT_ASSESSED,
                "coverage_percent": 1,
            }
        )


def test_exception_remediation_and_audit_package_rules() -> None:
    with pytest.raises(ValidationError):
        ControlException(
            exception_id="exception_001",
            tenant_id="tenant_demo",
            control_id="iam_mfa_required",
            status=ExceptionStatus.APPROVED,
            scope_assets=(asset(),),
            justification="Temporary migration exception.",
            requested_by="security_owner",
            effective_at=TIMESTAMP,
            expires_at="2026-09-21T17:42:00Z",
        )
    with pytest.raises(ValidationError):
        RemediationItem(
            remediation_id="remediation_001",
            tenant_id="tenant_demo",
            assessment_id="assessment_mfa_001",
            control_id="iam_mfa_required",
            status=RemediationStatus.CLOSED,
            priority=RiskLevel.HIGH,
            owner_team="cloud_security",
            created_at=TIMESTAMP,
        )
    sealed = evidence().seal()
    package = AuditPackage(
        package_id="package_001",
        tenant_id="tenant_demo",
        created_at=TIMESTAMP,
        created_by="audit_service",
        selection_query_hash=sealed.payload_hash,
        evidence_ids=(sealed.evidence_id,),
        evidence_hashes=(sealed.content_hash or "",),
        control_versions=("iam_mfa_required@1.0.0",),
        redaction_policy_id="internal_default",
    ).seal()
    assert package.manifest_hash is not None


def test_contract_boundary_validators_cover_assets_controls_and_windows() -> None:
    assert asset().asset_key.startswith("asset_")
    with pytest.raises(ValidationError):
        CollectorProvenance(
            collector_id="aws_identity_collector",
            collector_version="0.1.0",
            source_type="aws_iam_list_users",
            scope={"": "missing-key"},
        )
    with pytest.raises(ValidationError):
        evidence().model_validate(
            {
                **evidence().model_dump(),
                "observation_window_start": "2026-08-21T18:42:00Z",
                "observation_window_end": "2026-08-21T17:42:00Z",
            }
        )
    with pytest.raises(ValidationError):
        EvidenceItem.model_validate(
            {**evidence().model_dump(), "observation_window_start": TIMESTAMP}
        )
    with pytest.raises(ValidationError):
        EvidenceItem.model_validate(
            {**evidence().model_dump(), "observation_window_end": TIMESTAMP}
        )
    with pytest.raises(ValidationError):
        TechnicalControl(
            control_id="iam_mfa_required",
            control_version="1.0.0",
            title="Require MFA",
            intent="Require multi-factor authentication.",
            rule_id="iam_mfa_required",
            expected_evidence_kinds=(),
            severity=RiskLevel.HIGH,
            owner_team="cloud_security",
        )
    with pytest.raises(ValidationError):
        TechnicalControl(
            control_id="iam_mfa_required",
            control_version="1.0.0",
            title="Require MFA",
            intent="Require multi-factor authentication.",
            rule_id="iam_mfa_required",
            expected_evidence_kinds=(EvidenceKind.CONFIGURATION, EvidenceKind.CONFIGURATION),
            severity=RiskLevel.HIGH,
            owner_team="cloud_security",
        )


def test_workflow_contracts_reject_missing_evidence_invalid_windows_and_bad_hashes() -> None:
    with pytest.raises(ValidationError):
        Assessment(
            assessment_id="assessment_missing_evidence",
            tenant_id="tenant_demo",
            control_id="iam_mfa_required",
            control_version="1.0.0",
            status=AssessmentStatus.FAIL,
            risk=RiskLevel.HIGH,
            assessed_at=TIMESTAMP,
            evidence_ids=(),
            evidence_hashes=(),
            affected_assets=(),
            coverage_percent=0,
            summary="No evidence was captured.",
            explanation_code="evidence_missing",
            owner_team="cloud_security",
        )
    with pytest.raises(ValidationError):
        ControlException(
            exception_id="exception_invalid_window",
            tenant_id="tenant_demo",
            control_id="iam_mfa_required",
            status=ExceptionStatus.PROPOSED,
            scope_assets=(asset(),),
            justification="Temporary migration exception.",
            requested_by="security_owner",
            effective_at="2026-09-21T17:42:00Z",
            expires_at=TIMESTAMP,
        )
    with pytest.raises(ValidationError):
        AuditPackage(
            package_id="package_invalid_hash",
            tenant_id="tenant_demo",
            created_at=TIMESTAMP,
            created_by="audit_service",
            selection_query_hash=evidence().payload_hash,
            evidence_ids=(evidence().evidence_id,),
            evidence_hashes=("invalid",),
            control_versions=("iam_mfa_required@1.0.0",),
            redaction_policy_id="internal_default",
        )
