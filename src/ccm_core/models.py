"""Versioned ccm-core domain contracts.

The models describe technical evidence and operational workflow state. They do
not assert certification, audit opinion, or compliance attestation.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Annotated, Any, Final, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .canonical import CanonicalizationError, require_digest, sha256_digest, stable_identifier

SCHEMA_VERSION: Final = "ccm.core/v1"
UTC_TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
UTCDateTime = Annotated[str, StringConstraints(pattern=UTC_TIMESTAMP_PATTERN.pattern)]
StableId = Annotated[str, StringConstraints(pattern=ID_PATTERN.pattern)]
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class StrictModel(BaseModel):
    """Shared fail-closed Pydantic configuration for all public contracts."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Provider(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GENERIC = "generic"


class EvidenceKind(str, Enum):
    CONFIGURATION = "configuration"
    ACTIVITY = "activity"
    INVENTORY = "inventory"
    ATTESTATION = "attestation"
    DERIVED = "derived"


class Sensitivity(str, Enum):
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class AssessmentStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"
    ERROR = "error"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ExceptionStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class RemediationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    VERIFIED = "verified"
    CLOSED = "closed"


class AssetRef(StrictModel):
    """Provider-scoped asset identity without raw cloud credentials or secrets."""

    provider: Provider
    tenant_id: StableId
    account_or_subscription_id: NonEmpty
    asset_type: NonEmpty
    asset_id: NonEmpty
    region: str | None = Field(default=None, max_length=128)
    display_name: str | None = Field(default=None, max_length=256)

    def identity_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)

    @property
    def asset_key(self) -> str:
        return stable_identifier("asset", self.identity_projection())


class CollectorProvenance(StrictModel):
    """The collection context that gives an evidence item its operational meaning."""

    collector_id: StableId
    collector_version: NonEmpty
    source_type: NonEmpty
    source_api_version: str | None = Field(default=None, max_length=128)
    scope: dict[str, str] = Field(default_factory=dict)
    query_hash: str | None = Field(default=None, max_length=128)

    @field_validator("scope")
    @classmethod
    def _validate_scope(cls, value: dict[str, str]) -> dict[str, str]:
        for key, item in value.items():
            if not key or not item:
                raise ValueError("scope keys and values must be non-empty strings")
        return value


class EvidenceItem(StrictModel):
    """Immutable evidence metadata with a hash over its canonical projection."""

    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    evidence_id: StableId
    tenant_id: StableId
    kind: EvidenceKind
    asset: AssetRef
    provenance: CollectorProvenance
    collected_at: UTCDateTime
    observation_window_start: UTCDateTime | None = None
    observation_window_end: UTCDateTime | None = None
    expires_at: UTCDateTime | None = None
    sensitivity: Sensitivity
    content_type: NonEmpty
    payload_reference: NonEmpty
    payload_hash: str
    labels: tuple[StableId, ...] = ()
    content_hash: str | None = None

    @field_validator("payload_hash", "content_hash")
    @classmethod
    def _validate_digest(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_time_window(self) -> EvidenceItem:
        if self.observation_window_start and not self.observation_window_end:
            raise ValueError("observation_window_start requires observation_window_end")
        if self.observation_window_end and not self.observation_window_start:
            raise ValueError("observation_window_end requires observation_window_start")
        if (
            self.observation_window_start
            and self.observation_window_end
            and self.observation_window_start > self.observation_window_end
        ):
            raise ValueError("observation window start must not be after its end")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def computed_hash(self) -> str:
        return sha256_digest(self.hash_projection())

    def seal(self) -> EvidenceItem:
        return self.model_copy(update={"content_hash": self.computed_hash()})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == self.computed_hash()


class FrameworkMapping(StrictModel):
    """Versioned framework identifier and provenance without copied proprietary text."""

    framework_id: StableId
    framework_version: NonEmpty
    external_control_id: NonEmpty
    mapping_rationale: NonEmpty
    source_reference: NonEmpty
    license_reference: str | None = Field(default=None, max_length=512)
    reviewed_by: StableId
    reviewed_at: UTCDateTime
    effective_at: UTCDateTime
    retired_at: UTCDateTime | None = None


class TechnicalControl(StrictModel):
    """Executable technical-control definition and framework mapping metadata."""

    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    control_id: StableId
    control_version: NonEmpty
    title: NonEmpty
    intent: NonEmpty
    rule_id: StableId
    expected_evidence_kinds: tuple[EvidenceKind, ...]
    severity: RiskLevel
    owner_team: StableId
    framework_mappings: tuple[FrameworkMapping, ...] = ()
    supersedes_control_version: str | None = Field(default=None, max_length=128)

    @field_validator("expected_evidence_kinds")
    @classmethod
    def _require_evidence_kind(cls, value: tuple[EvidenceKind, ...]) -> tuple[EvidenceKind, ...]:
        if not value:
            raise ValueError("technical controls require at least one expected evidence kind")
        if len(set(value)) != len(value):
            raise ValueError("expected evidence kinds must not contain duplicates")
        return value


class Assessment(StrictModel):
    """Deterministic result from a versioned rule over explicit evidence IDs."""

    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    assessment_id: StableId
    tenant_id: StableId
    control_id: StableId
    control_version: NonEmpty
    status: AssessmentStatus
    risk: RiskLevel
    assessed_at: UTCDateTime
    evidence_ids: tuple[StableId, ...]
    evidence_hashes: tuple[str, ...]
    affected_assets: tuple[AssetRef, ...]
    coverage_percent: int = Field(ge=0, le=100)
    summary: NonEmpty
    explanation_code: StableId
    owner_team: StableId
    remediation_sla_days: int | None = Field(default=None, ge=1, le=3650)

    @field_validator("evidence_hashes")
    @classmethod
    def _validate_evidence_hashes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for digest in value:
            require_digest(digest)
        return value

    @model_validator(mode="after")
    def _validate_assessment_evidence(self) -> Assessment:
        if self.status == AssessmentStatus.NOT_ASSESSED and self.coverage_percent != 0:
            raise ValueError("not_assessed results must have zero coverage")
        if self.status != AssessmentStatus.NOT_ASSESSED and not self.evidence_ids:
            raise ValueError("assessments require evidence unless status is not_assessed")
        if len(self.evidence_ids) != len(self.evidence_hashes):
            raise ValueError("evidence_ids and evidence_hashes must have matching lengths")
        return self


class CompensatingControl(StrictModel):
    control_reference: NonEmpty
    rationale: NonEmpty
    evidence_ids: tuple[StableId, ...]


class ControlException(StrictModel):
    """Time-bounded, auditable exception record; approval workflow lives in ccm-casework."""

    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    exception_id: StableId
    tenant_id: StableId
    control_id: StableId
    status: ExceptionStatus
    scope_assets: tuple[AssetRef, ...]
    justification: NonEmpty
    compensating_controls: tuple[CompensatingControl, ...] = ()
    requested_by: StableId
    approved_by: StableId | None = None
    approved_at: UTCDateTime | None = None
    effective_at: UTCDateTime
    expires_at: UTCDateTime

    @model_validator(mode="after")
    def _validate_approval(self) -> ControlException:
        if self.effective_at >= self.expires_at:
            raise ValueError("exception effective_at must be before expires_at")
        if self.status == ExceptionStatus.APPROVED and (
            self.approved_by is None or self.approved_at is None
        ):
            raise ValueError("approved exceptions require approver and approval timestamp")
        return self


class RemediationItem(StrictModel):
    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    remediation_id: StableId
    tenant_id: StableId
    assessment_id: StableId
    control_id: StableId
    status: RemediationStatus
    priority: RiskLevel
    owner_team: StableId
    owner_id: StableId | None = None
    created_at: UTCDateTime
    due_at: UTCDateTime | None = None
    verification_evidence_ids: tuple[StableId, ...] = ()
    closure_reason: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def _validate_closure(self) -> RemediationItem:
        if self.status == RemediationStatus.CLOSED and not self.verification_evidence_ids:
            raise ValueError("closed remediation requires verification evidence")
        return self


class AuditPackage(StrictModel):
    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    package_id: StableId
    tenant_id: StableId
    created_at: UTCDateTime
    created_by: StableId
    selection_query_hash: str
    evidence_ids: tuple[StableId, ...]
    evidence_hashes: tuple[str, ...]
    control_versions: tuple[str, ...]
    redaction_policy_id: StableId
    manifest_hash: str | None = None

    @field_validator("selection_query_hash", "manifest_hash")
    @classmethod
    def _validate_package_digest(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @field_validator("evidence_hashes")
    @classmethod
    def _validate_evidence_hashes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for digest in value:
            require_digest(digest)
        return value

    @model_validator(mode="after")
    def _validate_package_contents(self) -> AuditPackage:
        if not self.evidence_ids or len(self.evidence_ids) != len(self.evidence_hashes):
            raise ValueError("audit packages require one evidence hash for each evidence ID")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"manifest_hash"}, exclude_none=True)

    def seal(self) -> AuditPackage:
        return self.model_copy(update={"manifest_hash": sha256_digest(self.hash_projection())})


def deterministic_id(prefix: str, projection: dict[str, Any]) -> str:
    """Public helper for deriving an opaque, deterministic contract identifier."""
    try:
        return stable_identifier(prefix, projection)
    except CanonicalizationError as exc:
        raise ValueError(str(exc)) from exc
