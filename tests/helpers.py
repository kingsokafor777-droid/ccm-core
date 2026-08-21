from __future__ import annotations

from ccm_core import (
    AssetRef,
    CollectorProvenance,
    EvidenceItem,
    EvidenceKind,
    Provider,
    Sensitivity,
    sha256_digest,
)

TIMESTAMP = "2026-08-21T17:42:00Z"


def asset() -> AssetRef:
    return AssetRef(
        provider=Provider.AWS,
        tenant_id="tenant_demo",
        account_or_subscription_id="111122223333",
        asset_type="iam_identity",
        asset_id="alice-example",
        region="us-east-1",
    )


def evidence() -> EvidenceItem:
    return EvidenceItem(
        evidence_id="evidence_iam_mfa_001",
        tenant_id="tenant_demo",
        kind=EvidenceKind.CONFIGURATION,
        asset=asset(),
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
    )
