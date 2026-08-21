# ccm-core

`ccm-core` is the deterministic contract foundation for a Continuous Control Monitoring and Evidence Engineering Platform. It defines versioned JSON contracts for cloud evidence, technical controls, assessments, exceptions, remediation, audit packages, and an append-only integrity journal.

> **Scope boundary:** this package represents technical evidence and deterministic control-assessment state. It does not collect from AWS or Azure, store raw evidence, manage credentials, call a network, certify compliance, issue an audit opinion, or make a SOC 2/ISO/CIS conformance claim.

## Why it exists

An executive view must be traceable to an exact technical rule, source scope, captured asset state, evidence hash, and control version. `ccm-core` provides that shared vocabulary before collectors, a PostgreSQL evidence ledger, evaluation orchestration, remediation casework, exports, and the dashboard are implemented.

| Contract | Purpose |
|---|---|
| `EvidenceItem` | Immutable metadata for a captured configuration, inventory, activity, attestation, or derived record. |
| `TechnicalControl` | Versioned technical rule reference, expected evidence kinds, owner, severity, and framework mapping provenance. |
| `Assessment` | Deterministic `pass`, `fail`, `partial`, `not_assessed`, or `error` result with explicit coverage and evidence references. |
| `ControlException` / `RemediationItem` | Auditable exception and remediation state; workflow authorization arrives in `ccm-casework`. |
| `AuditPackage` | Hashable evidence-selection manifest for audit preparation, not an auditor opinion. |
| `JournalEntry` | Hash-linked event record for deterministic integrity verification. |

## Integrity profile

Evidence and journal hashes use `sha256:<lowercase-hex>` over the `ccm-jcs/v1` JSON profile. The profile follows RFC 8785 canonical JSON ordering and UTF-8 output while deliberately restricting numbers to safe I-JSON integers; provider counters and decimals must be strings. [RFC 8785](https://datatracker.ietf.org/doc/html/rfc8785)

`verify_journal()` detects sequence gaps, broken prior-hash links, changed entries, and unexpected heads. It does **not** prove that a privileged storage operator cannot delete, roll back, or replace a whole journal. External anchoring, retention locks, object-versioning, signatures, and KMS controls belong to `ccm-ledger` and deployment operations.

## Quick start

```bash
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python scripts/build_fixtures.py
python scripts/export_schemas.py
ruff check .
ruff format --check .
mypy src
pytest
ccm-core validate evidence fixtures/safe-evidence.json
ccm-core verify-journal fixtures/safe-journal.json
```

All fixtures and tests are local and deterministic. They use no cloud SDK, credential provider, database, secret, network request, wall-clock lookup, or live control evaluation.

## Versioning and framework boundary

Serialized v1 objects use `schema_version: "ccm.core/v1"`. A change that alters canonical projection, required semantics, or hash output requires a new schema version and test vectors. NIST CSF mappings may be represented as versioned source metadata; ISO, CIS, and SOC 2 mappings use identifiers, provenance, review, and licensing fields only. Do not copy proprietary framework text into a public control pack or present an automated result as certification or attestation.

## Security

Please report vulnerabilities privately under the process in [SECURITY.md](SECURITY.md). Do not file public issues containing customer evidence, credentials, cloud identifiers, or exploit details.

## License

Apache-2.0. See [LICENSE](LICENSE).
