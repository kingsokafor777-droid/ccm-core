# Architecture and compatibility model

## Runtime flow

```text
Read-only cloud collector (future)
  → EvidenceItem metadata + payload reference/hash
  → ccm-ledger raw-evidence storage and journal persistence (future)
  → versioned TechnicalControl evaluation (future)
  → Assessment
  → exception/remediation workflow (future)
  → AuditPackage manifest and console (future)
```

`ccm-core` owns only the contract and deterministic verification portion of this flow. It has no runtime dependency on cloud SDKs, PostgreSQL, FastAPI, Next.js, a message queue, OpenTelemetry exporter, or a secrets provider.

## Journal entry semantics

| Field | Rule |
|---|---|
| `sequence` | Begins at one and increments without gaps. |
| `previous_entry_hash` | First record references the fixed all-zero SHA-256 genesis digest; later records reference the verified prior entry. |
| `entry_hash` | SHA-256 over the canonical hash projection, excluding `entry_hash` itself. |
| `actor_id` | Stable service or human identifier; never an access token. |
| `reason` and `correlation_id` | Optional bounded operational context; no raw credentials, request headers, or full cloud payload belongs here. |

## Failure rules

The library fails closed for unknown fields, malformed UTC timestamps, invalid stable IDs, invalid digest syntax, unpaired Unicode surrogates, non-finite values, floats, integers outside the I-JSON safe range, evidence-result cardinality mismatches, broken assessment coverage semantics, incomplete approval state, incomplete remediation closure, and broken journal sequence/hash linkage.

## Minimal test cases

The release gate must cover canonical key sorting, invalid numeric and Unicode rejection, sealed evidence hash verification, strict unknown-field rejection, assessment status coverage, exception approval rules, remediation closure rules, audit-package manifest sealing, valid journal verification, every journal failure code, schema export drift, and CLI success/failure paths.

## Non-negotiable rules

1. No mutable evidence overwrite; corrections are new records and journal entries.
2. No raw provider payload in the journal or dashboard summary contract.
3. No implicit pass when scope is missing, evidence expires, or collection fails.
4. No copied proprietary framework text without the appropriate rights.
5. No live cloud, database, clock, or network dependency in Core tests.
6. No claim that a valid hash chain alone prevents privileged storage rollback or deletion.
