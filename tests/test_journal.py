from __future__ import annotations

import pytest
from pydantic import ValidationError

from ccm_core import JournalEntry, verify_journal
from ccm_core.journal import GENESIS_HASH

from .helpers import TIMESTAMP


def entry(sequence: int, previous_hash: str, subject: str = "evidence_iam_mfa_001") -> JournalEntry:
    return JournalEntry(
        journal_entry_id=f"journal_entry_{sequence:03d}",
        sequence=sequence,
        recorded_at=TIMESTAMP,
        actor_id="collector_service",
        action="evidence_recorded",
        subject_type="evidence_item",
        subject_id=subject,
        reason="deterministic_test",
        previous_entry_hash=previous_hash,
    ).seal()


def test_valid_journal_and_expected_head() -> None:
    first = entry(1, GENESIS_HASH)
    second = entry(2, first.entry_hash or "")
    result = verify_journal((first, second), expected_head_hash=second.entry_hash)
    assert result.valid
    assert result.verified_entries == 2


def test_journal_detects_sequence_previous_hash_entry_and_head_failures() -> None:
    first = entry(1, GENESIS_HASH)
    sequence_gap = entry(3, first.entry_hash or "")
    assert verify_journal((first, sequence_gap)).error_code == "sequence_gap"
    wrong_previous = entry(2, GENESIS_HASH)
    assert verify_journal((first, wrong_previous)).error_code == "previous_hash_mismatch"
    altered = first.model_copy(update={"reason": "changed"})
    assert verify_journal((altered,)).error_code == "entry_hash_mismatch"
    result = verify_journal((first,), expected_head_hash=GENESIS_HASH)
    assert result.error_code == "head_hash_mismatch"


def test_journal_requires_genesis_hash_and_derives_missing_entry_id() -> None:
    with pytest.raises(ValidationError):
        JournalEntry(
            sequence=1,
            recorded_at=TIMESTAMP,
            actor_id="collector_service",
            action="evidence_recorded",
            subject_type="evidence_item",
            subject_id="evidence_iam_mfa_001",
            previous_entry_hash="sha256:" + ("1" * 64),
        )
    sealed = JournalEntry(
        sequence=1,
        recorded_at=TIMESTAMP,
        actor_id="collector_service",
        action="evidence_recorded",
        subject_type="evidence_item",
        subject_id="evidence_iam_mfa_001",
        previous_entry_hash=GENESIS_HASH,
    ).seal()
    assert sealed.journal_entry_id is not None
    assert sealed.verify_integrity()
