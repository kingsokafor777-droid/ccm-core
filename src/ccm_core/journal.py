"""Append-only journal primitives for deterministic evidence integrity verification."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from .canonical import require_digest, sha256_digest, stable_identifier
from .models import SCHEMA_VERSION, StableId, StrictModel, UTCDateTime

GENESIS_HASH = "sha256:" + ("0" * 64)


class JournalEntry(StrictModel):
    """A hash-linked journal entry; immutable storage enforcement is outside ccm-core."""

    schema_version: Literal["ccm.core/v1"] = SCHEMA_VERSION
    journal_entry_id: StableId | None = None
    sequence: int = Field(ge=1)
    recorded_at: UTCDateTime
    actor_id: StableId
    action: StableId
    subject_type: StableId
    subject_id: StableId
    reason: str | None = Field(default=None, max_length=512)
    correlation_id: str | None = Field(default=None, max_length=128)
    previous_entry_hash: str
    entry_hash: str | None = None

    @field_validator("previous_entry_hash", "entry_hash")
    @classmethod
    def _validate_digest(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_genesis(self) -> JournalEntry:
        if self.sequence == 1 and self.previous_entry_hash != GENESIS_HASH:
            raise ValueError("the first journal entry must reference the genesis hash")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"entry_hash"}, exclude_none=True)

    def computed_hash(self) -> str:
        return sha256_digest(self.hash_projection())

    def seal(self) -> JournalEntry:
        entry_id = self.journal_entry_id
        if not entry_id:
            entry_id = stable_identifier("journal", self.hash_projection())
        identified_entry = self.model_copy(update={"journal_entry_id": entry_id})
        return identified_entry.model_copy(update={"entry_hash": identified_entry.computed_hash()})

    def verify_integrity(self) -> bool:
        return self.entry_hash is not None and self.entry_hash == self.computed_hash()


class JournalVerification(StrictModel):
    valid: bool
    verified_entries: int
    head_hash: str
    error_code: str | None = None
    error_sequence: int | None = None


def verify_journal(
    entries: tuple[JournalEntry, ...],
    *,
    expected_head_hash: str | None = None,
) -> JournalVerification:
    """Verify sequence ordering, chain linkage, and each entry hash without mutating evidence."""
    previous_hash = GENESIS_HASH
    expected_sequence = 1
    for entry in entries:
        if entry.sequence != expected_sequence:
            return JournalVerification(
                valid=False,
                verified_entries=expected_sequence - 1,
                head_hash=previous_hash,
                error_code="sequence_gap",
                error_sequence=entry.sequence,
            )
        if entry.previous_entry_hash != previous_hash:
            return JournalVerification(
                valid=False,
                verified_entries=expected_sequence - 1,
                head_hash=previous_hash,
                error_code="previous_hash_mismatch",
                error_sequence=entry.sequence,
            )
        if not entry.verify_integrity():
            return JournalVerification(
                valid=False,
                verified_entries=expected_sequence - 1,
                head_hash=previous_hash,
                error_code="entry_hash_mismatch",
                error_sequence=entry.sequence,
            )
        previous_hash = entry.entry_hash or previous_hash
        expected_sequence += 1
    if expected_head_hash is not None and previous_hash != require_digest(expected_head_hash):
        return JournalVerification(
            valid=False,
            verified_entries=len(entries),
            head_hash=previous_hash,
            error_code="head_hash_mismatch",
        )
    return JournalVerification(
        valid=True,
        verified_entries=len(entries),
        head_hash=previous_hash,
    )
