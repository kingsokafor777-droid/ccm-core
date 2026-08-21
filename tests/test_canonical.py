from __future__ import annotations

import pytest

from ccm_core.canonical import (
    CanonicalizationError,
    canonical_json,
    require_digest,
    sha256_digest,
    stable_identifier,
)


def test_canonical_json_sorts_nested_keys_and_preserves_arrays() -> None:
    value = {"z": [{"b": 2, "a": 1}], "a": True}
    assert canonical_json(value) == b'{"a":true,"z":[{"a":1,"b":2}]}'
    assert sha256_digest(value) == sha256_digest({"a": True, "z": [{"a": 1, "b": 2}]})


@pytest.mark.parametrize(
    "value",
    [1.25, float("nan"), float("inf"), 9_007_199_254_740_992, {"a": b"bytes"}],
)
def test_canonical_json_rejects_unsafe_values(value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


def test_canonical_json_rejects_lone_surrogates_and_invalid_digest() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({"name": "\ud800"})
    with pytest.raises(CanonicalizationError):
        canonical_json({1: "invalid-key"})
    with pytest.raises(CanonicalizationError):
        require_digest("SHA256:not-valid")


def test_stable_identifier_is_deterministic_and_constrained() -> None:
    assert stable_identifier("evidence", {"a": 1}) == stable_identifier("evidence", {"a": 1})
    assert canonical_json(None) == b"null"
    with pytest.raises(CanonicalizationError):
        stable_identifier("Bad-Prefix", {"a": 1})
    with pytest.raises(CanonicalizationError):
        stable_identifier("evidence", {"a": 1}, length=11)
