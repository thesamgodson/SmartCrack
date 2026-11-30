"""Tests for shape inference (smartcrack.learning): decompose a crack into its reusable habit."""

from __future__ import annotations

import pytest

from smartcrack.learning import PasswordShape, infer_shape


class TestInferShape:
    @pytest.mark.parametrize(
        "plaintext,expected",
        [
            ("Summer2024!", PasswordShape("capitalize", "", "2024", "!")),
            ("welcome123", PasswordShape("lower", "", "123", "")),
            ("daniel_1990", PasswordShape("lower", "_", "1990", "")),
            ("WELCOME!", PasswordShape("upper", "", "", "!")),
            ("password", PasswordShape("lower", "", "", "")),
            ("Henry.14", PasswordShape("capitalize", ".", "14", "")),
        ],
    )
    def test_decomposes_single_token_shapes(self, plaintext, expected) -> None:
        assert infer_shape(plaintext) == expected

    @pytest.mark.parametrize("plaintext", ["liverpool_fc", "123456", "P@ssw0rd", "", "2024only"])
    def test_rejects_non_single_token(self, plaintext) -> None:
        assert infer_shape(plaintext) is None

    def test_suffix_not_mistaken_for_separator(self) -> None:
        # "welcome!" has no number, so the "!" is a suffix, never a separator.
        shape = infer_shape("welcome!")
        assert shape == PasswordShape("lower", "", "", "!")
