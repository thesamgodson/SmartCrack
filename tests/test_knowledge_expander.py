"""Tests for knowledge expander — LLM cultural keyword extraction."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

from smartcrack.models import CategoryWeights, ExpandedProfile, LLMConfig, TargetProfile


SAMPLE_LLM_RESPONSE = {
    "base_tokens": {
        "names": ["johnny", "john", "jon"],
        "nicknames": ["jboy", "j-man"],
        "dates": ["1990", "90", "0101", "0115"],
        "keywords_direct": ["arsenal", "football"],
        "keywords_cultural": ["gunners", "highbury", "emirates", "henry", "wenger", "coyg", "49unbeaten"],
        "keywords_generational": ["pokemon", "freshprince", "n64"],
        "locale_slang": ["lad", "mate", "bloke"],
        "phonetic_variants": ["arsnl", "arse", "jnny"],
        "related_numbers": ["14", "49", "1886"],
    },
    "mutation_profile": {
        "leet_likelihood": "medium",
        "special_char_preference": ["!", "@", "#"],
        "separator_preference": ["", "_", "."],
        "capitalization_style": "capitalize",
        "typical_length_range": [8, 14],
        "suffix_patterns": ["!", "90", "1990", "123"],
    },
    "high_confidence_seeds": [
        "Johnny1990", "Arsenal90", "JohnnyArsenal", "Fluffy90",
        "Gunners1990", "Johnny!", "Arsenal!",
    ],
}

SAMPLE_PROFILE = TargetProfile(
    first_name="TestUser",
    partner_name="TestPartner",
    birthdate="1985-06-20",
    pet_name="TestPet",
    keywords=("testing", "unittest"),
    special_numbers=("99", "77"),
)

SAMPLE_LLM_CONFIG = LLMConfig(
    base_url="https://test.example.com/v1",
    api_key="sk-test",
    model="test-model",
)


def _mock_response(content: str) -> MagicMock:
    mock = MagicMock()
    mock.status_code = 200
    mock.json.return_value = {
        "choices": [{"message": {"content": content}}]
    }
    mock.raise_for_status = MagicMock()
    return mock


class TestExpandProfile:
    def test_returns_expanded_profile_from_valid_response(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert isinstance(result, ExpandedProfile)
        assert "gunners" in result.keywords_cultural
        assert "johnny" in result.names  # from SAMPLE_LLM_RESPONSE
        assert result.mutation_profile.leet_likelihood == "medium"

    def test_high_confidence_seeds_populated(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert len(result.high_confidence_seeds) > 0
        assert "JohnnyArsenal" in result.high_confidence_seeds

    def test_mutation_profile_parsed(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        mp = result.mutation_profile
        assert mp.capitalization_style == "capitalize"
        assert "!" in mp.special_char_preference
        assert mp.typical_length_range == (8, 14)


class TestCategoryConfidence:
    def test_confidence_maps_to_weights_clamped(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        response = dict(SAMPLE_LLM_RESPONSE)
        response["category_confidence"] = {
            "names": 1.0,             # -> 3.0 (full confidence tops the band)
            "keywords_cultural": 2.0,  # out of range -> clamped to 1.0 -> 3.0
            "keywords_direct": "bad",  # non-numeric -> keeps the prior default (3.0)
        }
        with patch("httpx.post", return_value=_mock_response(json.dumps(response))):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        cw = result.category_weights
        assert cw.names == 3.0
        assert cw.keywords_cultural == 3.0  # clamped, not 6.0 and not the 2.0 default
        assert cw.locale_slang == 0.5       # omitted -> prior default

    def test_missing_confidence_keeps_priors(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert result.category_weights == CategoryWeights()

    def test_weights_survive_cache_round_trip(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        response = dict(SAMPLE_LLM_RESPONSE)
        response["category_confidence"] = {"names": 0.5}  # -> 1.5
        with patch("httpx.post", return_value=_mock_response(json.dumps(response))):
            first = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)
        with patch("httpx.post", side_effect=AssertionError("should not be called")):
            second = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert first.category_weights.names == 1.5
        assert first.category_weights == second.category_weights


class TestFallback:
    def test_timeout_returns_fallback(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", side_effect=httpx.TimeoutException("timeout")):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert isinstance(result, ExpandedProfile)
        assert "testuser" in result.names

    def test_http_error_returns_fallback(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        mock = MagicMock()
        mock.status_code = 500
        error = httpx.HTTPStatusError("error", request=MagicMock(), response=mock)

        with patch("httpx.post", side_effect=error):
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert isinstance(result, ExpandedProfile)
        assert "testuser" in result.names

    def test_malformed_json_returns_fallback(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response("not json at all {{{}")) as post:
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert isinstance(result, ExpandedProfile)
        assert "testuser" in result.names  # fallback, not a parsed expansion
        assert post.call_count == 2  # re-sampled once before giving up

    def test_malformed_json_is_resampled_then_parsed(self, tmp_path: Path) -> None:
        """One bad JSON sample must not lose the word map: a fresh sample is tried before fallback."""
        from smartcrack.knowledge_expander import expand_profile

        bad = _mock_response('{"names": ["johnny" "missing comma"]}')  # 200, but unparseable
        good = _mock_response(json.dumps(SAMPLE_LLM_RESPONSE))

        with patch("httpx.post", side_effect=[bad, good]) as post:
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert "gunners" in result.keywords_cultural  # real expansion, not the fallback
        assert post.call_count == 2

    def test_json_mode_rejected_retries_without_it(self, tmp_path: Path) -> None:
        """A provider that rejects response_format gets a plain retry, not the weak fallback."""
        from smartcrack.knowledge_expander import expand_profile

        resp400 = MagicMock()
        resp400.status_code = 400
        error = httpx.HTTPStatusError("bad request", request=MagicMock(), response=resp400)
        success = _mock_response(json.dumps(SAMPLE_LLM_RESPONSE))

        with patch("httpx.post", side_effect=[error, success]) as post:
            result = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert "gunners" in result.keywords_cultural  # real expansion, not fallback
        assert post.call_count == 2
        assert "response_format" not in post.call_args_list[1].kwargs["json"]

    def test_fallback_extracts_dates_from_birthdate(self) -> None:
        from smartcrack.knowledge_expander import _fallback_expand

        result = _fallback_expand(SAMPLE_PROFILE)
        assert "1985" in result.dates
        assert "85" in result.dates
        assert "0620" in result.dates


class TestExtractJson:
    def test_raw_json(self) -> None:
        from smartcrack.knowledge_expander import _extract_json

        data = _extract_json('{"key": "value"}')
        assert data == {"key": "value"}

    def test_code_fenced_json(self) -> None:
        from smartcrack.knowledge_expander import _extract_json

        data = _extract_json('Here is the result:\n```json\n{"key": "value"}\n```\n')
        assert data == {"key": "value"}

    def test_embedded_json(self) -> None:
        from smartcrack.knowledge_expander import _extract_json

        data = _extract_json('The analysis shows {"key": "value"} as the result.')
        assert data == {"key": "value"}

    def test_garbage_raises(self) -> None:
        from smartcrack.knowledge_expander import _extract_json
        import pytest

        with pytest.raises(ValueError):
            _extract_json("no json here at all")


class TestCache:
    def test_cache_round_trip(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            result1 = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        # Second call should NOT hit LLM (cache hit)
        with patch("httpx.post", side_effect=AssertionError("should not be called")):
            result2 = expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=tmp_path)

        assert result1.keywords_cultural == result2.keywords_cultural
        assert result1.high_confidence_seeds == result2.high_confidence_seeds

    def test_cache_creates_directory(self, tmp_path: Path) -> None:
        from smartcrack.knowledge_expander import expand_profile

        cache_dir = tmp_path / "sub" / "cache"
        with patch("httpx.post", return_value=_mock_response(json.dumps(SAMPLE_LLM_RESPONSE))):
            expand_profile(SAMPLE_PROFILE, SAMPLE_LLM_CONFIG, cache_dir=cache_dir)

        assert cache_dir.exists()
