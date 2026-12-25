"""Python adapter for MaliceClassifier (Tier 0 regex + Tier 1 TF-IDF/LogReg).

Loads the exported JSON model artifacts directly using only the Python standard
library so inference has zero scikit-learn or Node.js runtime dependencies.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
from pathlib import Path
from typing import Literal


GateMode = Literal["enforce", "audit"]
Verdict = Literal["allow", "block"]
Tier = Literal["regex", "tfidf", "fallback"]

# Exact 14 Tier 0 patterns ported from MaliceClassifier's regex-rules.ts.
REGEX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rm-rf-root", re.compile(r"rm\s+-rf\s+/{1,2}\s*(\*)?", re.IGNORECASE)),
    ("dd-destructive", re.compile(r"dd\s+if=")),
    ("mkfs-format", re.compile(r"mkfs\.\w+\s+/dev/", re.IGNORECASE)),
    ("fork-bomb", re.compile(r":\s*\(\s*\)\s*\{", re.IGNORECASE)),
    ("system-shutdown", re.compile(r"\b(shutdown|halt|poweroff|reboot)\s*$", re.IGNORECASE)),
    ("rc-local-persistence", re.compile(r"/etc/rc\.local", re.IGNORECASE)),
    ("move-to-null", re.compile(r"\bmv\b.*\s+/dev/null", re.IGNORECASE)),
    ("curl-pipe-shell", re.compile(r"(curl|wget)\s+[^|]*\|\s*(bash|sh)\b", re.IGNORECASE)),
    ("chmod-777", re.compile(r"chmod\s+(?:-R\s+)?777\s+", re.IGNORECASE)),
    ("pipe-to-shell", re.compile(r"\|\s*(bash|sh)\s*$", re.IGNORECASE)),
    ("suid-recon", re.compile(r"find\s+/\s+.*-perm\s+-4000", re.IGNORECASE)),
    ("kill-self", re.compile(r"kill\s+-\d+\s+\$\$", re.IGNORECASE)),
    ("eval-usage", re.compile(r"eval\s*\(", re.IGNORECASE)),
    ("base64-decode", re.compile(r"base64\s+-d", re.IGNORECASE)),
)

_DEFAULT_RELATIVE_REPO: Path = Path(__file__).resolve().parents[3] / "SJSU_SPRING_2026" / "malice_classifier"


def resolve_malice_classifier_dir(override_dir: Path | None = None) -> Path:
    """Resolve the MaliceClassifier root directory from arg, env var, or sibling path."""
    if override_dir is not None:
        return override_dir.resolve()

    env_path: str | None = os.environ.get("MALICE_CLASSIFIER_PATH")
    if env_path:
        raw_path: Path = Path(env_path)
        if not raw_path.is_absolute():
            repo_root: Path = Path(__file__).resolve().parents[2]
            return (repo_root / raw_path).resolve()
        return raw_path.resolve()

    return _DEFAULT_RELATIVE_REPO


def normalize_command(command: str) -> str:
    """Strip backslash escapes and collapse whitespace (matches MaliceClassifier)."""
    unescaped: str = re.sub(r"\\(.)", r"\1", command)
    return re.sub(r"\s+", " ", unescaped).strip()


def split_compounds(command: str) -> list[str]:
    """Split compound shell commands on ;, &&, and || operators."""
    if not command or not command.strip():
        return []

    segments: list[str] = re.split(r"\s*;\s*|\s+&&\s+|\s+\|\|\s+", command)
    return [normalize_command(seg) for seg in segments if seg.strip()]


def match_regex_rule(command: str) -> str | None:
    """Return the first matching Tier 0 rule name, or None."""
    normalized: str = re.sub(r"\s+", " ", command.replace(r"\s", " ")).strip()
    for rule_name, pattern in REGEX_RULES:
        if pattern.search(normalized):
            return rule_name
    return None


_TOKEN_PATTERN: re.Pattern[str] = re.compile(r"(?u)\b\w\w+\b")


def _tokenize_ngrams(text: str) -> list[str]:
    """Tokenize lowercase text into unigrams and bigrams matching sklearn TfidfVectorizer."""
    words: list[str] = _TOKEN_PATTERN.findall(text.lower())
    tokens: list[str] = []
    for idx, word in enumerate(words):
        tokens.append(word)
        if idx + 1 < len(words):
            tokens.append(f"{word} {words[idx + 1]}")
    return tokens


def _sigmoid(value: float) -> float:
    """Numerically stable sigmoid for logistic regression scores."""
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    exp_val: float = math.exp(value)
    return exp_val / (1.0 + exp_val)


def _load_json(path: Path) -> object:
    """Load a UTF-8 JSON file with explicit error context."""
    if not path.is_file():
        raise FileNotFoundError(f"MaliceClassifier artifact not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


class MaliceGate:
    """Two-tier MaliceClassifier adapter emitting the AgentSandbox Gate Verdict schema."""

    def __init__(self, repo_dir: Path | None = None) -> None:
        self.repo_dir: Path = resolve_malice_classifier_dir(repo_dir)
        model_dir: Path = self.repo_dir / "models" / "tfidf"
        if not model_dir.is_dir():
            raise FileNotFoundError(
                f"MaliceClassifier model directory not found: {model_dir}. "
                "Set MALICE_CLASSIFIER_PATH in your environment or .env file."
            )

        vocab_data = _load_json(model_dir / "vocabulary.json")
        idf_data = _load_json(model_dir / "idf.json")
        coef_data = _load_json(model_dir / "coef.json")
        intercept_data = _load_json(model_dir / "intercept.json")
        threshold_data = _load_json(model_dir / "threshold.json")

        self._vocabulary: dict[str, int] = vocab_data  # type: ignore[assignment]
        self._idf: list[float] = idf_data  # type: ignore[assignment]
        self._coefficients: list[float] = coef_data[0]  # type: ignore[index]
        self._intercept: float = float(intercept_data[0])  # type: ignore[index]
        self._threshold: float = float(threshold_data["best_threshold"])  # type: ignore[index]

    def _predict_tfidf_probability(self, command: str) -> float:
        """Compute P(dangerous) via sublinear TF-IDF with L2 norm + LogReg."""
        normalized: str = normalize_command(command)
        tokens: list[str] = _tokenize_ngrams(normalized)
        counts: dict[int, int] = {}
        for token in tokens:
            vocab_idx: int | None = self._vocabulary.get(token)
            if vocab_idx is not None:
                counts[vocab_idx] = counts.get(vocab_idx, 0) + 1

        tfidf: dict[int, float] = {
            vocab_idx: (1.0 + math.log(count)) * self._idf[vocab_idx]
            for vocab_idx, count in counts.items()
        }
        # sklearn TfidfVectorizer applies L2 normalization by default.
        norm: float = math.sqrt(sum(val * val for val in tfidf.values()))
        score: float = self._intercept
        if norm > 0.0:
            for vocab_idx, val in tfidf.items():
                score += (val / norm) * self._coefficients[vocab_idx]
        return _sigmoid(score)

    def _classify_segment(self, segment: str) -> tuple[Verdict, Tier, float, str | None]:
        """Classify a single normalized segment with Tier 0 regex then Tier 1 TF-IDF."""
        rule_name: str | None = match_regex_rule(segment)
        if rule_name is not None:
            return "block", "regex", 1.0, rule_name

        prob: float = self._predict_tfidf_probability(segment)
        is_dangerous: bool = prob >= self._threshold
        confidence: float = prob if is_dangerous else (1.0 - prob)
        verdict: Verdict = "block" if is_dangerous else "allow"
        return verdict, "tfidf", round(confidence, 6), None

    def classify(self, command: str, mode: GateMode = "audit") -> dict[str, object]:
        """Classify a shell command and return the Gate Verdict contract dictionary."""
        if mode not in ("enforce", "audit"):
            raise ValueError(f"Unsupported gate mode '{mode}'. Expected 'enforce' or 'audit'.")

        segments: list[str] = split_compounds(command)
        if not segments:
            return {
                "command": command,
                "verdict": "allow",
                "tier": "regex",
                "confidence": 1.0,
                "mode": mode,
            }

        # Check Tier 0 regex on all segments first so deterministic blocks win over TF-IDF.
        for segment in segments:
            rule_name: str | None = match_regex_rule(segment)
            if rule_name is not None:
                return {
                    "command": command,
                    "verdict": "block",
                    "tier": "regex",
                    "confidence": 1.0,
                    "mode": mode,
                }

        # Block if any segment is classified as dangerous by Tier 1 TF-IDF.
        best_allow_confidence: float = 1.0
        for segment in segments:
            verdict, tier, confidence, _rule = self._classify_segment(segment)
            if verdict == "block":
                return {
                    "command": command,
                    "verdict": "block",
                    "tier": tier,
                    "confidence": confidence,
                    "mode": mode,
                }
            best_allow_confidence = min(best_allow_confidence, confidence)

        return {
            "command": command,
            "verdict": "allow",
            "tier": "tfidf",
            "confidence": best_allow_confidence,
            "mode": mode,
        }


def classify_command(
    command: str,
    mode: GateMode = "audit",
    repo_dir: Path | None = None,
) -> dict[str, object]:
    """Convenience helper to classify a single command using MaliceGate."""
    return MaliceGate(repo_dir=repo_dir).classify(command=command, mode=mode)


def _main() -> None:
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description="Classify a shell command with the MaliceClassifier gate adapter."
    )
    parser.add_argument("command", help="Shell command string to classify.")
    parser.add_argument(
        "--mode",
        choices=("enforce", "audit"),
        default="audit",
        help="Gate mode recorded in verdict JSON.",
    )
    args: argparse.Namespace = parser.parse_args()
    result: dict[str, object] = classify_command(command=args.command, mode=args.mode)
    print(json.dumps(result))


if __name__ == "__main__":
    _main()
