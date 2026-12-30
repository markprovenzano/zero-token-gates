"""Pure-stdlib canonical model-family normalization from declarative policy."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

_DEFAULT_HOST_TIER_SUFFIXES: tuple[str, ...] = (
    "latest",
    "free",
    "exacto",
    "nitro",
    "floor",
    "online",
    "beta",
    "preview",
    "exp",
    "extended",
    "thinking",
    "cloud",
)
_DEFAULT_TUNING_SUFFIXES: tuple[str, ...] = (
    "instruct",
    "it",
    "chat",
    "base",
    "hf",
    "qat",
    "turbo",
    "fp8",
    "fp16",
    "bf16",
    "int4",
    "int8",
    "awq",
    "gptq",
    "gguf",
    "ggml",
)
_DEFAULT_QUANT_PATTERNS: tuple[str, ...] = (
    r"^i?q[0-9]+(?:_[a-z0-9]+)*$",
    r"^f(?:p)?(?:4|8|16|32)$",
    r"^bf16$",
)
_DEFAULT_DATE_PATTERNS: tuple[str, ...] = (
    r"^(?:19|20)[0-9]{6}$",
    r"^(?:0[1-9]|1[0-2])-(?:19|20)[0-9]{2}$",
    r"^(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])(?:-[0-3][0-9])?$",
    r"^(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])$",
)
_DEFAULT_FAMILY_SIZE_PATTERNS: tuple[str, ...] = (
    r"^a?[0-9]+(?:\.[0-9]+)?[bmkt]$",
    r"^[0-9]+x[0-9]+(?:\.[0-9]+)?[bm]$",
    r"^e[0-9]+(?:\.[0-9]+)?[bm]$",
    r"^[0-9]+b-a[0-9]+b$",
)
_DEFAULT_FAMILY_VERSION_PATTERNS: tuple[str, ...] = (r"^v?[0-9]+(?:\.[0-9]+)*$",)
_DEFAULT_FAMILY_VARIANT_SUFFIXES: tuple[str, ...] = (
    "flash",
    "lite",
    "mini",
    "nano",
    "micro",
    "tiny",
    "small",
    "medium",
    "large",
    "pro",
    "ultra",
    "max",
    "plus",
    "super",
    "preview",
    "vision",
    "vl",
    "turbo",
    "air",
    "expanse",
    "versatile",
    "instant",
    "fast",
    "lightning",
    "reasoning",
    "coder",
    "code",
    "math",
    "distill",
    "omni",
    "sonnet",
    "haiku",
    "opus",
    "spark",
    "experimental",
)
_LETTER_DIGIT_RE = re.compile(r"([a-z])([0-9])")


def _compile_all(patterns: Sequence[str]) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pat, re.IGNORECASE) for pat in patterns)


@dataclass(frozen=True)
class ModelFamilyPolicy:
    """Declarative rules that strip namespaces, sizes, versions, and tier suffixes."""

    namespace_separator: str = "/"
    host_tier_suffixes: frozenset[str] = frozenset(_DEFAULT_HOST_TIER_SUFFIXES)
    tuning_suffix_tokens: frozenset[str] = frozenset(_DEFAULT_TUNING_SUFFIXES)
    quantization_patterns: tuple[re.Pattern[str], ...] = _compile_all(_DEFAULT_QUANT_PATTERNS)
    date_suffix_patterns: tuple[re.Pattern[str], ...] = _compile_all(_DEFAULT_DATE_PATTERNS)
    family_size_patterns: tuple[re.Pattern[str], ...] = _compile_all(_DEFAULT_FAMILY_SIZE_PATTERNS)
    family_version_patterns: tuple[re.Pattern[str], ...] = _compile_all(
        _DEFAULT_FAMILY_VERSION_PATTERNS
    )
    family_variant_suffix_tokens: frozenset[str] = frozenset(_DEFAULT_FAMILY_VARIANT_SUFFIXES)


def _str_tuple(raw: Any, fallback: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw, list) and raw:
        cleaned = tuple(str(item).strip().lower() for item in raw if str(item).strip())
        if cleaned:
            return cleaned
    return tuple(fallback)


def _compile_patterns(raw: Any, fallback: Sequence[str]) -> tuple[re.Pattern[str], ...]:
    compiled: list[re.Pattern[str]] = []
    for pat in _str_tuple(raw, fallback):
        try:
            compiled.append(re.compile(pat, re.IGNORECASE))
        except re.error:
            continue
    return tuple(compiled) or _compile_all(fallback)


def load_model_family_policy(raw: Mapping[str, Any] | None = None) -> ModelFamilyPolicy:
    """Build a family policy from config, filling declarative defaults for omitted keys."""
    if not isinstance(raw, Mapping):
        return ModelFamilyPolicy()
    sep = str(raw.get("namespace_separator") or "/").strip() or "/"
    return ModelFamilyPolicy(
        namespace_separator=sep,
        host_tier_suffixes=frozenset(
            _str_tuple(raw.get("host_tier_suffixes"), _DEFAULT_HOST_TIER_SUFFIXES)
        ),
        tuning_suffix_tokens=frozenset(
            _str_tuple(raw.get("tuning_suffix_tokens"), _DEFAULT_TUNING_SUFFIXES)
        ),
        quantization_patterns=_compile_patterns(
            raw.get("quantization_patterns"), _DEFAULT_QUANT_PATTERNS
        ),
        date_suffix_patterns=_compile_patterns(
            raw.get("date_suffix_patterns"), _DEFAULT_DATE_PATTERNS
        ),
        family_size_patterns=_compile_patterns(
            raw.get("family_size_patterns"), _DEFAULT_FAMILY_SIZE_PATTERNS
        ),
        family_version_patterns=_compile_patterns(
            raw.get("family_version_patterns"), _DEFAULT_FAMILY_VERSION_PATTERNS
        ),
        family_variant_suffix_tokens=frozenset(
            _str_tuple(raw.get("family_variant_suffix_tokens"), _DEFAULT_FAMILY_VARIANT_SUFFIXES)
        ),
    )


def _strip_trailing_date(text: str, patterns: Sequence[re.Pattern[str]]) -> str:
    cleaned = text.strip("-")
    for pat in patterns:
        raw_pat = pat.pattern.lstrip("^").rstrip("$")
        cleaned = re.sub(rf"[-_:](?:{raw_pat})$", "", cleaned, flags=re.IGNORECASE)
    return cleaned.strip("-_:")


def _matches_any(token: str, groups: Sequence[Sequence[re.Pattern[str]]]) -> bool:
    return any(pat.fullmatch(token) for group in groups for pat in group)


def _is_family_noise_token(token: str, policy: ModelFamilyPolicy) -> bool:
    named = (
        policy.host_tier_suffixes
        | policy.tuning_suffix_tokens
        | policy.family_variant_suffix_tokens
    )
    if token in named:
        return True
    groups = (
        policy.quantization_patterns,
        policy.date_suffix_patterns,
        policy.family_size_patterns,
        policy.family_version_patterns,
    )
    return _matches_any(token, groups)


def _expand_family_tokens(raw_tokens: Sequence[str], policy: ModelFamilyPolicy) -> list[str]:
    expanded: list[str] = []
    for tok in raw_tokens:
        if _is_family_noise_token(tok, policy):
            continue
        split_tok = _LETTER_DIGIT_RE.sub(r"\1-\2", tok.replace("_", "-"))
        expanded.extend(part for part in split_tok.split("-") if part)
    return expanded


def canonical_model_family(
    upstream_model: str | None,
    *,
    explicit_family: str | None = None,
    policy: ModelFamilyPolicy | None = None,
) -> str:
    """Normalize an upstream model ID into its canonical model family stem."""
    pol = policy or ModelFamilyPolicy()
    raw = (explicit_family or upstream_model or "").strip()
    if not raw:
        return ""
    if pol.namespace_separator in raw:
        raw = raw.rsplit(pol.namespace_separator, 1)[-1].strip()
    lowered = _strip_trailing_date(raw.lower(), pol.date_suffix_patterns)
    raw_tokens = [tok for tok in re.split(r"[:\-\s]+", lowered) if tok]
    if not raw_tokens:
        return ""
    parts = _expand_family_tokens(raw_tokens, pol)
    if not parts:
        return raw_tokens[0]
    kept = [parts[0], *(part for part in parts[1:] if not _is_family_noise_token(part, pol))]
    return "-".join(kept)


def is_same_model_family(
    left_upstream: str | None,
    right_upstream: str | None,
    *,
    policy: ModelFamilyPolicy | None = None,
) -> bool:
    """Return True when two model IDs resolve to the same non-empty canonical family."""
    pol = policy or ModelFamilyPolicy()
    left = canonical_model_family(left_upstream, policy=pol)
    right = canonical_model_family(right_upstream, policy=pol)
    return bool(left and right and left == right)
