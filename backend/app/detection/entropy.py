"""Shannon entropy calculation and contextual high-entropy assignment detection."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_CONTEXTUAL_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b([a-z0-9_.-]*(?:secret|token|api_?key|apikey|passwd|password|private_?key|auth_?key|credential|signing_?key|access_?key|client_?secret|bearer)[a-z0-9_.-]*)\b
    \s*(?:=|:|=>)\s*
    ["']?([A-Za-z0-9+/=_\-.$!@#%^&*]{16,160})["']?
    """
)


@dataclass(frozen=True)
class EntropyMatch:
    variable_name: str
    value: str
    line_number: int
    line_text: str
    entropy: float


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def find_high_entropy_assignments(content: str, threshold: float = 4.2) -> list[EntropyMatch]:
    """Identify high-entropy credential-like assignments in source/config text."""
    results: list[EntropyMatch] = []
    if not content:
        return results

    for idx, line in enumerate(content.splitlines(), start=1):
        if len(line) > 4096:
            continue
        for match in _CONTEXTUAL_ASSIGNMENT_RE.finditer(line):
            var_name, candidate = match.group(1), match.group(2)
            # Skip common URLs, file paths, or module dotted names unless URI-like credential
            if "/" in candidate and not any(c.isdigit() for c in candidate):
                continue
            if candidate.startswith(("http://", "https://")) and "@" not in candidate:
                continue
            score = shannon_entropy(candidate)
            if score >= threshold:
                results.append(
                    EntropyMatch(
                        variable_name=var_name,
                        value=candidate,
                        line_number=idx,
                        line_text=line,
                        entropy=score,
                    )
                )
    return results
