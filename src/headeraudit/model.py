"""Data types shared by the parser, the checks and the reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

SEVERITIES = ("high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Points removed from 100 per finding. A triage heuristic, not a standard.
PENALTY = {"high": 20, "medium": 10, "low": 3, "info": 0}
GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    header: str
    title: str
    evidence: str
    fix: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class Response:
    """One HTTP response head: status plus headers in the order received."""

    status: Optional[int] = None
    status_line: str = ""
    headers: List[Tuple[str, str]] = field(default_factory=list)

    def all(self, name: str) -> List[str]:
        wanted = name.lower()
        return [value for key, value in self.headers if key.lower() == wanted]

    def first(self, name: str) -> Optional[str]:
        values = self.all(name)
        return values[0] if values else None

    def has(self, name: str) -> bool:
        return bool(self.all(name))


def score(findings: List[Finding]) -> int:
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


def grade(points: int, findings: Optional[List[Finding]] = None) -> str:
    """Letter grade from the score, capped at C by any high and at B by any medium."""
    letter = "F"
    for threshold, candidate in GRADES:
        if points >= threshold:
            letter = candidate
            break
    severities = {f.severity for f in findings or []}
    cap = "C" if "high" in severities else "B" if "medium" in severities else "A"
    return max(letter, cap)  # "A" < "B" < "C": the later letter is the worse grade


def counts(findings: List[Finding]) -> Dict[str, int]:
    out = {name: 0 for name in SEVERITIES}
    for finding in findings:
        out[finding.severity] += 1
    return out
