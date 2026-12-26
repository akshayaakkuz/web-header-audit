"""Render audit results as text, Markdown or JSON."""

from __future__ import annotations

import json
from typing import Dict, List

from .model import SEVERITIES, Finding, counts, grade, score


def summary(label: str, findings: List[Finding]) -> Dict[str, object]:
    points = score(findings)
    return {
        "target": label,
        "score": points,
        "grade": grade(points, findings),
        "counts": counts(findings),
        "findings": [f.to_dict() for f in findings],
    }


def to_json(results: List[Dict[str, object]]) -> str:
    return json.dumps(results, indent=2)


def to_text(results: List[Dict[str, object]]) -> str:
    lines: List[str] = []
    for result in results:
        c = result["counts"]
        lines.append(f"{result['target']}: grade {result['grade']} ({result['score']}/100)  "
                     + "  ".join(f"{name}={c[name]}" for name in SEVERITIES))
        for f in result["findings"]:
            lines.append(f"  [{f['severity'].upper():6}] {f['id']}: {f['title']}")
            lines.append(f"           seen: {f['evidence']}")
            lines.append(f"           fix:  {f['fix']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(results: List[Dict[str, object]]) -> str:
    lines: List[str] = []
    for result in results:
        lines.append(f"### {result['target']}: grade {result['grade']} ({result['score']}/100)")
        lines.append("")
        if not result["findings"]:
            lines.append("No findings.")
            lines.append("")
            continue
        lines.append("| Severity | Finding | Seen | Fix |")
        lines.append("| --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(f"| {f['severity']} | `{f['id']}` {_cell(f['title'])} "
                         f"| `{_cell(f['evidence'])}` | {_cell(f['fix'])} |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


RENDERERS = {"text": to_text, "md": to_markdown, "json": to_json}
