"""Terminal and JSON rendering, plus the --fail-on CI gate."""
from __future__ import annotations

import json

from .findings import Severity


def render_text(result) -> str:
    lines = [
        "graphql-audit report",
        f"Target: {result.target}",
        "",
    ]
    findings = result.sorted_findings()
    if not findings:
        lines.append("No findings. (Absence of findings is not proof of safety —")
        lines.append("see the limitations section of the README.)")
    for finding in findings:
        lines.append(f"[{finding.severity.value.upper()}] {finding.title}")
        lines.append(f"  Check:    {finding.check_id}")
        lines.append(f"  Evidence: {finding.evidence}")
        lines.append(f"  Fix:      {finding.fix}")
        lines.append("")
    summary = result.summary()
    lines.append(
        "Summary: {total} finding(s) — critical {critical}, high {high}, "
        "medium {medium}, low {low}, info {info}".format(**summary)
    )
    for error in result.errors:
        lines.append(f"Check error: {error}")
    return "\n".join(lines) + "\n"


def render_json(result) -> str:
    return json.dumps(result.to_dict(), indent=2) + "\n"


def should_fail(result, fail_on: str) -> bool:
    """True if any finding is at or above the --fail-on severity."""
    if fail_on == "never":
        return False
    threshold = Severity(fail_on).rank
    return any(f.severity.rank >= threshold for f in result.findings)
