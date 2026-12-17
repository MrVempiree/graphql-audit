"""Run every check against one endpoint and collect the result."""
from __future__ import annotations

from dataclasses import dataclass, field

from .checks import ALL_CHECKS
from .client import TransportError
from .config import ScanConfig


@dataclass
class ScanResult:
    target: str
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def sorted_findings(self):
        return sorted(
            self.findings, key=lambda f: (-f.severity.rank, f.check_id)
        )

    def summary(self) -> dict:
        counts = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        counts["total"] = len(self.findings)
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": "graphql-audit",
            "target": self.target,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
        }


def run_scan(client, config=None) -> ScanResult:
    config = config or ScanConfig()
    result = ScanResult(target=client.endpoint)
    # Preflight: distinguish "endpoint unreachable" (hard failure) from
    # individual checks simply finding nothing.
    client.query("{ __typename }")
    for check in ALL_CHECKS:
        try:
            result.findings.extend(check(client, config))
        except TransportError as exc:
            result.errors.append(f"{check.__name__}: {exc}")
        except Exception as exc:  # one bad check must not kill the scan
            result.errors.append(f"{check.__name__}: {type(exc).__name__}: {exc}")
    return result
