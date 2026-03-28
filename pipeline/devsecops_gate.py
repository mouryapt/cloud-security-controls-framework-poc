"""
DevSecOps Pipeline Security Gate — integrates security scanning into CI/CD
pipelines with configurable pass/fail thresholds for Trivy, Checkov, and
IaC policy checks.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ScanType(Enum):
    CONTAINER_IMAGE = "CONTAINER_IMAGE"
    IAC_TERRAFORM = "IAC_TERRAFORM"
    DEPENDENCY = "DEPENDENCY"
    SAST = "SAST"


class ScanStatus(Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


@dataclass
class ScanFinding:
    """A finding from a pipeline security scan."""
    scan_type: ScanType
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    target: str          # image name, file path, package name
    description: str = ""
    fix_version: str = ""
    check_id: str = ""

    @property
    def is_blocking(self) -> bool:
        return self.severity in ("CRITICAL", "HIGH")


@dataclass
class ScanResult:
    """Result of a single security scan execution."""
    scan_id: str
    scan_type: ScanType
    target: str
    findings: list[ScanFinding] = field(default_factory=list)
    status: ScanStatus = ScanStatus.PASSED
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_finding(self, finding: ScanFinding) -> None:
        self.findings.append(finding)

    def get_findings_by_severity(self, severity: str) -> list[ScanFinding]:
        return [f for f in self.findings if f.severity == severity]

    @property
    def critical_count(self) -> int:
        return len(self.get_findings_by_severity("CRITICAL"))

    @property
    def high_count(self) -> int:
        return len(self.get_findings_by_severity("HIGH"))

    @property
    def medium_count(self) -> int:
        return len(self.get_findings_by_severity("MEDIUM"))

    @property
    def has_blocking_findings(self) -> bool:
        return any(f.is_blocking for f in self.findings)


@dataclass
class GatePolicy:
    """Configures pass/fail thresholds for a pipeline security gate."""
    name: str
    max_critical: int = 0
    max_high: int = 0
    max_medium: int = 10
    fail_on_error: bool = True
    scan_types_required: list[ScanType] = field(default_factory=list)


class DevSecOpsGate:
    """
    Pipeline security gate that enforces security thresholds across
    container, IaC, and dependency scans.
    """

    def __init__(self, policy: GatePolicy) -> None:
        self.policy = policy
        self._scan_results: list[ScanResult] = []

    def add_scan_result(self, result: ScanResult) -> None:
        self._scan_results.append(result)

    def get_scan_result(self, scan_id: str) -> ScanResult | None:
        for r in self._scan_results:
            if r.scan_id == scan_id:
                return r
        return None

    def evaluate_gate(self) -> dict[str, Any]:
        """
        Evaluate all scan results against the gate policy.
        Returns gate outcome with pass/fail decision and reasoning.
        """
        failures: list[str] = []
        total_critical = 0
        total_high = 0
        total_medium = 0

        # Check required scan types were completed
        completed_types = {r.scan_type for r in self._scan_results
                           if r.status != ScanStatus.SKIPPED}
        for required in self.policy.scan_types_required:
            if required not in completed_types:
                failures.append(f"Required scan type not completed: {required.value}")

        # Check for scan errors
        if self.policy.fail_on_error:
            error_scans = [r for r in self._scan_results if r.status == ScanStatus.ERROR]
            for scan in error_scans:
                failures.append(f"Scan error for {scan.target} ({scan.scan_type.value})")

        # Aggregate finding counts
        for result in self._scan_results:
            if result.status == ScanStatus.SKIPPED:
                continue
            total_critical += result.critical_count
            total_high += result.high_count
            total_medium += result.medium_count

        # Apply thresholds
        if total_critical > self.policy.max_critical:
            failures.append(
                f"Critical findings ({total_critical}) exceed threshold ({self.policy.max_critical})"
            )
        if total_high > self.policy.max_high:
            failures.append(
                f"High findings ({total_high}) exceed threshold ({self.policy.max_high})"
            )
        if total_medium > self.policy.max_medium:
            failures.append(
                f"Medium findings ({total_medium}) exceed threshold ({self.policy.max_medium})"
            )

        gate_passed = len(failures) == 0
        return {
            "gate_passed": gate_passed,
            "policy_name": self.policy.name,
            "total_critical": total_critical,
            "total_high": total_high,
            "total_medium": total_medium,
            "scans_run": len(self._scan_results),
            "failures": failures,
        }

    def get_all_findings(self, severity: str | None = None) -> list[ScanFinding]:
        """Return all findings across all scans, optionally filtered by severity."""
        findings = []
        for result in self._scan_results:
            findings.extend(result.findings)
        if severity:
            findings = [f for f in findings if f.severity == severity]
        return findings

    def get_summary(self) -> dict[str, Any]:
        """Return a scan summary across all scan results."""
        by_type: dict[str, int] = {}
        for result in self._scan_results:
            key = result.scan_type.value
            by_type[key] = by_type.get(key, 0) + len(result.findings)

        return {
            "total_scans": len(self._scan_results),
            "total_findings": sum(len(r.findings) for r in self._scan_results),
            "findings_by_scan_type": by_type,
            "blocking_findings": len(self.get_all_findings("CRITICAL")) + len(self.get_all_findings("HIGH")),
        }
