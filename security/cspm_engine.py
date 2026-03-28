"""
Cloud Security Posture Management (CSPM) Engine — multi-framework security
control evaluation across AWS and Azure cloud resources.

Supports NIST CSF, CIS Benchmarks, and ISO 27001 control mappings with
finding classification, severity scoring, and remediation guidance.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SecurityFramework(Enum):
    NIST_CSF = "NIST_CSF"
    CIS_BENCHMARK = "CIS_BENCHMARK"
    ISO_27001 = "ISO_27001"
    PCI_DSS = "PCI_DSS"


class CloudProvider(Enum):
    AWS = "AWS"
    AZURE = "AZURE"


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingStatus(Enum):
    ACTIVE = "ACTIVE"
    RESOLVED = "RESOLVED"
    SUPPRESSED = "SUPPRESSED"


@dataclass
class ControlMapping:
    """Maps a security check to one or more compliance framework controls."""
    check_id: str
    description: str
    framework: SecurityFramework
    control_id: str          # e.g. "PR.AC-1", "CIS 1.1", "A.9.1.1"
    severity: Severity
    provider: CloudProvider
    remediation: str = ""


@dataclass
class SecurityFinding:
    """A security finding produced by evaluating a control against a resource."""
    finding_id: str
    check_id: str
    resource_id: str
    resource_type: str
    provider: CloudProvider
    severity: Severity
    status: FindingStatus
    title: str
    description: str
    remediation: str = ""
    framework: SecurityFramework = SecurityFramework.NIST_CSF
    control_id: str = ""
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        return self.status == FindingStatus.ACTIVE

    @property
    def is_critical_or_high(self) -> bool:
        return self.severity in (Severity.CRITICAL, Severity.HIGH)


class CSPMEngine:
    """
    Cloud Security Posture Management engine.

    Evaluates cloud resources against registered security controls
    and generates findings with framework mappings.
    """

    def __init__(self) -> None:
        self._controls: dict[str, ControlMapping] = {}
        self._findings: list[SecurityFinding] = []
        self._finding_counter: int = 0

    # ------------------------------------------------------------------
    # Control registration
    # ------------------------------------------------------------------

    def register_control(self, control: ControlMapping) -> None:
        self._controls[control.check_id] = control

    def get_control(self, check_id: str) -> ControlMapping | None:
        return self._controls.get(check_id)

    def list_controls(self, framework: SecurityFramework | None = None,
                      provider: CloudProvider | None = None) -> list[ControlMapping]:
        controls = list(self._controls.values())
        if framework:
            controls = [c for c in controls if c.framework == framework]
        if provider:
            controls = [c for c in controls if c.provider == provider]
        return controls

    # ------------------------------------------------------------------
    # Resource evaluation
    # ------------------------------------------------------------------

    def evaluate_resource(self, resource_id: str, resource_type: str,
                           provider: CloudProvider,
                           resource_config: dict[str, Any]) -> list[SecurityFinding]:
        """
        Evaluate a cloud resource against all applicable controls.
        Returns list of new findings generated.
        """
        new_findings: list[SecurityFinding] = []
        applicable = [c for c in self._controls.values() if c.provider == provider]

        for control in applicable:
            passed = self._evaluate_control(control.check_id, resource_config)
            if not passed:
                self._finding_counter += 1
                finding = SecurityFinding(
                    finding_id=f"FINDING-{self._finding_counter:04d}",
                    check_id=control.check_id,
                    resource_id=resource_id,
                    resource_type=resource_type,
                    provider=provider,
                    severity=control.severity,
                    status=FindingStatus.ACTIVE,
                    title=f"{control.check_id}: {control.description}",
                    description=f"Resource {resource_id} failed control {control.check_id} ({control.framework.value} {control.control_id})",
                    remediation=control.remediation,
                    framework=control.framework,
                    control_id=control.control_id,
                )
                self._findings.append(finding)
                new_findings.append(finding)

        return new_findings

    def _evaluate_control(self, check_id: str,
                           config: dict[str, Any]) -> bool:
        """Evaluate a specific control check against resource config."""
        check_map = {
            "ENCRYPTION_AT_REST": lambda c: bool(c.get("encrypted")),
            "ENCRYPTION_IN_TRANSIT": lambda c: bool(c.get("tls_enabled") or c.get("https_only")),
            "MFA_ENABLED": lambda c: bool(c.get("mfa_enabled")),
            "PUBLIC_ACCESS_BLOCKED": lambda c: bool(c.get("public_access_blocked")),
            "LOGGING_ENABLED": lambda c: bool(c.get("logging_enabled") or c.get("cloudtrail_enabled") or c.get("diagnostic_logs")),
            "FLOW_LOGS_ENABLED": lambda c: bool(c.get("flow_logs_enabled")),
            "VERSIONING_ENABLED": lambda c: bool(c.get("versioning_enabled")),
            "ROOT_ACCOUNT_MFA": lambda c: bool(c.get("root_mfa_enabled")),
            "PASSWORD_POLICY_COMPLIANT": lambda c: (
                c.get("min_password_length", 0) >= 14 and
                bool(c.get("require_symbols")) and
                bool(c.get("require_numbers"))
            ),
            "SECURITY_HUB_ENABLED": lambda c: bool(c.get("security_hub_enabled")),
            "GUARDDUTY_ENABLED": lambda c: bool(c.get("guardduty_enabled")),
            "DEFENDER_ENABLED": lambda c: bool(c.get("defender_enabled")),
            "VULNERABILITY_SCANNING": lambda c: bool(c.get("vulnerability_scanning_enabled")),
            "LEAST_PRIVILEGE_IAM": lambda c: not bool(c.get("admin_wildcard_policy")),
            "REQUIRED_TAGS": lambda c: all(
                tag in c.get("tags", {})
                for tag in ["Environment", "Owner", "CostCentre"]
            ),
        }
        evaluator = check_map.get(check_id)
        if evaluator is None:
            return True  # unknown check — pass by default
        return evaluator(config)

    # ------------------------------------------------------------------
    # Finding management
    # ------------------------------------------------------------------

    def get_findings(self, severity: Severity | None = None,
                     provider: CloudProvider | None = None,
                     status: FindingStatus | None = None) -> list[SecurityFinding]:
        findings = self._findings
        if severity:
            findings = [f for f in findings if f.severity == severity]
        if provider:
            findings = [f for f in findings if f.provider == provider]
        if status:
            findings = [f for f in findings if f.status == status]
        return findings

    def resolve_finding(self, finding_id: str) -> bool:
        for f in self._findings:
            if f.finding_id == finding_id:
                f.status = FindingStatus.RESOLVED
                return True
        return False

    def suppress_finding(self, finding_id: str) -> bool:
        for f in self._findings:
            if f.finding_id == finding_id:
                f.status = FindingStatus.SUPPRESSED
                return True
        return False

    # ------------------------------------------------------------------
    # Posture summary
    # ------------------------------------------------------------------

    def get_posture_summary(self,
                             framework: SecurityFramework | None = None,
                             provider: CloudProvider | None = None) -> dict[str, Any]:
        """Return a posture summary with finding counts by severity."""
        active = [f for f in self._findings if f.is_active]
        if framework:
            active = [f for f in active if f.framework == framework]
        if provider:
            active = [f for f in active if f.provider == provider]

        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for finding in active:
            counts[finding.severity.value] += 1

        total = len(active)
        critical_high = counts[Severity.CRITICAL.value] + counts[Severity.HIGH.value]
        return {
            "total_active_findings": total,
            "critical": counts[Severity.CRITICAL.value],
            "high": counts[Severity.HIGH.value],
            "medium": counts[Severity.MEDIUM.value],
            "low": counts[Severity.LOW.value],
            "informational": counts[Severity.INFORMATIONAL.value],
            "critical_high_total": critical_high,
            "posture_score": max(0, 100 - (critical_high * 10) - (counts[Severity.MEDIUM.value] * 3)),
        }
