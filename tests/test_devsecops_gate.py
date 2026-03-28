"""Tests for DevSecOps Pipeline Security Gate."""
import pytest
from pipeline.devsecops_gate import (
    DevSecOpsGate,
    GatePolicy,
    ScanFinding,
    ScanResult,
    ScanStatus,
    ScanType,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def strict_policy():
    return GatePolicy(
        name="strict",
        max_critical=0,
        max_high=0,
        max_medium=5,
        fail_on_error=True,
        scan_types_required=[ScanType.CONTAINER_IMAGE, ScanType.IAC_TERRAFORM]
    )


@pytest.fixture
def relaxed_policy():
    return GatePolicy(
        name="relaxed",
        max_critical=1,
        max_high=3,
        max_medium=20,
        fail_on_error=False
    )


@pytest.fixture
def gate(strict_policy):
    return DevSecOpsGate(strict_policy)


@pytest.fixture
def clean_trivy_result():
    return ScanResult(
        scan_id="trivy-001",
        scan_type=ScanType.CONTAINER_IMAGE,
        target="my-app:latest",
        status=ScanStatus.PASSED
    )


@pytest.fixture
def clean_checkov_result():
    return ScanResult(
        scan_id="checkov-001",
        scan_type=ScanType.IAC_TERRAFORM,
        target="terraform/main.tf",
        status=ScanStatus.PASSED
    )


@pytest.fixture
def critical_trivy_result():
    result = ScanResult(
        scan_id="trivy-002",
        scan_type=ScanType.CONTAINER_IMAGE,
        target="my-app:latest",
        status=ScanStatus.FAILED
    )
    result.add_finding(ScanFinding(
        scan_type=ScanType.CONTAINER_IMAGE,
        severity="CRITICAL",
        title="CVE-2024-12345: libssl buffer overflow",
        target="libssl3",
        fix_version="3.0.15"
    ))
    return result


@pytest.fixture
def high_checkov_result():
    result = ScanResult(
        scan_id="checkov-002",
        scan_type=ScanType.IAC_TERRAFORM,
        target="terraform/s3.tf",
        status=ScanStatus.FAILED
    )
    result.add_finding(ScanFinding(
        scan_type=ScanType.IAC_TERRAFORM,
        severity="HIGH",
        title="S3 bucket missing encryption",
        target="aws_s3_bucket.data",
        check_id="CKV_AWS_19"
    ))
    return result


# ---------------------------------------------------------------------------
# ScanFinding tests
# ---------------------------------------------------------------------------

def test_scan_finding_is_blocking_critical():
    f = ScanFinding(ScanType.CONTAINER_IMAGE, "CRITICAL", "CVE", "libssl")
    assert f.is_blocking is True


def test_scan_finding_is_blocking_high():
    f = ScanFinding(ScanType.CONTAINER_IMAGE, "HIGH", "Misconfig", "nginx")
    assert f.is_blocking is True


def test_scan_finding_not_blocking_medium():
    f = ScanFinding(ScanType.CONTAINER_IMAGE, "MEDIUM", "Info leak", "headers")
    assert f.is_blocking is False


def test_scan_finding_not_blocking_low():
    f = ScanFinding(ScanType.IAC_TERRAFORM, "LOW", "Tag missing", "aws_s3")
    assert f.is_blocking is False


# ---------------------------------------------------------------------------
# ScanResult tests
# ---------------------------------------------------------------------------

def test_scan_result_add_finding(critical_trivy_result):
    assert len(critical_trivy_result.findings) == 1


def test_scan_result_critical_count(critical_trivy_result):
    assert critical_trivy_result.critical_count == 1
    assert critical_trivy_result.high_count == 0


def test_scan_result_get_findings_by_severity(critical_trivy_result):
    crits = critical_trivy_result.get_findings_by_severity("CRITICAL")
    assert len(crits) == 1


def test_scan_result_has_blocking_findings(critical_trivy_result):
    assert critical_trivy_result.has_blocking_findings is True


def test_scan_result_no_blocking_when_clean(clean_trivy_result):
    assert clean_trivy_result.has_blocking_findings is False


def test_scan_result_medium_count():
    result = ScanResult("scan-001", ScanType.DEPENDENCY, "requirements.txt", status=ScanStatus.FAILED)
    result.add_finding(ScanFinding(ScanType.DEPENDENCY, "MEDIUM", "Outdated dep", "requests"))
    result.add_finding(ScanFinding(ScanType.DEPENDENCY, "MEDIUM", "Outdated dep", "urllib3"))
    assert result.medium_count == 2


# ---------------------------------------------------------------------------
# DevSecOpsGate — evaluation (pass cases)
# ---------------------------------------------------------------------------

def test_gate_passes_with_clean_scans(gate, clean_trivy_result, clean_checkov_result):
    gate.add_scan_result(clean_trivy_result)
    gate.add_scan_result(clean_checkov_result)
    result = gate.evaluate_gate()
    assert result["gate_passed"] is True
    assert result["failures"] == []


def test_gate_passes_relaxed_policy_with_one_critical(relaxed_policy, critical_trivy_result, clean_checkov_result):
    g = DevSecOpsGate(relaxed_policy)
    g.add_scan_result(critical_trivy_result)
    g.add_scan_result(clean_checkov_result)
    result = g.evaluate_gate()
    assert result["gate_passed"] is True


# ---------------------------------------------------------------------------
# DevSecOpsGate — evaluation (fail cases)
# ---------------------------------------------------------------------------

def test_gate_fails_with_critical_finding(gate, critical_trivy_result, clean_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(clean_checkov_result)
    result = gate.evaluate_gate()
    assert result["gate_passed"] is False
    assert any("Critical" in f for f in result["failures"])


def test_gate_fails_with_high_finding(gate, high_checkov_result, clean_trivy_result):
    gate.add_scan_result(clean_trivy_result)
    gate.add_scan_result(high_checkov_result)
    result = gate.evaluate_gate()
    assert result["gate_passed"] is False
    assert any("High" in f for f in result["failures"])


def test_gate_fails_when_required_scan_missing(gate, clean_trivy_result):
    gate.add_scan_result(clean_trivy_result)
    # Missing IAC_TERRAFORM scan
    result = gate.evaluate_gate()
    assert result["gate_passed"] is False
    assert any("IAC_TERRAFORM" in f for f in result["failures"])


def test_gate_fails_on_scan_error(gate, clean_checkov_result):
    error_scan = ScanResult("trivy-err", ScanType.CONTAINER_IMAGE, "app:latest", status=ScanStatus.ERROR)
    gate.add_scan_result(error_scan)
    gate.add_scan_result(clean_checkov_result)
    result = gate.evaluate_gate()
    assert result["gate_passed"] is False


def test_gate_passes_error_if_fail_on_error_false(relaxed_policy):
    relaxed_policy.fail_on_error = False
    g = DevSecOpsGate(relaxed_policy)
    error_scan = ScanResult("trivy-err", ScanType.CONTAINER_IMAGE, "app:latest", status=ScanStatus.ERROR)
    g.add_scan_result(error_scan)
    result = g.evaluate_gate()
    # relaxed policy has no required scan types and error is ignored
    assert result["gate_passed"] is True


def test_gate_fails_when_medium_threshold_exceeded(strict_policy):
    strict_policy.max_medium = 2
    g = DevSecOpsGate(strict_policy)
    result_scan = ScanResult("dep-001", ScanType.DEPENDENCY, "requirements.txt", status=ScanStatus.FAILED)
    for i in range(3):
        result_scan.add_finding(ScanFinding(ScanType.DEPENDENCY, "MEDIUM", f"Issue {i}", "pkg"))
    # Add required scan types
    g.add_scan_result(ScanResult("trivy-ok", ScanType.CONTAINER_IMAGE, "app:v1", status=ScanStatus.PASSED))
    g.add_scan_result(ScanResult("checkov-ok", ScanType.IAC_TERRAFORM, "main.tf", status=ScanStatus.PASSED))
    g.add_scan_result(result_scan)
    result = g.evaluate_gate()
    assert result["gate_passed"] is False
    assert any("Medium" in f for f in result["failures"])


# ---------------------------------------------------------------------------
# DevSecOpsGate — finding retrieval
# ---------------------------------------------------------------------------

def test_get_all_findings(gate, critical_trivy_result, high_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(high_checkov_result)
    all_findings = gate.get_all_findings()
    assert len(all_findings) == 2


def test_get_all_findings_filtered_by_severity(gate, critical_trivy_result, high_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(high_checkov_result)
    crits = gate.get_all_findings(severity="CRITICAL")
    assert len(crits) == 1
    assert crits[0].severity == "CRITICAL"


def test_get_scan_result_by_id(gate, clean_trivy_result, clean_checkov_result):
    gate.add_scan_result(clean_trivy_result)
    gate.add_scan_result(clean_checkov_result)
    result = gate.get_scan_result("trivy-001")
    assert result is not None
    assert result.target == "my-app:latest"


def test_get_scan_result_unknown_returns_none(gate):
    assert gate.get_scan_result("nonexistent-scan") is None


# ---------------------------------------------------------------------------
# DevSecOpsGate — summary
# ---------------------------------------------------------------------------

def test_gate_summary_empty(gate):
    summary = gate.get_summary()
    assert summary["total_scans"] == 0
    assert summary["total_findings"] == 0
    assert summary["blocking_findings"] == 0


def test_gate_summary_with_findings(gate, critical_trivy_result, high_checkov_result,
                                    clean_trivy_result, clean_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(high_checkov_result)
    summary = gate.get_summary()
    assert summary["total_scans"] == 2
    assert summary["total_findings"] == 2
    assert summary["blocking_findings"] == 2


def test_gate_summary_findings_by_scan_type(gate, critical_trivy_result, high_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(high_checkov_result)
    summary = gate.get_summary()
    assert "CONTAINER_IMAGE" in summary["findings_by_scan_type"]
    assert "IAC_TERRAFORM" in summary["findings_by_scan_type"]


def test_gate_summary_reports_policy_name(gate):
    result = gate.evaluate_gate()
    assert result["policy_name"] == "strict"


def test_gate_counts_total_critical_and_high(gate, critical_trivy_result, high_checkov_result,
                                              clean_trivy_result, clean_checkov_result):
    gate.add_scan_result(critical_trivy_result)
    gate.add_scan_result(high_checkov_result)
    result = gate.evaluate_gate()
    assert result["total_critical"] == 1
    assert result["total_high"] == 1
