"""Tests for CSPM Engine — multi-framework cloud security control evaluation."""
import pytest
from security.cspm_engine import (
    CSPMEngine,
    CloudProvider,
    ControlMapping,
    FindingStatus,
    SecurityFramework,
    Severity,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def engine():
    return CSPMEngine()


@pytest.fixture
def nist_encryption_control():
    return ControlMapping(
        check_id="ENCRYPTION_AT_REST",
        description="All data at rest must be encrypted",
        framework=SecurityFramework.NIST_CSF,
        control_id="PR.DS-1",
        severity=Severity.HIGH,
        provider=CloudProvider.AWS,
        remediation="Enable encryption on the resource using KMS"
    )


@pytest.fixture
def cis_mfa_control():
    return ControlMapping(
        check_id="MFA_ENABLED",
        description="MFA must be enabled for all IAM users",
        framework=SecurityFramework.CIS_BENCHMARK,
        control_id="CIS 1.5",
        severity=Severity.CRITICAL,
        provider=CloudProvider.AWS,
        remediation="Enable MFA for all IAM users with console access"
    )


@pytest.fixture
def iso_logging_control():
    return ControlMapping(
        check_id="LOGGING_ENABLED",
        description="Audit logging must be enabled",
        framework=SecurityFramework.ISO_27001,
        control_id="A.12.4.1",
        severity=Severity.MEDIUM,
        provider=CloudProvider.AWS,
        remediation="Enable CloudTrail or equivalent audit logging"
    )


@pytest.fixture
def azure_defender_control():
    return ControlMapping(
        check_id="DEFENDER_ENABLED",
        description="Azure Defender for Cloud must be enabled",
        framework=SecurityFramework.CIS_BENCHMARK,
        control_id="CIS Azure 2.1",
        severity=Severity.HIGH,
        provider=CloudProvider.AZURE,
        remediation="Enable Defender for Cloud in Azure Security Center"
    )


@pytest.fixture
def public_access_control():
    return ControlMapping(
        check_id="PUBLIC_ACCESS_BLOCKED",
        description="Public access to storage must be blocked",
        framework=SecurityFramework.PCI_DSS,
        control_id="1.3.2",
        severity=Severity.CRITICAL,
        provider=CloudProvider.AWS,
        remediation="Enable S3 Block Public Access settings"
    )


@pytest.fixture
def engine_with_controls(engine, nist_encryption_control, cis_mfa_control,
                          iso_logging_control):
    engine.register_control(nist_encryption_control)
    engine.register_control(cis_mfa_control)
    engine.register_control(iso_logging_control)
    return engine


# ---------------------------------------------------------------------------
# ControlMapping tests
# ---------------------------------------------------------------------------

def test_control_mapping_fields(nist_encryption_control):
    assert nist_encryption_control.check_id == "ENCRYPTION_AT_REST"
    assert nist_encryption_control.framework == SecurityFramework.NIST_CSF
    assert nist_encryption_control.control_id == "PR.DS-1"
    assert nist_encryption_control.severity == Severity.HIGH
    assert nist_encryption_control.provider == CloudProvider.AWS


def test_control_mapping_remediation(cis_mfa_control):
    assert "MFA" in cis_mfa_control.remediation


# ---------------------------------------------------------------------------
# CSPMEngine — control registration
# ---------------------------------------------------------------------------

def test_register_control(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    assert engine.get_control("ENCRYPTION_AT_REST") is not None


def test_get_unknown_control_returns_none(engine):
    assert engine.get_control("UNKNOWN_CHECK") is None


def test_list_controls_all(engine_with_controls):
    controls = engine_with_controls.list_controls()
    assert len(controls) == 3


def test_list_controls_by_framework(engine_with_controls):
    nist_controls = engine_with_controls.list_controls(framework=SecurityFramework.NIST_CSF)
    assert len(nist_controls) == 1
    assert nist_controls[0].check_id == "ENCRYPTION_AT_REST"


def test_list_controls_by_provider(engine_with_controls, azure_defender_control):
    engine_with_controls.register_control(azure_defender_control)
    azure_controls = engine_with_controls.list_controls(provider=CloudProvider.AZURE)
    assert len(azure_controls) == 1
    assert azure_controls[0].check_id == "DEFENDER_ENABLED"


def test_list_controls_by_framework_and_provider(engine, azure_defender_control, nist_encryption_control):
    engine.register_control(azure_defender_control)
    engine.register_control(nist_encryption_control)
    result = engine.list_controls(framework=SecurityFramework.CIS_BENCHMARK, provider=CloudProvider.AZURE)
    assert len(result) == 1


# ---------------------------------------------------------------------------
# CSPMEngine — resource evaluation (pass cases)
# ---------------------------------------------------------------------------

def test_evaluate_passes_when_encrypted(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": True})
    assert findings == []


def test_evaluate_passes_when_mfa_enabled(engine, cis_mfa_control):
    engine.register_control(cis_mfa_control)
    findings = engine.evaluate_resource("user-001", "IAMUser", CloudProvider.AWS,
                                         {"mfa_enabled": True})
    assert findings == []


def test_evaluate_passes_when_logging_enabled(engine, iso_logging_control):
    engine.register_control(iso_logging_control)
    findings = engine.evaluate_resource("trail-001", "CloudTrail", CloudProvider.AWS,
                                         {"cloudtrail_enabled": True})
    assert findings == []


def test_evaluate_passes_when_public_access_blocked(engine, public_access_control):
    engine.register_control(public_access_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"public_access_blocked": True})
    assert findings == []


# ---------------------------------------------------------------------------
# CSPMEngine — resource evaluation (fail cases / findings generated)
# ---------------------------------------------------------------------------

def test_evaluate_fails_when_not_encrypted(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    assert len(findings) == 1
    assert findings[0].check_id == "ENCRYPTION_AT_REST"


def test_evaluate_fails_when_mfa_disabled(engine, cis_mfa_control):
    engine.register_control(cis_mfa_control)
    findings = engine.evaluate_resource("user-001", "IAMUser", CloudProvider.AWS,
                                         {"mfa_enabled": False})
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL


def test_evaluate_fails_when_public_access_not_blocked(engine, public_access_control):
    engine.register_control(public_access_control)
    findings = engine.evaluate_resource("bucket-bad", "S3Bucket", CloudProvider.AWS,
                                         {"public_access_blocked": False})
    assert len(findings) == 1
    assert findings[0].is_critical_or_high


def test_evaluate_multiple_controls_multiple_failures(engine_with_controls):
    findings = engine_with_controls.evaluate_resource(
        "rds-001", "RDSInstance", CloudProvider.AWS,
        {"encrypted": False, "mfa_enabled": False, "logging_enabled": False}
    )
    assert len(findings) == 3


def test_finding_has_correct_resource_id(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("ebs-vol-001", "EBSVolume", CloudProvider.AWS,
                                         {"encrypted": False})
    assert findings[0].resource_id == "ebs-vol-001"


def test_finding_has_correct_resource_type(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("ebs-vol-001", "EBSVolume", CloudProvider.AWS,
                                         {"encrypted": False})
    assert findings[0].resource_type == "EBSVolume"


def test_finding_is_active_by_default(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    assert findings[0].status == FindingStatus.ACTIVE
    assert findings[0].is_active


def test_finding_includes_remediation(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    assert "KMS" in findings[0].remediation


def test_finding_ids_are_unique(engine_with_controls):
    engine_with_controls.evaluate_resource("r1", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    engine_with_controls.evaluate_resource("r2", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    all_findings = engine_with_controls.get_findings()
    ids = [f.finding_id for f in all_findings]
    assert len(ids) == len(set(ids))


# ---------------------------------------------------------------------------
# CSPMEngine — finding management
# ---------------------------------------------------------------------------

def test_get_findings_by_severity(engine_with_controls):
    engine_with_controls.evaluate_resource("r1", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    critical = engine_with_controls.get_findings(severity=Severity.CRITICAL)
    assert all(f.severity == Severity.CRITICAL for f in critical)


def test_get_findings_by_provider(engine_with_controls, azure_defender_control):
    engine_with_controls.register_control(azure_defender_control)
    engine_with_controls.evaluate_resource("azure-sub-1", "Subscription", CloudProvider.AZURE,
                                            {"defender_enabled": False})
    engine_with_controls.evaluate_resource("aws-bucket", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    azure_findings = engine_with_controls.get_findings(provider=CloudProvider.AZURE)
    assert all(f.provider == CloudProvider.AZURE for f in azure_findings)


def test_resolve_finding(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    finding_id = findings[0].finding_id
    result = engine.resolve_finding(finding_id)
    assert result is True
    resolved = engine.get_findings(status=FindingStatus.RESOLVED)
    assert len(resolved) == 1


def test_suppress_finding(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    finding_id = findings[0].finding_id
    engine.suppress_finding(finding_id)
    suppressed = engine.get_findings(status=FindingStatus.SUPPRESSED)
    assert len(suppressed) == 1


def test_resolve_nonexistent_finding_returns_false(engine):
    assert engine.resolve_finding("FINDING-9999") is False


def test_suppress_nonexistent_finding_returns_false(engine):
    assert engine.suppress_finding("FINDING-9999") is False


def test_active_findings_exclude_resolved(engine, nist_encryption_control):
    engine.register_control(nist_encryption_control)
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS,
                                         {"encrypted": False})
    engine.resolve_finding(findings[0].finding_id)
    active = engine.get_findings(status=FindingStatus.ACTIVE)
    assert len(active) == 0


# ---------------------------------------------------------------------------
# CSPMEngine — posture summary
# ---------------------------------------------------------------------------

def test_posture_summary_no_findings(engine):
    summary = engine.get_posture_summary()
    assert summary["total_active_findings"] == 0
    assert summary["posture_score"] == 100


def test_posture_summary_with_critical(engine, cis_mfa_control):
    engine.register_control(cis_mfa_control)
    engine.evaluate_resource("user-001", "IAMUser", CloudProvider.AWS, {"mfa_enabled": False})
    summary = engine.get_posture_summary()
    assert summary["critical"] == 1
    assert summary["posture_score"] < 100


def test_posture_summary_filtered_by_framework(engine_with_controls):
    engine_with_controls.evaluate_resource("r1", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    nist_summary = engine_with_controls.get_posture_summary(framework=SecurityFramework.NIST_CSF)
    assert nist_summary["total_active_findings"] == 1  # only ENCRYPTION_AT_REST is NIST


def test_posture_summary_filtered_by_provider(engine_with_controls, azure_defender_control):
    engine_with_controls.register_control(azure_defender_control)
    engine_with_controls.evaluate_resource("azure-sub", "Subscription", CloudProvider.AZURE,
                                            {"defender_enabled": False})
    engine_with_controls.evaluate_resource("aws-bucket", "S3Bucket", CloudProvider.AWS,
                                            {"encrypted": False, "mfa_enabled": False, "logging_enabled": False})
    azure_summary = engine_with_controls.get_posture_summary(provider=CloudProvider.AZURE)
    assert azure_summary["total_active_findings"] == 1


# ---------------------------------------------------------------------------
# Password policy and flow logs checks
# ---------------------------------------------------------------------------

def test_password_policy_compliant(engine):
    engine.register_control(ControlMapping(
        "PASSWORD_POLICY_COMPLIANT", "Password policy must meet complexity requirements",
        SecurityFramework.CIS_BENCHMARK, "CIS 1.8", Severity.MEDIUM, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("account-001", "AWSAccount", CloudProvider.AWS,
                                         {"min_password_length": 14, "require_symbols": True, "require_numbers": True})
    assert findings == []


def test_password_policy_too_short_fails(engine):
    engine.register_control(ControlMapping(
        "PASSWORD_POLICY_COMPLIANT", "Password policy must meet complexity requirements",
        SecurityFramework.CIS_BENCHMARK, "CIS 1.8", Severity.MEDIUM, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("account-001", "AWSAccount", CloudProvider.AWS,
                                         {"min_password_length": 8, "require_symbols": True, "require_numbers": True})
    assert len(findings) == 1


def test_flow_logs_enabled(engine):
    engine.register_control(ControlMapping(
        "FLOW_LOGS_ENABLED", "VPC Flow Logs must be enabled",
        SecurityFramework.ISO_27001, "A.12.4.1", Severity.MEDIUM, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("vpc-001", "VPC", CloudProvider.AWS,
                                         {"flow_logs_enabled": True})
    assert findings == []


def test_flow_logs_disabled_generates_finding(engine):
    engine.register_control(ControlMapping(
        "FLOW_LOGS_ENABLED", "VPC Flow Logs must be enabled",
        SecurityFramework.ISO_27001, "A.12.4.1", Severity.MEDIUM, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("vpc-001", "VPC", CloudProvider.AWS,
                                         {"flow_logs_enabled": False})
    assert len(findings) == 1


def test_least_privilege_iam_violation(engine):
    engine.register_control(ControlMapping(
        "LEAST_PRIVILEGE_IAM", "No wildcard admin IAM policies",
        SecurityFramework.NIST_CSF, "PR.AC-4", Severity.CRITICAL, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("role-admin", "IAMRole", CloudProvider.AWS,
                                         {"admin_wildcard_policy": True})
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL


def test_required_tags_compliant(engine):
    engine.register_control(ControlMapping(
        "REQUIRED_TAGS", "Required resource tags must be present",
        SecurityFramework.ISO_27001, "A.8.1.1", Severity.LOW, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS, {
        "tags": {"Environment": "prod", "Owner": "platform", "CostCentre": "CC001"}
    })
    assert findings == []


def test_required_tags_missing_fails(engine):
    engine.register_control(ControlMapping(
        "REQUIRED_TAGS", "Required resource tags must be present",
        SecurityFramework.ISO_27001, "A.8.1.1", Severity.LOW, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("bucket-001", "S3Bucket", CloudProvider.AWS, {
        "tags": {"Environment": "prod"}
    })
    assert len(findings) == 1


def test_unknown_check_passes_by_default(engine):
    engine.register_control(ControlMapping(
        "CUSTOM_CHECK_XYZ", "Custom check",
        SecurityFramework.NIST_CSF, "PR.XX-1", Severity.LOW, CloudProvider.AWS
    ))
    findings = engine.evaluate_resource("r1", "Resource", CloudProvider.AWS, {})
    assert findings == []


def test_finding_is_critical_or_high_property(engine, cis_mfa_control):
    engine.register_control(cis_mfa_control)
    findings = engine.evaluate_resource("u1", "IAMUser", CloudProvider.AWS, {"mfa_enabled": False})
    assert findings[0].is_critical_or_high is True
