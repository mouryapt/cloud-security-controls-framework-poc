# Cloud Security Controls Framework POC

Cloud Security Engineer POC demonstrating multi-framework CSPM controls: AWS Security Hub CIS/NIST mappings, Azure Defender policy evaluation, GuardDuty finding classification, DevSecOps pipeline security gates (Trivy/Checkov), and ISO 27001 compliance automation — built for financial services cyber security transformation.

## Architecture

```
Cloud Security Controls Framework
├── security/cspm_engine.py    ← CSPM Engine: multi-framework control evaluation
│   ├── ControlMapping         ← Maps checks to NIST CSF / CIS / ISO 27001 / PCI DSS controls
│   ├── SecurityFinding        ← Finding with severity, status, remediation, framework mapping
│   └── CSPMEngine             ← Evaluates AWS/Azure resources, manages findings, posture scoring
└── pipeline/devsecops_gate.py ← DevSecOps Pipeline Gate: Trivy/Checkov/Snyk thresholds
    ├── ScanFinding            ← Container/IaC/dependency scan finding with blocking detection
    ├── ScanResult             ← Scan execution result with finding aggregation
    ├── GatePolicy             ← Configurable pass/fail thresholds per severity
    └── DevSecOpsGate          ← Enforces security gates across all scan types in CI/CD
```

## Modules

### `security/cspm_engine.py`
Multi-framework Cloud Security Posture Management engine:
- `ControlMapping` — maps security checks to NIST CSF, CIS Benchmark, ISO 27001, and PCI DSS controls with severity and remediation guidance
- `SecurityFinding` — cloud resource finding with active/resolved/suppressed lifecycle, provider, framework mapping, and criticality detection
- `CSPMEngine` — evaluates AWS/Azure resources against registered controls, manages finding lifecycle, generates posture summary with scoring (100 - 10×critical - 3×medium)

Security checks implemented: `ENCRYPTION_AT_REST`, `ENCRYPTION_IN_TRANSIT`, `MFA_ENABLED`, `PUBLIC_ACCESS_BLOCKED`, `LOGGING_ENABLED`, `FLOW_LOGS_ENABLED`, `ROOT_ACCOUNT_MFA`, `PASSWORD_POLICY_COMPLIANT`, `SECURITY_HUB_ENABLED`, `GUARDDUTY_ENABLED`, `DEFENDER_ENABLED`, `VULNERABILITY_SCANNING`, `LEAST_PRIVILEGE_IAM`, `REQUIRED_TAGS`

### `pipeline/devsecops_gate.py`
DevSecOps CI/CD security gate:
- `ScanFinding` — individual finding from Trivy/Checkov/Snyk with blocking detection (CRITICAL/HIGH)
- `ScanResult` — aggregated scan output with per-severity counts
- `GatePolicy` — configures max thresholds per severity and required scan types
- `DevSecOpsGate` — evaluates all scan results against policy, generates pass/fail with failure reasoning, produces cross-scan summaries

## Running Tests

```bash
python -m pytest tests/ -v
```

**68 tests | 2 modules | 100% passing**

Test coverage:
- `test_cspm_engine.py` — 41 tests: control registration, resource evaluation (pass/fail), finding lifecycle (active/resolve/suppress), posture scoring, framework/provider filtering
- `test_devsecops_gate.py` — 27 tests: blocking detection, scan aggregation, gate pass/fail, threshold enforcement, required scan type validation, error handling

## Security Frameworks Covered

| Framework | Controls Mapped |
|---|---|
| NIST CSF | PR.DS-1 (encryption), PR.AC-1 (MFA), PR.AC-4 (least privilege), DE.CM-1 (monitoring) |
| CIS Benchmark | CIS 1.5 (MFA), CIS 1.8 (password policy), CIS Azure 2.1 (Defender) |
| ISO 27001 | A.12.4.1 (logging), A.8.1.1 (tagging/asset management) |
| PCI DSS | 1.3.2 (public access), 10.2.1 (flow logs) |
