'use strict';
// compliance_mappings.js — shared compliance-framework mapping engine.
//
// Single source of truth for mapping a finding (SCA vulnerability, SAST
// finding, malicious-code finding, secrets-in-source finding, cloud
// misconfiguration, EASM web misconfiguration, VM hardening check, or Kubernetes
// check) onto industry
// compliance/security frameworks, so the SCA, SAST, cloud, and EASM
// (ubel-url/ubel-domain) modules all attach the same shape of `compliance`
// data to their findings and every report format (JSON, HTML, SARIF —
// SARIF only where the module already emits it) stays consistent.
//
// EASM's two CWE-less finding types — web misconfigurations
// (easm/lib/misconfig_scan.js) and secrets leaked in client-side JavaScript
// (easm/lib/secrets_crawl.js) — used to be mapped by a separate,
// hand-rolled framework/control table in easm/lib/compliance_easm.js that
// re-derived its own spellings and tried to align them with this module's
// output by regex. That table is folded in here instead (see
// WEB_MISCONFIG_CATEGORY below and getComplianceForMisconfig()): every
// finding in the report — CVE, SAST, malware, cloud, or EASM — now goes
// through the same CATEGORY_CONTROLS registry and comes out with identical
// framework ids/names/control ids from the start, so no alignment step is
// needed downstream. Client-side secrets reuse getComplianceForSecret()
// unchanged — a credential exposed in shipped JS is the same
// secrets_management failure as one committed to source.
//
// Design: every finding is assigned one or more internal risk CATEGORIES
// (e.g. "injection", "public_exposure"). Each category has a fixed list of
// framework control references in CATEGORY_CONTROLS. This keeps the mapping
// maintainable — a new CWE or cloud check only needs a category assignment,
// not its own hand-written framework list — and keeps every finding of the
// same underlying risk mapped identically across modules.
//
// ACCURACY NOTE: control identifiers below are the stable, widely-published
// ones for each framework (OWASP Top 10 category codes, NIST SP 800-53
// control IDs, CIS Controls v8 numbers, HIPAA/GDPR article & section
// citations, SOC 2 Trust Services Criteria codes, PCI DSS v4.0 requirement
// numbers, ISO/IEC 27001:2022 Annex A control numbers). These are
// best-effort control-family guidance derived from public framework
// documentation, not a substitute for a certified assessor's mapping —
// framework text, versioning, and applicable sub-clauses can change, and
// scope always depends on the organization's own environment. Treat this as
// a starting point for an audit conversation, not a citation to quote
// verbatim in one. See COMPLIANCE_DISCLAIMER below.

const COMPLIANCE_DISCLAIMER =
  'Compliance framework references are best-effort guidance mapped from public framework ' +
  'documentation, not a certified compliance assessment. Verify applicable controls, current ' +
  'framework versions, and scope with your compliance/legal team before relying on this mapping ' +
  'for an audit.';

// ── Framework registry ──────────────────────────────────────────────────────
// Each entry carries the exact version/edition this mapping was written
// against (`name` is just the framework, unversioned) so a report can state
// "mapped against PCI DSS v4.0" without the reader having to go find that
// out for themselves — frameworks get revised, and a mapping silently goes
// stale otherwise. See COMPLIANCE_DISCLAIMER: verify these are still the
// versions your audit needs.
//
// CIS_BENCHMARK entries (cis_aws_foundations / cis_azure_foundations /
// cis_gcp_foundations) are a different kind of thing from CIS Controls v8:
// Controls v8 is the vendor-agnostic 18-control list, "CIS Benchmarks" are
// the per-platform technical hardening guides auditors actually cite for a
// cloud finding (e.g. "CIS AWS Foundations Benchmark 3.1"). Only cloud
// findings with a check-specific benchmark mapping (CIS_BENCHMARK_CONTROLS
// below) get one of these three attached; everything else still gets
// Controls v8 via CATEGORY_CONTROLS like before.
const FRAMEWORKS = {
  owasp_top10_2021:      { name: 'OWASP Top 10',                            version: '2021' },
  pci_dss_4_0:            { name: 'PCI DSS',                                  version: 'v4.0' },
  hipaa_security_rule:    { name: 'HIPAA Security Rule',                      version: null },
  soc2:                   { name: 'SOC 2 (Trust Services Criteria)',         version: '2017' },
  iso_27001_2022:         { name: 'ISO/IEC 27001 (Annex A)',                 version: '2022' },
  nist_800_53_r5:         { name: 'NIST SP 800-53',                          version: 'Rev. 5' },
  gdpr:                   { name: 'GDPR',                                    version: null },
  cis_controls_v8:        { name: 'CIS Controls',                            version: 'v8' },
  cis_aws_foundations:    { name: 'CIS Amazon Web Services Foundations Benchmark', version: 'v1.5.0' },
  cis_azure_foundations:  { name: 'CIS Microsoft Azure Foundations Benchmark',     version: 'v2.0.0' },
  cis_gcp_foundations:    { name: 'CIS Google Cloud Platform Foundation Benchmark', version: 'v1.3.0' },
  k8s_pod_security_standards: { name: 'Kubernetes Pod Security Standards',     version: 'K8s 1.25+' },
  // Adversary technique references for the identity scanners (ubel-ad / ubel-eid). Unversioned on purpose: technique ids are
  // stable across ATT&CK releases, but the catalogue is revised twice a year.
  mitre_attack:           { name: 'MITRE ATT&CK (Enterprise)',               version: null },
  // Pipeline-specific risks for the repository scanner (ubel-repo): GitHub Actions workflows, action supply chain, branch / repository settings.
  owasp_cicd_top10:       { name: 'OWASP Top 10 CI/CD Security Risks',        version: '2022' },
};

// ── Category → framework control references ────────────────────────────────
// Each entry: { framework: <FRAMEWORKS key>, control: '<id>', title: '<short title>' }
const CATEGORY_CONTROLS = {
  injection: [
    { framework: 'owasp_top10_2021', control: 'A03:2021', title: 'Injection' },
    { framework: 'pci_dss_4_0', control: 'Req. 6.2.4', title: 'Prevent common software attacks (injection, XSS, etc.) via secure coding' },
    { framework: 'nist_800_53_r5', control: 'SI-10', title: 'Information Input Validation' },
    { framework: 'soc2', control: 'CC8.1', title: 'Change management / secure development' },
    { framework: 'iso_27001_2022', control: 'A.8.28', title: 'Secure coding' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  broken_access_control: [
    { framework: 'owasp_top10_2021', control: 'A01:2021', title: 'Broken Access Control' },
    { framework: 'pci_dss_4_0', control: 'Req. 7', title: 'Restrict access to system components by business need-to-know' },
    { framework: 'nist_800_53_r5', control: 'AC-3 / AC-6', title: 'Access Enforcement / Least Privilege' },
    { framework: 'soc2', control: 'CC6.1', title: 'Logical access controls' },
    { framework: 'iso_27001_2022', control: 'A.5.15', title: 'Access control' },
    { framework: 'hipaa_security_rule', control: '§164.312(a)(1)', title: 'Access control' },
  ],
  path_traversal: [
    { framework: 'owasp_top10_2021', control: 'A01:2021', title: 'Broken Access Control' },
    { framework: 'pci_dss_4_0', control: 'Req. 6.2.4', title: 'Prevent common software attacks via secure coding' },
    { framework: 'nist_800_53_r5', control: 'SI-10', title: 'Information Input Validation' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  insecure_deserialization: [
    { framework: 'owasp_top10_2021', control: 'A08:2021', title: 'Software and Data Integrity Failures' },
    { framework: 'nist_800_53_r5', control: 'SI-10', title: 'Information Input Validation' },
    { framework: 'soc2', control: 'CC8.1', title: 'Change management / secure development' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  ssrf: [
    { framework: 'owasp_top10_2021', control: 'A10:2021', title: 'Server-Side Request Forgery (SSRF)' },
    { framework: 'pci_dss_4_0', control: 'Req. 1', title: 'Network security controls' },
    { framework: 'nist_800_53_r5', control: 'SC-7', title: 'Boundary Protection' },
    { framework: 'cis_controls_v8', control: 'CIS 13', title: 'Network Monitoring and Defense' },
  ],
  secrets_management: [
    { framework: 'owasp_top10_2021', control: 'A02:2021', title: 'Cryptographic Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 3 / Req. 8', title: 'Protect stored account data; identify and authenticate access' },
    { framework: 'nist_800_53_r5', control: 'IA-5', title: 'Authenticator Management' },
    { framework: 'soc2', control: 'CC6.1', title: 'Logical access controls' },
    { framework: 'iso_27001_2022', control: 'A.8.24', title: 'Use of cryptography' },
    { framework: 'hipaa_security_rule', control: '§164.312(a)(2)(iv)', title: 'Encryption and decryption' },
    { framework: 'gdpr', control: 'Art. 32', title: 'Security of processing' },
    { framework: 'cis_controls_v8', control: 'CIS 3', title: 'Data Protection' },
  ],
  cryptography: [
    { framework: 'owasp_top10_2021', control: 'A02:2021', title: 'Cryptographic Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 3 / Req. 4', title: 'Protect stored account data; protect data in transit with strong cryptography' },
    { framework: 'nist_800_53_r5', control: 'SC-8 / SC-13 / SC-28', title: 'Transmission Confidentiality; Cryptographic Protection; Protection of Information at Rest' },
    { framework: 'soc2', control: 'CC6.7', title: 'Transmission and encryption controls' },
    { framework: 'iso_27001_2022', control: 'A.8.24', title: 'Use of cryptography' },
    { framework: 'hipaa_security_rule', control: '§164.312(a)(2)(iv) / (e)(1)', title: 'Encryption/decryption; transmission security' },
    { framework: 'gdpr', control: 'Art. 32', title: 'Security of processing' },
  ],
  sensitive_data_exposure: [
    { framework: 'owasp_top10_2021', control: 'A02:2021', title: 'Cryptographic Failures (sensitive data exposure)' },
    { framework: 'pci_dss_4_0', control: 'Req. 3', title: 'Protect stored account data' },
    { framework: 'nist_800_53_r5', control: 'SC-28', title: 'Protection of Information at Rest' },
    { framework: 'soc2', control: 'CC6.1', title: 'Logical access controls' },
    { framework: 'hipaa_security_rule', control: '§164.312(c)(1)', title: 'Integrity' },
    { framework: 'gdpr', control: 'Art. 32', title: 'Security of processing' },
    { framework: 'cis_controls_v8', control: 'CIS 3', title: 'Data Protection' },
  ],
  security_misconfiguration: [
    { framework: 'owasp_top10_2021', control: 'A05:2021', title: 'Security Misconfiguration' },
    { framework: 'pci_dss_4_0', control: 'Req. 2', title: 'Apply secure configurations to all system components' },
    { framework: 'nist_800_53_r5', control: 'CM-6 / CM-7', title: 'Configuration Settings; Least Functionality' },
    { framework: 'soc2', control: 'CC8.1', title: 'Change management' },
    { framework: 'iso_27001_2022', control: 'A.8.9', title: 'Configuration management' },
    { framework: 'cis_controls_v8', control: 'CIS 4', title: 'Secure Configuration of Enterprise Assets and Software' },
  ],
  input_validation: [
    { framework: 'owasp_top10_2021', control: 'A03:2021', title: 'Injection (improper input validation)' },
    { framework: 'pci_dss_4_0', control: 'Req. 6.2.4', title: 'Prevent common software attacks via secure coding' },
    { framework: 'nist_800_53_r5', control: 'SI-10', title: 'Information Input Validation' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  memory_safety: [
    { framework: 'nist_800_53_r5', control: 'SI-16', title: 'Memory Protection' },
    { framework: 'iso_27001_2022', control: 'A.8.28', title: 'Secure coding' },
    { framework: 'soc2', control: 'CC8.1', title: 'Change management / secure development' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  availability_dos: [
    { framework: 'owasp_top10_2021', control: 'A04:2021', title: 'Insecure Design (uncontrolled resource consumption)' },
    { framework: 'nist_800_53_r5', control: 'SC-5', title: 'Denial-of-Service Protection' },
    { framework: 'cis_controls_v8', control: 'CIS 13', title: 'Network Monitoring and Defense' },
  ],
  session_management: [
    { framework: 'owasp_top10_2021', control: 'A07:2021', title: 'Identification and Authentication Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 8', title: 'Identify and authenticate access to system components' },
    { framework: 'nist_800_53_r5', control: 'AC-12 / IA-2', title: 'Session Termination; Identification and Authentication' },
    { framework: 'soc2', control: 'CC6.1', title: 'Logical access controls' },
    { framework: 'iso_27001_2022', control: 'A.5.15', title: 'Access control' },
  ],
  business_logic: [
    { framework: 'owasp_top10_2021', control: 'A04:2021', title: 'Insecure Design' },
    { framework: 'nist_800_53_r5', control: 'SA-8', title: 'Security and Privacy Engineering Principles' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  malicious_code_supply_chain: [
    { framework: 'owasp_top10_2021', control: 'A08:2021', title: 'Software and Data Integrity Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 6', title: 'Develop and maintain secure systems and software' },
    { framework: 'nist_800_53_r5', control: 'SI-7 / SR-3', title: 'Software & Information Integrity; Supply Chain Controls and Processes' },
    { framework: 'soc2', control: 'CC7.1', title: 'Detection of security events' },
    { framework: 'iso_27001_2022', control: 'A.5.19', title: 'Information security in supplier relationships' },
    { framework: 'cis_controls_v8', control: 'CIS 16', title: 'Application Software Security' },
  ],
  vulnerable_components: [
    { framework: 'owasp_top10_2021', control: 'A06:2021', title: 'Vulnerable and Outdated Components' },
    { framework: 'pci_dss_4_0', control: 'Req. 6.3', title: 'Security vulnerabilities are identified and addressed' },
    { framework: 'nist_800_53_r5', control: 'RA-5 / SI-2', title: 'Vulnerability Monitoring and Scanning; Flaw Remediation' },
    { framework: 'soc2', control: 'CC7.1', title: 'Identification of vulnerabilities' },
    { framework: 'iso_27001_2022', control: 'A.8.8', title: 'Management of technical vulnerabilities' },
    { framework: 'cis_controls_v8', control: 'CIS 7', title: 'Continuous Vulnerability Management' },
  ],
  public_exposure: [
    { framework: 'owasp_top10_2021', control: 'A01:2021 / A05:2021', title: 'Broken Access Control / Security Misconfiguration' },
    { framework: 'pci_dss_4_0', control: 'Req. 1', title: 'Install and maintain network security controls' },
    { framework: 'nist_800_53_r5', control: 'SC-7 / AC-4', title: 'Boundary Protection; Information Flow Enforcement' },
    { framework: 'soc2', control: 'CC6.6', title: 'Logical access — boundary protection against external threats' },
    { framework: 'iso_27001_2022', control: 'A.8.20', title: 'Networks security' },
    { framework: 'gdpr', control: 'Art. 32', title: 'Security of processing' },
    { framework: 'cis_controls_v8', control: 'CIS 13', title: 'Network Monitoring and Defense' },
  ],
  iam_misconfiguration: [
    { framework: 'owasp_top10_2021', control: 'A07:2021', title: 'Identification and Authentication Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 7 / Req. 8', title: 'Restrict access by need-to-know; identify and authenticate access (incl. MFA)' },
    { framework: 'nist_800_53_r5', control: 'AC-2 / AC-6 / IA-2', title: 'Account Management; Least Privilege; Identification and Authentication' },
    { framework: 'soc2', control: 'CC6.1 / CC6.2', title: 'Logical access controls; user registration and authorization' },
    { framework: 'iso_27001_2022', control: 'A.5.15 / A.8.5', title: 'Access control; Secure authentication' },
    { framework: 'cis_controls_v8', control: 'CIS 5 / CIS 6', title: 'Account Management; Access Control Management' },
  ],
  logging_monitoring: [
    { framework: 'pci_dss_4_0', control: 'Req. 10', title: 'Log and monitor all access to system components and cardholder data' },
    { framework: 'nist_800_53_r5', control: 'AU-2 / AU-6', title: 'Event Logging; Audit Record Review, Analysis, and Reporting' },
    { framework: 'soc2', control: 'CC7.2', title: 'Monitoring of system components for anomalies' },
    { framework: 'iso_27001_2022', control: 'A.8.16', title: 'Monitoring activities' },
    { framework: 'hipaa_security_rule', control: '§164.312(b)', title: 'Audit controls' },
    { framework: 'cis_controls_v8', control: 'CIS 8', title: 'Audit Log Management' },
  ],
  data_protection_resilience: [
    { framework: 'nist_800_53_r5', control: 'CP-9', title: 'System Backup' },
    { framework: 'soc2', control: 'A1.2', title: 'Availability — backup and recovery infrastructure' },
    { framework: 'iso_27001_2022', control: 'A.8.13', title: 'Information backup' },
    { framework: 'gdpr', control: 'Art. 32(1)(c)', title: 'Ability to restore availability and access to data in a timely manner' },
    { framework: 'cis_controls_v8', control: 'CIS 11', title: 'Data Recovery' },
  ],
  // Container / workload settings that let a process escape its isolation or hold more privilege than it needs
  // (privileged containers, host namespaces, host-path mounts, dangerous capabilities, running as root).
  privileged_workload: [
    { framework: 'owasp_top10_2021', control: 'A05:2021', title: 'Security Misconfiguration' },
    { framework: 'pci_dss_4_0', control: 'Req. 2.2 / Req. 7', title: 'Secure configuration of system components; restrict access by need-to-know' },
    { framework: 'nist_800_53_r5', control: 'AC-6 / CM-7 / SC-39', title: 'Least Privilege; Least Functionality; Process Isolation' },
    { framework: 'soc2', control: 'CC6.1 / CC6.3', title: 'Logical access controls; role-based access and least privilege' },
    { framework: 'iso_27001_2022', control: 'A.8.2 / A.8.9', title: 'Privileged access rights; Configuration management' },
    { framework: 'cis_controls_v8', control: 'CIS 4 / CIS 6', title: 'Secure Configuration; Access Control Management' },
  ],
  // Missing or permissive network segmentation between workloads / namespaces.
  network_segmentation: [
    { framework: 'owasp_top10_2021', control: 'A05:2021', title: 'Security Misconfiguration' },
    { framework: 'pci_dss_4_0', control: 'Req. 1', title: 'Install and maintain network security controls' },
    { framework: 'nist_800_53_r5', control: 'SC-7 / AC-4', title: 'Boundary Protection; Information Flow Enforcement' },
    { framework: 'soc2', control: 'CC6.6', title: 'Logical access — boundary protection against external threats' },
    { framework: 'iso_27001_2022', control: 'A.8.22', title: 'Segregation of networks' },
    { framework: 'cis_controls_v8', control: 'CIS 12 / CIS 13', title: 'Network Infrastructure Management; Network Monitoring and Defense' },
  ],
  // Identity: standing administrative access held by too many, unprotected or non-dedicated identities (directory admins,
  // cloud directory roles, delegation, replication rights, template / GPO control).
  privileged_access: [
    { framework: 'owasp_top10_2021', control: 'A01:2021', title: 'Broken Access Control' },
    { framework: 'pci_dss_4_0', control: 'Req. 7.2', title: 'Access to system components and data is appropriately defined and assigned (least privilege)' },
    { framework: 'nist_800_53_r5', control: 'AC-6 / AC-6(5)', title: 'Least Privilege; Privileged Accounts' },
    { framework: 'soc2', control: 'CC6.3', title: 'Role-based access and least privilege' },
    { framework: 'iso_27001_2022', control: 'A.8.2', title: 'Privileged access rights' },
    { framework: 'hipaa_security_rule', control: '§164.308(a)(4)', title: 'Information access management' },
    { framework: 'cis_controls_v8', control: 'CIS 5.4', title: 'Restrict Administrator Privileges to Dedicated Administrator Accounts' },
  ],
  // Identity: strength of the authentication itself (MFA, password length / lockout / complexity, legacy protocols).
  authentication_strength: [
    { framework: 'owasp_top10_2021', control: 'A07:2021', title: 'Identification and Authentication Failures' },
    { framework: 'pci_dss_4_0', control: 'Req. 8.3 / Req. 8.4', title: 'Strong authentication for users and administrators; multi-factor authentication' },
    { framework: 'nist_800_53_r5', control: 'IA-2 / IA-5', title: 'Identification and Authentication (including multi-factor); Authenticator Management' },
    { framework: 'soc2', control: 'CC6.1', title: 'Logical access controls' },
    { framework: 'iso_27001_2022', control: 'A.8.5', title: 'Secure authentication' },
    { framework: 'hipaa_security_rule', control: '§164.312(d)', title: 'Person or entity authentication' },
    { framework: 'cis_controls_v8', control: 'CIS 5.2 / CIS 6.3 / CIS 6.5', title: 'Use Unique Passwords; Require MFA for externally-exposed applications and for administrative access' },
  ],
};

// ── SCA / real-world CVE data: CWE number → category ────────────────────────
// Covers the CWE Top 25 plus the CWEs the SAST catalog below already tracks,
// so common OSV/NVD advisory CWEs resolve to a category. Anything not
// listed falls back to just `vulnerable_components` (still a real, accurate
// mapping — every SCA finding is a known-vulnerable-component finding by
// definition) rather than going unmapped.
const CWE_CATEGORY = {
  20: 'input_validation', 22: 'path_traversal', 59: 'broken_access_control',
  74: 'injection', 77: 'injection', 78: 'injection', 79: 'injection', 80: 'injection',
  89: 'injection', 90: 'injection', 91: 'injection', 94: 'injection', 95: 'injection',
  98: 'path_traversal', 113: 'injection', 117: 'injection', 119: 'memory_safety',
  120: 'memory_safety', 121: 'memory_safety', 122: 'memory_safety', 125: 'memory_safety',
  129: 'input_validation', 134: 'memory_safety', 190: 'memory_safety', 191: 'memory_safety',
  200: 'sensitive_data_exposure', 209: 'sensitive_data_exposure', 250: 'security_misconfiguration',
  269: 'broken_access_control', 276: 'security_misconfiguration', 284: 'broken_access_control',
  285: 'broken_access_control', 287: 'session_management', 295: 'cryptography',
  297: 'cryptography', 306: 'broken_access_control', 307: 'availability_dos',
  311: 'cryptography', 312: 'sensitive_data_exposure', 319: 'cryptography',
  321: 'cryptography', 322: 'cryptography', 326: 'cryptography', 327: 'cryptography',
  330: 'cryptography', 338: 'cryptography', 347: 'session_management', 352: 'session_management',
  362: 'memory_safety', 367: 'memory_safety', 400: 'availability_dos', 415: 'memory_safety',
  416: 'memory_safety', 425: 'broken_access_control', 426: 'security_misconfiguration',
  427: 'security_misconfiguration', 434: 'input_validation', 441: 'ssrf',
  457: 'memory_safety', 476: 'memory_safety', 489: 'security_misconfiguration',
  494: 'security_misconfiguration', 502: 'insecure_deserialization', 506: 'malicious_code_supply_chain',
  521: 'iam_misconfiguration', 532: 'sensitive_data_exposure', 601: 'input_validation',
  611: 'injection', 614: 'session_management', 639: 'broken_access_control',
  643: 'injection', 668: 'sensitive_data_exposure', 693: 'security_misconfiguration',
  697: 'business_logic', 732: 'security_misconfiguration', 759: 'cryptography',
  760: 'cryptography', 770: 'availability_dos', 776: 'injection', 798: 'secrets_management',
  824: 'memory_safety', 840: 'business_logic', 843: 'business_logic', 862: 'broken_access_control',
  863: 'broken_access_control', 909: 'security_misconfiguration', 916: 'cryptography',
  917: 'injection', 918: 'ssrf', 937: 'vulnerable_components', 942: 'security_misconfiguration',
  943: 'injection', 1004: 'session_management', 1104: 'vulnerable_components',
  1236: 'memory_safety', 1321: 'security_misconfiguration', 1333: 'availability_dos',
};

// ── Consistency guard: CWE_CATEGORY vs. SAST_CLASS_COMPLIANCE ──────────────
// These two tables answer two different questions and are allowed to
// disagree on purpose: CWE_CATEGORY says "what's the generic category for
// this bare CWE number, with no other context" (used for SCA/CVE findings
// that only ever carry a CWE number); SAST_CLASS_COMPLIANCE says "what's
// the best category for this specific, already-written-up vuln class"
// (used for SAST findings, which carry a class name from vulnCatalog.js,
// not just a CWE). A SAST class is free to pick a more specific category
// than its CWE's generic default — e.g. "publicly exposed cloud resource"
// (CWE-284) is filed under `public_exposure`, a more specific read than
// CWE-284's own generic `broken_access_control` default — and that's a
// deliberate editorial call, not drift.
//
// What IS drift: a class's category disagreeing with its CWE's generic
// default for no such reason — i.e. nobody actually intended a different
// read, one table just fell out of sync with the other after an edit.
// findCategoryDivergences() below surfaces every disagreement (intentional
// or not) so a test can snapshot the intentional ones; any new, unreviewed
// entry in its output on top of that snapshot is drift to look at, not a
// silent surprise days later in a customer's audit report.
function findCategoryDivergences() {
  const divergences = [];
  for (const [name, info] of Object.entries(SAST_CLASS_COMPLIANCE)) {
    for (const cwe of info.cwes) {
      const defaultCategory = CWE_CATEGORY[cwe];
      if (defaultCategory && defaultCategory !== info.category) {
        divergences.push({ sastClass: name, cwe, sastCategory: info.category, cweDefaultCategory: defaultCategory });
      }
    }
  }
  return divergences;
}

// ── SAST catalog: canonical vuln_class name (lowercased) → { cwes, category } ──
// Mirrors the `name`/`cwe` pairs in sast/src/analyzer/vulnCatalog.js. Kept as
// data here (rather than re-deriving categories from CWE_CATEGORY above) so
// each SAST class gets the category that best matches how it's actually
// written up, not a generic CWE-number guess.
const SAST_CLASS_COMPLIANCE = {
  'hardcoded secret or credential':                      { cwes: [798],      category: 'secrets_management' },
  'sql injection':                                        { cwes: [89],       category: 'injection' },
  'command injection':                                    { cwes: [78],       category: 'injection' },
  'path traversal':                                       { cwes: [22],       category: 'path_traversal' },
  'unsafe deserialization':                               { cwes: [502],      category: 'insecure_deserialization' },
  'xss / template injection':                             { cwes: [79, 94],   category: 'injection' },
  'open redirect':                                        { cwes: [601],      category: 'input_validation' },
  'xxe injection':                                        { cwes: [611],      category: 'injection' },
  'ssrf':                                                  { cwes: [918],      category: 'ssrf' },
  'missing authentication check':                         { cwes: [306],      category: 'broken_access_control' },
  'broken access control / privilege escalation':         { cwes: [269],      category: 'broken_access_control' },
  'prototype pollution':                                  { cwes: [1321],     category: 'security_misconfiguration' },
  'code injection / dangerous eval':                      { cwes: [95],       category: 'injection' },
  'unsafe file upload':                                   { cwes: [434],      category: 'input_validation' },
  'sensitive data exposure / information disclosure':     { cwes: [200],      category: 'sensitive_data_exposure' },
  'cryptographic weakness':                                { cwes: [327],      category: 'cryptography' },
  'integer overflow / underflow':                          { cwes: [190],      category: 'memory_safety' },
  'null / nil dereference':                                { cwes: [476],      category: 'memory_safety' },
  'use after free / memory safety':                        { cwes: [416],      category: 'memory_safety' },
  'buffer overflow / out-of-bounds access':                { cwes: [120],      category: 'memory_safety' },
  'format string vulnerability':                           { cwes: [134],      category: 'memory_safety' },
  'race condition / toctou':                               { cwes: [362],      category: 'memory_safety' },
  'insecure direct object reference (idor)':               { cwes: [639],      category: 'broken_access_control' },
  'http header injection / response splitting':            { cwes: [113],      category: 'injection' },
  'regex denial of service (redos)':                        { cwes: [1333],     category: 'availability_dos' },
  'cross-site request forgery (csrf)':                      { cwes: [352],      category: 'session_management' },
  'nosql injection':                                        { cwes: [943],      category: 'injection' },
  'ldap / xpath injection':                                 { cwes: [90, 643],  category: 'injection' },
  'insecure session cookie attributes':                     { cwes: [614, 1004],category: 'session_management' },
  'missing / misconfigured security headers':               { cwes: [693],      category: 'security_misconfiguration' },
  'insecure cors policy':                                   { cwes: [942],      category: 'security_misconfiguration' },
  'host header injection / cache poisoning':                { cwes: [20],       category: 'input_validation' },
  'log injection / forged log entries':                     { cwes: [117],      category: 'logging_monitoring' },
  'debug / verbose error mode enabled in production':       { cwes: [489],      category: 'security_misconfiguration' },
  'insecure file permissions (world‑writable or executable)': { cwes: [276],    category: 'security_misconfiguration' },
  'graphql injection / query abuse':                        { cwes: [943, 770], category: 'injection' },
  'jwt / token validation weakness':                        { cwes: [347],      category: 'session_management' },
  'missing rate limiting / brute force exposure':           { cwes: [307],      category: 'availability_dos' },
  'expression language (el) / spel / ognl injection':       { cwes: [917],      category: 'injection' },
  'double free':                                            { cwes: [415],      category: 'memory_safety' },
  'uninitialized variable / memory read':                   { cwes: [457],      category: 'memory_safety' },
  'local / remote file inclusion (lfi/rfi)':                { cwes: [98],       category: 'path_traversal' },
  'php type juggling / loose comparison':                   { cwes: [697, 843], category: 'business_logic' },
  'unsafe rust block without safety justification':         { cwes: [1236],     category: 'memory_safety' },
  'business logic flaw':                                    { cwes: [840],      category: 'business_logic' },
  'container running as root':                              { cwes: [250],      category: 'security_misconfiguration' },
  'privileged container / excessive docker capabilities':   { cwes: [250],      category: 'security_misconfiguration' },
  'hardcoded secret in docker image or compose file':       { cwes: [798],      category: 'secrets_management' },
  'unpinned or unsafe base image':                          { cwes: [1104],     category: 'vulnerable_components' },
  'insecure add / untrusted remote content':                { cwes: [494],      category: 'security_misconfiguration' },
  'sensitive docker volume or bind mount exposure':         { cwes: [732],      category: 'security_misconfiguration' },
  'publicly exposed cloud resource':                        { cwes: [284],      category: 'public_exposure' },
  'hardcoded secret in iac template or variable':           { cwes: [798],      category: 'secrets_management' },
  'disabled encryption at rest or in transit (iac)':        { cwes: [311],      category: 'cryptography' },
  'overly permissive iam policy or rbac':                   { cwes: [269],      category: 'iam_misconfiguration' },
  'insecure kubernetes pod security context':               { cwes: [250],      category: 'security_misconfiguration' },
  'missing kubernetes network segmentation':                { cwes: [284],      category: 'public_exposure' },
  'insecure kubernetes workload supply-chain hygiene':      { cwes: [1104],     category: 'vulnerable_components' },
  'insecure network exposure or unencrypted state (terraform)': { cwes: [200], category: 'public_exposure' },
};

// ── Malware/backdoor catalog: every class maps to the same category ────────
// (see sast/src/analyzer/malwareCatalog.js) — intentional malicious code is
// a supply-chain integrity concern regardless of its specific mechanism.
const MALWARE_CLASS_CWE = {
  'reverse shell / remote command execution backdoor': [506],
  'hardcoded command-and-control (c2) endpoint':        [506],
  'obfuscated or dynamically decoded payload execution':[506],
  'unauthorized data exfiltration':                     [200],
  'hidden backdoor authentication bypass':              [798],
  'malicious persistence mechanism':                    [506],
  'supply-chain implant in build/install scripts':      [506],
  'cryptomining payload':                               [506],
  'anti-analysis / sandbox and debugger evasion':       [506],
  'logic bomb / time bomb':                             [506],
  'disabling or tampering with security controls':      [506],
  'credential or keystroke harvesting':                 [506],
  'dns tunneling / covert channel':                     [506],
  'self-modifying or self-propagating code':            [506],
  'unauthorized remote dynamic code loading':           [494],
};

// ── Cloud checks: check id → one or more categories ─────────────────────────
const CHECK_CATEGORY = {
  // AWS
  'cloudtrail-log-validation-disabled': ['logging_monitoring'],
  'cloudtrail-logging-stopped':         ['logging_monitoring'],
  'cloudtrail-no-multiregion-trail':    ['logging_monitoring'],
  'cloudtrail-not-kms-encrypted':       ['logging_monitoring', 'cryptography'],
  'ebs-default-encryption-disabled':    ['cryptography'],
  'ebs-volume-not-encrypted':           ['cryptography'],
  'ebs-volume-unattached':              ['security_misconfiguration'],
  'ec2-instance-public-ip':             ['public_exposure'],
  'guardduty-detector-disabled':        ['logging_monitoring'],
  'guardduty-not-enabled':              ['logging_monitoring'],
  'iam-access-key-not-rotated':         ['iam_misconfiguration'],
  'iam-console-user-no-mfa':            ['iam_misconfiguration'],
  'iam-no-password-policy':             ['iam_misconfiguration'],
  'iam-policy-full-admin':              ['iam_misconfiguration'],
  'iam-role-public-trust-policy':       ['public_exposure', 'iam_misconfiguration'],
  'rds-publicly-accessible':            ['public_exposure'],
  'rds-snapshot-not-encrypted':         ['cryptography'],
  'rds-snapshot-public':                ['public_exposure'],
  'rds-storage-not-encrypted':          ['cryptography'],
  's3-acl-authenticated-users':         ['public_exposure'],
  's3-acl-public':                      ['public_exposure'],
  's3-encryption-disabled':             ['cryptography'],
  's3-logging-disabled':                ['logging_monitoring'],
  's3-object-acl-public-sample':        ['public_exposure'],
  's3-policy-public':                   ['public_exposure'],
  's3-public-access-block':             ['public_exposure'],
  's3-versioning-disabled':             ['data_protection_resilience'],
  'sg-open-all-ports':                  ['public_exposure'],
  'sg-open-ingress':                    ['public_exposure'],
  'sg-open-sensitive-port':             ['public_exposure'],
  'sns-topic-policy-public':            ['public_exposure'],
  'sqs-queue-policy-public':            ['public_exposure'],
  'vpc-flow-logs-disabled':             ['logging_monitoring'],

  // Azure
  'azure-acr-admin-user-enabled':            ['iam_misconfiguration'],
  'azure-acr-public-network-access':         ['public_exposure'],
  'azure-aks-local-accounts-enabled':        ['iam_misconfiguration'],
  'azure-aks-public-api-no-authorized-ranges': ['public_exposure'],
  'azure-aks-rbac-disabled':                 ['iam_misconfiguration'],
  'azure-appservice-https-only-disabled':    ['cryptography'],
  'azure-keyvault-public-network-access':    ['public_exposure'],
  'azure-keyvault-purge-protection-disabled':['data_protection_resilience'],
  'azure-nsg-open-all-ports':                ['public_exposure'],
  'azure-nsg-open-ingress':                  ['public_exposure'],
  'azure-nsg-open-sensitive-port':           ['public_exposure'],
  'azure-nsg-unassociated-with-open-rule':   ['public_exposure'],
  'azure-sql-firewall-allow-all':            ['public_exposure'],
  'azure-sql-firewall-broad-range':          ['public_exposure'],
  'azure-storage-container-public-access':   ['public_exposure'],
  'azure-storage-http-allowed':              ['cryptography'],
  'azure-storage-outdated-tls':              ['cryptography'],
  'azure-storage-public-blob-access':        ['public_exposure'],

  // GCP
  'bigquery-dataset-public':                          ['public_exposure'],
  'cloudfunctions-public-iam':                        ['public_exposure'],
  'cloudrun-service-public-iam':                       ['public_exposure'],
  'cloudsql-authorized-network-open':                 ['public_exposure'],
  'cloudsql-public-ip-enabled':                       ['public_exposure'],
  'cloudsql-ssl-not-required':                        ['cryptography'],
  'gcp-fw-open-all':                                  ['public_exposure'],
  'gcp-fw-open-all-ports-protocol':                   ['public_exposure'],
  'gcp-fw-open-ingress':                              ['public_exposure'],
  'gcp-fw-open-sensitive-port':                       ['public_exposure'],
  'gcp-instance-default-sa-full-access':              ['iam_misconfiguration'],
  'gcp-project-iam-public':                           ['public_exposure', 'iam_misconfiguration'],
  'gcs-bucket-fine-grained-acl':                      ['security_misconfiguration'],
  'gcs-bucket-public-access-prevention-not-enforced': ['public_exposure'],
  'gcs-bucket-public-iam':                            ['public_exposure'],
  'gke-basic-auth-configured':                        ['iam_misconfiguration'],
  'gke-legacy-abac-enabled':                          ['iam_misconfiguration'],
  'gke-public-control-plane-no-authorized-networks':  ['public_exposure'],
  // AWS (extended checks)
  'ami-public':                         ['public_exposure'],
  'cloudtrail-no-cloudwatch-logs':      ['logging_monitoring'],
  'config-not-enabled':                 ['logging_monitoring'],
  'config-recorder-stopped':            ['logging_monitoring'],
  'ebs-snapshot-public':                ['public_exposure'],
  'ec2-instance-imdsv1-allowed':        ['security_misconfiguration'],
  'efs-not-encrypted':                  ['cryptography'],
  'elbv2-access-logs-disabled':         ['logging_monitoring'],
  'elbv2-http-listener-no-redirect':    ['cryptography'],
  'elbv2-weak-tls-policy':              ['cryptography'],
  'iam-access-key-unused':              ['iam_misconfiguration'],
  'iam-password-policy-weak':           ['iam_misconfiguration'],
  'iam-root-access-key-present':        ['iam_misconfiguration'],
  'iam-root-mfa-disabled':              ['iam_misconfiguration'],
  'iam-user-direct-policies':           ['iam_misconfiguration'],
  'iam-user-multiple-active-keys':      ['iam_misconfiguration'],
  'kms-key-policy-public':              ['public_exposure'],
  'kms-key-rotation-disabled':          ['cryptography'],
  'lambda-env-secrets':                 ['cryptography', 'iam_misconfiguration'],
  'lambda-function-policy-public':      ['public_exposure'],
  'lambda-function-url-no-auth':        ['public_exposure'],
  'lambda-runtime-deprecated':          ['security_misconfiguration'],
  'rds-auto-minor-upgrade-disabled':    ['security_misconfiguration'],
  'rds-backup-retention-disabled':      ['data_protection_resilience'],
  'rds-deletion-protection-disabled':   ['data_protection_resilience'],
  'redshift-cluster-not-encrypted':     ['cryptography'],
  'redshift-cluster-public':            ['public_exposure'],
  's3-account-public-access-block':     ['public_exposure'],
  'sg-default-in-use':                  ['security_misconfiguration'],
  'sns-topic-not-encrypted':            ['cryptography'],
  'sqs-queue-not-encrypted':            ['cryptography'],

  // Azure (extended checks)
  'azure-acr-anonymous-pull':                ['public_exposure'],
  'azure-activity-log-no-diagnostic-setting':['logging_monitoring'],
  'azure-aks-aad-not-integrated':            ['iam_misconfiguration'],
  'azure-aks-monitoring-disabled':           ['logging_monitoring'],
  'azure-aks-network-policy-missing':        ['security_misconfiguration'],
  'azure-appservice-ftp-allowed':            ['cryptography'],
  'azure-appservice-outdated-tls':           ['cryptography'],
  'azure-appservice-remote-debugging-enabled':['security_misconfiguration'],
  'azure-cosmosdb-local-auth-enabled':       ['iam_misconfiguration'],
  'azure-cosmosdb-public-network-open':      ['public_exposure'],
  'azure-custom-role-wildcard':              ['iam_misconfiguration'],
  'azure-defender-appservices-not-enabled':  ['logging_monitoring'],
  'azure-defender-arm-not-enabled':          ['logging_monitoring'],
  'azure-defender-containers-not-enabled':   ['logging_monitoring'],
  'azure-defender-keyvaults-not-enabled':    ['logging_monitoring'],
  'azure-defender-servers-not-enabled':      ['logging_monitoring'],
  'azure-defender-sqlservers-not-enabled':   ['logging_monitoring'],
  'azure-defender-sqlservervms-not-enabled': ['logging_monitoring'],
  'azure-defender-storage-not-enabled':      ['logging_monitoring'],
  'azure-disk-unattached':                   ['security_misconfiguration'],
  'azure-keyvault-no-diagnostic-logging':    ['logging_monitoring'],
  'azure-keyvault-rbac-disabled':            ['iam_misconfiguration'],
  'azure-mysql-firewall-allow-all':          ['public_exposure'],
  'azure-mysql-ssl-not-required':            ['cryptography'],
  'azure-postgres-firewall-allow-all':       ['public_exposure'],
  'azure-postgres-ssl-not-required':         ['cryptography'],
  'azure-redis-non-ssl-port-enabled':        ['cryptography'],
  'azure-redis-outdated-tls':                ['cryptography'],
  'azure-security-contact-missing':          ['logging_monitoring'],
  'azure-sql-auditing-disabled':             ['logging_monitoring'],
  'azure-sql-outdated-tls':                  ['cryptography'],
  'azure-sql-threat-protection-disabled':    ['logging_monitoring'],
  'azure-storage-network-default-allow':     ['public_exposure'],
  'azure-storage-soft-delete-disabled':      ['data_protection_resilience'],
  'azure-subscription-too-many-owners':      ['iam_misconfiguration'],

  // GCP (extended checks)
  'cloudfunctions-default-service-account':           ['iam_misconfiguration'],
  'cloudrun-default-service-account':                 ['iam_misconfiguration'],
  'cloudsql-backups-disabled':                        ['data_protection_resilience'],
  'cloudsql-deletion-protection-disabled':            ['data_protection_resilience'],
  'cloudsql-mysql-local-infile-on':                   ['security_misconfiguration'],
  'cloudsql-postgres-connection-logging-off':         ['logging_monitoring'],
  'gcp-audit-logging-incomplete':                     ['logging_monitoring'],
  'gcp-default-network-exists':                       ['security_misconfiguration'],
  'gcp-dns-zone-dnssec-disabled':                     ['security_misconfiguration'],
  'gcp-instance-ip-forwarding-enabled':               ['security_misconfiguration'],
  'gcp-instance-project-ssh-keys-allowed':            ['iam_misconfiguration'],
  'gcp-instance-serial-port-enabled':                 ['security_misconfiguration'],
  'gcp-legacy-network-exists':                        ['security_misconfiguration'],
  'gcp-no-log-export-sink':                           ['logging_monitoring'],
  'gcp-project-oslogin-disabled':                     ['iam_misconfiguration'],
  'gcp-project-sa-impersonation-role':                ['iam_misconfiguration'],
  'gcp-project-serial-port-enabled':                  ['security_misconfiguration'],
  'gcp-sa-key-not-rotated':                           ['iam_misconfiguration'],
  'gcp-sa-user-managed-key':                          ['iam_misconfiguration'],
  'gcp-service-account-admin-role':                   ['iam_misconfiguration'],
  'gcp-subnet-flow-logs-disabled':                    ['logging_monitoring'],
  'gcs-bucket-versioning-disabled':                   ['data_protection_resilience'],
  'gke-logging-disabled':                             ['logging_monitoring'],
  'gke-network-policy-disabled':                      ['security_misconfiguration'],
  'gke-node-auto-management-disabled':                ['security_misconfiguration'],
  'gke-node-default-service-account':                 ['iam_misconfiguration'],
  'gke-private-nodes-disabled':                       ['public_exposure'],
  'gke-shielded-nodes-disabled':                      ['security_misconfiguration'],
  'gke-workload-identity-disabled':                   ['iam_misconfiguration'],
  'pubsub-subscription-public-iam':                   ['public_exposure'],
  'pubsub-topic-public-iam':                          ['public_exposure'],
};

// ── Cloud checks: check id → CIS Benchmark control ──────────────────────────
// CIS *Controls* (v8, above) are the vendor-agnostic 18-control list; CIS
// *Benchmarks* are the per-platform technical hardening guides (AWS/Azure/
// GCP) that a cloud audit actually cites for a specific finding — e.g. "CIS
// AWS Foundations Benchmark 3.1", not just "CIS 8". Unlike CATEGORY_CONTROLS
// (one mapping per internal risk category, shared across every check in
// that category), a Benchmark control is specific to one exact check, so
// this table is keyed by check id, not category.
//
// Each control number below was verified against the named benchmark
// version (not just recalled/guessed) — see FRAMEWORKS above for the
// pinned version. This is intentionally NOT a mapping for every check in
// CHECK_CATEGORY: a check with no entry here still gets its normal
// category-based frameworks (including CIS Controls v8) from
// getComplianceForCloudCheck, it just doesn't get an extra Benchmark
// control until one is verified and added. Treat a missing entry as "not
// yet mapped", not "this check has no Benchmark equivalent" — most of
// these do; this table just doesn't claim numbers nobody has checked.
const CIS_BENCHMARK_CONTROLS = {
  // AWS — CIS Amazon Web Services Foundations Benchmark v1.5.0
  'iam-no-password-policy':          { framework: 'cis_aws_foundations', control: '1.8',   title: 'Ensure IAM password policy requires minimum length of 14 or greater' },
  'iam-console-user-no-mfa':         { framework: 'cis_aws_foundations', control: '1.10',  title: 'Ensure MFA is enabled for all IAM users that have a console password' },
  'iam-access-key-not-rotated':      { framework: 'cis_aws_foundations', control: '1.14',  title: 'Ensure access keys are rotated every 90 days or less' },
  'iam-policy-full-admin':           { framework: 'cis_aws_foundations', control: '1.16',  title: 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached' },
  's3-encryption-disabled':          { framework: 'cis_aws_foundations', control: '2.1.1', title: 'Ensure all S3 buckets employ encryption-at-rest' },
  's3-acl-public':                   { framework: 'cis_aws_foundations', control: '2.1.5', title: "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'" },
  's3-acl-authenticated-users':      { framework: 'cis_aws_foundations', control: '2.1.5', title: "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'" },
  's3-policy-public':                { framework: 'cis_aws_foundations', control: '2.1.5', title: "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'" },
  's3-public-access-block':          { framework: 'cis_aws_foundations', control: '2.1.5', title: "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'" },
  's3-object-acl-public-sample':     { framework: 'cis_aws_foundations', control: '2.1.5', title: "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'" },
  'ebs-default-encryption-disabled': { framework: 'cis_aws_foundations', control: '2.2.1', title: 'Ensure EBS Volume Encryption is Enabled in all Regions' },
  'ebs-volume-not-encrypted':        { framework: 'cis_aws_foundations', control: '2.2.1', title: 'Ensure EBS Volume Encryption is Enabled in all Regions' },
  'rds-publicly-accessible':         { framework: 'cis_aws_foundations', control: '2.3.3', title: 'Ensure that public access is not given to RDS Instance' },
  'cloudtrail-no-multiregion-trail': { framework: 'cis_aws_foundations', control: '3.1',   title: 'Ensure CloudTrail is enabled in all regions' },
  'cloudtrail-logging-stopped':      { framework: 'cis_aws_foundations', control: '3.1',   title: 'Ensure CloudTrail is enabled in all regions' },
  'cloudtrail-log-validation-disabled': { framework: 'cis_aws_foundations', control: '3.2', title: 'Ensure CloudTrail log file validation is enabled' },
  'cloudtrail-not-kms-encrypted':    { framework: 'cis_aws_foundations', control: '3.7',   title: 'Ensure CloudTrail logs are encrypted at rest using KMS CMKs' },
  'vpc-flow-logs-disabled':          { framework: 'cis_aws_foundations', control: '3.9',   title: 'Ensure VPC flow logging is enabled in all VPCs' },
  'sg-open-sensitive-port':          { framework: 'cis_aws_foundations', control: '5.2',   title: 'Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports' },

  // Azure — CIS Microsoft Azure Foundations Benchmark v2.0.0
  'azure-storage-outdated-tls':          { framework: 'cis_azure_foundations', control: '3.15', title: "Ensure the 'Minimum TLS version' for storage accounts is set to 'Version 1.2'" },
  'azure-storage-container-public-access': { framework: 'cis_azure_foundations', control: '3.7', title: "Ensure that 'Public access level' is disabled for storage accounts with blob containers" },
  'azure-storage-public-blob-access':    { framework: 'cis_azure_foundations', control: '3.7',  title: "Ensure that 'Public access level' is disabled for storage accounts with blob containers" },
  'azure-keyvault-purge-protection-disabled': { framework: 'cis_azure_foundations', control: '8.5', title: 'Ensure the Key Vault is Recoverable' },
  'azure-keyvault-public-network-access': { framework: 'cis_azure_foundations', control: '8.7', title: 'Ensure that Private Endpoints are used for Azure Key Vault' },

  // GCP — CIS Google Cloud Platform Foundation Benchmark v1.3.0
  'cloudsql-ssl-not-required':          { framework: 'cis_gcp_foundations', control: '6.4', title: 'Ensure that the Cloud SQL database instance requires all incoming connections to use SSL' },
  'cloudsql-authorized-network-open':   { framework: 'cis_gcp_foundations', control: '6.5', title: 'Ensure that Cloud SQL database instances do not implicitly whitelist all public IP addresses' },
  'cloudsql-public-ip-enabled':         { framework: 'cis_gcp_foundations', control: '6.6', title: 'Ensure that Cloud SQL database instances do not have public IPs' },
  'gcp-fw-open-sensitive-port':         { framework: 'cis_gcp_foundations', control: '3.6 / 3.7', title: 'Ensure that SSH / RDP access is restricted from the Internet (most directly applicable to the port-22/3389 case; other sensitive ports in this finding are covered only by analogy)' },

  // ── Added with the extended cloud checks. Control numbers were checked against the
  // published control lists of the pinned benchmark versions; checks whose number could
  // not be confirmed are deliberately left without a Benchmark control.

  // AWS — CIS Amazon Web Services Foundations Benchmark v1.5.0
  'iam-root-access-key-present':     { framework: 'cis_aws_foundations', control: '1.4',   title: "Ensure no 'root' user account access key exists" },
  'iam-root-mfa-disabled':           { framework: 'cis_aws_foundations', control: '1.5',   title: "Ensure MFA is enabled for the 'root' user account" },
  'iam-access-key-unused':           { framework: 'cis_aws_foundations', control: '1.12',  title: 'Ensure credentials unused for 45 days or greater are disabled' },
  'iam-user-multiple-active-keys':   { framework: 'cis_aws_foundations', control: '1.13',  title: 'Ensure there is only one active access key available for any single IAM user' },
  'iam-user-direct-policies':        { framework: 'cis_aws_foundations', control: '1.15',  title: 'Ensure IAM Users Receive Permissions Only Through Groups' },
  'rds-storage-not-encrypted':       { framework: 'cis_aws_foundations', control: '2.3.1', title: 'Ensure that encryption is enabled for RDS Instances' },
  'rds-auto-minor-upgrade-disabled': { framework: 'cis_aws_foundations', control: '2.3.2', title: 'Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances' },
  'cloudtrail-no-cloudwatch-logs':   { framework: 'cis_aws_foundations', control: '3.4',   title: 'Ensure CloudTrail trails are integrated with CloudWatch Logs' },

  // Azure — CIS Microsoft Azure Foundations Benchmark v2.0.0
  'azure-custom-role-wildcard':           { framework: 'cis_azure_foundations', control: '1.23',   title: 'Ensure That No Custom Subscription Administrator Roles Exist' },
  'azure-defender-servers-not-enabled':   { framework: 'cis_azure_foundations', control: '2.1.1',  title: "Ensure That Microsoft Defender for Servers Is Set to 'On'" },
  'azure-defender-appservices-not-enabled': { framework: 'cis_azure_foundations', control: '2.1.2', title: "Ensure That Microsoft Defender for App Services Is Set To 'On'" },
  'azure-defender-sqlservers-not-enabled': { framework: 'cis_azure_foundations', control: '2.1.4',  title: "Ensure That Microsoft Defender for Azure SQL Databases Is Set To 'On'" },
  'azure-defender-sqlservervms-not-enabled': { framework: 'cis_azure_foundations', control: '2.1.5', title: "Ensure That Microsoft Defender for SQL Servers on Machines Is Set To 'On'" },
  'azure-defender-storage-not-enabled':   { framework: 'cis_azure_foundations', control: '2.1.7',  title: "Ensure That Microsoft Defender for Storage Is Set To 'On'" },
  'azure-defender-containers-not-enabled': { framework: 'cis_azure_foundations', control: '2.1.8',  title: "Ensure That Microsoft Defender for Containers Is Set To 'On'" },
  'azure-defender-keyvaults-not-enabled': { framework: 'cis_azure_foundations', control: '2.1.10', title: "Ensure That Microsoft Defender for Key Vault Is Set To 'On'" },
  'azure-defender-arm-not-enabled':       { framework: 'cis_azure_foundations', control: '2.1.12', title: "Ensure That Microsoft Defender for Resource Manager Is Set To 'On'" },
  'azure-security-contact-missing':       { framework: 'cis_azure_foundations', control: '2.1.19', title: "Ensure 'Additional email addresses' is Configured with a Security Contact Email" },
  'azure-storage-network-default-allow':  { framework: 'cis_azure_foundations', control: '3.8',    title: 'Ensure Default Network Access Rule for Storage Accounts is Set to Deny' },
  'azure-storage-soft-delete-disabled':   { framework: 'cis_azure_foundations', control: '3.11',   title: 'Ensure Soft Delete is Enabled for Azure Containers and Blob Storage' },
  'azure-sql-auditing-disabled':          { framework: 'cis_azure_foundations', control: '4.1.1',  title: "Ensure that 'Auditing' is set to 'On'" },
  'azure-sql-threat-protection-disabled': { framework: 'cis_azure_foundations', control: '4.2.1',  title: "Ensure that Microsoft Defender for SQL is set to 'On' for critical SQL Servers" },

  // GCP — CIS Google Cloud Platform Foundation Benchmark v1.3.0
  'gcp-sa-user-managed-key':              { framework: 'cis_gcp_foundations', control: '1.4', title: 'Ensure That There Are Only GCP-Managed Service Account Keys for Each Service Account' },
  'gcp-service-account-admin-role':       { framework: 'cis_gcp_foundations', control: '1.5', title: 'Ensure That Service Account Has No Admin Privileges' },
  'gcp-project-sa-impersonation-role':    { framework: 'cis_gcp_foundations', control: '1.6', title: 'Ensure That IAM Users Are Not Assigned the Service Account User or Service Account Token Creator Roles at Project Level' },
  'gcp-sa-key-not-rotated':               { framework: 'cis_gcp_foundations', control: '1.7', title: 'Ensure User-Managed/External Keys for Service Accounts Are Rotated Every 90 Days or Fewer' },
  'gcp-audit-logging-incomplete':         { framework: 'cis_gcp_foundations', control: '2.1', title: 'Ensure That Cloud Audit Logging Is Configured Properly Across All Services and All Users From a Project' },
  'gcp-no-log-export-sink':               { framework: 'cis_gcp_foundations', control: '2.2', title: 'Ensure That Sinks Are Configured for All Log Entries' },
  'gcp-legacy-network-exists':            { framework: 'cis_gcp_foundations', control: '3.2', title: 'Ensure Legacy Networks Do Not Exist for Older Projects' },
  'gcp-dns-zone-dnssec-disabled':         { framework: 'cis_gcp_foundations', control: '3.3', title: 'Ensure That DNSSEC Is Enabled for Cloud DNS' },
  'gcp-subnet-flow-logs-disabled':        { framework: 'cis_gcp_foundations', control: '3.8', title: 'Ensure that VPC Flow Logs is Enabled for Every Subnet in a VPC Network' },
  'gcp-instance-project-ssh-keys-allowed':{ framework: 'cis_gcp_foundations', control: '4.3', title: "Ensure 'Block Project-Wide SSH Keys' Is Enabled for VM Instances" },
  'gcp-project-oslogin-disabled':         { framework: 'cis_gcp_foundations', control: '4.4', title: 'Ensure Oslogin Is Enabled for a Project' },
  'gcp-instance-serial-port-enabled':     { framework: 'cis_gcp_foundations', control: '4.5', title: "Ensure 'Enable Connecting to Serial Ports' Is Not Enabled for VM Instance" },
  'gcp-instance-ip-forwarding-enabled':   { framework: 'cis_gcp_foundations', control: '4.6', title: 'Ensure That IP Forwarding Is Not Enabled on Instances' },
};

// ── EASM web misconfigurations (easm/lib/misconfig_scan.js): rule id → category ──
// A different rule-id namespace from the cloud scanner's CHECK_CATEGORY
// above (these are ubel-url/ubel-domain's own-process TLS, header, cookie,
// CORS and exposed-file/WordPress probes, not cloud-resource checks), so
// kept as its own table rather than merged into CHECK_CATEGORY. Each rule
// gets the single existing CATEGORY_CONTROLS category that best matches how
// it's already categorized elsewhere in this file — e.g. the cookie/CORS/
// header rules land on the same categories as the equivalent SAST classes
// above ('insecure session cookie attributes', 'insecure cors policy',
// 'missing / misconfigured security headers'), and exposed .env/.git/
// phpinfo/user-enum findings land on sensitive_data_exposure, the same
// category CWE-200 (Information Exposure) gets everywhere else in this
// file — rather than inventing EASM-specific categories.
const WEB_MISCONFIG_CATEGORY = {
  // Exposed files / WordPress — same category as CWE-200 elsewhere in this file
  'exposed-env-file': ['sensitive_data_exposure'],
  'exposed-git-directory': ['sensitive_data_exposure'],
  'exposed-phpinfo': ['sensitive_data_exposure'],
  // A publicly served compose file is the same kind of leak as .env / .git:
  // internal architecture plus, often, literal credentials.
  'docker-compose-config': ['sensitive_data_exposure'],
  'wp-user-enumeration': ['sensitive_data_exposure'],
  'wp-xmlrpc-exposed': ['security_misconfiguration'],

  // Exposed management / documentation endpoints. An unauthenticated
  // Actuator /env is both a disclosure (config, paths and, when unmasked,
  // credentials — the same family as phpinfo) and a textbook A05 / CM-7
  // case (a management interface that should not be reachable), so it gets
  // both categories. A public Swagger/OpenAPI spec or UI is informational
  // exposure of an interface that should not be public: A05 / CM-7 only.
  'springboot-env': ['sensitive_data_exposure', 'security_misconfiguration'],
  'swagger-api': ['security_misconfiguration'],

  // TLS — transport encryption, same category cloud's TLS/SSL checks use
  // (azure-storage-outdated-tls, cloudsql-ssl-not-required, ...)
  'tls-no-https': ['cryptography'],
  'tls-weak-protocol-negotiated': ['cryptography'],
  'tls-legacy-protocol-supported': ['cryptography'],
  'tls-weak-cipher': ['cryptography'],
  'tls-broken': ['cryptography'],
  'tls-cert-expired': ['cryptography'],
  'tls-cert-expiring-soon': ['cryptography'],
  'tls-cert-not-yet-valid': ['cryptography'],
  'tls-cert-untrusted': ['cryptography'],
  'tls-hostname-mismatch': ['cryptography'],
  'tls-weak-cipher-suite-accepted': ['cryptography'],
  'tls-weak-dh-params': ['cryptography'],
  'tls-1.3-not-supported': ['cryptography'],
  'tls-ocsp-stapling-missing': ['cryptography'],

  // Security headers — HSTS is a transport-encryption control; the rest are
  // general security-misconfiguration, same as SAST's
  // 'missing / misconfigured security headers' (CWE-693)
  'missing-hsts': ['cryptography'],
  'hsts-disabled': ['cryptography'],
  'hsts-short-max-age': ['cryptography'],
  'missing-clickjacking-protection': ['security_misconfiguration'],
  'weak-clickjacking-protection': ['security_misconfiguration'],
  'missing-csp': ['security_misconfiguration'],
  'missing-x-content-type-options': ['security_misconfiguration'],
  'invalid-x-content-type-options': ['security_misconfiguration'],
  'missing-referrer-policy': ['security_misconfiguration'],
  'weak-referrer-policy': ['security_misconfiguration'],
  'missing-permissions-policy': ['security_misconfiguration'],

  // Cookies — same category as SAST's 'insecure session cookie attributes' (CWE-614/1004)
  'cookie-missing-secure': ['session_management'],
  'cookie-missing-httponly': ['session_management'],
  'cookie-samesite-none-insecure': ['session_management'],
  'cookie-missing-samesite': ['session_management'],
  'cookie-prefix-violation': ['session_management'],

  // HTTP methods / CORS — same category as SAST's 'insecure cors policy' (CWE-942)
  'risky-http-methods-allowed': ['security_misconfiguration'],
  'trace-method-enabled': ['security_misconfiguration'],
  'cors-reflected-origin-with-credentials': ['security_misconfiguration'],
  'cors-reflected-origin': ['security_misconfiguration'],
  'cors-wildcard-with-credentials': ['security_misconfiguration'],
  'cors-null-origin-allowed': ['security_misconfiguration'],

  // Email authentication (SPF / DMARC / DKIM) — spoofable mail is a
  // configuration gap; same category these rules already resolved to via the
  // default, now stated explicitly.
  'email-spf-missing': ['security_misconfiguration'],
  'email-spf-multiple-records': ['security_misconfiguration'],
  'email-spf-permissive-all': ['security_misconfiguration'],
  'email-dmarc-missing': ['security_misconfiguration'],
  'email-dmarc-multiple-records': ['security_misconfiguration'],
  'email-dmarc-policy-none': ['security_misconfiguration'],
  'email-dmarc-reduced-enforcement-pct': ['security_misconfiguration'],
  'email-dmarc-no-reports': ['security_misconfiguration'],
  'email-dkim-not-found-common-selectors': ['security_misconfiguration'],
};

// Fallback for a misconfig_scan.js rule id added later without a matching
// entry above: keyed by the finding's `category` label, which
// misconfig_scan.js always sets, so a new rule still lands on a sensible
// category instead of going unmapped. Mirrors compliance_easm.js's old
// CATEGORY_PROFILES fallback.
const WEB_MISCONFIG_CATEGORY_FALLBACK = {
  'TLS/SSL': ['cryptography'],
  'Security Headers': ['security_misconfiguration'],
  'Cookies': ['session_management'],
  'CORS': ['security_misconfiguration'],
  'HTTP Methods': ['security_misconfiguration'],
  'Exposed File': ['sensitive_data_exposure'],
  'Exposed Endpoint': ['security_misconfiguration'],
  'Email Security': ['security_misconfiguration'],
  'WordPress': ['sensitive_data_exposure'],
};

// ── VM hardening checks (vm/checks/*.js): check id → categories ─────────────
// ubel-vm's own rule-id namespace. Every rule id must be listed here (vm.test.js enforces it); an id that is
// missing still falls back to security_misconfiguration rather than going unmapped.
const VM_CHECK_CATEGORY = {
  'vm-pkg-repo-integrity': ['malicious_code_supply_chain'],
  'vm-os-auto-updates': ['vulnerable_components'],
  'vm-os-reboot-required': ['vulnerable_components'],
  'vm-ssh-root-login': ['iam_misconfiguration'],
  'vm-ssh-empty-passwords': ['iam_misconfiguration'],
  'vm-ssh-protocol-1': ['cryptography'],
  'vm-ssh-password-auth': ['iam_misconfiguration'],
  'vm-ssh-x11-forwarding': ['security_misconfiguration'],
  'vm-ssh-max-auth-tries': ['iam_misconfiguration'],
  'vm-ssh-permit-user-environment': ['security_misconfiguration'],
  'vm-ssh-hostbased-auth': ['iam_misconfiguration'],
  'vm-ssh-ignore-rhosts': ['iam_misconfiguration'],
  'vm-ssh-gateway-ports': ['security_misconfiguration'],
  'vm-ssh-no-idle-timeout': ['session_management'],
  'vm-ssh-no-access-restriction': ['broken_access_control'],
  'vm-ssh-loglevel': ['logging_monitoring'],
  'vm-ssh-weak-crypto': ['cryptography'],
  'vm-ssh-config-permissions': ['broken_access_control'],
  'vm-ssh-host-key-permissions': ['secrets_management'],
  'vm-ssh-dsa-host-key': ['cryptography'],
  'vm-ssh-root-authorized-keys': ['iam_misconfiguration'],
  'vm-ssh-authorized-keys-permissions': ['broken_access_control'],
  'vm-account-empty-password': ['iam_misconfiguration'],
  'vm-account-uid0-nonroot': ['iam_misconfiguration'],
  'vm-account-passwd-hash': ['secrets_management'],
  'vm-account-weak-hash': ['cryptography'],
  'vm-account-system-shell': ['iam_misconfiguration'],
  'vm-account-duplicate-uid': ['iam_misconfiguration'],
  'vm-account-password-aging': ['iam_misconfiguration'],
  'vm-account-encrypt-method': ['cryptography'],
  'vm-account-umask': ['security_misconfiguration'],
  'vm-account-home-permissions': ['broken_access_control'],
  'vm-account-trust-files': ['iam_misconfiguration'],
  'vm-sudo-nopasswd': ['iam_misconfiguration', 'broken_access_control'],
  'vm-pam-nullok': ['iam_misconfiguration'],
  'vm-pam-password-quality': ['iam_misconfiguration'],
  'vm-pam-lockout': ['iam_misconfiguration'],
  'vm-fs-critical-permissions': ['broken_access_control'],
  'vm-fs-world-writable-files': ['broken_access_control'],
  'vm-fs-world-writable-dirs': ['broken_access_control'],
  'vm-fs-suid-risky': ['broken_access_control'],
  'vm-fs-suid-unexpected': ['broken_access_control'],
  'vm-fs-tmp-mount-options': ['security_misconfiguration'],
  'vm-fs-ld-so-preload': ['security_misconfiguration'],
  'vm-cron-writable': ['broken_access_control'],
  'vm-systemd-unit-writable': ['broken_access_control'],
  'vm-sysctl-kernel-randomize-va-space': ['memory_safety'],
  'vm-sysctl-kernel-kptr-restrict': ['memory_safety'],
  'vm-sysctl-kernel-dmesg-restrict': ['memory_safety'],
  'vm-sysctl-kernel-yama-ptrace-scope': ['memory_safety'],
  'vm-sysctl-kernel-sysrq': ['security_misconfiguration'],
  'vm-sysctl-kernel-unprivileged-bpf': ['memory_safety'],
  'vm-sysctl-kernel-kexec-load': ['memory_safety'],
  'vm-sysctl-kernel-perf-event-paranoid': ['memory_safety'],
  'vm-sysctl-fs-protected-links': ['security_misconfiguration'],
  'vm-sysctl-fs-protected-fifos-regular': ['security_misconfiguration'],
  'vm-sysctl-fs-suid-dumpable': ['security_misconfiguration'],
  'vm-sysctl-vm-mmap-min-addr': ['memory_safety'],
  'vm-sysctl-net-ipv4-source-route': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-accept-redirects': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-secure-redirects': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-send-redirects': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-log-martians': ['logging_monitoring'],
  'vm-sysctl-net-ipv4-rp-filter': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-icmp-broadcast': ['availability_dos'],
  'vm-sysctl-net-ipv4-icmp-bogus': ['security_misconfiguration'],
  'vm-sysctl-net-ipv4-tcp-syncookies': ['availability_dos'],
  'vm-sysctl-net-ipv6-redirects-source-route': ['security_misconfiguration'],
  'vm-sysctl-net-ip-forward': ['security_misconfiguration'],
  'vm-cpu-vulnerabilities': ['vulnerable_components', 'memory_safety'],
  'vm-kernel-unneeded-modules': ['security_misconfiguration'],
  'vm-mac-not-enforcing': ['broken_access_control', 'security_misconfiguration'],
  'vm-net-risky-listeners': ['public_exposure'],
  'vm-net-no-firewall': ['public_exposure'],
  'vm-net-promiscuous-interface': ['security_misconfiguration'],
  'vm-svc-legacy-enabled': ['security_misconfiguration'],
  'vm-pkg-legacy-installed': ['security_misconfiguration'],
  'vm-docker-exposure': ['public_exposure', 'broken_access_control'],
  'vm-log-auditd': ['logging_monitoring'],
  'vm-log-audit-rules': ['logging_monitoring'],
  'vm-log-syslog': ['logging_monitoring'],
  'vm-time-sync': ['logging_monitoring'],
  'vm-secrets-ssh-private-keys': ['secrets_management'],
  'vm-secrets-credential-files': ['secrets_management'],
  'vm-boot-grub-password': ['broken_access_control'],
  // Kubernetes node checks (vm/checks/k8snode.js)
  'vm-k8s-controlplane-manifests': ['broken_access_control'],
  'vm-k8s-controlplane-kubeconfigs': ['broken_access_control', 'secrets_management'],
  'vm-k8s-pki-permissions': ['broken_access_control', 'secrets_management', 'cryptography'],
  'vm-k8s-etcd-data-dir': ['broken_access_control', 'data_protection_resilience'],
  'vm-k8s-kubelet-service-file': ['broken_access_control'],
  'vm-k8s-kubelet-kubeconfig': ['broken_access_control', 'secrets_management'],
  'vm-k8s-kube-proxy-kubeconfig': ['broken_access_control', 'secrets_management'],
  'vm-k8s-client-ca-file': ['broken_access_control', 'cryptography'],
  'vm-k8s-kubelet-config-file': ['broken_access_control', 'security_misconfiguration'],
  'vm-k8s-cni-file-permissions': ['broken_access_control'],
  'vm-k8s-kubelet-config': ['security_misconfiguration', 'iam_misconfiguration'],
};


// ── Kubernetes checks (k8s/checks/*.js): check id → categories ──────────────
// Control names of the Kubernetes Pod Security Standards (baseline / restricted profile controls).
const PSS_TITLES = {
  'Baseline: Privileged Containers': 'Privileged Pods disable most security mechanisms and must be disallowed',
  'Baseline: Host Namespaces': 'Sharing the host namespaces must be disallowed',
  'Baseline: HostPath Volumes': 'HostPath volumes must be forbidden',
  'Baseline: Host Ports': 'HostPorts should be disallowed, or restricted to a known list',
  'Baseline: Capabilities': 'Adding additional capabilities beyond the default set must be disallowed',
  'Baseline: AppArmor': 'The AppArmor profile must not be overridden to an unconfined one',
  'Baseline: SELinux': 'Setting the SELinux type is restricted, and setting a custom SELinux user or role is forbidden',
  'Baseline: /proc Mount Type': 'The default /proc masks must be set to reduce the attack surface',
  'Baseline: Seccomp': 'The Unconfined seccomp profile must be forbidden',
  'Baseline: Sysctls': 'Sysctls outside the allowed safe set must be disallowed',
  'Restricted: Privilege Escalation': 'Privilege escalation (such as via set-user-ID or set-group-ID file mode) should not be allowed',
  'Restricted: Running as Non-root': 'Containers must be required to run as non-root users',
  'Restricted: Capabilities': 'Containers must drop ALL capabilities, and are only permitted to add back NET_BIND_SERVICE',
  'Restricted: Seccomp': 'Seccomp profile must be explicitly set to one of the allowed values',
};

// check id → { categories, pss: [control…] }
const K8S_CHECK_MAP = {
  'k8s-workload-privileged':            { categories: ['privileged_workload'], pss: ['Baseline: Privileged Containers'] },
  'k8s-workload-host-pid':              { categories: ['privileged_workload'], pss: ['Baseline: Host Namespaces'] },
  'k8s-workload-host-ipc':              { categories: ['privileged_workload'], pss: ['Baseline: Host Namespaces'] },
  'k8s-workload-host-network':          { categories: ['privileged_workload', 'network_segmentation'], pss: ['Baseline: Host Namespaces'] },
  'k8s-workload-host-path':             { categories: ['privileged_workload'], pss: ['Baseline: HostPath Volumes'] },
  'k8s-workload-host-port':             { categories: ['privileged_workload', 'network_segmentation'], pss: ['Baseline: Host Ports'] },
  'k8s-workload-privilege-escalation':  { categories: ['privileged_workload'], pss: ['Restricted: Privilege Escalation'] },
  'k8s-workload-run-as-root':           { categories: ['privileged_workload'], pss: ['Restricted: Running as Non-root'] },
  'k8s-workload-capabilities':          { categories: ['privileged_workload'], pss: ['Baseline: Capabilities'] },
  'k8s-workload-net-raw':               { categories: ['privileged_workload'], pss: ['Restricted: Capabilities'] },
  'k8s-workload-readonly-rootfs':       { categories: ['security_misconfiguration'], pss: [] },
  'k8s-workload-seccomp':               { categories: ['privileged_workload'], pss: ['Baseline: Seccomp', 'Restricted: Seccomp'] },
  'k8s-workload-baseline-settings':     { categories: ['privileged_workload'], pss: ['Baseline: AppArmor', 'Baseline: SELinux', 'Baseline: /proc Mount Type', 'Baseline: Sysctls'] },
  'k8s-workload-resource-limits':       { categories: ['availability_dos'], pss: [] },
  'k8s-workload-image-tag':             { categories: ['malicious_code_supply_chain'], pss: [] },
  'k8s-workload-image-registry':        { categories: ['malicious_code_supply_chain'], pss: [] },
  'k8s-workload-secret-in-env':         { categories: ['secrets_management'], pss: [] },
  'k8s-workload-secret-env-ref':        { categories: ['secrets_management'], pss: [] },
  'k8s-workload-default-service-account': { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-workload-default-namespace':     { categories: ['security_misconfiguration'], pss: [] },
  'k8s-rbac-cluster-admin-binding':     { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-rbac-anonymous-binding':         { categories: ['iam_misconfiguration', 'public_exposure'], pss: [] },
  'k8s-rbac-system-masters':            { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-rbac-wildcard-role':             { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-rbac-secrets-access':            { categories: ['iam_misconfiguration', 'secrets_management'], pss: [] },
  'k8s-rbac-escalation-verbs':          { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-rbac-pod-access':                { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-rbac-dangerous-permissions':     { categories: ['iam_misconfiguration', 'privileged_workload'], pss: [] },
  'k8s-sa-default-bound':               { categories: ['iam_misconfiguration'], pss: [] },
  'k8s-sa-default-automount':           { categories: ['iam_misconfiguration'], pss: [] },
  'k8s-sa-legacy-token-secret':         { categories: ['secrets_management', 'iam_misconfiguration'], pss: [] },
  'k8s-net-no-networkpolicy':           { categories: ['network_segmentation'], pss: [] },
  'k8s-net-no-default-deny':            { categories: ['network_segmentation'], pss: [] },
  'k8s-net-allow-all-policy':           { categories: ['network_segmentation'], pss: [] },
  'k8s-svc-loadbalancer-exposed':       { categories: ['public_exposure'], pss: [] },
  'k8s-svc-nodeport':                   { categories: ['public_exposure'], pss: [] },
  'k8s-svc-external-ips':               { categories: ['public_exposure', 'network_segmentation'], pss: [] },
  'k8s-ingress-no-tls':                 { categories: ['cryptography', 'data_protection_resilience'], pss: [] },
  'k8s-ingress-snippet-annotations':    { categories: ['security_misconfiguration'], pss: [] },
  'k8s-ns-no-pod-security':             { categories: ['privileged_workload'], pss: [] },
  'k8s-ns-psa-privileged':              { categories: ['privileged_workload'], pss: [] },
  'k8s-ns-no-quota':                    { categories: ['availability_dos'], pss: [] },
  'k8s-api-anonymous-access':           { categories: ['iam_misconfiguration', 'public_exposure'], pss: [] },
  'k8s-apiserver-flags':                { categories: ['security_misconfiguration', 'iam_misconfiguration'], pss: [] },
  'k8s-etcd-flags':                     { categories: ['security_misconfiguration', 'cryptography'], pss: [] },
  'k8s-controlplane-flags':             { categories: ['security_misconfiguration'], pss: [] },
  'k8s-kubelet-config':                 { categories: ['security_misconfiguration', 'iam_misconfiguration'], pss: [] },
  'k8s-node-version-skew':              { categories: ['vulnerable_components'], pss: [] },
  'k8s-node-external-ip':               { categories: ['public_exposure'], pss: [] },
  // managed control planes (provider API): see k8s/checks/managed.js
  'k8s-eks-endpoint-exposure':          { categories: ['public_exposure'], pss: [] },
  'k8s-eks-audit-logging':              { categories: ['logging_monitoring'], pss: [] },
  'k8s-eks-secrets-encryption':         { categories: ['data_protection_resilience', 'cryptography'], pss: [] },
  'k8s-gke-endpoint-exposure':          { categories: ['public_exposure'], pss: [] },
  'k8s-gke-legacy-auth':                { categories: ['iam_misconfiguration'], pss: [] },
  'k8s-gke-network-policy':             { categories: ['network_segmentation'], pss: [] },
  'k8s-gke-workload-identity':          { categories: ['iam_misconfiguration', 'secrets_management'], pss: [] },
  'k8s-gke-logging':                    { categories: ['logging_monitoring'], pss: [] },
  'k8s-gke-shielded-nodes':             { categories: ['security_misconfiguration'], pss: [] },
  'k8s-aks-endpoint-exposure':          { categories: ['public_exposure'], pss: [] },
  'k8s-aks-rbac':                       { categories: ['iam_misconfiguration', 'broken_access_control'], pss: [] },
  'k8s-aks-identity':                   { categories: ['iam_misconfiguration'], pss: [] },
  'k8s-aks-network-policy':             { categories: ['network_segmentation'], pss: [] },
  'k8s-aks-monitoring':                 { categories: ['logging_monitoring'], pss: [] },
};

// ── Core builder ─────────────────────────────────────────────────────────────

/**
 * Given a list of category keys, build the { categories, frameworks } shape
 * attached to a finding as `finding.compliance`. Frameworks are deduplicated
 * and merged across categories; controls are deduplicated within a
 * framework.
 */
function buildCompliance(categories) {
  const cats = [...new Set((categories || []).filter(c => CATEGORY_CONTROLS[c]))];
  if (!cats.length) return null;

  const byFramework = new Map(); // frameworkId -> Map(controlId -> title)
  for (const cat of cats) {
    for (const entry of CATEGORY_CONTROLS[cat]) {
      if (!byFramework.has(entry.framework)) byFramework.set(entry.framework, new Map());
      const controls = byFramework.get(entry.framework);
      // Keyed by framework:control (the nesting above already scopes this
      // Map to one framework, so `entry.control` alone is the composite
      // key). First title wins and is never silently overwritten by a
      // later category that happens to reference the same control — two
      // categories citing the same control with differently-worded titles
      // would otherwise flip which title shows depending on category
      // iteration order, which is exactly the kind of footgun that isn't
      // wrong today but would be an invisible, order-dependent bug the
      // first time it happened.
      if (!controls.has(entry.control)) controls.set(entry.control, entry.title);
    }
  }

  const frameworks = [...byFramework.entries()].map(([id, controls]) => ({
    id,
    name: FRAMEWORKS[id]?.name || id,
    version: FRAMEWORKS[id]?.version ?? null,
    controls: [...controls.entries()].map(([id2, title]) => ({ id: id2, title })),
  }));

  return { categories: cats, frameworks };
}

/**
 * Attach one extra framework/control to an already-built compliance object
 * — used for CIS Benchmark controls, which are looked up per check id
 * (CIS_BENCHMARK_CONTROLS) rather than per category (CATEGORY_CONTROLS),
 * so they can't just be folded into buildCompliance's category loop above.
 * `compliance` may be null (a finding with no category-based mapping at
 * all); this still attaches the benchmark control in that case rather than
 * silently dropping it. Never mutates its input.
 */
function addBenchmarkControl(compliance, entry) {
  const base = compliance || { categories: [], frameworks: [] };
  const frameworks = base.frameworks.map(fw => ({ ...fw, controls: [...fw.controls] }));
  const controlObj = { id: entry.control, title: entry.title };

  const idx = frameworks.findIndex(fw => fw.id === entry.framework);
  if (idx === -1) {
    frameworks.push({
      id: entry.framework,
      name: FRAMEWORKS[entry.framework]?.name || entry.framework,
      version: FRAMEWORKS[entry.framework]?.version ?? null,
      controls: [controlObj],
    });
  } else if (!frameworks[idx].controls.some(c => c.id === controlObj.id)) {
    frameworks[idx].controls.push(controlObj);
  }

  return { categories: base.categories, frameworks };
}

/** Normalize a CWE array (ints or "CWE-89" strings) to plain ints. */
function normalizeCwes(cwes) {
  return (Array.isArray(cwes) ? cwes : [])
    .map(c => (typeof c === 'number' ? c : parseInt(String(c).replace(/^CWE-/i, ''), 10)))
    .filter(n => Number.isInteger(n));
}

// ── Public API: SCA ──────────────────────────────────────────────────────────

/**
 * Compliance mapping for an SCA dependency finding (known-vulnerable
 * component from OSV/NVD, or a supply-chain infection). Every such finding
 * is at minimum a `vulnerable_components` risk; `is_infection` findings are
 * additionally `malicious_code_supply_chain`, and any CWE the advisory
 * carries adds its own more specific category on top.
 */
function getComplianceForVulnerability(cwes, isInfection) {
  const categories = new Set(isInfection ? ['malicious_code_supply_chain'] : ['vulnerable_components']);
  for (const cwe of normalizeCwes(cwes)) {
    const cat = CWE_CATEGORY[cwe];
    if (cat) categories.add(cat);
  }
  return buildCompliance([...categories]);
}

/** Compliance mapping for a secrets-in-source finding — always secrets_management. */
function getComplianceForSecret() {
  return buildCompliance(['secrets_management']);
}

// ── Public API: SAST ─────────────────────────────────────────────────────────

/**
 * Compliance mapping for a ubel-sast finding, looked up by the finding's
 * (already-normalized, CWE-suffix-stripped) `vuln_class` string.
 *
 * If the class name isn't in the catalog (e.g. an older report, or a
 * custom/LLM vuln class outside vulnCatalog.js) and the caller separately
 * has CWE numbers for the finding, those are used as a fallback instead.
 * The SAST analyzer doesn't emit CWEs independently of `vuln_class` today
 * (see vulnCatalog.js: "cwe — primary CWE for reference, not emitted in
 * output"), so `cwes` will typically be omitted and this falls through to
 * null — which is the honest answer, not a guess.
 *
 * (This replaces a previous fallback that searched every known SAST class's
 * CWE numbers for a substring match against `key`. `key` is a prose class
 * name, never a bare CWE number, so that search could never match anything
 * a real finding would produce — it looked defensive but was dead code.)
 */
function getComplianceForSastFinding(vulnClass, cwes) {
  const key = String(vulnClass || '').toLowerCase().trim();
  const entry = SAST_CLASS_COMPLIANCE[key];
  if (entry) return buildCompliance([entry.category]);

  if (cwes && cwes.length) {
    const categories = new Set();
    for (const cwe of normalizeCwes(cwes)) {
      const cat = CWE_CATEGORY[cwe];
      if (cat) categories.add(cat);
    }
    if (categories.size) return buildCompliance([...categories]);
  }
  return null;
}

/** CWE array for a SAST vuln_class — replaces the old partial per-file tables. */
function getCwesForSastClass(vulnClass) {
  const key = String(vulnClass || '').toLowerCase().trim();
  return (SAST_CLASS_COMPLIANCE[key] || {}).cwes || [];
}

/** Compliance mapping for a ubel-mal (malicious-code) finding — always malicious_code_supply_chain. */
function getComplianceForMalwareFinding() {
  return buildCompliance(['malicious_code_supply_chain']);
}

/** CWE array for a malware vuln_class, mirroring getCwesForSastClass. */
function getCwesForMalwareClass(vulnClass) {
  const key = String(vulnClass || '').toLowerCase().trim();
  return MALWARE_CLASS_CWE[key] || [506];
}

// ── Public API: cloud ────────────────────────────────────────────────────────

/** Compliance mapping for a cloud-scanner finding, looked up by its `check` id. */
function getComplianceForCloudCheck(checkId) {
  const categories = CHECK_CATEGORY[checkId];
  const compliance = buildCompliance(categories || ['security_misconfiguration']);
  const benchmarkEntry = CIS_BENCHMARK_CONTROLS[checkId];
  return benchmarkEntry ? addBenchmarkControl(compliance, benchmarkEntry) : compliance;
}

// ── Runtime checks (runtime/checks/*.js): check id → categories ─────────────
// ubel-runtime's own rule-id namespace. Every rule id must be listed here (runtime.test.js enforces it); an id that is
// missing still falls back to security_misconfiguration rather than going unmapped.
const RUNTIME_CHECK_CATEGORY = {
  'rt-proc-deleted-exe': ['malicious_code_supply_chain'],
  'rt-proc-memfd-exec': ['malicious_code_supply_chain'],
  'rt-proc-code-in-temp': ['malicious_code_supply_chain'],
  'rt-proc-root-network-service': ['privileged_workload'],
  'rt-proc-excess-capabilities': ['privileged_workload'],
  'rt-proc-traced': ['malicious_code_supply_chain'],
  'rt-proc-debug-interface-exposed': ['broken_access_control', 'public_exposure'],
  'rt-proc-no-sandbox': ['security_misconfiguration'],
  'rt-net-risky-service': ['public_exposure'],
  'rt-net-wildcard-bind': ['network_segmentation'],
  'rt-net-probe-exposed': ['sensitive_data_exposure', 'public_exposure'],
  'rt-lib-stale-mapped': ['vulnerable_components'],
  'rt-lib-from-temp': ['malicious_code_supply_chain'],
  'rt-lib-preload-hijack': ['malicious_code_supply_chain'],
  'rt-comp-node-eol': ['vulnerable_components'],
  'rt-secret-env': ['secrets_management'],
  'rt-secret-cmdline': ['secrets_management'],
  'rt-ctr-privileged': ['privileged_workload'],
  'rt-ctr-host-namespaces': ['privileged_workload', 'network_segmentation'],
  'rt-ctr-sensitive-mounts': ['privileged_workload'],
  'rt-ctr-dangerous-capabilities': ['privileged_workload'],
  'rt-ctr-confinement-disabled': ['privileged_workload'],
  'rt-ctr-env-secrets': ['secrets_management'],
  'rt-ctr-published-ports': ['public_exposure'],
  'rt-ctr-run-as-root': ['privileged_workload'],
  'rt-ctr-no-resource-limits': ['availability_dos'],
  'rt-ctr-mutable-image': ['malicious_code_supply_chain'],
  'rt-insp-coverage': ['logging_monitoring'],
  'rt-insp-left-open': ['broken_access_control'],
  'rt-insp-code-from-temp': ['malicious_code_supply_chain'],
  'rt-insp-stale-code': ['vulnerable_components'],
};

// ── Public API: VM (ubel-vm) ────────────────────────────────────────────────

/** Compliance mapping for a ubel-vm finding, looked up by its `check` id. */
function getComplianceForVmCheck(checkId) {
  return buildCompliance(VM_CHECK_CATEGORY[checkId] || ['security_misconfiguration']);
}

/** Framework ids a ubel-vm check maps to (for the per-framework check posture). */
function getFrameworkIdsForVmCheck(checkId) {
  const c = getComplianceForVmCheck(checkId);
  return c ? c.frameworks.map((f) => f.id) : [];
}

// ── Public API: running applications (ubel-runtime) ─────────────────────────

/** Compliance mapping for a ubel-runtime finding, looked up by its `check` id. */
function getComplianceForRuntimeCheck(checkId) {
  return buildCompliance(RUNTIME_CHECK_CATEGORY[checkId] || ['security_misconfiguration']);
}

/** Framework ids a ubel-runtime check maps to (for the per-framework check posture). */
function getFrameworkIdsForRuntimeCheck(checkId) {
  const c = getComplianceForRuntimeCheck(checkId);
  return c ? c.frameworks.map((f) => f.id) : [];
}

// ── Public API: Kubernetes (ubel-k8s) ───────────────────────────────────────

/**
 * Compliance mapping for a ubel-k8s finding, looked up by its `check` id: category-based controls plus the matching
 * Pod Security Standards control(s) where the check has one.
 */
function getComplianceForK8sCheck(checkId) {
  const m = K8S_CHECK_MAP[checkId];
  let compliance = buildCompliance(m ? m.categories : ['security_misconfiguration']);
  if (m) {
    for (const c of m.pss) compliance = addBenchmarkControl(compliance, { framework: 'k8s_pod_security_standards', control: c, title: PSS_TITLES[c] });
  }
  return compliance;
}

/** Framework ids a ubel-k8s check maps to (for the per-framework check posture). */
function getFrameworkIdsForK8sCheck(checkId) {
  const c = getComplianceForK8sCheck(checkId);
  return c ? c.frameworks.map((f) => f.id) : [];
}

// ── Identity scanners: ubel-ad (Active Directory) and ubel-eid (Entra ID) ────────────────────────────────
// check id → { categories, mitre: [technique id…] }. Control texts for categories live in CATEGORY_CONTROLS above;
// MITRE ATT&CK techniques are attached per check (like the Pod Security Standards for ubel-k8s).
const MITRE_TITLES = {
  'T1003': 'OS Credential Dumping', 'T1003.006': 'OS Credential Dumping: DCSync', 'T1078.002': 'Valid Accounts: Domain Accounts', 'T1078.004': 'Valid Accounts: Cloud Accounts',
  'T1087.002': 'Account Discovery: Domain Account', 'T1098': 'Account Manipulation', 'T1098.001': 'Account Manipulation: Additional Cloud Credentials', 'T1098.003': 'Account Manipulation: Additional Cloud Roles',
  'T1110': 'Brute Force', 'T1110.001': 'Brute Force: Password Guessing', 'T1110.003': 'Brute Force: Password Spraying', 'T1134.005': 'Access Token Manipulation: SID-History Injection',
  'T1136.002': 'Create Account: Domain Account', 'T1199': 'Trusted Relationship', 'T1210': 'Exploitation of Remote Services', 'T1484.001': 'Domain or Tenant Policy Modification: Group Policy Modification',
  'T1528': 'Steal Application Access Token', 'T1550.002': 'Use Alternate Authentication Material: Pass the Hash', 'T1552': 'Unsecured Credentials', 'T1557': 'Adversary-in-the-Middle',
  'T1558': 'Steal or Forge Kerberos Tickets', 'T1558.001': 'Steal or Forge Kerberos Tickets: Golden Ticket', 'T1558.003': 'Steal or Forge Kerberos Tickets: Kerberoasting',
  'T1558.004': 'Steal or Forge Kerberos Tickets: AS-REP Roasting', 'T1606.002': 'Forge Web Credentials: SAML Tokens', 'T1621': 'Multi-Factor Authentication Request Generation',
  'T1649': 'Steal or Forge Authentication Certificates',
};

const mm = (categories, mitre = []) => ({ categories, mitre });

const AD_CHECK_MAP = {
  'ad-domain-functional-level':        mm(['security_misconfiguration']),
  'ad-domain-machine-account-quota':   mm(['iam_misconfiguration'], ['T1136.002']),
  'ad-domain-recycle-bin':             mm(['data_protection_resilience']),
  'ad-domain-dc-unsupported-os':       mm(['vulnerable_components'], ['T1210']),
  'ad-ldap-anonymous-access':          mm(['iam_misconfiguration', 'public_exposure'], ['T1087.002']),
  'ad-ldap-signing':                   mm(['security_misconfiguration', 'cryptography'], ['T1557']),
  'ad-ldap-certificate':               mm(['cryptography']),
  'ad-krbtgt-password-age':            mm(['secrets_management', 'iam_misconfiguration'], ['T1558.001']),
  'ad-pwd-min-length':                 mm(['authentication_strength'], ['T1110']),
  'ad-pwd-complexity':                 mm(['authentication_strength'], ['T1110']),
  'ad-pwd-reversible-encryption':      mm(['authentication_strength', 'secrets_management'], ['T1003']),
  'ad-pwd-lockout':                    mm(['authentication_strength'], ['T1110.001', 'T1110.003']),
  'ad-pwd-history':                    mm(['authentication_strength']),
  'ad-user-passwd-notreqd':            mm(['authentication_strength', 'iam_misconfiguration'], ['T1078.002']),
  'ad-user-pwd-never-expires':         mm(['authentication_strength'], ['T1078.002']),
  'ad-user-reversible-encryption':     mm(['secrets_management', 'authentication_strength'], ['T1003']),
  'ad-user-des-only':                  mm(['cryptography'], ['T1558']),
  'ad-user-cleartext-password-attribute': mm(['secrets_management', 'sensitive_data_exposure'], ['T1552']),
  'ad-user-password-in-description':   mm(['secrets_management'], ['T1552']),
  'ad-user-stale':                     mm(['iam_misconfiguration'], ['T1078.002']),
  'ad-user-old-password':              mm(['authentication_strength'], ['T1078.002']),
  'ad-guest-account-enabled':          mm(['iam_misconfiguration'], ['T1078.002']),
  'ad-sid-history':                    mm(['iam_misconfiguration', 'privileged_access'], ['T1134.005']),
  'ad-computer-stale':                 mm(['iam_misconfiguration']),
  'ad-computer-unsupported-os':        mm(['vulnerable_components'], ['T1210']),
  'ad-computer-pre2k':                 mm(['authentication_strength'], ['T1078.002']),
  'ad-laps-not-deployed':              mm(['iam_misconfiguration', 'privileged_access'], ['T1550.002']),
  'ad-computer-no-laps':               mm(['iam_misconfiguration', 'privileged_access'], ['T1550.002']),
  'ad-kerberos-asrep-roastable':       mm(['authentication_strength', 'iam_misconfiguration'], ['T1558.004']),
  'ad-kerberos-kerberoastable':        mm(['iam_misconfiguration', 'authentication_strength'], ['T1558.003']),
  'ad-delegation-unconstrained':       mm(['privileged_access', 'iam_misconfiguration'], ['T1558']),
  'ad-delegation-constrained':         mm(['privileged_access', 'iam_misconfiguration'], ['T1558']),
  'ad-delegation-rbcd-dc':             mm(['privileged_access', 'iam_misconfiguration'], ['T1558']),
  'ad-priv-domain-admins-count':       mm(['privileged_access'], ['T1078.002']),
  'ad-priv-schema-admins':             mm(['privileged_access'], ['T1078.002']),
  'ad-priv-enterprise-admins':         mm(['privileged_access'], ['T1078.002']),
  'ad-priv-operator-groups':           mm(['privileged_access'], ['T1078.002']),
  'ad-priv-dnsadmins':                 mm(['privileged_access'], ['T1078.002']),
  'ad-priv-not-sensitive':             mm(['privileged_access'], ['T1558']),
  'ad-priv-not-protected-users':       mm(['privileged_access'], ['T1558']),
  'ad-priv-admincount-orphans':        mm(['privileged_access', 'iam_misconfiguration'], ['T1098']),
  'ad-priv-stale':                     mm(['privileged_access', 'iam_misconfiguration'], ['T1078.002']),
  'ad-acl-dcsync':                     mm(['privileged_access', 'broken_access_control'], ['T1003.006']),
  'ad-acl-domain-root':                mm(['privileged_access', 'broken_access_control'], ['T1098']),
  'ad-acl-adminsdholder':              mm(['privileged_access', 'broken_access_control'], ['T1098']),
  'ad-acl-privileged-groups':          mm(['privileged_access', 'broken_access_control'], ['T1098']),
  'ad-acl-gpo-write':                  mm(['privileged_access', 'broken_access_control'], ['T1484.001']),
  'ad-trust-no-sid-filtering':         mm(['iam_misconfiguration', 'network_segmentation'], ['T1134.005', 'T1199']),
  'ad-trust-inventory':                mm(['iam_misconfiguration', 'network_segmentation'], ['T1199']),
  'ad-adcs-esc1':                      mm(['privileged_access', 'broken_access_control', 'cryptography'], ['T1649']),
  'ad-adcs-esc2':                      mm(['privileged_access', 'broken_access_control', 'cryptography'], ['T1649']),
  'ad-adcs-esc3':                      mm(['privileged_access', 'broken_access_control', 'cryptography'], ['T1649']),
  'ad-adcs-esc4':                      mm(['privileged_access', 'broken_access_control', 'cryptography'], ['T1649']),
  'ad-adcs-esc8-web-enrollment':       mm(['security_misconfiguration', 'public_exposure'], ['T1649', 'T1557']),
};

const EID_CHECK_MAP = {
  'eid-baseline-no-mfa-enforcement':   mm(['authentication_strength', 'iam_misconfiguration'], ['T1078.004', 'T1110']),
  'eid-ca-mfa-all-users':              mm(['authentication_strength'], ['T1078.004', 'T1110']),
  'eid-ca-mfa-admins':                 mm(['authentication_strength', 'privileged_access'], ['T1078.004']),
  'eid-ca-block-legacy-auth':          mm(['authentication_strength', 'security_misconfiguration'], ['T1110.003', 'T1078.004']),
  'eid-ca-report-only':                mm(['security_misconfiguration']),
  'eid-ca-excluded-users':             mm(['iam_misconfiguration', 'authentication_strength'], ['T1078.004']),
  'eid-authmethod-weak-methods':       mm(['authentication_strength'], ['T1621']),
  'eid-authmethod-tap-reusable':       mm(['authentication_strength'], ['T1078.004']),
  'eid-mfa-admins-not-registered':     mm(['authentication_strength', 'privileged_access'], ['T1078.004']),
  'eid-mfa-users-not-registered':      mm(['authentication_strength'], ['T1078.004']),
  'eid-password-protection':           mm(['authentication_strength'], ['T1110.003']),
  'eid-role-global-admin-count':       mm(['privileged_access'], ['T1098.003']),
  'eid-role-permanent-assignments':    mm(['privileged_access'], ['T1098.003']),
  'eid-role-guest-privileged':         mm(['privileged_access', 'iam_misconfiguration'], ['T1098.003', 'T1199']),
  'eid-role-synced-privileged':        mm(['privileged_access', 'iam_misconfiguration'], ['T1078.004']),
  'eid-role-service-principal-privileged': mm(['privileged_access', 'iam_misconfiguration'], ['T1098.003']),
  'eid-role-stale-privileged':         mm(['privileged_access', 'iam_misconfiguration'], ['T1078.004']),
  'eid-app-credentials-expired':       mm(['secrets_management', 'iam_misconfiguration'], ['T1098.001']),
  'eid-app-long-lived-secret':         mm(['secrets_management'], ['T1098.001']),
  'eid-app-dangerous-permissions':     mm(['privileged_access', 'iam_misconfiguration'], ['T1528', 'T1098.003']),
  'eid-app-tenant-wide-consent':       mm(['privileged_access', 'iam_misconfiguration'], ['T1528']),
  'eid-app-insecure-redirect':         mm(['security_misconfiguration', 'session_management'], ['T1528']),
  'eid-app-implicit-flow':             mm(['security_misconfiguration', 'session_management'], ['T1528']),
  'eid-user-stale':                    mm(['iam_misconfiguration'], ['T1078.004']),
  'eid-user-strong-password-disabled': mm(['authentication_strength'], ['T1110']),
  'eid-guest-stale':                   mm(['iam_misconfiguration'], ['T1078.004', 'T1199']),
  'eid-risky-users':                   mm(['iam_misconfiguration', 'logging_monitoring'], ['T1078.004']),
  'eid-authz-user-consent':            mm(['iam_misconfiguration', 'privileged_access'], ['T1528']),
  'eid-authz-guest-access':            mm(['broken_access_control', 'iam_misconfiguration'], ['T1199']),
  'eid-authz-guest-invite':            mm(['iam_misconfiguration'], ['T1199']),
  'eid-authz-user-create-apps':        mm(['iam_misconfiguration'], ['T1098.001']),
  'eid-authz-email-join':              mm(['iam_misconfiguration', 'broken_access_control']),
  'eid-authz-msol-powershell':         mm(['security_misconfiguration']),
  'eid-domain-federated':              mm(['iam_misconfiguration'], ['T1606.002']),
  'eid-sync-stale':                    mm(['logging_monitoring', 'iam_misconfiguration']),
};

function buildIdentityCompliance(entry) {
  let compliance = buildCompliance(entry ? entry.categories : ['security_misconfiguration']);
  if (entry) for (const id of entry.mitre) compliance = addBenchmarkControl(compliance, { framework: 'mitre_attack', control: id, title: MITRE_TITLES[id] });
  return compliance;
}

// ── Public API: Active Directory (ubel-ad) ──────────────────────────────────────────────────────────────

/** Compliance mapping for a ubel-ad finding, looked up by its `check` id: category controls plus MITRE ATT&CK techniques. */
function getComplianceForAdCheck(checkId) { return buildIdentityCompliance(AD_CHECK_MAP[checkId]); }
/** Framework ids a ubel-ad check maps to (for the per-framework check posture). */
function getFrameworkIdsForAdCheck(checkId) { const c = getComplianceForAdCheck(checkId); return c ? c.frameworks.map((f) => f.id) : []; }

// ── Public API: Entra ID (ubel-eid) ─────────────────────────────────────────────────────────────────────

/** Compliance mapping for a ubel-eid finding, looked up by its `check` id: category controls plus MITRE ATT&CK techniques. */
function getComplianceForEidCheck(checkId) { return buildIdentityCompliance(EID_CHECK_MAP[checkId]); }
/** Framework ids a ubel-eid check maps to (for the per-framework check posture). */
function getFrameworkIdsForEidCheck(checkId) { const c = getComplianceForEidCheck(checkId); return c ? c.frameworks.map((f) => f.id) : []; }


// ── Repository scanner (ubel-repo): GitHub Actions, git posture, GitHub settings ─────────────────────────────────
// check id → { categories, cicd: [OWASP CI/CD Top 10 id…] }. Control texts for categories live in CATEGORY_CONTROLS above; the CI/CD
// Top 10 risk is attached per check (like the MITRE techniques of the identity scanners).
const CICD_TITLES = {
  'CICD-SEC-1': 'Insufficient Flow Control Mechanisms', 'CICD-SEC-2': 'Inadequate Identity and Access Management', 'CICD-SEC-3': 'Dependency Chain Abuse',
  'CICD-SEC-4': 'Poisoned Pipeline Execution (PPE)', 'CICD-SEC-5': 'Insufficient PBAC (Pipeline-Based Access Controls)', 'CICD-SEC-6': 'Insufficient Credential Hygiene',
  'CICD-SEC-7': 'Insecure System Configuration', 'CICD-SEC-8': 'Ungoverned Usage of 3rd Party Services', 'CICD-SEC-9': 'Improper Artifact Integrity Validation',
  'CICD-SEC-10': 'Insufficient Logging and Visibility',
};
const rm = (categories, cicd = []) => ({ categories, cicd });

const REPO_CHECK_MAP = {
  'repo-wf-permissions-missing':          rm(['iam_misconfiguration'], ['CICD-SEC-5']),
  'repo-wf-permissions-write-all':        rm(['iam_misconfiguration', 'privileged_access'], ['CICD-SEC-5']),
  'repo-wf-permissions-workflow-write':   rm(['iam_misconfiguration', 'privileged_access'], ['CICD-SEC-5']),
  'repo-wf-pwn-request':                  rm(['injection', 'malicious_code_supply_chain'], ['CICD-SEC-4']),
  'repo-wf-script-injection':             rm(['injection'], ['CICD-SEC-4']),
  'repo-wf-env-write-untrusted':          rm(['injection'], ['CICD-SEC-4']),
  'repo-wf-secrets-inherit':              rm(['secrets_management', 'iam_misconfiguration'], ['CICD-SEC-6']),
  'repo-wf-self-hosted-runner':           rm(['security_misconfiguration', 'privileged_workload'], ['CICD-SEC-7']),
  'repo-wf-curl-pipe-shell':              rm(['malicious_code_supply_chain'], ['CICD-SEC-3', 'CICD-SEC-9']),
  'repo-wf-persist-credentials':          rm(['secrets_management'], ['CICD-SEC-6']),
  'repo-wf-unsafe-commands':              rm(['injection', 'security_misconfiguration'], ['CICD-SEC-7']),
  'repo-wf-hardcoded-secrets':            rm(['secrets_management'], ['CICD-SEC-6']),
  'repo-action-unpinned':                 rm(['malicious_code_supply_chain'], ['CICD-SEC-3', 'CICD-SEC-8']),
  'repo-action-known-vulnerable':         rm(['vulnerable_components', 'malicious_code_supply_chain'], ['CICD-SEC-3']),
  'repo-action-advisories-unresolved':    rm(['vulnerable_components', 'malicious_code_supply_chain'], ['CICD-SEC-3']),
  'repo-action-pin-mismatch':             rm(['malicious_code_supply_chain'], ['CICD-SEC-3', 'CICD-SEC-9']),
  'repo-git-remote-credentials':          rm(['secrets_management'], ['CICD-SEC-6']),
  'repo-git-insecure-remote':             rm(['cryptography', 'malicious_code_supply_chain']),
  'repo-git-ssl-verify-disabled':         rm(['cryptography', 'security_misconfiguration']),
  'repo-git-exec-config':                 rm(['security_misconfiguration']),
  'repo-git-credential-store':            rm(['secrets_management']),
  'repo-git-tracked-sensitive-files':     rm(['secrets_management', 'sensitive_data_exposure'], ['CICD-SEC-6']),
  'repo-git-unignored-sensitive-files':   rm(['secrets_management', 'sensitive_data_exposure'], ['CICD-SEC-6']),
  'repo-git-commit-signing':              rm(['malicious_code_supply_chain'], ['CICD-SEC-1']),
  'repo-git-history-secrets':             rm(['secrets_management'], ['CICD-SEC-6']),
  'repo-git-dependency-updates':          rm(['vulnerable_components'], ['CICD-SEC-3']),
  'repo-git-security-policy':             rm(['security_misconfiguration']),
  'repo-git-codeowners':                  rm(['broken_access_control'], ['CICD-SEC-1']),
  'repo-gh-branch-unprotected':           rm(['broken_access_control', 'security_misconfiguration'], ['CICD-SEC-1']),
  'repo-gh-branch-no-reviews':            rm(['broken_access_control'], ['CICD-SEC-1']),
  'repo-gh-branch-force-push':            rm(['broken_access_control', 'logging_monitoring'], ['CICD-SEC-1']),
  'repo-gh-branch-no-status-checks':      rm(['security_misconfiguration'], ['CICD-SEC-1']),
  'repo-gh-branch-admins-bypass':         rm(['broken_access_control', 'iam_misconfiguration'], ['CICD-SEC-1', 'CICD-SEC-2']),
  'repo-gh-actions-token-default-write':  rm(['iam_misconfiguration', 'privileged_access'], ['CICD-SEC-5']),
  'repo-gh-actions-can-approve-prs':      rm(['broken_access_control', 'iam_misconfiguration'], ['CICD-SEC-1', 'CICD-SEC-5']),
  'repo-gh-actions-allow-all':            rm(['malicious_code_supply_chain'], ['CICD-SEC-8']),
  'repo-gh-fork-pr-approval':             rm(['security_misconfiguration'], ['CICD-SEC-4']),
  'repo-gh-secret-scanning-disabled':     rm(['secrets_management', 'security_misconfiguration'], ['CICD-SEC-6']),
  'repo-gh-push-protection-disabled':     rm(['secrets_management', 'security_misconfiguration'], ['CICD-SEC-6']),
  'repo-gh-dependabot-alerts-disabled':   rm(['vulnerable_components'], ['CICD-SEC-3']),
  'repo-gh-secret-alerts-open':           rm(['secrets_management'], ['CICD-SEC-6']),
  'repo-gh-environments-unprotected':     rm(['broken_access_control', 'iam_misconfiguration'], ['CICD-SEC-1', 'CICD-SEC-5']),
  'repo-gh-deploy-keys-write':            rm(['iam_misconfiguration', 'secrets_management'], ['CICD-SEC-2']),
  'repo-wf-secrets-in-script':            rm(['secrets_management', 'injection'], ['CICD-SEC-6']),
  'repo-wf-insecure-tls':                 rm(['cryptography', 'malicious_code_supply_chain'], ['CICD-SEC-7', 'CICD-SEC-9']),
  'repo-wf-privileged-cache':             rm(['injection', 'malicious_code_supply_chain'], ['CICD-SEC-4', 'CICD-SEC-9']),
  'repo-wf-artifact-poisoning':           rm(['injection', 'malicious_code_supply_chain'], ['CICD-SEC-4', 'CICD-SEC-9']),
  'repo-wf-debug-logging':                rm(['logging_monitoring', 'sensitive_data_exposure'], ['CICD-SEC-10']),
  'repo-git-config-credentials':          rm(['secrets_management', 'sensitive_data_exposure'], ['CICD-SEC-6']),
  'repo-git-protocol-allow':              rm(['security_misconfiguration', 'malicious_code_supply_chain']),
  'repo-git-safe-directory':              rm(['security_misconfiguration']),
  'repo-git-active-hooks':                rm(['security_misconfiguration', 'malicious_code_supply_chain']),
  'repo-git-history-sensitive-files':     rm(['secrets_management', 'sensitive_data_exposure'], ['CICD-SEC-6']),
  'repo-git-lockfile-missing':            rm(['vulnerable_components', 'malicious_code_supply_chain'], ['CICD-SEC-3']),
  'repo-git-tracked-binaries':            rm(['malicious_code_supply_chain'], ['CICD-SEC-9']),
  'repo-git-gitignore-missing':           rm(['security_misconfiguration', 'sensitive_data_exposure']),
  'repo-gh-branch-signed-commits':        rm(['malicious_code_supply_chain'], ['CICD-SEC-1']),
  'repo-gh-branch-stale-approvals':       rm(['broken_access_control'], ['CICD-SEC-1']),
  'repo-gh-sha-pinning-not-required':     rm(['malicious_code_supply_chain'], ['CICD-SEC-3', 'CICD-SEC-8']),
  'repo-gh-private-vuln-reporting':       rm(['security_misconfiguration']),
  'repo-gh-dependabot-alerts-open':       rm(['vulnerable_components'], ['CICD-SEC-3']),
  'repo-gh-code-scanning-alerts-open':    rm(['vulnerable_components', 'security_misconfiguration']),
  'repo-gh-webhooks-insecure':            rm(['cryptography', 'security_misconfiguration'], ['CICD-SEC-7']),
};

// ── Public API: repository scanner (ubel-repo) ───────────────────────────────────────────────────────────

/** Compliance mapping for a ubel-repo finding, looked up by its `check` id: category controls plus the OWASP CI/CD Top 10 risk(s). */
function getComplianceForRepoCheck(checkId) {
  const m = REPO_CHECK_MAP[checkId];
  let compliance = buildCompliance(m ? m.categories : ['security_misconfiguration']);
  if (m) for (const id of m.cicd) compliance = addBenchmarkControl(compliance, { framework: 'owasp_cicd_top10', control: id, title: CICD_TITLES[id] });
  return compliance;
}
/** Framework ids a ubel-repo check maps to (for the per-framework check posture). */
function getFrameworkIdsForRepoCheck(checkId) { const c = getComplianceForRepoCheck(checkId); return c ? c.frameworks.map((f) => f.id) : []; }


// ── Public API: EASM (ubel-url / ubel-domain) ────────────────────────────────

/**
 * Compliance mapping for an EASM web-misconfiguration finding
 * (easm/lib/misconfig_scan.js), looked up by its rule `id` (e.g.
 * "tls-no-https"), falling back to its `category` label (e.g. "TLS/SSL")
 * for a rule id not yet in WEB_MISCONFIG_CATEGORY, and finally to
 * security_misconfiguration so a brand-new rule still maps to something
 * rather than going unmapped.
 */
function getComplianceForMisconfig(ruleId, category) {
  const categories = WEB_MISCONFIG_CATEGORY[ruleId]
    || WEB_MISCONFIG_CATEGORY_FALLBACK[category]
    || ['security_misconfiguration'];
  return buildCompliance(categories);
}

// ── Public API: report-level summaries ───────────────────────────────────────

/**
 * Aggregate a list of `compliance` objects (as attached to individual
 * findings — one entry per finding, `null` for an unmapped finding, in
 * both cases) into a report-level summary: per-framework finding counts +
 * per-control finding counts, a per-category breakdown, an OWASP-Top-10
 * rollup, and overall mapping coverage.
 *
 * `complianceList` is expected to have one entry per finding the report
 * covers (including `null` for findings that didn't map to anything) —
 * every call site in this codebase already builds it that way — so its
 * length doubles as the report's total finding count for the coverage
 * stat below.
 */
function summarizeCompliance(complianceList) {
  const frameworkAgg = new Map(); // id -> { name, version, findings_count, controls: Map(controlId -> {title, count}) }
  const byCategory = {};
  // OWASP Top 10 is the rollup auditors ask for first, and it's also the
  // one place two of our internal categories can legitimately land on the
  // same headline risk: `cryptography` and `secrets_management` are
  // different CATEGORY_CONTROLS entries (so they read as unrelated in
  // by_category), but OWASP files both under A02:2021 "Cryptographic
  // Failures". Grouping by the *OWASP control* instead of the internal
  // category surfaces that overlap instead of splitting it across two
  // rows that don't obviously belong together.
  const byOwaspAgg = new Map(); // controlId -> { title, findings_count, categories: Set }
  let mappedFindings = 0;

  for (const c of complianceList) {
    if (!c) continue;
    mappedFindings++;
    for (const cat of c.categories || []) {
      byCategory[cat] = (byCategory[cat] || 0) + 1;
    }
    for (const fw of c.frameworks || []) {
      if (!frameworkAgg.has(fw.id)) {
        frameworkAgg.set(fw.id, { name: fw.name, version: fw.version ?? null, findings_count: 0, controls: new Map() });
      }
      const agg = frameworkAgg.get(fw.id);
      agg.findings_count++;
      for (const ctrl of fw.controls || []) {
        if (!agg.controls.has(ctrl.id)) agg.controls.set(ctrl.id, { title: ctrl.title, findings_count: 0 });
        agg.controls.get(ctrl.id).findings_count++;
      }

      if (fw.id === 'owasp_top10_2021') {
        for (const ctrl of fw.controls || []) {
          if (!byOwaspAgg.has(ctrl.id)) {
            byOwaspAgg.set(ctrl.id, { title: ctrl.title, findings_count: 0, categories: new Set() });
          }
          const o = byOwaspAgg.get(ctrl.id);
          o.findings_count++;
          for (const cat of c.categories || []) {
            const ownsThisControl = (CATEGORY_CONTROLS[cat] || [])
              .some(entry => entry.framework === 'owasp_top10_2021' && entry.control === ctrl.id);
            if (ownsThisControl) o.categories.add(cat);
          }
        }
      }
    }
  }

  const frameworks = [...frameworkAgg.entries()]
    .map(([id, agg]) => ({
      id,
      name: agg.name,
      version: agg.version,
      findings_count: agg.findings_count,
      controls: [...agg.controls.entries()]
        .map(([id2, v]) => ({ id: id2, title: v.title, findings_count: v.findings_count }))
        .sort((a, b) => b.findings_count - a.findings_count),
    }))
    .sort((a, b) => b.findings_count - a.findings_count);

  const byOwaspCategory = [...byOwaspAgg.entries()]
    .map(([id, v]) => ({ id, title: v.title, findings_count: v.findings_count, categories: [...v.categories] }))
    .sort((a, b) => b.findings_count - a.findings_count);

  const totalFindings = complianceList.length;
  return {
    disclaimer: COMPLIANCE_DISCLAIMER,
    frameworks,
    by_category: byCategory,
    by_owasp_category: byOwaspCategory,
    coverage: {
      mapped_findings: mappedFindings,
      total_findings: totalFindings,
      coverage_pct: totalFindings ? Math.round((mappedFindings / totalFindings) * 1000) / 10 : null,
    },
  };
}

export {
  FRAMEWORKS,
  COMPLIANCE_DISCLAIMER,
  getComplianceForVulnerability,
  getComplianceForSecret,
  getComplianceForSastFinding,
  getCwesForSastClass,
  getComplianceForMalwareFinding,
  getCwesForMalwareClass,
  getComplianceForCloudCheck,
  getComplianceForVmCheck,
  getFrameworkIdsForVmCheck,
  VM_CHECK_CATEGORY,
  getComplianceForRuntimeCheck,
  getFrameworkIdsForRuntimeCheck,
  RUNTIME_CHECK_CATEGORY,
  getComplianceForK8sCheck,
  getFrameworkIdsForK8sCheck,
  K8S_CHECK_MAP,
  getComplianceForAdCheck,
  getFrameworkIdsForAdCheck,
  AD_CHECK_MAP,
  getComplianceForEidCheck,
  getFrameworkIdsForEidCheck,
  EID_CHECK_MAP,
  getComplianceForRepoCheck,
  getFrameworkIdsForRepoCheck,
  REPO_CHECK_MAP,
  getComplianceForMisconfig,
  WEB_MISCONFIG_CATEGORY,
  WEB_MISCONFIG_CATEGORY_FALLBACK,
  summarizeCompliance,
  findCategoryDivergences,
  CIS_BENCHMARK_CONTROLS,
};