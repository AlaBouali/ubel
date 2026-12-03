'use strict';
// profile.js — labels and area descriptions of ubel-ad, embedded in every report (see ../vm/lib/html_report.js).

export const AD_PROFILE = {
  key: 'ad',
  tool: 'ad-scanner',
  title: 'Active Directory Security Report',
  exec_title: 'Active Directory Security Posture — Executive Summary',
  logo: 'AD',
  subject_noun: 'domain',
  scope_label: 'Domain',
  scopes_label: 'Domains',
  statement: 'Produced by a read-only LDAP review of an Active Directory domain. No password hash, LAPS password or secret value is requested or stored; free-text attributes are inspected in memory and never written to the report. It reflects the directory at the time of the scan and does not include anything that is only visible through SMB, RPC, the registry or the event logs of the domain controllers.',
  scope_description: 'ubel-ad audits one Active Directory domain through LDAP (LDAPS or StartTLS) with the read access of the account you give it: domain and forest settings, password policy, user and computer account hygiene, Kerberos exposure (roasting, delegation), privileged groups, ACLs on the domain object, AdminSDHolder, privileged groups and Group Policy objects, trusts and Active Directory Certificate Services templates. It only reads; it never changes the directory.',
  discovery: 'The tool connects to a domain controller given with --server (or found through DNS SRV records for --domain), binds with the credentials supplied, reads the RootDSE and then runs read-only paged searches below the domain naming context and the configuration and schema partitions. Where a read is refused the checks that need it are reported as not assessed. Three small active probes (anonymous access, LDAP signing, optional AD CS web enrollment) are described in the documentation.',
  method_steps: [
    { step: 'Collect the directory objects', detail: 'Users, computers, privileged groups (with nested members resolved by the domain controller), trusts, password policies, Group Policy objects, AdminSDHolder and AD CS templates are read with read-only LDAP searches. Passwords and LAPS secrets are never requested.' },
    { step: 'Interpret flags and ACLs', detail: 'userAccountControl flags, SPNs, delegation settings and binary security descriptors are decoded in-process to find roastable accounts, risky delegation, SID history, and non-default principals holding powerful rights (including DCSync).' },
    { step: 'Evaluate each check', detail: 'Every check reports passed, failed, not applicable or not assessed (for example access denied); a check that could not run is never counted as a pass.' },
    { step: 'Map to frameworks', detail: 'Findings carry NIST SP 800-53, PCI DSS, ISO/IEC 27001, SOC 2, CIS Controls and MITRE ATT&CK references.' },
    { step: 'Compare with the previous scan', detail: 'The Diffs tab lists findings that are new, still present or fixed since the previous report of the same domain.' },
  ],
  limitations: [
    'Only what LDAP exposes is assessed. SYSVOL contents (Group Policy Preferences passwords, GPO settings), SMB signing, NTLM and LmCompatibilityLevel settings, Netlogon (Zerologon) patch level, the Print Spooler service, LDAP channel binding and CA registry settings (ESC6 / ESC7) need SMB, RPC or registry access and are not covered.',
    'Authentication is a simple bind (user name and password) over LDAPS or StartTLS. Kerberos / NTLM single sign-on of the current Windows session cannot be used, because that needs the platform security provider; use a dedicated read-only account.',
    'ACL analysis reports principals that hold an allowing entry. Deny entries, inheritance blocking on child objects and the effect of group membership on the principals listed are not simulated.',
    'Last-logon based checks use lastLogonTimestamp, which replicates with a delay of up to 14 days.',
    'Only the domain the domain controller belongs to is scanned; run the tool once per domain (Enterprise Admins and Schema Admins are only evaluated against the forest root domain).',
  ],
  glossary: [
    { term: 'Domain controller (DC)', meaning: 'A server that holds a copy of the directory and authenticates every user and computer in the domain.' },
    { term: 'Kerberoasting', meaning: 'Requesting a service ticket for an account with an SPN and cracking its password offline.' },
    { term: 'DCSync', meaning: 'Abusing directory replication rights to copy every account\'s password hash from a domain controller.' },
    { term: 'AdminSDHolder', meaning: 'The template ACL that Active Directory applies to privileged accounts and groups every hour.' },
    { term: 'AD CS', meaning: 'Active Directory Certificate Services, the Microsoft certification authority; misconfigured templates allow privilege escalation (ESC1–ESC8).' },
  ],
  areas: {
    domain: { label: 'Domain & forest', plain: 'Functional levels, MachineAccountQuota, Recycle Bin and the operating system of domain controllers.', owner: 'Identity / directory services team' },
    ldap: { label: 'LDAP configuration', plain: 'Anonymous access, LDAP signing and the domain controller\'s certificate.', owner: 'Directory services / infrastructure team' },
    password: { label: 'Password policy', plain: 'Length, complexity, lockout and history of the default and fine-grained password policies.', owner: 'Identity / security team' },
    accounts: { label: 'Accounts', plain: 'User and computer account hygiene: password flags, stale and unsupported systems, SID history, LAPS.', owner: 'Identity / endpoint teams' },
    kerberos: { label: 'Kerberos & delegation', plain: 'Accounts exposed to roasting, delegation settings and the krbtgt key.', owner: 'Directory services / security team' },
    privileged: { label: 'Privileged access', plain: 'Membership and protection of Domain Admins, Enterprise Admins, operators and other powerful groups.', owner: 'Security / identity team' },
    acl: { label: 'Permissions (ACLs)', plain: 'Who can replicate secrets, change the domain object, AdminSDHolder, privileged groups and Group Policy.', owner: 'Directory services / security team' },
    trust: { label: 'Trusts', plain: 'Trust relationships with other domains and forests and whether SID filtering is on.', owner: 'Directory services team' },
    adcs: { label: 'Certificate Services', plain: 'AD CS templates and enrolment endpoints that allow privilege escalation.', owner: 'PKI team' },
  },
};
