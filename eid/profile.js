'use strict';
// profile.js — labels and area descriptions of ubel-eid, embedded in every report (see ../vm/lib/html_report.js).

export const EID_PROFILE = {
  key: 'eid',
  tool: 'eid-scanner',
  title: 'Microsoft Entra ID Security Report',
  exec_title: 'Microsoft Entra ID Security Posture — Executive Summary',
  logo: 'EID',
  subject_noun: 'tenant',
  scope_label: 'Tenant',
  scopes_label: 'Tenants',
  statement: 'Produced by a read-only review of a Microsoft Entra ID (Azure AD) tenant through the Microsoft Graph v1.0 API. Only GET requests are sent; nothing in the tenant is changed. Secrets, passwords and authentication-method details of individual users are never requested. User principal names and application names appear in the report, so treat it as confidential. It reflects the tenant at the time of the scan.',
  scope_description: 'ubel-eid audits one Microsoft Entra ID tenant through Microsoft Graph with the permissions of the identity you give it: Conditional Access and Security Defaults, authentication methods and MFA registration, privileged directory roles (including Privileged Identity Management assignments), application registrations, service principals and OAuth consent, users and guests, tenant-wide authorization settings, federation and synchronisation. It only reads.',
  discovery: 'The tool obtains a Microsoft Graph access token (client secret, client certificate, device code, managed identity, or a token you supply), then reads the tenant through paged GET requests on the v1.0 endpoints. Where Graph refuses a read (a missing permission or licence) the checks that need it are reported as not assessed with the reason and the permission to grant.',
  method_steps: [
    { step: 'Authenticate to Microsoft Graph', detail: 'An access token is acquired with the method you chose. Its claims (tenant, identity, permissions) are described in the report; the token itself is never stored.' },
    { step: 'Collect the tenant configuration', detail: 'Policies, directory roles and their assignments, users, applications, service principals, consent grants and MFA registration are read with read-only, paged Graph calls.' },
    { step: 'Evaluate each check', detail: 'Every check reports passed, failed, not applicable or not assessed (for example a missing permission or licence); a check that could not run is never counted as a pass.' },
    { step: 'Map to frameworks', detail: 'Findings carry NIST SP 800-53, PCI DSS, ISO/IEC 27001, SOC 2, CIS Controls and MITRE ATT&CK references.' },
    { step: 'Compare with the previous scan', detail: 'The Diffs tab lists findings that are new, still present or fixed since the previous report of the same tenant.' },
  ],
  limitations: [
    'Only what Microsoft Graph v1.0 exposes is assessed. Exchange Online, SharePoint / OneDrive and Teams settings, Azure resource (RBAC) permissions, diagnostic-settings / log-retention configuration, per-user legacy MFA state and anything that exists only in the beta API are not covered.',
    'Some data needs a Microsoft Entra ID P1 or P2 licence (sign-in activity, MFA registration reports, Conditional Access, Identity Protection, Privileged Identity Management). Where it is missing the affected checks are reported as not assessed, never as passed.',
    'Conditional Access evaluation is structural: it reads the policies and checks for the presence of well-known baseline policies. It does not simulate sign-ins, so a policy with unusual conditions (locations, device filters, platforms) may be credited more than it deserves.',
    'Directory roles assigned through administrative-unit scope, and role holders reached only through nested role-assignable groups beyond 50 groups, are not evaluated as tenant-wide.',
    'Only one tenant is scanned per run.',
  ],
  glossary: [
    { term: 'Conditional Access', meaning: 'Entra\'s policy engine that decides, per sign-in, whether to require MFA, block or allow access.' },
    { term: 'PIM', meaning: 'Privileged Identity Management: makes privileged role assignments eligible so they must be activated just-in-time.' },
    { term: 'Service principal', meaning: 'The identity an application has inside a tenant; it can hold roles and permissions.' },
    { term: 'Illicit consent grant', meaning: 'An attack where a user or admin is tricked into granting a malicious app access to data.' },
    { term: 'Golden SAML', meaning: 'Forging sign-in tokens with a stolen federation token-signing key.' },
  ],
  areas: {
    'conditional-access': { label: 'Conditional Access', plain: 'Whether MFA is enforced for users and administrators and whether legacy authentication is blocked.', owner: 'Identity / security team' },
    authentication: { label: 'Authentication', plain: 'Authentication methods, MFA registration and password protection.', owner: 'Identity / security team' },
    roles: { label: 'Privileged roles', plain: 'Who holds powerful directory roles, how (permanent vs just-in-time) and whether those identities are safe.', owner: 'Identity / security team' },
    apps: { label: 'Applications & consent', plain: 'Application credentials, Graph permissions, tenant-wide consent and redirect URIs.', owner: 'Application / platform owners' },
    users: { label: 'Users & guests', plain: 'Stale accounts, weak password settings, guests and users flagged as risky.', owner: 'Identity / HR / security teams' },
    tenant: { label: 'Tenant settings', plain: 'User consent, guest access, invitation settings, federation and directory synchronisation.', owner: 'Identity / directory team' },
  },
};
