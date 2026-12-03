# ubel-eid — Microsoft Entra ID security audit

`ubel-eid` audits **one Microsoft Entra ID (Azure AD) tenant** through the Microsoft Graph v1.0 API and writes a JSON and an HTML
report with **diffs against the previous scan, compliance mapping (NIST, PCI DSS, ISO 27001, SOC 2, CIS, MITRE ATT&CK) and detailed
stats** — the same report model as `ubel-ad`, `ubel-k8s`, `ubel-vm` and `ubel-cloud`.

- **Zero third-party dependencies, no subprocesses.** Node.js built-ins only: HTTPS through `fetch`, the OAuth 2.0 flows and the
  certificate-signed client assertion through `node:crypto`. The Azure CLI, PowerShell, the Microsoft Graph SDK and MSAL are never used.
- **Read-only.** The Graph client sends `GET` requests only (it has no method that can send anything else), follows `@odata.nextLink`
  only while it stays on the Graph host (the token can never be sent elsewhere), and retries throttling politely.
- **Honest coverage.** Every check ends as **passed**, **failed**, **not applicable** or **not assessed**. A missing permission or
  licence turns the affected checks into *not assessed* — with the reason and the permission to grant — never into a pass; the run
  then exits `3` unless you pass `--allow-partial`.

```powershell
# Windows PowerShell: app registration with a client secret kept in a file
ubel-eid --tenant 11111111-2222-3333-4444-555555555555 --client-id 22222222-3333-4444-5555-666666666666 --client-secret-file .\secret.txt

# or the environment
$env:AZURE_TENANT_ID = '…'; $env:AZURE_CLIENT_ID = '…'; $env:AZURE_CLIENT_SECRET = '…'
ubel-eid
```

```bash
ubel-eid --tenant contoso.onmicrosoft.com --client-id <app-id> --client-cert ./scanner.pem        # certificate (PEM with key)
ubel-eid --tenant <tenant-id> --client-id <app-id> --device-code                                  # sign in as an administrator
az account get-access-token --resource-type ms-graph --query accessToken -o tsv > token.txt    # PowerShell: ... | Set-Content token.txt
ubel-eid --access-token-file token.txt                                                          # then delete token.txt
ubel-eid --managed-identity                                                                       # on an Azure VM / App Service
ubel-eid --cloud usgov --tenant … --client-id … --client-secret-file …                            # national clouds
ubel-eid --list-checks
```

## Signing in

| Method | Flags | Notes |
|---|---|---|
| **Client secret** | `--tenant`, `--client-id`, secret from `--client-secret-file`, `$AZURE_CLIENT_SECRET` or `$EID_CLIENT_SECRET` | Application permissions. There is no `--client-secret` flag on purpose (command lines are visible to other users). |
| **Client certificate** | `--tenant`, `--client-id`, `--client-cert <pem>` [`--client-key <pem>`] | Signs an RS256 client assertion (RFC 7523) with `node:crypto`. Unencrypted RSA PEM only; PFX / PKCS#12 and encrypted keys are not supported — convert with `openssl pkcs12 -nodes`. |
| **Device code** | `--tenant`, `--client-id`, `--device-code` | Delegated sign-in as a person. The tool prints a URL and a code (to stderr) and polls; **it never starts a browser**. The application must allow public client flows and the person needs a role such as **Global Reader**. |
| **Managed identity** | `--managed-identity` [`--managed-identity-client-id`] | Azure VM, App Service / Functions, Container Apps. |
| **Your own token** | `--access-token-file <file>` or `$EID_ACCESS_TOKEN` | A Graph access token you obtained elsewhere. |

Order of precedence when several are given: token → certificate → secret → device code → managed identity. National clouds:
`--cloud global` (default), `usgov`, `usgovdod`, `china`. The access token itself is never stored in a report; its claims (identity,
tenant, granted permissions) are summarised in the report's *target* section.

## Permissions

Grant these **Microsoft Graph application permissions** (with admin consent) to the app registration — or sign in (device code) as an
administrator with the **Global Reader** role. All of them are read-only.

| Permission | Used for |
|---|---|
| `Policy.Read.All` | Conditional Access, Security Defaults, authorization policy, authentication methods policy |
| `Directory.Read.All` | organization, domains, directory settings (password protection), consent grants, members of role-assigned groups |
| `User.Read.All` | users, guests, password policies |
| `Application.Read.All` | app registrations, service principals, application permissions granted on Graph |
| `RoleManagement.Read.Directory` | directory roles and assignments, PIM schedules |
| `AuditLog.Read.All` | **sign-in activity** and **MFA registration** reports |
| `IdentityRiskyUser.Read.All` | *(optional)* Identity Protection risky users |

Some APIs also need a **licence**: sign-in activity, MFA registration reports, Conditional Access and Identity Protection need Microsoft
Entra ID P1 / P2, and PIM schedules need P2 / Governance. Without it the affected checks are *not assessed* and the report says why;
the tool does **not** treat "no data" as "nobody signed in".

## Options

| Option | Meaning |
|---|---|
| `--tenant`, `--client-id`, `--client-secret-file`, `--client-cert`, `--client-key`, `--device-code`, `--managed-identity`, `--managed-identity-client-id`, `--access-token-file` | Sign-in (see above) |
| `--cloud <name>` | `global`, `usgov`, `usgovdod`, `china` |
| `--stale-days <n>` | Inactivity threshold for members (default 90) |
| `--guest-stale-days <n>` | Inactivity threshold for guests (default 180) |
| `--timeout <seconds>` | Per-request timeout (default 60) |
| common options | `--working-dir`, `--min-severity`, `--fail-on <sev\|none\|N:sev>`, `--only` / `--skip <check ids or areas>`, `--allow-partial`, `--asset-id`, `--list-checks`, `--verbose`, `--quiet` |

## Reports

`ubel-eid` writes `latest.eid.json` and `latest.eid.html` into `<working-dir>/.ubel/reports/` and a timestamped `….eid.zip` bundle into the
per-asset history. The report's `asset_type` is **`eid`** and its report id is `UBEL-eid-{asset_uuid_hash}-{uuid}`. The Diffs tab
compares with the previous report of the **same tenant**. The report contains user principal names and application names — treat it as
confidential. Authentication-method details of individual users, secrets and tokens are never requested or stored.

Exit codes: `0` — gate passed and every applicable check was evaluated · `2` — the `--fail-on` gate tripped, or bad arguments · `3` —
some check could not be evaluated; `--allow-partial` accepts it.

**One finding per object.** The canonical JSON (`scan_family: identity`) does not lump users into one finding. Every stale user, stale guest,
user without MFA registration, risky user, permanent role assignee (user or application) and every administrator role not covered by an MFA
Conditional Access policy is a finding of its own and an inventory entry (`entra_user`, `entra_application`, `entra_directory_role`, …)
under the tenant, so it can be triaged and closed one by one. A finding about a policy, a setting or the tenant as a whole stays one finding;
count thresholds (for example the number of Global Administrators) stay one finding on the tenant. Bulk checks are capped at 500 objects
per check; the report says how many were suppressed. `finding_id` uses the tenant id, not its name, so it survives a rename.

## Compliance mapping

Findings carry control references from the shared compliance layer (`sca/compliance_mappings.js`): NIST SP 800-53 (IA-2 / IA-5, AC-6 …), PCI DSS
(Req. 7 / 8), ISO/IEC 27001 (A.8.2, A.8.5 …), SOC 2, CIS Controls v8 and OWASP, plus the **MITRE ATT&CK** technique each check relates to
(T1078.004 cloud accounts, T1528 application access tokens, T1606.002 SAML forgery …).

## What it checks

The severity shown is the check's base severity; a finding can be escalated (for example an administrator **without MFA who is a Global
Administrator**, a Global Administrator who is a guest, a Graph permission that allows a role takeover) or reduced.

### Conditional Access (`conditional-access`)

Whether MFA is enforced for users and administrators and whether legacy authentication is blocked.

| Check | Severity | What it flags |
|---|---|---|
| `eid-baseline-no-mfa-enforcement` | high | MFA is not enforced for the tenant (no Security Defaults and no all-users MFA policy) |
| `eid-ca-mfa-all-users` | high | No Conditional Access policy requires MFA for all users |
| `eid-ca-mfa-admins` | high | Administrator roles in use are not covered by an MFA policy |
| `eid-ca-block-legacy-auth` | high | Legacy authentication is not blocked |
| `eid-ca-report-only` | low | Conditional Access policy is only in report-only mode |
| `eid-ca-excluded-users` | medium | MFA / block policy excludes many individual users or groups |

### Authentication (`authentication`)

Authentication methods, MFA registration and password protection.

| Check | Severity | What it flags |
|---|---|---|
| `eid-authmethod-weak-methods` | low | SMS or voice call is enabled as an authentication method |
| `eid-authmethod-tap-reusable` | low | Temporary Access Pass can be used more than once |
| `eid-mfa-admins-not-registered` | high | Administrators have not registered for MFA |
| `eid-mfa-users-not-registered` | medium | Users have not registered for MFA |
| `eid-password-protection` | medium | Password protection is weakened (banned-password check off or lockout too lenient) |

### Privileged roles (`roles`)

Who holds powerful directory roles, how (permanent vs just-in-time) and whether those identities are safe.

| Check | Severity | What it flags |
|---|---|---|
| `eid-role-global-admin-count` | medium | Number of Global Administrators is outside the recommended range |
| `eid-role-permanent-assignments` | medium | Privileged roles are assigned permanently instead of just-in-time |
| `eid-role-guest-privileged` | high | Guest (external) accounts hold directory roles |
| `eid-role-synced-privileged` | high | Privileged roles are held by accounts synchronised from on-premises Active Directory |
| `eid-role-service-principal-privileged` | medium | Applications hold directory roles |
| `eid-role-stale-privileged` | medium | Disabled or inactive accounts still hold privileged roles |

### Applications & consent (`apps`)

Application credentials, Graph permissions, tenant-wide consent and redirect URIs.

| Check | Severity | What it flags |
|---|---|---|
| `eid-app-credentials-expired` | low | Application credentials are expired or about to expire |
| `eid-app-long-lived-secret` | low | Application client secret has a very long lifetime |
| `eid-app-dangerous-permissions` | high | Applications hold dangerous Microsoft Graph application permissions |
| `eid-app-tenant-wide-consent` | medium | Tenant-wide consent was granted for sensitive delegated permissions |
| `eid-app-insecure-redirect` | medium | Application has insecure or wildcard redirect URIs |
| `eid-app-implicit-flow` | low | Application enables the implicit grant flow |

### Users & guests (`users`)

Stale accounts, weak password settings, guests and users flagged as risky.

| Check | Severity | What it flags |
|---|---|---|
| `eid-user-stale` | low | Enabled member accounts have not signed in for a long time |
| `eid-user-strong-password-disabled` | medium | Accounts are exempt from strong-password requirements (DisableStrongPassword) |
| `eid-guest-stale` | low | Guest accounts are pending, never used or inactive |
| `eid-risky-users` | high | Users are flagged as at risk or compromised by Identity Protection |

### Tenant settings (`tenant`)

User consent, guest access, invitation settings, federation and directory synchronisation.

| Check | Severity | What it flags |
|---|---|---|
| `eid-authz-user-consent` | high | Users may consent to any application (legacy user consent setting) |
| `eid-authz-guest-access` | medium | Guest users have the same directory access as members |
| `eid-authz-guest-invite` | low | Anyone, including guests and outsiders, can invite external users |
| `eid-authz-user-create-apps` | low | Users can register applications |
| `eid-authz-email-join` | medium | Email-verified users can join the tenant on their own |
| `eid-authz-msol-powershell` | low | The legacy MSOnline PowerShell module is not blocked |
| `eid-domain-federated` | info | Domain uses federated authentication (AD FS or third-party IdP) |
| `eid-sync-stale` | medium | Directory synchronisation from on-premises has stopped |

## Limits worth knowing

- **Only Microsoft Graph v1.0.** Exchange Online, SharePoint / OneDrive and Teams settings, Azure resource (RBAC) permissions, log-retention /
  diagnostic settings, per-user legacy MFA state and anything that exists only in the beta API are **not covered**. Beta endpoints are
  deliberately not used because they can change without notice.
- **Conditional Access is evaluated structurally.** The tool looks for the well-known baseline policies (MFA for all users, MFA for the roles
  in use, legacy authentication blocked) and for risky exclusions. It does not simulate sign-ins; a policy with unusual locations, device
  filters or platform conditions may be credited more than it deserves, and an equivalent protection built differently may not be recognised.
- **Role holders.** Assignments scoped to an administrative unit are not tenant-wide and are not counted. Members of role-assigned groups are
  expanded (up to 50 groups; nested groups are resolved by Graph with `transitiveMembers`).
- **Application permissions** are judged against a curated list of Graph permissions that allow tenant takeover or access to all mail / files /
  directory data. Microsoft's own first-party applications are skipped. The list is a judgement, not a complete catalogue.
- **Size.** Users, applications and service principals are read in full (paged); very large tenants take minutes and Graph may throttle (retried).
- The tool was validated against a local simulation of the Entra sign-in and Graph endpoints (including real signature verification of the
  certificate assertion), not against a live tenant in every configuration. Review the first report against what you know of your tenant, and
  report mismatches.
