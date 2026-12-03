# ubel-ad — Active Directory security audit

`ubel-ad` audits **one Active Directory domain** over LDAP and writes a JSON and an HTML report with **diffs against the previous
scan, compliance mapping (NIST, PCI DSS, ISO 27001, SOC 2, CIS, MITRE ATT&CK) and detailed stats** — the same report model as
`ubel-k8s`, `ubel-vm` and `ubel-cloud`.

- **Zero third-party dependencies, no subprocesses.** Node.js built-ins only. The LDAP protocol (BER encoding, filters, paged
  search, StartTLS) is implemented in `ad/lib/` on `node:net` / `node:tls`; `ldapsearch`, PowerShell, the `ActiveDirectory`
  module or any library are never used.
- **Read-only.** The LDAP client implements *no* write operation (no add / modify / delete / modify-DN), so nothing in this tool
  can change the directory. **Passwords, password hashes and LAPS passwords are never requested.** Free-text attributes
  (`description`, `info`) are inspected in memory for password-like text; the text itself is never stored or reported.
- **Honest coverage.** Every check ends as **passed**, **failed**, **not applicable** or **not assessed**. When the account cannot
  read something, the checks that need it are *not assessed* (never a pass) and the run exits `3` unless you pass
  `--allow-partial`.

```powershell
# Windows PowerShell — the password never appears on the command line
$env:UBEL_AD_PASSWORD = Read-Host -AsSecureString "password" | ConvertFrom-SecureString -AsPlainText
ubel-ad --server dc01.corp.example.com --user scanner@corp.example.com --ca-file .\corp-root-ca.pem
```

```bash
ubel-ad --server dc01.corp.example.com --user 'CORP\scanner' --password-file ./pw.txt --ca-file ./corp-root-ca.pem
ubel-ad --domain corp.example.com --user scanner@corp.example.com --password-stdin < ./pw.txt     # DC found through DNS SRV
ubel-ad --server dc01 --starttls --user scanner@corp.example.com --password-file ./pw.txt         # LDAP 389 + StartTLS
ubel-ad --server dc01.corp.example.com --user … --probe-adcs-web                                  # also test CA web enrollment
ubel-ad --list-checks
```

## What you need

| Need | Detail |
|---|---|
| **An account** | Any authenticated domain user can read almost everything the checks use (a dedicated, low-privilege account is best). Nothing needs Domain Admin. If your environment restricts reads (for example hides ACLs or the configuration partition), those checks are *not assessed* and say what was refused. |
| **Network** | TCP **636** (LDAPS) to one domain controller — or **389** with `--starttls`. The LDAP-signing probe also opens a connection to **389** (`--plain-port`). With `--probe-adcs-web`, TCP 80 / 443 to the CA hosts. |
| **Certificate trust** | Node trusts only its built-in CAs. Export your enterprise root CA as Base64 / PEM and pass `--ca-file corp-root-ca.pem` (or set `NODE_EXTRA_CA_CERTS`). Connect with the DC's DNS name as it appears in its certificate. `--insecure-skip-tls-verify` disables verification and is recorded as a coverage note in the report. |
| **Credentials, explicitly** | The bind is a **simple bind** (UPN `user@domain`, `DOMAIN\user`, or a DN) over TLS. Kerberos / NTLM single sign-on of the logged-in Windows session needs the operating system's security provider (SSPI / GSSAPI) and cannot be done with Node's built-ins, so the current session is **not** used. |
| **Node.js** | 18 or newer. |

The password is read from `--password-file` (first line), `--password-stdin` or `$UBEL_AD_PASSWORD`. A `--password` flag does not
exist on purpose: command-line arguments are visible to other users of the machine. Cleartext LDAP (`--plain`) is refused whenever
a password would be sent unless you add `--allow-cleartext`.

A rejected credential stops the run immediately; the tool never retries a failed bind against another domain controller (that
could lock the account out).

## Options

| Option | Meaning |
|---|---|
| `--server <host[:port]>` | Domain controller to query. Default: found through DNS SRV records (`_ldap._tcp.dc._msdcs.<domain>`) for `--domain` / `$USERDNSDOMAIN` |
| `--domain <dns name>` | Domain DNS name, for DC discovery |
| `--port <n>` | Default 636 (LDAPS), 389 (`--starttls`, `--plain`) |
| `--starttls` / `--plain` / `--allow-cleartext` | Transport (see above) |
| `--user <name>` | Bind identity (`$UBEL_AD_USER` also works) |
| `--password-file <file>` / `--password-stdin` | Password sources (or `$UBEL_AD_PASSWORD`) |
| `--anonymous` | Anonymous bind — almost every check is then *not assessed*; useful to test anonymous exposure |
| `--ca-file <pem>[,<pem>]` | Extra trusted CA certificates |
| `--tls-server-name <name>` | Name to verify the certificate against |
| `--insecure-skip-tls-verify` | Do not verify the DC certificate (reported) |
| `--base-dn <dn>` | Naming context to scan (default: the DC's `defaultNamingContext`) |
| `--stale-days <n>` | Inactivity threshold (default 90) |
| `--password-age-days <n>` | Old-password threshold (default 365) |
| `--probe-adcs-web` | Opt in to the AD CS web-enrollment probe (ESC8) |
| `--no-probes` | Skip the anonymous-access and LDAP-signing probes |
| `--plain-port <n>` | Port for the LDAP-signing probe (default 389) |
| `--timeout <seconds>` | Per-request timeout (default 60) |
| common options | `--working-dir`, `--min-severity`, `--fail-on <sev\|none\|N:sev>`, `--only` / `--skip <check ids or areas>`, `--allow-partial`, `--asset-id`, `--list-checks`, `--verbose`, `--quiet` |

## The three probes

The checks read configuration, but three questions are answered better by asking the DC. All three are read-only; two run by
default and are skippable with `--no-probes` (or `--skip ad-ldap-anonymous-access,ad-ldap-signing`).

| Probe | What it does | Visible in the DC's logs |
|---|---|---|
| **Anonymous access** | Opens a separate connection, binds anonymously and tries to read the domain object / list a user. | An anonymous bind / refused search |
| **LDAP signing** | Connects to cleartext LDAP (389) and attempts a simple bind with a **made-up account and a random password** — never your credentials. A DC that requires signing answers *stronger authentication required*; one that does not answers *invalid credentials*, i.e. it evaluated a password received over an unprotected channel. | A failed bind for a non-existent account, and possibly a signing-related audit entry depending on your DC's logging policy |
| **AD CS web enrollment** (opt-in) | `GET /certsrv/` on each CA host over HTTP and HTTPS, without authenticating, to see whether NTLM is offered over plain HTTP (the ESC8 relay precondition). HTTPS is only noted: whether Extended Protection is enforced cannot be read without authenticating. | Two web requests per CA |

## What is collected

All with paged, read-only searches under the domain naming context, plus the configuration and schema partitions:

- the RootDSE (functional levels, naming contexts), the **domain object** (password policy, MachineAccountQuota, `gPLink`, its ACL),
- **users** and **computers** — only the attributes the checks need (flags, SPNs, last-logon / password-set times, delegation settings,
  SID history, operating system, LAPS *expiry* timestamps). `userPassword`, `unixUserPassword` and `msSFU30Password` are requested only to
  learn whether they are *readable*; their values are discarded,
- **privileged groups** (Domain / Enterprise / Schema Admins, Administrators, the operator groups, Domain Controllers, DnsAdmins, Protected
  Users …) and their **nested members**, resolved by the domain controller (`LDAP_MATCHING_RULE_IN_CHAIN`),
- trusts, fine-grained password policies, Group Policy objects and their ACLs, AdminSDHolder, `dSHeuristics`, the Recycle Bin feature,
- AD CS enrollment services and certificate templates (with ACLs) and the LAPS schema extensions.

The report names accounts, groups and computers (it has to, to be actionable), so treat it as confidential.

## Reports

`ubel-ad` writes `latest.ad.json` and `latest.ad.html` into `<working-dir>/.ubel/reports/` and a timestamped `….ad.zip` bundle into the
per-asset history, exactly like the other UBEL scanners. The report's `asset_type` is **`ad`** and its report id is
`UBEL-ad-{asset_uuid_hash}-{uuid}`. The Diffs tab compares with the previous report of the **same domain**.

Exit codes: `0` — gate passed and every applicable check was evaluated · `2` — the `--fail-on` gate tripped, or bad arguments · `3` —
some check could not be evaluated (see *not assessed*); `--allow-partial` accepts it.

**One finding per object.** The canonical JSON (`scan_family: identity`) does not lump accounts into one finding. Every stale user, stale
computer, computer without LAPS or on an unsupported OS, old password, member of Schema Admins / Enterprise Admins / DnsAdmins / an operator
group is a finding of its own and an inventory entry (`ad_user`, `ad_computer`, …) under the domain, so it can be triaged and closed one by
one. A finding about a group, GPO, template, trust or the domain's settings stays one finding on that object; count thresholds (for example
the number of Domain Admins) stay one finding on the domain. Bulk checks are capped at 500 objects per check; the report says how many were
suppressed. `finding_id` is derived from the check and the object, so the same account keeps its id across scans.

## Compliance mapping

Findings carry control references from the shared compliance layer (`sca/compliance_mappings.js`): NIST SP 800-53 (AC-6, IA-2 / IA-5 …), PCI DSS
(Req. 7 / 8), ISO/IEC 27001 (A.8.2 privileged access rights, A.8.5 secure authentication …), SOC 2, CIS Controls v8 and OWASP, plus the **MITRE
ATT&CK** technique each check relates to (T1558.003 Kerberoasting, T1003.006 DCSync, T1649 certificate forgery …).

## What it checks

The severity shown is the check's base severity; a finding can be escalated (for example Kerberoasting of a *privileged* account, a
GPO linked to the domain root, an AD CS template that is published) or reduced (a template that is not published).

### Domain & forest (`domain`)

Functional levels, MachineAccountQuota, Recycle Bin and the operating system of domain controllers.

| Check | Severity | What it flags |
|---|---|---|
| `ad-domain-functional-level` | medium | Domain or forest functional level is outdated |
| `ad-domain-machine-account-quota` | medium | Any authenticated user can add computers to the domain (MachineAccountQuota > 0) |
| `ad-domain-recycle-bin` | low | AD Recycle Bin is not enabled |
| `ad-domain-dc-unsupported-os` | high | Domain controller runs an operating system that is out of (or nearly out of) support |

### LDAP configuration (`ldap`)

Anonymous access, LDAP signing and the domain controller's certificate.

| Check | Severity | What it flags |
|---|---|---|
| `ad-ldap-anonymous-access` | high | Anonymous LDAP access to directory data is allowed |
| `ad-ldap-signing` | high | Domain controller does not require LDAP signing |
| `ad-ldap-certificate` | medium | The domain controller's LDAPS certificate has a problem |

### Password policy (`password`)

Length, complexity, lockout and history of the default and fine-grained password policies.

| Check | Severity | What it flags |
|---|---|---|
| `ad-pwd-min-length` | medium | Minimum password length is too short |
| `ad-pwd-complexity` | medium | Password complexity is not enforced |
| `ad-pwd-reversible-encryption` | high | Passwords are stored with reversible encryption |
| `ad-pwd-lockout` | high | Account lockout is disabled or too permissive |
| `ad-pwd-history` | low | Password history is short |

### Accounts (`accounts`)

User and computer account hygiene: password flags, stale and unsupported systems, SID history, LAPS.

| Check | Severity | What it flags |
|---|---|---|
| `ad-user-passwd-notreqd` | high | Account does not require a password (PASSWD_NOTREQD) |
| `ad-user-pwd-never-expires` | medium | Password is set never to expire |
| `ad-user-reversible-encryption` | high | Account stores its password with reversible encryption |
| `ad-user-des-only` | high | Account is restricted to DES Kerberos encryption |
| `ad-user-cleartext-password-attribute` | critical | A password-like attribute (userPassword / unixUserPassword / msSFU30Password) is readable |
| `ad-user-password-in-description` | high | The description or notes of an account appear to contain a password |
| `ad-user-stale` | low | Enabled user accounts have not signed in for a long time |
| `ad-user-old-password` | low | Enabled accounts have an old password |
| `ad-guest-account-enabled` | medium | The built-in Guest account is enabled |
| `ad-sid-history` | medium | Account carries SID history |
| `ad-computer-stale` | low | Enabled computer accounts have not been used for a long time |
| `ad-computer-unsupported-os` | high | Computers run an operating system that is out of support |
| `ad-computer-pre2k` | medium | Computer accounts have never had a password set (pre-Windows 2000 style) |
| `ad-laps-not-deployed` | high | LAPS is not deployed (no LAPS schema extension) |
| `ad-computer-no-laps` | medium | Computers are not managed by LAPS |

### Kerberos & delegation (`kerberos`)

Accounts exposed to roasting, delegation settings and the krbtgt key.

| Check | Severity | What it flags |
|---|---|---|
| `ad-krbtgt-password-age` | medium | The krbtgt password has not been changed for a long time |
| `ad-kerberos-asrep-roastable` | high | Account does not require Kerberos pre-authentication (AS-REP roasting) |
| `ad-kerberos-kerberoastable` | medium | User account with a Service Principal Name (Kerberoasting) |
| `ad-delegation-unconstrained` | high | Unconstrained Kerberos delegation |
| `ad-delegation-constrained` | medium | Risky constrained Kerberos delegation |
| `ad-delegation-rbcd-dc` | high | Resource-based constrained delegation is configured on a domain controller |

### Privileged access (`privileged`)

Membership and protection of Domain Admins, Enterprise Admins, operators and other powerful groups.

| Check | Severity | What it flags |
|---|---|---|
| `ad-priv-domain-admins-count` | medium | Too many accounts in Domain Admins |
| `ad-priv-schema-admins` | medium | Schema Admins is not empty |
| `ad-priv-enterprise-admins` | medium | Enterprise Admins contains accounts besides the built-in Administrator |
| `ad-priv-operator-groups` | medium | Legacy operator groups have members |
| `ad-priv-dnsadmins` | medium | DnsAdmins has members |
| `ad-priv-not-sensitive` | medium | Privileged accounts can be delegated |
| `ad-priv-not-protected-users` | low | Privileged accounts are not in Protected Users |
| `ad-priv-admincount-orphans` | medium | Accounts keep adminCount=1 after leaving privileged groups |
| `ad-priv-stale` | medium | Privileged accounts have not been used for a long time |

### Permissions (ACLs) (`acl`)

Who can replicate secrets, change the domain object, AdminSDHolder, privileged groups and Group Policy.

| Check | Severity | What it flags |
|---|---|---|
| `ad-acl-dcsync` | critical | Non-default principal can replicate directory secrets (DCSync rights) |
| `ad-acl-domain-root` | critical | Non-default principal has powerful rights on the domain object |
| `ad-acl-adminsdholder` | critical | Non-default principal controls the AdminSDHolder object |
| `ad-acl-privileged-groups` | critical | Non-default principal can change a privileged group |
| `ad-acl-gpo-write` | high | Non-administrators can modify a Group Policy object |

### Trusts (`trust`)

Trust relationships with other domains and forests and whether SID filtering is on.

| Check | Severity | What it flags |
|---|---|---|
| `ad-trust-no-sid-filtering` | high | External trust without SID filtering |
| `ad-trust-inventory` | info | Trust relationship |

### Certificate Services (`adcs`)

AD CS templates and enrolment endpoints that allow privilege escalation.

| Check | Severity | What it flags |
|---|---|---|
| `ad-adcs-esc1` | critical | Certificate template lets low-privileged users request a certificate for any identity (ESC1) |
| `ad-adcs-esc2` | high | Certificate template has an Any Purpose / no EKU and broad enrolment (ESC2) |
| `ad-adcs-esc3` | high | Certificate template grants the Certificate Request Agent EKU to broad groups (ESC3) |
| `ad-adcs-esc4` | critical | Non-default principal can modify a certificate template (ESC4) |
| `ad-adcs-esc8-web-enrollment` | high | CA web enrollment accepts NTLM over plain HTTP (ESC8) |

## What is NOT covered

These need protocols other than LDAP and cannot be done with Node's built-ins alone, so they are out of scope — the tool does not guess:

| Not covered | Why |
|---|---|
| **GPP passwords / `cpassword`, GPO settings** (SYSVOL) | SYSVOL is an SMB share |
| **SMB signing, NTLM settings (`LmCompatibilityLevel`), Print Spooler / coercion exposure on DCs** | SMB / RPC / registry |
| **Zerologon and other patch-level checks** | MS-NRPC (RPC) |
| **LDAP channel binding policy** | Only observable with a SASL bind that carries a channel-binding token |
| **AD CS ESC6 / ESC7** (CA flags, CA permissions), ESC9+ | Stored in the CA's registry / RPC interface, not in AD |
| **Local administrator membership, sessions, replication health** | SAMR / RPC / DRS |
| **Kerberos / NTLM single sign-on** | Needs SSPI / GSSAPI |

## Limits worth knowing

- **One domain per run.** Enterprise Admins and Schema Admins live in the forest root domain; scanning a child domain marks those two checks *not applicable* — run the tool against a DC of the root domain too.
- **Size.** Users and computers are read in full (paged, 1000 per page) and held in memory. A 100,000-account domain needs a few hundred MB and a few minutes; plan accordingly.
- **Last-logon checks** use `lastLogonTimestamp`, which replicates with a delay of up to 14 days, hence the 90-day default.
- **ACLs.** Only allowing entries that apply to the object itself are evaluated; deny entries and group-membership effects are not simulated, so a listed principal means "holds an allowing entry", not "proven exploitable".
- **LAPS.** If the scanning account cannot read the LAPS expiry attributes, "LAPS not rolled out" cannot be told apart from "not readable"; in that case the check is *not assessed* rather than flagging every machine.
- **Unsupported OS.** Paid Extended Security Updates cannot be detected from the directory; findings say so.
- The tool was validated against OpenLDAP and an in-memory Active-Directory-shaped test server, not against a live Windows domain controller in every configuration. Review the first report against what you know of your domain, and report mismatches.
