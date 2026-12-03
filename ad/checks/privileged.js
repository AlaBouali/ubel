'use strict';
import { rule, ageDays, list, scopeOf, userRes, memberRes, group, tier0Set, privilegedSet, UAC } from './util.js';
import { na, unassessed } from '../../vm/lib/engine.js';

const enabledMembers = (g) => (g.members || []).filter((m) => m.type === 'user' && !(m.uac & UAC.ACCOUNTDISABLE));
const names = (ms) => list(ms.map((m) => m.sam));

export default [
  rule({
    id: 'ad-priv-domain-admins-count', area: 'privileged', severity: 'medium', title: 'Too many accounts in Domain Admins',
    description: 'Every Domain Admin is a full-compromise account. The more there are, the more credentials an attacker can target and the harder they are to monitor.',
    remediation: 'Keep Domain Admins to a handful of named, dedicated administrative accounts (fewer than 5), remove service and day-to-day accounts, and use delegated, least-privilege roles for routine tasks.',
    evaluate(inv) {
      const g = group(inv, 'domain_admins');
      if (!g || g.missing) return unassessed('the Domain Admins group was not found');
      const m = enabledMembers(g);
      return m.length > 5 ? [{ resource: `group/${g.name}`, scope: scopeOf(inv), detail: `${m.length} enabled accounts are members (directly or through nested groups): ${names(m)}.` }] : [];
    },
  }),
  rule({
    id: 'ad-priv-schema-admins', area: 'privileged', severity: 'medium', title: 'Schema Admins is not empty',
    description: 'Schema Admins can change the forest schema, which is rarely needed and can plant forest-wide backdoors. The group should be empty except while a schema change is under way.',
    remediation: 'Remove all members from Schema Admins and add an account only for the duration of an approved schema change.',
    evaluate(inv) {
      const g = group(inv, 'schema_admins');
      if (!g) return unassessed('the Schema Admins group was not found');
      if (g.skipped) return na(`Schema Admins ${g.skipped}; scan a domain controller of ${inv.d.forestDns}`);
      return enabledMembers(g).map((m) => ({ resource: memberRes(m), scope: scopeOf(inv), detail: `${m.sam} is a member of ${g.name}.` }));   // one finding per member
    },
  }),
  rule({
    id: 'ad-priv-enterprise-admins', area: 'privileged', severity: 'medium', title: 'Enterprise Admins contains accounts besides the built-in Administrator',
    description: 'Enterprise Admins has full control of every domain in the forest. Day-to-day membership multiplies the accounts whose theft means loss of the whole forest.',
    remediation: 'Keep Enterprise Admins empty apart from the built-in Administrator (kept as a break-glass account) and add accounts only temporarily.',
    evaluate(inv) {
      const g = group(inv, 'enterprise_admins');
      if (!g) return unassessed('the Enterprise Admins group was not found');
      if (g.skipped) return na(`Enterprise Admins ${g.skipped}; scan a domain controller of ${inv.d.forestDns}`);
      const m = enabledMembers(g).filter((x) => !/-500$/.test(x.sid || ''));
      return m.map((x) => ({ resource: memberRes(x), scope: scopeOf(inv), detail: `${x.sam} is a member of ${g.name}.` }));   // one finding per member
    },
  }),
  rule({
    id: 'ad-priv-operator-groups', area: 'privileged', severity: 'medium', title: 'Legacy operator groups have members',
    description: 'Account, Server, Print and Backup Operators carry implicit rights that reach domain controllers (log on locally, back up and restore files, load drivers, reset passwords). They are a well-known privilege-escalation path and should not be used.',
    remediation: 'Remove all members and delegate the specific task (password resets, printer management, backups) with a purpose-built role or tool.',
    evaluate(inv) {
      const by = new Map();   // one finding per member, whichever operator groups it is in
      for (const key of ['account_operators', 'server_operators', 'print_operators', 'backup_operators']) {
        const g = group(inv, key);
        if (!g || g.missing) continue;
        for (const m of (g.members || []).filter((x) => x.type !== 'group')) {
          const r = memberRes(m);
          if (!by.has(r)) by.set(r, { sam: m.sam, groups: [] });
          by.get(r).groups.push(g.name);
        }
      }
      return [...by].map(([resource, v]) => ({ resource, scope: scopeOf(inv), detail: `${v.sam} is a member of ${list(v.groups)}.` }));
    },
  }),
  rule({
    id: 'ad-priv-dnsadmins', area: 'privileged', severity: 'medium', title: 'DnsAdmins has members',
    description: 'Members of DnsAdmins can make the DNS service (usually running on domain controllers as SYSTEM) load an arbitrary DLL, which is a direct path to domain compromise.',
    remediation: 'Empty DnsAdmins, or restrict it to a minimal set of tier-0 accounts, and monitor changes to the group and to the DNS server\'s ServerLevelPluginDll.',
    evaluate(inv) {
      const g = group(inv, 'dnsadmins');
      if (!g || g.missing) return [];
      return (g.members || []).filter((x) => x.type !== 'group').map((m) => ({ resource: memberRes(m), scope: scopeOf(inv), detail: `${m.sam} is a member of ${g.name}.` }));   // one finding per member
    },
  }),
  rule({
    id: 'ad-priv-not-sensitive', area: 'privileged', severity: 'medium', title: 'Privileged accounts can be delegated',
    description: 'A privileged account that is not marked "Account is sensitive and cannot be delegated" can have its identity forwarded through Kerberos delegation, so compromising any delegating server exposes it.',
    remediation: 'Set "Account is sensitive and cannot be delegated" (0x100000) on all privileged accounts, or put them in Protected Users.',
    cap: 200,
    evaluate(inv) {
      const t0 = tier0Set(inv);
      return inv.get('users').filter((u) => u.enabled && t0.has(u.dn.toLowerCase()) && !(u.uac & UAC.NOT_DELEGATED)).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} is a tier-0 account and is not marked sensitive.` }));
    },
  }),
  rule({
    id: 'ad-priv-not-protected-users', area: 'privileged', severity: 'low', title: 'Privileged accounts are not in Protected Users',
    description: 'Protected Users blocks NTLM, DES / RC4, unconstrained delegation and long-lived TGTs for its members, shrinking what a stolen credential is worth.',
    remediation: 'Add tier-0 accounts (not service accounts or computers) to Protected Users, after testing that they do not rely on NTLM or delegation.',
    cap: 200,
    evaluate(inv) {
      const pu = group(inv, 'protected_users');
      if (!pu || pu.missing) return na('the Protected Users group does not exist (domain functional level below Windows Server 2012 R2)');
      const inPu = new Set((pu.members || []).map((m) => m.dn.toLowerCase()));
      const t0 = tier0Set(inv);
      return inv.get('users').filter((u) => u.enabled && t0.has(u.dn.toLowerCase()) && !inPu.has(u.dn.toLowerCase()) && u.rid !== 500).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} is a tier-0 account outside Protected Users.` }));
    },
  }),
  rule({
    id: 'ad-priv-admincount-orphans', area: 'privileged', severity: 'medium', title: 'Accounts keep adminCount=1 after leaving privileged groups',
    description: 'AdminSDHolder stamps adminCount=1 and a locked-down ACL on members of protected groups, and never removes it when they leave. Such "orphans" keep inheritance disabled (hiding them from normal delegation and monitoring) and are also how attackers hide a backdoored account.',
    remediation: 'Confirm the account should not be privileged, then clear adminCount and re-enable ACL inheritance on the object.',
    cap: 200,
    evaluate(inv) {
      const prot = privilegedSet(inv);
      return inv.get('users').filter((u) => u.adminCount === 1 && u.rid !== 502 && !prot.has(u.dn.toLowerCase())).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} has adminCount=1 but is not a member of any protected group${u.enabled ? '' : ' (disabled)'}.` }));
    },
  }),
  rule({
    id: 'ad-priv-stale', area: 'privileged', severity: 'medium', title: 'Privileged accounts have not been used for a long time',
    description: 'An unused privileged account is pure risk: nobody notices its misuse, and its password is probably old.',
    remediation: 'Disable or remove privileged accounts that are not used; give administrators just-in-time elevation instead of standing membership.',
    evaluate(inv) {
      const t0 = tier0Set(inv);
      const limit = inv.options.staleDays;
      return inv.get('users').filter((u) => u.enabled && t0.has(u.dn.toLowerCase()) && u.rid !== 502 && (u.lastLogon ? ageDays(u.lastLogon, inv.now) > limit : (u.created && ageDays(u.created, inv.now) > limit))).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: u.lastLogon ? `${u.sam} last logged on ${Math.floor(ageDays(u.lastLogon, inv.now))} days ago.` : `${u.sam} has never logged on.` }));
    },
  }),
];
