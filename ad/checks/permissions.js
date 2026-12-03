'use strict';
import { rule, scopeOf, domainRes } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';
import { riskyPrincipals, replicationRights } from '../lib/acl.js';
import { ridOf } from '../lib/sd.js';

const nameList = (inv, sids) => sids.map((s) => inv.nameOf(s)).join(', ');
const fmt = (inv, p) => `${inv.nameOf(p.sid)} (${p.rights.join(', ')})`;
const isReplicaDefault = (inv) => (sid) => inv.isDefaultAdminSid(sid) || (/^S-1-5-21-/.test(sid || '') && [498, 516].includes(ridOf(sid)));
const syncAccount = (name) => /(^|\\)(MSOL_|AAD_|AzureADConnect|ADSync)/i.test(name || '');

export default [
  rule({
    id: 'ad-acl-dcsync', area: 'acl', severity: 'critical', title: 'Non-default principal can replicate directory secrets (DCSync rights)',
    description: 'The rights "Replicating Directory Changes" and "Replicating Directory Changes All" on the domain object let a principal ask a domain controller for any account\'s password hashes, including krbtgt, exactly like another DC would. Only domain controllers and a few administrative groups should hold them.',
    remediation: 'Remove the replication rights from the listed principals (ADSI Edit / dsacls on the domain root). If the principal is an Entra Connect (MSOL_) account, confirm it is the legitimate one and treat it as a tier-0 asset.',
    evaluate(inv) {
      const d = inv.get('domain');
      if (!d.sd) return unassessed('the domain object\'s security descriptor was not readable');
      const { dcsync, partial } = replicationRights(d.sd, isReplicaDefault(inv));
      const out = [];
      for (const sid of dcsync) { const n = inv.nameOf(sid); out.push({ resource: `principal/${n}`, scope: scopeOf(inv), severity: syncAccount(n) ? 'medium' : 'critical', detail: `${n} holds both replication rights on the domain root (DCSync)${syncAccount(n) ? '; this looks like a directory-synchronisation account — verify it is expected' : ''}.` }); }
      for (const sid of partial) { const n = inv.nameOf(sid); out.push({ resource: `principal/${n}`, scope: scopeOf(inv), severity: 'high', detail: `${n} holds one of the two replication rights on the domain root.` }); }
      return out;
    },
  }),
  rule({
    id: 'ad-acl-domain-root', area: 'acl', severity: 'critical', title: 'Non-default principal has powerful rights on the domain object',
    description: 'Full control, WriteDacl, WriteOwner, write-all-properties or all-extended-rights on the domain root lets a principal grant itself any permission in the domain (for example DCSync or control of every account).',
    remediation: 'Remove the entries (or the ownership) from the domain object and investigate how they were added; this is a common persistence technique.',
    evaluate(inv) {
      const d = inv.get('domain');
      if (!d.sd) return unassessed('the domain object\'s security descriptor was not readable');
      const found = riskyPrincipals(d.sd, isReplicaDefault(inv)).map((p) => ({ ...p, rights: p.rights.filter((r) => !r.startsWith('DS-Replication')) })).filter((p) => p.rights.length);
      return found.map((p) => ({ resource: `principal/${inv.nameOf(p.sid)}`, scope: scopeOf(inv), detail: `${fmt(inv, p)} on ${inv.d.baseDn}.` }));
    },
  }),
  rule({
    id: 'ad-acl-adminsdholder', area: 'acl', severity: 'critical', title: 'Non-default principal controls the AdminSDHolder object',
    description: 'SDProp copies the AdminSDHolder ACL onto every privileged account and group every hour. An extra entry there is a stealthy, self-healing backdoor to all of them.',
    remediation: 'Remove the entries from CN=AdminSDHolder,CN=System and review who made the change.',
    evaluate(inv) {
      const a = inv.get('adminSdHolder');
      if (!a || !a.sd) return unassessed('the AdminSDHolder security descriptor was not readable');
      return riskyPrincipals(a.sd, (s) => inv.isDefaultAdminSid(s)).map((p) => ({ resource: `principal/${inv.nameOf(p.sid)}`, scope: scopeOf(inv), detail: `${fmt(inv, p)} on AdminSDHolder.` }));
    },
  }),
  rule({
    id: 'ad-acl-privileged-groups', area: 'acl', severity: 'critical', title: 'Non-default principal can change a privileged group',
    description: 'A principal that can write the member attribute, add itself, or change permissions or ownership of Domain Admins, Administrators or another protected group can make itself an administrator.',
    remediation: 'Remove the entry from the group\'s ACL (and from AdminSDHolder if it comes from there) and review recent membership changes.',
    evaluate(inv) {
      const out = [];
      let any = false;
      for (const g of inv.get('privGroups')) {
        if (!g.protected || !g.sd) continue;
        any = true;
        const risky = riskyPrincipals(g.sd, (s) => inv.isDefaultAdminSid(s) || s === 'S-1-5-10', { membership: true });
        if (risky.length) out.push({ resource: `group/${g.name}`, scope: scopeOf(inv), detail: `${risky.slice(0, 5).map((p) => fmt(inv, p)).join('; ')}${risky.length > 5 ? `; … ${risky.length - 5} more` : ''}.` });
      }
      if (!any) return unassessed('no privileged group security descriptor was readable');
      return out;
    },
  }),
  rule({
    id: 'ad-acl-gpo-write', area: 'acl', severity: 'high', title: 'Non-administrators can modify a Group Policy object',
    description: 'Whoever can edit a GPO controls every computer or user it applies to: scripts, scheduled tasks, local administrators. A GPO linked to the domain root or to Domain Controllers gives control of the whole domain.',
    remediation: 'Remove edit rights from principals that are not Group Policy administrators; keep GPO ownership with Domain Admins.',
    cap: 150,
    evaluate(inv) {
      const gpos = inv.get('gpos');
      const linked = new Set([...(inv.get('domain').gpLinks || []), ...(inv.d.dcOuLinks || [])].filter((l) => !l.disabled).map((l) => l.guid));
      const allowed = (s) => inv.isDefaultAdminSid(s) || (/^S-1-5-21-/.test(s || '') && ridOf(s) === 520);
      const out = [];
      for (const g of gpos) {
        if (!g.sd) continue;
        const risky = riskyPrincipals(g.sd, allowed);
        if (!risky.length) continue;
        const crit = linked.has(g.guid);
        out.push({ resource: `gpo/${g.name} ${g.guid}`, scope: scopeOf(inv), severity: crit ? 'critical' : 'high', detail: `${risky.slice(0, 4).map((p) => fmt(inv, p)).join('; ')}${risky.length > 4 ? `; … ${risky.length - 4} more` : ''}${crit ? ' — linked to the domain root or Domain Controllers' : ''}.` });
      }
      return out.sort((a, b) => (a.severity === 'critical' ? 0 : 1) - (b.severity === 'critical' ? 0 : 1));
    },
  }),
];
