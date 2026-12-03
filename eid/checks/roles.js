'use strict';
import { rule, scopeOf, tenantRes, list, plural, ageDays, ROLE, HIGH_IMPACT_ROLES } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const roleNames = (h) => [...h.roles.values()].join(', ');
const hasGa = (h) => h.roles.has(ROLE.GLOBAL_ADMIN);

export default [
  rule({
    id: 'eid-role-global-admin-count', area: 'roles', severity: 'medium', title: 'Number of Global Administrators is outside the recommended range',
    description: 'Microsoft recommends fewer than five Global Administrators (each one can take over the whole tenant) and at least two, so that one lost or locked account does not leave the tenant without an administrator. Emergency-access accounts count towards the minimum.',
    remediation: 'Reduce standing Global Administrators to the few that need the role (use narrower roles and Privileged Identity Management for the rest) and keep two cloud-only emergency-access accounts.',
    evaluate(inv) {
      const ga = inv.get('privilegedHolders').filter((h) => hasGa(h) && h.type === 'user');
      const out = [];
      if (ga.length > 5) out.push({ resource: `role/Global Administrator`, scope: scopeOf(inv), severity: 'medium', detail: `${ga.length} users hold Global Administrator (directly or through a role-assigned group): ${list(ga.map((h) => h.name))}.` });
      if (ga.length < 2) out.push({ resource: `role/Global Administrator`, scope: scopeOf(inv), severity: 'low', detail: `Only ${ga.length} user holds Global Administrator, so there is no redundancy if that account is lost or locked.` });
      return out;
    },
  }),
  rule({
    id: 'eid-role-permanent-assignments', area: 'roles', severity: 'medium', title: 'Privileged roles are assigned permanently instead of just-in-time',
    description: 'A permanent, always-active privileged assignment is available to an attacker the moment the account is compromised. Privileged Identity Management makes the assignment eligible, so it must be activated (with MFA, justification and a time limit) before it works.',
    remediation: 'Convert permanent active assignments of privileged roles to eligible assignments in Privileged Identity Management (needs Entra ID P2 / Governance), keeping only the emergency-access accounts permanently active.',
    cap: 100,
    evaluate(inv) {
      const defs = inv.get('roleDefinitions');
      const sched = inv.get('roleSchedule');
      let holders = [];
      try { holders = inv.get('privilegedHolders'); } catch { /* the principal's kind falls back to user */ }
      const kind = new Map(holders.map((h) => [h.id, h]));
      const by = new Map();   // one finding per identity, listing the privileged roles it holds permanently
      for (const s of sched) {
        const r = defs.get(s.roleId);
        if (!r || !r.privileged || s.scope !== '/' || s.type !== 'Assigned' || s.end) continue;
        if (!by.has(s.principalId)) by.set(s.principalId, { name: inv.nameOf(s.principalId), roles: new Set() });
        by.get(s.principalId).roles.add(r.name);
      }
      return [...by].map(([id, v]) => {
        const h = kind.get(id);
        return { resource: `${h && h.type === 'servicePrincipal' ? 'app' : 'user'}/${(h && h.name) || v.name}`, scope: scopeOf(inv), detail: `${(h && h.name) || v.name} holds ${plural(v.roles.size, 'privileged role', 'privileged roles')} permanently and actively: ${list([...v.roles])}.` };
      });
    },
  }),
  rule({
    id: 'eid-role-guest-privileged', area: 'roles', severity: 'high', title: 'Guest (external) accounts hold directory roles',
    description: 'A guest account is controlled by another organisation or a personal mailbox. Giving it an administrative role places your tenant\'s security in the hands of whoever controls that identity.',
    remediation: 'Remove the role from the guest and, if the work is needed, create a dedicated cloud-only member account for it (with MFA and PIM).',
    evaluate(inv) {
      return inv.get('privilegedHolders').filter((h) => h.type === 'user' && (h.userType === 'Guest' || /#EXT#/i.test(h.name || ''))).map((h) => ({ resource: `user/${h.name}`, scope: scopeOf(inv), severity: hasGa(h) ? 'critical' : 'high', detail: `${h.name} is a guest and holds: ${roleNames(h)}.` }));
    },
  }),
  rule({
    id: 'eid-role-synced-privileged', area: 'roles', severity: 'high', title: 'Privileged roles are held by accounts synchronised from on-premises Active Directory',
    description: 'A synchronised account can be changed from on-premises Active Directory. Anyone who compromises the domain (or the sync server) can reset it and become cloud administrator; Microsoft recommends cloud-only accounts for privileged roles.',
    remediation: 'Create dedicated cloud-only accounts for administrative roles, move the assignments to them and remove the roles from synchronised accounts.',
    evaluate(inv) {
      return inv.get('privilegedHolders').filter((h) => h.type === 'user' && h.synced).map((h) => ({ resource: `user/${h.name}`, scope: scopeOf(inv), severity: hasGa(h) ? 'critical' : 'high', detail: `${h.name} is synchronised from on-premises and holds: ${roleNames(h)}.` }));
    },
  }),
  rule({
    id: 'eid-role-service-principal-privileged', area: 'roles', severity: 'medium', title: 'Applications hold directory roles',
    description: 'An application with a directory role acts as an administrator whose credentials (a secret or certificate) can be stolen or replaced by anyone who can manage the application. Roles such as Global Administrator or Privileged Role Administrator on an application are an escalation path to the whole tenant.',
    remediation: 'Remove directory roles from applications that do not need them, prefer least-privilege Graph application permissions, and protect the application\'s credentials and owners like administrator accounts.',
    evaluate(inv) {
      return inv.get('privilegedHolders').filter((h) => h.type === 'servicePrincipal').map((h) => {
        const high = [...h.roles.keys()].some((id) => HIGH_IMPACT_ROLES.has(id));
        return { resource: `app/${h.name}`, scope: scopeOf(inv), severity: high ? 'high' : 'medium', detail: `The application ${h.name} holds: ${roleNames(h)}.` };
      });
    },
  }),
  rule({
    id: 'eid-role-stale-privileged', area: 'roles', severity: 'medium', title: 'Disabled or inactive accounts still hold privileged roles',
    description: 'A privileged account that is disabled or has not signed in for months is rarely watched and is a convenient hiding place: re-enabling or resetting it hands over the role.',
    remediation: 'Remove roles from disabled accounts and from administrators who no longer use them.',
    evaluate(inv) {
      const holders = inv.get('privilegedHolders').filter((h) => h.type === 'user');
      const out = [];
      const disabled = holders.filter((h) => h.accountEnabled === false);
      for (const h of disabled) out.push({ resource: `user/${h.name}`, scope: scopeOf(inv), detail: `${h.name} is disabled but still holds: ${roleNames(h)}.` });
      let users = null;
      try { users = inv.get('users'); } catch { /* optional */ }
      if (users && inv.d.signInActivityAvailable) {
        const byId = new Map(users.map((u) => [u.id, u]));
        for (const h of holders) {
          const u = byId.get(h.id);
          if (!u || u.enabled === false) continue;
          const age = u.lastSignIn ? ageDays(u.lastSignIn, inv.now) : (u.created ? ageDays(u.created, inv.now) : null);
          if (age !== null && age > inv.options.staleDays) out.push({ resource: `user/${h.name}`, scope: scopeOf(inv), detail: `${h.name} ${u.lastSignIn ? `last signed in ${Math.floor(age)} days ago` : 'has never signed in'} and holds: ${roleNames(h)}.` });
        }
      } else if (!out.length) return unassessed(`only disabled accounts could be checked: ${inv.d.signInActivityReason || 'users could not be read'}`);
      return out;
    },
  }),
];
