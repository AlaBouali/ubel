'use strict';
import { rule, scopeOf } from './util.js';

const DIRECTION = { 1: 'inbound (they trust us)', 2: 'outbound (we trust them)', 3: 'bidirectional' };
const TYPE = { 1: 'Windows NT (downlevel)', 2: 'Active Directory', 3: 'Kerberos realm (MIT)', 4: 'DCE' };
const A = { NON_TRANSITIVE: 0x1, QUARANTINED: 0x4, FOREST_TRANSITIVE: 0x8, CROSS_ORGANIZATION: 0x10, WITHIN_FOREST: 0x20, TREAT_AS_EXTERNAL: 0x40, RC4: 0x80 };

const isExternal = (t) => (t.type === 1 || t.type === 2) && !(t.attributes & (A.FOREST_TRANSITIVE | A.WITHIN_FOREST));

export default [
  rule({
    id: 'ad-trust-no-sid-filtering', area: 'trust', severity: 'high', title: 'External trust without SID filtering',
    description: 'When this domain trusts another domain, SID filtering (quarantine) discards SIDs in that domain\'s tokens that do not belong to it. Without it, an administrator of the trusted domain can add the SID of Domain Admins here (via SID history) and gain full control of this domain.',
    remediation: 'Enable SID filtering on the trust (netdom trust <this> /domain:<other> /quarantine:Yes) unless a migration in progress requires otherwise, and prefer selective authentication.',
    evaluate(inv) {
      return inv.get('trusts').filter((t) => isExternal(t) && (t.direction & 2) && !(t.attributes & A.QUARANTINED)).map((t) => ({ resource: `trust/${t.name}`, scope: scopeOf(inv), detail: `Trust with ${t.name} (${DIRECTION[t.direction]}, ${TYPE[t.type] || t.type}) has SID filtering disabled.` }));
    },
  }),
  rule({
    id: 'ad-trust-inventory', area: 'trust', severity: 'info', title: 'Trust relationship',
    description: 'Every trust extends the boundary of who can authenticate to, or be authenticated by, this domain. Review that each one is still needed, uses selective authentication and is monitored.',
    remediation: 'Remove trusts that are no longer needed; use selective authentication for trusts to other organisations.',
    evaluate(inv) {
      return inv.get('trusts').map((t) => ({ resource: `trust/${t.name}`, scope: scopeOf(inv), detail: `${DIRECTION[t.direction] || 'direction ' + t.direction}; ${TYPE[t.type] || 'type ' + t.type}; ${t.attributes & A.WITHIN_FOREST ? 'within the forest' : t.attributes & A.FOREST_TRANSITIVE ? 'forest trust' : 'external trust'}; ${t.attributes & A.NON_TRANSITIVE ? 'non-transitive' : 'transitive'}; ${t.attributes & A.CROSS_ORGANIZATION ? 'selective authentication' : 'forest-wide authentication'}; SID filtering ${t.attributes & A.QUARANTINED ? 'on' : 'off / default'}.` }));
    },
  }),
];
