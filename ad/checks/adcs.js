'use strict';
import { rule, scopeOf, list } from './util.js';
import { na, unassessed } from '../../vm/lib/engine.js';
import { riskyPrincipals, enrollPrincipals, isBroadPrincipal } from '../lib/acl.js';

const EKU = {
  CLIENT_AUTH: '1.3.6.1.5.5.7.3.2', PKINIT: '1.3.6.1.5.2.3.4', SMARTCARD: '1.3.6.1.4.1.311.20.2.2', ANY: '2.5.29.37.0', REQUEST_AGENT: '1.3.6.1.4.1.311.20.2.1',
};
const NAME_FLAG_SUPPLY = 0x1 | 0x10000;      // ENROLLEE_SUPPLIES_SUBJECT | ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME
const ENROLL_PEND_ALL = 0x2;                 // manager approval required

function adcs(inv) {
  const cas = inv.get('adcsCas');
  const templates = inv.get('adcsTemplates');
  if (!cas.length) return null;
  const published = new Set(cas.flatMap((c) => c.templates.map((t) => t.toLowerCase())));
  return { cas, templates, published };
}
const noApproval = (t) => !(t.enrollFlag & ENROLL_PEND_ALL) && !(t.raSignatures > 0);
const authEku = (t) => t.ekus.length === 0 || t.ekus.some((e) => [EKU.CLIENT_AUTH, EKU.PKINIT, EKU.SMARTCARD, EKU.ANY].includes(e));
const anyPurpose = (t) => t.ekus.length === 0 || t.ekus.includes(EKU.ANY);
const lowPrivEnrollers = (inv, t) => enrollPrincipals(t.sd).filter(isBroadPrincipal).map((s) => inv.nameOf(s));

function templateRule(def, applies) {
  return rule({
    ...def,
    evaluate(inv) {
      const a = adcs(inv);
      if (!a) return na('no Certification Authority is published in this forest (no AD CS)');
      const out = [];
      for (const t of a.templates) {
        const pub = a.published.has(t.cn.toLowerCase());
        const hit = applies(inv, t);
        if (!hit) continue;
        out.push({ resource: `template/${t.name}`, scope: scopeOf(inv), severity: pub ? def.severity : 'medium', detail: `${hit}${pub ? ' The template is published on a CA, so it is usable now.' : ' The template is not published on any CA (not exploitable until it is).'}` });
      }
      return out;
    },
  });
}

export default [
  templateRule({
    id: 'ad-adcs-esc1', area: 'adcs', severity: 'critical', title: 'Certificate template lets low-privileged users request a certificate for any identity (ESC1)',
    description: 'The template allows the requester to supply the subject / subject alternative name, issues certificates usable for authentication, needs no manager approval, and can be enrolled by broad groups. Any domain user can obtain a certificate as a domain administrator and log in with it.',
    remediation: 'Disable "Supply in the request" on the template (build the subject from Active Directory), require CA certificate manager approval or authorised signatures, and restrict enrolment to the specific groups that need it.',
  }, (inv, t) => {
    if (!(t.nameFlag & NAME_FLAG_SUPPLY) || !authEku(t) || !noApproval(t)) return null;
    const who = lowPrivEnrollers(inv, t);
    return who.length ? `Enrolees supply the subject, the EKU allows authentication, no approval is needed, and ${list(who)} can enroll.` : null;
  }),
  templateRule({
    id: 'ad-adcs-esc2', area: 'adcs', severity: 'high', title: 'Certificate template has an Any Purpose / no EKU and broad enrolment (ESC2)',
    description: 'A certificate with the Any Purpose EKU or no EKU can be used for client authentication and as a subordinate-CA-like building block, so granting it to broad groups without approval lets a low-privileged user obtain a very powerful certificate.',
    remediation: 'Set specific EKUs on the template, require approval or authorised signatures, and limit who can enroll.',
  }, (inv, t) => {
    if (!anyPurpose(t) || (t.nameFlag & NAME_FLAG_SUPPLY) || !noApproval(t)) return null;
    const who = lowPrivEnrollers(inv, t);
    return who.length ? `The template has ${t.ekus.length ? 'the Any Purpose EKU' : 'no EKU'}, needs no approval, and ${list(who)} can enroll.` : null;
  }),
  templateRule({
    id: 'ad-adcs-esc3', area: 'adcs', severity: 'high', title: 'Certificate template grants the Certificate Request Agent EKU to broad groups (ESC3)',
    description: 'A Certificate Request Agent certificate lets its holder request certificates on behalf of any other user. If broad groups can enroll for it without approval, any domain user can impersonate any other through a second template that allows agent-based enrolment.',
    remediation: 'Restrict enrolment of Certificate Request Agent templates to a small, controlled group, require approval, and enforce enrollment-agent restrictions on the CA.',
  }, (inv, t) => {
    if (!t.ekus.includes(EKU.REQUEST_AGENT) || !noApproval(t)) return null;
    const who = lowPrivEnrollers(inv, t);
    return who.length ? `The template issues Certificate Request Agent certificates without approval and ${list(who)} can enroll.` : null;
  }),
  templateRule({
    id: 'ad-adcs-esc4', area: 'adcs', severity: 'critical', title: 'Non-default principal can modify a certificate template (ESC4)',
    description: 'Whoever can write a template can turn it into an ESC1 template (or change its owner / permissions) and then obtain a certificate as any user.',
    remediation: 'Remove write, owner and WriteDacl rights from non-administrative principals on certificate templates (and on the Public Key Services container).',
  }, (inv, t) => {
    if (!t.sd) return null;
    const risky = riskyPrincipals(t.sd, (s) => inv.isDefaultAdminSid(s));
    return risky.length ? risky.slice(0, 4).map((p) => `${inv.nameOf(p.sid)} (${p.rights.join(', ')})`).join('; ') + (risky.length > 4 ? `; … ${risky.length - 4} more` : '') + '.' : null;
  }),
  rule({
    id: 'ad-adcs-esc8-web-enrollment', area: 'adcs', severity: 'high', title: 'CA web enrollment accepts NTLM over plain HTTP (ESC8)',
    description: 'AD CS Web Enrollment (/certsrv) that offers NTLM authentication over HTTP, or over HTTPS without Extended Protection, can be used as a relay target: an attacker who coerces a domain controller to authenticate obtains a certificate for the DC account and takes over the domain.',
    remediation: 'Disable Web Enrollment if unused; otherwise require HTTPS with Extended Protection for Authentication, turn off NTLM on the site (Kerberos only) and, on the CA, enable "Require SSL".',
    evaluate(inv) {
      if (!inv.options.probeAdcsWeb) return na('opt-in probe: run with --probe-adcs-web to test the CA hosts\' /certsrv/ endpoints');
      const a = adcs(inv);
      if (!a) return na('no Certification Authority is published in this forest (no AD CS)');
      const res = inv.probes.adcsWeb || [];
      if (!res.length) return unassessed('no CA host name was available to probe');
      const out = [];
      for (const p of res) if (p.http === 'ntlm' || p.http === 'open') out.push({ resource: `ca/${p.host}`, scope: scopeOf(inv), detail: `${p.detail}. Web enrollment is reachable over plain HTTP${p.http === 'ntlm' ? ' and offers NTLM' : ''}.` });
      if (!out.length && res.every((p) => p.http === 'error')) return unassessed('every web-enrollment probe failed');
      return out;
    },
  }),
];
