'use strict';
// eol.js — end-of-support dates of Windows releases, matched against the operatingSystem attribute of computer accounts.
// Dates are the end of *extended* support (Microsoft Lifecycle policy). Paid Extended Security Updates (ESU) cannot be
// detected from the directory, so a release listed here as ended may still be receiving ESU patches — findings say so.
// LTSC / LTSB / IoT editions follow their own, later schedules and are deliberately not classified.

const D = (s) => new Date(`${s}T00:00:00Z`);

// Ordered: the first matching pattern wins, so more specific patterns come first.
const RELEASES = [
  { re: /windows (?:2000|nt)/i, family: 'Windows 2000 / NT', eol: D('2010-07-13') },
  { re: /windows xp/i, family: 'Windows XP', eol: D('2014-04-08') },
  { re: /windows vista/i, family: 'Windows Vista', eol: D('2017-04-11') },
  { re: /windows 7/i, family: 'Windows 7', eol: D('2020-01-14') },
  { re: /windows 8\.1/i, family: 'Windows 8.1', eol: D('2023-01-10') },
  { re: /windows 8(?![.\d])/i, family: 'Windows 8', eol: D('2016-01-12') },
  { re: /windows 10/i, family: 'Windows 10', eol: D('2025-10-14'), skip: /ltsc|ltsb|iot/i },
  { re: /server 2003/i, family: 'Windows Server 2003', eol: D('2015-07-14') },
  { re: /server 2008/i, family: 'Windows Server 2008 / 2008 R2', eol: D('2020-01-14') },
  { re: /server 2012/i, family: 'Windows Server 2012 / 2012 R2', eol: D('2023-10-10') },
  { re: /server 2016/i, family: 'Windows Server 2016', eol: D('2027-01-12') },
  { re: /server 2019/i, family: 'Windows Server 2019', eol: D('2029-01-09') },
  { re: /server 2022/i, family: 'Windows Server 2022', eol: D('2031-10-14') },
  { re: /server 2025/i, family: 'Windows Server 2025', eol: D('2034-11-14') },
];

/**
 * @param {string} os  the operatingSystem attribute
 * @param {Date} now
 * @returns {{family:string, eol:Date, ended:boolean, daysLeft:number}|null}  null when the string is not a classifiable Windows release
 */
function windowsSupport(os, now = new Date()) {
  const s = String(os || '');
  if (!/windows/i.test(s)) return null;
  for (const r of RELEASES) {
    if (!r.re.test(s)) continue;
    if (r.skip && r.skip.test(s)) return null;
    const daysLeft = Math.floor((r.eol.getTime() - now.getTime()) / 86400000);
    return { family: r.family, eol: r.eol, ended: daysLeft < 0, daysLeft };
  }
  return null;
}

export { windowsSupport, RELEASES };
