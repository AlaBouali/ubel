'use strict';
import domain from './domain.js';
import password from './password.js';
import accounts from './accounts.js';
import kerberos from './kerberos.js';
import privileged from './privileged.js';
import permissions from './permissions.js';
import trust from './trust.js';
import adcs from './adcs.js';

/** Every ubel-ad rule, in the order they run. */
export const rules = [...domain, ...password, ...accounts, ...kerberos, ...privileged, ...permissions, ...trust, ...adcs];
