'use strict';
import ca from './conditional-access.js';
import authentication from './authentication.js';
import roles from './roles.js';
import apps from './apps.js';
import users from './users.js';
import tenant from './tenant.js';

/** Every ubel-eid rule, in the order they run. */
export const rules = [...ca, ...authentication, ...roles, ...apps, ...users, ...tenant];
