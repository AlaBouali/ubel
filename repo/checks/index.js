'use strict';
import workflows from './workflows.js';
import actions from './actions.js';
import git from './git.js';
import github from './github.js';

/** Every ubel-repo rule, in the order they run. */
export const rules = [...workflows, ...actions, ...git, ...github];
