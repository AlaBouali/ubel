#!/usr/bin/env node
'use strict';
import('../integrations/minerva/cli.js').then(({ main }) => main()).then((code) => { process.exitCode = code; }).catch((err) => {
  console.error('Fatal error:', err.stack || err.message);
  process.exitCode = 1;
});
