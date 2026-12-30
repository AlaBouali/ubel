import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { forceIpv4ForOsv } from '../sca/osv_net.js';

beforeEach(() => { delete process.env.UBEL_OSV_ENDPOINT; });

test('the OSV host is pinned to IPv4', () => {
  assert.equal(forceIpv4ForOsv({ hostname: 'api.osv.dev', path: '/v1/querybatch' }).family, 4);
  assert.equal(forceIpv4ForOsv({ host: 'api.osv.dev:443' }).family, 4);
});

test('other hosts are left alone', () => {
  const options = { hostname: 'services.nvd.nist.gov' };
  assert.equal(forceIpv4ForOsv(options), options);
});

test('UBEL_OSV_ENDPOINT moves the pinned host', () => {
  process.env.UBEL_OSV_ENDPOINT = 'http://osv.mirror.test:8080';
  assert.equal(forceIpv4ForOsv({ hostname: 'osv.mirror.test' }).family, 4);
  assert.equal(forceIpv4ForOsv({ hostname: 'api.osv.dev' }).family, undefined);
});

test('Node resolves a pinned request as IPv4 only', async () => {
  let asked;
  const lookup = (host, opts, cb) => { asked = opts.family; cb(new Error('stop before connecting')); };
  await new Promise((resolve) => {
    http.request({ ...forceIpv4ForOsv({ hostname: 'api.osv.dev' }), lookup }).on('error', resolve).end();
  });
  assert.equal(asked, 4);
});
