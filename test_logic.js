'use strict';
const assert = require('assert');
const L = require('./logic');

const salt = 'sel-de-test';
const A = L.hashIp(salt, '203.0.113.10');
const B = L.hashIp(salt, '203.0.113.99');
assert.strictEqual(A.length, 64);
assert.notStrictEqual(A, B);
assert.notStrictEqual(A, L.hashIp('autre-sel', '203.0.113.10'));

const t0 = 1800000000;
const s = L.emptyState();
const results = [];
function step(label, hash, t, expectCounted, expectVisits) {
  const r = L.applyVisit(s, hash, t);
  results.push(label + ': counted=' + r.counted + ' visits=' + r.visits);
  assert.strictEqual(r.counted, expectCounted, label + ' counted');
  assert.strictEqual(r.visits, expectVisits, label + ' visits');
}
step('IP A t=0', A, t0, true, 1);
step('IP A t=10 min', A, t0 + 600, false, 1);
step('IP A t=29 min 59 s', A, t0 + 1799, false, 1);
step('IP B t=1 min', B, t0 + 60, true, 2);
step('IP A t=30 min 00 s', A, t0 + 1800, true, 3);
step('IP A t=30 min 01 s', A, t0 + 1801, false, 3);
step('IP B t=31 min 00 s (B vu à t=1 min)', B, t0 + 1860, true, 4);
assert.ok(!Object.keys(s.ips).some(k => t0 + 1860 - s.ips[k] >= 1800), 'aucune entrée expirée conservée');
const s2 = L.emptyState();
L.applyVisit(s2, A, t0);
L.applyVisit(s2, B, t0 + 1800);
assert.deepStrictEqual(Object.keys(s2.ips), [B], 'A expiré purgé');

assert.strictEqual(L.clientIp({ 'x-forwarded-for': '198.51.100.7, 10.0.0.1' }, '10.0.0.2'), '198.51.100.7');
assert.strictEqual(L.clientIp({}, '::ffff:198.51.100.8'), '198.51.100.8');
assert.strictEqual(L.clientIp({ 'x-forwarded-for': '' }, '198.51.100.9'), '198.51.100.9');
assert.deepStrictEqual(L.sanitizeState({ visits: -3, ips: { bad: 1, [A]: 5 } }), { visits: 0, ips: { [A]: 5 } });

console.log(results.join('\n'));
console.log('OK : tous les tests unitaires passent');
