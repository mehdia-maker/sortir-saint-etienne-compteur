'use strict';
const assert = require('assert');
const L = require('./logic');

// 1. Hash & déduplication 30 min
const salt = 'sel-de-test';
const A = L.hashIp(salt, '203.0.113.10');
const B = L.hashIp(salt, '203.0.113.99');
assert.strictEqual(A.length, 64);
assert.notStrictEqual(A, B);
assert.notStrictEqual(A, L.hashIp('autre-sel', '203.0.113.10'));

const t0 = 1800000000;
const s = L.emptyState();
function step(label, hash, t, expectCounted, expectVisits) {
  const r = L.applyVisit(s, hash, t);
  assert.strictEqual(r.counted, expectCounted, label + ' counted');
  assert.strictEqual(r.visits, expectVisits, label + ' visits');
}
step('IP A t=0', A, t0, true, 1);
step('IP A t=10 min', A, t0 + 600, false, 1);
step('IP A t=29 min 59 s', A, t0 + 1799, false, 1);
step('IP B t=1 min', B, t0 + 60, true, 2);
step('IP A t=30 min 00 s', A, t0 + 1800, true, 3);
step('IP A t=30 min 01 s', A, t0 + 1801, false, 3);
step('IP B t=31 min 00 s', B, t0 + 1860, true, 4);
assert.ok(!Object.keys(s.ips).some(k => t0 + 1860 - s.ips[k] >= 1800), 'aucune entrée expirée conservée');

const s2 = L.emptyState();
L.applyVisit(s2, A, t0);
L.applyVisit(s2, B, t0 + 1800);
assert.deepStrictEqual(Object.keys(s2.ips), [B], 'A expiré purgé');

assert.strictEqual(L.clientIp({ 'x-forwarded-for': '198.51.100.7, 10.0.0.1' }, '10.0.0.2'), '198.51.100.7');
assert.strictEqual(L.clientIp({}, '::ffff:198.51.100.8'), '198.51.100.8');
assert.strictEqual(L.clientIp({ 'x-forwarded-for': '' }, '198.51.100.9'), '198.51.100.9');
assert.deepStrictEqual(L.sanitizeState({ visits: -3, ips: { bad: 1, [A]: 5 } }), { visits: 0, ips: { [A]: 5 } });

// 2. Validation JSON strict (refus null / tableau / primitif)
assert.strictEqual(L.isPlainObject(null), false);
assert.strictEqual(L.isPlainObject([]), false);
assert.strictEqual(L.isPlainObject('abc'), false);
assert.strictEqual(L.isPlainObject(42), false);
assert.strictEqual(L.isPlainObject({ nom: 'Test' }), true);

// 3. Filtrage bots / Playwright / prefetch / X-SE-No-Count
const realUAs = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
];
for (const ua of realUAs) {
  assert.strictEqual(L.isAutomatedVisit({ 'user-agent': ua }), false, 'vrai navigateur accepté: ' + ua);
}
const botHeaders = [
  {},
  { 'user-agent': '' },
  { 'user-agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' },
  { 'user-agent': 'Mozilla/5.0 HeadlessChrome/131.0.0.0 Safari/537.36' },
  { 'user-agent': 'Playwright/1.49' },
  { 'user-agent': 'curl/8.5.0' },
  { 'user-agent': 'python-requests/2.31.0' },
  { 'user-agent': 'facebookexternalhit/1.1' },
  { 'user-agent': 'WhatsApp/2.23.20.0' },
  { 'user-agent': 'TelegramBot (like TwitterBot)' },
  { 'user-agent': realUAs[0], 'sec-purpose': 'prefetch' },
  { 'user-agent': realUAs[0], 'purpose': 'prefetch' },
  { 'user-agent': realUAs[0], 'x-se-no-count': '1' },
];
for (const h of botHeaders) {
  assert.strictEqual(L.isAutomatedVisit(h), true, 'robot/test bloqué: ' + JSON.stringify(h));
}

// 4. Échappement Markdown complet & validation lien_source
const evilMd = '[clic](javascript:alert(1))\n![img](x) <script>`code`|col';
const escaped = L.escMd(evilMd);
assert.ok(!escaped.includes('<'), 'pas de <');
assert.ok(!escaped.includes('>'), 'pas de >');
assert.ok(!escaped.includes('\n'), 'pas de retour ligne');
assert.ok(!escaped.includes('|'), 'pas de pipe');
assert.ok(escaped.includes('\\[clic\\]\\(javascript:alert\\(1\\)\\)'), 'liens neutralisés');
assert.ok(escaped.includes('\\!\\[img\\]'), 'images neutralisées');
assert.ok(escaped.includes('\\`code\\`'), 'backticks neutralisés');

assert.strictEqual(L.sanitizeHttpUrl(''), '');
assert.strictEqual(L.sanitizeHttpUrl('https://www.saint-etienne.fr/test'), 'https://www.saint-etienne.fr/test');
assert.strictEqual(L.sanitizeHttpUrl('http://example.org'), 'http://example.org/');
assert.strictEqual(L.sanitizeHttpUrl('javascript:alert(1)'), null);
assert.strictEqual(L.sanitizeHttpUrl('data:text/html,<svg>'), null);
assert.strictEqual(L.sanitizeHttpUrl('ftp://example.org'), null);
assert.strictEqual(L.sanitizeHttpUrl('not a url'), null);

// 5. Anti-spam global & par IP
const limiter = L.createPropRateLimiter({ maxPerIp: 8, maxGlobal: 30, windowSec: 3600 });
for (let i = 0; i < 8; i++) {
  assert.strictEqual(limiter('ip1', t0 + i).ok, true);
}
assert.deepStrictEqual(limiter('ip1', t0 + 10), { ok: false, reason: 'ip' });
// Remplir jusqu'au plafond global de 30 avec d'autres IP
for (let j = 2; j <= 5; j++) {
  for (let i = 0; i < 8; i++) {
    const res = limiter('ip' + j, t0 + 100 + j * 10 + i);
    const totalBefore = 8 + (j - 2) * 8 + i;
    if (totalBefore < 30) assert.strictEqual(res.ok, true);
    else assert.deepStrictEqual(res, { ok: false, reason: 'global' });
  }
}
// Après 1h, la fenêtre repart
assert.strictEqual(limiter('ip1', t0 + 3700).ok, true);

// 6. Anti-remise à zéro (fusion monotone)
const high = { visits: 97, ips: { [A]: t0 + 100 } };
const low = { visits: 0, ips: {} };
const merged1 = L.mergeState(high, low, t0 + 200);
assert.strictEqual(merged1.visits, 97, 'ne jamais écraser 97 par 0');
assert.strictEqual(merged1.ips[A], t0 + 100);
const higher = { visits: 105, ips: { [B]: t0 + 150 } };
const merged2 = L.mergeState(high, higher, t0 + 200);
assert.strictEqual(merged2.visits, 105, 'adopte le total supérieur');
assert.strictEqual(merged2.ips[A], t0 + 100);
assert.strictEqual(merged2.ips[B], t0 + 150);

console.log('OK : tous les tests unitaires sécurité & compteur passent (6 groupes)');
