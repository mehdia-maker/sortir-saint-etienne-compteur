// Logique pure du compteur & validations défensives — Sortir à Saint-Étienne.
// Fenêtre exacte de 30 minutes (1800 s), sans IP en clair.
'use strict';
const crypto = require('crypto');

const WINDOW_SECONDS = 1800;
const PROP_MAX_PER_IP_HOUR = 8;
const PROP_MAX_GLOBAL_HOUR = 30;
const PROP_MAX_STORED = 500;

const BOT_UA_RE = /(bot|crawl|spider|slurp|headless|playwright|puppeteer|curl|wget|python|httpie|uptime|monitor|lighthouse|preview|facebookexternalhit|whatsapp|telegrambot|slackbot|discordbot)/i;

function hashIp(salt, ip) {
  return crypto.createHash('sha256').update(String(salt) + ':' + String(ip)).digest('hex');
}

function normalizeIp(ip) {
  if (!ip) return '';
  ip = String(ip).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  const m = ip.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/);
  if (m) ip = m[1];
  return ip.toLowerCase();
}

function clientIp(headers, remoteAddress) {
  const xff = headers && headers['x-forwarded-for'];
  if (xff) {
    const first = String(Array.isArray(xff) ? xff[0] : xff).split(',')[0];
    const n = normalizeIp(first);
    if (n) return n;
  }
  return normalizeIp(remoteAddress) || 'unknown';
}

function emptyState() {
  return { visits: 0, ips: {} };
}

function sanitizeState(raw) {
  const s = emptyState();
  if (raw && typeof raw === 'object') {
    if (Number.isFinite(raw.visits) && raw.visits >= 0) s.visits = Math.floor(raw.visits);
    if (raw.ips && typeof raw.ips === 'object') {
      for (const [k, v] of Object.entries(raw.ips)) {
        if (/^[0-9a-f]{64}$/.test(k) && Number.isFinite(v)) s.ips[k] = Math.floor(v);
      }
    }
  }
  return s;
}

// Fusion monotone : ne jamais remplacer un total plus élevé par un total inférieur.
function mergeState(current, incoming, now) {
  const a = sanitizeState(current);
  const b = sanitizeState(incoming);
  const merged = {
    visits: Math.max(a.visits, b.visits),
    ips: Object.assign({}, b.ips),
  };
  for (const [k, ts] of Object.entries(a.ips)) {
    if (merged.ips[k] === undefined || ts > merged.ips[k]) {
      merged.ips[k] = ts;
    }
  }
  if (Number.isFinite(now)) purge(merged, Math.floor(now));
  return merged;
}

function purge(state, now) {
  for (const [k, ts] of Object.entries(state.ips)) {
    if (now - ts >= WINDOW_SECONDS) delete state.ips[k];
  }
}

// Applique une visite. Retourne { visits, counted }. Modifie state en place.
function applyVisit(state, ipHash, now) {
  now = Math.floor(now);
  const last = state.ips[ipHash];
  if (last !== undefined && now - last < WINDOW_SECONDS) {
    return { visits: state.visits, counted: false };
  }
  state.visits += 1;
  state.ips[ipHash] = now;
  purge(state, now);
  return { visits: state.visits, counted: true };
}

function isAutomatedVisit(headers) {
  const h = headers || {};
  const noCount = String(h['x-se-no-count'] || '').trim().toLowerCase();
  if (noCount === '1' || noCount === 'true') return true;

  const secPurpose = String(h['sec-purpose'] || '').toLowerCase();
  const purpose = String(h['purpose'] || '').toLowerCase();
  const xPurpose = String(h['x-purpose'] || '').toLowerCase();
  if (/(prefetch|prerender|preview)/.test(secPurpose + ' ' + purpose + ' ' + xPurpose)) {
    return true;
  }

  const ua = String(h['user-agent'] || '').trim();
  if (!ua) return true;
  if (BOT_UA_RE.test(ua)) return true;
  return false;
}

function isPlainObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function escMd(s) {
  return String(s == null ? '' : s)
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '/')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/([\[\]()!`])/g, '\\$1')
    .trim();
}

function sanitizeHttpUrl(raw, maxLen) {
  const limit = maxLen || 300;
  const s = String(raw == null ? '' : raw).replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!s) return '';
  if (s.length > limit) return null;
  if (!/^https?:\/\//i.test(s)) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (!u.hostname) return null;
    return u.href.slice(0, limit);
  } catch (e) {
    return null;
  }
}

function createPropRateLimiter(opts) {
  const maxPerIp = (opts && opts.maxPerIp) || PROP_MAX_PER_IP_HOUR;
  const maxGlobal = (opts && opts.maxGlobal) || PROP_MAX_GLOBAL_HOUR;
  const windowSec = (opts && opts.windowSec) || 3600;
  const perIp = new Map();
  let globalTs = [];

  return function check(ipHash, nowSec) {
    const now = Number.isFinite(nowSec) ? Math.floor(nowSec) : Math.floor(Date.now() / 1000);
    globalTs = globalTs.filter(ts => now - ts < windowSec);
    if (globalTs.length >= maxGlobal) return { ok: false, reason: 'global' };

    const arr = (perIp.get(ipHash) || []).filter(ts => now - ts < windowSec);
    if (arr.length >= maxPerIp) {
      perIp.set(ipHash, arr);
      return { ok: false, reason: 'ip' };
    }

    arr.push(now);
    perIp.set(ipHash, arr);
    globalTs.push(now);

    // Nettoyage opportuniste pour éviter toute fuite mémoire
    if (perIp.size > 1000) {
      for (const [k, list] of perIp.entries()) {
        const kept = list.filter(ts => now - ts < windowSec);
        if (kept.length) perIp.set(k, kept);
        else perIp.delete(k);
      }
    }
    return { ok: true, reason: null };
  };
}

module.exports = {
  WINDOW_SECONDS,
  PROP_MAX_PER_IP_HOUR,
  PROP_MAX_GLOBAL_HOUR,
  PROP_MAX_STORED,
  BOT_UA_RE,
  hashIp,
  normalizeIp,
  clientIp,
  emptyState,
  sanitizeState,
  mergeState,
  purge,
  applyVisit,
  isAutomatedVisit,
  isPlainObject,
  escMd,
  sanitizeHttpUrl,
  createPropRateLimiter,
};
