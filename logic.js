// Logique pure du compteur : fenêtre exacte de 30 minutes (1800 s), sans IP en clair.
'use strict';
const crypto = require('crypto');

const WINDOW_SECONDS = 1800;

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

module.exports = { WINDOW_SECONDS, hashIp, normalizeIp, clientIp, emptyState, sanitizeState, purge, applyVisit };
