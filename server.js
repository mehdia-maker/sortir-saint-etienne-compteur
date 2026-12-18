// Mini-service compteur de visites — Sortir à Saint-Étienne.
// Aucune IP en clair : seul un hash SHA-256 salé est conservé, et seulement 30 min.
// Persistance : dépôt GitHub privé dédié, via une deploy key fournie en variable d'environnement.
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const L = require('./logic');

const PORT = Number(process.env.PORT || 10000);
const SALT = process.env.IP_HASH_SALT || '';
const DATA_REPO = process.env.DATA_REPO || '';            // ex. git@github.com:mehdia-maker/sortir-saint-etienne-compteur-data.git
const KEY_B64 = process.env.DATA_DEPLOY_KEY_B64 || '';
const DATA_DIR = process.env.DATA_DIR || '/tmp/compteur-data';
const STATE_FILE = 'compteur.json';
const PERSIST = Boolean(DATA_REPO && KEY_B64);
const ALLOWED = new Set([
  'https://sortir-saint-etienne.onrender.com',
  'http://127.0.0.1:8765',
  'http://localhost:8765',
]);

if (!SALT || SALT.length < 16) {
  console.error('IP_HASH_SALT manquant ou trop court');
  process.exit(1);
}

let state = L.emptyState();
let ready = false;
let lastPersistOk = null;
let gitEnv = process.env;

function log(...a) { console.log(new Date().toISOString(), ...a); }

function git(args, cwd) {
  return new Promise((resolve, reject) => {
    execFile('git', args, { cwd: cwd || DATA_DIR, env: gitEnv, timeout: 60000 }, (err, stdout, stderr) => {
      if (err) reject(new Error('git ' + args[0] + ' a échoué (code ' + err.code + ')'));
      else resolve(String(stdout));
    });
  });
}

async function setupGit() {
  if (!PERSIST) { log('Persistance désactivée (mode local)'); return; }
  const keyPath = '/tmp/.compteur_deploy_key';
  fs.writeFileSync(keyPath, Buffer.from(KEY_B64, 'base64').toString('utf8').replace(/\r/g, '') + '\n', { mode: 0o600 });
  fs.chmodSync(keyPath, 0o600);
  gitEnv = Object.assign({}, process.env, {
    GIT_SSH_COMMAND: 'ssh -i ' + keyPath + ' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/.compteur_known_hosts',
    GIT_TERMINAL_PROMPT: '0',
  });
  if (fs.existsSync(path.join(DATA_DIR, '.git'))) {
    await git(['fetch', 'origin']);
    await git(['reset', '--hard', 'origin/main']);
  } else {
    fs.rmSync(DATA_DIR, { recursive: true, force: true });
    await git(['clone', '--branch', 'main', DATA_REPO, DATA_DIR], '/tmp');
  }
  await git(['config', 'user.name', 'compteur-visites']);
  await git(['config', 'user.email', 'compteur-visites@localhost']);
}

function readStateFile() {
  const p = path.join(DATA_DIR, STATE_FILE);
  if (!fs.existsSync(p)) return L.emptyState();
  try { return L.sanitizeState(JSON.parse(fs.readFileSync(p, 'utf8'))); }
  catch (e) { log('Fichier état illisible, conservation de l’état mémoire'); return null; }
}

function writeStateFile(s) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = path.join(DATA_DIR, STATE_FILE + '.tmp');
  fs.writeFileSync(tmp, JSON.stringify({ visits: s.visits, ips: s.ips, updated_at: new Date().toISOString() }, null, 1) + '\n');
  fs.renameSync(tmp, path.join(DATA_DIR, STATE_FILE));
}

// Recharge l'état depuis le dépôt (utile si un reset a été poussé pendant que le service tournait,
// ou après un redéploiement).
async function syncFromRemote() {
  if (!PERSIST) return;
  await git(['fetch', 'origin']);
  await git(['reset', '--hard', 'origin/main']);
  const s = readStateFile();
  if (s) state = s;
}

async function persist() {
  if (!PERSIST) { writeStateFile(state); lastPersistOk = true; return; }
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      await git(['fetch', 'origin']);
      await git(['reset', '--hard', 'origin/main']);
      // Le service est l'unique écrivain : l'état mémoire fait foi.
      writeStateFile(state);
      await git(['add', STATE_FILE]);
      const status = await git(['status', '--porcelain']);
      if (status.trim()) {
        await git(['commit', '-m', 'compteur: ' + state.visits + ' visites']);
      }
      await git(['push', 'origin', 'HEAD:main']);
      lastPersistOk = true;
      return;
    } catch (e) {
      log('Persistance tentative ' + attempt + ' : ' + e.message);
      await new Promise(r => setTimeout(r, 500 * attempt));
    }
  }
  lastPersistOk = false;
}

// File d'écriture : toutes les visites sont traitées séquentiellement.
let queue = Promise.resolve();
function enqueue(fn) {
  const run = queue.then(fn, fn);
  queue = run.catch(() => {});
  return run;
}

async function handleVisit(ip) {
  return enqueue(async () => {
    const now = Math.floor(Date.now() / 1000);
    const h = L.hashIp(SALT, ip);
    const before = JSON.stringify(state);
    const snapshot = JSON.parse(before);
    const r = L.applyVisit(state, h, now);
    if (r.counted) {
      await persist();
      if (lastPersistOk === false) {
        // On garde l'incrément en mémoire ; il sera repoussé à la prochaine écriture réussie.
        log('Compteur incrémenté en mémoire mais non persisté');
      }
    } else {
      // purge mémoire éventuelle sans écriture
      void snapshot;
    }
    return r;
  });
}

function cors(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '86400');
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  cors(req, res);
  const url = (req.url || '/').split('?')[0];
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  if (url === '/healthz' || url === '/') {
    return json(res, ready ? 200 : 503, { ok: ready, persistent: PERSIST, last_persist_ok: lastPersistOk });
  }
  if (url === '/api/total' && req.method === 'GET') {
    return json(res, 200, { visits: state.visits });
  }
  if (url === '/api/visit' && (req.method === 'GET' || req.method === 'POST')) {
    if (!ready) return json(res, 503, { error: 'starting' });
    try {
      const ip = L.clientIp(req.headers, req.socket.remoteAddress);
      const r = await handleVisit(ip);
      return json(res, 200, { visits: r.visits, counted: r.counted });
    } catch (e) {
      log('Erreur visite : ' + e.message);
      return json(res, 500, { error: 'internal' });
    }
  }
  return json(res, 404, { error: 'not_found' });
});

(async () => {
  try {
    await setupGit();
    if (PERSIST) {
      const s = readStateFile();
      if (s) state = s;
    }
    ready = true;
    log('État chargé : ' + state.visits + ' visites, ' + Object.keys(state.ips).length + ' empreinte(s) active(s)');
  } catch (e) {
    log('Initialisation persistance échouée : ' + e.message);
    // On démarre quand même en mémoire pour ne pas casser l'affichage ; healthz signale l'état.
    ready = true;
  }
  server.listen(PORT, '0.0.0.0', () => log('Écoute sur le port ' + PORT));
})();

// resynchronisation périodique douce (toutes les 10 min) hors écriture, pour refléter un reset externe
setInterval(() => {
  if (!PERSIST || !ready) return;
  enqueue(async () => { try { await syncFromRemote(); } catch (e) { log('Sync : ' + e.message); } });
}, 10 * 60 * 1000).unref();
