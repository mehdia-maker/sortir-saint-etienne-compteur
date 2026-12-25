// Mini-service compteur de visites & propositions privées — Sortir à Saint-Étienne.
// Aucune IP en clair : seul un hash SHA-256 salé est conservé.
// Persistance : dépôt GitHub PRIVÉ dédié, via une deploy key fournie en variable d'environnement.
// Confidentialité : aucune route publique GET ne renvoie jamais les propositions.
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const L = require('./logic');

const PORT = Number(process.env.PORT || 10000);
const SALT = process.env.IP_HASH_SALT || '';
const DATA_REPO = process.env.DATA_REPO || '';
const KEY_B64 = process.env.DATA_DEPLOY_KEY_B64 || '';
const DATA_DIR = process.env.DATA_DIR || '/tmp/compteur-data';
const STATE_FILE = 'compteur.json';
const PROP_JSON_FILE = 'propositions.json';
const PROP_MD_FILE = 'propositions.md';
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
let initialLoadOk = !PERSIST;
let lastPersistOk = null;
let gitEnv = process.env;
const checkPropRate = L.createPropRateLimiter({
  maxPerIp: L.PROP_MAX_PER_IP_HOUR,
  maxGlobal: L.PROP_MAX_GLOBAL_HOUR,
  windowSec: 3600,
});

function log(...a) { console.log(new Date().toISOString(), ...a); }

function git(args, cwd) {
  return new Promise((resolve, reject) => {
    execFile('git', args, { cwd: cwd || DATA_DIR, env: gitEnv, timeout: 60000 }, (err, stdout) => {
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
  await git(['config', 'user.email', 'compteur-visites@users.noreply.github.com']);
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

function readPropositionsFile() {
  const p = path.join(DATA_DIR, PROP_JSON_FILE);
  if (!fs.existsSync(p)) return [];
  try {
    const arr = JSON.parse(fs.readFileSync(p, 'utf8'));
    return Array.isArray(arr) ? arr : [];
  } catch (e) { return []; }
}

function writePropositionsFiles(list) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmpJ = path.join(DATA_DIR, PROP_JSON_FILE + '.tmp');
  fs.writeFileSync(tmpJ, JSON.stringify(list, null, 2) + '\n');
  fs.renameSync(tmpJ, path.join(DATA_DIR, PROP_JSON_FILE));

  const lines = [
    '# Propositions reçues (Sortir à Saint-Étienne)',
    '',
    'Dépôt privé réservé à l’administrateur. Total : **' + list.length + '** proposition(s).',
    '',
    '| ID | Date | Profil | Nom | Type / Domaine | Lieu / Adresse | Dates & horaires | Prix / Accès | Public visé | Contact / Lien | Description |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
  ];
  for (const it of list.slice().reverse()) {
    lines.push('| ' + [
      L.escMd(it.id), L.escMd((it.received_at || '').slice(0, 16).replace('T', ' ')),
      L.escMd(it.profil), L.escMd(it.nom), L.escMd(it.type),
      L.escMd([it.lieu, it.adresse].filter(Boolean).join(' — ')),
      L.escMd([it.date_mode, it.date_iso, it.heure, it.jours_permanence, it.horaires].filter(Boolean).join(' · ')),
      L.escMd([it.prix, it.prix_detail, it.conditions_acces].filter(Boolean).join(' · ')),
      L.escMd(Array.isArray(it.public_vise) ? it.public_vise.join(', ') : it.public_vise),
      L.escMd([it.contact, it.lien_source].filter(Boolean).join(' · ')),
      L.escMd(it.description),
    ].join(' | ') + ' |');
  }
  const tmpM = path.join(DATA_DIR, PROP_MD_FILE + '.tmp');
  fs.writeFileSync(tmpM, lines.join('\n') + '\n');
  fs.renameSync(tmpM, path.join(DATA_DIR, PROP_MD_FILE));
}

async function syncFromRemote() {
  if (!PERSIST || !initialLoadOk) return;
  await git(['fetch', 'origin']);
  await git(['reset', '--hard', 'origin/main']);
  const s = readStateFile();
  if (s) {
    state = L.mergeState(state, s, Math.floor(Date.now() / 1000));
  }
}

async function persist() {
  if (!PERSIST) { writeStateFile(state); lastPersistOk = true; return; }
  if (!initialLoadOk) {
    log('Persistance refusée : chargement initial depuis GitHub non confirmé');
    lastPersistOk = false;
    return;
  }
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      await git(['fetch', 'origin']);
      await git(['reset', '--hard', 'origin/main']);
      const remoteState = readStateFile();
      if (remoteState) {
        state = L.mergeState(state, remoteState, Math.floor(Date.now() / 1000));
      }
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

async function persistProposition(entry) {
  if (!PERSIST) {
    const list = readPropositionsFile();
    if (list.length >= L.PROP_MAX_STORED) return { ok: false, reason: 'capacity' };
    list.push(entry);
    writePropositionsFiles(list);
    return { ok: true };
  }
  if (!initialLoadOk) return { ok: false, reason: 'not_ready' };
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      await git(['fetch', 'origin']);
      await git(['reset', '--hard', 'origin/main']);
      const list = readPropositionsFile();
      if (list.length >= L.PROP_MAX_STORED) return { ok: false, reason: 'capacity' };
      list.push(entry);
      writePropositionsFiles(list);
      await git(['add', PROP_JSON_FILE, PROP_MD_FILE]);
      const status = await git(['status', '--porcelain']);
      if (status.trim()) {
        await git(['commit', '-m', 'proposition: ' + entry.id + ' (' + entry.profil + ')']);
      }
      await git(['push', 'origin', 'HEAD:main']);
      return { ok: true };
    } catch (e) {
      log('Persistance proposition tentative ' + attempt + ' : ' + e.message);
      await new Promise(r => setTimeout(r, 500 * attempt));
    }
  }
  return { ok: false, reason: 'io' };
}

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
    const r = L.applyVisit(state, h, now);
    if (r.counted) {
      await persist();
      if (lastPersistOk === false) log('Compteur incrémenté en mémoire mais non persisté');
    }
    return r;
  });
}

function cleanStr(v, maxLen) {
  return String(v == null ? '' : v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, maxLen);
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > maxBytes) { req.destroy(); return reject(new Error('too_large')); }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (!L.isPlainObject(parsed)) return reject(new Error('bad_json'));
        resolve(parsed);
      } catch (e) {
        reject(new Error('bad_json'));
      }
    });
    req.on('error', reject);
  });
}

function cors(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-SE-No-Count');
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
    return json(res, ready ? 200 : 503, { ok: ready, persistent: PERSIST, initial_load_ok: initialLoadOk, last_persist_ok: lastPersistOk });
  }
  if (url === '/api/total' && req.method === 'GET') {
    if (!ready) return json(res, 503, { error: 'starting' });
    return json(res, 200, { visits: state.visits });
  }
  if (url === '/api/visit' && (req.method === 'GET' || req.method === 'POST')) {
    if (!ready) return json(res, 503, { error: 'starting' });
    if (L.isAutomatedVisit(req.headers)) {
      return json(res, 200, { visits: state.visits, counted: false });
    }
    try {
      const ip = L.clientIp(req.headers, req.socket.remoteAddress);
      const r = await handleVisit(ip);
      return json(res, 200, { visits: r.visits, counted: r.counted });
    } catch (e) {
      log('Erreur visite : ' + e.message);
      return json(res, 500, { error: 'internal' });
    }
  }
  if (url === '/api/proposer') {
    if (req.method !== 'POST') {
      return json(res, 405, { ok: false, erreur: 'Méthode non autorisée.' });
    }
    if (!ready) return json(res, 503, { ok: false, erreur: 'Service en cours de démarrage, réessayez dans quelques secondes.' });
    let body;
    try {
      body = await readJsonBody(req, 12288);
    } catch (e) {
      return json(res, 400, { ok: false, erreur: e.message === 'too_large' ? 'Formulaire trop volumineux.' : 'Données invalides.' });
    }
    if (!L.isPlainObject(body)) {
      return json(res, 400, { ok: false, erreur: 'Données invalides.' });
    }
    // Honeypot anti-bot
    if (cleanStr(body.website || body.hp, 40)) {
      return json(res, 200, { ok: true, id: 'PROP-0000' });
    }
    const ip = L.clientIp(req.headers, req.socket.remoteAddress);
    const ipHash = L.hashIp(SALT, ip);
    const rateRes = checkPropRate(ipHash);
    if (!rateRes.ok) {
      return json(res, 429, { ok: false, erreur: 'Trop de propositions envoyées récemment. Réessayez plus tard.' });
    }
    const profil = body.profil === 'association' ? 'association' : 'particulier';
    const nom = cleanStr(body.nom || body.Nom, 160);
    const type = cleanStr(body.type || body.Type || body.domaine, 120);
    if (nom.length < 2 || type.length < 2) {
      return json(res, 400, { ok: false, erreur: 'Le nom et la catégorie/domaine sont obligatoires.' });
    }
    const rawLien = body.lien_source !== undefined ? body.lien_source : body.Lien_Source;
    const lienSource = L.sanitizeHttpUrl(rawLien, 300);
    if (lienSource === null) {
      return json(res, 400, { ok: false, erreur: 'Le lien source doit être une URL http:// ou https:// valide.' });
    }
    const pubRaw = Array.isArray(body.public_vise) ? body.public_vise.map(x => cleanStr(x, 60)).filter(Boolean).slice(0, 10) : cleanStr(body.public_vise || body.Public_Vise, 200);
    const id = 'PROP-' + new Date().toISOString().slice(0, 10).replace(/-/g, '') + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    const entry = {
      id,
      received_at: new Date().toISOString(),
      profil,
      nom,
      type,
      lieu: cleanStr(body.lieu, 160),
      adresse: cleanStr(body.adresse || body.Adresse, 220),
      date_mode: cleanStr(body.date_mode, 40),
      date_iso: cleanStr(body.date_iso, 32),
      heure: cleanStr(body.heure, 32),
      jours_permanence: cleanStr(body.jours_permanence, 160),
      horaires: cleanStr(body.horaires || body.Horaires, 180),
      prix: cleanStr(body.prix || body.Prix, 80),
      prix_detail: cleanStr(body.prix_detail, 120),
      conditions_acces: cleanStr(body.conditions_acces, 120),
      public_vise: pubRaw,
      nb_participants: cleanStr(body.nb_participants || body.Nb_Participants, 80),
      contact: cleanStr(body.contact, 160),
      lien_source: lienSource,
      description: cleanStr(body.description || body.Description, 1200),
      ip_hash_prefix: ipHash.slice(0, 12),
      statut: 'en_attente',
    };
    try {
      const resSave = await enqueue(() => persistProposition(entry));
      if (!resSave.ok) {
        if (resSave.reason === 'capacity') {
          return json(res, 429, { ok: false, erreur: 'Boîte de propositions temporairement pleine, réessayez plus tard.' });
        }
        return json(res, 500, { ok: false, erreur: 'Enregistrement impossible pour le moment, réessayez.' });
      }
      return json(res, 200, { ok: true, id, profil });
    } catch (e) {
      log('Erreur proposition : ' + e.message);
      return json(res, 500, { ok: false, erreur: 'Erreur interne.' });
    }
  }
  return json(res, 404, { error: 'not_found' });
});

async function tryInitialLoad(attempt) {
  try {
    await setupGit();
    if (PERSIST) {
      const s = readStateFile();
      if (!s) throw new Error('compteur.json illisible');
      state = L.mergeState(state, s, Math.floor(Date.now() / 1000));
    }
    initialLoadOk = true;
    ready = true;
    log('État chargé : ' + state.visits + ' visites, ' + Object.keys(state.ips).length + ' empreinte(s) active(s)');
  } catch (e) {
    const delayMs = Math.min(60000, 15000 * Math.max(1, attempt));
    log('Initialisation persistance échouée (tentative ' + attempt + ', nouvel essai dans ' + Math.round(delayMs / 1000) + 's) : ' + e.message);
    setTimeout(() => { tryInitialLoad(attempt + 1); }, delayMs).unref();
  }
}

server.listen(PORT, '0.0.0.0', () => {
  log('Écoute sur le port ' + PORT);
  tryInitialLoad(1);
});

setInterval(() => {
  if (!PERSIST || !ready || !initialLoadOk) return;
  enqueue(async () => { try { await syncFromRemote(); } catch (e) { log('Sync : ' + e.message); } });
}, 10 * 60 * 1000).unref();
