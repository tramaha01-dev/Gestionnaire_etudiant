const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'tramaha01@gmail.com').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Mahamadoutra2006';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');
const PUBLIC_DIR = path.join(__dirname, 'public');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    banned INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS students (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    nom TEXT NOT NULL,
    matricule TEXT,
    sexe TEXT,
    niveau TEXT,
    annee TEXT,
    filiere TEXT,
    annee_scolaire TEXT,
    promotion TEXT,
    periode TEXT,
    note REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS activity_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    action TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS student_registry (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    matricule TEXT,
    nom TEXT NOT NULL,
    prenom TEXT,
    annee_scolaire_inscription TEXT,
    filiere TEXT,
    niveau TEXT,
    annee TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS module_records (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    module TEXT NOT NULL,
    data_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS app_settings (
    owner_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (owner_id, key)
  );
`);

function ensureColumn(table, column, def) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${def}`);
}
ensureColumn('users', 'role', "TEXT NOT NULL DEFAULT 'user'");
ensureColumn('students', 'details_json', "TEXT");
ensureColumn('students', 'prenom', "TEXT");
ensureColumn('student_registry', 'prenom', "TEXT");
ensureColumn('student_registry', 'photo', "TEXT");
ensureColumn('student_registry', 'cycles_inscrits', "TEXT");
ensureColumn('student_registry', 'nombre_cycles', "TEXT");
ensureColumn('students', 'photo', "TEXT");

ensureColumn('users', 'security_question', "TEXT");
ensureColumn('users', 'security_answer_hash', "TEXT");

function nowIso() { return new Date().toISOString(); }
function uid() { return crypto.randomBytes(16).toString('hex'); }
function normalizeEmail(email) { return String(email || '').trim().toLowerCase(); }
function isValidEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim()); }
function normalizeName(name) { return String(name || '').trim().replace(/\s+/g, ' '); }
function normalizeText(v) { return String(v || '').trim().replace(/\s+/g, ' '); }
function clampNote(n) { const x = Number(n); if (!Number.isFinite(x)) return 0; return Math.min(20, Math.max(0, Math.round(x * 100) / 100)); }

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  try {
    const [algo, salt, hash] = String(stored || '').split(':');
    if (algo !== 'scrypt' || !salt || !hash) return false;
    const actual = Buffer.from(hash, 'hex');
    const test = crypto.scryptSync(String(password), salt, 64);
    return actual.length === test.length && crypto.timingSafeEqual(actual, test);
  } catch { return false; }
}

function logActivity(userId, action, details) {
  try {
    db.prepare('INSERT INTO activity_logs (id,user_id,action,details,created_at) VALUES (?,?,?,?,?)')
      .run(uid(), userId || null, action, details ? String(details).slice(0, 500) : null, nowIso());
  } catch {}
}

function seedAdmin() {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(ADMIN_EMAIL);
  if (!existing) {
    db.prepare('INSERT INTO users (id,name,email,password_hash,role,banned,created_at) VALUES (?,?,?,?,?,?,?)')
      .run(uid(), 'Administrateur (Développeur)', ADMIN_EMAIL, hashPassword(ADMIN_PASSWORD), 'admin', 0, nowIso());
    console.log('Admin créé:', ADMIN_EMAIL);
  } else {
    db.prepare("UPDATE users SET role='admin', banned=0 WHERE email=?").run(ADMIN_EMAIL);
  }
}
seedAdmin();

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), ...extraHeaders });
  res.end(body);
}
function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}
function getBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => { data += chunk; if (data.length > 2_000_000) { reject(new Error('Payload trop volumineux')); req.destroy(); } });
    req.on('end', () => { if (!data) return resolve({}); try { resolve(JSON.parse(data)); } catch { reject(new Error('JSON invalide')); } });
    req.on('error', reject);
  });
}
function publicUser(u) { return { id: u.id, name: u.name, email: u.email, role: u.role, banned: !!u.banned, createdAt: u.created_at }; }
function getAuthUser(req) {
  const cookies = parseCookies(req);
  const token = cookies.session;
  if (!token) return null;
  return db.prepare(`SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?`).get(token) || null;
}
function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', `session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 7}`);
}
function clearSessionCookie(res) { res.setHeader('Set-Cookie', 'session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0'); }

function serveStatic(req, res) {
  let reqPath = decodeURIComponent((req.url || '/').split('?')[0]);
  if (reqPath === '/') reqPath = '/index.html';
  const filePath = path.normalize(path.join(PUBLIC_DIR, reqPath));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end('Forbidden'); }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found'); }
    const ext = path.extname(filePath).toLowerCase();
    const types = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'application/javascript; charset=utf-8', '.json':'application/json; charset=utf-8', '.png':'image/png', '.jpg':'image/jpeg', '.jpeg':'image/jpeg', '.svg':'image/svg+xml', '.ico':'image/x-icon' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
    res.end(data);
  });
}

function mapStudentRow(r) {
  let details = null;
  try { details = r.details_json ? JSON.parse(r.details_json) : null; } catch { details = null; }
  return {
    id: r.id,
    nom: r.nom,
    prenom: r.prenom || '',
    matricule: r.matricule || '',
    sexe: r.sexe || '',
    niveau: r.niveau || '',
    annee: r.annee || '',
    filiere: r.filiere || '',
    anneeScolaire: r.annee_scolaire || '',
    promotion: r.promotion || '',
    periode: r.periode || '',
    note: Number(r.note || 0),
    details,
    photo: r.photo || '',
    createdAt: r.created_at ? Date.parse(r.created_at) || Date.now() : Date.now()
  };
}

function safePhoto(v) {
  const s = String(v || '');
  if (!s) return '';
  if (!s.startsWith('data:image/')) return '';
  return s.length <= 350000 ? s : ''; // ~250KB
}
function mapRegistryRow(r) {
  return {
    id: r.id,
    matricule: r.matricule || '',
    nom: r.nom || '',
    prenom: r.prenom || '',
    anneeScolaireInscription: r.annee_scolaire_inscription || '',
    filiere: r.filiere || '',
    niveau: r.niveau || '',
    annee: r.annee || '',
    photo: r.photo || '',
    cyclesInscrits: r.cycles_inscrits || '',
    nombreCycles: r.nombre_cycles || '',
    createdAt: r.created_at ? Date.parse(r.created_at) || Date.now() : Date.now()
  };
}

function validateRegistryInput(body) {
  const nom = normalizeName(body.nom);
  const prenom = normalizeName(body.prenom || body.prenom === '' ? body.prenom : (body.prénom || ''));
  if (!nom || nom.length < 2) return { error: 'Nom invalide.' };
  if (!/^[A-Za-zÀ-ÖØ-öø-ÿ' -]+$/.test(nom)) return { error: 'Nom invalide.' };
  if (prenom && !/^[A-Za-zÀ-ÖØ-öø-ÿ' -]+$/.test(prenom)) return { error: 'Prénom invalide.' };
  const niveau = normalizeText(body.niveau);
  const annee = normalizeText(body.annee);
  const filiere = normalizeText(body.filiere);
  if (!niveau) return { error: 'Niveau requis.' };
  if (!annee) return { error: 'Année requise.' };
  if (!filiere) return { error: 'Filière requise.' };
  return {
    value: {
      matricule: normalizeText(body.matricule),
      nom,
      prenom: normalizeText(body.prenom || body.prénom || ''),
      annee_scolaire_inscription: normalizeText(body.anneeScolaireInscription || body.anneeScolaire || ''),
      filiere,
      niveau,
      annee,
      photo: safePhoto(body.photo),
      cycles_inscrits: normalizeText(body.cyclesInscrits || body.cycleInscrit || ''),
      nombre_cycles: normalizeText(body.nombreCycles || '')
    }
  };
}

function validateStudentInput(body) {
  const nom = normalizeName(body.nom);
  const note = clampNote(body.note);
  if (!nom || nom.length < 2) return { error: 'Nom invalide.' };
  if (!/^[A-Za-zÀ-ÖØ-öø-ÿ' -]+$/.test(nom)) return { error: 'Nom invalide.' };
  const niveau = normalizeText(body.niveau);
  const annee = normalizeText(body.annee);
  const filiere = normalizeText(body.filiere);
  if (!niveau) return { error: 'Niveau requis.' };
  if (!annee) return { error: 'Année requise.' };
  if (!filiere) return { error: 'Filière requise.' };
  return {
    value: {
      nom,
      prenom: normalizeText(body.prenom),
      matricule: normalizeText(body.matricule),
      sexe: (body.sexe === 'M' || body.sexe === 'F') ? body.sexe : '',
      niveau,
      annee,
      filiere,
      annee_scolaire: normalizeText(body.anneeScolaire),
      promotion: normalizeText(body.promotion),
      periode: normalizeText(body.periode),
      note,
      photo: safePhoto(body.photo),
      details_json: body.details ? JSON.stringify(body.details).slice(0, 200000) : null
    }
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const method = req.method;
  const pathname = url.pathname;
  try {
    if (method === 'POST' && pathname === '/api/register') {
      const body = await getBody(req);
      const name = normalizeName(body.name);
      const email = normalizeEmail(body.email);
      const password = String(body.password || '');
      const securityQuestion = normalizeText(body.securityQuestion);
      const securityAnswer = normalizeText(body.securityAnswer).toLowerCase();
      if (!name || name.length < 2) return sendJson(res, 400, { error: 'Nom invalide.' });
      if (!isValidEmail(email)) return sendJson(res, 400, { error: 'Adresse e-mail invalide.' });
      if (password.length < 6) return sendJson(res, 400, { error: 'Le mot de passe doit contenir au moins 6 caractères.' });
      if (!securityQuestion || securityQuestion.length < 5) return sendJson(res, 400, { error: 'Veuillez choisir ou saisir une question de sécurité.' });
      if (!securityAnswer || securityAnswer.length < 2) return sendJson(res, 400, { error: 'Veuillez saisir la réponse de sécurité.' });
      const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
      if (exists) return sendJson(res, 409, { error: 'Un compte existe déjà avec cet e-mail.' });
      const id = uid();
      db.prepare('INSERT INTO users (id,name,email,password_hash,role,banned,created_at,security_question,security_answer_hash) VALUES (?,?,?,?,?,?,?,?,?)')
        .run(id, name, email, hashPassword(password), 'user', 0, nowIso(), securityQuestion, hashPassword(securityAnswer));
      const token = uid() + uid();
      db.prepare('INSERT INTO sessions (token,user_id,created_at) VALUES (?,?,?)').run(token, id, nowIso());
      setSessionCookie(res, token);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
      logActivity(id, 'register', email);
      return sendJson(res, 201, { user: publicUser(user) });
    }

    if (method === 'POST' && pathname === '/api/login') {
      const body = await getBody(req);
      const email = normalizeEmail(body.email);
      const password = String(body.password || '');
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!user || !verifyPassword(password, user.password_hash)) return sendJson(res, 401, { error: 'E-mail ou mot de passe incorrect.' });
      if (user.banned) return sendJson(res, 403, { error: "Ce compte a été banni. Contactez l'administrateur." });
      const token = uid() + uid();
      db.prepare('INSERT INTO sessions (token,user_id,created_at) VALUES (?,?,?)').run(token, user.id, nowIso());
      setSessionCookie(res, token);
      logActivity(user.id, 'login', email);
      return sendJson(res, 200, { user: publicUser(user) });
    }

    if (method === 'POST' && pathname === '/api/logout') {
      const cookies = parseCookies(req);
      if (cookies.session) db.prepare('DELETE FROM sessions WHERE token = ?').run(cookies.session);
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'GET' && pathname === '/api/me') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) { clearSessionCookie(res); return sendJson(res, 403, { error: 'Compte banni.' }); }
      return sendJson(res, 200, { user: publicUser(user) });
    }

    if (method === 'GET' && pathname === '/api/auth/security-question') {
      const email = normalizeEmail(url.searchParams.get('email'));
      if (!isValidEmail(email)) return sendJson(res, 400, { error: 'Adresse e-mail invalide.' });
      const user = db.prepare('SELECT security_question FROM users WHERE email = ?').get(email);
      if (!user || !user.security_question) return sendJson(res, 404, { error: 'Aucune question de sécurité trouvée pour ce compte.' });
      return sendJson(res, 200, { question: user.security_question });
    }

    if (method === 'POST' && pathname === '/api/auth/reset-password') {
      const body = await getBody(req);
      const email = normalizeEmail(body.email);
      const answer = normalizeText(body.securityAnswer).toLowerCase();
      const newPassword = String(body.newPassword || '');
      if (!isValidEmail(email)) return sendJson(res, 400, { error: 'Adresse e-mail invalide.' });
      if (!answer) return sendJson(res, 400, { error: 'Réponse de sécurité requise.' });
      if (newPassword.length < 6) return sendJson(res, 400, { error: 'Le nouveau mot de passe doit contenir au moins 6 caractères.' });
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!user || !user.security_answer_hash) return sendJson(res, 400, { error: 'Impossible de réinitialiser ce compte.' });
      if (!verifyPassword(answer, user.security_answer_hash)) return sendJson(res, 401, { error: 'Réponse de sécurité incorrecte.' });
      db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(newPassword), user.id);
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
      logActivity(user.id, 'password_reset', email);
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'POST' && pathname === '/api/me/reset-app') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      const body = await getBody(req);
      const password = String(body.password || '');
      if (!verifyPassword(password, user.password_hash)) return sendJson(res, 401, { error: 'Mot de passe incorrect.' });
      db.prepare('DELETE FROM module_records WHERE owner_id=?').run(user.id);
      db.prepare('DELETE FROM students WHERE owner_id=?').run(user.id);
      db.prepare('DELETE FROM student_registry WHERE owner_id=?').run(user.id);
      logActivity(user.id, 'reset_app', user.email);
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'POST' && pathname === '/api/me/password') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      const body = await getBody(req);
      const oldPassword = String(body.oldPassword || '');
      const newPassword = String(body.newPassword || '');
      if (!verifyPassword(oldPassword, user.password_hash)) return sendJson(res, 400, { error: 'Ancien mot de passe incorrect.' });
      if (newPassword.length < 6) return sendJson(res, 400, { error: 'Le nouveau mot de passe doit contenir au moins 6 caractères.' });
      db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(newPassword), user.id);
      logActivity(user.id, 'password_change', user.email);
      return sendJson(res, 200, { ok: true });
    }

    // Student registry (liste unique des étudiants)
    if (pathname.startsWith('/api/registry')) {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });

      if (method === 'GET' && pathname === '/api/registry') {
        const rows = db.prepare('SELECT * FROM student_registry WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
        return sendJson(res, 200, { students: rows.map(mapRegistryRow) });
      }

      if (method === 'POST' && pathname === '/api/registry') {
        const body = await getBody(req);
        const v = validateRegistryInput(body);
        if (v.error) return sendJson(res, 400, { error: v.error });
        // no duplicates
        if (v.value.matricule) {
          const dupMat = db.prepare('SELECT id FROM student_registry WHERE owner_id=? AND LOWER(matricule)=LOWER(?)').get(user.id, v.value.matricule);
          if (dupMat) return sendJson(res, 409, { error: 'Ce matricule existe déjà dans la liste des étudiants.' });
        }
        const dup = db.prepare(`SELECT id FROM student_registry WHERE owner_id=? AND LOWER(nom)=LOWER(?) AND LOWER(COALESCE(prenom,''))=LOWER(?) AND LOWER(niveau)=LOWER(?) AND LOWER(annee)=LOWER(?) AND LOWER(filiere)=LOWER(?)`).get(user.id, v.value.nom, v.value.prenom, v.value.niveau, v.value.annee, v.value.filiere);
        if (dup) return sendJson(res, 409, { error: 'Cet étudiant existe déjà dans la liste (doublon).' });
        const id = uid();
        const createdAt = nowIso();
        db.prepare(`INSERT INTO student_registry (id,owner_id,matricule,nom,prenom,annee_scolaire_inscription,filiere,niveau,annee,photo,cycles_inscrits,nombre_cycles,created_at,updated_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, user.id, v.value.matricule, v.value.nom, v.value.prenom, v.value.annee_scolaire_inscription, v.value.filiere, v.value.niveau, v.value.annee, v.value.photo, v.value.cycles_inscrits, v.value.nombre_cycles, createdAt, createdAt);
        logActivity(user.id, 'registry_create', `${v.value.nom} ${v.value.prenom}`.trim());
        const row = db.prepare('SELECT * FROM student_registry WHERE id=? AND owner_id=?').get(id, user.id);
        return sendJson(res, 201, { student: mapRegistryRow(row) });
      }

      const regIdMatch = pathname.match(/^\/api\/registry\/([^\/]+)$/);
      if (regIdMatch) {
        const id = decodeURIComponent(regIdMatch[1]);
        if (method === 'PUT') {
          const body = await getBody(req);
          const v = validateRegistryInput(body);
          if (v.error) return sendJson(res, 400, { error: v.error });
          const existing = db.prepare('SELECT id FROM student_registry WHERE id=? AND owner_id=?').get(id, user.id);
          if (!existing) return sendJson(res, 404, { error: 'Étudiant introuvable.' });
          if (v.value.matricule) {
            const dupMat = db.prepare('SELECT id FROM student_registry WHERE owner_id=? AND LOWER(matricule)=LOWER(?) AND id<>?').get(user.id, v.value.matricule, id);
            if (dupMat) return sendJson(res, 409, { error: 'Ce matricule existe déjà dans la liste des étudiants.' });
          }
          const dup = db.prepare(`SELECT id FROM student_registry WHERE owner_id=? AND LOWER(nom)=LOWER(?) AND LOWER(COALESCE(prenom,''))=LOWER(?) AND LOWER(niveau)=LOWER(?) AND LOWER(annee)=LOWER(?) AND LOWER(filiere)=LOWER(?) AND id<>?`).get(user.id, v.value.nom, v.value.prenom, v.value.niveau, v.value.annee, v.value.filiere, id);
          if (dup) return sendJson(res, 409, { error: 'Cet étudiant existe déjà dans la liste (doublon).' });
          db.prepare(`UPDATE student_registry SET matricule=?,nom=?,prenom=?,annee_scolaire_inscription=?,filiere=?,niveau=?,annee=?,photo=?,cycles_inscrits=?,nombre_cycles=?,updated_at=? WHERE id=? AND owner_id=?`)
            .run(v.value.matricule, v.value.nom, v.value.prenom, v.value.annee_scolaire_inscription, v.value.filiere, v.value.niveau, v.value.annee, v.value.photo, v.value.cycles_inscrits, v.value.nombre_cycles, nowIso(), id, user.id);
          logActivity(user.id, 'registry_update', `${v.value.nom} ${v.value.prenom}`.trim());
          const row = db.prepare('SELECT * FROM student_registry WHERE id=? AND owner_id=?').get(id, user.id);
          return sendJson(res, 200, { student: mapRegistryRow(row) });
        }
        if (method === 'DELETE') {
          const existing = db.prepare('SELECT nom,prenom FROM student_registry WHERE id=? AND owner_id=?').get(id, user.id);
          if (!existing) return sendJson(res, 404, { error: 'Étudiant introuvable.' });
          db.prepare('DELETE FROM student_registry WHERE id=? AND owner_id=?').run(id, user.id);
          logActivity(user.id, 'registry_delete', `${existing.nom} ${existing.prenom||''}`.trim());
          return sendJson(res, 200, { ok: true });
        }
      }

      if (method === 'POST' && pathname === '/api/registry/bulk-delete') {
        const body = await getBody(req);
        const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 500) : [];
        if (!ids.length) return sendJson(res, 400, { error: 'Aucun id fourni.' });
        const stmt = db.prepare('DELETE FROM student_registry WHERE id=? AND owner_id=?');
        let count = 0;
        for (const id of ids) { const info = stmt.run(id, user.id); count += info.changes || 0; }
        logActivity(user.id, 'registry_bulk_delete', `${count} supprimé(s)`);
        return sendJson(res, 200, { ok: true, count });
      }

      return sendJson(res, 404, { error: 'Route étudiants introuvable.' });
    }

    // Students (per authenticated user)
    if (pathname.startsWith('/api/students')) {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });

      if (method === 'GET' && pathname === '/api/students') {
        const rows = db.prepare('SELECT * FROM students WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
        return sendJson(res, 200, { students: rows.map(mapStudentRow) });
      }

      if (method === 'POST' && pathname === '/api/students') {
        const body = await getBody(req);
        const v = validateStudentInput(body);
        if (v.error) return sendJson(res, 400, { error: v.error });
        const id = uid();
        const createdAt = nowIso();
        db.prepare(`INSERT INTO students (id,owner_id,nom,prenom,matricule,sexe,niveau,annee,filiere,annee_scolaire,promotion,periode,note,photo,details_json,created_at,updated_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
          .run(id, user.id, v.value.nom, v.value.prenom, v.value.matricule, v.value.sexe, v.value.niveau, v.value.annee, v.value.filiere, v.value.annee_scolaire, v.value.promotion, v.value.periode, v.value.note, v.value.photo, v.value.details_json, createdAt, createdAt);
        logActivity(user.id, 'student_create', v.value.nom);
        const row = db.prepare('SELECT * FROM students WHERE id=? AND owner_id=?').get(id, user.id);
        return sendJson(res, 201, { student: mapStudentRow(row) });
      }

      const idMatch = pathname.match(/^\/api\/students\/([^\/]+)$/);
      if (idMatch) {
        const id = decodeURIComponent(idMatch[1]);
        if (method === 'PUT') {
          const body = await getBody(req);
          const v = validateStudentInput(body);
          if (v.error) return sendJson(res, 400, { error: v.error });
          const existing = db.prepare('SELECT id FROM students WHERE id=? AND owner_id=?').get(id, user.id);
          if (!existing) return sendJson(res, 404, { error: 'Étudiant introuvable.' });
          db.prepare(`UPDATE students SET nom=?,prenom=?,matricule=?,sexe=?,niveau=?,annee=?,filiere=?,annee_scolaire=?,promotion=?,periode=?,note=?,photo=?,details_json=?,updated_at=? WHERE id=? AND owner_id=?`)
            .run(v.value.nom, v.value.prenom, v.value.matricule, v.value.sexe, v.value.niveau, v.value.annee, v.value.filiere, v.value.annee_scolaire, v.value.promotion, v.value.periode, v.value.note, v.value.photo, v.value.details_json, nowIso(), id, user.id);
          logActivity(user.id, 'student_update', v.value.nom);
          const row = db.prepare('SELECT * FROM students WHERE id=? AND owner_id=?').get(id, user.id);
          return sendJson(res, 200, { student: mapStudentRow(row) });
        }
        if (method === 'DELETE') {
          const existing = db.prepare('SELECT nom FROM students WHERE id=? AND owner_id=?').get(id, user.id);
          if (!existing) return sendJson(res, 404, { error: 'Étudiant introuvable.' });
          db.prepare('DELETE FROM students WHERE id=? AND owner_id=?').run(id, user.id);
          logActivity(user.id, 'student_delete', existing.nom);
          return sendJson(res, 200, { ok: true });
        }
      }

      if (method === 'POST' && pathname === '/api/students/bulk-delete') {
        const body = await getBody(req);
        const ids = Array.isArray(body.ids) ? body.ids.map(String).slice(0, 500) : [];
        if (!ids.length) return sendJson(res, 400, { error: 'Aucun id fourni.' });
        const stmt = db.prepare('DELETE FROM students WHERE id=? AND owner_id=?');
        let count = 0;
        for (const id of ids) { const info = stmt.run(id, user.id); count += info.changes || 0; }
        logActivity(user.id, 'student_bulk_delete', String(count));
        return sendJson(res, 200, { ok: true, deleted: count });
      }

      return sendJson(res, 404, { error: 'Route étudiants introuvable.' });
    }

    // Integrations (Email/SMS) - real sending
    function getIntegrationSettings(ownerId) {
      const row = db.prepare('SELECT value_json FROM app_settings WHERE owner_id=? AND key=?').get(ownerId, 'integrations');
      let v = {};
      try { v = row ? JSON.parse(row.value_json || '{}') : {}; } catch { v = {}; }
      return {
        emailProvider: String(v.emailProvider || 'resend'),
        resendApiKey: String(v.resendApiKey || process.env.RESEND_API_KEY || ''),
        emailFrom: String(v.emailFrom || process.env.EMAIL_FROM || ''),
        smsProvider: String(v.smsProvider || 'twilio'),
        twilioAccountSid: String(v.twilioAccountSid || process.env.TWILIO_ACCOUNT_SID || ''),
        twilioAuthToken: String(v.twilioAuthToken || process.env.TWILIO_AUTH_TOKEN || ''),
        twilioFrom: String(v.twilioFrom || process.env.TWILIO_FROM || '')
      };
    }
    function saveIntegrationSettings(ownerId, body) {
      const cur = getIntegrationSettings(ownerId);
      const next = {
        emailProvider: 'resend',
        resendApiKey: String(body.resendApiKey ?? cur.resendApiKey).trim(),
        emailFrom: String(body.emailFrom ?? cur.emailFrom).trim(),
        smsProvider: 'twilio',
        twilioAccountSid: String(body.twilioAccountSid ?? cur.twilioAccountSid).trim(),
        twilioAuthToken: String(body.twilioAuthToken ?? cur.twilioAuthToken).trim(),
        twilioFrom: String(body.twilioFrom ?? cur.twilioFrom).trim()
      };
      db.prepare(`INSERT INTO app_settings (owner_id,key,value_json,updated_at) VALUES (?,?,?,?)
        ON CONFLICT(owner_id,key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`)
        .run(ownerId, 'integrations', JSON.stringify(next), nowIso());
      return next;
    }
    function maskSecret(s) {
      const v = String(s || '');
      if (!v) return '';
      if (v.length <= 6) return '***';
      return v.slice(0, 3) + '***' + v.slice(-3);
    }

    if (pathname === '/api/integrations' && (method === 'GET' || method === 'POST')) {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });
      if (method === 'GET') {
        const s = getIntegrationSettings(user.id);
        return sendJson(res, 200, { integrations: { ...s, resendApiKey: maskSecret(s.resendApiKey), twilioAuthToken: maskSecret(s.twilioAuthToken), hasResendApiKey: !!s.resendApiKey, hasTwilioAuthToken: !!s.twilioAuthToken } });
      }
      const body = await getBody(req);
      const saved = saveIntegrationSettings(user.id, body || {});
      logActivity(user.id, 'integrations_update', 'ok');
      return sendJson(res, 200, { ok: true, integrations: { ...saved, resendApiKey: maskSecret(saved.resendApiKey), twilioAuthToken: maskSecret(saved.twilioAuthToken), hasResendApiKey: !!saved.resendApiKey, hasTwilioAuthToken: !!saved.twilioAuthToken } });
    }

    if (method === 'POST' && pathname === '/api/send-email') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });
      const body = await getBody(req);
      const to = String(body.to || '').trim();
      const subject = String(body.subject || '').trim();
      const message = String(body.message || '').trim();
      if (!to || !subject || !message) return sendJson(res, 400, { error: 'Destinataire, sujet et message requis.' });
      const s = getIntegrationSettings(user.id);
      if (!s.resendApiKey || !s.emailFrom) return sendJson(res, 400, { error: 'Configuration email manquante (clé Resend + expéditeur).' });
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${s.resendApiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ from: s.emailFrom, to: [to], subject, text: message })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) return sendJson(res, 502, { error: (data && (data.message || data.error)) || 'Echec envoi email.' });
      logActivity(user.id, 'send_email', to);
      return sendJson(res, 200, { ok: true, id: data.id || null });
    }

    if (method === 'POST' && pathname === '/api/send-sms') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });
      const body = await getBody(req);
      const to = String(body.to || '').trim();
      const message = String(body.message || '').trim();
      if (!to || !message) return sendJson(res, 400, { error: 'Numéro destinataire et message requis.' });
      const s = getIntegrationSettings(user.id);
      if (!s.twilioAccountSid || !s.twilioAuthToken || !s.twilioFrom) return sendJson(res, 400, { error: 'Configuration SMS Twilio manquante (Account SID, Auth Token, numéro expéditeur).' });
      const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(s.twilioAccountSid)}/Messages.json`;
      const form = new URLSearchParams({ To: to, From: s.twilioFrom, Body: message });
      const auth = Buffer.from(`${s.twilioAccountSid}:${s.twilioAuthToken}`).toString('base64');
      const resp = await fetch(url, { method: 'POST', headers: { 'Authorization': `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString() });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) return sendJson(res, 502, { error: (data && (data.message || data.error_message)) || 'Echec envoi SMS.' });
      logActivity(user.id, 'send_sms', to);
      return sendJson(res, 200, { ok: true, sid: data.sid || null, status: data.status || null });
    }

    // Generic module records (structure, presence, exams, payments, documents, announcements, archives)
    if (pathname.startsWith('/api/modules/')) {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });
      const parts = pathname.split('/').filter(Boolean); // ['api','modules',':module',':id?']
      const moduleName = String(parts[2] || '').trim().toLowerCase();
      const recId = parts[3] ? String(parts[3]) : null;
      const allowed = new Set(['structure','presence','exams','payments','documents','announcements','archives','settings_ext']);
      if (!allowed.has(moduleName)) return sendJson(res, 400, { error: 'Module invalide.' });

      if (method === 'GET' && parts.length === 3) {
        const rows = db.prepare('SELECT * FROM module_records WHERE owner_id=? AND module=? ORDER BY created_at DESC LIMIT 1000').all(user.id, moduleName);
        const items = rows.map(r => {
          let data = {};
          try { data = JSON.parse(r.data_json || '{}'); } catch { data = {}; }
          return { id: r.id, module: r.module, ...data, createdAt: r.created_at, updatedAt: r.updated_at };
        });
        return sendJson(res, 200, { items });
      }

      if (method === 'POST' && parts.length === 3) {
        const body = await getBody(req);
        const data = (body && typeof body === 'object' && !Array.isArray(body)) ? { ...body } : {};
        delete data.id; delete data.createdAt; delete data.updatedAt; delete data.module;
        const id = uid();
        const ts = nowIso();
        db.prepare('INSERT INTO module_records (id, owner_id, module, data_json, created_at, updated_at) VALUES (?,?,?,?,?,?)')
          .run(id, user.id, moduleName, JSON.stringify(data), ts, ts);
        logActivity(user.id, 'module_create', moduleName);
        return sendJson(res, 201, { item: { id, module: moduleName, ...data, createdAt: ts, updatedAt: ts } });
      }

      if (method === 'PUT' && parts.length === 4 && recId) {
        const row = db.prepare('SELECT * FROM module_records WHERE id=? AND owner_id=? AND module=?').get(recId, user.id, moduleName);
        if (!row) return sendJson(res, 404, { error: 'Élément introuvable.' });
        const body = await getBody(req);
        const data = (body && typeof body === 'object' && !Array.isArray(body)) ? { ...body } : {};
        delete data.id; delete data.createdAt; delete data.updatedAt; delete data.module;
        let prev = {}; try { prev = JSON.parse(row.data_json || '{}'); } catch { prev = {}; }
        const merged = { ...prev, ...data };
        const ts = nowIso();
        db.prepare('UPDATE module_records SET data_json=?, updated_at=? WHERE id=? AND owner_id=? AND module=?')
          .run(JSON.stringify(merged), ts, recId, user.id, moduleName);
        return sendJson(res, 200, { item: { id: recId, module: moduleName, ...merged, createdAt: row.created_at, updatedAt: ts } });
      }

      if (method === 'DELETE' && parts.length === 4 && recId) {
        const info = db.prepare('DELETE FROM module_records WHERE id=? AND owner_id=? AND module=?').run(recId, user.id, moduleName);
        if (!info.changes) return sendJson(res, 404, { error: 'Élément introuvable.' });
        logActivity(user.id, 'module_delete', moduleName);
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { error: 'Route module introuvable.' });
    }

    // Backup
    if (method === 'GET' && pathname === '/api/backup') {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      const rows = db.prepare('SELECT * FROM students WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
      const regRows = db.prepare('SELECT * FROM student_registry WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
      const modRows = db.prepare('SELECT * FROM module_records WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
      const modules = {};
      for (const r of modRows) {
        let data = {}; try { data = JSON.parse(r.data_json || '{}'); } catch {}
        (modules[r.module] ||= []).push({ id: r.id, ...data, createdAt: r.created_at, updatedAt: r.updated_at });
      }
      return sendJson(res, 200, { exportedAt: nowIso(), students: rows.map(mapStudentRow), registry: regRows, modules });
    }

    // Admin
    if (pathname.startsWith('/api/admin/')) {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Non connecté.' });
      if (user.banned) return sendJson(res, 403, { error: 'Compte banni.' });
      if (user.role !== 'admin') return sendJson(res, 403, { error: "Accès réservé à l'administrateur." });

      if (method === 'GET' && pathname === '/api/admin/users') {
        const users = db.prepare(`SELECT * FROM users ORDER BY CASE WHEN role='admin' THEN 0 ELSE 1 END, created_at DESC`).all();
        return sendJson(res, 200, { users: users.map(publicUser) });
      }
      if (method === 'GET' && pathname === '/api/admin/logs') {
        const logs = db.prepare(`SELECT l.*, u.email as user_email FROM activity_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.created_at DESC LIMIT 200`).all();
        return sendJson(res, 200, { logs });
      }
      const banMatch = pathname.match(/^\/api\/admin\/users\/([^\/]+)\/ban$/);
      if (method === 'POST' && banMatch) {
        const id = decodeURIComponent(banMatch[1]);
        const target = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        if (!target) return sendJson(res, 404, { error: 'Utilisateur introuvable.' });
        if (target.role === 'admin') return sendJson(res, 400, { error: "Le compte admin ne peut pas être banni." });
        const body = await getBody(req);
        const banned = body.banned ? 1 : 0;
        db.prepare('UPDATE users SET banned = ? WHERE id = ?').run(banned, id);
        if (banned) db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
        logActivity(user.id, banned ? 'ban_user' : 'unban_user', target.email);
        const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        return sendJson(res, 200, { user: publicUser(updated) });
      }
      const roleMatch = pathname.match(/^\/api\/admin\/users\/([^\/]+)\/role$/);
      if (method === 'POST' && roleMatch) {
        const id = decodeURIComponent(roleMatch[1]);
        const target = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        if (!target) return sendJson(res, 404, { error: 'Utilisateur introuvable.' });
        if (target.email === ADMIN_EMAIL) return sendJson(res, 400, { error: 'Le rôle du compte admin principal ne peut pas être modifié.' });
        const body = await getBody(req);
        const role = ['user','enseignant','secretaire','admin'].includes(body.role) ? body.role : 'user';
        db.prepare('UPDATE users SET role=? WHERE id=?').run(role, id);
        logActivity(user.id, 'change_role', `${target.email} -> ${role}`);
        const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        return sendJson(res, 200, { user: publicUser(updated) });
      }

      const delMatch = pathname.match(/^\/api\/admin\/users\/([^\/]+)$/);
      if (method === 'DELETE' && delMatch) {
        const id = decodeURIComponent(delMatch[1]);
        const target = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        if (!target) return sendJson(res, 404, { error: 'Utilisateur introuvable.' });
        if (target.role === 'admin') return sendJson(res, 400, { error: "Le compte admin ne peut pas être supprimé." });
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
        db.prepare('DELETE FROM users WHERE id = ?').run(id);
        logActivity(user.id, 'delete_user', target.email);
        return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 404, { error: 'Route admin introuvable.' });
    }

    if (method === 'GET' || method === 'HEAD') return serveStatic(req, res);
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method not allowed');
  } catch (err) {
    console.error(err);
    return sendJson(res, 500, { error: err.message || 'Erreur serveur.' });
  }
});

server.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`);
  console.log(`Admin: ${ADMIN_EMAIL} / ${ADMIN_PASSWORD}`);
});
