// LA original clothing: serves the static site and the customer account API.
// Accounts live in the D1 database bound as DB. Passwords are hashed with PBKDF2.

const COOKIE = 'lao_sid';
const SESSION_DAYS = 30;
const ITER = 100000;

let ready = null;
function setup(db) {
  if (!ready) {
    ready = db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        salt TEXT NOT NULL,
        hash TEXT NOT NULL,
        created TEXT NOT NULL DEFAULT (datetime('now')))`),
      db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires INTEGER NOT NULL)`),
    ]).catch(e => { ready = null; throw e; });
  }
  return ready;
}

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPw(pw, saltHex) {
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, key, 256));
}

function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });

function sidFrom(req) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})'));
  return m ? m[1] : null;
}

const cookie = (val, maxAge) => `${COOKIE}=${val}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

async function startSession(db, userId) {
  const sid = randHex(32);
  await db.prepare('INSERT INTO sessions (id, user_id, expires) VALUES (?, ?, ?)')
    .bind(sid, userId, Date.now() + SESSION_DAYS * 864e5).run();
  return cookie(sid, SESSION_DAYS * 86400);
}

async function currentUser(db, req) {
  const sid = sidFrom(req);
  if (!sid) return null;
  return db.prepare('SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires > ?')
    .bind(sid, Date.now()).first();
}

async function body(req) {
  try { return await req.json(); } catch { return {}; }
}

const emailOk = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

async function api(req, env, path) {
  const db = env.DB;
  await setup(db);

  if (req.method === 'POST' && req.headers.get('origin') && new URL(req.headers.get('origin')).host !== new URL(req.url).host) {
    return json({ error: 'Bad origin.' }, 403);
  }

  if (path === '/api/me' && req.method === 'GET') {
    const u = await currentUser(db, req);
    return json({ user: u ? { name: u.name, email: u.email } : null });
  }

  if (path === '/api/signup' && req.method === 'POST') {
    const b = await body(req);
    const email = String(b.email || '').trim().toLowerCase();
    const name = String(b.name || '').trim().slice(0, 80);
    const pw = String(b.password || '');
    if (!name) return json({ error: 'Please enter your name.' }, 400);
    if (!emailOk(email)) return json({ error: 'Please enter a valid email address.' }, 400);
    if (pw.length < 8) return json({ error: 'Your password needs at least 8 characters.' }, 400);
    if (pw.length > 200) return json({ error: 'That password is too long.' }, 400);
    const exists = await db.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first();
    if (exists) return json({ error: 'There is already an account with that email. Try logging in.' }, 409);
    const salt = randHex(16);
    const hash = await hashPw(pw, salt);
    const r = await db.prepare('INSERT INTO users (email, name, salt, hash) VALUES (?, ?, ?, ?)').bind(email, name, salt, hash).run();
    const c = await startSession(db, r.meta.last_row_id);
    return json({ user: { name, email } }, 200, { 'set-cookie': c });
  }

  if (path === '/api/login' && req.method === 'POST') {
    const b = await body(req);
    const email = String(b.email || '').trim().toLowerCase();
    const pw = String(b.password || '');
    const u = emailOk(email) ? await db.prepare('SELECT id, name, email, salt, hash FROM users WHERE email = ?').bind(email).first() : null;
    const ok = u && same(await hashPw(pw, u.salt), u.hash);
    if (!ok) return json({ error: 'That email and password don’t match an account.' }, 401);
    await db.prepare('DELETE FROM sessions WHERE expires < ?').bind(Date.now()).run();
    const c = await startSession(db, u.id);
    return json({ user: { name: u.name, email: u.email } }, 200, { 'set-cookie': c });
  }

  if (path === '/api/logout' && req.method === 'POST') {
    const sid = sidFrom(req);
    if (sid) await db.prepare('DELETE FROM sessions WHERE id = ?').bind(sid).run();
    return json({ ok: true }, 200, { 'set-cookie': cookie('', 0) });
  }

  return json({ error: 'Not found.' }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      try {
        return await api(req, env, url.pathname);
      } catch (e) {
        console.error(e);
        return json({ error: 'Something went wrong. Please try again.' }, 500);
      }
    }
    return env.ASSETS.fetch(req);
  },
};
