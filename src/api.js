// Lifeinvader API — runs as a Cloudflare Pages Function (see functions/api/[[path]].js)
// Storage: Cloudflare D1 (binding name: DB). Uses only Web APIs (no npm packages).

const enc = new TextEncoder();
const COOKIE = 'li_session';
const SESSION_DAYS = 30;
const MAX_IMAGE_BYTES = 700_000;
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 chars, no 0/O/1/I
const USERNAME_RE = /^[A-Za-z0-9_]{3,15}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ---------------------------------------------------------------- schema
// Created automatically on the first request (all statements are idempotent).
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '', avatar TEXT, pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', verified INTEGER NOT NULL DEFAULT 0, banned INTEGER NOT NULL DEFAULT 0, ban_reason TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS posts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', image TEXT, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_posts_user ON posts(user_id, created DESC)`,
  `CREATE TABLE IF NOT EXISTS votes (post_id TEXT NOT NULL, user_id TEXT NOT NULL, value INTEGER NOT NULL, PRIMARY KEY (post_id, user_id))`,
  `CREATE TABLE IF NOT EXISTS comments (id TEXT PRIMARY KEY, post_id TEXT NOT NULL, user_id TEXT NOT NULL, text TEXT NOT NULL, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created)`,
  `CREATE TABLE IF NOT EXISTS images (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS invites (code TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', max_uses INTEGER NOT NULL DEFAULT 1, uses INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, created_by TEXT, expires INTEGER)`,
  `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS attempts (key TEXT NOT NULL, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_attempts_key ON attempts(key, created)`,
];
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s)));
  schemaReady = true;
}

// ---------------------------------------------------------------- helpers
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m) => new HttpError(400, m);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
  });
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
function b64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
async function sha256Hex(str) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(str))); }
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

// Password hashing: PBKDF2-SHA256 (WebCrypto). The iteration count is stored in the hash,
// so it can be changed later without breaking existing accounts.
function iterationsFor(env) {
  const n = parseInt(env.PBKDF2_ITERATIONS || '', 10);
  return Number.isFinite(n) && n >= 1000 ? Math.min(n, 100000) : 100000;
}
async function hashPassword(password, iters, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iters }, key, 256);
  return `pbkdf2$${iters}$${b64(salt)}$${b64(bits)}`;
}
async function verifyPassword(password, stored) {
  const [alg, iters, salt] = String(stored).split('$');
  if (alg !== 'pbkdf2') return false;
  const test = await hashPassword(password, parseInt(iters, 10), unb64(salt));
  return safeEqual(test, stored);
}

function cleanText(s) { return s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ''); }
function str(v, name, { min = 0, max }) {
  if (typeof v !== 'string') { if (min > 0) throw bad(`${name} is required.`); return ''; }
  const s = cleanText(v).trim();
  if (s.length < min) throw bad(min === 1 ? `${name} is required.` : `${name} must be at least ${min} characters.`);
  if (s.length > max) throw bad(`${name} must be at most ${max} characters.`);
  return s;
}
async function readJson(request, max = 16384) {
  const text = await request.text();
  if (text.length > max) throw new HttpError(413, 'Request too large.');
  try {
    const v = JSON.parse(text || '{}');
    return v && typeof v === 'object' ? v : {};
  } catch { throw bad('Invalid request.'); }
}
const ipOf = (request) => request.headers.get('CF-Connecting-IP') || 'local';
const like = (s) => '%' + s.replace(/[\\%_]/g, (c) => '\\' + c) + '%';
const formatCode = (c) => c.slice(0, 5) + '-' + c.slice(5);
const normCode = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

// ---------------------------------------------------------------- rate limiting
async function tooMany(env, key, windowMs, max) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM attempts WHERE key=? AND created>?').bind(key, Date.now() - windowMs).first();
  if (r.n >= max) throw new HttpError(429, 'Too many attempts. Please wait a while and try again.');
}
async function noteAttempt(env, key) {
  await env.DB.prepare('INSERT INTO attempts(key,created) VALUES(?,?)').bind(key, Date.now()).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM attempts WHERE created<?').bind(Date.now() - 864e5).run();
}
// Per-user action budget for non-admins (posts, comments, uploads).
async function budget(env, me, table, label, perHour) {
  if (me.role === 'admin') return;
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE user_id=? AND created>?`).bind(me.id, Date.now() - 3600e3).first();
  if (r.n >= perHour) throw new HttpError(429, `You're ${label} too fast. Please slow down a little.`);
}

// ---------------------------------------------------------------- serializers
const publicUser = (u) => ({ id: u.id, name: u.name, username: u.username, bio: u.bio, avatar: u.avatar || null, verified: !!u.verified, role: u.role, created: u.created });
const selfUser = (u) => ({ ...publicUser(u), email: u.email });
const adminUser = (u) => ({ ...selfUser(u), banned: !!u.banned, ban_reason: u.ban_reason });
const authorOf = (r) => ({ id: r.user_id, name: r.name, username: r.username, avatar: r.avatar || null, verified: !!r.verified, role: r.role });

const POST_SELECT = `SELECT p.id, p.text, p.image, p.created, p.user_id, u.name, u.username, u.avatar, u.verified, u.role,
  (SELECT COUNT(*) FROM votes v WHERE v.post_id=p.id AND v.value=1) AS up,
  (SELECT COUNT(*) FROM votes v WHERE v.post_id=p.id AND v.value=-1) AS down,
  (SELECT value FROM votes v WHERE v.post_id=p.id AND v.user_id=?) AS my_vote,
  (SELECT COUNT(*) FROM comments c JOIN users cu ON cu.id=c.user_id WHERE c.post_id=p.id AND cu.banned=0) AS comment_count
  FROM posts p JOIN users u ON u.id=p.user_id`;
const postOut = (r) => ({ id: r.id, text: r.text, image: r.image || null, created: r.created, author: authorOf(r), up: r.up, down: r.down, myVote: r.my_vote || 0, commentCount: r.comment_count });

async function getSettings(env) {
  const { results } = await env.DB.prepare('SELECT key,value FROM settings').all();
  const m = Object.fromEntries(results.map((r) => [r.key, r.value]));
  return { max_users: parseInt(m.max_users ?? '30', 10), signups_open: (m.signups_open ?? '1') === '1' };
}

async function purgeUser(env, id) {
  const q = (sql) => env.DB.prepare(sql).bind(id);
  await env.DB.batch([
    q('DELETE FROM votes WHERE post_id IN (SELECT id FROM posts WHERE user_id=?)'),
    q('DELETE FROM comments WHERE post_id IN (SELECT id FROM posts WHERE user_id=?)'),
    q('DELETE FROM votes WHERE user_id=?'),
    q('DELETE FROM comments WHERE user_id=?'),
    q('DELETE FROM posts WHERE user_id=?'),
    q('DELETE FROM images WHERE user_id=?'),
    q('DELETE FROM sessions WHERE user_id=?'),
    q('DELETE FROM users WHERE id=?'),
  ]);
}

// ---------------------------------------------------------------- sessions
function getCookie(request, name) {
  const m = (request.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}
function cookieHeader(token, request, maxAge) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}
async function startSession(env, request, userId, body) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created,expires) VALUES(?,?,?,?)')
    .bind(await sha256Hex(token), userId, now, now + SESSION_DAYS * 864e5).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM sessions WHERE expires<?').bind(now).run();
  return json(body, 200, { 'set-cookie': cookieHeader(token, request, SESSION_DAYS * 86400) });
}
async function currentUser(env, request) {
  const token = getCookie(request, COOKIE);
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const row = await env.DB.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?')
    .bind(await sha256Hex(token), Date.now()).first();
  return row && !row.banned ? row : null;
}

// ---------------------------------------------------------------- routes
const routes = [];
function route(method, pattern, auth, fn) {
  const re = new RegExp('^' + pattern.replace(/:[a-z]+/g, '([^/]+)') + '$');
  routes.push({ method, re, auth, fn });
}

// ---- public
route('GET', '/config', false, async (c) => {
  const a = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();
  return json({ needsSetup: a.n === 0 && !!c.env.ADMIN_SETUP_KEY });
});

route('POST', '/signup', false, async (c) => {
  const { env, request } = c;
  const ip = ipOf(request);
  const failKey = 'signupfail|' + ip;
  await tooMany(env, failKey, 3600e3, 10);
  const b = await readJson(request);
  const name = str(b.name, 'Display name', { min: 1, max: 40 });
  const username = str(b.username, 'Username', { min: 1, max: 15 });
  const email = str(b.email, 'Email', { min: 1, max: 120 }).toLowerCase();
  const password = typeof b.password === 'string' ? b.password : '';
  const rawCode = str(b.code, 'Invite code', { min: 1, max: 80 });
  if (!USERNAME_RE.test(username)) throw bad('Username must be 3–15 letters, numbers or underscores.');
  if (!EMAIL_RE.test(email)) throw bad('Enter a valid email address.');
  if (password.length < 8 || password.length > 200) throw bad('Password must be 8–200 characters.');

  const adminCount = (await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first()).n;
  const setupKey = env.ADMIN_SETUP_KEY;
  const isSetup = !!setupKey && adminCount === 0 && safeEqual(rawCode, setupKey);

  let code = null;
  if (!isSetup) {
    const settings = await getSettings(env);
    if (!settings.signups_open) throw new HttpError(403, 'Registration is currently closed.');
    const total = (await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first()).n;
    if (total >= settings.max_users) throw new HttpError(403, 'This community is full right now.');
    code = normCode(rawCode);
    const inv = await env.DB.prepare('SELECT * FROM invites WHERE code=?').bind(code).first();
    if (!inv || inv.uses >= inv.max_uses || (inv.expires && inv.expires < Date.now())) {
      await noteAttempt(env, failKey);
      throw bad('That invite code is not valid.');
    }
  }
  if (await env.DB.prepare('SELECT 1 AS x FROM users WHERE email=?').bind(email).first()) throw new HttpError(409, 'An account with this email already exists.');
  if (await env.DB.prepare('SELECT 1 AS x FROM users WHERE username=?').bind(username).first()) throw new HttpError(409, 'That username is already taken.');

  if (!isSetup) {
    const used = await env.DB.prepare('UPDATE invites SET uses=uses+1 WHERE code=? AND uses<max_uses AND (expires IS NULL OR expires>?)').bind(code, Date.now()).run();
    if (used.meta.changes !== 1) { await noteAttempt(env, failKey); throw bad('That invite code is not valid.'); }
  }
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare('INSERT INTO users(id,email,username,name,bio,avatar,pass_hash,role,verified,banned,ban_reason,created) VALUES(?,?,?,?,?,?,?,?,?,0,?,?)')
      .bind(id, email, username, name, '', null, await hashPassword(password, iterationsFor(env)), isSetup ? 'admin' : 'user', isSetup ? 1 : 0, '', Date.now()).run();
  } catch (e) {
    if (!isSetup) await env.DB.prepare('UPDATE invites SET uses=uses-1 WHERE code=?').bind(code).run();
    throw new HttpError(409, 'That email or username is already taken.');
  }
  const user = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  return startSession(env, request, id, { user: selfUser(user) });
});

route('POST', '/login', false, async (c) => {
  const { env, request } = c;
  const b = await readJson(request);
  const email = str(b.email, 'Email', { min: 1, max: 120 }).toLowerCase();
  const password = typeof b.password === 'string' ? b.password.slice(0, 200) : '';
  const ip = ipOf(request);
  const k1 = `login|${email}|${ip}`, k2 = `loginip|${ip}`;
  await tooMany(env, k1, 15 * 60e3, 8);
  await tooMany(env, k2, 15 * 60e3, 40);
  const u = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
  const ok = u ? await verifyPassword(password, u.pass_hash) : (await hashPassword(password, iterationsFor(env)), false);
  if (!ok) {
    await noteAttempt(env, k1); await noteAttempt(env, k2);
    throw new HttpError(401, 'Email or password is incorrect.');
  }
  if (u.banned) throw new HttpError(403, 'This account has been suspended.' + (u.ban_reason ? ' Reason: ' + u.ban_reason : ''));
  await env.DB.prepare('DELETE FROM attempts WHERE key=?').bind(k1).run();
  return startSession(env, request, u.id, { user: selfUser(u) });
});

route('POST', '/logout', false, async (c) => {
  const token = getCookie(c.request, COOKIE);
  if (token && /^[a-f0-9]{64}$/.test(token)) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha256Hex(token)).run();
  return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', c.request, 0) });
});

route('GET', '/me', false, async (c) => {
  const u = await currentUser(c.env, c.request);
  return json({ user: u ? selfUser(u) : null });
});

// ---- profile / account
route('PATCH', '/me', true, async (c) => {
  const { env, me } = c;
  const b = await readJson(c.request);
  const name = str(b.name, 'Display name', { min: 1, max: 40 });
  const username = str(b.username, 'Username', { min: 1, max: 15 });
  const bio = str(b.bio ?? '', 'Bio', { max: 160 });
  if (!USERNAME_RE.test(username)) throw bad('Username must be 3–15 letters, numbers or underscores.');
  if (await env.DB.prepare('SELECT 1 AS x FROM users WHERE username=? AND id<>?').bind(username, me.id).first()) throw new HttpError(409, 'That username is already taken.');
  let avatar = me.avatar;
  if (b.avatar === null) avatar = null;
  else if (typeof b.avatar === 'string') {
    if (!(await env.DB.prepare('SELECT 1 AS x FROM images WHERE id=? AND user_id=?').bind(b.avatar, me.id).first())) throw bad('Image not found.');
    avatar = b.avatar;
  }
  const stmts = [env.DB.prepare('UPDATE users SET name=?,username=?,bio=?,avatar=? WHERE id=?').bind(name, username, bio, avatar, me.id)];
  if (me.avatar && me.avatar !== avatar) stmts.push(env.DB.prepare('DELETE FROM images WHERE id=? AND user_id=?').bind(me.avatar, me.id));
  await env.DB.batch(stmts);
  return json({ user: selfUser(await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(me.id).first()) });
});

route('POST', '/me/password', true, async (c) => {
  const { env, me } = c;
  const b = await readJson(c.request);
  const current = typeof b.current === 'string' ? b.current.slice(0, 200) : '';
  const next = typeof b.next === 'string' ? b.next : '';
  await tooMany(env, 'pw|' + me.id, 15 * 60e3, 8);
  if (!(await verifyPassword(current, me.pass_hash))) { await noteAttempt(env, 'pw|' + me.id); throw new HttpError(403, 'Current password is incorrect.'); }
  if (next.length < 8 || next.length > 200) throw bad('New password must be 8–200 characters.');
  const keep = await sha256Hex(getCookie(c.request, COOKIE));
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET pass_hash=? WHERE id=?').bind(await hashPassword(next, iterationsFor(env)), me.id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(me.id, keep),
  ]);
  return json({ ok: true });
});

route('DELETE', '/me', true, async (c) => {
  const { env, me } = c;
  const b = await readJson(c.request);
  const pw = typeof b.password === 'string' ? b.password.slice(0, 200) : '';
  if (!(await verifyPassword(pw, me.pass_hash))) throw new HttpError(403, 'Password is incorrect.');
  if (me.role === 'admin') {
    const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first()).n;
    if (n <= 1) throw bad('You are the only admin. Make another admin first.');
  }
  await purgeUser(env, me.id);
  return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', c.request, 0) });
});

route('GET', '/me/export', true, async (c) => {
  const { env, me } = c;
  const posts = (await env.DB.prepare('SELECT id,text,image,created FROM posts WHERE user_id=? ORDER BY created DESC').bind(me.id).all()).results;
  const comments = (await env.DB.prepare('SELECT id,post_id,text,created FROM comments WHERE user_id=? ORDER BY created DESC').bind(me.id).all()).results;
  return json({ profile: selfUser(me), posts, comments }, 200, { 'content-disposition': 'attachment; filename="lifeinvader-export.json"' });
});

route('GET', '/users/:id', true, async (c) => {
  const { env, me } = c;
  const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.params[0]).first();
  if (!u || (u.banned && me.role !== 'admin')) throw new HttpError(404, 'User not found.');
  const posts = (await env.DB.prepare('SELECT COUNT(*) AS n FROM posts WHERE user_id=?').bind(u.id).first()).n;
  const likes = (await env.DB.prepare('SELECT COUNT(*) AS n FROM votes v JOIN posts p ON p.id=v.post_id WHERE p.user_id=? AND v.value=1').bind(u.id).first()).n;
  return json({ user: me.role === 'admin' ? adminUser(u) : publicUser(u), stats: { posts, likes } });
});

route('GET', '/stats', true, async (c) => {
  const m = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE banned=0').first();
  const p = await c.env.DB.prepare('SELECT COUNT(*) AS n FROM posts p JOIN users u ON u.id=p.user_id WHERE u.banned=0').first();
  return json({ members: m.n, posts: p.n });
});

// ---- images
route('POST', '/upload', true, async (c) => {
  const { env, me, request } = c;
  const declared = parseInt(request.headers.get('content-length') || '0', 10);
  if (declared > MAX_IMAGE_BYTES) throw new HttpError(413, 'Image is too large.');
  await budget(env, me, 'images', 'uploading', 40);
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > MAX_IMAGE_BYTES) throw new HttpError(413, 'Image is too large.');
  const h = new Uint8Array(buf, 0, 3);
  if (!(h[0] === 0xff && h[1] === 0xd8 && h[2] === 0xff)) throw bad('Only JPEG images are accepted.');
  const id = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO images(id,user_id,data,created) VALUES(?,?,?,?)').bind(id, me.id, b64(buf), Date.now()),
    // remove this user's abandoned uploads (not used by any post or avatar) older than an hour
    env.DB.prepare('DELETE FROM images WHERE user_id=? AND created<? AND id NOT IN (SELECT image FROM posts WHERE image IS NOT NULL) AND id NOT IN (SELECT avatar FROM users WHERE avatar IS NOT NULL)').bind(me.id, Date.now() - 3600e3),
  ]);
  return json({ id });
});

route('GET', '/img/:id', true, async (c) => {
  const row = await c.env.DB.prepare('SELECT data FROM images WHERE id=?').bind(c.params[0]).first();
  if (!row) throw new HttpError(404, 'Not found.');
  return new Response(unb64(row.data), {
    headers: { 'content-type': 'image/jpeg', 'cache-control': 'private, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' },
  });
});

// ---- posts
route('GET', '/posts', true, async (c) => {
  const { env, me, url } = c;
  const q = (url.searchParams.get('q') || '').trim().slice(0, 80);
  const before = parseInt(url.searchParams.get('before') || '', 10);
  const user = url.searchParams.get('user');
  const where = ['u.banned=0'], params = [me.id];
  if (q) { where.push("(p.text LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\')"); params.push(like(q), like(q)); }
  if (Number.isFinite(before)) { where.push('p.created<?'); params.push(before); }
  if (user) { where.push('p.user_id=?'); params.push(user); }
  const { results } = await env.DB.prepare(`${POST_SELECT} WHERE ${where.join(' AND ')} ORDER BY p.created DESC LIMIT 31`).bind(...params).all();
  return json({ posts: results.slice(0, 30).map(postOut), hasMore: results.length > 30 });
});

route('POST', '/posts', true, async (c) => {
  const { env, me } = c;
  const b = await readJson(c.request);
  const text = str(b.text ?? '', 'Post', { max: 1000 });
  let image = null;
  if (typeof b.image === 'string' && b.image) {
    if (!(await env.DB.prepare('SELECT 1 AS x FROM images WHERE id=? AND user_id=?').bind(b.image, me.id).first())) throw bad('Image not found.');
    if (await env.DB.prepare('SELECT 1 AS x FROM posts WHERE image=?').bind(b.image).first()) throw bad('Image already used.');
    image = b.image;
  }
  if (!text && !image) throw bad('Write something or attach a photo.');
  await budget(env, me, 'posts', 'posting', 20);
  const id = crypto.randomUUID();
  await env.DB.prepare('INSERT INTO posts(id,user_id,text,image,created) VALUES(?,?,?,?,?)').bind(id, me.id, text, image, Date.now()).run();
  const row = await env.DB.prepare(`${POST_SELECT} WHERE p.id=?`).bind(me.id, id).first();
  return json({ post: postOut(row) });
});

route('DELETE', '/posts/:id', true, async (c) => {
  const { env, me } = c;
  const id = c.params[0];
  const p = await env.DB.prepare('SELECT * FROM posts WHERE id=?').bind(id).first();
  if (!p) throw new HttpError(404, 'Post not found.');
  if (p.user_id !== me.id && me.role !== 'admin') throw new HttpError(403, 'You can only delete your own posts.');
  const stmts = [
    env.DB.prepare('DELETE FROM votes WHERE post_id=?').bind(id),
    env.DB.prepare('DELETE FROM comments WHERE post_id=?').bind(id),
    env.DB.prepare('DELETE FROM posts WHERE id=?').bind(id),
  ];
  if (p.image) stmts.push(env.DB.prepare('DELETE FROM images WHERE id=?').bind(p.image));
  await env.DB.batch(stmts);
  return json({ ok: true });
});

route('POST', '/posts/:id/vote', true, async (c) => {
  const { env, me } = c;
  const id = c.params[0];
  const b = await readJson(c.request);
  const value = b.value;
  if (![1, -1, 0].includes(value)) throw bad('Invalid vote.');
  if (!(await env.DB.prepare('SELECT 1 AS x FROM posts WHERE id=?').bind(id).first())) throw new HttpError(404, 'Post not found.');
  if (value === 0) await env.DB.prepare('DELETE FROM votes WHERE post_id=? AND user_id=?').bind(id, me.id).run();
  else await env.DB.prepare('INSERT INTO votes(post_id,user_id,value) VALUES(?,?,?) ON CONFLICT(post_id,user_id) DO UPDATE SET value=excluded.value').bind(id, me.id, value).run();
  const r = await env.DB.prepare('SELECT (SELECT COUNT(*) FROM votes WHERE post_id=? AND value=1) AS up, (SELECT COUNT(*) FROM votes WHERE post_id=? AND value=-1) AS down').bind(id, id).first();
  return json({ up: r.up, down: r.down, myVote: value });
});

// ---- comments
route('GET', '/posts/:id/comments', true, async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT c.id, c.text, c.created, c.user_id, u.name, u.username, u.avatar, u.verified, u.role
     FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? AND u.banned=0 ORDER BY c.created ASC LIMIT 200`).bind(c.params[0]).all();
  return json({ comments: results.map((r) => ({ id: r.id, text: r.text, created: r.created, author: authorOf(r) })) });
});

route('POST', '/posts/:id/comments', true, async (c) => {
  const { env, me } = c;
  const postId = c.params[0];
  const b = await readJson(c.request);
  const text = str(b.text, 'Comment', { min: 1, max: 400 });
  if (!(await env.DB.prepare('SELECT 1 AS x FROM posts WHERE id=?').bind(postId).first())) throw new HttpError(404, 'Post not found.');
  await budget(env, me, 'comments', 'commenting', 60);
  const id = crypto.randomUUID(), created = Date.now();
  await env.DB.prepare('INSERT INTO comments(id,post_id,user_id,text,created) VALUES(?,?,?,?,?)').bind(id, postId, me.id, text, created).run();
  return json({ comment: { id, text, created, author: publicUser(me) } });
});

route('DELETE', '/comments/:id', true, async (c) => {
  const { env, me } = c;
  const row = await env.DB.prepare('SELECT * FROM comments WHERE id=?').bind(c.params[0]).first();
  if (!row) throw new HttpError(404, 'Comment not found.');
  if (row.user_id !== me.id && me.role !== 'admin') throw new HttpError(403, 'You can only delete your own comments.');
  await env.DB.prepare('DELETE FROM comments WHERE id=?').bind(row.id).run();
  return json({ ok: true });
});

// ---- admin
route('GET', '/admin/overview', 'admin', async (c) => {
  const { env } = c;
  const n = async (sql, ...p) => (await env.DB.prepare(sql).bind(...p).first()).n;
  return json({
    counts: {
      users: await n('SELECT COUNT(*) AS n FROM users'),
      verified: await n('SELECT COUNT(*) AS n FROM users WHERE verified=1'),
      banned: await n('SELECT COUNT(*) AS n FROM users WHERE banned=1'),
      posts: await n('SELECT COUNT(*) AS n FROM posts'),
      comments: await n('SELECT COUNT(*) AS n FROM comments'),
    },
    settings: await getSettings(env),
  });
});

route('GET', '/admin/users', 'admin', async (c) => {
  const q = (c.url.searchParams.get('q') || '').trim().slice(0, 80);
  const where = q ? "WHERE name LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\'" : '';
  const params = q ? [like(q), like(q), like(q)] : [];
  const { results } = await c.env.DB.prepare(`SELECT * FROM users ${where} ORDER BY created DESC LIMIT 300`).bind(...params).all();
  return json({ users: results.map(adminUser) });
});

route('PATCH', '/admin/users/:id', 'admin', async (c) => {
  const { env, me } = c;
  const id = c.params[0];
  const b = await readJson(c.request);
  const t = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  if (!t) throw new HttpError(404, 'User not found.');
  const next = { verified: t.verified, banned: t.banned, ban_reason: t.ban_reason, role: t.role };
  if (typeof b.verified === 'boolean') next.verified = b.verified ? 1 : 0;
  if (typeof b.banned === 'boolean') {
    if (b.banned && t.id === me.id) throw bad("You can't ban yourself.");
    if (b.banned && t.role === 'admin') throw bad('Remove admin rights first, then ban.');
    next.banned = b.banned ? 1 : 0;
    next.ban_reason = b.banned ? str(b.ban_reason ?? '', 'Reason', { max: 200 }) : '';
  }
  if (b.role !== undefined) {
    if (!['user', 'admin'].includes(b.role)) throw bad('Invalid role.');
    if (t.id === me.id && b.role !== 'admin') throw bad("You can't remove your own admin rights.");
    if (b.role === 'admin' && next.banned) throw bad('Unban this user first.');
    next.role = b.role;
  }
  const stmts = [env.DB.prepare('UPDATE users SET verified=?,banned=?,ban_reason=?,role=? WHERE id=?').bind(next.verified, next.banned, next.ban_reason, next.role, id)];
  if (next.banned) stmts.push(env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(id));
  await env.DB.batch(stmts);
  return json({ user: adminUser(await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first()) });
});

route('DELETE', '/admin/users/:id', 'admin', async (c) => {
  const { env, me } = c;
  const t = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.params[0]).first();
  if (!t) throw new HttpError(404, 'User not found.');
  if (t.id === me.id || t.role === 'admin') throw bad("Admins can't be deleted here. Remove admin rights first.");
  await purgeUser(env, t.id);
  return json({ ok: true });
});

route('GET', '/admin/invites', 'admin', async (c) => {
  const { results } = await c.env.DB.prepare('SELECT * FROM invites ORDER BY created DESC LIMIT 300').all();
  return json({ invites: results.map((r) => ({ code: r.code, display: formatCode(r.code), note: r.note, max_uses: r.max_uses, uses: r.uses, created: r.created, expires: r.expires })) });
});

route('POST', '/admin/invites', 'admin', async (c) => {
  const { env, me } = c;
  const b = await readJson(c.request);
  const note = str(b.note ?? '', 'Note', { max: 80 });
  const maxUses = Math.min(Math.max(parseInt(b.max_uses, 10) || 1, 1), 100);
  const count = Math.min(Math.max(parseInt(b.count, 10) || 1, 1), 20);
  const days = Math.min(Math.max(parseInt(b.expires_days, 10) || 0, 0), 365);
  const now = Date.now(), made = [], stmts = [];
  for (let i = 0; i < count; i++) {
    const code = Array.from(crypto.getRandomValues(new Uint8Array(10)), (x) => CODE_ALPHABET[x % 32]).join('');
    made.push(formatCode(code));
    stmts.push(env.DB.prepare('INSERT INTO invites(code,note,max_uses,uses,created,created_by,expires) VALUES(?,?,?,0,?,?,?)').bind(code, note, maxUses, now, me.id, days ? now + days * 864e5 : null));
  }
  await env.DB.batch(stmts);
  return json({ codes: made });
});

route('DELETE', '/admin/invites/:code', 'admin', async (c) => {
  await c.env.DB.prepare('DELETE FROM invites WHERE code=?').bind(normCode(c.params[0])).run();
  return json({ ok: true });
});

route('PATCH', '/admin/settings', 'admin', async (c) => {
  const { env } = c;
  const b = await readJson(c.request);
  const stmts = [];
  if (b.max_users !== undefined) {
    const n = parseInt(b.max_users, 10);
    if (!Number.isFinite(n) || n < 1 || n > 100000) throw bad('Max members must be between 1 and 100000.');
    stmts.push(env.DB.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind('max_users', String(n)));
  }
  if (typeof b.signups_open === 'boolean') {
    stmts.push(env.DB.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind('signups_open', b.signups_open ? '1' : '0'));
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ settings: await getSettings(env) });
});

// ---------------------------------------------------------------- entry point
export async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, '') || '/';
  try {
    if (!env.DB) throw new HttpError(500, 'Database is not connected. Add a D1 binding named DB in the Cloudflare project settings, then redeploy.');
    await ensureSchema(env);

    const method = request.method === 'HEAD' ? 'GET' : request.method;
    if (method !== 'GET') {
      // CSRF defence on top of SameSite=Lax: reject cross-site browser requests.
      const origin = request.headers.get('origin');
      if (origin && new URL(origin).host !== url.host) throw new HttpError(403, 'Cross-site request blocked.');
    }
    for (const r of routes) {
      if (r.method !== method) continue;
      const m = path.match(r.re);
      if (!m) continue;
      const c = { request, env, url, params: m.slice(1), me: null };
      if (r.auth) {
        c.me = await currentUser(env, request);
        if (!c.me) throw new HttpError(401, 'Please log in.');
        if (r.auth === 'admin' && c.me.role !== 'admin') throw new HttpError(403, 'Admins only.');
      }
      return await r.fn(c);
    }
    throw new HttpError(404, 'Not found.');
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.status);
    console.error(e);
    return json({ error: 'Server error. Please try again.' }, 500);
  }
}
