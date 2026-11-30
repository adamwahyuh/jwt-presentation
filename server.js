import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const SECRET = process.env.JWT_SECRET;
if (!SECRET) {
  console.error('JWT_SECRET belum ada. Jalankan dengan: npm start (membaca file .env)');
  process.exit(1);
}
const PORT = process.env.PORT || 3000;
const TOKEN_TTL = Number(process.env.TOKEN_TTL) || 5 * 60; // detik

const db = new DatabaseSync(process.env.DB_FILE || 'app.db');
db.exec(`
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  password_hash TEXT NOT NULL
);
-- one-to-one: user_id sekaligus PRIMARY KEY, jadi 1 user maksimal 1 profil
CREATE TABLE IF NOT EXISTS profiles (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  bio TEXT,
  job TEXT,
  city TEXT,
  website TEXT
);
-- one-to-many: banyak post boleh punya user_id yang sama
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS posts_user_id ON posts(user_id);
`);

const scrypt = (password, salt) => crypto.scryptSync(password, salt, 32).toString('hex');

const SEED = [
  {
    email: 'budi@demo.com', name: 'Budi', role: 'user', password: 'rahasia123',
    profile: { bio: 'Mahasiswa informatika yang suka ngoprek backend sambil minum kopi susu. Lagi belajar keamanan web.', job: 'Mahasiswa', city: 'Bandung', website: 'budi.example.com' },
    posts: [
      ['Belajar JWT dari nol', 'Ternyata JWT itu ditandatangani, bukan dienkripsi. Isinya bisa dibaca siapa saja, tapi tidak bisa dipalsukan tanpa secret.', '2026-11-20 09:15:00'],
      ['Kenapa password harus di-hash', 'Kalau database bocor, password asli tidak ikut bocor. Pakai algoritma lambat seperti bcrypt atau scrypt, plus salt.', '2026-11-24 19:40:00'],
      ['SQLite cukup untuk proyek kecil', 'Satu file, tanpa server database terpisah. Cocok buat demo dan prototipe.', '2026-11-27 13:05:00'],
    ],
  },
  {
    email: 'admin@demo.com', name: 'Admin', role: 'admin', password: 'admin123',
    profile: { bio: 'Pengelola aplikasi Ruangku.', job: 'System Administrator', city: 'Jakarta', website: null },
    posts: [
      ['Selamat datang di Ruangku', 'Ini aplikasi demo untuk presentasi tentang JWT. Silakan buka tombol Debug untuk melihat proses di balik layar.', '2026-11-18 08:00:00'],
    ],
  },
];

// Seed per tabel, supaya app.db lama (yang baru punya tabel users) ikut terisi profil & post.
const isEmpty = (table) => !db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;
const idOf = (email) => db.prepare('SELECT id FROM users WHERE email = ?').get(email)?.id;
if (isEmpty('users')) {
  const insert = db.prepare('INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)');
  for (const u of SEED) {
    const salt = crypto.randomBytes(16).toString('hex');
    insert.run(u.email, u.name, u.role, `${salt}:${scrypt(u.password, salt)}`);
  }
}
if (isEmpty('profiles')) {
  const insert = db.prepare('INSERT INTO profiles (user_id, bio, job, city, website) VALUES (?, ?, ?, ?, ?)');
  for (const u of SEED) if (idOf(u.email)) insert.run(idOf(u.email), u.profile.bio, u.profile.job, u.profile.city, u.profile.website);
}
if (isEmpty('posts')) {
  const insert = db.prepare('INSERT INTO posts (user_id, title, body, created_at) VALUES (?, ?, ?, ?)');
  for (const u of SEED) if (idOf(u.email)) for (const [title, body, at] of u.posts) insert.run(idOf(u.email), title, body, at);
}

const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const sign = (data) => crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
const safeEqual = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// Tiap handler mencatat langkahnya ke `steps` supaya frontend bisa menampilkan prosesnya satu per satu.
function tracer() {
  const steps = [];
  return {
    step: (actor, title, explain, data, warning) => steps.push({ actor, title, explain, data, warning }),
    done: (status, body) => ({ status, body: { ...body, steps } }),
  };
}

function login(body) {
  const { step, done } = tracer();
  const { email, password } = body ?? {};

  step('browser', 'Browser mengirim email & password',
    'Isi form login dikirim sebagai JSON lewat POST /login. Di sistem asli, ini wajib lewat HTTPS supaya password tidak bisa disadap.',
    { method: 'POST', path: '/login', body: { email, password } });
  if (typeof email !== 'string' || typeof password !== 'string') {
    return done(400, { error: 'email dan password wajib diisi' });
  }

  const sql = 'SELECT id, email, name, role, password_hash FROM users WHERE email = ?';
  const user = db.prepare(sql).get(email);
  step('db', 'Server mencari user di SQLite',
    user ? 'User ditemukan. Perhatikan: database menyimpan HASH password, bukan password aslinya.' : 'Tidak ada user dengan email ini. Login ditolak.',
    { sql, params: [email], hasil: user ?? null });
  if (!user) return done(401, { error: 'Email atau password salah' });

  const [salt, stored] = user.password_hash.split(':');
  const computed = scrypt(password, salt);
  const match = safeEqual(computed, stored);
  step('server', 'Server memverifikasi password',
    `Password yang diketik di-hash ulang (scrypt) dengan salt yang sama, lalu dibandingkan dengan hash di database. ${match ? 'Cocok.' : 'Tidak cocok, login ditolak.'}`,
    { salt, hash_dari_input: computed, hash_di_database: stored, cocok: match });
  if (!match) return done(401, { error: 'Email atau password salah' });

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'HS256', typ: 'JWT' };
  const payload = { sub: String(user.id), name: user.name, role: user.role, iat: now, exp: now + TOKEN_TTL };
  step('server', 'Server menyusun header & payload',
    'Payload cukup berisi identitas minimal. Jangan masukkan password atau data sensitif, karena payload bisa dibaca siapa saja.',
    { header, payload, arti: { sub: 'subject = user id', iat: 'issued at, waktu token dibuat (unix time)', exp: `expiration, kedaluwarsa ${TOKEN_TTL} detik lagi` } });

  const h = b64url(header), p = b64url(payload);
  step('server', 'Header & payload di-encode Base64URL',
    'Ini cuma ENCODING, bukan enkripsi. Siapa pun bisa men-decode-nya kembali tanpa kunci apa pun.',
    { header_base64url: h, payload_base64url: p });

  step('server', 'Server membaca JWT_SECRET dari .env',
    'Secret dibaca dari environment variable (process.env.JWT_SECRET), yang diisi dari file .env. Secret ini hanya diketahui server.',
    { sumber: '.env  →  process.env.JWT_SECRET', JWT_SECRET: SECRET },
    'Secret ini ditampilkan HANYA untuk presentasi. Di sistem asli secret tidak boleh ditampilkan, tidak boleh di-hardcode di kode, dan file .env tidak boleh di-commit ke git (masukkan ke .gitignore). Kalau secret bocor, siapa pun bisa membuat token palsu atas nama user mana saja.');

  const signature = sign(`${h}.${p}`);
  step('server', 'Server membuat signature',
    'signature = HMAC-SHA256(header.payload, JWT_SECRET). Tanpa secret, orang lain tidak bisa membuat signature yang valid.',
    { input: `${h}.${p}`, algoritma: 'HMAC-SHA256', signature });

  const token = `${h}.${p}.${signature}`;
  step('browser', 'Token dikirim ke browser',
    'Token = header.payload.signature. Server TIDAK menyimpan token di database, cukup memegang secret. Browser menyimpan token dan mengirimkannya di setiap request berikutnya.',
    { status: 200, token });
  return done(200, { token });
}

function profile(authHeader) {
  const { step, done } = tracer();

  step('browser', 'Browser mengirim token',
    'Token dikirim di header Authorization dengan format "Bearer <token>".',
    { method: 'GET', path: '/profile', headers: { Authorization: authHeader ?? '(kosong)' } });

  const parts = (authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : '').split('.');
  let header, payload;
  try {
    if (parts.length !== 3) throw new Error();
    header = JSON.parse(Buffer.from(parts[0], 'base64url'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url'));
  } catch {
    step('server', 'Format token tidak valid', 'Token harus terdiri dari 3 bagian berisi JSON yang di-encode Base64URL. Ditolak.', { jumlah_bagian: parts.length });
    return done(401, { error: 'Token tidak ada atau formatnya salah' });
  }
  const [h, p, sig] = parts;
  step('server', 'Server memecah & men-decode token',
    'Token dipecah di tanda titik menjadi 3 bagian. Header & payload langsung bisa dibaca hanya dengan decode Base64URL. Tapi isinya BELUM boleh dipercaya sebelum signature dicek.',
    { header, payload, signature: sig });

  const expected = sign(`${h}.${p}`);
  // alg wajib dicek: tanpa ini penyerang bisa mengirim alg "none" tanpa signature.
  const valid = header.alg === 'HS256' && safeEqual(sig, expected);
  step('server', 'Server memverifikasi signature',
    valid
      ? 'Server menghitung ulang HMAC-SHA256(header.payload, JWT_SECRET). Hasilnya sama, berarti token asli buatan server dan isinya tidak diubah.'
      : 'Signature TIDAK cocok. Isi token sudah diubah atau token dibuat tanpa secret yang benar. Token ditolak.',
    { alg_di_header: header.alg, signature_dari_token: sig, signature_hitung_ulang: expected, cocok: valid });
  if (!valid) return done(401, { error: 'Signature tidak valid' });

  const now = Math.floor(Date.now() / 1000);
  const expired = typeof payload.exp !== 'number' || now >= payload.exp;
  step('server', 'Server mengecek masa berlaku (exp)',
    expired ? 'Token sudah kedaluwarsa. Ditolak, user harus login ulang.' : `Token masih berlaku ${payload.exp - now} detik lagi.`,
    { sekarang: now, exp: payload.exp, kedaluwarsa: expired });
  if (expired) return done(401, { error: 'Token kedaluwarsa' });

  const userId = Number(payload.sub);
  const userSql = 'SELECT u.id, u.email, u.name, u.role, p.bio, p.job, p.city, p.website FROM users u LEFT JOIN profiles p ON p.user_id = u.id WHERE u.id = ?';
  const row = db.prepare(userSql).get(userId);
  step('db', 'Query 1: user + profil (one-to-one)',
    'User id diambil dari "sub" di payload yang sudah terbukti asli. Tabel users di-JOIN dengan profiles. Karena relasinya one-to-one, hasilnya pasti 1 baris. Kolom password_hash sengaja tidak diambil.',
    { sql: userSql, params: [userId], hasil: row ?? null });
  if (!row) return done(404, { error: 'User tidak ditemukan' });

  const postsSql = 'SELECT id, title, body, created_at FROM posts WHERE user_id = ? ORDER BY created_at DESC';
  const posts = db.prepare(postsSql).all(userId);
  step('db', 'Query 2: post milik user (one-to-many)',
    `Satu user bisa punya banyak post, jadi hasilnya berupa daftar. User ini punya ${posts.length} post.`,
    { sql: postsSql, params: [userId], hasil: posts });

  const { bio, job, city, website, ...base } = row;
  const user = { ...base, profile: { bio, job, city, website } };
  step('browser', 'Data user, profil & post dikirim ke browser',
    'Server percaya pada isi token karena signature-nya valid. Tidak perlu session di database. Browser lalu menampilkan data ini di dashboard.',
    { status: 200, body: { user, posts } });
  return done(200, { user, posts });
}

// SQL console ala phpMyAdmin. Sangat berbahaya di sistem asli, jadi hanya boleh dari komputer ini sendiri.
const LOCAL = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const MAX_ROWS = 1000;

function runSql(sql) {
  if (typeof sql !== 'string' || !sql.trim()) return { status: 400, body: { error: 'Query kosong' } };
  // shortcut: titik koma di dalam string literal juga ikut ditolak; cukup untuk demo.
  if (sql.trim().replace(/;+\s*$/, '').includes(';')) {
    return { status: 400, body: { error: 'Jalankan satu query per eksekusi (ada lebih dari satu titik koma).' } };
  }
  const started = performance.now();
  try {
    const stmt = db.prepare(sql);
    const columns = stmt.columns().map((c) => c.name);
    if (columns.length) {
      const rows = stmt.all();
      return { status: 200, body: { columns, rows: rows.slice(0, MAX_ROWS), total: rows.length, ms: performance.now() - started } };
    }
    const { changes, lastInsertRowid } = stmt.run();
    return { status: 200, body: { changes: Number(changes), lastInsertRowid: Number(lastInsertRowid), ms: performance.now() - started } };
  } catch (e) {
    return { status: 400, body: { error: e.message } };
  }
}

const TABLES_SQL = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name";

http.createServer(async (req, res) => {
  const send = ({ status, body }) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  try {
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(new URL('./index.html', import.meta.url)));
    }
    if (req.method === 'POST' && req.url === '/login') {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      try { return send(login(JSON.parse(raw))); }
      catch (e) { if (e instanceof SyntaxError) return send({ status: 400, body: { error: 'Body harus JSON' } }); throw e; }
    }
    if (req.method === 'GET' && req.url === '/profile') return send(profile(req.headers.authorization));
    if (req.url.startsWith('/sql')) {
      if (!LOCAL.has(req.socket.remoteAddress)) return send({ status: 403, body: { error: 'SQL console hanya bisa diakses dari localhost' } });
      if (req.method === 'GET' && req.url === '/sql') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(fs.readFileSync(new URL('./sql.html', import.meta.url)));
      }
      if (req.method === 'GET' && req.url === '/sql/tables') {
        return send({ status: 200, body: { tables: db.prepare(TABLES_SQL).all().map((t) => t.name) } });
      }
      if (req.method === 'POST' && req.url === '/sql/query') {
        let raw = '';
        for await (const chunk of req) raw += chunk;
        let body;
        try { body = JSON.parse(raw); } catch { return send({ status: 400, body: { error: 'Body harus JSON' } }); }
        return send(runSql(body?.sql));
      }
    }
    send({ status: 404, body: { error: 'Not found' } });
  } catch (e) {
    console.error(e);
    send({ status: 500, body: { error: 'Server error' } });
  }
}).listen(PORT, () => console.log(`Buka http://localhost:${PORT}`));
