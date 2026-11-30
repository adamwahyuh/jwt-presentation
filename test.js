import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';

const PORT = '3999', base = `http://localhost:${PORT}`;
const srv = spawn(process.execPath, ['server.js'], {
  env: { ...process.env, JWT_SECRET: 'test-secret', PORT, DB_FILE: ':memory:' },
  stdio: 'ignore',
});

try {
  for (let n = 0; ; n++) {
    try { await fetch(base); break; } catch {
      if (n > 50) throw new Error('server tidak jalan');
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const login = (body) => fetch(`${base}/login`, { method: 'POST', body: JSON.stringify(body) });
  const profile = (t) => fetch(`${base}/profile`, { headers: { Authorization: `Bearer ${t}` } });

  assert.equal((await login({ email: 'budi@demo.com', password: 'salah' })).status, 401);
  assert.equal((await login({})).status, 400);

  const { token, steps } = await (await login({ email: 'budi@demo.com', password: 'rahasia123' })).json();
  assert.ok(token && steps.length > 5);

  const ok = await profile(token);
  assert.equal(ok.status, 200);
  const me = await ok.json();
  assert.equal(me.user.email, 'budi@demo.com');
  assert.equal(me.user.profile.city, 'Bandung');
  assert.equal(me.posts.length, 3);
  assert.ok(!('password_hash' in me.user));

  const [h, p, s] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url')), role: 'admin' })).toString('base64url');
  assert.equal((await profile(`${h}.${forged}.${s}`)).status, 401);

  const none = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
  assert.equal((await profile(`${none}.${p}.`)).status, 401);
  assert.equal((await profile('sampah')).status, 401);

  const sql = (q) => fetch(`${base}/sql/query`, { method: 'POST', body: JSON.stringify({ sql: q }) }).then(async (r) => ({ status: r.status, ...(await r.json()) }));
  const sel = await sql('SELECT COUNT(*) AS n FROM posts;');
  assert.equal(sel.rows[0].n, 4);
  const ins = await sql("INSERT INTO posts (user_id, title, body) VALUES (1, 't', 'b')");
  assert.equal(ins.changes, 1);
  assert.equal((await sql('SELECT 1; SELECT 2')).status, 400);
  assert.equal((await sql('SELEC nope')).status, 400);

  console.log('OK: semua test lulus');
} finally {
  srv.kill();
}
