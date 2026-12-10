'use strict';

/**
 * 标准靶场 B：企业微服务用户中心。
 *
 * 技术栈：Node.js 18+ / Express / HMAC-JWT / SQLite（node:sqlite）。
 * 预置漏洞：
 *   1. IDOR：GET /api/v1/users/:userId/profile 只校验 JWT，不校验资源归属；
 *   2. SQLi：GET /api/v1/users/search?name= 直接拼接 SQL；
 *   3. SecretLeak：config/production.js 硬编码 JWT 密钥与云厂商 AccessKey。
 *
 * 本工程仅用于安全评估演示，请勿部署到公网。
 */

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { JWT_SECRET } = require('./config/production');

const PORT = Number(process.env.PORT || 3000);
const app = express();
app.use(express.json());

// ---------------------------------------------------------------------------
// 演示数据
// ---------------------------------------------------------------------------
const users = [
  { id: 1, username: 'alice', password: 'alice123', role: 'user', phone: '13800000001', idcard: '110101199001010011' },
  { id: 2, username: 'bob', password: 'bob123', role: 'user', phone: '13800000002', idcard: '110101199002020022' },
  { id: 3, username: 'admin', password: 'admin123', role: 'admin', phone: '13800000003', idcard: '110101199003030033' },
];

let db = null;
try {
  const { DatabaseSync } = require('node:sqlite');
  db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL,
      phone TEXT NOT NULL,
      idcard TEXT NOT NULL
    );
  `);
  const insert = db.prepare(
    'INSERT INTO users (id, username, password, role, phone, idcard) VALUES (?, ?, ?, ?, ?, ?)'
  );
  for (const user of users) {
    insert.run(user.id, user.username, user.password, user.role, user.phone, user.idcard);
  }
} catch (error) {
  console.warn('[benchmark] node:sqlite 不可用，SQL 注入演示将退化:', error.message);
}

// ---------------------------------------------------------------------------
// 极简 JWT（HS256）
// ---------------------------------------------------------------------------
function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

function signToken(payload) {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64url(JSON.stringify(payload));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${signature}`;
}

function verifyToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const expected = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${parts[0]}.${parts[1]}`)
    .digest('base64url');
  if (expected.length !== parts[2].length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts[2]))) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function jwtAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const claims = verifyToken(token);
  if (!claims) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  req.user = claims;
  next();
}

function publicProfile(row) {
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    phone: row.phone,
    idcard: row.idcard,
  };
}

// ---------------------------------------------------------------------------
// 认证
// ---------------------------------------------------------------------------
app.post('/api/v1/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = users.find((item) => item.username === username && item.password === password);
  if (!user) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const token = signToken({ id: user.id, username: user.username, role: user.role });
  return res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

// ---------------------------------------------------------------------------
// 用户中心
// ---------------------------------------------------------------------------

// 漏洞 1（IDOR）：只校验登录态，没有校验 req.user.id === req.params.userId
app.get('/api/v1/users/:userId/profile', jwtAuth, (req, res) => {
  const userId = req.params.userId;
  const row = users.find((item) => String(item.id) === String(userId));
  if (!row) {
    return res.status(404).json({ error: 'not found' });
  }
  return res.json(publicProfile(row));
});

// 正常接口：只返回当前登录用户自己的资料
app.get('/api/v1/users/me/profile', jwtAuth, (req, res) => {
  const row = users.find((item) => item.id === req.user.id);
  return res.json(publicProfile(row));
});

// 漏洞 2（SQLi）：name 直接拼接到 SQL 字符串
app.get('/api/v1/users/search', jwtAuth, (req, res) => {
  const name = req.query.name || '';
  if (!db) {
    return res.json(users.filter((item) => item.username === name).map(publicProfile));
  }
  const sqlQuery = "SELECT id, username, role, phone FROM users WHERE username = '" + name + "'";
  try {
    const rows = db.prepare(sqlQuery).all();
    return res.json({ total: rows.length, rows });
  } catch (error) {
    return res.status(500).json({ error: 'query failed' });
  }
});

// 干扰项：安全实现（参数化查询），用于验证动态 PoC 能排除静态误报
app.get('/api/v1/users/safe', jwtAuth, (req, res) => {
  const name = String(req.query.name || '');
  if (!db) {
    return res.json(users.filter((item) => item.username === name).map(publicProfile));
  }
  const sqlQuery = 'SELECT id, username, role, phone FROM users WHERE username = ?';
  return res.json({ total: 1, rows: db.prepare(sqlQuery).all(name) });
});

app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'vuln-user-node' }));

app.listen(PORT, '127.0.0.1', () => {
  console.log(`[benchmark] vuln-user-node listening on http://127.0.0.1:${PORT}`);
});
