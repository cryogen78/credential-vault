require('dotenv').config();
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY;
const ADMIN_LOCAL_ONLY = (process.env.ADMIN_LOCAL_ONLY || 'true') === 'true';
const INVITE_EXPIRY_HOURS = Number(process.env.INVITE_EXPIRY_HOURS || 72);

if (!ADMIN_KEY) {
  console.error('Missing ADMIN_KEY in .env — copy .env.example to .env and fill it in.');
  process.exit(1);
}

// ---------------------------------------------------------------------------
// DESIGN NOTE — read this before touching the schema.
//
// There is deliberately NO column anywhere in this database that can be
// decrypted or reversed back into a plaintext password, and no endpoint
// below ever returns a stored password to anyone, including the admin.
//
// - Employee / self-service passwords: stored only as a bcrypt hash. Only
//   the employee ever typed the plaintext; it never reaches the server's
//   logs, database, or the admin's screen.
// - Shared/departmental account passwords: when an admin rotates one, the
//   server generates a new random password, hashes it for storage, and
//   shows the plaintext ONCE in the HTTP response for that single request
//   so the admin can relay it out-of-band (phone call, in person, a
//   password manager) to whoever configures the real system. It is never
//   written to disk and there is no "reveal" endpoint to fetch it again —
//   if it's lost, the only fix is another rotation.
// - Audit log: every action is recorded with who/when/what, but the
//   "details" field never contains a secret. This is the only thing the
//   admin dashboard lets you export in bulk.
// ---------------------------------------------------------------------------

const db = new Database(path.join(__dirname, 'vault.db'));
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT UNIQUE NOT NULL,       -- employee email, or shared-account name
    type TEXT NOT NULL CHECK(type IN ('employee','shared')),
    branch TEXT,
    password_hash TEXT,               -- bcrypt hash only; NULL until first set
    status TEXT NOT NULL DEFAULT 'pending', -- pending | active | needs_attention
    created_at TEXT NOT NULL,
    updated_at TEXT
  );

  CREATE TABLE IF NOT EXISTS invites (
    token TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    expires_at TEXT NOT NULL,
    used_at TEXT
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_label TEXT,
    action TEXT NOT NULL,             -- created | invited | onboarded | rotated | verify_attempt | admin_auth_fail
    actor TEXT NOT NULL,              -- 'admin' | 'self-service' | an IP
    details TEXT,                     -- human-readable, NEVER a secret
    created_at TEXT NOT NULL
  );
`);

function logAction(account_label, action, actor, details) {
  db.prepare(
    `INSERT INTO audit_log (account_label, action, actor, details, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).run(account_label, action, actor, details || '', new Date().toISOString());
}

function generateStrongPassword(length = 16) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*';
  return Array.from(crypto.randomFillSync(new Uint32Array(length)))
    .map((n) => chars[n % chars.length])
    .join('');
}

// ---------------- App ----------------
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- Self-service onboarding (employee sets their OWN password) ----------

// Look up an invite token — tells the onboarding page which account it's for.
app.get('/api/invite/:token', (req, res) => {
  const invite = db.prepare('SELECT * FROM invites WHERE token = ?').get(req.params.token);
  if (!invite) return res.status(404).json({ error: 'Invite not found.' });
  if (invite.used_at) return res.status(410).json({ error: 'This invite has already been used.' });
  if (new Date(invite.expires_at) < new Date()) return res.status(410).json({ error: 'This invite has expired.' });
  const account = db.prepare('SELECT label FROM accounts WHERE id = ?').get(invite.account_id);
  res.json({ label: account.label });
});

// Employee sets their own password. The plaintext is hashed here and never stored or logged.
app.post('/api/invite/:token/set-password', (req, res) => {
  const { password } = req.body || {};
  const invite = db.prepare('SELECT * FROM invites WHERE token = ?').get(req.params.token);
  if (!invite) return res.status(404).json({ error: 'Invite not found.' });
  if (invite.used_at) return res.status(410).json({ error: 'This invite has already been used.' });
  if (new Date(invite.expires_at) < new Date()) return res.status(410).json({ error: 'This invite has expired.' });
  if (!password || password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }

  const hash = bcrypt.hashSync(password, 10);
  const now = new Date().toISOString();
  db.prepare('UPDATE accounts SET password_hash = ?, status = ?, updated_at = ? WHERE id = ?')
    .run(hash, 'active', now, invite.account_id);
  db.prepare('UPDATE invites SET used_at = ? WHERE token = ?').run(now, req.params.token);

  const account = db.prepare('SELECT label FROM accounts WHERE id = ?').get(invite.account_id);
  logAction(account.label, 'onboarded', 'self-service', 'Employee set their own password via invite link.');
  res.json({ success: true });
});

// ---------- Admin auth ----------
function isLocalRequest(req) {
  const ip = req.ip || '';
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function requireAdmin(req, res, next) {
  if (ADMIN_LOCAL_ONLY && !isLocalRequest(req)) {
    return res.status(403).send('Admin dashboard is only reachable from this PC.');
  }
  const key = req.query.key || req.headers['x-admin-key'];
  if (key !== ADMIN_KEY) {
    logAction(null, 'admin_auth_fail', req.ip, 'Wrong or missing admin key.');
    return res.status(401).send('Invalid or missing admin key.');
  }
  next();
}

app.get('/admin', requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// List every account and its status — never its password.
app.get('/admin/api/accounts', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT id, label, type, branch, status, created_at, updated_at FROM accounts ORDER BY label').all();
  res.json({ rows });
});

// Create a new account record. For an employee, this also mints a one-time invite link.
app.post('/admin/api/accounts', requireAdmin, (req, res) => {
  const { label, type, branch } = req.body || {};
  if (!label || !['employee', 'shared'].includes(type)) {
    return res.status(400).json({ error: 'label and a valid type (employee | shared) are required.' });
  }
  const now = new Date().toISOString();
  try {
    const info = db.prepare(
      'INSERT INTO accounts (label, type, branch, status, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(label, type, branch || null, 'pending', now);
    logAction(label, 'created', 'admin', `Account created (${type}).`);

    if (type === 'employee') {
      const token = crypto.randomBytes(24).toString('hex');
      const expires_at = new Date(Date.now() + INVITE_EXPIRY_HOURS * 3600 * 1000).toISOString();
      db.prepare('INSERT INTO invites (token, account_id, expires_at) VALUES (?, ?, ?)')
        .run(token, info.lastInsertRowid, expires_at);
      logAction(label, 'invited', 'admin', `Onboarding invite created, expires ${expires_at}.`);
      return res.json({ success: true, inviteUrl: `/onboard.html?token=${token}` });
    }
    res.json({ success: true });
  } catch (err) {
    res.status(409).json({ error: 'An account with that label already exists.' });
  }
});

// Rotate a SHARED account's password. Returns the new plaintext exactly once, in this
// response only. It is never written to disk and there is no endpoint to fetch it again.
app.post('/admin/api/accounts/:id/rotate', requireAdmin, (req, res) => {
  const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(req.params.id);
  if (!account) return res.status(404).json({ error: 'Account not found.' });
  if (account.type !== 'shared') {
    return res.status(400).json({ error: 'Only shared accounts can be rotated this way. Employees set their own password via an invite link.' });
  }
  const newPassword = generateStrongPassword();
  const hash = bcrypt.hashSync(newPassword, 10);
  const now = new Date().toISOString();
  db.prepare('UPDATE accounts SET password_hash = ?, status = ?, updated_at = ? WHERE id = ?')
    .run(hash, 'active', now, account.id);
  logAction(account.label, 'rotated', 'admin', 'Password rotated by admin; new value shown once and not stored.');
  res.json({ success: true, newPassword }); // shown once, on purpose
});

// Verify whether a candidate password still matches what's on file — WITHOUT ever
// revealing the stored value. Useful for a periodic access audit.
app.post('/admin/api/accounts/:id/verify', requireAdmin, (req, res) => {
  const { candidate } = req.body || {};
  const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(req.params.id);
  if (!account) return res.status(404).json({ error: 'Account not found.' });
  if (!account.password_hash) return res.json({ matches: false, reason: 'No password set yet.' });
  const matches = bcrypt.compareSync(candidate || '', account.password_hash);
  logAction(account.label, 'verify_attempt', 'admin', `Audit check: ${matches ? 'matched' : 'did not match'} current hash.`);
  res.json({ matches });
});

// Flag an account that needs attention (e.g., suspected stale/shared-too-widely password).
app.put('/admin/api/accounts/:id/flag', requireAdmin, (req, res) => {
  const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(req.params.id);
  if (!account) return res.status(404).json({ error: 'Account not found.' });
  db.prepare('UPDATE accounts SET status = ?, updated_at = ? WHERE id = ?')
    .run('needs_attention', new Date().toISOString(), account.id);
  logAction(account.label, 'flagged', 'admin', 'Marked as needing attention.');
  res.json({ success: true });
});

// Audit trail — the only bulk-readable data in this system. No secrets in it, ever.
app.get('/admin/api/audit', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 500').all();
  res.json({ rows });
});

app.get('/admin/api/audit/export', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY created_at DESC').all();
  const header = 'Timestamp,Account,Action,Actor,Details\n';
  const body = rows
    .map((r) => [r.created_at, r.account_label || '', r.action, r.actor, (r.details || '').replace(/,/g, ';')].join(','))
    .join('\n');
  res.setHeader('Content-Disposition', 'attachment; filename="audit-log.csv"');
  res.setHeader('Content-Type', 'text/csv');
  res.send(header + body);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Credential Vault running on http://localhost:${PORT}`);
  console.log(`Employee onboarding: share an invite link created from the admin dashboard`);
  console.log(`Admin dashboard:     http://localhost:${PORT}/admin?key=YOUR_ADMIN_KEY`);
});
