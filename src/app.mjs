/**
 * 独立部署版（Docker / Node.js + SQLite）自定义域名短链接与路由跳转系统（防篡改安全增强版）
 *
 * 核心安全与防篡改机制：
 * 1. 强密码策略：拒绝空密码、少于 8 位密码及常见弱口令，不合规时自动锁定后台 (503)
 * 2. 全局串行防爆破队列 + IP 锁定：登录校验全局串行排队，防代理池并发撞库及 Docker 网桥伪造 IP 绕过
 * 3. 内置标准 TOTP 两步验证 (2FA)：支持绑定手机动态口令并具备时间步长防重放，即使密码泄露也无法登录后台
 * 4. 服务端有状态会话：支持同名多 Cookie 容错解析、退出即销毁、一键踢出所有已登录设备
 * 5. 单条链接防篡改锁 (locked)：加锁后的核心链接禁止修改、停用、删除或被批量导入覆盖
 * 6. 全量安全审计日志 (audit_logs)：完整记录每次登录成败 IP 及每次链接修改前后的新旧目标地址
 * 7. 可选后台 IP 白名单 (ADMIN_IP_ALLOWLIST) 与自定义隐蔽后台路径 (ADMIN_PATH)
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const MAX_JSON_BODY_BYTES = 1024 * 1024; // 批量导入等管理接口最大 1 MB
const MAX_LOGIN_BODY_BYTES = 4 * 1024;   // 登录接口最大 4 KB
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 会话有效期 24 小时
const MAX_ACTIVE_SESSIONS = 20;
const MAX_RATE_LIMIT_ENTRIES = 5000;
const MAX_AUDIT_LOGS = 500;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const WEAK_PASSWORD_BLOCKLIST = new Set([
  'admin',
  'admin123',
  'admin888',
  'administrator',
  'root1234',
  '12345678',
  '123456789',
  '1234567890',
  '88888888',
  '00000000',
  'password',
  'password123',
  'qwerty123',
  'qwertyuiop',
  'change-me-please',
  'your-strong-password',
]);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function stripInvisibleChars(str) {
  return String(str || '').replace(/[\u200B-\u200D\uFEFF\u2060]/g, '').trim();
}

function isStrongAdminPassword(pw) {
  if (typeof pw !== 'string') return false;
  const trimmed = pw.trim();
  if (trimmed.length < 8 || trimmed.length > 256) return false;
  if (WEAK_PASSWORD_BLOCKLIST.has(trimmed.toLowerCase())) return false;
  return true;
}

function normalizeIp(ip) {
  const raw = String(ip || '').trim();
  if (raw.startsWith('::ffff:')) return raw.slice(7);
  return raw;
}

function isTrustedProxyIp(ip) {
  const clean = normalizeIp(ip).toLowerCase();
  if (!clean) return false;
  if (clean === '127.0.0.1' || clean === '::1' || clean.startsWith('127.')) return true;
  if (clean.startsWith('10.') || clean.startsWith('192.168.')) return true;
  if (clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80:')) return true;
  const m172 = clean.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function scryptAsync(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 32, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

// ============================================================================
// RFC 4648 Base32 & RFC 6238 TOTP 双因素动态口令工具函数（零外部依赖）
// ============================================================================

export function generateTotpSecret(byteLength = 20) {
  const bytes = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input) {
  const clean = String(input || '')
    .toUpperCase()
    .replace(/[\s=-]+/g, '');
  if (!clean) return Buffer.alloc(0);

  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error('无效的 Base32 密钥字符');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function computeTotpCode(secretBase32, step) {
  const key = base32Decode(secretBase32);
  if (key.length < 10) throw new Error('TOTP 密钥长度过短');
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, '0');
}

export function verifyTotpToken(secretBase32, rawCode, nowMs = Date.now(), lastUsedStep = -1) {
  const code = String(rawCode || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(code)) return { valid: false };

  let keyCheck;
  try {
    keyCheck = base32Decode(secretBase32);
  } catch {
    return { valid: false };
  }
  if (keyCheck.length < 10) return { valid: false };

  const currentStep = Math.floor(nowMs / 1000 / 30);
  // 允许前后各 1 个时间步长（±30秒）容忍手机时钟轻微偏差
  for (const offset of [0, -1, 1]) {
    const step = currentStep + offset;
    const expected = computeTotpCode(secretBase32, step);
    if (
      expected.length === code.length &&
      crypto.timingSafeEqual(Buffer.from(code, 'utf8'), Buffer.from(expected, 'utf8'))
    ) {
      if (step <= lastUsedStep) {
        return { valid: false, replayed: true };
      }
      return { valid: true, step };
    }
  }
  return { valid: false };
}

function sanitizeIsoDate(val, fallback) {
  if (typeof val !== 'string') return fallback;
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64) return fallback;
  const ms = Date.parse(trimmed);
  if (Number.isNaN(ms)) return fallback;
  return new Date(ms).toISOString();
}

export function createApp(options = {}) {
  const dbPath = options.dbPath || process.env.DB_PATH || './data/links.db';
  const rawPassword = String(options.adminPassword ?? process.env.ADMIN_PASSWORD ?? '').trim();
  const passwordConfigured = isStrongAdminPassword(rawPassword);

  const rawAdminPath = String(options.adminPath ?? process.env.ADMIN_PATH ?? '/admin').trim();
  const cleanAdmin = '/' + rawAdminPath.replace(/^\/+|\/+$/g, '');
  const adminPath = cleanAdmin === '/' ? '/admin' : cleanAdmin;
  const apiPrefix = `${adminPath}/api/`;

  const envTotpSecret = String(options.adminTotpSecret ?? process.env.ADMIN_TOTP_SECRET ?? '')
    .trim()
    .replace(/\s+/g, '')
    .toUpperCase();
  const reset2faFlag =
    options.reset2fa === true || String(process.env.RESET_2FA || '').toLowerCase() === 'true';

  const rawIpAllowlist = String(options.adminIpAllowlist ?? process.env.ADMIN_IP_ALLOWLIST ?? '').trim();
  const ipAllowlist = rawIpAllowlist
    ? new Set(
        rawIpAllowlist
          .split(',')
          .map((s) => normalizeIp(s))
          .filter(Boolean)
      )
    : null;

  const maxLoginAttempts = Number(options.maxLoginAttempts) || 5;
  const loginLockoutMs = Number(options.loginLockoutMs) || 15 * 60 * 1000;
  const failDelayMs = options.failDelayMs !== undefined ? Number(options.failDelayMs) : 150;
  const globalThrottleDelayMs =
    options.globalThrottleDelayMs !== undefined ? Number(options.globalThrottleDelayMs) : 600;
  const trustProxy = options.trustProxy !== undefined ? Boolean(options.trustProxy) : true;

  const pwSalt = crypto.randomBytes(16);
  const expectedPwHash = passwordConfigured
    ? crypto.scryptSync(rawPassword, pwSalt, 32, { N: 16384, r: 8, p: 1 })
    : null;
  const pwFingerprint = passwordConfigured
    ? crypto.createHash('sha256').update('shortlink-pw-fp-v1::' + rawPassword).digest('hex').slice(0, 32)
    : '';

  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS links (
      slug TEXT PRIMARY KEY,
      url TEXT NOT NULL,
      status_code INTEGER NOT NULL DEFAULT 302,
      clicks INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      locked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_accessed_at TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_links_created_at ON links(created_at DESC);

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      pw_fingerprint TEXT NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      ua TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      target TEXT NOT NULL DEFAULT '',
      detail TEXT NOT NULL DEFAULT '',
      ip TEXT NOT NULL DEFAULT '',
      ua TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC);
  `);

  // 平滑迁移旧版数据库表结构（自动补齐新增列，确保老用户升级绝不报错或丢数据）
  const linkColumns = db.prepare('PRAGMA table_info(links)').all();
  if (!linkColumns.some((col) => col.name === 'locked')) {
    db.exec('ALTER TABLE links ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;');
  }
  const sessionColumns = db.prepare('PRAGMA table_info(sessions)').all();
  if (!sessionColumns.some((col) => col.name === 'ip')) {
    db.exec("ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT '';");
  }
  if (!sessionColumns.some((col) => col.name === 'ua')) {
    db.exec("ALTER TABLE sessions ADD COLUMN ua TEXT NOT NULL DEFAULT '';");
  }

  const stmts = {
    getBySlug: db.prepare(
      'SELECT slug, url, status_code, clicks, note, enabled, locked, created_at, updated_at, last_accessed_at FROM links WHERE slug = ?'
    ),
    recordClick: db.prepare(
      'UPDATE links SET clicks = clicks + 1, last_accessed_at = ? WHERE slug = ?'
    ),
    listAll: db.prepare(
      'SELECT slug, url, status_code, clicks, note, enabled, locked, created_at, updated_at, last_accessed_at FROM links ORDER BY created_at DESC, rowid DESC'
    ),
    insert: db.prepare(`
      INSERT INTO links (slug, url, status_code, clicks, note, enabled, locked, created_at, updated_at, last_accessed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    updateSameSlug: db.prepare(`
      UPDATE links
      SET url = ?, status_code = ?, clicks = ?, note = ?, enabled = ?, locked = ?, updated_at = ?, last_accessed_at = ?
      WHERE slug = ?
    `),
    toggleEnabled: db.prepare('UPDATE links SET enabled = ?, updated_at = ? WHERE slug = ?'),
    toggleLocked: db.prepare('UPDATE links SET locked = ?, updated_at = ? WHERE slug = ?'),
    remove: db.prepare('DELETE FROM links WHERE slug = ?'),
    upsertImport: db.prepare(`
      INSERT INTO links (slug, url, status_code, clicks, note, enabled, locked, created_at, updated_at, last_accessed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(slug) DO UPDATE SET
        url = excluded.url,
        status_code = excluded.status_code,
        clicks = MAX(links.clicks, excluded.clicks),
        note = excluded.note,
        enabled = excluded.enabled,
        updated_at = excluded.updated_at
      WHERE links.locked = 0
    `),
    // 会话管理
    insertSession: db.prepare(
      'INSERT INTO sessions (token_hash, pw_fingerprint, ip, ua, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
    ),
    getSession: db.prepare(
      'SELECT token_hash, pw_fingerprint, ip, ua, created_at, expires_at FROM sessions WHERE token_hash = ?'
    ),
    countActiveSessions: db.prepare(
      'SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ? AND pw_fingerprint = ?'
    ),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteAllSessions: db.prepare('DELETE FROM sessions'),
    purgeInvalidSessions: db.prepare(
      'DELETE FROM sessions WHERE expires_at <= ? OR pw_fingerprint != ?'
    ),
    trimOldSessions: db.prepare(`
      DELETE FROM sessions WHERE token_hash NOT IN (
        SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT ?
      )
    `),
    // 系统设置
    getSetting: db.prepare('SELECT value FROM settings WHERE key = ?'),
    setSetting: db.prepare(
      'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
    ),
    deleteSetting: db.prepare('DELETE FROM settings WHERE key = ?'),
    // 安全审计日志
    insertAudit: db.prepare(
      'INSERT INTO audit_logs (action, target, detail, ip, ua, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ),
    listAudits: db.prepare(
      'SELECT id, action, target, detail, ip, ua, created_at FROM audit_logs ORDER BY id DESC LIMIT ?'
    ),
    countRecentFailedLogins: db.prepare(
      "SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'LOGIN_FAILED' AND created_at >= ?"
    ),
    trimAudits: db.prepare(`
      DELETE FROM audit_logs WHERE id NOT IN (
        SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?
      )
    `),
  };

  stmts.purgeInvalidSessions.run(Date.now(), pwFingerprint);

  if (reset2faFlag) {
    stmts.deleteSetting.run('totp_secret');
    stmts.deleteSetting.run('totp_pending_secret');
    stmts.deleteSetting.run('totp_last_step');
    console.warn('[安全提示] 检测到 RESET_2FA=true，已清除数据库中绑定的动态口令 (2FA)。重置后请及时移除该环境变量。');
  }

  function writeAudit(action, target, detail, ctx) {
    try {
      const ip = ctx ? String(ctx.clientIp || '').slice(0, 64) : '';
      const ua = ctx ? String(ctx.userAgent || '').slice(0, 160) : '';
      stmts.insertAudit.run(
        String(action),
        String(target || '').slice(0, 220),
        String(detail || '').slice(0, 500),
        ip,
        ua,
        new Date().toISOString()
      );
      stmts.trimAudits.run(MAX_AUDIT_LOGS);
    } catch (err) {
      console.error('Failed to write audit log:', err);
    }
  }

  function getActiveTotpSecret() {
    if (envTotpSecret) return { secret: envTotpSecret, source: 'env' };
    const row = stmts.getSetting.get('totp_secret');
    if (row && row.value) return { secret: String(row.value), source: 'db' };
    return null;
  }

  function getLastTotpStep() {
    const row = stmts.getSetting.get('totp_last_step');
    return row ? Number(row.value) || -1 : -1;
  }

  // ==========================================================================
  // 双层登录防爆破机制：单 IP 锁定 + 全局串行队列防海量代理撞库
  // ==========================================================================

  const loginRateMap = new Map();
  let globalConsecutiveFailures = 0;
  let loginQueueTail = Promise.resolve();
  let pendingLoginQueueCount = 0;

  function withSerializedLogin(fn) {
    if (pendingLoginQueueCount >= 8) {
      throw new HttpError(429, '当前登录验证请求过于频繁，请稍后再试');
    }
    pendingLoginQueueCount += 1;
    const run = loginQueueTail.then(fn, fn);
    loginQueueTail = run.then(
      () => {},
      () => {}
    );
    return run.finally(() => {
      pendingLoginQueueCount -= 1;
    });
  }

  function pruneRateMap(now) {
    if (loginRateMap.size <= MAX_RATE_LIMIT_ENTRIES) return;
    // 优先清理已过期且未处于封禁期的记录，绝不误删仍在封禁中的恶意 IP
    for (const [k, v] of loginRateMap.entries()) {
      if (v.lockedUntil <= now && now - v.firstAt > loginLockoutMs) {
        loginRateMap.delete(k);
      }
      if (loginRateMap.size <= MAX_RATE_LIMIT_ENTRIES * 0.8) return;
    }
    for (const [k, v] of loginRateMap.entries()) {
      if (v.lockedUntil <= now) {
        loginRateMap.delete(k);
      }
      if (loginRateMap.size <= MAX_RATE_LIMIT_ENTRIES) return;
    }
  }

  function checkLoginRateLimit(ip) {
    const now = Date.now();
    const record = loginRateMap.get(ip);
    if (!record) return { allowed: true };

    if (record.lockedUntil > now) {
      const remainMin = Math.max(1, Math.ceil((record.lockedUntil - now) / 60000));
      return {
        allowed: false,
        retryAfterSec: Math.ceil((record.lockedUntil - now) / 1000),
        message: `密码或验证码连续错误次数过多，当前 IP 已锁定，请 ${remainMin} 分钟后再试`,
      };
    }

    if (now - record.firstAt > loginLockoutMs) {
      loginRateMap.delete(ip);
    }
    return { allowed: true };
  }

  function recordLoginFailure(ip) {
    globalConsecutiveFailures += 1;
    const now = Date.now();
    pruneRateMap(now);
    const prev = loginRateMap.get(ip);
    if (!prev || now - prev.firstAt > loginLockoutMs) {
      loginRateMap.set(ip, { count: 1, firstAt: now, lockedUntil: 0 });
      return maxLoginAttempts - 1;
    }
    prev.count += 1;
    if (prev.count >= maxLoginAttempts) {
      prev.lockedUntil = now + loginLockoutMs;
      return 0;
    }
    return maxLoginAttempts - prev.count;
  }

  function clearLoginFailures(ip) {
    globalConsecutiveFailures = 0;
    loginRateMap.delete(ip);
  }

  function normalizeRow(row) {
    if (!row) return null;
    return {
      slug: String(row.slug),
      url: String(row.url),
      status_code: Number(row.status_code) === 301 ? 301 : 302,
      clicks: Number(row.clicks) || 0,
      note: row.note ? String(row.note) : '',
      enabled: Number(row.enabled) === 0 ? 0 : 1,
      locked: Number(row.locked) === 1 ? 1 : 0,
      created_at: String(row.created_at || ''),
      updated_at: String(row.updated_at || ''),
      last_accessed_at: row.last_accessed_at ? String(row.last_accessed_at) : null,
    };
  }

  // ==========================================================================
  // 安全鉴权与多 Cookie 兼容会话解析
  // ==========================================================================

  async function verifyPassword(input) {
    if (!passwordConfigured || !expectedPwHash || typeof input !== 'string') return false;
    if (input.length === 0 || input.length > 256) return false;
    const derived = await scryptAsync(input, pwSalt);
    return crypto.timingSafeEqual(derived, expectedPwHash);
  }

  function hashToken(rawToken) {
    return crypto.createHash('sha256').update(rawToken).digest('hex');
  }

  function extractAllSessionTokens(cookieHeader) {
    if (!cookieHeader) return [];
    const tokens = [];
    const regex = /(?:^|;\s*)sl_session=([A-Za-z0-9_-]{32,128})/g;
    let m;
    while ((m = regex.exec(String(cookieHeader))) !== null) {
      tokens.push(m[1]);
    }
    return tokens;
  }

  function createSession(ctx) {
    const now = Date.now();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashToken(rawToken);
    stmts.purgeInvalidSessions.run(now, pwFingerprint);
    stmts.insertSession.run(
      tokenHash,
      pwFingerprint,
      String((ctx && ctx.clientIp) || '').slice(0, 64),
      String((ctx && ctx.userAgent) || '').slice(0, 160),
      now,
      now + SESSION_TTL_MS
    );
    stmts.trimOldSessions.run(MAX_ACTIVE_SESSIONS);
    return rawToken;
  }

  function verifySessionCookie(cookieHeader) {
    if (!passwordConfigured) return false;
    const rawTokens = extractAllSessionTokens(cookieHeader);
    if (rawTokens.length === 0) return false;

    const now = Date.now();
    for (const rawToken of rawTokens) {
      const tokenHash = hashToken(rawToken);
      const row = stmts.getSession.get(tokenHash);
      if (!row) continue;

      if (Number(row.expires_at) <= now || String(row.pw_fingerprint) !== pwFingerprint) {
        stmts.deleteSession.run(tokenHash);
        continue;
      }
      return true;
    }
    return false;
  }

  function destroySessionCookie(cookieHeader) {
    const rawTokens = extractAllSessionTokens(cookieHeader);
    for (const rawToken of rawTokens) {
      stmts.deleteSession.run(hashToken(rawToken));
    }
  }

  function buildClearSessionCookies(isHttps) {
    const sec = isHttps ? '; Secure' : '';
    const cookies = [`sl_session=; Path=${adminPath}; Max-Age=0; HttpOnly; SameSite=Strict${sec}`];
    if (adminPath !== '/') {
      cookies.push(`sl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${sec}`);
    }
    return cookies;
  }

  function normalizeAndValidateSlug(rawSlug) {
    if (typeof rawSlug !== 'string') {
      return { ok: false, error: '请输入自定义短路径' };
    }
    const trimmed = stripInvisibleChars(rawSlug);
    if (!trimmed) {
      return { ok: false, error: '自定义短路径不能为空（如需设置域名首页跳转，请填写 @）' };
    }
    if (trimmed === '@' || trimmed === '/') {
      return { ok: true, slug: '@' };
    }

    let clean = trimmed.replace(/^\/+|\/+$/g, '');
    try {
      clean = stripInvisibleChars(decodeURIComponent(clean)).replace(/^\/+|\/+$/g, '');
    } catch {
      return { ok: false, error: '自定义路径包含无效的百分号 (%) 编码，请勿包含 % 符号' };
    }
    if (!clean) {
      return { ok: true, slug: '@' };
    }
    if (clean.length > 200) {
      return { ok: false, error: '自定义路径长度不能超过 200 个字符' };
    }
    // 禁止包含空白、?、#、% 及控制字符，避免解码后二次编辑失败或产生歧义
    if (/[\s?#%\x00-\x1f\x7f\\]/.test(clean)) {
      return { ok: false, error: '自定义路径不能包含空格、问号(?)、井号(#)、百分号(%)或反斜杠(\\)' };
    }
    if (clean.includes('//')) {
      return { ok: false, error: '自定义路径不能包含连续斜杠 //' };
    }

    const lower = clean.toLowerCase();
    const adminClean = adminPath.replace(/^\/+|\/+$/g, '').toLowerCase();
    if (
      lower === adminClean ||
      lower.startsWith(adminClean + '/') ||
      lower === 'healthz' ||
      lower === 'favicon.ico' ||
      lower === 'robots.txt'
    ) {
      return { ok: false, error: `"/${clean}" 为系统保留路径，请更换其他路径名称` };
    }

    return { ok: true, slug: clean };
  }

  function validateTargetUrl(rawUrl, ctx, slug) {
    if (typeof rawUrl !== 'string') {
      return { ok: false, error: '目标跳转地址不能为空' };
    }
    const trimmed = stripInvisibleChars(rawUrl);
    if (!trimmed) {
      return { ok: false, error: '目标跳转地址不能为空' };
    }
    if (trimmed.length > 2048) {
      return { ok: false, error: '目标地址长度不能超过 2048 个字符' };
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, error: '请输入合法的完整网址（需以 https:// 或 http:// 开头）' };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: '仅支持 http:// 或 https:// 协议的目标网址' };
    }

    // 同时比对 host（忽略 http/https 协议差异），防止经过 Nginx 强制 HTTPS 后产生跨协议死循环跳转
    if (ctx && ctx.host) {
      const reqHostname = ctx.parsedUrl.hostname.toLowerCase();
      const targetHostname = parsed.hostname.toLowerCase();
      const sameHost =
        parsed.host.toLowerCase() === ctx.host.toLowerCase() ||
        (reqHostname === targetHostname && (parsed.port === '' || parsed.port === ctx.parsedUrl.port));
      if (sameHost) {
        let targetSlug = '@';
        try {
          const decoded = decodeURIComponent(parsed.pathname).replace(/^\/+|\/+$/g, '');
          targetSlug = decoded || '@';
        } catch {
          targetSlug = parsed.pathname.replace(/^\/+|\/+$/g, '') || '@';
        }
        if (targetSlug === slug) {
          return { ok: false, error: '目标地址不能指向当前短链接自身，否则会造成无限循环跳转' };
        }
      }
    }

    return { ok: true, url: parsed.toString() };
  }

  function getRequestContext(req) {
    const socketIp = normalizeIp(req.socket && req.socket.remoteAddress) || '0.0.0.0';
    const fromTrustedProxy = trustProxy && isTrustedProxyIp(socketIp);

    let proto = 'http';
    let rawHost = String(req.headers.host || '').trim() || 'localhost';
    let clientIp = socketIp;

    if (fromTrustedProxy) {
      const forwardedProto = String(req.headers['x-forwarded-proto'] || '')
        .split(',')[0]
        .trim()
        .toLowerCase();
      if (forwardedProto === 'https') proto = 'https';

      const forwardedHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
      if (forwardedHost) rawHost = forwardedHost;

      const xRealIp = normalizeIp(req.headers['x-real-ip']);
      if (xRealIp) {
        clientIp = xRealIp;
      } else if (req.headers['x-forwarded-for']) {
        const xffList = String(req.headers['x-forwarded-for'])
          .split(',')
          .map((s) => normalizeIp(s))
          .filter(Boolean);
        if (xffList.length > 0) {
          clientIp = xffList[xffList.length - 1];
        }
      }
    }

    let host = 'localhost';
    let origin = `${proto}://localhost`;
    try {
      const parsedOrigin = new URL(`${proto}://${rawHost}`);
      host = parsedOrigin.host;
      origin = parsedOrigin.origin;
    } catch {}

    const rawReqUrl = String(req.url || '/');
    const safeRelUrl = rawReqUrl.startsWith('/') ? '/' + rawReqUrl.replace(/^\/+/, '') : '/';
    let parsedUrl;
    try {
      parsedUrl = new URL(safeRelUrl, origin);
    } catch {
      parsedUrl = new URL('/', origin);
    }

    const userAgent = String(req.headers['user-agent'] || '');
    return { proto, isHttps: proto === 'https', host, origin, socketIp, clientIp, userAgent, parsedUrl };
  }

  function isAdminIpAllowed(ctx) {
    if (!ipAllowlist) return true;
    return ipAllowlist.has(ctx.clientIp) || ipAllowlist.has(ctx.socketIp);
  }

  async function readJsonBody(req, maxBytes = MAX_JSON_BODY_BYTES) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > maxBytes) {
        throw new HttpError(413, '请求体过大');
      }
      chunks.push(chunk);
    }
    if (total === 0) return {};
    try {
      return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      throw new HttpError(400, 'JSON 请求格式不正确');
    }
  }

  function sendJson(res, status, data, extraHeaders = {}) {
    const payload = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...extraHeaders,
    });
    res.end(payload);
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // ==========================================================================
  // 后台管理 API 控制器 (${adminPath}/api/*)
  // ==========================================================================

  async function handleAdminApi(req, res, ctx) {
    const subPath = '/' + ctx.parsedUrl.pathname.slice(apiPrefix.length);
    const method = (req.method || 'GET').toUpperCase();
    const activeTotp = getActiveTotpSecret();

    // 1. 会话与安全配置状态检查
    if (subPath === '/session' && method === 'GET') {
      return sendJson(res, 200, {
        configured: passwordConfigured,
        authenticated: verifySessionCookie(req.headers.cookie),
        totpRequired: Boolean(activeTotp),
      });
    }

    // 2. 防跨站请求伪造 (CSRF)：校验自定义头 + Origin 同源校验
    if (method !== 'GET' && method !== 'HEAD') {
      if (req.headers['x-requested-with'] !== 'ShortLinkAdmin') {
        return sendJson(res, 403, { error: '非法请求来源 (CSRF 校验未通过)' });
      }
      if (req.headers.origin && String(req.headers.origin).toLowerCase() !== ctx.origin.toLowerCase()) {
        return sendJson(res, 403, { error: '非法跨源请求 (Origin 不匹配)' });
      }
    }

    if (!passwordConfigured) {
      return sendJson(
        res,
        503,
        { error: '安全锁定：未配置有效的 ADMIN_PASSWORD（要求至少 8 位且不能使用常见弱密码），后台已禁止登录' }
      );
    }

    try {
      // 3. 登录接口（串行互斥防并发撞库 + IP 锁定 + 可选 TOTP 两步验证）
      if (subPath === '/login' && method === 'POST') {
        const rateCheck = checkLoginRateLimit(ctx.clientIp);
        if (!rateCheck.allowed) {
          return sendJson(
            res,
            429,
            { error: rateCheck.message },
            { 'Retry-After': String(rateCheck.retryAfterSec) }
          );
        }

        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);

        return await withSerializedLogin(async () => {
          const recheck = checkLoginRateLimit(ctx.clientIp);
          if (!recheck.allowed) {
            return sendJson(
              res,
              429,
              { error: recheck.message },
              { 'Retry-After': String(recheck.retryAfterSec) }
            );
          }

          // 若全网近期存在多次连续失败尝试，强制施加全局节流延迟，彻底瓦解代理池/伪造 IP 撞库
          if (globalConsecutiveFailures >= 5 && globalThrottleDelayMs > 0) {
            await new Promise((r) => setTimeout(r, globalThrottleDelayMs));
          }

          const pwOk = await verifyPassword(String(body.password || ''));
          if (!pwOk) {
            const remaining = recordLoginFailure(ctx.clientIp);
            writeAudit('LOGIN_FAILED', 'admin', '管理密码错误', ctx);
            if (failDelayMs > 0) {
              await new Promise((r) => setTimeout(r, failDelayMs));
            }
            const msg =
              remaining > 0
                ? `管理密码不正确（还剩 ${remaining} 次尝试机会）`
                : '密码连续错误次数过多，当前 IP 已被锁定 15 分钟';
            return sendJson(res, remaining > 0 ? 401 : 429, { error: msg });
          }

          // 校验 TOTP 两步动态验证码（若已开启）
          const currentTotp = getActiveTotpSecret();
          if (currentTotp) {
            const totpCode = String(body.totp_code || '').trim();
            if (!totpCode) {
              return sendJson(res, 401, { error: '请输入手机身份验证器上的 6 位动态验证码', requireTotp: true });
            }
            const totpCheck = verifyTotpToken(currentTotp.secret, totpCode, Date.now(), getLastTotpStep());
            if (!totpCheck.valid) {
              const remaining = recordLoginFailure(ctx.clientIp);
              writeAudit(
                'LOGIN_FAILED',
                'admin',
                totpCheck.replayed ? '2FA 验证码重复使用拦截' : '2FA 动态验证码错误',
                ctx
              );
              if (failDelayMs > 0) {
                await new Promise((r) => setTimeout(r, failDelayMs));
              }
              return sendJson(res, remaining > 0 ? 401 : 429, {
                error: totpCheck.replayed
                  ? '该动态验证码已使用过，请等待下一个 30 秒新验证码'
                  : `两步动态验证码不正确（还剩 ${remaining} 次尝试机会）`,
                requireTotp: true,
              });
            }
            stmts.setSetting.run('totp_last_step', String(totpCheck.step));
          }

          clearLoginFailures(ctx.clientIp);
          const rawToken = createSession(ctx);
          writeAudit('LOGIN_SUCCESS', 'admin', currentTotp ? '密码 + 2FA 双重验证通过' : '密码验证通过', ctx);
          const cookie = `sl_session=${rawToken}; Path=${adminPath}; Max-Age=86400; HttpOnly; SameSite=Strict${ctx.isHttps ? '; Secure' : ''}`;
          return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookie });
        });
      }

      // 4. 退出当前设备会话
      if (subPath === '/logout' && method === 'POST') {
        destroySessionCookie(req.headers.cookie);
        writeAudit('LOGOUT', 'admin', '主动退出登录', ctx);
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildClearSessionCookies(ctx.isHttps) });
      }

      // 以下接口均需已登录的有效会话
      if (!verifySessionCookie(req.headers.cookie)) {
        return sendJson(res, 401, { error: '登录已过期或未授权，请重新登录' });
      }

      // 5. 一键踢出所有已登录设备会话
      if (subPath === '/logout-all' && method === 'POST') {
        stmts.deleteAllSessions.run();
        writeAudit('LOGOUT_ALL', 'admin', '强制注销所有已登录设备会话', ctx);
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildClearSessionCookies(ctx.isHttps) });
      }

      // 6. 查询全部短链接 + 简要安全态势
      if (subPath === '/links' && method === 'GET') {
        const links = stmts.listAll.all().map(normalizeRow);
        let totalClicks = 0;
        let activeCount = 0;
        let lockedCount = 0;
        for (const item of links) {
          totalClicks += item.clicks;
          if (item.enabled) activeCount += 1;
          if (item.locked) lockedCount += 1;
        }
        const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const failedRow = stmts.countRecentFailedLogins.get(since24h);
        const sessRow = stmts.countActiveSessions.get(Date.now(), pwFingerprint);

        return sendJson(res, 200, {
          links,
          stats: {
            totalLinks: links.length,
            activeLinks: activeCount,
            lockedLinks: lockedCount,
            totalClicks,
          },
          security: {
            totpEnabled: Boolean(activeTotp),
            totpSource: activeTotp ? activeTotp.source : null,
            ipAllowlistEnabled: Boolean(ipAllowlist),
            recentFailedLogins24h: Number(failedRow && failedRow.cnt) || 0,
            activeSessions: Number(sessRow && sessRow.cnt) || 0,
          },
        });
      }

      // 7. 安全中心：获取操作审计日志
      if (subPath === '/security/logs' && method === 'GET') {
        const logs = stmts.listAudits.all(100);
        const currentTotp = getActiveTotpSecret();
        return sendJson(res, 200, {
          logs,
          totpEnabled: Boolean(currentTotp),
          totpSource: currentTotp ? currentTotp.source : null,
          ipAllowlistEnabled: Boolean(ipAllowlist),
        });
      }

      // 8. 安全中心：生成待绑定的 2FA 密钥
      if (subPath === '/security/totp/setup' && method === 'POST') {
        if (activeTotp) {
          return sendJson(res, 400, { error: '当前已启用两步验证 (2FA)，如需更换请先关闭原两步验证' });
        }
        const secret = generateTotpSecret(20);
        stmts.setSetting.run('totp_pending_secret', secret);
        const issuer = encodeURIComponent('URL-Redirect');
        const account = encodeURIComponent(ctx.host || 'admin');
        const otpauthUrl = `otpauth://totp/${issuer}:${account}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
        return sendJson(res, 200, { secret, otpauthUrl });
      }

      // 9. 安全中心：验证管理密码与动态码，正式启用 2FA
      if (subPath === '/security/totp/enable' && method === 'POST') {
        if (activeTotp) {
          return sendJson(res, 400, { error: '两步验证已处于启用状态' });
        }
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        if (!(await verifyPassword(String(body.password || '')))) {
          return sendJson(res, 401, { error: '当前后台管理密码验证失败' });
        }
        const pendingRow = stmts.getSetting.get('totp_pending_secret');
        if (!pendingRow || !pendingRow.value) {
          return sendJson(res, 400, { error: '请先点击生成两步验证密钥' });
        }
        const check = verifyTotpToken(String(pendingRow.value), String(body.totp_code || ''), Date.now(), -1);
        if (!check.valid) {
          return sendJson(res, 400, { error: '6 位动态验证码不匹配，请确认手机时间准确并重新输入' });
        }
        stmts.setSetting.run('totp_secret', String(pendingRow.value));
        stmts.setSetting.run('totp_last_step', String(check.step));
        stmts.deleteSetting.run('totp_pending_secret');
        writeAudit('TOTP_ENABLE', 'security', '已开启 2FA 动态口令双重保护', ctx);
        return sendJson(res, 200, { ok: true });
      }

      // 10. 安全中心：关闭 2FA（必须同时验证后台密码 + 当前 6 位动态验证码）
      if (subPath === '/security/totp/disable' && method === 'POST') {
        if (!activeTotp) {
          return sendJson(res, 400, { error: '当前未开启两步验证' });
        }
        if (activeTotp.source === 'env') {
          return sendJson(res, 400, { error: '当前 2FA 由环境变量 ADMIN_TOTP_SECRET 强制开启，无法在网页端关闭' });
        }
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        if (!(await verifyPassword(String(body.password || '')))) {
          return sendJson(res, 401, { error: '后台管理密码不正确' });
        }
        const check = verifyTotpToken(activeTotp.secret, String(body.totp_code || ''), Date.now(), getLastTotpStep());
        if (!check.valid) {
          return sendJson(res, 401, { error: '6 位动态验证码不正确或已重复使用' });
        }
        stmts.deleteSetting.run('totp_secret');
        stmts.deleteSetting.run('totp_last_step');
        writeAudit('TOTP_DISABLE', 'security', '已关闭 2FA 动态口令保护', ctx);
        return sendJson(res, 200, { ok: true });
      }

      // 11. 新建短链接
      if (subPath === '/links' && method === 'POST') {
        const body = await readJsonBody(req);
        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const urlCheck = validateTargetUrl(body.url, ctx, slugCheck.slug);
        if (!urlCheck.ok) return sendJson(res, 400, { error: urlCheck.error });

        const existing = normalizeRow(stmts.getBySlug.get(slugCheck.slug));
        if (existing) {
          return sendJson(res, 409, {
            error: `路径 "${slugCheck.slug === '@' ? '/' : '/' + slugCheck.slug}" 已存在，请直接编辑该记录或更换路径`,
          });
        }

        const now = new Date().toISOString();
        const item = {
          slug: slugCheck.slug,
          url: urlCheck.url,
          status_code: Number(body.status_code) === 301 ? 301 : 302,
          clicks: 0,
          note: stripInvisibleChars(body.note || '').slice(0, 200),
          enabled: body.enabled === false || body.enabled === 0 ? 0 : 1,
          locked: body.locked ? 1 : 0,
          created_at: now,
          updated_at: now,
          last_accessed_at: null,
        };

        stmts.insert.run(
          item.slug,
          item.url,
          item.status_code,
          item.clicks,
          item.note,
          item.enabled,
          item.locked,
          item.created_at,
          item.updated_at,
          item.last_accessed_at
        );

        writeAudit('LINK_CREATE', item.slug, `目标: ${item.url} (${item.status_code})`, ctx);
        return sendJson(res, 201, { link: item });
      }

      // 12. 更新短链接（受防篡改锁保护 + 记录新旧 URL 对比日志）
      if (subPath === '/links' && method === 'PUT') {
        const body = await readJsonBody(req);
        const rawOldSlug = stripInvisibleChars(body.old_slug ?? body.slug);
        const oldCheck = normalizeAndValidateSlug(rawOldSlug);
        const lookupOldSlug = oldCheck.ok ? oldCheck.slug : rawOldSlug.replace(/^\/+|\/+$/g, '');

        const existing = normalizeRow(stmts.getBySlug.get(lookupOldSlug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到要修改的短链接记录' });
        }
        if (existing.locked) {
          return sendJson(res, 423, { error: '该链接已开启「防篡改锁定」，请先在列表中点击解锁后再修改' });
        }

        const newCheck = normalizeAndValidateSlug(body.slug);
        if (!newCheck.ok) return sendJson(res, 400, { error: newCheck.error });

        const urlCheck = validateTargetUrl(body.url, ctx, newCheck.slug);
        if (!urlCheck.ok) return sendJson(res, 400, { error: urlCheck.error });

        const now = new Date().toISOString();
        const resetClicks = Boolean(body.reset_clicks);
        const nextClicks = resetClicks ? 0 : existing.clicks;
        const nextLastAccessed = resetClicks ? null : existing.last_accessed_at;
        const nextCode = Number(body.status_code) === 301 ? 301 : 302;
        const nextEnabled =
          body.enabled === undefined
            ? existing.enabled
            : body.enabled === false || body.enabled === 0
              ? 0
              : 1;
        const nextLocked = body.locked === undefined ? existing.locked : body.locked ? 1 : 0;
        const nextNote = stripInvisibleChars(body.note || '').slice(0, 200);

        if (newCheck.slug !== existing.slug) {
          const conflict = normalizeRow(stmts.getBySlug.get(newCheck.slug));
          if (conflict) {
            return sendJson(res, 409, {
              error: `目标路径 "${newCheck.slug === '@' ? '/' : '/' + newCheck.slug}" 已被其他规则占用`,
            });
          }
          db.exec('BEGIN');
          try {
            stmts.insert.run(
              newCheck.slug,
              urlCheck.url,
              nextCode,
              nextClicks,
              nextNote,
              nextEnabled,
              nextLocked,
              existing.created_at,
              now,
              nextLastAccessed
            );
            stmts.remove.run(existing.slug);
            db.exec('COMMIT');
          } catch (txErr) {
            db.exec('ROLLBACK');
            throw txErr;
          }
        } else {
          stmts.updateSameSlug.run(
            urlCheck.url,
            nextCode,
            nextClicks,
            nextNote,
            nextEnabled,
            nextLocked,
            now,
            nextLastAccessed,
            newCheck.slug
          );
        }

        const diffParts = [];
        if (existing.slug !== newCheck.slug) diffParts.push(`路径: ${existing.slug} -> ${newCheck.slug}`);
        if (existing.url !== urlCheck.url) diffParts.push(`地址: ${existing.url} -> ${urlCheck.url}`);
        if (existing.status_code !== nextCode) diffParts.push(`状态码: ${existing.status_code} -> ${nextCode}`);
        if (resetClicks) diffParts.push('清零点击统计');
        writeAudit('LINK_UPDATE', newCheck.slug, diffParts.join(' | ') || '更新备注', ctx);

        return sendJson(res, 200, {
          link: {
            slug: newCheck.slug,
            url: urlCheck.url,
            status_code: nextCode,
            clicks: nextClicks,
            note: nextNote,
            enabled: nextEnabled,
            locked: nextLocked,
            created_at: existing.created_at,
            updated_at: now,
            last_accessed_at: nextLastAccessed,
          },
        });
      }

      // 13. 快捷启停（受防篡改锁保护）
      if (subPath === '/links/toggle' && method === 'PATCH') {
        const body = await readJsonBody(req);
        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const existing = normalizeRow(stmts.getBySlug.get(slugCheck.slug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到对应的短链接记录' });
        }
        if (existing.locked) {
          return sendJson(res, 423, { error: '该链接已锁定，请先解锁后再更改启停状态' });
        }

        const nextEnabled = body.enabled ? 1 : 0;
        const now = new Date().toISOString();
        stmts.toggleEnabled.run(nextEnabled, now, slugCheck.slug);
        writeAudit('LINK_TOGGLE', slugCheck.slug, nextEnabled ? '启用跳转' : '暂停跳转', ctx);
        return sendJson(res, 200, { link: { ...existing, enabled: nextEnabled, updated_at: now } });
      }

      // 14. 单条链接防篡改加锁 / 解锁
      if (subPath === '/links/lock' && method === 'PATCH') {
        const body = await readJsonBody(req);
        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const existing = normalizeRow(stmts.getBySlug.get(slugCheck.slug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到对应的短链接记录' });
        }

        const nextLocked = body.locked ? 1 : 0;
        const now = new Date().toISOString();
        stmts.toggleLocked.run(nextLocked, now, slugCheck.slug);
        writeAudit('LINK_LOCK', slugCheck.slug, nextLocked ? '开启防篡改锁' : '解除防篡改锁', ctx);
        return sendJson(res, 200, { link: { ...existing, locked: nextLocked, updated_at: now } });
      }

      // 15. 删除短链接（受防篡改锁保护，且支持兜底清理任何异常格式旧主键）
      if (subPath === '/links' && method === 'DELETE') {
        const body = await readJsonBody(req);
        const rawSlug = stripInvisibleChars(body.slug);
        const slugCheck = normalizeAndValidateSlug(rawSlug);
        const targetSlug = slugCheck.ok ? slugCheck.slug : rawSlug.replace(/^\/+|\/+$/g, '');
        if (!targetSlug) return sendJson(res, 400, { error: '请指定要删除的路径' });

        const existing = normalizeRow(stmts.getBySlug.get(targetSlug));
        if (existing && existing.locked) {
          return sendJson(res, 423, { error: '该链接已开启「防篡改锁定」，禁止删除（如需删除请先解锁）' });
        }

        stmts.remove.run(targetSlug);
        if (existing) {
          writeAudit('LINK_DELETE', targetSlug, `已删除 (原目标: ${existing.url})`, ctx);
        }
        return sendJson(res, 200, { ok: true });
      }

      // 16. 批量导入 JSON（自动跳过已加锁的核心链接，防止被意外覆盖）
      if (subPath === '/import' && method === 'POST') {
        const body = await readJsonBody(req);
        const list = Array.isArray(body.links) ? body.links : [];
        if (list.length === 0) {
          return sendJson(res, 400, { error: '导入列表为空' });
        }
        if (list.length > 2000) {
          return sendJson(res, 400, { error: '单次最多支持导入 2000 条记录' });
        }

        let imported = 0;
        let skipped = 0;
        const now = new Date().toISOString();

        db.exec('BEGIN');
        try {
          for (const raw of list) {
            if (!raw || typeof raw !== 'object') {
              skipped += 1;
              continue;
            }
            const sc = normalizeAndValidateSlug(String(raw.slug || ''));
            const uc = validateTargetUrl(String(raw.url || ''), ctx, sc.ok ? sc.slug : '');
            if (!sc.ok || !uc.ok) {
              skipped += 1;
              continue;
            }
            const rawClicks = Number(raw.clicks);
            const safeClicks =
              Number.isFinite(rawClicks) && rawClicks > 0
                ? Math.min(Math.floor(rawClicks), Number.MAX_SAFE_INTEGER)
                : 0;
            const createdAt = sanitizeIsoDate(raw.created_at, now);
            const lastAccessedAt = raw.last_accessed_at
              ? sanitizeIsoDate(raw.last_accessed_at, null)
              : null;

            const info = stmts.upsertImport.run(
              sc.slug,
              uc.url,
              Number(raw.status_code) === 301 ? 301 : 302,
              safeClicks,
              stripInvisibleChars(raw.note || '').slice(0, 200),
              raw.enabled === 0 || raw.enabled === false ? 0 : 1,
              raw.locked ? 1 : 0,
              createdAt,
              now,
              lastAccessedAt
            );
            if (Number(info.changes) > 0) {
              imported += 1;
            } else {
              skipped += 1; // 已锁定的同路径链接被保护跳过
            }
          }
          db.exec('COMMIT');
        } catch (txErr) {
          db.exec('ROLLBACK');
          throw txErr;
        }

        writeAudit('LINK_IMPORT', 'batch', `成功导入 ${imported} 条，跳过 ${skipped} 条`, ctx);
        return sendJson(res, 200, { ok: true, imported, skipped });
      }

      return sendJson(res, 404, { error: '未知的 API 接口' });
    } catch (err) {
      if (err instanceof HttpError) {
        return sendJson(res, err.status, { error: err.message });
      }
      console.error('Admin API Error:', err);
      return sendJson(res, 500, { error: '服务器内部错误' });
    }
  }

  // ==========================================================================
  // 页面渲染（前台 404 / 首页状态页 & 可视化后台）
  // ==========================================================================

  function sendLandingOr404(res, { host, isRoot, slug }) {
    const status = isRoot ? 200 : 404;
    const title = isRoot ? host : '未找到该链接 (404)';
    const heading = isRoot ? host : '链接不存在或已停用';
    const desc = isRoot
      ? '域名跳转服务运行正常。'
      : `未找到路径 "/${escapeHtml(slug)}" 对应的跳转规则，请检查链接拼写是否正确。`;

    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #f8fafc;
      color: #0f172a;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .card {
      max-width: 440px;
      width: 100%;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 16px;
      padding: 36px 32px;
      text-align: center;
      box-shadow: 0 4px 20px rgba(15, 23, 42, 0.04);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 48px;
      height: 48px;
      border-radius: 12px;
      background: ${isRoot ? '#eff6ff' : '#fef2f2'};
      color: ${isRoot ? '#2563eb' : '#dc2626'};
      font-weight: 700;
      font-size: 18px;
      margin-bottom: 16px;
    }
    h1 { font-size: 20px; font-weight: 600; margin-bottom: 10px; word-break: break-all; }
    p { font-size: 14px; color: #64748b; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">${isRoot ? 'OK' : '404'}</div>
    <h1>${escapeHtml(heading)}</h1>
    <p>${desc}</p>
  </div>
</body>
</html>`;

    res.writeHead(status, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(html);
  }

  function sendAdminHtml(res) {
    const nonce = crypto.randomBytes(16).toString('base64');
    const safeApiBaseJson = JSON.stringify(adminPath + '/api').replace(/</g, '\\u003c');

    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>短链接路由管理后台</title>
  <style>
    :root {
      --bg: #f1f5f9;
      --surface: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --danger: #dc2626;
      --danger-bg: #fef2f2;
      --success: #16a34a;
      --success-bg: #dcfce7;
      --warn-bg: #fef9c3;
      --warn-text: #854d0e;
      --radius: 12px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
    }
    .hidden { display: none !important; }
    button, input, select { font-family: inherit; font-size: 14px; }

    .navbar {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 0 24px;
      height: 60px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
    .brand-icon {
      width: 32px;
      height: 32px;
      border-radius: 8px;
      background: var(--primary);
      color: #fff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 15px;
    }
    .domain-pill {
      font-weight: 500;
      font-size: 12px;
      background: #eff6ff;
      color: var(--primary);
      padding: 3px 10px;
      border-radius: 999px;
      border: 1px solid #bfdbfe;
    }
    .nav-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 8px 14px;
      border-radius: 8px;
      font-weight: 500;
      cursor: pointer;
      border: 1px solid transparent;
      transition: all 0.15s ease;
      white-space: nowrap;
    }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-primary { background: var(--primary); color: #fff; }
    .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
    .btn-outline { background: #fff; border-color: var(--border); color: var(--text); }
    .btn-outline:hover:not(:disabled) { background: #f8fafc; border-color: #cbd5e1; }
    .btn-danger-ghost { background: transparent; color: var(--danger); padding: 5px 8px; }
    .btn-danger-ghost:hover:not(:disabled) { background: var(--danger-bg); }
    .btn-sm { padding: 5px 10px; font-size: 13px; border-radius: 6px; }
    .link-btn {
      background: none;
      border: none;
      padding: 0;
      font-size: 12px;
      color: var(--primary);
      cursor: pointer;
    }
    .link-btn:hover { text-decoration: underline; }

    .container { max-width: 1180px; margin: 24px auto; padding: 0 20px 48px; }

    .center-wrap {
      min-height: calc(100vh - 80px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .auth-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 32px;
      width: 100%;
      max-width: 440px;
      box-shadow: 0 8px 28px rgba(15, 23, 42, 0.05);
    }
    .auth-card h2 { font-size: 20px; margin-bottom: 6px; }
    .auth-sub { color: var(--muted); font-size: 13px; margin-bottom: 22px; line-height: 1.6; }
    .lock-alert {
      background: var(--danger-bg);
      border: 1px solid #fecaca;
      color: #991b1b;
      padding: 14px 16px;
      border-radius: 10px;
      font-size: 13px;
      line-height: 1.6;
    }
    code {
      background: #f1f5f9;
      padding: 2px 6px;
      border-radius: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      word-break: break-all;
    }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
    }
    .stat-label { color: var(--muted); font-size: 13px; margin-bottom: 6px; }
    .stat-value { font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }
    .stat-extra { font-size: 12px; color: var(--muted); margin-top: 4px; }

    .toolbar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 16px;
    }
    .search-box { flex: 1; min-width: 220px; max-width: 400px; }
    .input, .select {
      width: 100%;
      padding: 9px 12px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: #fff;
      color: var(--text);
      outline: none;
      transition: border-color 0.15s;
    }
    .input:focus, .select:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
    }

    .table-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow: hidden;
    }
    .table-scroll { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    th {
      background: #f8fafc;
      color: var(--muted);
      font-weight: 600;
      font-size: 12px;
      padding: 12px 16px;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td {
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #fcfdff; }
    tr.row-disabled td { opacity: 0.6; }

    .slug-cell { display: flex; align-items: center; gap: 8px; font-weight: 600; flex-wrap: wrap; }
    .slug-link {
      color: var(--primary);
      text-decoration: none;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 14px;
      word-break: break-all;
    }
    .slug-link:hover { text-decoration: underline; }
    .url-text {
      max-width: 320px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: #334155;
      font-size: 13px;
    }
    .note-text { font-size: 12px; color: var(--muted); margin-top: 3px; }
    .tag {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
    }
    .tag-302 { background: #eff6ff; color: #1d4ed8; }
    .tag-301 { background: var(--warn-bg); color: var(--warn-text); }
    .tag-locked { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; font-size: 11px; padding: 1px 6px; }
    .tag-safe { background: var(--success-bg); color: #15803d; }
    .clicks-num { font-weight: 700; font-size: 14px; }
    .time-sub { font-size: 12px; color: var(--muted); margin-top: 2px; white-space: nowrap; }

    .switch { position: relative; display: inline-block; width: 38px; height: 22px; }
    .switch input { opacity: 0; width: 0; height: 0; }
    .slider {
      position: absolute;
      cursor: pointer;
      inset: 0;
      background: #cbd5e1;
      border-radius: 999px;
      transition: 0.2s;
    }
    .slider:before {
      content: "";
      position: absolute;
      height: 16px;
      width: 16px;
      left: 3px;
      bottom: 3px;
      background: #fff;
      border-radius: 50%;
      transition: 0.2s;
    }
    .switch input:checked + .slider { background: var(--success); }
    .switch input:checked + .slider:before { transform: translateX(16px); }
    .switch input:disabled + .slider { opacity: 0.45; cursor: not-allowed; }

    .empty-state { padding: 56px 24px; text-align: center; color: var(--muted); }

    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.45);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 50;
    }
    .modal {
      background: var(--surface);
      border-radius: 16px;
      width: 100%;
      max-width: 520px;
      max-height: 90vh;
      overflow-y: auto;
      padding: 24px;
      box-shadow: 0 20px 45px rgba(15, 23, 42, 0.18);
    }
    .modal-lg { max-width: 760px; }
    .modal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 18px;
    }
    .modal-header h3 { font-size: 18px; }
    .form-group { margin-bottom: 16px; }
    .form-label {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-weight: 500;
      font-size: 13px;
      margin-bottom: 6px;
    }
    .slug-input-group {
      display: flex;
      align-items: stretch;
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
      background: #fff;
    }
    .slug-input-group:focus-within {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
    }
    .slug-prefix {
      background: #f8fafc;
      color: var(--muted);
      padding: 9px 10px;
      border-right: 1px solid var(--border);
      font-size: 13px;
      white-space: nowrap;
      user-select: none;
    }
    .slug-input-group input {
      border: none;
      outline: none;
      padding: 9px 12px;
      flex: 1;
      min-width: 0;
    }
    .form-hint { font-size: 12px; color: var(--muted); margin-top: 5px; }
    .checkbox-row { display: flex; align-items: center; gap: 8px; }
    .modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 22px; }

    .sec-box {
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      background: #f8fafc;
      margin-bottom: 18px;
    }
    .audit-list {
      max-height: 320px;
      overflow-y: auto;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: #fff;
    }
    .audit-item {
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
    }
    .audit-item:last-child { border-bottom: none; }
    .audit-top { display: flex; justify-content: space-between; gap: 8px; font-weight: 600; margin-bottom: 3px; }
    .audit-detail { color: #334155; word-break: break-all; }
    .audit-meta { color: var(--muted); margin-top: 2px; }

    .toast {
      position: fixed;
      bottom: 24px;
      right: 24px;
      background: #0f172a;
      color: #fff;
      padding: 10px 16px;
      border-radius: 8px;
      font-size: 13px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.15);
      z-index: 100;
    }
    .toast.error { background: var(--danger); }

    @media (max-width: 640px) {
      .navbar { padding: 0 14px; }
      .domain-pill { display: none; }
      .container { padding: 0 12px 36px; margin-top: 16px; }
    }
  </style>
</head>
<body>
  <header class="navbar">
    <div class="brand">
      <span class="brand-icon">↗</span>
      <span>域名跳转管理后台</span>
      <span id="domainBadge" class="domain-pill"></span>
    </div>
    <div id="navActions" class="nav-actions hidden">
      <button id="securityBtn" class="btn btn-outline btn-sm" type="button">安全与日志</button>
      <button id="exportBtn" class="btn btn-outline btn-sm" type="button">导出备份</button>
      <button id="importBtn" class="btn btn-outline btn-sm" type="button">导入</button>
      <input id="importFileInput" type="file" accept=".json,application/json" class="hidden" />
      <button id="logoutBtn" class="btn btn-outline btn-sm" type="button">退出</button>
    </div>
  </header>

  <section id="lockedView" class="center-wrap hidden">
    <div class="auth-card">
      <h2>后台已安全锁定</h2>
      <p class="auth-sub">为防止默认密码或弱口令导致后台被入侵，系统已自动阻断所有登录请求。</p>
      <div class="lock-alert">
        请在服务器的 <code>.env</code> 文件或 Docker 环境变量中配置至少 <strong>8 位</strong>的强密码 <code>ADMIN_PASSWORD</code>（禁止使用 <code>admin123</code>、<code>12345678</code> 等常见弱口令），然后重启容器生效。
      </div>
    </div>
  </section>

  <section id="loginView" class="center-wrap hidden">
    <div class="auth-card">
      <h2>管理员登录</h2>
      <p class="auth-sub">请输入后台管理密码（连续输错 5 次将自动锁定当前 IP）</p>
      <form id="loginForm">
        <div class="form-group">
          <label class="form-label" for="passwordInput">后台管理密码</label>
          <input id="passwordInput" type="password" class="input" placeholder="请输入管理密码" required autocomplete="current-password" />
        </div>
        <div id="loginTotpGroup" class="form-group hidden">
          <label class="form-label" for="loginTotpInput">两步验证动态口令 (2FA)</label>
          <input id="loginTotpInput" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" class="input" placeholder="手机身份验证器 6 位数字" autocomplete="one-time-code" />
        </div>
        <button id="loginSubmitBtn" type="submit" class="btn btn-primary" style="width: 100%; padding: 10px;">登 录</button>
      </form>
    </div>
  </section>

  <main id="dashboardView" class="container hidden">
    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">自定义链接总数</div>
        <div id="statTotalLinks" class="stat-value">0</div>
        <div id="statActiveLinks" class="stat-extra">启用中 0 条 · 已加锁 0 条</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">累计总点击访问量</div>
        <div id="statTotalClicks" class="stat-value">0</div>
        <div class="stat-extra">实时记录点击与最后访问时间</div>
      </div>
      <div class="stat-card" style="cursor: pointer;" id="securityStatCard" title="点击查看安全防护设置与操作审计日志">
        <div class="stat-label">防篡改安全状态（点击查看日志）</div>
        <div id="statSecStatus" class="stat-value" style="font-size: 19px; padding-top: 4px;">检测中...</div>
        <div id="statSecExtra" class="stat-extra">查看近期登录 IP 与修改记录</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="search-box">
        <input id="searchInput" type="search" class="input" placeholder="搜索路径 (如 abc)、目标网址或备注..." />
      </div>
      <div style="display: flex; gap: 10px;">
        <button id="refreshBtn" class="btn btn-outline" type="button">刷新</button>
        <button id="createBtn" class="btn btn-primary" type="button">+ 新建自定义跳转</button>
      </div>
    </div>

    <div class="table-card">
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>自定义路径</th>
              <th>目标跳转地址 / 备注</th>
              <th>跳转方式</th>
              <th>访问统计 (点击 / 最近访问)</th>
              <th>启用</th>
              <th style="text-align: right;">防篡改 / 操作</th>
            </tr>
          </thead>
          <tbody id="linksTableBody"></tbody>
        </table>
      </div>
      <div id="emptyState" class="empty-state hidden">
        暂无跳转规则，点击右上角「+ 新建自定义跳转」添加第一条短链接吧！
      </div>
    </div>
  </main>

  <!-- 新建 / 编辑短链弹窗 -->
  <div id="linkModal" class="modal-backdrop hidden">
    <div class="modal">
      <div class="modal-header">
        <h3 id="modalTitle">新建自定义跳转</h3>
        <button id="closeModalBtn" class="btn btn-outline btn-sm" type="button">✕</button>
      </div>
      <form id="linkForm">
        <input id="editOldSlug" type="hidden" />

        <div class="form-group">
          <div class="form-label">
            <label for="slugInput">自定义路径后缀 *</label>
            <button id="randomSlugBtn" type="button" class="link-btn">随机生成短码</button>
          </div>
          <div class="slug-input-group">
            <span id="slugOriginPrefix" class="slug-prefix"></span>
            <input id="slugInput" type="text" placeholder="例如 abc 或 promo/2026（填 @ 代表域名首页）" required />
          </div>
          <div class="form-hint">访问该路径时将自动跳转到下方目标网址；支持字母、数字、连字符、多级路径。</div>
        </div>

        <div class="form-group">
          <label class="form-label" for="urlInput">目标跳转网址 (URL) *</label>
          <input id="urlInput" type="text" class="input" placeholder="https://example.com/your-target-page" required />
        </div>

        <div class="form-group">
          <label class="form-label" for="statusCodeSelect">跳转类型</label>
          <select id="statusCodeSelect" class="select">
            <option value="302">302 临时跳转（推荐：后台修改地址立即生效，不漏统计）</option>
            <option value="301">301 永久跳转（适合固定不变的 SEO 权重传递，浏览器会缓存）</option>
          </select>
        </div>

        <div class="form-group">
          <label class="form-label" for="noteInput">备注说明（选填）</label>
          <input id="noteInput" type="text" class="input" placeholder="例如：公众号菜单活动页 / 备用下载链接" maxlength="200" />
        </div>

        <div class="form-group checkbox-row">
          <input id="lockLinkCheckbox" type="checkbox" style="width: 16px; height: 16px;" />
          <label for="lockLinkCheckbox" style="font-size: 13px; color: #0f172a; cursor: pointer;">保存后立即开启「防篡改锁」（解锁前禁止修改或删除）</label>
        </div>

        <div id="editExtraOptions" class="form-group checkbox-row hidden">
          <input id="resetClicksCheckbox" type="checkbox" style="width: 16px; height: 16px;" />
          <label for="resetClicksCheckbox" style="font-size: 13px; color: #475569; cursor: pointer;">同时清零该链接的历史点击统计</label>
        </div>

        <div class="modal-footer">
          <button id="cancelModalBtn" class="btn btn-outline" type="button">取消</button>
          <button id="saveLinkBtn" class="btn btn-primary" type="submit">保存设置</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 安全中心与操作审计日志弹窗 -->
  <div id="securityModal" class="modal-backdrop hidden">
    <div class="modal modal-lg">
      <div class="modal-header">
        <h3>防篡改安全中心与审计日志</h3>
        <button id="closeSecurityModalBtn" class="btn btn-outline btn-sm" type="button">✕</button>
      </div>

      <div class="sec-box">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
          <div>
            <div style="font-weight: 700; font-size: 15px;">两步验证 (2FA 手机动态口令) <span id="totpBadge" class="tag"></span></div>
            <div style="font-size: 12px; color: var(--muted); margin-top: 4px;">
              开启后，即使后台密码意外泄露，没有你手机验证器上每 30 秒刷新一次的 6 位验证码也绝对无法登录后台。
            </div>
          </div>
          <div style="display: flex; gap: 8px;">
            <button id="startSetup2faBtn" type="button" class="btn btn-primary btn-sm hidden">开启两步验证</button>
            <button id="showDisable2faBtn" type="button" class="btn btn-outline btn-sm hidden">关闭两步验证</button>
            <button id="logoutAllDevicesBtn" type="button" class="btn btn-outline btn-sm">踢出所有登录设备</button>
          </div>
        </div>

        <!-- 绑定 2FA 表单区 -->
        <form id="enable2faForm" class="hidden" style="margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);">
          <div style="font-size: 13px; margin-bottom: 10px; line-height: 1.6;">
            1. 打开手机上的身份验证器 App（如 <strong>Microsoft Authenticator</strong>、<strong>Google Authenticator</strong>、<strong>iOS 密码</strong> 或 <strong>1Password</strong>），选择「手动输入设置密钥」：<br />
            密钥：<code id="totpSecretDisplay" style="font-size: 14px; font-weight: 700; color: #1d4ed8;"></code>
            <button id="copyTotpSecretBtn" type="button" class="link-btn" style="margin-left: 8px;">复制密钥</button>
          </div>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 10px;">
            <input id="enable2faPw" type="password" class="input" placeholder="输入当前后台登录密码" required />
            <input id="enable2faCode" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="输入手机显示的 6 位验证码" required />
          </div>
          <button type="submit" class="btn btn-primary btn-sm">验证并正式启用 2FA</button>
        </form>

        <!-- 关闭 2FA 表单区 -->
        <form id="disable2faForm" class="hidden" style="margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);">
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 10px;">
            <input id="disable2faPw" type="password" class="input" placeholder="输入当前后台登录密码" required />
            <input id="disable2faCode" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="输入当前手机 6 位验证码" required />
          </div>
          <button type="submit" class="btn btn-danger-ghost btn-sm" style="border: 1px solid #fecaca;">确认关闭两步验证</button>
        </form>
      </div>

      <div>
        <div style="font-weight: 600; margin-bottom: 8px; font-size: 14px;">最近 100 条后台登录与链接变更审计记录</div>
        <div id="auditListWrap" class="audit-list"></div>
      </div>
    </div>
  </div>

  <div id="toastEl" class="toast hidden"></div>

  <script nonce="${nonce}">
    (function () {
      var API_BASE = ${safeApiBaseJson};
      var origin = window.location.origin;
      var allLinks = [];
      var toastTimer = null;
      var sessionRequiresTotp = false;

      document.getElementById('domainBadge').textContent = window.location.host;
      document.getElementById('slugOriginPrefix').textContent = origin + '/';

      function showToast(msg, isError) {
        var el = document.getElementById('toastEl');
        el.textContent = msg;
        el.className = isError ? 'toast error' : 'toast';
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
          el.className = 'toast hidden';
        }, 3200);
      }

      async function apiFetch(subPath, options) {
        var opts = options || {};
        var headers = Object.assign({ 'X-Requested-With': 'ShortLinkAdmin' }, opts.headers || {});
        if (opts.body && typeof opts.body === 'object') {
          headers['Content-Type'] = 'application/json';
          opts.body = JSON.stringify(opts.body);
        }
        opts.headers = headers;
        var res = await fetch(API_BASE + subPath, opts);
        var data = {};
        try {
          data = await res.json();
        } catch (e) {}
        if (!res.ok) {
          var err = new Error(data.error || ('请求失败 (' + res.status + ')'));
          err.status = res.status;
          err.data = data;
          throw err;
        }
        return data;
      }

      function formatTime(iso) {
        if (!iso) return '暂无访问记录';
        var d = new Date(iso);
        if (isNaN(d.getTime())) return iso;
        var diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
        var rel = '';
        if (diffSec < 60) rel = '刚刚';
        else if (diffSec < 3600) rel = Math.floor(diffSec / 60) + ' 分钟前';
        else if (diffSec < 86400) rel = Math.floor(diffSec / 3600) + ' 小时前';
        else if (diffSec < 86400 * 30) rel = Math.floor(diffSec / 86400) + ' 天前';

        var pad = function (n) { return String(n).padStart(2, '0'); };
        var full = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
          ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
        return rel ? (rel + ' (' + full + ')') : full;
      }

      function getFullShortUrl(slug) {
        if (slug === '@') return origin + '/';
        var encoded = slug.split('/').map(function (seg) { return encodeURIComponent(seg); }).join('/');
        return origin + '/' + encoded;
      }

      function readableUrl(u) {
        try {
          return decodeURI(u);
        } catch (e) {
          return u;
        }
      }

      function renderTable() {
        var keyword = document.getElementById('searchInput').value.trim().toLowerCase();
        var filtered = allLinks.filter(function (item) {
          if (!keyword) return true;
          var dispUrl = readableUrl(item.url).toLowerCase();
          return (
            item.slug.toLowerCase().indexOf(keyword) !== -1 ||
            item.url.toLowerCase().indexOf(keyword) !== -1 ||
            dispUrl.indexOf(keyword) !== -1 ||
            (item.note || '').toLowerCase().indexOf(keyword) !== -1
          );
        });

        var tbody = document.getElementById('linksTableBody');
        var emptyEl = document.getElementById('emptyState');
        tbody.innerHTML = '';

        if (filtered.length === 0) {
          emptyEl.classList.remove('hidden');
          emptyEl.textContent = allLinks.length === 0
            ? '暂无跳转规则，点击右上角「+ 新建自定义跳转」添加第一条短链接吧！'
            : '没有找到匹配搜索条件的短链接';
          return;
        }
        emptyEl.classList.add('hidden');

        filtered.forEach(function (item) {
          var tr = document.createElement('tr');
          if (!item.enabled) tr.className = 'row-disabled';

          var tdSlug = document.createElement('td');
          var slugWrap = document.createElement('div');
          slugWrap.className = 'slug-cell';
          var a = document.createElement('a');
          a.className = 'slug-link';
          a.href = getFullShortUrl(item.slug);
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.textContent = item.slug === '@' ? '/ (域名首页)' : ('/' + item.slug);
          slugWrap.appendChild(a);

          if (item.locked) {
            var lockTag = document.createElement('span');
            lockTag.className = 'tag tag-locked';
            lockTag.textContent = '已锁防改';
            slugWrap.appendChild(lockTag);
          }

          var copyBtn = document.createElement('button');
          copyBtn.type = 'button';
          copyBtn.className = 'btn btn-outline btn-sm';
          copyBtn.style.padding = '2px 7px';
          copyBtn.style.fontSize = '12px';
          copyBtn.textContent = '复制';
          copyBtn.onclick = function () {
            var fullUrl = getFullShortUrl(item.slug);
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(fullUrl).then(function () {
                showToast('已复制: ' + fullUrl);
              }).catch(function () {
                window.prompt('请手动复制短链接:', fullUrl);
              });
            } else {
              window.prompt('请手动复制短链接:', fullUrl);
            }
          };
          slugWrap.appendChild(copyBtn);
          tdSlug.appendChild(slugWrap);

          var tdUrl = document.createElement('td');
          var urlDiv = document.createElement('div');
          urlDiv.className = 'url-text';
          var pretty = readableUrl(item.url);
          urlDiv.title = pretty;
          urlDiv.textContent = pretty;
          tdUrl.appendChild(urlDiv);
          if (item.note) {
            var noteDiv = document.createElement('div');
            noteDiv.className = 'note-text';
            noteDiv.textContent = item.note;
            tdUrl.appendChild(noteDiv);
          }

          var tdCode = document.createElement('td');
          var codeSpan = document.createElement('span');
          codeSpan.className = 'tag ' + (item.status_code === 301 ? 'tag-301' : 'tag-302');
          codeSpan.textContent = item.status_code === 301 ? '301 永久' : '302 临时';
          tdCode.appendChild(codeSpan);

          var tdStats = document.createElement('td');
          var clicksDiv = document.createElement('div');
          clicksDiv.className = 'clicks-num';
          clicksDiv.textContent = (Number(item.clicks) || 0).toLocaleString() + ' 次点击';
          var timeDiv = document.createElement('div');
          timeDiv.className = 'time-sub';
          timeDiv.textContent = '最近: ' + formatTime(item.last_accessed_at);
          tdStats.appendChild(clicksDiv);
          tdStats.appendChild(timeDiv);

          var tdToggle = document.createElement('td');
          var labelSwitch = document.createElement('label');
          labelSwitch.className = 'switch';
          var chk = document.createElement('input');
          chk.type = 'checkbox';
          chk.checked = Boolean(item.enabled);
          chk.disabled = Boolean(item.locked);
          chk.onchange = async function () {
            try {
              await apiFetch('/links/toggle', {
                method: 'PATCH',
                body: { slug: item.slug, enabled: chk.checked }
              });
              showToast(chk.checked ? '已启用跳转' : '已暂停该跳转');
              await loadLinks();
            } catch (err) {
              chk.checked = !chk.checked;
              showToast(err.message, true);
            }
          };
          var slider = document.createElement('span');
          slider.className = 'slider';
          labelSwitch.appendChild(chk);
          labelSwitch.appendChild(slider);
          tdToggle.appendChild(labelSwitch);

          var tdOps = document.createElement('td');
          tdOps.style.textAlign = 'right';
          tdOps.style.whiteSpace = 'nowrap';

          var lockBtn = document.createElement('button');
          lockBtn.type = 'button';
          lockBtn.className = 'btn btn-outline btn-sm';
          lockBtn.style.marginRight = '6px';
          lockBtn.textContent = item.locked ? '解锁' : '锁定';
          lockBtn.title = item.locked ? '解除防篡改锁定以允许编辑' : '锁定该链接防止任何修改或误删';
          lockBtn.onclick = async function () {
            try {
              await apiFetch('/links/lock', {
                method: 'PATCH',
                body: { slug: item.slug, locked: !item.locked }
              });
              showToast(item.locked ? '已解除锁定，现在可以编辑' : '已开启防篡改锁定');
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            }
          };

          var editBtn = document.createElement('button');
          editBtn.type = 'button';
          editBtn.className = 'btn btn-outline btn-sm';
          editBtn.style.marginRight = '6px';
          editBtn.textContent = '编辑';
          editBtn.disabled = Boolean(item.locked);
          editBtn.onclick = function () { openModal(item); };

          var delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'btn btn-danger-ghost btn-sm';
          delBtn.textContent = '删除';
          delBtn.disabled = Boolean(item.locked);
          delBtn.onclick = async function () {
            var label = item.slug === '@' ? '域名首页 (/)' : ('/' + item.slug);
            if (!window.confirm('确定要删除跳转规则 "' + label + '" 吗？')) return;
            try {
              await apiFetch('/links', {
                method: 'DELETE',
                body: { slug: item.slug }
              });
              showToast('已删除规则 ' + label);
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            }
          };

          tdOps.appendChild(lockBtn);
          tdOps.appendChild(editBtn);
          tdOps.appendChild(delBtn);

          tr.appendChild(tdSlug);
          tr.appendChild(tdUrl);
          tr.appendChild(tdCode);
          tr.appendChild(tdStats);
          tr.appendChild(tdToggle);
          tr.appendChild(tdOps);
          tbody.appendChild(tr);
        });
      }

      async function loadLinks() {
        try {
          var data = await apiFetch('/links');
          allLinks = data.links || [];
          document.getElementById('statTotalLinks').textContent = data.stats.totalLinks.toLocaleString();
          document.getElementById('statActiveLinks').textContent =
            '启用中 ' + data.stats.activeLinks + ' 条 · 已加锁 ' + (data.stats.lockedLinks || 0) + ' 条';
          document.getElementById('statTotalClicks').textContent = data.stats.totalClicks.toLocaleString();

          if (data.security) {
            var secEl = document.getElementById('statSecStatus');
            var secExtra = document.getElementById('statSecExtra');
            secEl.textContent = data.security.totpEnabled ? '2FA 双重保护已开启' : '基础密码保护 (点此开启2FA)';
            secEl.style.color = data.security.totpEnabled ? '#16a34a' : '#2563eb';
            var failCnt = data.security.recentFailedLogins24h || 0;
            secExtra.textContent =
              '在线设备 ' + data.security.activeSessions + ' 台 · 24h 拦截异常登录 ' + failCnt + ' 次';
            secExtra.style.color = failCnt > 0 ? '#dc2626' : '#64748b';
          }
          renderTable();
        } catch (err) {
          if (err.status === 401) {
            showView('login');
          } else {
            showToast(err.message, true);
          }
        }
      }

      function showView(name) {
        document.getElementById('lockedView').classList.toggle('hidden', name !== 'locked');
        document.getElementById('loginView').classList.toggle('hidden', name !== 'login');
        document.getElementById('dashboardView').classList.toggle('hidden', name !== 'dashboard');
        document.getElementById('navActions').classList.toggle('hidden', name !== 'dashboard');
        document.getElementById('loginTotpGroup').classList.toggle('hidden', !sessionRequiresTotp);
      }

      function openModal(editItem) {
        var modal = document.getElementById('linkModal');
        var isEdit = Boolean(editItem);
        document.getElementById('modalTitle').textContent = isEdit ? '编辑跳转规则' : '新建自定义跳转';
        document.getElementById('editOldSlug').value = isEdit ? editItem.slug : '';
        document.getElementById('slugInput').value = isEdit ? editItem.slug : '';
        document.getElementById('urlInput').value = isEdit ? readableUrl(editItem.url) : '';
        document.getElementById('statusCodeSelect').value = isEdit ? String(editItem.status_code) : '302';
        document.getElementById('noteInput').value = isEdit ? (editItem.note || '') : '';
        document.getElementById('lockLinkCheckbox').checked = isEdit ? Boolean(editItem.locked) : false;
        document.getElementById('resetClicksCheckbox').checked = false;
        document.getElementById('editExtraOptions').classList.toggle('hidden', !isEdit);
        modal.classList.remove('hidden');
        setTimeout(function () {
          document.getElementById(isEdit ? 'urlInput' : 'slugInput').focus();
        }, 30);
      }

      function closeModal() {
        document.getElementById('linkModal').classList.add('hidden');
        document.getElementById('securityModal').classList.add('hidden');
      }

      function actionLabel(act) {
        var map = {
          LOGIN_SUCCESS: '登录成功',
          LOGIN_FAILED: '登录失败拦截',
          LOGOUT: '退出登录',
          LOGOUT_ALL: '踢出全部设备',
          TOTP_ENABLE: '开启 2FA 双重验证',
          TOTP_DISABLE: '关闭 2FA 验证',
          LINK_CREATE: '新建跳转链接',
          LINK_UPDATE: '修改跳转链接',
          LINK_TOGGLE: '切换链接启停',
          LINK_LOCK: '变更防篡改锁',
          LINK_DELETE: '删除跳转链接',
          LINK_IMPORT: '批量导入链接'
        };
        return map[act] || act;
      }

      async function openSecurityModal() {
        document.getElementById('enable2faForm').classList.add('hidden');
        document.getElementById('disable2faForm').classList.add('hidden');
        document.getElementById('securityModal').classList.remove('hidden');
        try {
          var data = await apiFetch('/security/logs');
          var badge = document.getElementById('totpBadge');
          badge.textContent = data.totpEnabled ? '已启用' : '未启用';
          badge.className = 'tag ' + (data.totpEnabled ? 'tag-safe' : 'tag-301');

          document.getElementById('startSetup2faBtn').classList.toggle('hidden', Boolean(data.totpEnabled));
          document.getElementById('showDisable2faBtn').classList.toggle(
            'hidden',
            !data.totpEnabled || data.totpSource === 'env'
          );

          var wrap = document.getElementById('auditListWrap');
          wrap.innerHTML = '';
          var logs = data.logs || [];
          if (logs.length === 0) {
            var empty = document.createElement('div');
            empty.className = 'audit-item';
            empty.textContent = '暂无操作记录';
            wrap.appendChild(empty);
            return;
          }
          logs.forEach(function (row) {
            var item = document.createElement('div');
            item.className = 'audit-item';
            var top = document.createElement('div');
            top.className = 'audit-top';
            var left = document.createElement('span');
            left.textContent = actionLabel(row.action) + (row.target ? (' · ' + row.target) : '');
            if (row.action === 'LOGIN_FAILED' || row.action === 'LINK_DELETE') {
              left.style.color = '#dc2626';
            }
            var right = document.createElement('span');
            right.style.fontWeight = '400';
            right.style.color = '#64748b';
            right.textContent = formatTime(row.created_at);
            top.appendChild(left);
            top.appendChild(right);

            var detail = document.createElement('div');
            detail.className = 'audit-detail';
            detail.textContent = row.detail || '';

            var meta = document.createElement('div');
            meta.className = 'audit-meta';
            meta.textContent = '来源 IP: ' + (row.ip || '未知');

            item.appendChild(top);
            if (row.detail) item.appendChild(detail);
            item.appendChild(meta);
            wrap.appendChild(item);
          });
        } catch (err) {
          showToast(err.message, true);
        }
      }

      document.getElementById('loginForm').onsubmit = async function (e) {
        e.preventDefault();
        var btn = document.getElementById('loginSubmitBtn');
        var pw = document.getElementById('passwordInput').value;
        var totp = document.getElementById('loginTotpInput').value.trim();
        btn.disabled = true;
        try {
          await apiFetch('/login', { method: 'POST', body: { password: pw, totp_code: totp } });
          document.getElementById('passwordInput').value = '';
          document.getElementById('loginTotpInput').value = '';
          showView('dashboard');
          await loadLinks();
        } catch (err) {
          if (err.data && err.data.requireTotp) {
            sessionRequiresTotp = true;
            document.getElementById('loginTotpGroup').classList.remove('hidden');
            document.getElementById('loginTotpInput').focus();
          }
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
        }
      };

      document.getElementById('logoutBtn').onclick = async function () {
        await apiFetch('/logout', { method: 'POST' });
        var sess = await apiFetch('/session');
        sessionRequiresTotp = Boolean(sess.totpRequired);
        showView('login');
      };

      document.getElementById('logoutAllDevicesBtn').onclick = async function () {
        if (!window.confirm('确定要强制踢出所有已登录设备（包括当前浏览器）吗？')) return;
        await apiFetch('/logout-all', { method: 'POST' });
        closeModal();
        var sess = await apiFetch('/session');
        sessionRequiresTotp = Boolean(sess.totpRequired);
        showView('login');
        showToast('已注销全部登录设备');
      };

      document.getElementById('securityBtn').onclick = openSecurityModal;
      document.getElementById('securityStatCard').onclick = openSecurityModal;
      document.getElementById('closeSecurityModalBtn').onclick = closeModal;

      document.getElementById('startSetup2faBtn').onclick = async function () {
        try {
          var res = await apiFetch('/security/totp/setup', { method: 'POST' });
          var grouped = res.secret.match(/.{1,4}/g).join(' ');
          document.getElementById('totpSecretDisplay').textContent = grouped;
          document.getElementById('totpSecretDisplay').dataset.raw = res.secret;
          document.getElementById('enable2faForm').classList.remove('hidden');
          document.getElementById('enable2faPw').focus();
        } catch (err) {
          showToast(err.message, true);
        }
      };

      document.getElementById('copyTotpSecretBtn').onclick = function () {
        var raw = document.getElementById('totpSecretDisplay').dataset.raw || '';
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(raw).then(function () {
            showToast('已复制 2FA 密钥');
          });
        } else {
          window.prompt('请复制密钥:', raw);
        }
      };

      document.getElementById('enable2faForm').onsubmit = async function (e) {
        e.preventDefault();
        try {
          await apiFetch('/security/totp/enable', {
            method: 'POST',
            body: {
              password: document.getElementById('enable2faPw').value,
              totp_code: document.getElementById('enable2faCode').value.trim()
            }
          });
          document.getElementById('enable2faPw').value = '';
          document.getElementById('enable2faCode').value = '';
          sessionRequiresTotp = true;
          showToast('两步验证 (2FA) 已成功开启！');
          await openSecurityModal();
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        }
      };

      document.getElementById('showDisable2faBtn').onclick = function () {
        document.getElementById('disable2faForm').classList.toggle('hidden');
      };

      document.getElementById('disable2faForm').onsubmit = async function (e) {
        e.preventDefault();
        try {
          await apiFetch('/security/totp/disable', {
            method: 'POST',
            body: {
              password: document.getElementById('disable2faPw').value,
              totp_code: document.getElementById('disable2faCode').value.trim()
            }
          });
          document.getElementById('disable2faPw').value = '';
          document.getElementById('disable2faCode').value = '';
          sessionRequiresTotp = false;
          showToast('已关闭两步验证');
          await openSecurityModal();
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        }
      };

      document.getElementById('createBtn').onclick = function () { openModal(null); };
      document.getElementById('closeModalBtn').onclick = closeModal;
      document.getElementById('cancelModalBtn').onclick = closeModal;
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeModal();
      });
      document.getElementById('refreshBtn').onclick = function () { loadLinks(); };
      document.getElementById('searchInput').oninput = renderTable;

      document.getElementById('randomSlugBtn').onclick = function () {
        var chars = 'abcdefghijkmnpqrstuvwxyz23456789';
        var code = '';
        for (var i = 0; i < 5; i++) {
          code += chars.charAt(Math.floor(Math.random() * chars.length));
        }
        document.getElementById('slugInput').value = code;
      };

      document.getElementById('linkForm').onsubmit = async function (e) {
        e.preventDefault();
        var oldSlug = document.getElementById('editOldSlug').value;
        var slug = document.getElementById('slugInput').value.trim();
        var rawUrl = document.getElementById('urlInput').value.trim();
        var lowerUrl = rawUrl.toLowerCase();
        var hasScheme = lowerUrl.indexOf('://') !== -1 ||
          lowerUrl.indexOf('javascript:') === 0 ||
          lowerUrl.indexOf('data:') === 0 ||
          lowerUrl.indexOf('mailto:') === 0 ||
          lowerUrl.indexOf('vbscript:') === 0;
        if (rawUrl && !hasScheme && rawUrl.indexOf('.') !== -1) {
          rawUrl = 'https://' + rawUrl;
        }
        var payload = {
          slug: slug,
          url: rawUrl,
          status_code: Number(document.getElementById('statusCodeSelect').value),
          note: document.getElementById('noteInput').value.trim(),
          locked: document.getElementById('lockLinkCheckbox').checked
        };
        var saveBtn = document.getElementById('saveLinkBtn');
        saveBtn.disabled = true;
        try {
          if (oldSlug) {
            payload.old_slug = oldSlug;
            payload.reset_clicks = document.getElementById('resetClicksCheckbox').checked;
            await apiFetch('/links', { method: 'PUT', body: payload });
            showToast('跳转规则已更新');
          } else {
            await apiFetch('/links', { method: 'POST', body: payload });
            showToast('新建跳转成功');
          }
          closeModal();
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        } finally {
          saveBtn.disabled = false;
        }
      };

      document.getElementById('exportBtn').onclick = function () {
        var blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), links: allLinks }, null, 2)], {
          type: 'application/json'
        });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'shortlinks-backup-' + new Date().toISOString().slice(0, 10) + '.json';
        a.click();
        URL.revokeObjectURL(url);
      };

      document.getElementById('importBtn').onclick = function () {
        document.getElementById('importFileInput').click();
      };

      document.getElementById('importFileInput').onchange = async function (e) {
        var file = e.target.files && e.target.files[0];
        if (!file) return;
        try {
          var text = await file.text();
          var parsed = JSON.parse(text);
          var list = Array.isArray(parsed) ? parsed : (parsed.links || []);
          var res = await apiFetch('/import', {
            method: 'POST',
            body: { links: list }
          });
          showToast('导入完成：成功 ' + res.imported + ' 条' + (res.skipped ? ('，跳过(含已锁定) ' + res.skipped + ' 条') : ''));
          await loadLinks();
        } catch (err) {
          showToast('导入失败: ' + err.message, true);
        } finally {
          e.target.value = '';
        }
      };

      (async function init() {
        try {
          var session = await apiFetch('/session');
          sessionRequiresTotp = Boolean(session.totpRequired);
          if (!session.configured) {
            showView('locked');
            return;
          }
          if (session.authenticated) {
            showView('dashboard');
            await loadLinks();
          } else {
            showView('login');
          }
        } catch (err) {
          showToast('初始化加载失败: ' + err.message, true);
        }
      })();
    })();
  </script>
</body>
</html>`;

    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
    });
    res.end(html);
  }

  // ==========================================================================
  // 主 HTTP 请求分发器
  // ==========================================================================

  async function handler(req, res) {
    try {
      const ctx = getRequestContext(req);
      const pathname = ctx.parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // 1. Docker 容器健康检查接口
      if (pathname === '/healthz') {
        return sendJson(res, 200, { status: 'ok' });
      }

      // 2. 后台管理 API（受可选 IP 白名单保护）
      if (pathname.startsWith(apiPrefix)) {
        if (!isAdminIpAllowed(ctx)) {
          return sendLandingOr404(res, { host: ctx.host, isRoot: false, slug: pathname.slice(1) });
        }
        return await handleAdminApi(req, res, ctx);
      }

      if (method !== 'GET' && method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Method Not Allowed');
      }

      // 3. 可视化管理后台入口（受可选 IP 白名单保护）
      if (pathname === adminPath || pathname === adminPath + '/') {
        if (!isAdminIpAllowed(ctx)) {
          return sendLandingOr404(res, { host: ctx.host, isRoot: false, slug: pathname.slice(1) });
        }
        return sendAdminHtml(res);
      }

      // 4. 静态爬虫与图标路径
      if (pathname === '/favicon.ico') {
        res.writeHead(204, { 'Cache-Control': 'public, max-age=86400' });
        return res.end();
      }
      if (pathname === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('User-agent: *\nDisallow:\n');
      }

      // 5. 短路径查询与重定向
      let slug = '@';
      if (pathname !== '/') {
        try {
          slug = stripInvisibleChars(decodeURIComponent(pathname)).replace(/^\/+|\/+$/g, '') || '@';
        } catch {
          slug = pathname.replace(/^\/+|\/+$/g, '') || '@';
        }
      }

      const link = normalizeRow(stmts.getBySlug.get(slug));
      if (!link || !link.enabled) {
        return sendLandingOr404(res, {
          host: ctx.host,
          isRoot: slug === '@',
          slug,
        });
      }

      let safeLocation = link.url;
      try {
        safeLocation = new URL(link.url).toString();
      } catch {
        safeLocation = encodeURI(link.url);
      }

      const statusCode = link.status_code === 301 ? 301 : 302;
      const cacheControl =
        statusCode === 302
          ? 'no-store, no-cache, must-revalidate, max-age=0'
          : 'private, max-age=0, must-revalidate';

      res.writeHead(statusCode, {
        Location: safeLocation,
        'Cache-Control': cacheControl,
        'X-Robots-Tag': 'noindex',
        'Referrer-Policy': 'no-referrer',
      });
      res.end();

      if (method === 'GET') {
        try {
          stmts.recordClick.run(new Date().toISOString(), link.slug);
        } catch (err) {
          console.error('Failed to record click:', err);
        }
      }
    } catch (err) {
      console.error('Unhandled HTTP request error:', err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Internal Server Error' });
      } else {
        res.destroy();
      }
    }
  }

  return {
    handler,
    adminPath,
    passwordConfigured,
    close() {
      db.close();
    },
  };
}
