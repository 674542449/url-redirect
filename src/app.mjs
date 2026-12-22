/**
 * 独立部署版（Docker / Node.js + SQLite）自定义域名短链接与路由跳转系统（高可用自动故障切换 + 防篡改安全版）
 *
 * 核心能力：
 * 1. 多候选备用链接自动巡检与故障转移：每条路径可配置多个备用目标链接，后台定时并发巡检（不下载大文件流），
 *    一旦当前主链接失效（如连接重置 ECONNRESET、DNS 失效、超时、HTTP 4xx/5xx），自动无缝切换至下一个正常备用链接
 * 2. 乐观并发控制：异步网络探测回写采用 updated_at 乐观锁，绝不覆盖管理员并发编辑的数据
 * 3. 防篡改安全体系：强密码策略、全局串行防爆破队列 + IP 锁定、内置 RFC 6238 TOTP 两步验证 (2FA)、
 *    单条链接防篡改锁、全量审计日志（含自动切换记录）与可选后台 IP 白名单
 */

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dns from 'node:dns/promises';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MB
const MAX_LOGIN_BODY_BYTES = 4 * 1024;   // 4 KB
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 小时
const MAX_ACTIVE_SESSIONS = 20;
const MAX_RATE_LIMIT_ENTRIES = 5000;
const MAX_AUDIT_LOGS = 500;
const MAX_CANDIDATE_URLS = 30;
const MAX_CUSTOM_DOMAINS = 200;
const DEFAULT_PATROL_INTERVAL_SEC = 180; // 默认每 3 分钟自动巡检一次
const DEFAULT_PROBE_TIMEOUT_MS = 6000;   // 单次探测超时 6 秒
const PROBE_CONCURRENCY = 5;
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

export function normalizeAndValidateDomain(rawDomain, { allowWildcard = false } = {}) {
  if (rawDomain === undefined || rawDomain === null || rawDomain === '') {
    if (allowWildcard) return { ok: true, domain: '*' };
    return { ok: false, error: '请输入自定义域名' };
  }
  if (typeof rawDomain !== 'string') {
    return { ok: false, error: '域名格式无效' };
  }
  const trimmed = stripInvisibleChars(rawDomain);
  if (!trimmed || trimmed === '*' || trimmed.toLowerCase() === 'all') {
    if (allowWildcard) return { ok: true, domain: '*' };
    return { ok: false, error: '请输入具体的域名（不支持通配符 *）' };
  }

  let candidate = trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname;
    } catch {
      return { ok: false, error: '域名格式不正确，例如：go.example.com' };
    }
  } else {
    candidate = candidate.split('/')[0].split('?')[0].split('#')[0];
    // 剥离尾部端口（仅针对 hostname:port，不误伤 IPv6）
    if (candidate.includes(':') && !candidate.startsWith('[')) {
      candidate = candidate.split(':')[0];
    }
    try {
      candidate = new URL(`https://${candidate}`).hostname;
    } catch {
      return { ok: false, error: '域名格式不正确，请只填写纯域名（例如 go.example.com）' };
    }
  }

  const domain = candidate.replace(/\.+$/, '').toLowerCase();
  if (!domain || domain.length < 3 || domain.length > 253) {
    return { ok: false, error: '域名长度需在 3～253 个字符之间' };
  }
  if (net.isIP(domain.replace(/^\[|\]$/g, ''))) {
    return { ok: false, error: '请填写域名，不能直接绑定 IP 地址（IP 无法自动申请 HTTPS 证书）' };
  }
  if (
    domain === 'localhost' ||
    domain.endsWith('.localhost') ||
    domain.endsWith('.local') ||
    domain.endsWith('.internal') ||
    domain.endsWith('.arpa')
  ) {
    return { ok: false, error: '禁止添加本地或内网保留域名' };
  }
  if (!domain.includes('.') || domain.startsWith('.') || domain.includes('..')) {
    return { ok: false, error: '请输入完整的域名（包含后缀，例如 go.example.com）' };
  }

  const labels = domain.split('.');
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return { ok: false, error: `域名 "${domain}" 包含非法字符或格式错误` };
    }
  }
  const tld = labels[labels.length - 1];
  if (!/^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    return { ok: false, error: `域名后缀 ".${tld}" 不合法` };
  }

  return { ok: true, domain };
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

function isPrivateOrReservedIp(ip) {
  const clean = normalizeIp(ip).toLowerCase();
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean === '0.0.0.0' ||
    clean === '::1' ||
    clean === '::' ||
    clean.startsWith('127.') ||
    clean.startsWith('10.') ||
    clean.startsWith('192.168.') ||
    clean.startsWith('169.254.') ||
    clean.startsWith('100.64.') ||
    clean.startsWith('fc') ||
    clean.startsWith('fd') ||
    clean.startsWith('fe80:')
  ) {
    return true;
  }
  const m172 = clean.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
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
// RFC 4648 Base32 & RFC 6238 TOTP 双因素动态口令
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

// ============================================================================
// 目标链接存活探测器（支持防 SSRF、大文件流零下载截断、多级跳转追踪与失败防抖重试）
// ============================================================================

async function assertPublicTargetHost(hostname, allowPrivate) {
  if (allowPrivate) return;
  const cleanHost = String(hostname || '')
    .replace(/^\[|\]$/g, '')
    .toLowerCase();
  if (!cleanHost || cleanHost === 'localhost' || cleanHost.endsWith('.localhost') || cleanHost.endsWith('.internal')) {
    throw new Error('禁止探测本地或内网保留主机');
  }
  if (net.isIP(cleanHost)) {
    if (isPrivateOrReservedIp(cleanHost)) {
      throw new Error('禁止探测内网或云元数据保留 IP');
    }
    return;
  }
  const records = await dns.lookup(cleanHost, { all: true });
  if (!records || records.length === 0) {
    const err = new Error('DNS 解析无记录');
    err.code = 'ENOTFOUND';
    throw err;
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('目标域名解析指向内网保留 IP，已拦截探测');
    }
  }
}

async function singleProbeAttempt(rawUrl, { timeoutMs, allowPrivate, parentSignal }) {
  const startAt = Date.now();
  let currentUrl = rawUrl;
  const maxHops = 4;

  for (let hop = 0; hop <= maxHops; hop++) {
    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      // 若上游跳转到自定义 App 唤起协议（如 itms-services://、weixin://），说明上游入口本身正常响应了跳转
      return {
        healthy: true,
        statusText: `跳转应用协议 (${parsed.protocol.replace(':', '')})`,
        latencyMs: Date.now() - startAt,
      };
    }

    await assertPublicTargetHost(parsed.hostname, allowPrivate);

    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = parentSignal ? AbortSignal.any([parentSignal, timeoutSignal]) : timeoutSignal;

    const res = await fetch(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      signal,
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      },
    });

    // 立即取消响应体流，绝不下载几十 MB 的安装包文件，节省全部带宽与内存
    if (res.body) {
      res.body.cancel().catch(() => {});
    }

    const code = res.status;
    if (code >= 300 && code < 400) {
      const loc = res.headers.get('location');
      if (!loc) {
        return { healthy: true, statusText: `HTTP ${code}`, latencyMs: Date.now() - startAt };
      }
      let nextUrl;
      try {
        nextUrl = new URL(loc, currentUrl).toString();
      } catch {
        return { healthy: false, statusText: `HTTP ${code} (跳转地址格式异常)`, latencyMs: Date.now() - startAt };
      }
      if (hop === maxHops) {
        return { healthy: true, statusText: `HTTP ${code}`, latencyMs: Date.now() - startAt };
      }
      currentUrl = nextUrl;
      continue;
    }

    const latencyMs = Date.now() - startAt;
    if (code >= 200 && code < 400) {
      return { healthy: true, statusText: `HTTP ${code} (${latencyMs}ms)`, latencyMs };
    }
    return { healthy: false, statusText: `HTTP ${code} 异常`, latencyMs };
  }

  return { healthy: true, statusText: 'HTTP 302', latencyMs: Date.now() - startAt };
}

function summarizeProbeError(err) {
  const code = (err && (err.code || (err.cause && err.cause.code))) || '';
  const name = (err && err.name) || '';
  if (name === 'TimeoutError' || code === 'ETIMEDOUT' || code === 'UND_ERR_CONNECT_TIMEOUT') {
    return '连接超时';
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return '域名无法解析 (DNS失效)';
  }
  if (code === 'ECONNRESET') {
    return '连接被重置 (ECONNRESET/阻断)';
  }
  if (code === 'ECONNREFUSED') {
    return '目标拒绝连接';
  }
  if (code.startsWith('CERT_') || code.startsWith('ERR_TLS_') || String(err && err.message).includes('certificate')) {
    return 'SSL 证书失效或过期';
  }
  return code || String((err && err.message) || '网络不可达').slice(0, 48);
}

export async function probeUrlHealth(
  rawUrl,
  { timeoutMs = DEFAULT_PROBE_TIMEOUT_MS, allowPrivate = false, retryDelayMs = 600, parentSignal } = {}
) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const result = await singleProbeAttempt(rawUrl, { timeoutMs, allowPrivate, parentSignal });
      if (result.healthy || attempt === 1) {
        return result;
      }
    } catch (err) {
      if (parentSignal && parentSignal.aborted) throw err;
      if (attempt === 1) {
        return {
          healthy: false,
          statusText: summarizeProbeError(err),
          latencyMs: null,
        };
      }
    }
    // 首次探测失败时短暂等待后复核一次，消除偶发网络抖动误判
    if (retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }
  return { healthy: false, statusText: '探测失败', latencyMs: null };
}

// ============================================================================
// 应用主工厂函数
// ============================================================================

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

  const probeTimeoutMs = Number(options.probeTimeoutMs) || DEFAULT_PROBE_TIMEOUT_MS;
  const probeRetryDelayMs = options.probeRetryDelayMs !== undefined ? Number(options.probeRetryDelayMs) : 600;
  const allowPrivateHealthCheck = Boolean(options.allowPrivateHealthCheck);

  const rawPrimaryDomains = String(options.primaryDomains ?? process.env.PRIMARY_DOMAINS ?? '').trim();
  const primaryDomainsList = rawPrimaryDomains
    ? rawPrimaryDomains
        .split(',')
        .map((d) => normalizeAndValidateDomain(d, { allowWildcard: false }))
        .filter((r) => r.ok)
        .map((r) => r.domain)
    : [];
  const internalAskToken = String(options.internalAskToken ?? process.env.INTERNAL_ASK_TOKEN ?? '').trim();
  const serverPublicIp = String(options.serverPublicIp ?? process.env.SERVER_PUBLIC_IP ?? '').trim();
  const customDomainVerifier = typeof options.domainVerifier === 'function' ? options.domainVerifier : null;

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

    CREATE TABLE IF NOT EXISTS custom_domains (
      domain TEXT PRIMARY KEY,
      enabled INTEGER NOT NULL DEFAULT 1,
      is_primary INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      https_status TEXT NOT NULL DEFAULT 'pending',
      https_checked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS links (
      domain TEXT NOT NULL DEFAULT '*',
      slug TEXT NOT NULL,
      url TEXT NOT NULL,
      targets_json TEXT NOT NULL DEFAULT '[]',
      status_code INTEGER NOT NULL DEFAULT 302,
      clicks INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      locked INTEGER NOT NULL DEFAULT 0,
      smart_route INTEGER NOT NULL DEFAULT 1,
      wechat_tip INTEGER NOT NULL DEFAULT 0,
      twitter_bot_url TEXT NOT NULL DEFAULT '',
      non_twitter_url TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_accessed_at TEXT,
      PRIMARY KEY (domain, slug)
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

    CREATE TABLE IF NOT EXISTS link_click_ips (
      domain TEXT NOT NULL DEFAULT '*',
      slug TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      PRIMARY KEY (domain, slug, ip_hash)
    ) WITHOUT ROWID;

    CREATE TABLE IF NOT EXISTS link_twitter_sources (
      domain TEXT NOT NULL DEFAULT '*',
      slug TEXT NOT NULL,
      source_url TEXT NOT NULL,
      source_type TEXT NOT NULL DEFAULT 'x_page',
      clicks INTEGER NOT NULL DEFAULT 0,
      last_accessed_at TEXT,
      PRIMARY KEY (domain, slug, source_url)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_link_twitter_sources_clicks ON link_twitter_sources(clicks DESC);
  `);

  // 平滑迁移旧版数据库表结构（先补齐早期版本可能缺失的列，再原子迁移至多域名复合主键）
  const linkColumns = db.prepare('PRAGMA table_info(links)').all();
  if (!linkColumns.some((col) => col.name === 'locked')) {
    db.exec('ALTER TABLE links ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;');
  }
  if (!linkColumns.some((col) => col.name === 'targets_json')) {
    db.exec("ALTER TABLE links ADD COLUMN targets_json TEXT NOT NULL DEFAULT '[]';");
  }
  if (!linkColumns.some((col) => col.name === 'smart_route')) {
    db.exec('ALTER TABLE links ADD COLUMN smart_route INTEGER NOT NULL DEFAULT 1;');
  }
  if (!linkColumns.some((col) => col.name === 'wechat_tip')) {
    db.exec('ALTER TABLE links ADD COLUMN wechat_tip INTEGER NOT NULL DEFAULT 0;');
  }
  if (!linkColumns.some((col) => col.name === 'twitter_bot_url')) {
    db.exec("ALTER TABLE links ADD COLUMN twitter_bot_url TEXT NOT NULL DEFAULT '';");
  }
  if (!linkColumns.some((col) => col.name === 'non_twitter_url')) {
    db.exec("ALTER TABLE links ADD COLUMN non_twitter_url TEXT NOT NULL DEFAULT '';");
  }
  if (!linkColumns.some((col) => col.name === 'domain')) {
    db.exec('BEGIN');
    try {
      db.exec(`
        CREATE TABLE links_v2 (
          domain TEXT NOT NULL DEFAULT '*',
          slug TEXT NOT NULL,
          url TEXT NOT NULL,
          targets_json TEXT NOT NULL DEFAULT '[]',
          status_code INTEGER NOT NULL DEFAULT 302,
          clicks INTEGER NOT NULL DEFAULT 0,
          note TEXT NOT NULL DEFAULT '',
          enabled INTEGER NOT NULL DEFAULT 1,
          locked INTEGER NOT NULL DEFAULT 0,
          smart_route INTEGER NOT NULL DEFAULT 1,
          wechat_tip INTEGER NOT NULL DEFAULT 0,
          twitter_bot_url TEXT NOT NULL DEFAULT '',
          non_twitter_url TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          last_accessed_at TEXT,
          PRIMARY KEY (domain, slug)
        );
        INSERT INTO links_v2 (
          domain, slug, url, targets_json, status_code, clicks, note,
          enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at
        )
        SELECT
          '*', slug, url, targets_json, status_code, clicks, note,
          enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at
        FROM links;
        DROP TABLE links;
        ALTER TABLE links_v2 RENAME TO links;
        CREATE INDEX IF NOT EXISTS idx_links_created_at ON links(created_at DESC);
      `);
      db.exec('COMMIT');
    } catch (migErr) {
      db.exec('ROLLBACK');
      throw migErr;
    }
  }

  const clickIpColumns = db.prepare('PRAGMA table_info(link_click_ips)').all();
  if (!clickIpColumns.some((col) => col.name === 'domain')) {
    db.exec('BEGIN');
    try {
      db.exec(`
        CREATE TABLE link_click_ips_v2 (
          domain TEXT NOT NULL DEFAULT '*',
          slug TEXT NOT NULL,
          ip_hash TEXT NOT NULL,
          PRIMARY KEY (domain, slug, ip_hash)
        ) WITHOUT ROWID;
        INSERT OR IGNORE INTO link_click_ips_v2 (domain, slug, ip_hash)
        SELECT '*', slug, ip_hash FROM link_click_ips;
        DROP TABLE link_click_ips;
        ALTER TABLE link_click_ips_v2 RENAME TO link_click_ips;
      `);
      db.exec('COMMIT');
    } catch (migErr) {
      db.exec('ROLLBACK');
      throw migErr;
    }
  }

  const sessionColumns = db.prepare('PRAGMA table_info(sessions)').all();
  if (!sessionColumns.some((col) => col.name === 'ip')) {
    db.exec("ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT '';");
  }
  if (!sessionColumns.some((col) => col.name === 'ua')) {
    db.exec("ALTER TABLE sessions ADD COLUMN ua TEXT NOT NULL DEFAULT '';");
  }

  const stmts = {
    getByKey: db.prepare(
      'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
    ),
    recordClick: db.prepare(
      'UPDATE links SET clicks = clicks + 1, last_accessed_at = ? WHERE domain = ? AND slug = ?'
    ),
    touchLastAccessed: db.prepare(
      'UPDATE links SET last_accessed_at = ? WHERE domain = ? AND slug = ?'
    ),
    insertClickIp: db.prepare(
      'INSERT OR IGNORE INTO link_click_ips (domain, slug, ip_hash) VALUES (?, ?, ?)'
    ),
    clearClickIpsByKey: db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?'),
    renameClickIpsKey: db.prepare(
      'UPDATE OR IGNORE link_click_ips SET domain = ?, slug = ? WHERE domain = ? AND slug = ?'
    ),
    upsertTwitterSource: db.prepare(`
      INSERT INTO link_twitter_sources (domain, slug, source_url, source_type, clicks, last_accessed_at)
      VALUES (?, ?, ?, ?, 1, ?)
      ON CONFLICT(domain, slug, source_url) DO UPDATE SET
        source_type = excluded.source_type,
        clicks = link_twitter_sources.clicks + 1,
        last_accessed_at = excluded.last_accessed_at
    `),
    groupTwitterSourceStats: db.prepare(
      'SELECT domain, slug, SUM(clicks) AS total_clicks, COUNT(*) AS source_count FROM link_twitter_sources GROUP BY domain, slug'
    ),
    listAllTwitterSources: db.prepare(
      'SELECT domain, slug, source_url, source_type, clicks, last_accessed_at FROM link_twitter_sources'
    ),
    clearTwitterSourcesAll: db.prepare('DELETE FROM link_twitter_sources'),
    clearTwitterSourcesByKey: db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?'),
    renameTwitterSourcesKey: db.prepare(
      'UPDATE OR IGNORE link_twitter_sources SET domain = ?, slug = ? WHERE domain = ? AND slug = ?'
    ),
    listAll: db.prepare(
      'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links ORDER BY created_at DESC, rowid DESC'
    ),
    listEnabled: db.prepare(
      'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE enabled = 1'
    ),
    countLinksByDomain: db.prepare('SELECT COUNT(*) AS cnt FROM links WHERE domain = ?'),
    groupLinkCountsByDomain: db.prepare("SELECT domain, COUNT(*) AS cnt FROM links WHERE domain != '*' GROUP BY domain"),
    insert: db.prepare(`
      INSERT INTO links (domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    updateSameKey: db.prepare(`
      UPDATE links
      SET url = ?, targets_json = ?, status_code = ?, clicks = ?, note = ?, enabled = ?, locked = ?, smart_route = ?, wechat_tip = ?, twitter_bot_url = ?, non_twitter_url = ?, updated_at = ?, last_accessed_at = ?
      WHERE domain = ? AND slug = ?
    `),
    // 乐观锁回写探测状态：仅当 updated_at 未变时才更新，绝不覆盖管理员在探测期间做出的手工修改
    updateHealthOptimistic: db.prepare(`
      UPDATE links
      SET url = ?, targets_json = ?
      WHERE domain = ? AND slug = ? AND updated_at = ?
    `),
    toggleEnabled: db.prepare('UPDATE links SET enabled = ?, updated_at = ? WHERE domain = ? AND slug = ?'),
    toggleLocked: db.prepare('UPDATE links SET locked = ?, updated_at = ? WHERE domain = ? AND slug = ?'),
    remove: db.prepare('DELETE FROM links WHERE domain = ? AND slug = ?'),
    upsertImport: db.prepare(`
      INSERT INTO links (domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(domain, slug) DO UPDATE SET
        url = excluded.url,
        targets_json = excluded.targets_json,
        status_code = excluded.status_code,
        clicks = MAX(links.clicks, excluded.clicks),
        note = excluded.note,
        enabled = excluded.enabled,
        smart_route = excluded.smart_route,
        wechat_tip = excluded.wechat_tip,
        twitter_bot_url = excluded.twitter_bot_url,
        non_twitter_url = excluded.non_twitter_url,
        updated_at = excluded.updated_at
      WHERE links.locked = 0
    `),
    // 自定义域名与按需 HTTPS 授权管理
    getDomain: db.prepare(
      'SELECT domain, enabled, is_primary, note, https_status, https_checked_at, created_at FROM custom_domains WHERE domain = ?'
    ),
    listDomains: db.prepare(
      'SELECT domain, enabled, is_primary, note, https_status, https_checked_at, created_at FROM custom_domains ORDER BY is_primary DESC, created_at ASC'
    ),
    countDomains: db.prepare('SELECT COUNT(*) AS cnt FROM custom_domains'),
    upsertPrimaryDomain: db.prepare(`
      INSERT INTO custom_domains (domain, enabled, is_primary, note, https_status, https_checked_at, created_at)
      VALUES (?, 1, 1, '主域名', 'active', ?, ?)
      ON CONFLICT(domain) DO UPDATE SET is_primary = 1, enabled = 1
    `),
    insertDomain: db.prepare(`
      INSERT INTO custom_domains (domain, enabled, is_primary, note, https_status, https_checked_at, created_at)
      VALUES (?, 1, 0, ?, 'pending', NULL, ?)
    `),
    toggleDomainEnabled: db.prepare('UPDATE custom_domains SET enabled = ? WHERE domain = ?'),
    updateDomainHttpsStatus: db.prepare(
      'UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?'
    ),
    deleteDomain: db.prepare('DELETE FROM custom_domains WHERE domain = ?'),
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

  // 自动将 PRIMARY_DOMAINS 写入受保护主域名列表，供 Caddy 按需签发 HTTPS 与后台域名管理使用
  if (primaryDomainsList.length > 0) {
    const seedNow = new Date().toISOString();
    for (const primaryDomain of primaryDomainsList) {
      stmts.upsertPrimaryDomain.run(primaryDomain, seedNow, seedNow);
    }
  }

  // 初始化数据库持久化独立 IP 去重盐值（容器重启或升级后同一 IP 依然不会重复计数，且防彩虹表反推原始访客 IP）
  let clickIpSaltRow = stmts.getSetting.get('click_ip_salt');
  if (!clickIpSaltRow || !clickIpSaltRow.value) {
    const generatedSalt = crypto.randomBytes(16).toString('hex');
    stmts.setSetting.run('click_ip_salt', generatedSalt);
    clickIpSaltRow = { value: generatedSalt };
  }
  const clickIpSalt = String(clickIpSaltRow.value);

  function hashClickIp(clientIp) {
    return crypto
      .createHash('sha256')
      .update(`${clickIpSalt}::${normalizeIp(clientIp) || '0.0.0.0'}`)
      .digest('hex')
      .slice(0, 24);
  }

  if (reset2faFlag) {
    stmts.deleteSetting.run('totp_secret');
    stmts.deleteSetting.run('totp_pending_secret');
    stmts.deleteSetting.run('totp_last_step');
    console.warn('[安全提示] 检测到 RESET_2FA=true，已清除数据库中绑定的动态口令 (2FA)。重置后请及时移除该环境变量。');
  }

  function writeAudit(action, target, detail, ctx) {
    try {
      const ip = ctx ? String(ctx.clientIp || '').slice(0, 64) : 'system';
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

  function parseTargetsFromRow(rowUrl, rawTargetsJson) {
    let parsed = [];
    if (rawTargetsJson && rawTargetsJson !== '[]') {
      try {
        const arr = JSON.parse(rawTargetsJson);
        if (Array.isArray(arr)) {
          parsed = arr
            .filter((t) => t && typeof t.url === 'string' && t.url.trim())
            .map((t) => ({
              url: String(t.url),
              healthy: t.healthy === false ? false : t.healthy === true ? true : null,
              last_status: t.last_status ? String(t.last_status) : '待检测',
              last_checked_at: t.last_checked_at ? String(t.last_checked_at) : null,
              latency_ms: typeof t.latency_ms === 'number' ? t.latency_ms : null,
            }));
        }
      } catch {}
    }
    if (parsed.length === 0 && rowUrl) {
      parsed = [
        {
          url: String(rowUrl),
          healthy: null,
          last_status: '待检测',
          last_checked_at: null,
          latency_ms: null,
        },
      ];
    }
    return parsed;
  }

  function normalizeRow(row) {
    if (!row) return null;
    const url = String(row.url);
    const targets = parseTargetsFromRow(url, row.targets_json);
    const activeIndex = Math.max(
      0,
      targets.findIndex((t) => t.url === url)
    );
    return {
      domain: row.domain ? String(row.domain) : '*',
      slug: String(row.slug),
      url,
      targets,
      active_index: activeIndex,
      status_code: Number(row.status_code) === 301 ? 301 : 302,
      clicks: Number(row.clicks) || 0,
      note: row.note ? String(row.note) : '',
      enabled: Number(row.enabled) === 0 ? 0 : 1,
      locked: Number(row.locked) === 1 ? 1 : 0,
      smart_route: row.smart_route === undefined || row.smart_route === null ? 1 : (Number(row.smart_route) === 0 ? 0 : 1),
      wechat_tip: Number(row.wechat_tip) === 1 ? 1 : 0,
      twitter_bot_url: row.twitter_bot_url ? String(row.twitter_bot_url) : '',
      non_twitter_url: row.non_twitter_url ? String(row.non_twitter_url) : '',
      created_at: String(row.created_at || ''),
      updated_at: String(row.updated_at || ''),
      last_accessed_at: row.last_accessed_at ? String(row.last_accessed_at) : null,
    };
  }

  function listNormalizedDomains() {
    const counts = new Map();
    for (const r of stmts.groupLinkCountsByDomain.all()) {
      counts.set(String(r.domain), Number(r.cnt) || 0);
    }
    return stmts.listDomains.all().map((row) => ({
      domain: String(row.domain),
      enabled: Number(row.enabled) === 0 ? 0 : 1,
      is_primary: Number(row.is_primary) === 1 ? 1 : 0,
      note: row.note ? String(row.note) : '',
      https_status: row.https_status ? String(row.https_status) : 'pending',
      https_checked_at: row.https_checked_at ? String(row.https_checked_at) : null,
      created_at: String(row.created_at || ''),
      route_count: counts.get(String(row.domain)) || 0,
    }));
  }

  function formatAuditRouteTarget(domain, slug) {
    const cleanSlug = slug === '@' ? '/' : '/' + slug;
    return domain && domain !== '*' ? `${domain}${cleanSlug}` : slug;
  }

  // ==========================================================================
  // 后台自动巡检与主备故障无缝切换引擎
  // ==========================================================================

  let isClosed = false;
  const shutdownAbort = new AbortController();
  let activePatrolPromise = null;
  let lastPatrolAt = null;
  let patrolTimer = null;

  function getConfiguredPatrolIntervalSec() {
    const saved = stmts.getSetting.get('patrol_interval_sec');
    if (saved && saved.value !== undefined) {
      const n = Number(saved.value);
      if (Number.isFinite(n) && n >= 0) return n;
    }
    if (options.healthCheckIntervalSec !== undefined) {
      return Math.max(0, Number(options.healthCheckIntervalSec) || 0);
    }
    if (process.env.HEALTH_CHECK_INTERVAL_SEC !== undefined) {
      return Math.max(0, Number(process.env.HEALTH_CHECK_INTERVAL_SEC) || 0);
    }
    return DEFAULT_PATROL_INTERVAL_SEC;
  }

  function schedulePatrolTimer() {
    if (patrolTimer) {
      clearInterval(patrolTimer);
      patrolTimer = null;
    }
    if (isClosed) return;
    const intervalSec = getConfiguredPatrolIntervalSec();
    if (intervalSec >= 10) {
      patrolTimer = setInterval(() => {
        runHealthPatrol().catch((err) => {
          if (!isClosed) console.error('Scheduled patrol error:', err);
        });
      }, intervalSec * 1000);
      if (typeof patrolTimer.unref === 'function') {
        patrolTimer.unref();
      }
    }
  }

  async function runHealthPatrol({ targetDomain = null, targetSlug = null } = {}) {
    if (isClosed) return { checkedRoutes: 0, switchedRoutes: 0, unhealthyRoutes: 0 };
    if (!targetSlug && activePatrolPromise) {
      return activePatrolPromise;
    }

    const job = (async () => {
      const rows = targetSlug
        ? [stmts.getByKey.get(targetDomain || '*', targetSlug)].filter(Boolean)
        : stmts.listEnabled.all();
      const items = rows.map(normalizeRow).filter(Boolean);
      if (items.length === 0) {
        if (!targetSlug) lastPatrolAt = new Date().toISOString();
        return { checkedRoutes: 0, switchedRoutes: 0, unhealthyRoutes: 0 };
      }

      // 收集本轮所有唯一的目标 URL 去重并发探测（若多条路由共用同一个备用链接，只探测 1 次）
      const uniqueUrls = [];
      const probeResults = new Map();
      for (const item of items) {
        for (const t of item.targets) {
          if (!probeResults.has(t.url)) {
            probeResults.set(t.url, null);
            uniqueUrls.push(t.url);
          }
        }
      }

      let cursor = 0;
      const workerCount = Math.min(PROBE_CONCURRENCY, uniqueUrls.length);
      const workers = Array.from({ length: workerCount }, async () => {
        while (!isClosed) {
          const idx = cursor++;
          if (idx >= uniqueUrls.length) break;
          const u = uniqueUrls[idx];
          const res = await probeUrlHealth(u, {
            timeoutMs: probeTimeoutMs,
            allowPrivate: allowPrivateHealthCheck,
            retryDelayMs: probeRetryDelayMs,
            parentSignal: shutdownAbort.signal,
          });
          probeResults.set(u, {
            ...res,
            checkedAt: new Date().toISOString(),
          });
        }
      });

      await Promise.all(workers);
      if (isClosed) return { checkedRoutes: 0, switchedRoutes: 0, unhealthyRoutes: 0 };

      let switchedRoutes = 0;
      let unhealthyRoutes = 0;

      for (const item of items) {
        if (isClosed) break;
        const nextTargets = item.targets.map((t) => {
          const probed = probeResults.get(t.url);
          if (!probed) return t;
          return {
            url: t.url,
            healthy: probed.healthy,
            last_status: probed.statusText,
            last_checked_at: probed.checkedAt,
            latency_ms: probed.latencyMs,
          };
        });

        // 按从上到下优先级选取第 1 个正常存活的链接
        const firstHealthyIdx = nextTargets.findIndex((t) => t.healthy === true);
        let nextActiveUrl = item.url;

        if (firstHealthyIdx !== -1) {
          nextActiveUrl = nextTargets[firstHealthyIdx].url;
        } else {
          // 全部候选链接均异常：记为失效告警路由，保留当前 url 不清空
          unhealthyRoutes += 1;
        }

        const writeInfo = stmts.updateHealthOptimistic.run(
          nextActiveUrl,
          JSON.stringify(nextTargets),
          item.domain,
          item.slug,
          item.updated_at
        );

        if (Number(writeInfo.changes) > 0 && nextActiveUrl !== item.url) {
          switchedRoutes += 1;
          const prevTargetObj = nextTargets.find((t) => t.url === item.url);
          const failReason = prevTargetObj ? prevTargetObj.last_status : '链接失效';
          writeAudit(
            'AUTO_FAILOVER',
            formatAuditRouteTarget(item.domain, item.slug),
            `原链接失效 (${failReason})，已自动切换至备用 #${firstHealthyIdx + 1}: ${nextActiveUrl}`,
            null
          );
        }
      }

      if (!targetSlug) {
        lastPatrolAt = new Date().toISOString();
      }
      return {
        checkedRoutes: items.length,
        switchedRoutes,
        unhealthyRoutes,
      };
    })();

    if (!targetSlug) {
      activePatrolPromise = job.finally(() => {
        activePatrolPromise = null;
      });
      return activePatrolPromise;
    }
    return job;
  }

  schedulePatrolTimer();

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
  // 登录防爆破限流器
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

  // ==========================================================================
  // 密码与会话校验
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
      lower === '__internal' ||
      lower.startsWith('__internal/') ||
      lower === 'healthz' ||
      lower === 'favicon.ico' ||
      lower === 'robots.txt'
    ) {
      return { ok: false, error: `"/${clean}" 为系统保留路径，请更换其他路径名称` };
    }

    return { ok: true, slug: clean };
  }

  function validateTargetUrl(rawUrl, ctx, slug, linkDomain = '*') {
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
      return { ok: false, error: `网址格式不合法（需以 https:// 或 http:// 开头）: ${trimmed.slice(0, 60)}` };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: '仅支持 http:// 或 https:// 协议的目标网址' };
    }

    const targetHostname = parsed.hostname.toLowerCase();
    const selfHostnames = new Set();
    if (linkDomain && linkDomain !== '*') {
      selfHostnames.add(linkDomain.toLowerCase());
    } else {
      if (ctx && ctx.parsedUrl && ctx.parsedUrl.hostname) {
        selfHostnames.add(ctx.parsedUrl.hostname.toLowerCase());
      }
      for (const dRow of stmts.listDomains.all()) {
        if (dRow && dRow.domain) selfHostnames.add(String(dRow.domain).toLowerCase());
      }
    }

    const reqPort = ctx && ctx.parsedUrl ? ctx.parsedUrl.port : '';
    const sameHost =
      (ctx && ctx.host && parsed.host.toLowerCase() === ctx.host.toLowerCase()) ||
      (selfHostnames.has(targetHostname) && (parsed.port === '' || parsed.port === reqPort));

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

    return { ok: true, url: parsed.toString() };
  }

  /**
   * 解析并校验单条或多条候选目标链接（支持 body.urls 数组、body.targets 数组，或 body.url 多行文本）
   */
  function parseAndValidateCandidateTargets(body, ctx, slug, previousTargets = [], linkDomain = '*') {
    let rawLines = [];
    if (Array.isArray(body.urls) && body.urls.length > 0) {
      rawLines = body.urls.map((u) => String(u || ''));
    } else if (Array.isArray(body.targets) && body.targets.length > 0) {
      rawLines = body.targets.map((t) => (typeof t === 'string' ? t : String((t && t.url) || '')));
    } else if (typeof body.url === 'string') {
      rawLines = body.url.split(/\r?\n/);
    }

    const cleanedLines = rawLines.map((line) => stripInvisibleChars(line)).filter(Boolean);
    if (cleanedLines.length === 0) {
      return { ok: false, error: '请至少填写 1 个目标跳转网址' };
    }
    if (cleanedLines.length > MAX_CANDIDATE_URLS) {
      return { ok: false, error: `单条路径最多支持配置 ${MAX_CANDIDATE_URLS} 个候选备用网址` };
    }

    const prevMap = new Map();
    for (const pt of previousTargets) {
      if (pt && pt.url) prevMap.set(pt.url, pt);
    }

    const seen = new Set();
    const targets = [];
    for (let i = 0; i < cleanedLines.length; i++) {
      let candidate = cleanedLines[i];
      const lower = candidate.toLowerCase();
      const hasScheme =
        lower.includes('://') ||
        lower.startsWith('javascript:') ||
        lower.startsWith('data:') ||
        lower.startsWith('mailto:') ||
        lower.startsWith('vbscript:');
      if (!hasScheme && candidate.includes('.')) {
        candidate = 'https://' + candidate;
      }

      const check = validateTargetUrl(candidate, ctx, slug, linkDomain);
      if (!check.ok) {
        const prefix = cleanedLines.length > 1 ? `第 ${i + 1} 行` : '';
        return { ok: false, error: prefix + check.error };
      }

      if (seen.has(check.url)) continue;
      seen.add(check.url);

      const prev = prevMap.get(check.url);
      targets.push(
        prev
          ? { ...prev, url: check.url }
          : {
              url: check.url,
              healthy: null,
              last_status: '待检测',
              last_checked_at: null,
              latency_ms: null,
            }
      );
    }

    // 选择排在最前面的未确认失效链接作为初始生效链接
    const preferred = targets.find((t) => t.healthy !== false) || targets[0];
    return {
      ok: true,
      activeUrl: preferred.url,
      targets,
    };
  }

  function parseAndValidateOptionalRedirectUrl(
    rawUrl,
    ctx,
    slug,
    linkDomain = '*',
    fieldLabel = 'X / Twitter 爬虫专用地址'
  ) {
    if (rawUrl === undefined || rawUrl === null) {
      return { ok: true, url: '' };
    }
    const cleaned = stripInvisibleChars(String(rawUrl));
    if (!cleaned) {
      return { ok: true, url: '' };
    }
    let candidate = cleaned;
    const lower = candidate.toLowerCase();
    const hasScheme =
      lower.includes('://') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('data:') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('vbscript:');
    if (!hasScheme && candidate.includes('.')) {
      candidate = 'https://' + candidate;
    }
    const check = validateTargetUrl(candidate, ctx, slug, linkDomain);
    if (!check.ok) {
      return { ok: false, error: `${fieldLabel}：${check.error}` };
    }
    return { ok: true, url: check.url };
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
  // Caddy On-Demand TLS (按需自动签发 HTTPS) 内部鉴权接口 & 域名检测器
  // ==========================================================================

  function handleInternalAllowDomain(req, res, ctx) {
    const method = (req.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }
    if (!isTrustedProxyIp(ctx.socketIp)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }
    if (internalAskToken) {
      const provided = String(
        ctx.parsedUrl.searchParams.get('token') || req.headers['x-internal-ask-token'] || ''
      );
      const expectedBuf = Buffer.from(internalAskToken, 'utf8');
      const providedBuf = Buffer.from(provided, 'utf8');
      if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not Found');
      }
    }

    const rawDomain = ctx.parsedUrl.searchParams.get('domain') || '';
    const domainCheck = normalizeAndValidateDomain(rawDomain, { allowWildcard: false });
    if (!domainCheck.ok) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end('denied');
    }

    const row = stmts.getDomain.get(domainCheck.domain);
    if (row && Number(row.enabled) === 1) {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end('ok');
    }

    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end('denied');
  }

  async function verifyCustomDomainHttps(domain) {
    const checkedAt = new Date().toISOString();
    if (customDomainVerifier) {
      const mocked = await customDomainVerifier(domain);
      const status = String((mocked && mocked.status) || 'error');
      stmts.updateDomainHttpsStatus.run(status, checkedAt, domain);
      return {
        ok: status === 'active',
        https_status: status,
        https_checked_at: checkedAt,
        resolvedIps: (mocked && mocked.resolvedIps) || [],
        message: (mocked && mocked.message) || (status === 'active' ? 'HTTPS 证书验证通过' : 'HTTPS 检测未通过'),
      };
    }

    let resolvedIps = [];
    try {
      const records = await dns.lookup(domain, { all: true });
      resolvedIps = Array.from(new Set((records || []).map((r) => normalizeIp(r.address)).filter(Boolean)));
    } catch {
      stmts.updateDomainHttpsStatus.run('dns_missing', checkedAt, domain);
      return {
        ok: false,
        https_status: 'dns_missing',
        https_checked_at: checkedAt,
        resolvedIps: [],
        message: serverPublicIp
          ? `未检测到 DNS 解析记录，请先将 ${domain} 的 A 记录指向 ${serverPublicIp} 后稍等 1 分钟再试`
          : `未检测到 ${domain} 的 DNS 解析记录，请先在域名服务商处添加正确的 A 记录`,
      };
    }

    if (resolvedIps.length === 0) {
      stmts.updateDomainHttpsStatus.run('dns_missing', checkedAt, domain);
      return {
        ok: false,
        https_status: 'dns_missing',
        https_checked_at: checkedAt,
        resolvedIps: [],
        message: `未检测到 ${domain} 的 DNS 解析记录`,
      };
    }

    try {
      const res = await fetch(`https://${domain}/healthz`, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(15000),
        headers: {
          'User-Agent': 'URL-Redirect-HTTPS-Verifier/1.0',
        },
      });
      const text = await res.text().catch(() => '');
      if (res.status === 200 && text.includes('"ok"')) {
        stmts.updateDomainHttpsStatus.run('active', checkedAt, domain);
        return {
          ok: true,
          https_status: 'active',
          https_checked_at: checkedAt,
          resolvedIps,
          message: `HTTPS 证书有效且连通正常 (解析 IP: ${resolvedIps.join(', ')})`,
        };
      }
      stmts.updateDomainHttpsStatus.run('error', checkedAt, domain);
      return {
        ok: false,
        https_status: 'error',
        https_checked_at: checkedAt,
        resolvedIps,
        message: `HTTPS 访问返回 HTTP ${res.status}（解析 IP: ${resolvedIps.join(', ')}），请确认域名已解析到本服务器${serverPublicIp ? ` (${serverPublicIp})` : ''}`,
      };
    } catch (err) {
      stmts.updateDomainHttpsStatus.run('error', checkedAt, domain);
      const reason = summarizeProbeError(err);
      return {
        ok: false,
        https_status: 'error',
        https_checked_at: checkedAt,
        resolvedIps,
        message: `HTTPS 签发或连接暂未就绪 (${reason})。请确认 DNS 已指向 ${serverPublicIp || '本服务器 IP'}（若套了 Cloudflare 代理请设 SSL 模式为「完全(严格)」）后重试`,
      };
    }
  }

  // ==========================================================================
  // 后台管理 API 控制器 (${adminPath}/api/*)
  // ==========================================================================

  async function handleAdminApi(req, res, ctx) {
    const subPath = '/' + ctx.parsedUrl.pathname.slice(apiPrefix.length);
    const method = (req.method || 'GET').toUpperCase();
    const activeTotp = getActiveTotpSecret();

    if (subPath === '/session' && method === 'GET') {
      return sendJson(res, 200, {
        configured: passwordConfigured,
        authenticated: verifySessionCookie(req.headers.cookie),
        totpRequired: Boolean(activeTotp),
      });
    }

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
      // 登录接口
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

      if (subPath === '/logout' && method === 'POST') {
        destroySessionCookie(req.headers.cookie);
        writeAudit('LOGOUT', 'admin', '主动退出登录', ctx);
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildClearSessionCookies(ctx.isHttps) });
      }

      if (!verifySessionCookie(req.headers.cookie)) {
        return sendJson(res, 401, { error: '登录已过期或未授权，请重新登录' });
      }

      if (subPath === '/logout-all' && method === 'POST') {
        stmts.deleteAllSessions.run();
        writeAudit('LOGOUT_ALL', 'admin', '强制注销所有已登录设备会话', ctx);
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildClearSessionCookies(ctx.isHttps) });
      }

      // 查询全部短链接 + 健康巡检与安全态势汇总 + 自定义域名列表
      if (subPath === '/links' && method === 'GET') {
        const twStatsMap = new Map();
        for (const r of stmts.groupTwitterSourceStats.all()) {
          twStatsMap.set(`${r.domain}::${r.slug}`, {
            sourceCount: Number(r.source_count) || 0,
            twitterClicks: Number(r.total_clicks) || 0,
          });
        }
        const links = stmts.listAll.all().map((row) => {
          const item = normalizeRow(row);
          const tw = twStatsMap.get(`${item.domain}::${item.slug}`);
          item.twitter_source_count = tw ? tw.sourceCount : 0;
          item.twitter_clicks = tw ? tw.twitterClicks : 0;
          return item;
        });
        const domains = listNormalizedDomains();
        let totalClicks = 0;
        let activeCount = 0;
        let lockedCount = 0;
        let failoverActiveCount = 0;
        let deadRouteCount = 0;

        for (const item of links) {
          totalClicks += item.clicks;
          if (item.enabled) {
            activeCount += 1;
            const anyChecked = item.targets.some((t) => t.healthy !== null);
            const allDead = anyChecked && item.targets.every((t) => t.healthy === false);
            if (allDead) {
              deadRouteCount += 1;
            } else if (item.active_index > 0) {
              failoverActiveCount += 1;
            }
          }
          if (item.locked) lockedCount += 1;
        }

        const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const failedRow = stmts.countRecentFailedLogins.get(since24h);
        const sessRow = stmts.countActiveSessions.get(Date.now(), pwFingerprint);

        return sendJson(res, 200, {
          links,
          domains,
          serverPublicIp,
          stats: {
            totalLinks: links.length,
            activeLinks: activeCount,
            lockedLinks: lockedCount,
            totalClicks,
            failoverActiveCount,
            deadRouteCount,
            totalDomains: domains.length,
            activeDomains: domains.filter((d) => d.enabled === 1).length,
          },
          patrol: {
            intervalSec: getConfiguredPatrolIntervalSec(),
            lastPatrolAt,
            running: Boolean(activePatrolPromise),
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

      // 自定义域名管理 API（配合 Caddy On-Demand TLS 自动签发与续期 HTTPS）
      if (subPath === '/domains' && method === 'GET') {
        return sendJson(res, 200, {
          domains: listNormalizedDomains(),
          serverPublicIp,
          currentHost: ctx.parsedUrl.hostname.toLowerCase(),
          onDemandTlsConfigured: Boolean(internalAskToken),
        });
      }

      if (subPath === '/domains' && method === 'POST') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return sendJson(res, 400, { error: check.error });

        const existing = stmts.getDomain.get(check.domain);
        if (existing) {
          return sendJson(res, 409, { error: `域名 "${check.domain}" 已存在于绑定列表中` });
        }
        const totalRow = stmts.countDomains.get();
        if (Number(totalRow && totalRow.cnt) >= MAX_CUSTOM_DOMAINS) {
          return sendJson(res, 400, { error: `最多支持同时绑定 ${MAX_CUSTOM_DOMAINS} 个自定义域名` });
        }

        const note = stripInvisibleChars(body.note || '').slice(0, 120);
        const now = new Date().toISOString();
        stmts.insertDomain.run(check.domain, note, now);
        writeAudit('DOMAIN_ADD', check.domain, note ? `添加自定义域名 (${note})` : '添加自定义域名并授权自动 HTTPS', ctx);

        const created = listNormalizedDomains().find((d) => d.domain === check.domain);
        return sendJson(res, 201, { domain: created });
      }

      if (subPath === '/domains/toggle' && method === 'PATCH') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return sendJson(res, 400, { error: check.error });

        const existing = stmts.getDomain.get(check.domain);
        if (!existing) {
          return sendJson(res, 404, { error: '未找到该自定义域名记录' });
        }
        const nextEnabled = body.enabled ? 1 : 0;
        if (Number(existing.is_primary) === 1 && nextEnabled === 0) {
          return sendJson(res, 400, { error: '主域名受保护，禁止停用（避免管理后台失联）' });
        }

        stmts.toggleDomainEnabled.run(nextEnabled, check.domain);
        writeAudit('DOMAIN_TOGGLE', check.domain, nextEnabled ? '启用自定义域名及 HTTPS 授权' : '停用自定义域名', ctx);
        const updated = listNormalizedDomains().find((d) => d.domain === check.domain);
        return sendJson(res, 200, { domain: updated });
      }

      if (subPath === '/domains' && method === 'DELETE') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return sendJson(res, 400, { error: check.error });

        const existing = stmts.getDomain.get(check.domain);
        if (!existing) {
          return sendJson(res, 404, { error: '未找到该自定义域名记录' });
        }
        if (Number(existing.is_primary) === 1) {
          return sendJson(res, 400, { error: '主域名受保护，禁止删除' });
        }
        const routeRow = stmts.countLinksByDomain.get(check.domain);
        const boundCount = Number(routeRow && routeRow.cnt) || 0;
        if (boundCount > 0) {
          return sendJson(res, 409, {
            error: `该域名下仍有 ${boundCount} 条专属跳转规则，请先修改或删除这些规则后再删除域名`,
          });
        }

        stmts.deleteDomain.run(check.domain);
        writeAudit('DOMAIN_DELETE', check.domain, '删除自定义域名并撤回自动 HTTPS 签发授权', ctx);
        return sendJson(res, 200, { ok: true });
      }

      if (subPath === '/domains/verify' && method === 'POST') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return sendJson(res, 400, { error: check.error });

        const existing = stmts.getDomain.get(check.domain);
        if (!existing) {
          return sendJson(res, 404, { error: '未找到该自定义域名记录，请先添加域名' });
        }
        if (Number(existing.enabled) === 0) {
          return sendJson(res, 400, { error: '该域名当前处于停用状态，请先启用后再检测 HTTPS' });
        }

        const result = await verifyCustomDomainHttps(check.domain);
        return sendJson(res, 200, result);
      }

      // 手动立即触发全量或单条健康巡检
      if (subPath === '/health-check' && method === 'POST') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        let targetSlug = null;
        let targetDomain = null;
        if (body && body.slug) {
          const sc = normalizeAndValidateSlug(String(body.slug));
          if (!sc.ok) return sendJson(res, 400, { error: sc.error });
          const dc = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
          if (!dc.ok) return sendJson(res, 400, { error: dc.error });
          targetSlug = sc.slug;
          targetDomain = dc.domain;
        }
        const summary = await runHealthPatrol({ targetDomain, targetSlug });
        return sendJson(res, 200, { ok: true, ...summary });
      }

      // 修改自动巡检周期设置（0 为关闭，或 60 / 180 / 300 / 600 秒）
      if (subPath === '/health-check/config' && method === 'PUT') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        const sec = Number(body.interval_sec);
        if (!Number.isFinite(sec) || (sec !== 0 && (sec < 30 || sec > 86400))) {
          return sendJson(res, 400, { error: '巡检间隔需为 0（关闭）或 30～86400 秒之间' });
        }
        const normalizedSec = Math.floor(sec);
        stmts.setSetting.run('patrol_interval_sec', String(normalizedSec));
        schedulePatrolTimer();
        writeAudit(
          'PATROL_CONFIG',
          'health',
          normalizedSec === 0 ? '已关闭后台自动巡检' : `已设置自动巡检间隔为 ${normalizedSec} 秒`,
          ctx
        );
        return sendJson(res, 200, { ok: true, intervalSec: normalizedSec });
      }

      // 推特来源帖子链接统计排行
      if (subPath === '/stats/twitter-sources' && method === 'GET') {
        const sp = ctx.parsedUrl.searchParams;
        const rawDomain = stripInvisibleChars(sp.get('domain') || 'all');
        const rawSlug = stripInvisibleChars(sp.get('slug') || '');
        const groupMode = sp.get('group') === 'source' ? 'source' : 'route';
        const sortMode =
          sp.get('sort') === 'recent_desc'
            ? 'recent_desc'
            : sp.get('sort') === 'clicks_asc'
              ? 'clicks_asc'
              : 'clicks_desc';
        const rawKeyword = stripInvisibleChars(sp.get('q') || '').trim().toLowerCase();
        const limit = Math.min(500, Math.max(1, Number(sp.get('limit')) || 200));

        let filterDomain = null;
        if (rawDomain && rawDomain !== 'all') {
          const dc = normalizeAndValidateDomain(rawDomain, { allowWildcard: true });
          if (!dc.ok) return sendJson(res, 400, { error: dc.error });
          filterDomain = dc.domain;
        }
        let filterSlug = null;
        if (rawSlug && rawSlug !== 'all') {
          filterSlug = rawSlug === '/' ? '@' : rawSlug.replace(/^\/+|\/+$/g, '');
        }

        const rawRows = stmts.listAllTwitterSources.all().filter((r) => {
          if (filterDomain !== null && String(r.domain || '*') !== filterDomain) return false;
          if (filterSlug !== null && String(r.slug) !== filterSlug) return false;
          if (!rawKeyword) return true;
          const pathText = `${r.domain === '*' ? '' : r.domain}/${r.slug === '@' ? '' : r.slug}`.toLowerCase();
          return (
            String(r.source_url || '').toLowerCase().includes(rawKeyword) ||
            String(r.slug || '').toLowerCase().includes(rawKeyword) ||
            String(r.domain || '').toLowerCase().includes(rawKeyword) ||
            pathText.includes(rawKeyword)
          );
        });

        let totalClicks = 0;
        const distinctSources = new Set();
        const distinctRoutes = new Set();
        for (const r of rawRows) {
          totalClicks += Number(r.clicks) || 0;
          distinctSources.add(String(r.source_url));
          distinctRoutes.add(`${r.domain}::${r.slug}`);
        }

        let items = [];
        if (groupMode === 'source') {
          const grouped = new Map();
          for (const r of rawRows) {
            const key = String(r.source_url);
            const clicks = Number(r.clicks) || 0;
            const ts = r.last_accessed_at ? String(r.last_accessed_at) : null;
            const routeKey = `${r.domain}::${r.slug}`;
            let entry = grouped.get(key);
            if (!entry) {
              entry = {
                source_url: key,
                source_type: String(r.source_type || 'x_page'),
                clicks: 0,
                route_count: 0,
                last_accessed_at: ts,
                _routes: new Set(),
              };
              grouped.set(key, entry);
            }
            entry.clicks += clicks;
            entry._routes.add(routeKey);
            entry.route_count = entry._routes.size;
            if (ts && (!entry.last_accessed_at || ts > entry.last_accessed_at)) {
              entry.last_accessed_at = ts;
            }
          }
          items = Array.from(grouped.values()).map(({ _routes, ...rest }) => ({
            ...rest,
            share: totalClicks > 0 ? Number(((rest.clicks / totalClicks) * 100).toFixed(2)) : 0,
          }));
        } else {
          items = rawRows.map((r) => {
            const clicks = Number(r.clicks) || 0;
            return {
              domain: String(r.domain || '*'),
              slug: String(r.slug),
              source_url: String(r.source_url),
              source_type: String(r.source_type || 'x_page'),
              clicks,
              share: totalClicks > 0 ? Number(((clicks / totalClicks) * 100).toFixed(2)) : 0,
              last_accessed_at: r.last_accessed_at ? String(r.last_accessed_at) : null,
            };
          });
        }

        items.sort((a, b) => {
          if (sortMode === 'recent_desc') {
            const ta = a.last_accessed_at ? Date.parse(a.last_accessed_at) || 0 : 0;
            const tb = b.last_accessed_at ? Date.parse(b.last_accessed_at) || 0 : 0;
            if (tb !== ta) return tb - ta;
            return b.clicks - a.clicks;
          }
          if (sortMode === 'clicks_asc') {
            if (a.clicks !== b.clicks) return a.clicks - b.clicks;
            return String(b.last_accessed_at || '').localeCompare(String(a.last_accessed_at || ''));
          }
          if (b.clicks !== a.clicks) return b.clicks - a.clicks;
          return String(b.last_accessed_at || '').localeCompare(String(a.last_accessed_at || ''));
        });

        const totalMatchedItems = items.length;
        items = items.slice(0, limit);

        const availableRoutes = stmts.listAll.all().map((r) => ({
          domain: String(r.domain || '*'),
          slug: String(r.slug),
          note: r.note ? String(r.note) : '',
        }));

        return sendJson(res, 200, {
          group: groupMode,
          sort: sortMode,
          summary: {
            totalClicks,
            totalSources: distinctSources.size,
            totalRoutes: distinctRoutes.size,
            totalMatchedItems,
          },
          items,
          availableRoutes,
        });
      }

      if (subPath === '/stats/twitter-sources' && method === 'DELETE') {
        const body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
        if (body && body.clear_all) {
          stmts.clearTwitterSourcesAll.run();
          writeAudit('TWITTER_STATS_CLEAR', 'all', '清空全部推特来源统计记录', ctx);
          return sendJson(res, 200, { ok: true, cleared: 'all' });
        }
        const dc = normalizeAndValidateDomain(body && body.domain, { allowWildcard: true });
        if (!dc.ok) return sendJson(res, 400, { error: dc.error });
        const rawSlug = stripInvisibleChars((body && body.slug) || '');
        const targetSlug = rawSlug === '/' ? '@' : rawSlug.replace(/^\/+|\/+$/g, '');
        if (!targetSlug) return sendJson(res, 400, { error: '请指定要清空统计的路径' });
        stmts.clearTwitterSourcesByKey.run(dc.domain, targetSlug);
        writeAudit(
          'TWITTER_STATS_CLEAR',
          formatAuditRouteTarget(dc.domain, targetSlug),
          '清空该路径下的推特来源统计记录',
          ctx
        );
        return sendJson(res, 200, { ok: true, cleared: formatAuditRouteTarget(dc.domain, targetSlug) });
      }

      // 安全中心：获取操作审计日志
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

      // 安全中心：2FA 配置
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

      // 新建短链接（支持指定自定义域名或全部域名通用 *，支持多候选备用链接列表）
      if (subPath === '/links' && method === 'POST') {
        const body = await readJsonBody(req);
        const domainCheck = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!domainCheck.ok) return sendJson(res, 400, { error: domainCheck.error });
        if (domainCheck.domain !== '*' && !stmts.getDomain.get(domainCheck.domain)) {
          return sendJson(res, 400, { error: `域名 "${domainCheck.domain}" 尚未绑定，请先在「域名与 HTTPS」中添加` });
        }

        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const targetsCheck = parseAndValidateCandidateTargets(body, ctx, slugCheck.slug, [], domainCheck.domain);
        if (!targetsCheck.ok) return sendJson(res, 400, { error: targetsCheck.error });

        const botUrlCheck = parseAndValidateOptionalRedirectUrl(
          body.twitter_bot_url,
          ctx,
          slugCheck.slug,
          domainCheck.domain,
          'X / Twitter 爬虫专用地址'
        );
        if (!botUrlCheck.ok) return sendJson(res, 400, { error: botUrlCheck.error });

        const nonTwitterUrlCheck = parseAndValidateOptionalRedirectUrl(
          body.non_twitter_url,
          ctx,
          slugCheck.slug,
          domainCheck.domain,
          '非 X / Twitter 来源跳转地址'
        );
        if (!nonTwitterUrlCheck.ok) return sendJson(res, 400, { error: nonTwitterUrlCheck.error });

        const existing = normalizeRow(stmts.getByKey.get(domainCheck.domain, slugCheck.slug));
        if (existing) {
          const scopeText = domainCheck.domain === '*' ? '全部通用域名' : domainCheck.domain;
          return sendJson(res, 409, {
            error: `[${scopeText}] 下路径 "${slugCheck.slug === '@' ? '/' : '/' + slugCheck.slug}" 已存在，请直接编辑该记录或更换路径`,
          });
        }

        const now = new Date().toISOString();
        const targetsJson = JSON.stringify(targetsCheck.targets);
        const statusCode = Number(body.status_code) === 301 ? 301 : 302;
        const note = stripInvisibleChars(body.note || '').slice(0, 200);
        const enabled = body.enabled === false || body.enabled === 0 ? 0 : 1;
        const locked = body.locked ? 1 : 0;
        const smartRoute = body.smart_route === false || body.smart_route === 0 ? 0 : 1;
        const wechatTip = body.wechat_tip ? 1 : 0;

        stmts.insert.run(
          domainCheck.domain,
          slugCheck.slug,
          targetsCheck.activeUrl,
          targetsJson,
          statusCode,
          0,
          note,
          enabled,
          locked,
          smartRoute,
          wechatTip,
          botUrlCheck.url,
          nonTwitterUrlCheck.url,
          now,
          now,
          null
        );

        const created = normalizeRow(stmts.getByKey.get(domainCheck.domain, slugCheck.slug));
        writeAudit(
          'LINK_CREATE',
          formatAuditRouteTarget(created.domain, created.slug),
          `目标: ${created.url} (共 ${created.targets.length} 个候选链接, ${created.status_code})` +
            (created.twitter_bot_url ? ` | X爬虫302: ${created.twitter_bot_url}` : '') +
            (created.non_twitter_url ? ` | 非推特分流: ${created.non_twitter_url}` : ''),
          ctx
        );

        // 若配置了多个备用链接且开启了自动巡检，保存后立即在后台异步触发一次探测（秒级剔除已失效的首链接）
        if (created.enabled && created.targets.length > 1 && getConfiguredPatrolIntervalSec() > 0) {
          setImmediate(() => {
            runHealthPatrol({ targetDomain: created.domain, targetSlug: created.slug }).catch(() => {});
          });
        }

        return sendJson(res, 201, { link: created });
      }

      // 更新短链接
      if (subPath === '/links' && method === 'PUT') {
        const body = await readJsonBody(req);
        const oldDomainCheck = normalizeAndValidateDomain(
          body.old_domain !== undefined ? body.old_domain : body.domain,
          { allowWildcard: true }
        );
        if (!oldDomainCheck.ok) return sendJson(res, 400, { error: oldDomainCheck.error });

        const rawOldSlug = stripInvisibleChars(body.old_slug ?? body.slug);
        const oldCheck = normalizeAndValidateSlug(rawOldSlug);
        const lookupOldSlug = oldCheck.ok ? oldCheck.slug : rawOldSlug.replace(/^\/+|\/+$/g, '');

        const existing = normalizeRow(stmts.getByKey.get(oldDomainCheck.domain, lookupOldSlug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到要修改的短链接记录' });
        }
        if (existing.locked) {
          return sendJson(res, 423, { error: '该链接已开启「防篡改锁定」，请先在列表中点击解锁后再修改' });
        }

        const newDomainCheck = normalizeAndValidateDomain(
          body.domain !== undefined ? body.domain : existing.domain,
          { allowWildcard: true }
        );
        if (!newDomainCheck.ok) return sendJson(res, 400, { error: newDomainCheck.error });
        if (newDomainCheck.domain !== '*' && !stmts.getDomain.get(newDomainCheck.domain)) {
          return sendJson(res, 400, { error: `域名 "${newDomainCheck.domain}" 尚未绑定，请先在「域名与 HTTPS」中添加` });
        }

        const newCheck = normalizeAndValidateSlug(body.slug);
        if (!newCheck.ok) return sendJson(res, 400, { error: newCheck.error });

        const targetsCheck = parseAndValidateCandidateTargets(
          body,
          ctx,
          newCheck.slug,
          existing.targets,
          newDomainCheck.domain
        );
        if (!targetsCheck.ok) return sendJson(res, 400, { error: targetsCheck.error });

        const nextTwitterBotRaw =
          body.twitter_bot_url === undefined ? existing.twitter_bot_url : body.twitter_bot_url;
        const botUrlCheck = parseAndValidateOptionalRedirectUrl(
          nextTwitterBotRaw,
          ctx,
          newCheck.slug,
          newDomainCheck.domain,
          'X / Twitter 爬虫专用地址'
        );
        if (!botUrlCheck.ok) return sendJson(res, 400, { error: botUrlCheck.error });

        const nextNonTwitterRaw =
          body.non_twitter_url === undefined ? existing.non_twitter_url : body.non_twitter_url;
        const nonTwitterUrlCheck = parseAndValidateOptionalRedirectUrl(
          nextNonTwitterRaw,
          ctx,
          newCheck.slug,
          newDomainCheck.domain,
          '非 X / Twitter 来源跳转地址'
        );
        if (!nonTwitterUrlCheck.ok) return sendJson(res, 400, { error: nonTwitterUrlCheck.error });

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
        const nextSmartRoute =
          body.smart_route === undefined
            ? existing.smart_route
            : body.smart_route === false || body.smart_route === 0
              ? 0
              : 1;
        const nextWechatTip =
          body.wechat_tip === undefined ? existing.wechat_tip : body.wechat_tip ? 1 : 0;
        const nextNote = stripInvisibleChars(body.note || '').slice(0, 200);
        const targetsJson = JSON.stringify(targetsCheck.targets);

        const keyChanged = newDomainCheck.domain !== existing.domain || newCheck.slug !== existing.slug;
        if (keyChanged) {
          const conflict = normalizeRow(stmts.getByKey.get(newDomainCheck.domain, newCheck.slug));
          if (conflict) {
            return sendJson(res, 409, {
              error: `目标规则 "${formatAuditRouteTarget(newDomainCheck.domain, newCheck.slug)}" 已被其他规则占用`,
            });
          }
          db.exec('BEGIN');
          try {
            stmts.insert.run(
              newDomainCheck.domain,
              newCheck.slug,
              targetsCheck.activeUrl,
              targetsJson,
              nextCode,
              nextClicks,
              nextNote,
              nextEnabled,
              nextLocked,
              nextSmartRoute,
              nextWechatTip,
              botUrlCheck.url,
              nonTwitterUrlCheck.url,
              existing.created_at,
              now,
              nextLastAccessed
            );
            stmts.remove.run(existing.domain, existing.slug);
            if (resetClicks) {
              stmts.clearClickIpsByKey.run(existing.domain, existing.slug);
              stmts.clearClickIpsByKey.run(newDomainCheck.domain, newCheck.slug);
              stmts.clearTwitterSourcesByKey.run(existing.domain, existing.slug);
              stmts.clearTwitterSourcesByKey.run(newDomainCheck.domain, newCheck.slug);
            } else {
              stmts.renameClickIpsKey.run(newDomainCheck.domain, newCheck.slug, existing.domain, existing.slug);
              stmts.clearClickIpsByKey.run(existing.domain, existing.slug);
              stmts.renameTwitterSourcesKey.run(newDomainCheck.domain, newCheck.slug, existing.domain, existing.slug);
              stmts.clearTwitterSourcesByKey.run(existing.domain, existing.slug);
            }
            db.exec('COMMIT');
          } catch (txErr) {
            db.exec('ROLLBACK');
            throw txErr;
          }
        } else {
          stmts.updateSameKey.run(
            targetsCheck.activeUrl,
            targetsJson,
            nextCode,
            nextClicks,
            nextNote,
            nextEnabled,
            nextLocked,
            nextSmartRoute,
            nextWechatTip,
            botUrlCheck.url,
            nonTwitterUrlCheck.url,
            now,
            nextLastAccessed,
            newDomainCheck.domain,
            newCheck.slug
          );
          if (resetClicks) {
            stmts.clearClickIpsByKey.run(newDomainCheck.domain, newCheck.slug);
            stmts.clearTwitterSourcesByKey.run(newDomainCheck.domain, newCheck.slug);
          }
        }

        const updated = normalizeRow(stmts.getByKey.get(newDomainCheck.domain, newCheck.slug));
        const diffParts = [];
        if (existing.domain !== updated.domain) diffParts.push(`生效域名: ${existing.domain} -> ${updated.domain}`);
        if (existing.slug !== updated.slug) diffParts.push(`路径: ${existing.slug} -> ${updated.slug}`);
        if (existing.url !== updated.url) diffParts.push(`当前地址: ${existing.url} -> ${updated.url}`);
        if (existing.twitter_bot_url !== updated.twitter_bot_url) {
          diffParts.push(`X爬虫302: ${existing.twitter_bot_url || '无'} -> ${updated.twitter_bot_url || '无'}`);
        }
        if (existing.non_twitter_url !== updated.non_twitter_url) {
          diffParts.push(`非推特分流: ${existing.non_twitter_url || '无'} -> ${updated.non_twitter_url || '无'}`);
        }
        if (existing.targets.length !== updated.targets.length) {
          diffParts.push(`候选数: ${existing.targets.length} -> ${updated.targets.length}`);
        }
        if (existing.status_code !== nextCode) diffParts.push(`状态码: ${existing.status_code} -> ${nextCode}`);
        if (resetClicks) diffParts.push('清零点击统计');
        writeAudit(
          'LINK_UPDATE',
          formatAuditRouteTarget(updated.domain, updated.slug),
          diffParts.join(' | ') || '更新链接配置',
          ctx
        );

        if (updated.enabled && updated.targets.length > 1 && getConfiguredPatrolIntervalSec() > 0) {
          setImmediate(() => {
            runHealthPatrol({ targetDomain: updated.domain, targetSlug: updated.slug }).catch(() => {});
          });
        }

        return sendJson(res, 200, { link: updated });
      }

      // 快捷启停
      if (subPath === '/links/toggle' && method === 'PATCH') {
        const body = await readJsonBody(req);
        const domainCheck = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!domainCheck.ok) return sendJson(res, 400, { error: domainCheck.error });
        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const existing = normalizeRow(stmts.getByKey.get(domainCheck.domain, slugCheck.slug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到对应的短链接记录' });
        }
        if (existing.locked) {
          return sendJson(res, 423, { error: '该链接已锁定，请先解锁后再更改启停状态' });
        }

        const nextEnabled = body.enabled ? 1 : 0;
        const now = new Date().toISOString();
        stmts.toggleEnabled.run(nextEnabled, now, domainCheck.domain, slugCheck.slug);
        writeAudit(
          'LINK_TOGGLE',
          formatAuditRouteTarget(domainCheck.domain, slugCheck.slug),
          nextEnabled ? '启用跳转' : '暂停跳转',
          ctx
        );
        return sendJson(res, 200, { link: { ...existing, enabled: nextEnabled, updated_at: now } });
      }

      // 单条链接防篡改加锁 / 解锁
      if (subPath === '/links/lock' && method === 'PATCH') {
        const body = await readJsonBody(req);
        const domainCheck = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!domainCheck.ok) return sendJson(res, 400, { error: domainCheck.error });
        const slugCheck = normalizeAndValidateSlug(body.slug);
        if (!slugCheck.ok) return sendJson(res, 400, { error: slugCheck.error });

        const existing = normalizeRow(stmts.getByKey.get(domainCheck.domain, slugCheck.slug));
        if (!existing) {
          return sendJson(res, 404, { error: '未找到对应的短链接记录' });
        }

        const nextLocked = body.locked ? 1 : 0;
        const now = new Date().toISOString();
        stmts.toggleLocked.run(nextLocked, now, domainCheck.domain, slugCheck.slug);
        writeAudit(
          'LINK_LOCK',
          formatAuditRouteTarget(domainCheck.domain, slugCheck.slug),
          nextLocked ? '开启防篡改锁' : '解除防篡改锁',
          ctx
        );
        return sendJson(res, 200, { link: { ...existing, locked: nextLocked, updated_at: now } });
      }

      // 删除短链接
      if (subPath === '/links' && method === 'DELETE') {
        const body = await readJsonBody(req);
        const domainCheck = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!domainCheck.ok) return sendJson(res, 400, { error: domainCheck.error });
        const rawSlug = stripInvisibleChars(body.slug);
        const slugCheck = normalizeAndValidateSlug(rawSlug);
        const targetSlug = slugCheck.ok ? slugCheck.slug : rawSlug.replace(/^\/+|\/+$/g, '');
        if (!targetSlug) return sendJson(res, 400, { error: '请指定要删除的路径' });

        const existing = normalizeRow(stmts.getByKey.get(domainCheck.domain, targetSlug));
        if (existing && existing.locked) {
          return sendJson(res, 423, { error: '该链接已开启「防篡改锁定」，禁止删除（如需删除请先解锁）' });
        }

        stmts.remove.run(domainCheck.domain, targetSlug);
        stmts.clearClickIpsByKey.run(domainCheck.domain, targetSlug);
        stmts.clearTwitterSourcesByKey.run(domainCheck.domain, targetSlug);
        if (existing) {
          writeAudit(
            'LINK_DELETE',
            formatAuditRouteTarget(domainCheck.domain, targetSlug),
            `已删除 (原目标: ${existing.url})`,
            ctx
          );
        }
        return sendJson(res, 200, { ok: true });
      }

      // 批量导入 JSON（兼容带 targets 备用池及 domain 字段的新备份格式与单 url 旧格式）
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
            const dc = normalizeAndValidateDomain(raw.domain, { allowWildcard: true });
            if (!dc.ok || (dc.domain !== '*' && !stmts.getDomain.get(dc.domain))) {
              skipped += 1;
              continue;
            }
            const sc = normalizeAndValidateSlug(String(raw.slug || ''));
            if (!sc.ok) {
              skipped += 1;
              continue;
            }
            const tc = parseAndValidateCandidateTargets(raw, ctx, sc.slug, [], dc.domain);
            if (!tc.ok) {
              skipped += 1;
              continue;
            }
            const bc = parseAndValidateOptionalRedirectUrl(
              raw.twitter_bot_url,
              ctx,
              sc.slug,
              dc.domain,
              'X / Twitter 爬虫专用地址'
            );
            if (!bc.ok) {
              skipped += 1;
              continue;
            }
            const ntc = parseAndValidateOptionalRedirectUrl(
              raw.non_twitter_url,
              ctx,
              sc.slug,
              dc.domain,
              '非 X / Twitter 来源跳转地址'
            );
            if (!ntc.ok) {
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
              dc.domain,
              sc.slug,
              tc.activeUrl,
              JSON.stringify(tc.targets),
              Number(raw.status_code) === 301 ? 301 : 302,
              safeClicks,
              stripInvisibleChars(raw.note || '').slice(0, 200),
              raw.enabled === 0 || raw.enabled === false ? 0 : 1,
              raw.locked ? 1 : 0,
              raw.smart_route === 0 || raw.smart_route === false ? 0 : 1,
              raw.wechat_tip ? 1 : 0,
              bc.url,
              ntc.url,
              createdAt,
              now,
              lastAccessedAt
            );
            if (Number(info.changes) > 0) {
              imported += 1;
            } else {
              skipped += 1;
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
  // 页面渲染（前台 404 / 首页状态页 & 可视化管理后台）
  // ==========================================================================

  function sendLandingOr404(res, { host, isRoot, slug }) {
    const status = isRoot ? 200 : 404;
    const title = isRoot ? host : '404 - 页面不存在';
    const heading = isRoot ? host : '资源不存在或已停用';
    const desc = isRoot
      ? '当前域名路由服务运行正常。'
      : `未找到路径 "/${escapeHtml(slug)}" 对应的访问规则，请核实访问地址。`;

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
      background: #f5f7fa;
      color: #0f172a;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .card {
      max-width: 440px;
      width: 100%;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      padding: 36px 32px;
      text-align: center;
      box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-width: 52px;
      height: 32px;
      padding: 0 12px;
      border-radius: 6px;
      background: ${isRoot ? '#eff6ff' : '#fef2f2'};
      border: 1px solid ${isRoot ? '#bfdbfe' : '#fecaca'};
      color: ${isRoot ? '#1d4ed8' : '#b91c1c'};
      font-weight: 600;
      font-size: 13px;
      letter-spacing: 0.04em;
      margin-bottom: 18px;
    }
    h1 { font-size: 19px; font-weight: 600; margin-bottom: 10px; word-break: break-all; }
    p { font-size: 14px; color: #64748b; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">${isRoot ? '200 OK' : '404'}</div>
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
  <title>路由管理控制台</title>
  <style>
    :root {
      --bg: #f5f7fa;
      --surface: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --primary: #1d4ed8;
      --primary-hover: #1e40af;
      --danger: #b91c1c;
      --danger-bg: #fef2f2;
      --success: #15803d;
      --success-bg: #f0fdf4;
      --warn-bg: #fffbeb;
      --warn-text: #92400e;
      --radius: 8px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }
    .hidden { display: none !important; }
    button, input, select, textarea { font-family: inherit; font-size: 14px; }

    .navbar {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 0 24px;
      height: 58px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: sticky;
      top: 0;
      z-index: 20;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15px; letter-spacing: -0.01em; color: var(--text); }
    .brand-icon {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: #0f172a;
      color: #ffffff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .domain-pill {
      font-weight: 500;
      font-size: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: #f1f5f9;
      color: #475569;
      padding: 2px 9px;
      border-radius: 4px;
      border: 1px solid var(--border);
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

    .container { max-width: 1220px; margin: 24px auto; padding: 0 20px 48px; }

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
      border-radius: 10px;
      padding: 32px;
      width: 100%;
      max-width: 420px;
      box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05);
    }
    .auth-card h2 { font-size: 19px; font-weight: 600; margin-bottom: 6px; }
    .auth-sub { color: var(--muted); font-size: 13px; margin-bottom: 22px; line-height: 1.6; }
    .lock-alert {
      background: var(--danger-bg);
      border: 1px solid #fecaca;
      color: #991b1b;
      padding: 14px 16px;
      border-radius: 8px;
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
      gap: 14px;
      margin-bottom: 18px;
    }
    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px 20px;
    }
    .stat-label { color: var(--muted); font-size: 12px; font-weight: 500; margin-bottom: 6px; }
    .stat-value { font-size: 24px; font-weight: 600; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
    .stat-extra { font-size: 12px; color: var(--muted); margin-top: 6px; }

    .toolbar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 16px;
    }
    .toolbar-left { display: flex; flex-wrap: wrap; gap: 10px; flex: 1; min-width: 240px; }
    .search-box { flex: 1; min-width: 200px; max-width: 340px; }
    .input, .select, .textarea {
      width: 100%;
      padding: 9px 12px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: #fff;
      color: var(--text);
      outline: none;
      transition: border-color 0.15s;
    }
    .textarea {
      resize: vertical;
      min-height: 92px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      line-height: 1.55;
      white-space: pre;
    }
    .input:focus, .select:focus, .textarea:focus {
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
    .url-row-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .url-text {
      max-width: 330px;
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
      white-space: nowrap;
    }
    .tag-302 { background: #eff6ff; color: #1d4ed8; border: 1px solid #dbeafe; }
    .tag-301 { background: var(--warn-bg); color: var(--warn-text); border: 1px solid #fde68a; }
    .tag-locked { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; font-size: 11px; padding: 1px 6px; }
    .tag-safe { background: var(--success-bg); color: #15803d; border: 1px solid #bbf7d0; font-size: 11px; padding: 1px 7px; }
    .tag-failover { background: #fffbeb; color: #92400e; border: 1px solid #fde68a; font-size: 11px; padding: 1px 7px; }
    .tag-dead { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; font-size: 11px; padding: 1px 7px; }
    .tag-domain { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; font-size: 11px; padding: 1px 7px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .tag-xcard { background: #f0f9ff; color: #0369a1; border: 1px solid #bae6fd; font-size: 11px; padding: 1px 7px; }
    .tag-refsplit { background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; font-size: 11px; padding: 1px 7px; }
    .clicks-num { font-weight: 600; font-size: 14px; font-variant-numeric: tabular-nums; }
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
      border: 1px solid var(--border);
      border-radius: 10px;
      width: 100%;
      max-width: 580px;
      max-height: 90vh;
      overflow-y: auto;
      padding: 24px;
      box-shadow: 0 16px 40px rgba(15, 23, 42, 0.16);
    }
    .modal-lg { max-width: 760px; }
    dialog.native-dialog {
      border: none;
      margin: auto;
      padding: 24px;
      color: var(--text);
    }
    dialog.native-dialog:modal {
      overscroll-behavior: contain;
    }
    dialog.native-dialog::backdrop {
      background: rgba(15, 23, 42, 0.45);
      overflow: hidden;
      overscroll-behavior: contain;
    }
    .modal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 18px;
    }
    .modal-header h3, .modal-header h1 { font-size: 18px; font-weight: 700; }
    .domain-list {
      border: 1px solid var(--border);
      border-radius: 10px;
      background: #fff;
      overflow: hidden;
    }
    .domain-item {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .domain-item:last-child { border-bottom: none; }
    .domain-item-main { min-width: 220px; flex: 1; }
    .domain-item-host {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 14px;
    }
    .domain-item-meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .domain-item-ops { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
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
    .form-hint { font-size: 12px; color: var(--muted); margin-top: 5px; line-height: 1.5; }
    .checkbox-row { display: flex; align-items: center; gap: 8px; }
    .modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 22px; }

    .target-health-list {
      margin-top: 8px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: #f8fafc;
      max-height: 160px;
      overflow-y: auto;
      font-size: 12px;
    }
    .target-health-item {
      padding: 6px 10px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      gap: 8px;
      align-items: center;
    }
    .target-health-item:last-child { border-bottom: none; }

    .sec-box {
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      background: #f8fafc;
      margin-bottom: 18px;
    }
    .audit-list {
      max-height: 300px;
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

    .usage-kv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
    }
    .usage-kv {
      background: #ffffff;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
    }
    .usage-kv-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
    .usage-kv-num { font-size: 16px; font-weight: 600; font-variant-numeric: tabular-nums; color: var(--text); }
    .modal-xl { max-width: 960px; }
    .stats-toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 14px;
    }
    .stats-table-wrap {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: #fff;
      overflow-x: auto;
      max-height: 440px;
      overflow-y: auto;
    }
    .stats-table-wrap th { position: sticky; top: 0; z-index: 2; padding: 10px 12px; }
    .stats-table-wrap td { padding: 10px 12px; font-size: 13px; }
    .rank-num {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-width: 24px;
      height: 22px;
      padding: 0 6px;
      border-radius: 4px;
      font-size: 12px;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      background: #f1f5f9;
      color: #475569;
    }
    .rank-num.top { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }
    .src-link {
      color: var(--primary);
      text-decoration: none;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      word-break: break-all;
    }
    .src-link:hover { text-decoration: underline; }
    .src-plain {
      color: #334155;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      word-break: break-all;
    }
    .share-wrap { min-width: 88px; }
    .share-val { font-size: 12px; font-weight: 500; font-variant-numeric: tabular-nums; color: #334155; margin-bottom: 3px; }
    .share-track { width: 100%; height: 4px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }
    .share-fill { height: 100%; background: var(--primary); border-radius: 999px; }
    .tag-src-post { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; font-size: 11px; padding: 1px 7px; }
    .tag-src-tco { background: #f0f9ff; color: #0369a1; border: 1px solid #bae6fd; font-size: 11px; padding: 1px 7px; }
    .tag-src-neutral { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; font-size: 11px; padding: 1px 7px; }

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
      <span class="brand-icon" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
          <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
        </svg>
      </span>
      <span>路由管理控制台</span>
      <span id="domainBadge" class="domain-pill"></span>
    </div>
    <div id="navActions" class="nav-actions hidden">
      <button id="twitterStatsBtn" class="btn btn-outline btn-sm" type="button">来源统计</button>
      <button id="domainsBtn" class="btn btn-outline btn-sm" type="button">域名管理</button>
      <button id="securityBtn" class="btn btn-outline btn-sm" type="button">安全与审计</button>
      <button id="exportBtn" class="btn btn-outline btn-sm" type="button">导出配置</button>
      <button id="importBtn" class="btn btn-outline btn-sm" type="button">导入配置</button>
      <input id="importFileInput" type="file" accept=".json,application/json" class="hidden" />
      <button id="logoutBtn" class="btn btn-outline btn-sm" type="button">退出登录</button>
    </div>
  </header>

  <section id="lockedView" class="center-wrap hidden">
    <div class="auth-card">
      <h2>控制台已锁定</h2>
      <p class="auth-sub">系统检测到管理员密码未配置或不符合安全强度要求，已暂停登录服务。</p>
      <div class="lock-alert">
        请在服务器的 <code>.env</code> 文件或容器环境变量中配置不少于 <strong>8 位</strong> 的高强度密码 <code>ADMIN_PASSWORD</code>（禁止使用常见弱口令），完成后重启服务生效。
      </div>
    </div>
  </section>

  <section id="loginView" class="center-wrap hidden">
    <div class="auth-card">
      <h2>控制台登录</h2>
      <p class="auth-sub">请输入管理员凭证以访问系统。</p>
      <form id="loginForm">
        <div class="form-group">
          <label class="form-label" for="passwordInput">管理员密码</label>
          <input id="passwordInput" type="password" class="input" placeholder="请输入管理员密码" required autocomplete="current-password" />
        </div>
        <div id="loginTotpGroup" class="form-group hidden">
          <label class="form-label" for="loginTotpInput">两步验证动态口令 (2FA)</label>
          <input id="loginTotpInput" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" class="input" placeholder="请输入 6 位动态验证码" autocomplete="one-time-code" />
        </div>
        <button id="loginSubmitBtn" type="submit" class="btn btn-primary" style="width: 100%; padding: 10px;">登 录</button>
      </form>
    </div>
  </section>

  <main id="dashboardView" class="container hidden">
    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">路由规则总数</div>
        <div id="statTotalLinks" class="stat-value">0</div>
        <div id="statActiveLinks" class="stat-extra">启用 0 条 · 锁定 0 条</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">链路健康状态</div>
        <div id="statHealthStatus" class="stat-value" style="font-size: 18px; padding-top: 4px;">待检测</div>
        <div id="statHealthExtra" class="stat-extra">定时检测目标可用性并自动故障切换</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">独立访客访问量</div>
        <div id="statTotalClicks" class="stat-value">0</div>
        <div class="stat-extra">按独立 IP 去重统计（已过滤爬虫）</div>
      </div>
      <div class="stat-card" style="cursor: pointer;" id="securityStatCard" title="查看安全配置与操作审计日志">
        <div class="stat-label">安全与审计状态</div>
        <div id="statSecStatus" class="stat-value" style="font-size: 18px; padding-top: 4px;">加载中...</div>
        <div id="statSecExtra" class="stat-extra">点击查看会话状态与操作审计日志</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="toolbar-left">
        <div class="search-box">
          <input id="searchInput" type="search" class="input" placeholder="搜索路径、域名、目标地址或备注" />
        </div>
        <select id="domainFilterSelect" class="select" style="width: auto; min-width: 145px;">
          <option value="all">全部域名</option>
          <option value="*">通用规则 (*)</option>
        </select>
        <select id="healthFilterSelect" class="select" style="width: auto; min-width: 155px;">
          <option value="all">全部健康状态</option>
          <option value="abnormal">仅显示异常或已切换</option>
          <option value="multi">仅显示多线路规则</option>
        </select>
        <select id="copyDomainSelect" class="select hidden" title="选择复制通用路由时使用的域名" style="width: auto; min-width: 170px;"></select>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <button id="checkAllHealthBtn" class="btn btn-outline" type="button">全量健康检测</button>
        <button id="refreshBtn" class="btn btn-outline" type="button">刷新</button>
        <button id="createBtn" class="btn btn-primary" type="button">+ 新建规则</button>
      </div>
    </div>

    <div class="table-card">
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>访问路径</th>
              <th>目标地址与状态</th>
              <th>重定向类型</th>
              <th>访问统计</th>
              <th>启用状态</th>
              <th style="text-align: right;">操作</th>
            </tr>
          </thead>
          <tbody id="linksTableBody"></tbody>
        </table>
      </div>
      <div id="emptyState" class="empty-state hidden">
        暂无路由规则，请点击右上角「新建规则」进行添加。
      </div>
    </div>
  </main>

  <!-- 新建 / 编辑路由规则弹窗 -->
  <div id="linkModal" class="modal-backdrop hidden">
    <div class="modal">
      <div class="modal-header">
        <h3 id="modalTitle">新建路由规则</h3>
        <button id="closeModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
      </div>
      <form id="linkForm">
        <input id="editOldSlug" type="hidden" />
        <input id="editOldDomain" type="hidden" />

        <div class="form-group">
          <div class="form-label">
            <label for="domainSelect">生效域名</label>
            <button id="manageDomainsShortcutBtn" type="button" class="link-btn">管理绑定域名</button>
          </div>
          <select id="domainSelect" class="select">
            <option value="*">全部已绑定域名通用 (*)</option>
          </select>
          <div class="form-hint">选择「全部已绑定域名通用 (*)」将对所有已绑定域名生效，也可指定单一域名独立配置。</div>
        </div>

        <div class="form-group">
          <div class="form-label">
            <label for="slugInput">访问路径 *</label>
            <button id="randomSlugBtn" type="button" class="link-btn">随机生成</button>
          </div>
          <div class="slug-input-group">
            <span id="slugOriginPrefix" class="slug-prefix"></span>
            <input id="slugInput" type="text" placeholder="输入路径标识，例如 promo（填写 @ 表示根路径）" required />
          </div>
        </div>

        <div class="form-group">
          <div class="form-label">
            <label for="urlInput">目标地址（每行一个，支持配置多条备用线路）*</label>
            <span id="candidateCountHint" style="font-size: 12px; color: var(--primary); font-weight: 400;">共 1 条目标地址</span>
          </div>
          <textarea id="urlInput" class="textarea" rows="4" placeholder="https://primary.example.com/path&#10;https://backup.example.com/path" required></textarea>
          <div class="form-hint">按自上而下顺序优先匹配；系统定时巡检发现主地址异常时将自动切换至下一可用地址。</div>
          <div id="editTargetsHealthBox" class="target-health-list hidden"></div>
        </div>

        <div class="form-group">
          <label class="form-label" for="statusCodeSelect">重定向状态码</label>
          <select id="statusCodeSelect" class="select">
            <option value="302">302 临时重定向（推荐，变更目标或故障切换后即时生效）</option>
            <option value="301">301 永久重定向（浏览器将缓存目标地址，仅适用于固定链接）</option>
          </select>
        </div>

        <div class="form-group">
          <label class="form-label" for="noteInput">备注（选填）</label>
          <input id="noteInput" type="text" class="input" placeholder="选填，用于记录该规则的业务用途" maxlength="200" />
        </div>

        <div class="form-group">
          <label class="form-label" for="twitterBotUrlInput">社交爬虫独立重定向地址（X / Twitterbot，选填）</label>
          <input id="twitterBotUrlInput" type="text" class="input" placeholder="https://card.example.com/page（留空则不区分爬虫）" maxlength="2048" />
          <div class="form-hint">仅针对 X / Twitter 爬虫 (Twitterbot) 返回 302 重定向且不计入访问统计；普通访客按主目标地址跳转。</div>
        </div>

        <div class="form-group">
          <label class="form-label" for="nonTwitterUrlInput">非 X / Twitter 来源跳转地址（选填，用于直接访问分流）</label>
          <input id="nonTwitterUrlInput" type="text" class="input" placeholder="https://www.aliexpress.com/（留空则不限制访问来源）" maxlength="2048" />
          <div class="form-hint">配置后，仅来自 X / Twitter（含 t.co、x.com、twitter.com 及客户端）的访问将跳转至上方主目标地址；直接打开或其他来源访问将 302 重定向至此地址且不计入点击统计。</div>
        </div>

        <div class="form-group checkbox-row">
          <input id="smartRouteCheckbox" type="checkbox" checked style="width: 16px; height: 16px;" />
          <label for="smartRouteCheckbox" style="font-size: 13px; color: #0f172a; cursor: pointer;">启用多线路客户端优选（配置多条目标地址时，由客户端并发选择可用线路）</label>
        </div>

        <div class="form-group checkbox-row">
          <input id="wechatTipCheckbox" type="checkbox" style="width: 16px; height: 16px;" />
          <label for="wechatTipCheckbox" style="font-size: 13px; color: #0f172a; cursor: pointer;">内置浏览器引导（在微信 / QQ 内打开时提示使用系统浏览器访问）</label>
        </div>

        <div class="form-group checkbox-row">
          <input id="lockLinkCheckbox" type="checkbox" style="width: 16px; height: 16px;" />
          <label for="lockLinkCheckbox" style="font-size: 13px; color: #0f172a; cursor: pointer;">启用保护锁（锁定后禁止编辑或删除，不影响自动故障切换）</label>
        </div>

        <div id="editExtraOptions" class="form-group checkbox-row hidden">
          <input id="resetClicksCheckbox" type="checkbox" style="width: 16px; height: 16px;" />
          <label for="resetClicksCheckbox" style="font-size: 13px; color: #475569; cursor: pointer;">重置该规则的历史访问统计</label>
        </div>

        <div class="modal-footer">
          <button id="cancelModalBtn" class="btn btn-outline" type="button">取消</button>
          <button id="saveLinkBtn" class="btn btn-primary" type="submit">保存</button>
        </div>
      </form>
    </div>
  </div>

  <!-- 安全与审计设置弹窗 -->
  <div id="securityModal" class="modal-backdrop hidden">
    <div class="modal modal-lg">
      <div class="modal-header">
        <h3>安全与审计</h3>
        <button id="closeSecurityModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
      </div>

      <div class="sec-box">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
          <div>
            <div style="font-weight: 600; font-size: 14px;">健康巡检周期</div>
            <div style="font-size: 12px; color: var(--muted); margin-top: 2px;">
              定时检测启用中规则的目标可用性，主地址不可达时自动切换至备用线路。
            </div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center;">
            <select id="patrolIntervalSelect" class="select" style="width: auto; padding: 6px 10px; font-size: 13px;">
              <option value="60">每 1 分钟</option>
              <option value="180">每 3 分钟（推荐）</option>
              <option value="300">每 5 分钟</option>
              <option value="600">每 10 分钟</option>
              <option value="0">暂停自动巡检</option>
            </select>
            <button id="savePatrolConfigBtn" type="button" class="btn btn-primary btn-sm">保存</button>
          </div>
        </div>
      </div>

      <div class="sec-box">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
          <div>
            <div style="font-weight: 600; font-size: 14px;">两步验证 (TOTP 2FA) <span id="totpBadge" class="tag"></span></div>
            <div style="font-size: 12px; color: var(--muted); margin-top: 4px;">
              启用后，登录控制台需同时校验管理员密码与基于时间的一次性动态口令 (TOTP)。
            </div>
          </div>
          <div style="display: flex; gap: 8px;">
            <button id="startSetup2faBtn" type="button" class="btn btn-primary btn-sm hidden">启用两步验证</button>
            <button id="showDisable2faBtn" type="button" class="btn btn-outline btn-sm hidden">关闭两步验证</button>
            <button id="logoutAllDevicesBtn" type="button" class="btn btn-outline btn-sm">注销全部会话</button>
          </div>
        </div>

        <form id="enable2faForm" class="hidden" style="margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);">
          <div style="font-size: 13px; margin-bottom: 10px; line-height: 1.6;">
            请在身份验证器应用（如 Google Authenticator、Microsoft Authenticator 等）中选择手动录入密钥：<br />
            密钥：<code id="totpSecretDisplay" style="font-size: 14px; font-weight: 600; color: #1d4ed8;"></code>
            <button id="copyTotpSecretBtn" type="button" class="link-btn" style="margin-left: 8px;">复制密钥</button>
          </div>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 10px;">
            <input id="enable2faPw" type="password" class="input" placeholder="当前管理员密码" required />
            <input id="enable2faCode" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="6 位动态验证码" required />
          </div>
          <button type="submit" class="btn btn-primary btn-sm">验证并启用</button>
        </form>

        <form id="disable2faForm" class="hidden" style="margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);">
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 10px;">
            <input id="disable2faPw" type="password" class="input" placeholder="当前管理员密码" required />
            <input id="disable2faCode" type="text" inputmode="numeric" maxlength="6" class="input" placeholder="6 位动态验证码" required />
          </div>
          <button type="submit" class="btn btn-danger-ghost btn-sm" style="border: 1px solid #fecaca;">确认关闭两步验证</button>
        </form>
      </div>

      <div>
        <div style="font-weight: 600; margin-bottom: 8px; font-size: 14px;">操作审计日志（最近 100 条）</div>
        <div id="auditListWrap" class="audit-list"></div>
      </div>
    </div>
  </div>

  <!-- 自定义域名与自动 HTTPS 证书管理原生弹窗 -->
  <dialog id="domainsModal" class="native-dialog modal modal-lg" aria-labelledby="domainsModalTitle" closedby="any">
    <div class="modal-header">
      <h1 id="domainsModalTitle">域名管理</h1>
      <button id="closeDomainsModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
    </div>

    <div class="sec-box">
      <div style="font-weight: 600; font-size: 14px; margin-bottom: 6px;">域名接入说明</div>
      <div style="font-size: 12px; color: #334155; line-height: 1.7;">
        1. 请在 DNS 服务商处添加 <strong>A 记录</strong> 指向当前服务器地址：
        <code id="serverIpDisplay">服务器公网 IP</code>
        <button id="copyServerIpBtn" type="button" class="link-btn hidden" style="margin-left: 6px;">复制 IP</button><br />
        2. 在下方录入并添加域名后，点击「检测 / 签发 HTTPS」完成连通性验证及证书签发（若使用代理转发，请将 SSL 模式设为 Full Strict）。
      </div>
    </div>

    <form id="addDomainForm" style="display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px;">
      <input id="newDomainInput" type="text" class="input" style="flex: 2; min-width: 200px;" placeholder="输入域名，例如 link.example.com" required autofocus />
      <input id="newDomainNoteInput" type="text" class="input" style="flex: 1; min-width: 140px;" placeholder="备注（选填）" maxlength="120" />
      <button id="addDomainSubmitBtn" type="submit" class="btn btn-primary">+ 添加域名</button>
    </form>

    <div>
      <div style="font-weight: 600; margin-bottom: 8px; font-size: 14px;">已绑定域名</div>
      <div id="domainsListWrap" class="domain-list"></div>
    </div>
  </dialog>

  <!-- 推特来源帖子链接统计排行原生弹窗 -->
  <dialog id="twitterStatsModal" class="native-dialog modal modal-xl" aria-labelledby="twitterStatsModalTitle" closedby="any">
    <div class="modal-header">
      <h1 id="twitterStatsModalTitle">推特来源统计排行</h1>
      <div style="display: flex; gap: 8px; align-items: center;">
        <button id="refreshTwitterStatsBtn" class="btn btn-outline btn-sm" type="button">刷新</button>
        <button id="closeTwitterStatsModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
      </div>
    </div>

    <div class="sec-box" style="margin-bottom: 14px;">
      <div style="font-size: 12px; color: #334155; line-height: 1.7;">
        统计口径：仅记录通过独立 IP 去重且判定为 X / Twitter 来源的真实访问（已过滤爬虫及非推特分流流量）。由于部分浏览器隐私策略限制（Referrer-Policy），仅回传来源域名（如 <code>https://t.co/</code>）而未携带具体帖子路径时，将按来源域名归类显示。
      </div>
    </div>

    <div class="usage-kv-grid" style="margin-bottom: 14px;">
      <div class="usage-kv">
        <div class="usage-kv-label">累计推特独立点击</div>
        <div id="twStatTotalClicks" class="usage-kv-num">0</div>
      </div>
      <div class="usage-kv">
        <div class="usage-kv-label">去重来源链接数</div>
        <div id="twStatTotalSources" class="usage-kv-num">0</div>
      </div>
      <div class="usage-kv">
        <div class="usage-kv-label">涉及路由路径数</div>
        <div id="twStatTotalRoutes" class="usage-kv-num">0</div>
      </div>
    </div>

    <div class="stats-toolbar">
      <input id="twSearchInput" type="search" class="input" style="flex: 1; min-width: 180px; max-width: 280px;" placeholder="搜索路径或来源链接" />
      <select id="twRouteFilterSelect" class="select" style="width: auto; min-width: 175px;">
        <option value="all">全部路由路径</option>
      </select>
      <select id="twGroupSelect" class="select" style="width: auto; min-width: 150px;">
        <option value="route">按路径与来源排行</option>
        <option value="source">按来源链接汇总</option>
      </select>
      <select id="twSortSelect" class="select" style="width: auto; min-width: 145px;">
        <option value="clicks_desc">按点击量降序</option>
        <option value="recent_desc">按最近访问降序</option>
        <option value="clicks_asc">按点击量升序</option>
      </select>
      <button id="clearTwitterStatsBtn" type="button" class="btn btn-danger-ghost btn-sm" style="border: 1px solid #fecaca;">清空统计</button>
    </div>

    <div class="stats-table-wrap">
      <table>
        <thead id="twStatsThead"></thead>
        <tbody id="twStatsTbody"></tbody>
      </table>
      <div id="twStatsEmpty" class="empty-state hidden" style="padding: 40px 24px;">
        暂无符合条件的推特来源访问记录。
      </div>
    </div>
  </dialog>

  <div id="toastEl" class="toast hidden"></div>

  <script nonce="${nonce}">
    (function () {
      var API_BASE = ${safeApiBaseJson};
      var LF = String.fromCharCode(10);
      var origin = window.location.origin;
      var allLinks = [];
      var allDomains = [];
      var serverPublicIp = '';
      var selectedCopyDomain = '';
      var currentPatrolInterval = 180;
      var toastTimer = null;
      var sessionRequiresTotp = false;

      document.getElementById('domainBadge').textContent = window.location.host;
      document.getElementById('slugOriginPrefix').textContent = origin + '/';

      // Safari 等暂不支持 dialog[closedby="any"] 时的原生轻量回退
      if (typeof HTMLDialogElement !== 'undefined' && !('closedBy' in HTMLDialogElement.prototype)) {
        var isOutsideDialog = function (e, dlg) {
          var r = dlg.getBoundingClientRect();
          return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        };
        document.querySelectorAll('dialog[closedby="any"]').forEach(function (dlg) {
          var pressedOutside = false;
          dlg.addEventListener('pointerdown', function (e) { pressedOutside = isOutsideDialog(e, dlg); });
          dlg.addEventListener('pointerup', function (e) {
            if (pressedOutside && isOutsideDialog(e, dlg)) dlg.close();
          });
        });
      }

      function showToast(msg, isError) {
        var el = document.getElementById('toastEl');
        el.textContent = msg;
        el.className = isError ? 'toast error' : 'toast';
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
          el.className = 'toast hidden';
        }, 3400);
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
        if (!iso) return '暂无记录';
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

      function getEffectiveOriginForLink(item) {
        if (item && item.domain && item.domain !== '*') {
          if (item.domain.toLowerCase() === window.location.hostname.toLowerCase()) {
            return origin;
          }
          return 'https://' + item.domain;
        }
        if (selectedCopyDomain) {
          if (selectedCopyDomain.toLowerCase() === window.location.hostname.toLowerCase()) {
            return origin;
          }
          return 'https://' + selectedCopyDomain;
        }
        return origin;
      }

      function getFullShortUrl(slug, item) {
        var base = getEffectiveOriginForLink(item);
        if (slug === '@') return base + '/';
        var encoded = slug.split('/').map(function (seg) { return encodeURIComponent(seg); }).join('/');
        return base + '/' + encoded;
      }

      function updateSlugPrefixPreview() {
        var chosen = document.getElementById('domainSelect').value;
        var prefixEl = document.getElementById('slugOriginPrefix');
        if (chosen && chosen !== '*') {
          prefixEl.textContent = (chosen.toLowerCase() === window.location.hostname.toLowerCase() ? origin : ('https://' + chosen)) + '/';
        } else {
          prefixEl.textContent = getEffectiveOriginForLink(null) + '/';
        }
      }

      function syncDomainControls() {
        var activeDomains = allDomains.filter(function (d) { return d.enabled; });

        var filterSel = document.getElementById('domainFilterSelect');
        var prevFilter = filterSel.value || 'all';
        filterSel.innerHTML = '';
        var optAll = document.createElement('option');
        optAll.value = 'all';
        optAll.textContent = '全部生效域名';
        filterSel.appendChild(optAll);
        var optStar = document.createElement('option');
        optStar.value = '*';
        optStar.textContent = '通用规则 (*)';
        filterSel.appendChild(optStar);
        allDomains.forEach(function (d) {
          var o = document.createElement('option');
          o.value = d.domain;
          o.textContent = d.domain + (d.enabled ? '' : ' (已停用)');
          filterSel.appendChild(o);
        });
        filterSel.value = Array.from(filterSel.options).some(function (o) { return o.value === prevFilter; }) ? prevFilter : 'all';

        var copySel = document.getElementById('copyDomainSelect');
        if (activeDomains.length >= 2) {
          copySel.classList.remove('hidden');
          var prevCopy = selectedCopyDomain || window.location.hostname.toLowerCase();
          copySel.innerHTML = '';
          activeDomains.forEach(function (d) {
            var o = document.createElement('option');
            o.value = d.domain;
            o.textContent = '复制域名: ' + d.domain;
            copySel.appendChild(o);
          });
          if (activeDomains.some(function (d) { return d.domain === prevCopy; })) {
            selectedCopyDomain = prevCopy;
          } else {
            selectedCopyDomain = activeDomains[0].domain;
          }
          copySel.value = selectedCopyDomain;
        } else {
          copySel.classList.add('hidden');
          selectedCopyDomain = activeDomains.length === 1 ? activeDomains[0].domain : '';
        }

        var domainSel = document.getElementById('domainSelect');
        var prevModalDomain = domainSel.value || '*';
        domainSel.innerHTML = '';
        var mOptStar = document.createElement('option');
        mOptStar.value = '*';
        mOptStar.textContent = '全部已绑定域名通用 (*)';
        domainSel.appendChild(mOptStar);
        allDomains.forEach(function (d) {
          var o = document.createElement('option');
          o.value = d.domain;
          o.textContent = '仅限 https://' + d.domain + (d.enabled ? '' : ' (已停用)');
          domainSel.appendChild(o);
        });
        domainSel.value = Array.from(domainSel.options).some(function (o) { return o.value === prevModalDomain; }) ? prevModalDomain : '*';
        updateSlugPrefixPreview();
      }

      function readableUrl(u) {
        try {
          return decodeURI(u);
        } catch (e) {
          return u;
        }
      }

      function summarizeRouteHealth(item) {
        var targets = item.targets || [];
        var total = targets.length;
        var checkedCount = 0;
        var healthyCount = 0;
        var deadCount = 0;
        for (var i = 0; i < total; i++) {
          if (targets[i].healthy === true) {
            checkedCount++;
            healthyCount++;
          } else if (targets[i].healthy === false) {
            checkedCount++;
            deadCount++;
          }
        }
        var allDead = checkedCount > 0 && deadCount === total;
        var hasAbnormal = allDead || item.active_index > 0 || deadCount > 0;
        return {
          total: total,
          checkedCount: checkedCount,
          healthyCount: healthyCount,
          deadCount: deadCount,
          allDead: allDead,
          hasAbnormal: hasAbnormal
        };
      }

      function buildTargetsTooltip(item) {
        var targets = item.targets || [];
        return targets.map(function (t, idx) {
          var mark = t.url === item.url ? '[当前生效] ' : '';
          var st = t.healthy === true ? '正常' : (t.healthy === false ? '异常' : '待检测');
          return '#' + (idx + 1) + ' ' + mark + st + ' (' + (t.last_status || '待检测') + ') - ' + readableUrl(t.url);
        }).join(LF);
      }

      function renderTable() {
        var keyword = document.getElementById('searchInput').value.trim().toLowerCase();
        var filterMode = document.getElementById('healthFilterSelect').value;
        var domainFilter = document.getElementById('domainFilterSelect').value;

        var filtered = allLinks.filter(function (item) {
          var itemDomain = item.domain || '*';
          if (domainFilter !== 'all' && itemDomain !== domainFilter) return false;

          var h = summarizeRouteHealth(item);
          if (filterMode === 'abnormal' && !h.hasAbnormal) return false;
          if (filterMode === 'multi' && h.total <= 1) return false;

          if (!keyword) return true;
          if (itemDomain.toLowerCase().indexOf(keyword) !== -1) return true;
          if (item.slug.toLowerCase().indexOf(keyword) !== -1) return true;
          if ((item.note || '').toLowerCase().indexOf(keyword) !== -1) return true;
          for (var i = 0; i < (item.targets || []).length; i++) {
            var u = item.targets[i].url;
            if (u.toLowerCase().indexOf(keyword) !== -1 || readableUrl(u).toLowerCase().indexOf(keyword) !== -1) {
              return true;
            }
          }
          return false;
        });

        var tbody = document.getElementById('linksTableBody');
        var emptyEl = document.getElementById('emptyState');
        tbody.innerHTML = '';

        if (filtered.length === 0) {
          emptyEl.classList.remove('hidden');
          emptyEl.textContent = allLinks.length === 0
            ? '暂无路由规则，请点击右上角「新建规则」进行添加。'
            : '未找到符合筛选条件的路由规则。';
          return;
        }
        emptyEl.classList.add('hidden');

        filtered.forEach(function (item) {
          var tr = document.createElement('tr');
          if (!item.enabled) tr.className = 'row-disabled';

          var tdSlug = document.createElement('td');
          var slugWrap = document.createElement('div');
          slugWrap.className = 'slug-cell';
          if (item.domain && item.domain !== '*') {
            var domTag = document.createElement('span');
            domTag.className = 'tag tag-domain';
            domTag.textContent = item.domain;
            domTag.title = '仅对自定义域名 https://' + item.domain + ' 生效';
            slugWrap.appendChild(domTag);
          }
          var a = document.createElement('a');
          a.className = 'slug-link';
          a.href = getFullShortUrl(item.slug, item);
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.textContent = item.slug === '@' ? '/ (根路径)' : ('/' + item.slug);
          slugWrap.appendChild(a);

          if (item.locked) {
            var lockTag = document.createElement('span');
            lockTag.className = 'tag tag-locked';
            lockTag.textContent = '已锁定';
            slugWrap.appendChild(lockTag);
          }

          var copyBtn = document.createElement('button');
          copyBtn.type = 'button';
          copyBtn.className = 'btn btn-outline btn-sm';
          copyBtn.style.padding = '2px 7px';
          copyBtn.style.fontSize = '12px';
          copyBtn.textContent = '复制';
          copyBtn.onclick = function () {
            var fullUrl = getFullShortUrl(item.slug, item);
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
          var urlTop = document.createElement('div');
          urlTop.className = 'url-row-top';

          var urlDiv = document.createElement('div');
          urlDiv.className = 'url-text';
          var pretty = readableUrl(item.url);
          urlDiv.title = buildTargetsTooltip(item);
          urlDiv.textContent = pretty;
          urlTop.appendChild(urlDiv);

          var h = summarizeRouteHealth(item);
          var badge = document.createElement('span');
          badge.title = buildTargetsTooltip(item);
          if (h.allDead) {
            badge.className = 'tag tag-dead';
            var activeTarget = (item.targets && item.targets[item.active_index]) || {};
            badge.textContent = h.total > 1
              ? ('全部异常 (0/' + h.total + ')')
              : ('异常 · ' + (activeTarget.last_status || '不可达'));
            urlTop.appendChild(badge);
          } else if (h.total > 1) {
            if (item.active_index > 0) {
              badge.className = 'tag tag-failover';
              badge.textContent = '已切备用 #' + (item.active_index + 1) + ' (' + (h.total - h.deadCount) + '/' + h.total + ')';
            } else if (h.deadCount > 0) {
              badge.className = 'tag tag-failover';
              badge.textContent = '主用正常 (' + (h.total - h.deadCount) + '/' + h.total + ' 可用)';
            } else if (h.checkedCount > 0) {
              badge.className = 'tag tag-safe';
              badge.textContent = h.total + '/' + h.total + ' 正常';
            } else {
              badge.className = 'tag tag-302';
              badge.textContent = '共 ' + h.total + ' 条线路';
            }
            urlTop.appendChild(badge);
          } else if (h.checkedCount > 0 && h.healthyCount === 1) {
            badge.className = 'tag tag-safe';
            badge.textContent = '正常';
            urlTop.appendChild(badge);
          }

          if (item.twitter_bot_url) {
            var xBadge = document.createElement('span');
            xBadge.className = 'tag tag-xcard';
            xBadge.textContent = '爬虫分流';
            xBadge.title = 'X / Twitter 爬虫 (Twitterbot) 独立 302 目标: ' + readableUrl(item.twitter_bot_url);
            urlTop.appendChild(xBadge);
          }

          if (item.non_twitter_url) {
            var refBadge = document.createElement('span');
            refBadge.className = 'tag tag-refsplit';
            refBadge.textContent = '来源分流';
            refBadge.title = '非 X / Twitter 来源（如直接打开）302 跳转至: ' + readableUrl(item.non_twitter_url);
            urlTop.appendChild(refBadge);
          }

          tdUrl.appendChild(urlTop);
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
          if (item.twitter_source_count > 0) {
            var srcBtn = document.createElement('button');
            srcBtn.type = 'button';
            srcBtn.className = 'link-btn';
            srcBtn.style.marginTop = '3px';
            srcBtn.textContent = '来源明细 (' + item.twitter_source_count + ')';
            srcBtn.onclick = function () {
              openTwitterStatsModal((item.domain || '*') + '::' + item.slug);
            };
            tdStats.appendChild(srcBtn);
          }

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
                body: { domain: item.domain || '*', slug: item.slug, enabled: chk.checked }
              });
              showToast(chk.checked ? '规则已启用' : '规则已停用');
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

          var probeOneBtn = document.createElement('button');
          probeOneBtn.type = 'button';
          probeOneBtn.className = 'btn btn-outline btn-sm';
          probeOneBtn.style.marginRight = '6px';
          probeOneBtn.textContent = '检测';
          probeOneBtn.title = '检测该规则下所有候选目标并自动故障切换';
          probeOneBtn.onclick = async function () {
            probeOneBtn.disabled = true;
            probeOneBtn.textContent = '检测中';
            try {
              var res = await apiFetch('/health-check', {
                method: 'POST',
                body: { domain: item.domain || '*', slug: item.slug }
              });
              showToast(
                res.switchedRoutes > 0
                  ? '检测到主线路异常，已自动切换至备用线路'
                  : (res.unhealthyRoutes > 0 ? '检测异常：当前目标地址不可用' : '目标地址检测正常')
              , res.unhealthyRoutes > 0);
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            } finally {
              probeOneBtn.disabled = false;
              probeOneBtn.textContent = '检测';
            }
          };

          var lockBtn = document.createElement('button');
          lockBtn.type = 'button';
          lockBtn.className = 'btn btn-outline btn-sm';
          lockBtn.style.marginRight = '6px';
          lockBtn.textContent = item.locked ? '解锁' : '锁定';
          lockBtn.onclick = async function () {
            try {
              await apiFetch('/links/lock', {
                method: 'PATCH',
                body: { domain: item.domain || '*', slug: item.slug, locked: !item.locked }
              });
              showToast(item.locked ? '已解除保护锁定' : '已开启保护锁定');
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
            var pathText = item.slug === '@' ? '根路径 (/)' : ('/' + item.slug);
            var label = item.domain && item.domain !== '*' ? (item.domain + pathText) : pathText;
            if (!window.confirm('确认删除路由规则 "' + label + '"？')) return;
            try {
              await apiFetch('/links', {
                method: 'DELETE',
                body: { domain: item.domain || '*', slug: item.slug }
              });
              showToast('已删除规则 ' + label);
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            }
          };

          tdOps.appendChild(probeOneBtn);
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
          allDomains = data.domains || [];
          serverPublicIp = data.serverPublicIp || '';
          syncDomainControls();
          document.getElementById('statTotalLinks').textContent = data.stats.totalLinks.toLocaleString();
          var domainSuffix = data.stats.totalDomains > 0
            ? (' · ' + data.stats.activeDomains + ' 个绑定域名')
            : '';
          document.getElementById('statActiveLinks').textContent =
            '启用 ' + data.stats.activeLinks + ' 条 · 锁定 ' + (data.stats.lockedLinks || 0) + ' 条' + domainSuffix;
          document.getElementById('statTotalClicks').textContent = data.stats.totalClicks.toLocaleString();

          if (data.patrol) {
            currentPatrolInterval = data.patrol.intervalSec;
            var hEl = document.getElementById('statHealthStatus');
            var hExtra = document.getElementById('statHealthExtra');
            var deadCnt = data.stats.deadRouteCount || 0;
            var swCnt = data.stats.failoverActiveCount || 0;

            if (deadCnt > 0) {
              hEl.textContent = deadCnt + ' 条规则目标不可用';
              hEl.style.color = '#b91c1c';
            } else if (swCnt > 0) {
              hEl.textContent = swCnt + ' 条已切换至备用';
              hEl.style.color = '#b45309';
            } else {
              hEl.textContent = data.patrol.lastPatrolAt ? '全部线路正常' : '巡检监控中';
              hEl.style.color = '#15803d';
            }

            var intervalLabel = currentPatrolInterval > 0
              ? ('巡检周期：每 ' + Math.round(currentPatrolInterval / 60) + ' 分钟')
              : '自动巡检已暂停';
            hExtra.textContent = intervalLabel + (data.patrol.lastPatrolAt ? (' · 上次: ' + formatTime(data.patrol.lastPatrolAt)) : '');
          }

          if (data.security) {
            var secEl = document.getElementById('statSecStatus');
            var secExtra = document.getElementById('statSecExtra');
            secEl.textContent = data.security.totpEnabled ? '已启用两步验证 (2FA)' : '密码认证（未启用 2FA）';
            secEl.style.color = data.security.totpEnabled ? '#15803d' : '#1d4ed8';
            var failCnt = data.security.recentFailedLogins24h || 0;
            secExtra.textContent =
              '在线会话 ' + data.security.activeSessions + ' · 近 24 小时拦截异常登录 ' + failCnt + ' 次';
            secExtra.style.color = failCnt > 0 ? '#b91c1c' : '#64748b';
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

      function updateCandidateCountHint() {
        var raw = document.getElementById('urlInput').value;
        var lines = raw.split(LF).map(function (s) { return s.trim(); }).filter(Boolean);
        var n = lines.length;
        document.getElementById('candidateCountHint').textContent =
          n > 1 ? ('已配置 ' + n + ' 条主备线路') : '共 1 条目标地址';
      }

      function openModal(editItem) {
        var modal = document.getElementById('linkModal');
        var isEdit = Boolean(editItem);
        document.getElementById('modalTitle').textContent = isEdit ? '编辑路由规则' : '新建路由规则';
        document.getElementById('editOldSlug').value = isEdit ? editItem.slug : '';
        document.getElementById('editOldDomain').value = isEdit ? (editItem.domain || '*') : '';
        document.getElementById('slugInput').value = isEdit ? editItem.slug : '';

        syncDomainControls();
        var domainSel = document.getElementById('domainSelect');
        domainSel.value = isEdit ? (editItem.domain || '*') : '*';
        updateSlugPrefixPreview();

        var healthBox = document.getElementById('editTargetsHealthBox');
        healthBox.innerHTML = '';

        if (isEdit) {
          var targets = editItem.targets || [{ url: editItem.url }];
          document.getElementById('urlInput').value = targets.map(function (t) {
            return readableUrl(t.url);
          }).join(LF);

          if (targets.some(function (t) { return t.healthy !== null; })) {
            healthBox.classList.remove('hidden');
            targets.forEach(function (t, idx) {
              var row = document.createElement('div');
              row.className = 'target-health-item';
              var left = document.createElement('span');
              left.style.overflow = 'hidden';
              left.style.textOverflow = 'ellipsis';
              left.style.whiteSpace = 'nowrap';
              left.textContent = '#' + (idx + 1) + ' ' + readableUrl(t.url);
              var right = document.createElement('span');
              right.style.whiteSpace = 'nowrap';
              right.style.fontWeight = '600';
              if (t.healthy === true) {
                right.style.color = '#15803d';
                right.textContent = (t.url === editItem.url ? '[当前生效] ' : '') + '正常 (' + (t.last_status || '200') + ')';
              } else if (t.healthy === false) {
                right.style.color = '#b91c1c';
                right.textContent = '异常 (' + (t.last_status || '不可达') + ')';
              } else {
                right.style.color = '#64748b';
                right.textContent = '待检测';
              }
              row.appendChild(left);
              row.appendChild(right);
              healthBox.appendChild(row);
            });
          } else {
            healthBox.classList.add('hidden');
          }
        } else {
          document.getElementById('urlInput').value = '';
          healthBox.classList.add('hidden');
        }

        updateCandidateCountHint();
        document.getElementById('statusCodeSelect').value = isEdit ? String(editItem.status_code) : '302';
        document.getElementById('noteInput').value = isEdit ? (editItem.note || '') : '';
        document.getElementById('twitterBotUrlInput').value = isEdit && editItem.twitter_bot_url ? readableUrl(editItem.twitter_bot_url) : '';
        document.getElementById('nonTwitterUrlInput').value = isEdit && editItem.non_twitter_url ? readableUrl(editItem.non_twitter_url) : '';
        document.getElementById('smartRouteCheckbox').checked = isEdit ? (editItem.smart_route !== 0) : true;
        document.getElementById('wechatTipCheckbox').checked = isEdit ? Boolean(editItem.wechat_tip) : false;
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
        var dlg = document.getElementById('domainsModal');
        if (dlg && dlg.open) dlg.close();
        var twDlg = document.getElementById('twitterStatsModal');
        if (twDlg && twDlg.open) twDlg.close();
      }

      function renderDomainsList() {
        var wrap = document.getElementById('domainsListWrap');
        wrap.innerHTML = '';
        if (!allDomains || allDomains.length === 0) {
          var empty = document.createElement('div');
          empty.className = 'domain-item';
          empty.style.color = '#64748b';
          empty.textContent = '暂未添加自定义域名，请在上方输入框添加。';
          wrap.appendChild(empty);
          return;
        }

        allDomains.forEach(function (d) {
          var row = document.createElement('div');
          row.className = 'domain-item';
          if (!d.enabled) row.style.opacity = '0.6';

          var main = document.createElement('div');
          main.className = 'domain-item-main';

          var hostLine = document.createElement('div');
          hostLine.className = 'domain-item-host';
          var hostLink = document.createElement('a');
          hostLink.href = 'https://' + d.domain + '/';
          hostLink.target = '_blank';
          hostLink.rel = 'noopener noreferrer';
          hostLink.style.color = '#0f172a';
          hostLink.style.textDecoration = 'none';
          hostLink.textContent = 'https://' + d.domain;
          hostLine.appendChild(hostLink);

          if (d.is_primary) {
            var pTag = document.createElement('span');
            pTag.className = 'tag tag-302';
            pTag.textContent = '主域名';
            hostLine.appendChild(pTag);
          }

          var stTag = document.createElement('span');
          if (!d.enabled) {
            stTag.className = 'tag tag-dead';
            stTag.textContent = '已停用';
          } else if (d.https_status === 'active') {
            stTag.className = 'tag tag-safe';
            stTag.textContent = 'HTTPS 有效';
          } else if (d.https_status === 'dns_missing') {
            stTag.className = 'tag tag-dead';
            stTag.textContent = 'DNS 未解析';
          } else if (d.https_status === 'error') {
            stTag.className = 'tag tag-dead';
            stTag.textContent = 'HTTPS 未就绪';
          } else {
            stTag.className = 'tag tag-failover';
            stTag.textContent = '待检测 / 首次访问自动签发';
          }
          hostLine.appendChild(stTag);
          main.appendChild(hostLine);

          var meta = document.createElement('div');
          meta.className = 'domain-item-meta';
          var parts = [];
          if (d.note) parts.push(d.note);
          parts.push('专属路由 ' + (d.route_count || 0) + ' 条');
          if (d.https_checked_at) parts.push('上次检测: ' + formatTime(d.https_checked_at));
          meta.textContent = parts.join(' · ');
          main.appendChild(meta);

          var ops = document.createElement('div');
          ops.className = 'domain-item-ops';

          var verifyBtn = document.createElement('button');
          verifyBtn.type = 'button';
          verifyBtn.className = 'btn btn-outline btn-sm';
          verifyBtn.textContent = '检测 / 签发 HTTPS';
          verifyBtn.disabled = !d.enabled;
          verifyBtn.onclick = async function () {
            verifyBtn.disabled = true;
            verifyBtn.textContent = '检测签发中...';
            try {
              var res = await apiFetch('/domains/verify', {
                method: 'POST',
                body: { domain: d.domain }
              });
              showToast(res.message, !res.ok);
              await loadDomainsOnly();
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            } finally {
              verifyBtn.disabled = !d.enabled;
              verifyBtn.textContent = '检测 / 签发 HTTPS';
            }
          };
          ops.appendChild(verifyBtn);

          if (!d.is_primary) {
            var toggleBtn = document.createElement('button');
            toggleBtn.type = 'button';
            toggleBtn.className = 'btn btn-outline btn-sm';
            toggleBtn.textContent = d.enabled ? '停用' : '启用';
            toggleBtn.onclick = async function () {
              try {
                await apiFetch('/domains/toggle', {
                  method: 'PATCH',
                  body: { domain: d.domain, enabled: !d.enabled }
                });
                showToast(d.enabled ? ('已停用域名 ' + d.domain) : ('已启用域名 ' + d.domain));
                await loadDomainsOnly();
                await loadLinks();
              } catch (err) {
                showToast(err.message, true);
              }
            };
            ops.appendChild(toggleBtn);

            var delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'btn btn-danger-ghost btn-sm';
            delBtn.textContent = '删除';
            delBtn.onclick = async function () {
              if (!window.confirm('确定要删除自定义域名 "' + d.domain + '" 吗？删除后将停止为该域名签发 HTTPS 证书。')) return;
              try {
                await apiFetch('/domains', {
                  method: 'DELETE',
                  body: { domain: d.domain }
                });
                showToast('已删除域名 ' + d.domain);
                await loadDomainsOnly();
                await loadLinks();
              } catch (err) {
                showToast(err.message, true);
              }
            };
            ops.appendChild(delBtn);
          }

          row.appendChild(main);
          row.appendChild(ops);
          wrap.appendChild(row);
        });
      }

      async function loadDomainsOnly() {
        var data = await apiFetch('/domains');
        allDomains = data.domains || [];
        serverPublicIp = data.serverPublicIp || '';
        var ipEl = document.getElementById('serverIpDisplay');
        var copyIpBtn = document.getElementById('copyServerIpBtn');
        if (serverPublicIp) {
          ipEl.textContent = serverPublicIp;
          copyIpBtn.classList.remove('hidden');
        } else {
          ipEl.textContent = '当前服务器公网 IP';
          copyIpBtn.classList.add('hidden');
        }
        renderDomainsList();
      }

      async function openDomainsModal() {
        var dlg = document.getElementById('domainsModal');
        document.getElementById('securityModal').classList.add('hidden');
        if (!dlg.open) {
          dlg.showModal();
        }
        try {
          await loadDomainsOnly();
        } catch (err) {
          showToast(err.message, true);
        }
      }

      function actionLabel(act) {
        var map = {
          AUTO_FAILOVER: '自动故障切换',
          PATROL_CONFIG: '修改健康巡检周期',
          DOMAIN_ADD: '添加自定义域名',
          DOMAIN_TOGGLE: '变更域名状态',
          DOMAIN_DELETE: '删除自定义域名',
          LOGIN_SUCCESS: '管理员登录',
          LOGIN_FAILED: '登录失败拦截',
          LOGOUT: '退出登录',
          LOGOUT_ALL: '注销全部会话',
          TOTP_ENABLE: '启用两步验证 (2FA)',
          TOTP_DISABLE: '关闭两步验证 (2FA)',
          LINK_CREATE: '新建路由规则',
          LINK_UPDATE: '更新路由规则',
          LINK_TOGGLE: '变更规则状态',
          LINK_LOCK: '变更保护锁状态',
          LINK_DELETE: '删除路由规则',
          LINK_IMPORT: '批量导入规则',
          TWITTER_STATS_CLEAR: '清空推特来源统计'
        };
        return map[act] || act;
      }

      function twitterSourceTypeMeta(tp) {
        if (tp === 'post') return { label: '帖子链接', cls: 'tag tag-src-post' };
        if (tp === 'tco_link') return { label: 't.co 短链', cls: 'tag tag-src-tco' };
        if (tp === 'tco_origin') return { label: 't.co 来源', cls: 'tag tag-src-neutral' };
        if (tp === 'app') return { label: '客户端来源', cls: 'tag tag-src-neutral' };
        return { label: '站内页面', cls: 'tag tag-src-neutral' };
      }

      function formatRouteLabel(domain, slug) {
        var pathPart = slug === '@' ? '/' : ('/' + slug);
        return domain && domain !== '*' ? (domain + pathPart) : pathPart;
      }

      function syncTwitterRouteOptions(availableRoutes, preferredValue) {
        var sel = document.getElementById('twRouteFilterSelect');
        var keepVal = preferredValue !== undefined ? preferredValue : (sel.value || 'all');
        sel.innerHTML = '';
        var optAll = document.createElement('option');
        optAll.value = 'all';
        optAll.textContent = '全部路由路径';
        sel.appendChild(optAll);

        (availableRoutes || []).forEach(function (r) {
          var o = document.createElement('option');
          o.value = (r.domain || '*') + '::' + r.slug;
          var label = formatRouteLabel(r.domain, r.slug);
          o.textContent = r.note ? (label + ' (' + r.note + ')') : label;
          sel.appendChild(o);
        });

        sel.value = Array.from(sel.options).some(function (o) { return o.value === keepVal; }) ? keepVal : 'all';
      }

      function renderTwitterStatsTable(data) {
        var summary = data.summary || {};
        document.getElementById('twStatTotalClicks').textContent = (summary.totalClicks || 0).toLocaleString();
        document.getElementById('twStatTotalSources').textContent = (summary.totalSources || 0).toLocaleString();
        document.getElementById('twStatTotalRoutes').textContent = (summary.totalRoutes || 0).toLocaleString();

        var groupMode = data.group === 'source' ? 'source' : 'route';
        var thead = document.getElementById('twStatsThead');
        var tbody = document.getElementById('twStatsTbody');
        var emptyEl = document.getElementById('twStatsEmpty');
        thead.innerHTML = '';
        tbody.innerHTML = '';

        var headTr = document.createElement('tr');
        var cols = groupMode === 'source'
          ? ['排名', '来源链接', '来源类型', '涉及路径数', '独立点击', '占比', '最近访问']
          : ['排名', '访问路径', '来源链接', '来源类型', '独立点击', '占比', '最近访问'];
        cols.forEach(function (label) {
          var th = document.createElement('th');
          th.textContent = label;
          if (label === '独立点击' || label === '涉及路径数') th.style.textAlign = 'right';
          headTr.appendChild(th);
        });
        thead.appendChild(headTr);

        var items = data.items || [];
        if (items.length === 0) {
          emptyEl.classList.remove('hidden');
          return;
        }
        emptyEl.classList.add('hidden');

        items.forEach(function (row, idx) {
          var tr = document.createElement('tr');

          var tdRank = document.createElement('td');
          var rankSpan = document.createElement('span');
          rankSpan.className = idx < 3 ? 'rank-num top' : 'rank-num';
          rankSpan.textContent = String(idx + 1);
          tdRank.appendChild(rankSpan);
          tr.appendChild(tdRank);

          if (groupMode === 'route') {
            var tdPath = document.createElement('td');
            tdPath.style.whiteSpace = 'nowrap';
            var pathWrap = document.createElement('div');
            pathWrap.style.display = 'flex';
            pathWrap.style.alignItems = 'center';
            pathWrap.style.gap = '6px';
            if (row.domain && row.domain !== '*') {
              var domTag = document.createElement('span');
              domTag.className = 'tag tag-domain';
              domTag.textContent = row.domain;
              pathWrap.appendChild(domTag);
            }
            var slugSpan = document.createElement('span');
            slugSpan.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
            slugSpan.style.fontWeight = '600';
            slugSpan.style.color = '#0f172a';
            slugSpan.textContent = row.slug === '@' ? '/' : ('/' + row.slug);
            pathWrap.appendChild(slugSpan);
            tdPath.appendChild(pathWrap);
            tr.appendChild(tdPath);
          }

          var tdSrc = document.createElement('td');
          tdSrc.style.maxWidth = '380px';
          var rawUrl = String(row.source_url || '');
          if (rawUrl.indexOf('https://') === 0 || rawUrl.indexOf('http://') === 0) {
            var linkEl = document.createElement('a');
            linkEl.className = 'src-link';
            linkEl.href = rawUrl;
            linkEl.target = '_blank';
            linkEl.rel = 'noopener noreferrer nofollow';
            linkEl.textContent = rawUrl;
            tdSrc.appendChild(linkEl);
          } else {
            var plainEl = document.createElement('span');
            plainEl.className = 'src-plain';
            plainEl.textContent = rawUrl;
            tdSrc.appendChild(plainEl);
          }
          tr.appendChild(tdSrc);

          var tdType = document.createElement('td');
          tdType.style.whiteSpace = 'nowrap';
          var tpMeta = twitterSourceTypeMeta(row.source_type);
          var tpTag = document.createElement('span');
          tpTag.className = tpMeta.cls;
          tpTag.textContent = tpMeta.label;
          tdType.appendChild(tpTag);
          tr.appendChild(tdType);

          if (groupMode === 'source') {
            var tdCnt = document.createElement('td');
            tdCnt.style.textAlign = 'right';
            tdCnt.style.fontVariantNumeric = 'tabular-nums';
            tdCnt.textContent = String(row.route_count || 0);
            tr.appendChild(tdCnt);
          }

          var tdClicks = document.createElement('td');
          tdClicks.style.textAlign = 'right';
          tdClicks.style.fontWeight = '600';
          tdClicks.style.fontVariantNumeric = 'tabular-nums';
          tdClicks.textContent = (Number(row.clicks) || 0).toLocaleString();
          tr.appendChild(tdClicks);

          var tdShare = document.createElement('td');
          var shareWrap = document.createElement('div');
          shareWrap.className = 'share-wrap';
          var shareVal = document.createElement('div');
          shareVal.className = 'share-val';
          var pct = Number(row.share) || 0;
          shareVal.textContent = pct.toFixed(1) + '%';
          var shareTrack = document.createElement('div');
          shareTrack.className = 'share-track';
          var shareFill = document.createElement('div');
          shareFill.className = 'share-fill';
          shareFill.style.width = Math.min(100, Math.max(0, pct)).toFixed(1) + '%';
          shareTrack.appendChild(shareFill);
          shareWrap.appendChild(shareVal);
          shareWrap.appendChild(shareTrack);
          tdShare.appendChild(shareWrap);
          tr.appendChild(tdShare);

          var tdTime = document.createElement('td');
          tdTime.className = 'time-sub';
          tdTime.textContent = formatTime(row.last_accessed_at);
          tr.appendChild(tdTime);

          tbody.appendChild(tr);
        });
      }

      async function loadTwitterStats(preferredRouteValue) {
        var btn = document.getElementById('refreshTwitterStatsBtn');
        btn.disabled = true;
        btn.textContent = '加载中';
        try {
          var routeVal = preferredRouteValue !== undefined
            ? preferredRouteValue
            : (document.getElementById('twRouteFilterSelect').value || 'all');
          var groupVal = document.getElementById('twGroupSelect').value || 'route';
          var sortVal = document.getElementById('twSortSelect').value || 'clicks_desc';
          var kw = document.getElementById('twSearchInput').value.trim();

          var qs = new URLSearchParams();
          qs.set('group', groupVal);
          qs.set('sort', sortVal);
          if (kw) qs.set('q', kw);
          if (routeVal && routeVal !== 'all') {
            var sepIdx = routeVal.indexOf('::');
            if (sepIdx !== -1) {
              qs.set('domain', routeVal.slice(0, sepIdx));
              qs.set('slug', routeVal.slice(sepIdx + 2));
            }
          }

          var data = await apiFetch('/stats/twitter-sources?' + qs.toString());
          syncTwitterRouteOptions(data.availableRoutes || [], routeVal);
          renderTwitterStatsTable(data);
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = '刷新';
        }
      }

      async function openTwitterStatsModal(routeFilterValue) {
        var dlg = document.getElementById('twitterStatsModal');
        document.getElementById('securityModal').classList.add('hidden');
        if (!dlg.open) dlg.showModal();
        var targetVal = routeFilterValue !== undefined ? routeFilterValue : 'all';
        await loadTwitterStats(targetVal);
      }

      async function openSecurityModal() {
        document.getElementById('enable2faForm').classList.add('hidden');
        document.getElementById('disable2faForm').classList.add('hidden');
        document.getElementById('securityModal').classList.remove('hidden');

        var sel = document.getElementById('patrolIntervalSelect');
        if ([0, 60, 180, 300, 600].indexOf(currentPatrolInterval) !== -1) {
          sel.value = String(currentPatrolInterval);
        }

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
            } else if (row.action === 'AUTO_FAILOVER') {
              left.style.color = '#d97706';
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
            meta.textContent = '来源: ' + (row.ip === 'system' ? '系统自动巡检' : (row.ip || '未知'));

            item.appendChild(top);
            if (row.detail) item.appendChild(detail);
            item.appendChild(meta);
            wrap.appendChild(item);
          });
        } catch (err) {
          showToast(err.message, true);
        }
      }

      document.getElementById('urlInput').oninput = updateCandidateCountHint;

      document.getElementById('checkAllHealthBtn').onclick = async function () {
        var btn = document.getElementById('checkAllHealthBtn');
        btn.disabled = true;
        btn.textContent = '检测中...';
        try {
          var res = await apiFetch('/health-check', { method: 'POST', body: {} });
          showToast(
            '检测完成：共检测 ' + res.checkedRoutes + ' 条规则，自动切换 ' +
            res.switchedRoutes + ' 条' + (res.unhealthyRoutes > 0 ? ('，不可用 ' + res.unhealthyRoutes + ' 条') : '')
          , res.unhealthyRoutes > 0);
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = '全量健康检测';
        }
      };

      document.getElementById('savePatrolConfigBtn').onclick = async function () {
        var sec = Number(document.getElementById('patrolIntervalSelect').value);
        try {
          await apiFetch('/health-check/config', { method: 'PUT', body: { interval_sec: sec } });
          currentPatrolInterval = sec;
          showToast(sec === 0 ? '已暂停自动健康巡检' : '健康巡检周期已更新');
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        }
      };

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
        if (!window.confirm('确认注销全部已登录会话（含当前浏览器）？')) return;
        await apiFetch('/logout-all', { method: 'POST' });
        closeModal();
        var sess = await apiFetch('/session');
        sessionRequiresTotp = Boolean(sess.totpRequired);
        showView('login');
        showToast('已注销全部登录会话');
      };

      document.getElementById('twitterStatsBtn').onclick = function () { openTwitterStatsModal('all'); };
      document.getElementById('refreshTwitterStatsBtn').onclick = function () { loadTwitterStats(); };
      document.getElementById('closeTwitterStatsModalBtn').onclick = function () {
        var dlg = document.getElementById('twitterStatsModal');
        if (dlg && dlg.open) dlg.close();
      };
      document.getElementById('twRouteFilterSelect').onchange = function () { loadTwitterStats(); };
      document.getElementById('twGroupSelect').onchange = function () { loadTwitterStats(); };
      document.getElementById('twSortSelect').onchange = function () { loadTwitterStats(); };
      var twSearchTimer = null;
      document.getElementById('twSearchInput').oninput = function () {
        clearTimeout(twSearchTimer);
        twSearchTimer = setTimeout(function () { loadTwitterStats(); }, 220);
      };
      document.getElementById('clearTwitterStatsBtn').onclick = async function () {
        var routeVal = document.getElementById('twRouteFilterSelect').value || 'all';
        var confirmMsg = routeVal === 'all'
          ? '确认清空全部路由路径下的推特来源统计记录？'
          : '确认清空当前所选路径下的推特来源统计记录？';
        if (!window.confirm(confirmMsg)) return;
        try {
          var body = routeVal === 'all'
            ? { clear_all: true }
            : { domain: routeVal.split('::')[0], slug: routeVal.split('::')[1] };
          await apiFetch('/stats/twitter-sources', { method: 'DELETE', body: body });
          showToast('已清空推特来源统计记录');
          await loadTwitterStats();
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        }
      };

      document.getElementById('domainsBtn').onclick = openDomainsModal;
      document.getElementById('manageDomainsShortcutBtn').onclick = openDomainsModal;
      document.getElementById('closeDomainsModalBtn').onclick = function () {
        var dlg = document.getElementById('domainsModal');
        if (dlg && dlg.open) dlg.close();
      };
      document.getElementById('copyServerIpBtn').onclick = function () {
        if (!serverPublicIp) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(serverPublicIp).then(function () {
            showToast('已复制服务器 IP: ' + serverPublicIp);
          });
        } else {
          window.prompt('请复制服务器 IP:', serverPublicIp);
        }
      };
      document.getElementById('addDomainForm').onsubmit = async function (e) {
        e.preventDefault();
        var domainVal = document.getElementById('newDomainInput').value.trim();
        var noteVal = document.getElementById('newDomainNoteInput').value.trim();
        var btn = document.getElementById('addDomainSubmitBtn');
        btn.disabled = true;
        try {
          await apiFetch('/domains', {
            method: 'POST',
            body: { domain: domainVal, note: noteVal }
          });
          document.getElementById('newDomainInput').value = '';
          document.getElementById('newDomainNoteInput').value = '';
          showToast('域名已添加，请配置 A 记录后点击「检测 / 签发 HTTPS」完成验证');
          await loadDomainsOnly();
          await loadLinks();
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
        }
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
          showToast('两步验证 (2FA) 已启用');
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
      document.getElementById('domainFilterSelect').onchange = renderTable;
      document.getElementById('healthFilterSelect').onchange = renderTable;
      document.getElementById('copyDomainSelect').onchange = function () {
        selectedCopyDomain = document.getElementById('copyDomainSelect').value;
        updateSlugPrefixPreview();
        renderTable();
      };
      document.getElementById('domainSelect').onchange = updateSlugPrefixPreview;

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
        var oldDomain = document.getElementById('editOldDomain').value;
        var domain = document.getElementById('domainSelect').value || '*';
        var slug = document.getElementById('slugInput').value.trim();
        var lines = document.getElementById('urlInput').value
          .split(LF)
          .map(function (s) { return s.trim(); })
          .filter(Boolean);

        var payload = {
          domain: domain,
          slug: slug,
          urls: lines,
          status_code: Number(document.getElementById('statusCodeSelect').value),
          note: document.getElementById('noteInput').value.trim(),
          twitter_bot_url: document.getElementById('twitterBotUrlInput').value.trim(),
          non_twitter_url: document.getElementById('nonTwitterUrlInput').value.trim(),
          smart_route: document.getElementById('smartRouteCheckbox').checked,
          wechat_tip: document.getElementById('wechatTipCheckbox').checked,
          locked: document.getElementById('lockLinkCheckbox').checked
        };
        var saveBtn = document.getElementById('saveLinkBtn');
        saveBtn.disabled = true;
        try {
          if (oldSlug) {
            payload.old_slug = oldSlug;
            payload.old_domain = oldDomain || '*';
            payload.reset_clicks = document.getElementById('resetClicksCheckbox').checked;
            await apiFetch('/links', { method: 'PUT', body: payload });
            showToast(lines.length > 1 ? '规则已更新，系统正在后台检测目标可用性' : '规则已更新');
          } else {
            await apiFetch('/links', { method: 'POST', body: payload });
            showToast(lines.length > 1 ? '规则已创建，系统正在后台检测目标可用性' : '规则已创建');
          }
          closeModal();
          await loadLinks();
          if (lines.length > 1) {
            setTimeout(loadLinks, 2200);
          }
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

  function mergeIncomingQuery(targetUrlStr, incomingSearchParams) {
    if (!incomingSearchParams) return targetUrlStr;
    let hasIncoming = false;
    for (const _ of incomingSearchParams.keys()) {
      hasIncoming = true;
      break;
    }
    if (!hasIncoming) return targetUrlStr;

    try {
      const u = new URL(targetUrlStr);
      for (const [k, v] of incomingSearchParams.entries()) {
        if (!u.searchParams.has(k)) {
          u.searchParams.append(k, v);
        }
      }
      return u.toString();
    } catch {
      return targetUrlStr;
    }
  }

  function isWechatOrQqInApp(ua) {
    if (!ua) return false;
    return /MicroMessenger\/| QQ\/|V1_AND_SQ_|V1_IPH_SQ_/i.test(String(ua));
  }

  function isTwitterBot(ua) {
    if (!ua) return false;
    return /Twitterbot/i.test(String(ua));
  }

  function extractTwitterSourceInfo(ua, referer) {
    const cleanUa = String(ua || '').trim();
    if (isTwitterBot(cleanUa)) return null;

    const cleanRef = String(referer || '').trim();
    if (cleanRef) {
      if (/^android-app:\/\/com\.twitter\.android(?:\/|$)/i.test(cleanRef)) {
        return { url: 'android-app://com.twitter.android/', type: 'app' };
      }
      try {
        const refUrl = new URL(cleanRef);
        if (refUrl.protocol === 'https:' || refUrl.protocol === 'http:') {
          const host = refUrl.hostname.toLowerCase();
          if (host === 't.co') {
            const cleanPath = refUrl.pathname.replace(/\/+$/, '');
            const mTco = cleanPath.match(/^\/([A-Za-z0-9_-]{1,64})$/);
            if (mTco) {
              return { url: `https://t.co/${mTco[1]}`, type: 'tco_link' };
            }
            return { url: 'https://t.co/', type: 'tco_origin' };
          }
          if (
            host === 'x.com' ||
            host.endsWith('.x.com') ||
            host === 'twitter.com' ||
            host.endsWith('.twitter.com')
          ) {
            const cleanPath = refUrl.pathname.replace(/\/+$/, '');
            const mWebStatus = cleanPath.match(/^\/i\/(?:web\/)?status\/(\d{1,30})(?:\/|$)/i);
            if (mWebStatus) {
              return { url: `https://x.com/i/web/status/${mWebStatus[1]}`, type: 'post' };
            }
            const mUserStatus = cleanPath.match(/^\/([A-Za-z0-9_]{1,30})\/status\/(\d{1,30})(?:\/|$)/i);
            if (mUserStatus) {
              return {
                url: `https://x.com/${mUserStatus[1].toLowerCase()}/status/${mUserStatus[2]}`,
                type: 'post',
              };
            }
            const normalizedPath = cleanPath ? cleanPath.slice(0, 260) : '/';
            return { url: `https://x.com${normalizedPath}`.slice(0, 300), type: 'x_page' };
          }
        }
      } catch {
        // 忽略格式异常的 Referer
      }
    }

    if (cleanUa) {
      if (/Twitter for iPhone|Twitter for iPad|TwitterIpad/i.test(cleanUa)) {
        return { url: 'app://twitter-ios', type: 'app' };
      }
      if (/TwitterAndroid/i.test(cleanUa)) {
        return { url: 'app://twitter-android', type: 'app' };
      }
      if (/\bTwitter\/\d/i.test(cleanUa)) {
        return { url: 'app://x-client', type: 'app' };
      }
    }

    return null;
  }

  function isFromTwitterTraffic(ua, referer) {
    return Boolean(extractTwitterSourceInfo(ua, referer));
  }

  const KNOWN_BOT_UA_RE =
    /(?:googlebot|adsbot-google|mediapartners-google|google-inspectiontool|storebot-google|bingbot|bingpreview|msnbot|adidxbot|baiduspider|sogou|360spider|yisouspider|bytespider|petalbot|shenmaspider|yandexbot|duckduckbot|applebot|slurp|naverbot|yeti\/|seznambot|twitterbot|facebookexternalhit|facebot|meta-externalagent|meta-externalfetcher|telegrambot|discordbot|slackbot|slack-imgproxy|linkedinbot|pinterestbot|line-poker|redditbot|skypeuripreview|kakaotalk-scrap|dingtalkbot|larkurlpreview|quora link preview|vkshare|embedly|gptbot|oai-searchbot|chatgpt-user|claudebot|claude-web|anthropic-ai|perplexitybot|ccbot|amazonbot|cohere-ai|ahrefsbot|semrushbot|mj12bot|dotbot|blexbot|dataforseobot|screaming frog|archive\.org_bot|ia_archiver|uptimerobot|pingdom|statuscake|better uptime|site24x7|datadog|newrelicpinger|gtmetrix|headlesschrome|phantomjs|playwright|puppeteer|lighthouse|curl\/|wget\/|httpie\/|postmanruntime\/|insomnia\/|go-http-client|python-requests|python-urllib|aiohttp|httpx\/|urllib3|libwww-perl|scrapy|axios\/|node-fetch|undici|apache-httpclient|^whatsapp\/|\b(?:bot|spider|crawler|scraper|archiver)\b)/i;

  function isAutomatedBot(ua, reqHeaders = null) {
    const cleanUa = String(ua || '').trim();
    if (!cleanUa) return true;
    if (KNOWN_BOT_UA_RE.test(cleanUa)) return true;
    if (reqHeaders) {
      const purpose = `${reqHeaders.purpose || ''} ${reqHeaders['sec-purpose'] || ''}`.toLowerCase();
      if (purpose.includes('prefetch') || purpose.includes('preview')) return true;
    }
    return false;
  }

  function sendWechatGuideHtml(res, currentUrl) {
    const nonce = crypto.randomBytes(16).toString('base64');
    const safeUrlJson = JSON.stringify(currentUrl).replace(/</g, '\\u003c');
    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>请在浏览器中打开</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      background: #0f172a;
      color: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      padding: 20px;
      display: flex;
      flex-direction: column;
      align-items: center;
    }
    .arrow-bar {
      width: 100%;
      text-align: right;
      padding: 4px 12px 18px;
      font-size: 16px;
      font-weight: 600;
      color: #38bdf8;
    }
    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 16px;
      max-width: 420px;
      width: 100%;
      padding: 28px 24px;
      margin-top: 12px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.3);
    }
    h1 { font-size: 20px; margin-bottom: 14px; color: #fff; }
    .step {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
      font-size: 15px;
      color: #cbd5e1;
      line-height: 1.5;
    }
    .num {
      width: 26px;
      height: 26px;
      border-radius: 50%;
      background: #2563eb;
      color: #fff;
      font-weight: 700;
      font-size: 13px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .copy-btn {
      margin-top: 16px;
      width: 100%;
      padding: 11px 16px;
      border-radius: 10px;
      border: none;
      background: #2563eb;
      color: #fff;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
    }
    .tip { margin-top: 10px; font-size: 12px; color: #94a3b8; text-align: center; }
  </style>
</head>
<body>
  <div class="arrow-bar">请点击右上角菜单选择浏览器打开</div>
  <div class="card">
    <h1>请使用系统浏览器访问</h1>
    <div class="step"><span class="num">1</span><span>点击页面右上角 <strong>···</strong> 菜单按钮</span></div>
    <div class="step"><span class="num">2</span><span>选择 <strong>「在默认浏览器中打开」</strong> 以继续访问</span></div>
    <button id="copyUrlBtn" class="copy-btn" type="button">复制链接地址</button>
    <div id="copyTip" class="tip"></div>
  </div>
  <script nonce="${nonce}">
    (function () {
      var target = ${safeUrlJson};
      document.getElementById('copyUrlBtn').onclick = function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(target).then(function () {
            document.getElementById('copyTip').textContent = '链接已复制，请粘贴至系统浏览器访问。';
          }).catch(function () {
            window.prompt('请手动复制链接:', target);
          });
        } else {
          window.prompt('请手动复制链接:', target);
        }
      };
    })();
  </script>
</body>
</html>`;

    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`,
    });
    res.end(html);
  }

  function sendSmartRouteHtml(res, candidateUrls) {
    const nonce = crypto.randomBytes(16).toString('base64');
    const safeCandidatesJson = JSON.stringify(candidateUrls).replace(/</g, '\\u003c');
    const primaryEscaped = escapeHtml(candidateUrls[0]);

    // 为前 4 条候选线路生成 DNS 预解析与预连接标签，进一步压缩浏览器首次握手耗时
    const preconnectTags = candidateUrls
      .slice(0, 4)
      .map((u) => {
        try {
          const ori = escapeHtml(new URL(u).origin);
          return `<link rel="dns-prefetch" href="${ori}" /><link rel="preconnect" href="${ori}" crossorigin />`;
        } catch {
          return '';
        }
      })
      .join('');

    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  ${preconnectTags}
  <noscript><meta http-equiv="refresh" content="0;url=${primaryEscaped}" /></noscript>
  <title>正在跳转</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background: #f5f7fa;
      color: #334155;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .hidden { display: none !important; }
    .spinner {
      width: 30px;
      height: 30px;
      border: 2.5px solid #e2e8f0;
      border-top-color: #1d4ed8;
      border-radius: 50%;
      animation: spin 0.7s linear infinite;
      margin-bottom: 14px;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .status-txt { font-size: 14px; color: #475569; }
    .manual-box {
      margin-top: 22px;
      max-width: 360px;
      width: 100%;
      text-align: center;
    }
    .manual-tip { font-size: 12px; color: #64748b; margin-bottom: 10px; }
    .line-btn {
      display: block;
      width: 100%;
      padding: 10px 14px;
      margin-bottom: 8px;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      color: #1d4ed8;
      text-decoration: none;
      font-size: 14px;
      font-weight: 500;
    }
  </style>
</head>
<body>
  <div id="loadingBox" class="hidden" style="display:flex;flex-direction:column;align-items:center;">
    <div class="spinner"></div>
    <div class="status-txt">正在检测可用线路，请稍候...</div>
  </div>
  <div id="manualLines" class="manual-box hidden">
    <div class="manual-tip">若页面未自动跳转，请选择以下线路访问：</div>
    <div id="lineBtns"></div>
  </div>
  <script nonce="${nonce}">
    (function () {
      var urls = ${safeCandidatesJson};
      var jumped = false;
      function go(target) {
        if (jumped) return;
        jumped = true;
        window.location.replace(target);
      }
      if (!urls || urls.length === 0) return;
      if (urls.length === 1 || typeof window.fetch !== 'function' || typeof window.AbortController !== 'function') {
        go(urls[0]);
        return;
      }

      // 仅当测速超过 350ms 才展示加载动画（快速网络下无白屏闪烁直达）
      setTimeout(function () {
        if (!jumped) document.getElementById('loadingBox').classList.remove('hidden');
      }, 350);

      // 弱网超过 1.2 秒显示手动直达按钮兜底
      var listEl = document.getElementById('lineBtns');
      var pool = urls.slice(0, 6);
      pool.forEach(function (u, idx) {
        var a = document.createElement('a');
        a.className = 'line-btn';
        a.href = u;
        a.rel = 'noopener noreferrer';
        a.textContent = '访问线路 ' + (idx + 1);
        listEl.appendChild(a);
      });
      setTimeout(function () {
        if (!jumped) document.getElementById('manualLines').classList.remove('hidden');
      }, 1200);

      // 3 秒总超时硬兜底，确保绝不卡页面
      var fallbackTimer = setTimeout(function () {
        go(urls[0]);
      }, 3000);

      var controllers = [];
      var failed = 0;

      pool.forEach(function (u) {
        var ctrl = new AbortController();
        controllers.push(ctrl);
        fetch(u, {
          method: 'GET',
          mode: 'no-cors',
          cache: 'no-store',
          credentials: 'omit',
          redirect: 'follow',
          signal: ctrl.signal
        }).then(function () {
          if (jumped) return;
          clearTimeout(fallbackTimer);
          controllers.forEach(function (c) {
            try { c.abort(); } catch (e) {}
          });
          go(u);
        }).catch(function () {
          failed++;
          if (!jumped && failed >= pool.length) {
            clearTimeout(fallbackTimer);
            go(urls[0]);
          }
        });
      });
    })();
  </script>
</body>
</html>`;

    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src https: http:; img-src 'self' data: https: http:; base-uri 'none'; frame-ancestors 'none'`,
    });
    res.end(html);
  }

  function recordUniqueIpClick(domain, slug, clientIp, userAgent = '', reqHeaders = null) {
    if (isAutomatedBot(userAgent, reqHeaders)) return;
    try {
      const nowIso = new Date().toISOString();
      const ipHash = hashClickIp(clientIp);
      const dedupInfo = stmts.insertClickIp.run(domain, slug, ipHash);
      if (Number(dedupInfo.changes) > 0) {
        stmts.recordClick.run(nowIso, domain, slug);
        const refererHeader = reqHeaders ? String(reqHeaders.referer || '') : '';
        const twitterSrc = extractTwitterSourceInfo(userAgent, refererHeader);
        if (twitterSrc) {
          stmts.upsertTwitterSource.run(domain, slug, twitterSrc.url, twitterSrc.type, nowIso);
        }
      } else {
        stmts.touchLastAccessed.run(nowIso, domain, slug);
      }
    } catch (err) {
      console.error('Failed to record click:', err);
    }
  }

  // ==========================================================================
  // 主 HTTP 请求分发器
  // ==========================================================================

  async function handler(req, res) {
    try {
      const ctx = getRequestContext(req);
      const pathname = ctx.parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      if (pathname === '/__internal/allow-domain') {
        return handleInternalAllowDomain(req, res, ctx);
      }

      if (pathname === '/healthz') {
        return sendJson(res, 200, { status: 'ok' });
      }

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

      if (pathname === adminPath || pathname === adminPath + '/') {
        if (!isAdminIpAllowed(ctx)) {
          return sendLandingOr404(res, { host: ctx.host, isRoot: false, slug: pathname.slice(1) });
        }
        return sendAdminHtml(res);
      }

      if (pathname === '/favicon.ico') {
        res.writeHead(204, { 'Cache-Control': 'public, max-age=86400' });
        return res.end();
      }
      if (pathname === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('User-agent: *\nDisallow:\n');
      }

      let slug = '@';
      if (pathname !== '/') {
        try {
          slug = stripInvisibleChars(decodeURIComponent(pathname)).replace(/^\/+|\/+$/g, '') || '@';
        } catch {
          slug = pathname.replace(/^\/+|\/+$/g, '') || '@';
        }
      }

      const reqDomain = ctx.parsedUrl.hostname.toLowerCase();
      const domainRecord = stmts.getDomain.get(reqDomain);
      if (domainRecord && Number(domainRecord.enabled) === 0) {
        return sendLandingOr404(res, {
          host: ctx.host,
          isRoot: false,
          slug,
        });
      }

      // 多域名路由匹配：优先命中该自定义域名专属规则，未配置专属规则时回退至全部域名通用 (*) 规则
      let link = normalizeRow(stmts.getByKey.get(reqDomain, slug));
      if (!link) {
        link = normalizeRow(stmts.getByKey.get('*', slug));
      }

      if (!link || !link.enabled) {
        return sendLandingOr404(res, {
          host: ctx.host,
          isRoot: slug === '@',
          slug,
        });
      }

      // 0. 若配置了 X / Twitter 爬虫专用 302 地址，且访问者为 Twitterbot 抓取卡片爬虫，
      //    单独返回 302 跳转至指定卡片展示域名（支持 GET/HEAD，不走测速/微信引导页，且不计入点击统计）
      if (link.twitter_bot_url && isTwitterBot(ctx.userAgent)) {
        const botTarget = mergeIncomingQuery(link.twitter_bot_url, ctx.parsedUrl.searchParams);
        let safeBotLocation = botTarget;
        try {
          safeBotLocation = new URL(botTarget).toString();
        } catch {
          safeBotLocation = encodeURI(botTarget);
        }
        res.writeHead(302, {
          Location: safeBotLocation,
          'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
          Vary: 'Referer, User-Agent',
          'Referrer-Policy': 'no-referrer',
        });
        res.end();
        return;
      }

      // 0.5 按来源分流：若配置了非 X / Twitter 来源跳转地址，直接打开或非推特来源访问时 302 分流且不计入点击数
      if (link.non_twitter_url) {
        const refererHeader = String(req.headers.referer || '');
        if (!isFromTwitterTraffic(ctx.userAgent, refererHeader)) {
          const fallbackTarget = mergeIncomingQuery(link.non_twitter_url, ctx.parsedUrl.searchParams);
          let safeFallbackLocation = fallbackTarget;
          try {
            safeFallbackLocation = new URL(fallbackTarget).toString();
          } catch {
            safeFallbackLocation = encodeURI(fallbackTarget);
          }
          res.writeHead(302, {
            Location: safeFallbackLocation,
            'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
            Vary: 'Referer, User-Agent',
            'X-Robots-Tag': 'noindex',
            'Referrer-Policy': 'no-referrer',
          });
          res.end();
          return;
        }
      }

      // 1. 若开启了微信/QQ 防拦提示，且当前访客处于微信或 QQ 聊天内置浏览器中，展示右上角浏览器打开引导
      if (method === 'GET' && link.wechat_tip && isWechatOrQqInApp(ctx.userAgent)) {
        sendWechatGuideHtml(res, ctx.parsedUrl.toString());
        recordUniqueIpClick(link.domain, link.slug, ctx.clientIp, ctx.userAgent, req.headers);
        return;
      }

      // 2. 若配置了多个候选网址、开启了客户端极速选线且请求来自真实浏览器 (Accept: text/html)，
      //    下发排除已知死链后的候选池，由访客手机浏览器在当地网络并发测速选最快可用节点直达（自动绕过地区被墙域名）
      const acceptHeader = String(req.headers.accept || '').toLowerCase();
      if (method === 'GET' && link.smart_route && link.targets.length > 1 && acceptHeader.includes('text/html')) {
        let alivePool = link.targets.filter((t) => t.healthy !== false).map((t) => t.url);
        if (alivePool.length === 0) {
          alivePool = link.targets.map((t) => t.url);
        }
        // 确保服务端首选的 link.url 排在首位作为兜底基准
        const ordered = [link.url, ...alivePool.filter((u) => u !== link.url)].map((u) =>
          mergeIncomingQuery(u, ctx.parsedUrl.searchParams)
        );
        if (ordered.length > 1) {
          sendSmartRouteHtml(res, ordered);
          recordUniqueIpClick(link.domain, link.slug, ctx.clientIp, ctx.userAgent, req.headers);
          return;
        }
      }

      // 3. 单链接或常规 HTTP 302 / 301 直接跳转（并自动合并透传额外访问参数）
      const mergedUrl = mergeIncomingQuery(link.url, ctx.parsedUrl.searchParams);
      let safeLocation = mergedUrl;
      try {
        safeLocation = new URL(mergedUrl).toString();
      } catch {
        safeLocation = encodeURI(mergedUrl);
      }

      const hasSourceSplit = Boolean(link.non_twitter_url);
      const statusCode = !hasSourceSplit && link.status_code === 301 ? 301 : 302;
      const cacheControl =
        statusCode === 302
          ? 'no-store, no-cache, must-revalidate, max-age=0'
          : 'private, max-age=0, must-revalidate';

      const redirectHeaders = {
        Location: safeLocation,
        'Cache-Control': cacheControl,
        'X-Robots-Tag': 'noindex',
        'Referrer-Policy': 'no-referrer',
      };
      if (hasSourceSplit) {
        redirectHeaders.Vary = 'Referer, User-Agent';
      } else if (link.twitter_bot_url) {
        redirectHeaders.Vary = 'User-Agent';
      }

      res.writeHead(statusCode, redirectHeaders);
      res.end();

      if (method === 'GET') {
        recordUniqueIpClick(link.domain, link.slug, ctx.clientIp, ctx.userAgent, req.headers);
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
    runHealthPatrol,
    close() {
      isClosed = true;
      shutdownAbort.abort();
      if (patrolTimer) {
        clearInterval(patrolTimer);
        patrolTimer = null;
      }
      db.close();
    },
  };
}
