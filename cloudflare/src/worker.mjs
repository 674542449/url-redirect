/**
 * Cloudflare Workers + D1 无服务器版自定义域名短链接与路由跳转系统
 *
 * 核心能力：
 * 1. 0 服务器、0 源站 IP 暴露、全球边缘节点毫秒级跳转，天然享受 Cloudflare Edge HTTPS
 * 2. D1 持久化存储 + 极致省写入设计：ctx.waitUntil 异步记点，同一 IP 重复点击 0 次 UPDATE 写库，
 *    爬虫/404/HEAD 0 写库，大幅节省 D1 写入行数
 * 3. 多自定义域名绑定与优先路由（可选接 CF API 自动绑域）、X / Twitter 爬虫 (Twitterbot) 单独 302 跳转、
 *    多候选备用池 Cron 自动巡检故障切换（乐观锁）、客户端并发测速选线、微信/QQ 防拦引导、附加参数透传
 * 4. 军工级防入侵：隐蔽后台路径、强密码熔断 + Web Crypto PBKDF2-SHA256、D1 全球分布式 IP 防爆破锁定、
 *    纯 Web Crypto RFC 6238 TOTP 两步验证 (2FA) 防重放、单条防篡改锁与全量审计日志
 */

import {
  renderAdminHtmlResponse,
  renderLandingOr404,
  renderSmartRouteResponse,
  renderWechatGuideResponse,
} from './ui.mjs';

const MAX_JSON_BODY_BYTES = 1024 * 1024;
const MAX_LOGIN_BODY_BYTES = 4 * 1024;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_SESSIONS = 20;
const MAX_AUDIT_LOGS = 500;
const MAX_CANDIDATE_URLS = 30;
const MAX_CUSTOM_DOMAINS = 200;
const DEFAULT_PATROL_INTERVAL_SEC = 180;
const DEFAULT_PROBE_TIMEOUT_MS = 6000;
const MAX_URLS_PER_PATROL = 20;
const PROBE_CONCURRENCY = 4;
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

const textEncoder = new TextEncoder();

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

function isIpv4Literal(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isIpLiteral(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (isIpv4Literal(clean)) return true;
  if (clean.includes(':') && /^[0-9a-fA-F:.]+$/.test(clean)) return true;
  return false;
}

function isPrivateOrReservedHost(host) {
  const clean = normalizeIp(String(host || '').replace(/^\[|\]$/g, '')).toLowerCase();
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.arpa') ||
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
  const m100 = clean.match(/^100\.(\d+)\./);
  if (m100) {
    const second = Number(m100[1]);
    if (second >= 64 && second <= 127) return true;
  }
  const m172 = clean.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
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
  if (isIpLiteral(domain)) {
    return { ok: false, error: '请填写域名，不能直接绑定 IP 地址' };
  }
  if (isPrivateOrReservedHost(domain)) {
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

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomBytes(len) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return arr;
}

function constantTimeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256Hex(str) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(String(str)));
  return bytesToHex(new Uint8Array(digest));
}

async function pbkdf2Derive(password, saltBytes, iterations = 10_000) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return new Uint8Array(bits);
}

// ============================================================================
// 纯 Web Crypto RFC 4648 Base32 & RFC 6238 TOTP 动态口令
// ============================================================================

export function generateTotpSecret(byteLength = 20) {
  const bytes = randomBytes(byteLength);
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
  if (!clean) return new Uint8Array(0);

  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) throw new Error('无效的 Base32 密钥字符');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function computeTotpCode(secretBase32, step) {
  const keyBytes = base32Decode(secretBase32);
  if (keyBytes.length < 10) throw new Error('TOTP 密钥长度过短');
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setBigInt64(0, BigInt(step), false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, '0');
}

export async function verifyTotpToken(secretBase32, rawCode, nowMs = Date.now(), lastUsedStep = -1) {
  const code = String(rawCode || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(code)) return { valid: false };

  let keyCheck;
  try {
    keyCheck = base32Decode(secretBase32);
  } catch {
    return { valid: false };
  }
  if (keyCheck.length < 10) return { valid: false };

  const codeBytes = textEncoder.encode(code);
  const currentStep = Math.floor(nowMs / 1000 / 30);
  for (const offset of [0, -1, 1]) {
    const step = currentStep + offset;
    const expected = await computeTotpCode(secretBase32, step);
    if (constantTimeEqualBytes(codeBytes, textEncoder.encode(expected))) {
      if (step <= lastUsedStep) return { valid: false, replayed: true };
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

function isWechatOrQqInApp(ua) {
  if (!ua) return false;
  return /MicroMessenger\/| QQ\/|V1_AND_SQ_|V1_IPH_SQ_/i.test(String(ua));
}

function isTwitterBot(ua) {
  if (!ua) return false;
  return /Twitterbot/i.test(String(ua));
}

export function extractTwitterSourceInfo(ua, referer) {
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

export function isFromTwitterTraffic(ua, referer) {
  return Boolean(extractTwitterSourceInfo(ua, referer));
}

const KNOWN_BOT_UA_RE =
  /(?:googlebot|adsbot-google|mediapartners-google|google-inspectiontool|storebot-google|bingbot|bingpreview|msnbot|adidxbot|baiduspider|sogou|360spider|yisouspider|bytespider|petalbot|shenmaspider|yandexbot|duckduckbot|applebot|slurp|naverbot|yeti\/|seznambot|twitterbot|facebookexternalhit|facebot|meta-externalagent|meta-externalfetcher|telegrambot|discordbot|slackbot|slack-imgproxy|linkedinbot|pinterestbot|line-poker|redditbot|skypeuripreview|kakaotalk-scrap|dingtalkbot|larkurlpreview|quora link preview|vkshare|embedly|gptbot|oai-searchbot|chatgpt-user|claudebot|claude-web|anthropic-ai|perplexitybot|ccbot|amazonbot|cohere-ai|ahrefsbot|semrushbot|mj12bot|dotbot|blexbot|dataforseobot|screaming frog|archive\.org_bot|ia_archiver|uptimerobot|pingdom|statuscake|better uptime|site24x7|datadog|newrelicpinger|gtmetrix|headlesschrome|phantomjs|playwright|puppeteer|lighthouse|curl\/|wget\/|httpie\/|postmanruntime\/|insomnia\/|go-http-client|python-requests|python-urllib|aiohttp|httpx\/|urllib3|libwww-perl|scrapy|axios\/|node-fetch|undici|apache-httpclient|^whatsapp\/|\b(?:bot|spider|crawler|scraper|archiver)\b)/i;

export function isAutomatedBot(ua, request = null) {
  const cleanUa = String(ua || '').trim();
  // 空 UA 几乎全部来自扫描器/采集脚本，不计入真人点击
  if (!cleanUa) return true;
  if (KNOWN_BOT_UA_RE.test(cleanUa)) return true;

  if (request) {
    // 浏览器静默预加载/预览抓取，并非用户真实点击进入
    const purpose = `${request.headers.get('purpose') || ''} ${request.headers.get('sec-purpose') || ''}`.toLowerCase();
    if (purpose.includes('prefetch') || purpose.includes('preview')) return true;
    // Cloudflare 边缘原生识别的已验证爬虫
    if (request.cf && request.cf.botManagement && request.cf.botManagement.verifiedBot === true) {
      return true;
    }
  }
  return false;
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

// ============================================================================
// 边缘目标链接存活探测（防 SSRF、零文件流下载截断、防抖重试）
// ============================================================================

function summarizeProbeError(err) {
  const name = (err && err.name) || '';
  const msg = String((err && err.message) || '');
  if (name === 'TimeoutError' || name === 'AbortError' || msg.includes('timeout')) {
    return '连接超时';
  }
  if (msg.includes('DNS') || msg.includes('ENOTFOUND')) {
    return '域名无法解析';
  }
  if (msg.includes('reset') || msg.includes('ECONNRESET')) {
    return '连接被重置';
  }
  if (msg.includes('certificate') || msg.includes('SSL') || msg.includes('TLS')) {
    return 'SSL 证书异常';
  }
  return msg ? msg.slice(0, 48) : '网络不可达';
}

export async function probeUrlHealth(
  rawUrl,
  { timeoutMs = DEFAULT_PROBE_TIMEOUT_MS, allowPrivate = false, fetchImpl = fetch } = {}
) {
  const startAt = Date.now();
  let currentUrl = rawUrl;
  const maxHops = 3;

  try {
    for (let hop = 0; hop <= maxHops; hop++) {
      const parsed = new URL(currentUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
          healthy: true,
          statusText: `跳转应用协议 (${parsed.protocol.replace(':', '')})`,
          latencyMs: Date.now() - startAt,
        };
      }
      if (!allowPrivate && isPrivateOrReservedHost(parsed.hostname)) {
        return { healthy: false, statusText: '禁止探测内网保留主机', latencyMs: null };
      }

      const res = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      });

      if (res.body) {
        res.body.cancel().catch(() => {});
      }

      const code = res.status;
      if (code >= 300 && code < 400) {
        const loc = res.headers.get('location');
        if (!loc || hop === maxHops) {
          return { healthy: true, statusText: `HTTP ${code}`, latencyMs: Date.now() - startAt };
        }
        try {
          currentUrl = new URL(loc, currentUrl).toString();
          continue;
        } catch {
          return { healthy: false, statusText: `HTTP ${code} (跳转格式异常)`, latencyMs: Date.now() - startAt };
        }
      }

      const latencyMs = Date.now() - startAt;
      if (code >= 200 && code < 400) {
        return { healthy: true, statusText: `HTTP ${code} (${latencyMs}ms)`, latencyMs };
      }
      return { healthy: false, statusText: `HTTP ${code} 异常`, latencyMs };
    }
    return { healthy: true, statusText: 'HTTP 302', latencyMs: Date.now() - startAt };
  } catch (err) {
    return {
      healthy: false,
      statusText: summarizeProbeError(err),
      latencyMs: null,
    };
  }
}

// ============================================================================
// Worker 核心控制器工厂（方便生产运行与本地 D1 模拟全量单元测试）
// ============================================================================

export function createWorkerHandler(testOptions = {}) {
  const fetchImpl = testOptions.fetchImpl || fetch;
  const allowPrivateHealthCheck = Boolean(testOptions.allowPrivateHealthCheck);
  // 10,000 次 PBKDF2-SHA256 耗时 < 0.5ms，彻底避免 CF Workers 免费版 10ms CPU 超时 (Error 1102)，配合 D1 分布式 5 次锁定防爆破
  const pbkdf2Iterations = Number(testOptions.pbkdf2Iterations) || 10_000;
  const maxLoginAttempts = Number(testOptions.maxLoginAttempts) || 5;
  const loginLockoutMs = Number(testOptions.loginLockoutMs) || 15 * 60 * 1000;
  const probeTimeoutMs = Number(testOptions.probeTimeoutMs) || DEFAULT_PROBE_TIMEOUT_MS;
  const maxUrlsPerPatrol = Number(testOptions.maxUrlsPerPatrol) || MAX_URLS_PER_PATROL;

  // 缓存同一密码在当前 Worker Isolate 内的 PBKDF2 衍生结果与盐值（冷启动仅算一次）
  let cachedPwSource = null;
  let cachedPwSalt = null;
  let cachedPwHash = null;
  let cachedPwFingerprint = '';
  let clickIpSaltCache = null;
  let bootstrappedFor = null;
  let usageAnalyticsCache = null;

  const CF_FREE_LIMITS = {
    workersRequestsDaily: 100_000,
    d1RowsReadDaily: 5_000_000,
    d1RowsWrittenDaily: 100_000,
    d1StorageBytes: 500 * 1024 * 1024,
  };
  const USAGE_CACHE_TTL_MS = 60 * 1000;

  function parseEnvConfig(env) {
    const rawPassword = String(env.ADMIN_PASSWORD || '').trim();
    const passwordConfigured = isStrongAdminPassword(rawPassword);

    const rawAdminPath = String(env.ADMIN_PATH || '/admin').trim();
    const cleanAdmin = '/' + rawAdminPath.replace(/^\/+|\/+$/g, '');
    const adminPath = cleanAdmin === '/' ? '/admin' : cleanAdmin;
    const apiPrefix = `${adminPath}/api/`;

    const envTotpSecret = String(env.ADMIN_TOTP_SECRET || '')
      .trim()
      .replace(/\s+/g, '')
      .toUpperCase();
    const reset2faFlag = String(env.RESET_2FA || '').toLowerCase() === 'true';

    const rawIpAllowlist = String(env.ADMIN_IP_ALLOWLIST || '').trim();
    const ipAllowlist = rawIpAllowlist
      ? new Set(rawIpAllowlist.split(',').map((s) => normalizeIp(s)).filter(Boolean))
      : null;

    const rawPrimaryDomains = String(env.PRIMARY_DOMAINS || '').trim();
    const primaryDomainsList = rawPrimaryDomains
      ? rawPrimaryDomains
          .split(',')
          .map((d) => normalizeAndValidateDomain(d, { allowWildcard: false }))
          .filter((r) => r.ok)
          .map((r) => r.domain)
      : [];

    const cfApiToken = String(env.CF_API_TOKEN || '').trim();
    const cfAnalyticsToken = String(env.CF_ANALYTICS_TOKEN || '').trim();
    const cfAccountId = String(env.CF_ACCOUNT_ID || '').trim();
    const cfWorkerName = String(env.CF_WORKER_NAME || 'url-redirect').trim();
    const cfD1DatabaseId = String(env.CF_D1_DATABASE_ID || '').trim();

    return {
      rawPassword,
      passwordConfigured,
      adminPath,
      apiPrefix,
      envTotpSecret,
      reset2faFlag,
      ipAllowlist,
      primaryDomainsList,
      defaultPatrolSec:
        env.HEALTH_CHECK_INTERVAL_SEC !== undefined
          ? Math.max(0, Number(env.HEALTH_CHECK_INTERVAL_SEC) || 0)
          : DEFAULT_PATROL_INTERVAL_SEC,
      cfApiToken,
      cfAnalyticsToken,
      cfAccountId,
      cfWorkerName,
      cfD1DatabaseId,
      cfAutoBindEnabled: Boolean(cfApiToken && cfAccountId),
    };
  }

  async function ensurePasswordMaterial(cfg) {
    if (!cfg.passwordConfigured) {
      return { hash: null, salt: null, fingerprint: '' };
    }
    if (cachedPwSource === cfg.rawPassword && cachedPwHash && cachedPwSalt) {
      return { hash: cachedPwHash, salt: cachedPwSalt, fingerprint: cachedPwFingerprint };
    }
    const salt = randomBytes(16);
    const hash = await pbkdf2Derive(cfg.rawPassword, salt, pbkdf2Iterations);
    const fp = (await sha256Hex('shortlink-pw-fp-v1::' + cfg.rawPassword)).slice(0, 32);
    cachedPwSource = cfg.rawPassword;
    cachedPwSalt = salt;
    cachedPwHash = hash;
    cachedPwFingerprint = fp;
    return { hash, salt, fingerprint: fp };
  }

  async function verifyPassword(cfg, input) {
    if (!cfg.passwordConfigured || typeof input !== 'string') return false;
    if (input.length === 0 || input.length > 256) return false;
    const mat = await ensurePasswordMaterial(cfg);
    if (!mat.hash || !mat.salt) return false;
    const derived = await pbkdf2Derive(input, mat.salt, pbkdf2Iterations);
    return constantTimeEqualBytes(derived, mat.hash);
  }

  async function ensureBootstrap(db, cfg) {
    const key = cfg.primaryDomainsList.join(',') + '|' + String(cfg.reset2faFlag);
    if (bootstrappedFor === key) return;

    // 幂等兼容已有 D1 数据库，自动补齐新增列与推特来源统计表
    const linkCols = await db.prepare('PRAGMA table_info(links)').all();
    const colNames = new Set((linkCols.results || []).map((c) => String(c.name || '').toLowerCase()));
    if (colNames.size > 0 && !colNames.has('non_twitter_url')) {
      try {
        await db.prepare("ALTER TABLE links ADD COLUMN non_twitter_url TEXT NOT NULL DEFAULT ''").run();
      } catch (err) {
        if (!/duplicate column/i.test(String(err && err.message))) throw err;
      }
    }
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS link_twitter_sources (
          domain TEXT NOT NULL DEFAULT '*',
          slug TEXT NOT NULL,
          source_url TEXT NOT NULL,
          source_type TEXT NOT NULL DEFAULT 'x_page',
          clicks INTEGER NOT NULL DEFAULT 0,
          last_accessed_at TEXT,
          PRIMARY KEY (domain, slug, source_url)
        ) WITHOUT ROWID`
      )
      .run();
    await db
      .prepare('CREATE INDEX IF NOT EXISTS idx_link_twitter_sources_clicks ON link_twitter_sources(clicks DESC)')
      .run();

    if (cfg.primaryDomainsList.length > 0) {
      const now = new Date().toISOString();
      for (const d of cfg.primaryDomainsList) {
        await db
          .prepare(
            `INSERT INTO custom_domains (domain, enabled, is_primary, note, https_status, https_checked_at, cf_domain_id, created_at)
             VALUES (?, 1, 1, '主域名', 'active', ?, '', ?)
             ON CONFLICT(domain) DO UPDATE SET is_primary = 1, enabled = 1`
          )
          .bind(d, now, now)
          .run();
      }
    }

    if (cfg.reset2faFlag) {
      await db.prepare("DELETE FROM settings WHERE key IN ('totp_secret','totp_pending_secret','totp_last_step')").run();
    }

    bootstrappedFor = key;
  }

  async function getClickIpSalt(db) {
    if (clickIpSaltCache) return clickIpSaltCache;
    const row = await db.prepare("SELECT value FROM settings WHERE key = 'click_ip_salt'").first();
    if (row && row.value) {
      clickIpSaltCache = String(row.value);
      return clickIpSaltCache;
    }
    const generated = bytesToHex(randomBytes(16));
    await db
      .prepare("INSERT OR IGNORE INTO settings (key, value) VALUES ('click_ip_salt', ?)")
      .bind(generated)
      .run();
    const reread = await db.prepare("SELECT value FROM settings WHERE key = 'click_ip_salt'").first();
    clickIpSaltCache = String((reread && reread.value) || generated);
    return clickIpSaltCache;
  }

  async function hashClickIp(db, clientIp) {
    const salt = await getClickIpSalt(db);
    return (await sha256Hex(`${salt}::${normalizeIp(clientIp) || '0.0.0.0'}`)).slice(0, 24);
  }

  async function writeAudit(db, action, target, detail, reqCtx) {
    try {
      const ip = reqCtx ? String(reqCtx.clientIp || '').slice(0, 64) : 'system';
      const ua = reqCtx ? String(reqCtx.userAgent || '').slice(0, 160) : '';
      await db
        .prepare('INSERT INTO audit_logs (action, target, detail, ip, ua, created_at) VALUES (?, ?, ?, ?, ?, ?)')
        .bind(
          String(action),
          String(target || '').slice(0, 220),
          String(detail || '').slice(0, 500),
          ip,
          ua,
          new Date().toISOString()
        )
        .run();
      await db
        .prepare('DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?)')
        .bind(MAX_AUDIT_LOGS)
        .run();
    } catch (err) {
      console.error('Audit write failed:', err);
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
    const activeIndex = Math.max(0, targets.findIndex((t) => t.url === url));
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

  function formatAuditRouteTarget(domain, slug) {
    const cleanSlug = slug === '@' ? '/' : '/' + slug;
    return domain && domain !== '*' ? `${domain}${cleanSlug}` : slug;
  }

  async function listNormalizedDomains(db) {
    const [domRes, cntRes] = await Promise.all([
      db
        .prepare(
          'SELECT domain, enabled, is_primary, note, https_status, https_checked_at, cf_domain_id, created_at FROM custom_domains ORDER BY is_primary DESC, created_at ASC'
        )
        .all(),
      db.prepare("SELECT domain, COUNT(*) AS cnt FROM links WHERE domain != '*' GROUP BY domain").all(),
    ]);
    const counts = new Map();
    for (const r of cntRes.results || []) {
      counts.set(String(r.domain), Number(r.cnt) || 0);
    }
    return (domRes.results || []).map((row) => ({
      domain: String(row.domain),
      enabled: Number(row.enabled) === 0 ? 0 : 1,
      is_primary: Number(row.is_primary) === 1 ? 1 : 0,
      note: row.note ? String(row.note) : '',
      https_status: row.https_status ? String(row.https_status) : 'pending',
      https_checked_at: row.https_checked_at ? String(row.https_checked_at) : null,
      cf_domain_id: row.cf_domain_id ? String(row.cf_domain_id) : '',
      created_at: String(row.created_at || ''),
      route_count: counts.get(String(row.domain)) || 0,
    }));
  }

  // ==========================================================================
  // 校验逻辑
  // ==========================================================================

  function normalizeAndValidateSlug(rawSlug, adminPath) {
    if (typeof rawSlug !== 'string') return { ok: false, error: '请输入自定义短路径' };
    const trimmed = stripInvisibleChars(rawSlug);
    if (!trimmed) return { ok: false, error: '自定义短路径不能为空（如需设置域名首页跳转，请填写 @）' };
    if (trimmed === '@' || trimmed === '/') return { ok: true, slug: '@' };

    let clean = trimmed.replace(/^\/+|\/+$/g, '');
    try {
      clean = stripInvisibleChars(decodeURIComponent(clean)).replace(/^\/+|\/+$/g, '');
    } catch {
      return { ok: false, error: '自定义路径包含无效的百分号 (%) 编码' };
    }
    if (!clean) return { ok: true, slug: '@' };
    if (clean.length > 200) return { ok: false, error: '自定义路径长度不能超过 200 个字符' };
    if (/[\s?#%\x00-\x1f\x7f\\]/.test(clean)) {
      return { ok: false, error: '自定义路径不能包含空格、问号(?)、井号(#)、百分号(%)或反斜杠(\\)' };
    }
    if (clean.includes('//')) return { ok: false, error: '自定义路径不能包含连续斜杠 //' };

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

  async function validateTargetUrl(db, rawUrl, reqCtx, slug, linkDomain = '*', preloadedDomains = null) {
    if (typeof rawUrl !== 'string') return { ok: false, error: '目标跳转地址不能为空' };
    const trimmed = stripInvisibleChars(rawUrl);
    if (!trimmed) return { ok: false, error: '目标跳转地址不能为空' };
    if (trimmed.length > 2048) return { ok: false, error: '目标地址长度不能超过 2048 个字符' };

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
      if (reqCtx && reqCtx.url && reqCtx.url.hostname) {
        selfHostnames.add(reqCtx.url.hostname.toLowerCase());
      }
      if (preloadedDomains) {
        for (const d of preloadedDomains) selfHostnames.add(String(d).toLowerCase());
      } else {
        const domRes = await db.prepare('SELECT domain FROM custom_domains').all();
        for (const r of domRes.results || []) {
          if (r && r.domain) selfHostnames.add(String(r.domain).toLowerCase());
        }
      }
    }

    const reqPort = reqCtx && reqCtx.url ? reqCtx.url.port : '';
    const sameHost =
      (reqCtx && reqCtx.host && parsed.host.toLowerCase() === reqCtx.host.toLowerCase()) ||
      (selfHostnames.has(targetHostname) && (parsed.port === '' || parsed.port === reqPort));

    if (sameHost) {
      let targetSlug = '@';
      try {
        targetSlug = decodeURIComponent(parsed.pathname).replace(/^\/+|\/+$/g, '') || '@';
      } catch {
        targetSlug = parsed.pathname.replace(/^\/+|\/+$/g, '') || '@';
      }
      if (targetSlug === slug) {
        return { ok: false, error: '目标地址不能指向当前短链接自身，否则会造成无限循环跳转' };
      }
    }
    return { ok: true, url: parsed.toString() };
  }

  async function parseAndValidateCandidateTargets(
    db,
    body,
    reqCtx,
    slug,
    previousTargets = [],
    linkDomain = '*',
    preloadedDomains = null
  ) {
    let rawLines = [];
    if (Array.isArray(body.urls) && body.urls.length > 0) {
      rawLines = body.urls.map((u) => String(u || ''));
    } else if (Array.isArray(body.targets) && body.targets.length > 0) {
      rawLines = body.targets.map((t) => (typeof t === 'string' ? t : String((t && t.url) || '')));
    } else if (typeof body.url === 'string') {
      rawLines = body.url.split(/\r?\n/);
    }

    const cleanedLines = rawLines.map((line) => stripInvisibleChars(line)).filter(Boolean);
    if (cleanedLines.length === 0) return { ok: false, error: '请至少填写 1 个目标跳转网址' };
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
      if (!hasScheme && candidate.includes('.')) candidate = 'https://' + candidate;

      const check = await validateTargetUrl(db, candidate, reqCtx, slug, linkDomain, preloadedDomains);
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
          : { url: check.url, healthy: null, last_status: '待检测', last_checked_at: null, latency_ms: null }
      );
    }

    const preferred = targets.find((t) => t.healthy !== false) || targets[0];
    return { ok: true, activeUrl: preferred.url, targets };
  }

  async function parseAndValidateOptionalRedirectUrl(
    db,
    rawUrl,
    reqCtx,
    slug,
    linkDomain = '*',
    preloadedDomains = null,
    fieldLabel = 'X / Twitter 爬虫专用地址'
  ) {
    if (rawUrl === undefined || rawUrl === null) return { ok: true, url: '' };
    const cleaned = stripInvisibleChars(String(rawUrl));
    if (!cleaned) return { ok: true, url: '' };
    let candidate = cleaned;
    const lower = candidate.toLowerCase();
    const hasScheme =
      lower.includes('://') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('data:') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('vbscript:');
    if (!hasScheme && candidate.includes('.')) candidate = 'https://' + candidate;

    const check = await validateTargetUrl(db, candidate, reqCtx, slug, linkDomain, preloadedDomains);
    if (!check.ok) return { ok: false, error: `${fieldLabel}：${check.error}` };
    return { ok: true, url: check.url };
  }

  // ==========================================================================
  // 会话、2FA 与 D1 分布式登录防爆破
  // ==========================================================================

  function extractSessionTokens(cookieHeader) {
    if (!cookieHeader) return [];
    const tokens = [];
    const regex = /(?:^|;\s*)sl_session=([A-Za-z0-9_-]{32,128})/g;
    let m;
    while ((m = regex.exec(String(cookieHeader))) !== null) {
      tokens.push(m[1]);
    }
    return tokens;
  }

  async function createSession(db, cfg, reqCtx) {
    const now = Date.now();
    const mat = await ensurePasswordMaterial(cfg);
    const rawToken = bytesToBase64Url(randomBytes(32));
    const tokenHash = await sha256Hex(rawToken);
    await db
      .prepare('DELETE FROM sessions WHERE expires_at <= ? OR pw_fingerprint != ?')
      .bind(now, mat.fingerprint)
      .run();
    await db
      .prepare(
        'INSERT INTO sessions (token_hash, pw_fingerprint, ip, ua, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .bind(
        tokenHash,
        mat.fingerprint,
        String(reqCtx.clientIp || '').slice(0, 64),
        String(reqCtx.userAgent || '').slice(0, 160),
        now,
        now + SESSION_TTL_MS
      )
      .run();
    await db
      .prepare('DELETE FROM sessions WHERE token_hash NOT IN (SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT ?)')
      .bind(MAX_ACTIVE_SESSIONS)
      .run();
    return rawToken;
  }

  async function verifySessionCookie(db, cfg, cookieHeader) {
    if (!cfg.passwordConfigured) return false;
    const rawTokens = extractSessionTokens(cookieHeader);
    if (rawTokens.length === 0) return false;
    const mat = await ensurePasswordMaterial(cfg);
    const now = Date.now();

    for (const rawToken of rawTokens) {
      const tokenHash = await sha256Hex(rawToken);
      const row = await db
        .prepare('SELECT token_hash, pw_fingerprint, expires_at FROM sessions WHERE token_hash = ?')
        .bind(tokenHash)
        .first();
      if (!row) continue;
      if (Number(row.expires_at) <= now || String(row.pw_fingerprint) !== mat.fingerprint) {
        await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
        continue;
      }
      return true;
    }
    return false;
  }

  async function destroySessionCookie(db, cookieHeader) {
    const rawTokens = extractSessionTokens(cookieHeader);
    for (const rawToken of rawTokens) {
      const tokenHash = await sha256Hex(rawToken);
      await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    }
  }

  async function checkLoginRateLimit(db, ip) {
    const now = Date.now();
    const row = await db
      .prepare('SELECT ip, count, first_at, locked_until FROM login_attempts WHERE ip = ?')
      .bind(ip)
      .first();
    if (!row) return { allowed: true };

    if (Number(row.locked_until) > now) {
      const remainMin = Math.max(1, Math.ceil((Number(row.locked_until) - now) / 60000));
      return {
        allowed: false,
        retryAfterSec: Math.ceil((Number(row.locked_until) - now) / 1000),
        message: `密码或验证码连续错误次数过多，当前 IP 已锁定，请 ${remainMin} 分钟后再试`,
      };
    }
    if (now - Number(row.first_at) > loginLockoutMs) {
      await db.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
    }
    return { allowed: true };
  }

  async function recordLoginFailure(db, ip) {
    const now = Date.now();
    const prev = await db
      .prepare('SELECT count, first_at FROM login_attempts WHERE ip = ?')
      .bind(ip)
      .first();
    if (!prev || now - Number(prev.first_at) > loginLockoutMs) {
      await db
        .prepare(
          'INSERT INTO login_attempts (ip, count, first_at, locked_until) VALUES (?, 1, ?, 0) ON CONFLICT(ip) DO UPDATE SET count = 1, first_at = excluded.first_at, locked_until = 0'
        )
        .bind(ip, now)
        .run();
      return maxLoginAttempts - 1;
    }
    const nextCount = Number(prev.count) + 1;
    const lockedUntil = nextCount >= maxLoginAttempts ? now + loginLockoutMs : 0;
    await db
      .prepare('UPDATE login_attempts SET count = ?, locked_until = ? WHERE ip = ?')
      .bind(nextCount, lockedUntil, ip)
      .run();
    return Math.max(0, maxLoginAttempts - nextCount);
  }

  async function clearLoginFailures(db, ip) {
    await db.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
  }

  async function getActiveTotpSecret(db, cfg) {
    if (cfg.envTotpSecret) return { secret: cfg.envTotpSecret, source: 'env' };
    const row = await db.prepare("SELECT value FROM settings WHERE key = 'totp_secret'").first();
    if (row && row.value) return { secret: String(row.value), source: 'db' };
    return null;
  }

  async function getLastTotpStep(db) {
    const row = await db.prepare("SELECT value FROM settings WHERE key = 'totp_last_step'").first();
    return row ? Number(row.value) || -1 : -1;
  }

  async function getConfiguredPatrolIntervalSec(db, cfg) {
    const saved = await db.prepare("SELECT value FROM settings WHERE key = 'patrol_interval_sec'").first();
    if (saved && saved.value !== undefined) {
      const n = Number(saved.value);
      if (Number.isFinite(n) && n >= 0) return n;
    }
    return cfg.defaultPatrolSec;
  }

  // ==========================================================================
  // 边缘自动健康巡检与主备故障切换（乐观锁）
  // ==========================================================================

  async function runHealthPatrol(db, { targetDomain = null, targetSlug = null, multiOnly = false } = {}) {
    let rows = [];
    if (targetSlug) {
      const one = await db
        .prepare(
          'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
        )
        .bind(targetDomain || '*', targetSlug)
        .first();
      if (one) rows = [one];
    } else {
      const all = await db
        .prepare(
          'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE enabled = 1'
        )
        .all();
      rows = all.results || [];
    }

    let items = rows.map(normalizeRow).filter(Boolean);
    if (multiOnly) {
      // 定时 Cron 仅巡检配置了多条备用线路的规则，单链接路由跳过以最大化节省 D1 每日写入额度
      items = items.filter((item) => item.targets.length > 1);
    }
    const nowIso = new Date().toISOString();
    if (items.length === 0) {
      if (!targetSlug && !multiOnly) {
        await db
          .prepare("INSERT INTO settings (key, value) VALUES ('last_patrol_at', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind(nowIso)
          .run();
      }
      return { checkedRoutes: 0, switchedRoutes: 0, unhealthyRoutes: 0 };
    }

    // 收集所有唯一候选 URL 并记录其最早/最久未检测时间，按「从未检测 -> 最久未检测」公平轮巡，绝不饿死靠后路由
    const urlOldestChecked = new Map();
    for (const item of items) {
      for (const t of item.targets) {
        const ts = t.last_checked_at ? Date.parse(t.last_checked_at) || 0 : 0;
        const prev = urlOldestChecked.get(t.url);
        if (prev === undefined || ts < prev) {
          urlOldestChecked.set(t.url, ts);
        }
      }
    }
    const uniqueUrls = Array.from(urlOldestChecked.entries())
      .sort((a, b) => a[1] - b[1])
      .slice(0, maxUrlsPerPatrol)
      .map((entry) => entry[0]);
    const probeResults = new Map(uniqueUrls.map((u) => [u, null]));

    let cursor = 0;
    const workerCount = Math.min(PROBE_CONCURRENCY, uniqueUrls.length);
    const workers = Array.from({ length: workerCount }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= uniqueUrls.length) break;
        const u = uniqueUrls[idx];
        const res = await probeUrlHealth(u, {
          timeoutMs: probeTimeoutMs,
          allowPrivate: allowPrivateHealthCheck,
          fetchImpl,
        });
        probeResults.set(u, { ...res, checkedAt: new Date().toISOString() });
      }
    });
    await Promise.all(workers);

    let checkedRoutes = 0;
    let switchedRoutes = 0;
    let unhealthyRoutes = 0;

    for (const item of items) {
      if (!item.targets.some((t) => probeResults.has(t.url))) {
        continue;
      }
      checkedRoutes += 1;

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

      const firstHealthyIdx = nextTargets.findIndex((t) => t.healthy === true);
      let nextActiveUrl = item.url;
      if (firstHealthyIdx !== -1) {
        nextActiveUrl = nextTargets[firstHealthyIdx].url;
      } else if (nextTargets.some((t) => t.healthy === false)) {
        unhealthyRoutes += 1;
      }

      const writeRes = await db
        .prepare('UPDATE links SET url = ?, targets_json = ? WHERE domain = ? AND slug = ? AND updated_at = ?')
        .bind(nextActiveUrl, JSON.stringify(nextTargets), item.domain, item.slug, item.updated_at)
        .run();

      const changed = Number(writeRes && writeRes.meta && writeRes.meta.changes) || 0;
      if (changed > 0 && nextActiveUrl !== item.url) {
        switchedRoutes += 1;
        const prevTargetObj = nextTargets.find((t) => t.url === item.url);
        const failReason = prevTargetObj ? prevTargetObj.last_status : '链接失效';
        await writeAudit(
          db,
          'AUTO_FAILOVER',
          formatAuditRouteTarget(item.domain, item.slug),
          `原链接失效 (${failReason})，已自动切换至备用 #${firstHealthyIdx + 1}: ${nextActiveUrl}`,
          null
        );
      }
    }

    if (!targetSlug) {
      await db
        .prepare("INSERT INTO settings (key, value) VALUES ('last_patrol_at', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(new Date().toISOString())
        .run();
    }

    return { checkedRoutes, switchedRoutes, unhealthyRoutes };
  }

  // ==========================================================================
  // 可选：Cloudflare Workers Custom Domain API 自动绑域 & 解绑
  // ==========================================================================

  async function tryAutoBindCfCustomDomain(cfg, domain) {
    if (!cfg.cfAutoBindEnabled) return { bound: false, cfDomainId: '' };
    const headers = {
      Authorization: `Bearer ${cfg.cfApiToken}`,
      'Content-Type': 'application/json',
    };
    const zonesRes = await fetchImpl(
      `https://api.cloudflare.com/client/v4/zones?account.id=${encodeURIComponent(cfg.cfAccountId)}&per_page=50`,
      { headers }
    );
    const zonesJson = await zonesRes.json().catch(() => ({}));
    const zones = Array.isArray(zonesJson.result) ? zonesJson.result : [];
    const matchedZone = zones.find((z) => domain === z.name || domain.endsWith('.' + z.name));
    if (!matchedZone) {
      return { bound: false, cfDomainId: '', warning: '该域名尚未托管在当前 Cloudflare 账号下，请先将域名接入 CF 或手动绑定' };
    }

    const bindRes = await fetchImpl(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(cfg.cfAccountId)}/workers/domains`,
      {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          environment: 'production',
          hostname: domain,
          service: cfg.cfWorkerName,
          zone_id: matchedZone.id,
        }),
      }
    );
    const bindJson = await bindRes.json().catch(() => ({}));
    if (bindRes.ok && bindJson.success && bindJson.result && bindJson.result.id) {
      return { bound: true, cfDomainId: String(bindJson.result.id) };
    }
    const errMsg =
      (bindJson.errors && bindJson.errors[0] && bindJson.errors[0].message) || `HTTP ${bindRes.status}`;
    return { bound: false, cfDomainId: '', warning: `CF 自动绑域返回：${errMsg}` };
  }

  async function tryAutoUnbindCfCustomDomain(cfg, cfDomainId) {
    if (!cfg.cfAutoBindEnabled || !cfDomainId) return;
    try {
      await fetchImpl(
        `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(cfg.cfAccountId)}/workers/domains/${encodeURIComponent(cfDomainId)}`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${cfg.cfApiToken}` },
        }
      );
    } catch {}
  }

  // ==========================================================================
  // 工具函数：请求解析、JSON 响应、独立 IP 点击异步记录（重复 IP 0 次 UPDATE）
  // ==========================================================================

  function jsonResponse(data, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(data), {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        ...extraHeaders,
      },
    });
  }

  async function readJsonBody(request, maxBytes = MAX_JSON_BODY_BYTES) {
    const contentLen = Number(request.headers.get('content-length') || '0');
    if (contentLen > maxBytes) throw new HttpError(413, '请求体过大');
    const text = await request.text();
    if (textEncoder.encode(text).length > maxBytes) throw new HttpError(413, '请求体过大');
    if (!text.trim()) return {};
    try {
      return JSON.parse(text);
    } catch {
      throw new HttpError(400, 'JSON 请求格式不正确');
    }
  }

  function buildClearSessionCookie(adminPath, isHttps) {
    const sec = isHttps ? '; Secure' : '';
    return `sl_session=; Path=${adminPath}; Max-Age=0; HttpOnly; SameSite=Strict${sec}`;
  }

  async function recordUniqueIpClick(db, domain, slug, clientIp, userAgent = '', referer = '') {
    try {
      const ipHash = await hashClickIp(db, clientIp);
      const ins = await db
        .prepare('INSERT OR IGNORE INTO link_click_ips (domain, slug, ip_hash) VALUES (?, ?, ?)')
        .bind(domain, slug, ipHash)
        .run();
      // 极致省 D1 写入优化：仅在确认为新独立 IP 时才执行 UPDATE links 及来源统计写入，重复 IP 0 写入
      const added = Number(ins && ins.meta && ins.meta.changes) || 0;
      if (added > 0) {
        const nowIso = new Date().toISOString();
        const stmts = [
          db
            .prepare('UPDATE links SET clicks = clicks + 1, last_accessed_at = ? WHERE domain = ? AND slug = ?')
            .bind(nowIso, domain, slug),
        ];
        const twitterSrc = extractTwitterSourceInfo(userAgent, referer);
        if (twitterSrc) {
          stmts.push(
            db
              .prepare(
                `INSERT INTO link_twitter_sources (domain, slug, source_url, source_type, clicks, last_accessed_at)
                 VALUES (?, ?, ?, ?, 1, ?)
                 ON CONFLICT(domain, slug, source_url) DO UPDATE SET
                   source_type = excluded.source_type,
                   clicks = link_twitter_sources.clicks + 1,
                   last_accessed_at = excluded.last_accessed_at`
              )
              .bind(domain, slug, twitterSrc.url, twitterSrc.type, nowIso)
          );
        }
        await db.batch(stmts);
      }
    } catch (err) {
      console.error('Failed to record unique click:', err);
    }
  }

  // ==========================================================================
  // 资源用量监控：本地 D1 实时指标 + Cloudflare GraphQL 官方今日计费用量
  // ==========================================================================

  function maskIdentifier(val) {
    const s = String(val || '').trim();
    if (!s) return '';
    if (s.length <= 8) return s.slice(0, 2) + '***';
    return `${s.slice(0, 4)}...${s.slice(-4)}`;
  }

  async function getActiveUsageAnalyticsConfig(db, cfg) {
    const envToken = cfg.cfAnalyticsToken || cfg.cfApiToken;
    const rows = await db
      .prepare("SELECT key, value FROM settings WHERE key IN ('cf_analytics_token', 'cf_account_id')")
      .all();
    const map = new Map((rows.results || []).map((r) => [String(r.key), String(r.value || '').trim()]));
    const dbToken = map.get('cf_analytics_token') || '';
    const dbAccountId = map.get('cf_account_id') || '';

    const accountId = cfg.cfAccountId || dbAccountId;
    if (envToken) {
      return {
        token: envToken,
        accountId,
        source: 'env',
        workerName: cfg.cfWorkerName,
        databaseId: cfg.cfD1DatabaseId,
      };
    }
    if (dbToken) {
      return {
        token: dbToken,
        accountId,
        source: 'db',
        workerName: cfg.cfWorkerName,
        databaseId: cfg.cfD1DatabaseId,
      };
    }
    return {
      token: '',
      accountId,
      source: 'none',
      workerName: cfg.cfWorkerName,
      databaseId: cfg.cfD1DatabaseId,
    };
  }

  async function collectLocalUsageMetrics(db, cfg) {
    const nowMs = Date.now();
    const [linksRes, clickIpsRow, twitterSrcRow, domainsRow, auditRow, sessRow, patrolIntervalSec] = await Promise.all([
      db.prepare('SELECT url, targets_json, enabled FROM links').all(),
      db.prepare('SELECT COUNT(*) AS cnt FROM link_click_ips').first(),
      db.prepare('SELECT COUNT(*) AS cnt FROM link_twitter_sources').first(),
      db.prepare('SELECT COUNT(*) AS cnt FROM custom_domains').first(),
      db.prepare('SELECT COUNT(*) AS cnt FROM audit_logs').first(),
      db.prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?').bind(nowMs).first(),
      getConfiguredPatrolIntervalSec(db, cfg),
    ]);

    const linkRows = linksRes.results || [];
    let enabledLinks = 0;
    let multiTargetLinks = 0;
    let multiEnabledLinks = 0;
    for (const r of linkRows) {
      const targets = parseTargetsFromRow(String(r.url || ''), r.targets_json);
      const isEnabled = Number(r.enabled) !== 0;
      if (isEnabled) enabledLinks += 1;
      if (targets.length > 1) {
        multiTargetLinks += 1;
        if (isEnabled) multiEnabledLinks += 1;
      }
    }

    // 线上 Cloudflare D1 查询元信息直接包含真实数据库体积 meta.size_after；本地 SQLite 测试则回退 PRAGMA
    let databaseSizeBytes = Number(linksRes && linksRes.meta && linksRes.meta.size_after) || 0;
    if (databaseSizeBytes <= 0) {
      try {
        const [pc, ps] = await Promise.all([
          db.prepare('PRAGMA page_count').first(),
          db.prepare('PRAGMA page_size').first(),
        ]);
        const pages = Number((pc && (pc.page_count ?? Object.values(pc)[0])) || 0);
        const pageSize = Number((ps && (ps.page_size ?? Object.values(ps)[0])) || 0);
        if (pages > 0 && pageSize > 0) databaseSizeBytes = pages * pageSize;
      } catch {
        databaseSizeBytes = 0;
      }
    }

    // wrangler.toml 触发器为每 3 分钟 (480 次/天)，实际巡检写入仅发生于配置了多备用线路的启用规则
    const estimatedDailyCronRequests = 480;
    const effectiveInterval = patrolIntervalSec > 0 ? Math.max(180, patrolIntervalSec) : 0;
    const dailyPatrolRuns = effectiveInterval > 0 ? Math.round(86400 / effectiveInterval) : 0;
    const estimatedDailyCronWrites =
      dailyPatrolRuns > 0 && multiEnabledLinks > 0
        ? dailyPatrolRuns * (Math.min(multiEnabledLinks, maxUrlsPerPatrol) + 1)
        : 0;

    return {
      databaseSizeBytes,
      tables: {
        links: linkRows.length,
        enabledLinks,
        multiTargetLinks,
        multiEnabledLinks,
        clickIps: Number(clickIpsRow && clickIpsRow.cnt) || 0,
        twitterSources: Number(twitterSrcRow && twitterSrcRow.cnt) || 0,
        domains: Number(domainsRow && domainsRow.cnt) || 0,
        auditLogs: Number(auditRow && auditRow.cnt) || 0,
        activeSessions: Number(sessRow && sessRow.cnt) || 0,
      },
      patrolIntervalSec,
      estimatedDailyCronRequests,
      estimatedDailyCronWrites,
    };
  }

  async function fetchCloudflareAnalyticsUsage({ accountId, token, workerName, databaseId }) {
    const now = new Date();
    const todayUtc = now.toISOString().slice(0, 10);
    const datetimeStart = `${todayUtc}T00:00:00Z`;
    const datetimeEnd = now.toISOString();

    const query = `
      query GetDailyUsage($accountTag: String!, $datetimeStart: Time!, $datetimeEnd: Time!, $todayDate: Date!) {
        viewer {
          accounts(filter: { accountTag: $accountTag }) {
            workersInvocationsAdaptive(
              limit: 100
              filter: { datetime_geq: $datetimeStart, datetime_leq: $datetimeEnd }
            ) {
              sum { requests errors subrequests }
              dimensions { scriptName }
            }
            d1AnalyticsAdaptiveGroups(
              limit: 100
              filter: { date_geq: $todayDate, date_leq: $todayDate }
            ) {
              sum { rowsRead rowsWritten readQueries writeQueries }
              dimensions { databaseId }
            }
          }
        }
      }
    `;

    const res = await fetchImpl('https://api.cloudflare.com/client/v4/graphql', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        query,
        variables: {
          accountTag: accountId,
          datetimeStart,
          datetimeEnd,
          todayDate: todayUtc,
        },
      }),
      signal: AbortSignal.timeout(10000),
    });

    const json = await res.json().catch(() => ({}));
    if (!res.ok || (Array.isArray(json.errors) && json.errors.length > 0)) {
      const firstErr =
        (Array.isArray(json.errors) && json.errors[0] && json.errors[0].message) || `HTTP ${res.status}`;
      return { ok: false, error: `Cloudflare GraphQL 接口返回异常：${String(firstErr).slice(0, 140)}` };
    }

    const accounts = json && json.data && json.data.viewer && json.data.viewer.accounts;
    const acc = Array.isArray(accounts) && accounts[0] ? accounts[0] : {};
    const workerGroups = Array.isArray(acc.workersInvocationsAdaptive) ? acc.workersInvocationsAdaptive : [];
    const d1Groups = Array.isArray(acc.d1AnalyticsAdaptiveGroups) ? acc.d1AnalyticsAdaptiveGroups : [];

    let workersRequestsTotal = 0;
    let workersRequestsThisScript = 0;
    let workersErrorsTotal = 0;
    let workersSubrequestsTotal = 0;
    for (const g of workerGroups) {
      const reqs = Number(g && g.sum && g.sum.requests) || 0;
      const errs = Number(g && g.sum && g.sum.errors) || 0;
      const subs = Number(g && g.sum && g.sum.subrequests) || 0;
      workersRequestsTotal += reqs;
      workersErrorsTotal += errs;
      workersSubrequestsTotal += subs;
      const script = String((g && g.dimensions && g.dimensions.scriptName) || '');
      if (workerName && script === workerName) {
        workersRequestsThisScript += reqs;
      }
    }

    let d1RowsReadTotal = 0;
    let d1RowsWrittenTotal = 0;
    let d1RowsReadThisDb = 0;
    let d1RowsWrittenThisDb = 0;
    let d1ReadQueriesTotal = 0;
    let d1WriteQueriesTotal = 0;
    for (const g of d1Groups) {
      const rr = Number(g && g.sum && g.sum.rowsRead) || 0;
      const rw = Number(g && g.sum && g.sum.rowsWritten) || 0;
      const rq = Number(g && g.sum && g.sum.readQueries) || 0;
      const wq = Number(g && g.sum && g.sum.writeQueries) || 0;
      d1RowsReadTotal += rr;
      d1RowsWrittenTotal += rw;
      d1ReadQueriesTotal += rq;
      d1WriteQueriesTotal += wq;
      const dbId = String((g && g.dimensions && g.dimensions.databaseId) || '');
      if (databaseId && dbId === databaseId) {
        d1RowsReadThisDb += rr;
        d1RowsWrittenThisDb += rw;
      }
    }

    return {
      ok: true,
      fetchedAt: now.toISOString(),
      todayUtc,
      today: {
        workersRequestsTotal,
        workersRequestsThisScript,
        workersErrorsTotal,
        workersSubrequestsTotal,
        d1RowsReadTotal,
        d1RowsReadThisDb,
        d1RowsWrittenTotal,
        d1RowsWrittenThisDb,
        d1ReadQueriesTotal,
        d1WriteQueriesTotal,
      },
    };
  }

  // ==========================================================================
  // 管理后台 API 控制器
  // ==========================================================================

  async function handleAdminApi(request, db, cfg, reqCtx, ctx) {
    const subPath = '/' + reqCtx.url.pathname.slice(cfg.apiPrefix.length);
    const method = request.method.toUpperCase();
    const cookieHeader = request.headers.get('cookie') || '';
    const activeTotp = await getActiveTotpSecret(db, cfg);

    if (subPath === '/session' && method === 'GET') {
      return jsonResponse({
        configured: cfg.passwordConfigured,
        authenticated: await verifySessionCookie(db, cfg, cookieHeader),
        totpRequired: Boolean(activeTotp),
      });
    }

    if (method !== 'GET' && method !== 'HEAD') {
      if (request.headers.get('x-requested-with') !== 'ShortLinkAdmin') {
        return jsonResponse({ error: '非法请求来源 (CSRF 校验未通过)' }, 403);
      }
      const reqOrigin = request.headers.get('origin');
      if (reqOrigin && reqOrigin.toLowerCase() !== reqCtx.origin.toLowerCase()) {
        return jsonResponse({ error: '非法跨源请求 (Origin 不匹配)' }, 403);
      }
    }

    if (!cfg.passwordConfigured) {
      return jsonResponse(
        { error: '安全锁定：未配置有效的 ADMIN_PASSWORD（要求至少 8 位且不能使用常见弱密码），后台已禁止登录' },
        503
      );
    }

    try {
      if (subPath === '/login' && method === 'POST') {
        const rateCheck = await checkLoginRateLimit(db, reqCtx.clientIp);
        if (!rateCheck.allowed) {
          return jsonResponse({ error: rateCheck.message }, 429, {
            'Retry-After': String(rateCheck.retryAfterSec),
          });
        }

        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const pwOk = await verifyPassword(cfg, String(body.password || ''));
        if (!pwOk) {
          const remaining = await recordLoginFailure(db, reqCtx.clientIp);
          await writeAudit(db, 'LOGIN_FAILED', 'admin', '管理密码错误', reqCtx);
          const msg =
            remaining > 0
              ? `管理密码不正确（还剩 ${remaining} 次尝试机会）`
              : '密码连续错误次数过多，当前 IP 已被锁定 15 分钟';
          return jsonResponse({ error: msg }, remaining > 0 ? 401 : 429);
        }

        const currentTotp = await getActiveTotpSecret(db, cfg);
        if (currentTotp) {
          const totpCode = String(body.totp_code || '').trim();
          if (!totpCode) {
            return jsonResponse({ error: '请输入手机身份验证器上的 6 位动态验证码', requireTotp: true }, 401);
          }
          const lastStep = await getLastTotpStep(db);
          const totpCheck = await verifyTotpToken(currentTotp.secret, totpCode, Date.now(), lastStep);
          if (!totpCheck.valid) {
            const remaining = await recordLoginFailure(db, reqCtx.clientIp);
            await writeAudit(
              db,
              'LOGIN_FAILED',
              'admin',
              totpCheck.replayed ? '2FA 验证码重复使用拦截' : '2FA 动态验证码错误',
              reqCtx
            );
            return jsonResponse(
              {
                error: totpCheck.replayed
                  ? '该动态验证码已使用过，请等待下一个 30 秒新验证码'
                  : `两步动态验证码不正确（还剩 ${remaining} 次尝试机会）`,
                requireTotp: true,
              },
              remaining > 0 ? 401 : 429
            );
          }
          await db
            .prepare("INSERT INTO settings (key, value) VALUES ('totp_last_step', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(String(totpCheck.step))
            .run();
        }

        await clearLoginFailures(db, reqCtx.clientIp);
        const rawToken = await createSession(db, cfg, reqCtx);
        await writeAudit(
          db,
          'LOGIN_SUCCESS',
          'admin',
          currentTotp ? '密码 + 2FA 双重验证通过' : '密码验证通过',
          reqCtx
        );
        const cookie = `sl_session=${rawToken}; Path=${cfg.adminPath}; Max-Age=86400; HttpOnly; SameSite=Strict${reqCtx.isHttps ? '; Secure' : ''}`;
        return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
      }

      if (subPath === '/logout' && method === 'POST') {
        await destroySessionCookie(db, cookieHeader);
        await writeAudit(db, 'LOGOUT', 'admin', '主动退出登录', reqCtx);
        return jsonResponse({ ok: true }, 200, {
          'Set-Cookie': buildClearSessionCookie(cfg.adminPath, reqCtx.isHttps),
        });
      }

      if (!(await verifySessionCookie(db, cfg, cookieHeader))) {
        return jsonResponse({ error: '登录已过期或未授权，请重新登录' }, 401);
      }

      if (subPath === '/logout-all' && method === 'POST') {
        await db.prepare('DELETE FROM sessions').run();
        await writeAudit(db, 'LOGOUT_ALL', 'admin', '强制注销所有已登录设备会话', reqCtx);
        return jsonResponse({ ok: true }, 200, {
          'Set-Cookie': buildClearSessionCookie(cfg.adminPath, reqCtx.isHttps),
        });
      }

      if (subPath === '/links' && method === 'GET') {
        const mat = await ensurePasswordMaterial(cfg);
        const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

        const [linksRes, domains, failedRow, sessRow, lastPatrolRow, patrolIntervalSec, twSrcCountRes] = await Promise.all([
          db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links ORDER BY created_at DESC'
            )
            .all(),
          listNormalizedDomains(db),
          db
            .prepare("SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'LOGIN_FAILED' AND created_at >= ?")
            .bind(since24h)
            .first(),
          db
            .prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ? AND pw_fingerprint = ?')
            .bind(Date.now(), mat.fingerprint)
            .first(),
          db.prepare("SELECT value FROM settings WHERE key = 'last_patrol_at'").first(),
          getConfiguredPatrolIntervalSec(db, cfg),
          db
            .prepare('SELECT domain, slug, SUM(clicks) AS total_clicks, COUNT(*) AS source_count FROM link_twitter_sources GROUP BY domain, slug')
            .all(),
        ]);

        const twStatsMap = new Map();
        for (const r of twSrcCountRes.results || []) {
          twStatsMap.set(`${r.domain}::${r.slug}`, {
            sourceCount: Number(r.source_count) || 0,
            twitterClicks: Number(r.total_clicks) || 0,
          });
        }

        const links = (linksRes.results || []).map((row) => {
          const item = normalizeRow(row);
          const tw = twStatsMap.get(`${item.domain}::${item.slug}`);
          item.twitter_source_count = tw ? tw.sourceCount : 0;
          item.twitter_clicks = tw ? tw.twitterClicks : 0;
          return item;
        });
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
            if (allDead) deadRouteCount += 1;
            else if (item.active_index > 0) failoverActiveCount += 1;
          }
          if (item.locked) lockedCount += 1;
        }

        return jsonResponse({
          links,
          domains,
          cfAutoBindEnabled: cfg.cfAutoBindEnabled,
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
            intervalSec: patrolIntervalSec,
            lastPatrolAt: lastPatrolRow && lastPatrolRow.value ? String(lastPatrolRow.value) : null,
            running: false,
          },
          security: {
            totpEnabled: Boolean(activeTotp),
            totpSource: activeTotp ? activeTotp.source : null,
            ipAllowlistEnabled: Boolean(cfg.ipAllowlist),
            recentFailedLogins24h: Number(failedRow && failedRow.cnt) || 0,
            activeSessions: Number(sessRow && sessRow.cnt) || 0,
          },
        });
      }

      // 自定义域名管理 API
      if (subPath === '/domains' && method === 'GET') {
        return jsonResponse({
          domains: await listNormalizedDomains(db),
          currentHost: reqCtx.url.hostname.toLowerCase(),
          cfAutoBindEnabled: cfg.cfAutoBindEnabled,
        });
      }

      if (subPath === '/domains' && method === 'POST') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return jsonResponse({ error: check.error }, 400);

        const existing = await db
          .prepare('SELECT domain FROM custom_domains WHERE domain = ?')
          .bind(check.domain)
          .first();
        if (existing) return jsonResponse({ error: `域名 "${check.domain}" 已存在于绑定列表中` }, 409);

        const cntRow = await db.prepare('SELECT COUNT(*) AS cnt FROM custom_domains').first();
        if (Number(cntRow && cntRow.cnt) >= MAX_CUSTOM_DOMAINS) {
          return jsonResponse({ error: `最多支持同时绑定 ${MAX_CUSTOM_DOMAINS} 个自定义域名` }, 400);
        }

        const bindResult = await tryAutoBindCfCustomDomain(cfg, check.domain);
        const note = stripInvisibleChars(body.note || '').slice(0, 120);
        const now = new Date().toISOString();
        const initialHttps = bindResult.bound ? 'active' : 'pending';
        await db
          .prepare(
            'INSERT INTO custom_domains (domain, enabled, is_primary, note, https_status, https_checked_at, cf_domain_id, created_at) VALUES (?, 1, 0, ?, ?, ?, ?, ?)'
          )
          .bind(
            check.domain,
            note,
            initialHttps,
            bindResult.bound ? now : null,
            bindResult.cfDomainId || '',
            now
          )
          .run();

        await writeAudit(
          db,
          'DOMAIN_ADD',
          check.domain,
          bindResult.bound
            ? '添加自定义域名并已通过 Cloudflare API 自动绑定边缘 HTTPS'
            : note
              ? `添加自定义域名 (${note})`
              : '添加自定义域名',
          reqCtx
        );

        const created = (await listNormalizedDomains(db)).find((d) => d.domain === check.domain);
        return jsonResponse(
          {
            domain: created,
            message: bindResult.bound
              ? `域名 ${check.domain} 已完成绑定并启用 HTTPS`
              : bindResult.warning ||
                `域名 ${check.domain} 已添加，请在 Cloudflare 控制台将该域名绑定至当前服务的 Custom Domains 以启用 HTTPS`,
          },
          201
        );
      }

      if (subPath === '/domains/toggle' && method === 'PATCH') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return jsonResponse({ error: check.error }, 400);

        const existing = await db
          .prepare('SELECT domain, is_primary FROM custom_domains WHERE domain = ?')
          .bind(check.domain)
          .first();
        if (!existing) return jsonResponse({ error: '未找到该自定义域名记录' }, 404);

        const nextEnabled = body.enabled ? 1 : 0;
        if (Number(existing.is_primary) === 1 && nextEnabled === 0) {
          return jsonResponse({ error: '主域名受保护，禁止停用' }, 400);
        }
        if (nextEnabled === 0 && reqCtx.url.hostname.toLowerCase() === check.domain) {
          return jsonResponse({ error: '禁止停用当前正在访问的管理后台域名，请先切换到其他域名后再操作' }, 400);
        }

        await db
          .prepare('UPDATE custom_domains SET enabled = ? WHERE domain = ?')
          .bind(nextEnabled, check.domain)
          .run();
        await writeAudit(db, 'DOMAIN_TOGGLE', check.domain, nextEnabled ? '启用自定义域名' : '停用自定义域名', reqCtx);
        const updated = (await listNormalizedDomains(db)).find((d) => d.domain === check.domain);
        return jsonResponse({ domain: updated });
      }

      if (subPath === '/domains' && method === 'DELETE') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return jsonResponse({ error: check.error }, 400);

        const existing = await db
          .prepare('SELECT domain, is_primary, cf_domain_id FROM custom_domains WHERE domain = ?')
          .bind(check.domain)
          .first();
        if (!existing) return jsonResponse({ error: '未找到该自定义域名记录' }, 404);
        if (Number(existing.is_primary) === 1) return jsonResponse({ error: '主域名受保护，禁止删除' }, 400);
        if (reqCtx.url.hostname.toLowerCase() === check.domain) {
          return jsonResponse({ error: '禁止删除当前正在访问的管理后台域名，请先切换到其他域名后再操作' }, 400);
        }

        const routeRow = await db
          .prepare('SELECT COUNT(*) AS cnt FROM links WHERE domain = ?')
          .bind(check.domain)
          .first();
        const boundCount = Number(routeRow && routeRow.cnt) || 0;
        if (boundCount > 0) {
          return jsonResponse(
            { error: `该域名下仍有 ${boundCount} 条专属跳转规则，请先修改或删除这些规则后再删除域名` },
            409
          );
        }

        if (existing.cf_domain_id) {
          await tryAutoUnbindCfCustomDomain(cfg, String(existing.cf_domain_id));
        }
        await db.prepare('DELETE FROM custom_domains WHERE domain = ?').bind(check.domain).run();
        await writeAudit(db, 'DOMAIN_DELETE', check.domain, '删除自定义域名', reqCtx);
        return jsonResponse({ ok: true });
      }

      if (subPath === '/domains/verify' && method === 'POST') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const check = normalizeAndValidateDomain(body.domain, { allowWildcard: false });
        if (!check.ok) return jsonResponse({ error: check.error }, 400);

        const existing = await db
          .prepare('SELECT domain, enabled FROM custom_domains WHERE domain = ?')
          .bind(check.domain)
          .first();
        if (!existing) return jsonResponse({ error: '未找到该自定义域名记录' }, 404);
        if (Number(existing.enabled) === 0) return jsonResponse({ error: '该域名当前处于停用状态' }, 400);

        const checkedAt = new Date().toISOString();

        // 1. 当前请求本身就通过该域名的 HTTPS 到达本 Worker，直接证明 Edge HTTPS 与路由均已生效
        if (reqCtx.isHttps && reqCtx.url.hostname.toLowerCase() === check.domain) {
          await db
            .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
            .bind('active', checkedAt, check.domain)
            .run();
          return jsonResponse({
            ok: true,
            https_status: 'active',
            https_checked_at: checkedAt,
            message: `https://${check.domain} HTTPS 证书有效且连通正常`,
          });
        }

        // 2. 接受来自管理员浏览器的公网真实探活结果（绕开 Cloudflare Workers 内部自调用被跳过的 522 机制）
        if (body.client_probe === 'active') {
          await db
            .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
            .bind('active', checkedAt, check.domain)
            .run();
          return jsonResponse({
            ok: true,
            https_status: 'active',
            https_checked_at: checkedAt,
            message: `https://${check.domain} HTTPS 证书有效且公网连通正常`,
          });
        }
        if (body.client_probe === 'error') {
          await db
            .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
            .bind('error', checkedAt, check.domain)
            .run();
          const detail = stripInvisibleChars(body.client_error || '').slice(0, 120);
          return jsonResponse({
            ok: false,
            https_status: 'error',
            https_checked_at: checkedAt,
            message: detail
              ? `https://${check.domain} 暂未连通 (${detail})，请确认已在 Cloudflare 控制台完成 Custom Domains 绑定`
              : `https://${check.domain} 暂未连通，请确认已在 Cloudflare 控制台完成 Custom Domains 绑定`,
          });
        }

        // 3. 服务端直接探活兜底（仅当非浏览器直调 API 时使用）
        try {
          const res = await fetchImpl(`https://${check.domain}/healthz`, {
            method: 'GET',
            redirect: 'manual',
            signal: AbortSignal.timeout(10000),
          });
          const text = await res.text().catch(() => '');
          if (res.status === 200 && text.includes('"ok"')) {
            await db
              .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
              .bind('active', checkedAt, check.domain)
              .run();
            return jsonResponse({
              ok: true,
              https_status: 'active',
              https_checked_at: checkedAt,
              message: `https://${check.domain} HTTPS 证书有效且连通正常`,
            });
          }
          await db
            .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
            .bind('error', checkedAt, check.domain)
            .run();
          return jsonResponse({
            ok: false,
            https_status: 'error',
            https_checked_at: checkedAt,
            message: `访问返回 HTTP ${res.status}，请确认已在 Cloudflare 控制台完成 Custom Domains 绑定`,
          });
        } catch (err) {
          await db
            .prepare('UPDATE custom_domains SET https_status = ?, https_checked_at = ? WHERE domain = ?')
            .bind('error', checkedAt, check.domain)
            .run();
          return jsonResponse({
            ok: false,
            https_status: 'error',
            https_checked_at: checkedAt,
            message: `HTTPS 暂未连通 (${summarizeProbeError(err)})，请确认该域名已完成 Custom Domains 绑定`,
          });
        }
      }

      if (subPath === '/health-check' && method === 'POST') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        let targetSlug = null;
        let targetDomain = null;
        if (body && body.slug) {
          const sc = normalizeAndValidateSlug(String(body.slug), cfg.adminPath);
          if (!sc.ok) return jsonResponse({ error: sc.error }, 400);
          const dc = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
          if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
          targetSlug = sc.slug;
          targetDomain = dc.domain;
        }
        const summary = await runHealthPatrol(db, { targetDomain, targetSlug });
        return jsonResponse({ ok: true, ...summary });
      }

      if (subPath === '/health-check/config' && method === 'PUT') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        const sec = Number(body.interval_sec);
        if (!Number.isFinite(sec) || (sec !== 0 && (sec < 60 || sec > 86400))) {
          return jsonResponse({ error: '巡检间隔需为 0（关闭）或 60～86400 秒之间' }, 400);
        }
        const normalizedSec = Math.floor(sec);
        await db
          .prepare("INSERT INTO settings (key, value) VALUES ('patrol_interval_sec', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind(String(normalizedSec))
          .run();
        await writeAudit(
          db,
          'PATROL_CONFIG',
          'health',
          normalizedSec === 0 ? '已关闭自动巡检' : `已设置 Cron 巡检间隔为 ${normalizedSec} 秒`,
          reqCtx
        );
        return jsonResponse({ ok: true, intervalSec: normalizedSec });
      }

      if (subPath === '/usage' && method === 'GET') {
        const forceRefresh = reqCtx.url.searchParams.get('refresh') === '1';
        const todayUtc = new Date().toISOString().slice(0, 10);
        const [local, activeCfg] = await Promise.all([
          collectLocalUsageMetrics(db, cfg),
          getActiveUsageAnalyticsConfig(db, cfg),
        ]);

        const analytics = {
          configured: Boolean(activeCfg.token && activeCfg.accountId),
          source: activeCfg.source,
          accountIdConfigured: Boolean(activeCfg.accountId),
          accountIdMasked: maskIdentifier(activeCfg.accountId),
          workerName: activeCfg.workerName,
          databaseIdMasked: maskIdentifier(activeCfg.databaseId),
          fetchedAt: null,
          cached: false,
          error: '',
          today: null,
        };

        if (activeCfg.token && activeCfg.accountId) {
          const cacheKey = `${activeCfg.accountId}:${todayUtc}:${activeCfg.source}`;
          if (
            !forceRefresh &&
            usageAnalyticsCache &&
            usageAnalyticsCache.key === cacheKey &&
            Date.now() - usageAnalyticsCache.at < USAGE_CACHE_TTL_MS
          ) {
            analytics.fetchedAt = usageAnalyticsCache.fetchedAt;
            analytics.cached = true;
            analytics.today = usageAnalyticsCache.today;
          } else {
            try {
              const live = await fetchCloudflareAnalyticsUsage(activeCfg);
              if (live.ok) {
                analytics.fetchedAt = live.fetchedAt;
                analytics.today = live.today;
                usageAnalyticsCache = {
                  key: cacheKey,
                  at: Date.now(),
                  fetchedAt: live.fetchedAt,
                  today: live.today,
                };
              } else {
                analytics.error = live.error;
              }
            } catch (err) {
              analytics.error = `连接 Cloudflare Analytics 接口失败：${summarizeProbeError(err)}`;
            }
          }
        }

        return jsonResponse({
          todayUtc,
          resetWindow: '每日 00:00 UTC（北京时间 08:00）重置',
          limits: CF_FREE_LIMITS,
          local,
          analytics,
        });
      }

      if (subPath === '/usage/config' && method === 'PUT') {
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        if (body.clear) {
          await db
            .prepare("DELETE FROM settings WHERE key IN ('cf_analytics_token', 'cf_account_id')")
            .run();
          usageAnalyticsCache = null;
          await writeAudit(db, 'USAGE_CONFIG', 'analytics', '已清除控制台保存的只读监控凭证', reqCtx);
          return jsonResponse({ ok: true, message: '已清除控制台保存的只读监控凭证' });
        }

        const currentCfg = await getActiveUsageAnalyticsConfig(db, cfg);
        const submittedAccountId = stripInvisibleChars(String(body.account_id || '')).trim();
        const submittedToken = stripInvisibleChars(String(body.analytics_token || '')).trim();
        const nextAccountId = submittedAccountId || currentCfg.accountId;

        if (!nextAccountId || !/^[a-f0-9]{32}$/i.test(nextAccountId)) {
          return jsonResponse({ error: '请输入有效的 32 位 Cloudflare Account ID' }, 400);
        }
        if (!submittedToken || submittedToken.length < 20 || submittedToken.length > 256) {
          return jsonResponse({ error: '请输入有效的 Cloudflare 只读 API Token' }, 400);
        }

        // 保存前先实测只读 Token 能否正常读取 Cloudflare GraphQL 用量，防止写入无效凭证
        let verifyRes;
        try {
          verifyRes = await fetchCloudflareAnalyticsUsage({
            accountId: nextAccountId,
            token: submittedToken,
            workerName: cfg.cfWorkerName,
            databaseId: cfg.cfD1DatabaseId,
          });
        } catch (err) {
          return jsonResponse(
            { error: `验证只读 Token 时网络异常：${summarizeProbeError(err)}` },
            400
          );
        }
        if (!verifyRes.ok) {
          return jsonResponse(
            { error: `凭证验证未通过（请确认已勾选 Account Analytics: Read 权限）：${verifyRes.error}` },
            400
          );
        }

        await db.batch([
          db
            .prepare(
              "INSERT INTO settings (key, value) VALUES ('cf_analytics_token', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )
            .bind(submittedToken),
          db
            .prepare(
              "INSERT INTO settings (key, value) VALUES ('cf_account_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )
            .bind(nextAccountId),
        ]);
        usageAnalyticsCache = {
          key: `${nextAccountId}:${verifyRes.todayUtc}:db`,
          at: Date.now(),
          fetchedAt: verifyRes.fetchedAt,
          today: verifyRes.today,
        };
        await writeAudit(
          db,
          'USAGE_CONFIG',
          'analytics',
          `已配置 Cloudflare 只读用量监控 (Account: ${maskIdentifier(nextAccountId)})`,
          reqCtx
        );
        return jsonResponse({
          ok: true,
          message: '只读监控凭证验证通过并已启用',
          today: verifyRes.today,
          fetchedAt: verifyRes.fetchedAt,
        });
      }

      if (subPath === '/stats/twitter-sources' && method === 'GET') {
        const sp = reqCtx.url.searchParams;
        const rawDomain = stripInvisibleChars(sp.get('domain') || 'all');
        const rawSlug = stripInvisibleChars(sp.get('slug') || '');
        const groupMode = sp.get('group') === 'source' ? 'source' : 'route';
        const sortMode = sp.get('sort') === 'recent_desc'
          ? 'recent_desc'
          : sp.get('sort') === 'clicks_asc'
            ? 'clicks_asc'
            : 'clicks_desc';
        const rawKeyword = stripInvisibleChars(sp.get('q') || '').trim().toLowerCase();
        const limit = Math.min(500, Math.max(1, Number(sp.get('limit')) || 200));

        let filterDomain = null;
        if (rawDomain && rawDomain !== 'all') {
          const dc = normalizeAndValidateDomain(rawDomain, { allowWildcard: true });
          if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
          filterDomain = dc.domain;
        }
        let filterSlug = null;
        if (rawSlug && rawSlug !== 'all') {
          filterSlug = rawSlug === '/' ? '@' : rawSlug.replace(/^\/+|\/+$/g, '');
        }

        const whereParts = [];
        const params = [];
        if (filterDomain !== null) {
          whereParts.push('domain = ?');
          params.push(filterDomain);
        }
        if (filterSlug !== null) {
          whereParts.push('slug = ?');
          params.push(filterSlug);
        }
        const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(' AND ')}` : '';

        const [rowsRes, routesRes] = await Promise.all([
          db
            .prepare(
              `SELECT domain, slug, source_url, source_type, clicks, last_accessed_at
               FROM link_twitter_sources ${whereSql}`
            )
            .bind(...params)
            .all(),
          db
            .prepare(
              'SELECT domain, slug, note FROM links ORDER BY created_at DESC'
            )
            .all(),
        ]);

        const rawRows = (rowsRes.results || []).filter((r) => {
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

        const availableRoutes = (routesRes.results || []).map((r) => ({
          domain: String(r.domain || '*'),
          slug: String(r.slug),
          note: r.note ? String(r.note) : '',
        }));

        return jsonResponse({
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
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        if (body && body.clear_all) {
          await db.prepare('DELETE FROM link_twitter_sources').run();
          await writeAudit(db, 'TWITTER_STATS_CLEAR', 'all', '清空全部推特来源统计记录', reqCtx);
          return jsonResponse({ ok: true, cleared: 'all' });
        }
        const dc = normalizeAndValidateDomain(body && body.domain, { allowWildcard: true });
        if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
        const rawSlug = stripInvisibleChars((body && body.slug) || '');
        const targetSlug = rawSlug === '/' ? '@' : rawSlug.replace(/^\/+|\/+$/g, '');
        if (!targetSlug) return jsonResponse({ error: '请指定要清空统计的路径' }, 400);
        await db
          .prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?')
          .bind(dc.domain, targetSlug)
          .run();
        await writeAudit(
          db,
          'TWITTER_STATS_CLEAR',
          formatAuditRouteTarget(dc.domain, targetSlug),
          '清空该路径下的推特来源统计记录',
          reqCtx
        );
        return jsonResponse({ ok: true, cleared: formatAuditRouteTarget(dc.domain, targetSlug) });
      }

      if (subPath === '/security/logs' && method === 'GET') {
        const logsRes = await db
          .prepare('SELECT id, action, target, detail, ip, ua, created_at FROM audit_logs ORDER BY id DESC LIMIT 100')
          .all();
        const currentTotp = await getActiveTotpSecret(db, cfg);
        return jsonResponse({
          logs: logsRes.results || [],
          totpEnabled: Boolean(currentTotp),
          totpSource: currentTotp ? currentTotp.source : null,
          ipAllowlistEnabled: Boolean(cfg.ipAllowlist),
        });
      }

      if (subPath === '/security/totp/setup' && method === 'POST') {
        if (activeTotp) return jsonResponse({ error: '当前已启用两步验证 (2FA)，请先关闭后再重新设置' }, 400);
        const secret = generateTotpSecret(20);
        await db
          .prepare("INSERT INTO settings (key, value) VALUES ('totp_pending_secret', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind(secret)
          .run();
        const issuer = encodeURIComponent('URL-Redirect-CF');
        const account = encodeURIComponent(reqCtx.host || 'admin');
        const otpauthUrl = `otpauth://totp/${issuer}:${account}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
        return jsonResponse({ secret, otpauthUrl });
      }

      if (subPath === '/security/totp/enable' && method === 'POST') {
        if (activeTotp) return jsonResponse({ error: '两步验证已处于启用状态' }, 400);
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        if (!(await verifyPassword(cfg, String(body.password || '')))) {
          return jsonResponse({ error: '当前后台管理密码验证失败' }, 401);
        }
        const pendingRow = await db.prepare("SELECT value FROM settings WHERE key = 'totp_pending_secret'").first();
        if (!pendingRow || !pendingRow.value) return jsonResponse({ error: '请先点击生成两步验证密钥' }, 400);

        const check = await verifyTotpToken(String(pendingRow.value), String(body.totp_code || ''), Date.now(), -1);
        if (!check.valid) return jsonResponse({ error: '6 位动态验证码不匹配，请确认手机时间准确并重试' }, 400);

        await db
          .prepare("INSERT INTO settings (key, value) VALUES ('totp_secret', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind(String(pendingRow.value))
          .run();
        await db
          .prepare("INSERT INTO settings (key, value) VALUES ('totp_last_step', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind(String(check.step))
          .run();
        await db.prepare("DELETE FROM settings WHERE key = 'totp_pending_secret'").run();
        await writeAudit(db, 'TOTP_ENABLE', 'security', '已开启 2FA 动态口令双重保护', reqCtx);
        return jsonResponse({ ok: true });
      }

      if (subPath === '/security/totp/disable' && method === 'POST') {
        if (!activeTotp) return jsonResponse({ error: '当前未开启两步验证' }, 400);
        if (activeTotp.source === 'env') {
          return jsonResponse({ error: '当前 2FA 由环境变量 ADMIN_TOTP_SECRET 强制开启，无法在网页端关闭' }, 400);
        }
        const body = await readJsonBody(request, MAX_LOGIN_BODY_BYTES);
        if (!(await verifyPassword(cfg, String(body.password || '')))) {
          return jsonResponse({ error: '后台管理密码不正确' }, 401);
        }
        const check = await verifyTotpToken(
          activeTotp.secret,
          String(body.totp_code || ''),
          Date.now(),
          await getLastTotpStep(db)
        );
        if (!check.valid) return jsonResponse({ error: '6 位动态验证码不正确或已重复使用' }, 401);

        await db.prepare("DELETE FROM settings WHERE key IN ('totp_secret','totp_last_step')").run();
        await writeAudit(db, 'TOTP_DISABLE', 'security', '已关闭 2FA 动态口令保护', reqCtx);
        return jsonResponse({ ok: true });
      }

      // 短链接 CRUD
      if (subPath === '/links' && method === 'POST') {
        const body = await readJsonBody(request);
        const domainCheck = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!domainCheck.ok) return jsonResponse({ error: domainCheck.error }, 400);
        if (domainCheck.domain !== '*') {
          const domExists = await db
            .prepare('SELECT domain FROM custom_domains WHERE domain = ?')
            .bind(domainCheck.domain)
            .first();
          if (!domExists) {
            return jsonResponse({ error: `域名 "${domainCheck.domain}" 尚未绑定，请先在「域名与 HTTPS」中添加` }, 400);
          }
        }

        const slugCheck = normalizeAndValidateSlug(body.slug, cfg.adminPath);
        if (!slugCheck.ok) return jsonResponse({ error: slugCheck.error }, 400);

        const targetsCheck = await parseAndValidateCandidateTargets(
          db,
          body,
          reqCtx,
          slugCheck.slug,
          [],
          domainCheck.domain
        );
        if (!targetsCheck.ok) return jsonResponse({ error: targetsCheck.error }, 400);

        const botUrlCheck = await parseAndValidateOptionalRedirectUrl(
          db,
          body.twitter_bot_url,
          reqCtx,
          slugCheck.slug,
          domainCheck.domain,
          null,
          'X / Twitter 爬虫专用地址'
        );
        if (!botUrlCheck.ok) return jsonResponse({ error: botUrlCheck.error }, 400);

        const nonTwitterUrlCheck = await parseAndValidateOptionalRedirectUrl(
          db,
          body.non_twitter_url,
          reqCtx,
          slugCheck.slug,
          domainCheck.domain,
          null,
          '非 X / Twitter 来源跳转地址'
        );
        if (!nonTwitterUrlCheck.ok) return jsonResponse({ error: nonTwitterUrlCheck.error }, 400);

        const existing = await db
          .prepare('SELECT slug FROM links WHERE domain = ? AND slug = ?')
          .bind(domainCheck.domain, slugCheck.slug)
          .first();
        if (existing) {
          const scopeText = domainCheck.domain === '*' ? '全部通用域名' : domainCheck.domain;
          return jsonResponse(
            { error: `[${scopeText}] 下路径 "${slugCheck.slug === '@' ? '/' : '/' + slugCheck.slug}" 已存在` },
            409
          );
        }

        const now = new Date().toISOString();
        const statusCode = Number(body.status_code) === 301 ? 301 : 302;
        const note = stripInvisibleChars(body.note || '').slice(0, 200);
        const enabled = body.enabled === false || body.enabled === 0 ? 0 : 1;
        const locked = body.locked ? 1 : 0;
        const smartRoute = body.smart_route === false || body.smart_route === 0 ? 0 : 1;
        const wechatTip = body.wechat_tip ? 1 : 0;

        await db
          .prepare(
            `INSERT INTO links (domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at)
             VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
          )
          .bind(
            domainCheck.domain,
            slugCheck.slug,
            targetsCheck.activeUrl,
            JSON.stringify(targetsCheck.targets),
            statusCode,
            note,
            enabled,
            locked,
            smartRoute,
            wechatTip,
            botUrlCheck.url,
            nonTwitterUrlCheck.url,
            now,
            now
          )
          .run();

        const created = normalizeRow(
          await db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
            )
            .bind(domainCheck.domain, slugCheck.slug)
            .first()
        );
        await writeAudit(
          db,
          'LINK_CREATE',
          formatAuditRouteTarget(created.domain, created.slug),
          `目标: ${created.url} (共 ${created.targets.length} 个候选链接, ${created.status_code})` +
            (created.twitter_bot_url ? ` | X爬虫302: ${created.twitter_bot_url}` : '') +
            (created.non_twitter_url ? ` | 非推特分流: ${created.non_twitter_url}` : ''),
          reqCtx
        );

        // 配置了多个备用网址且自动巡检开启时，保存瞬间异步触发一次边缘测活（秒级切换已失效首链）
        if (created.enabled && created.targets.length > 1 && (await getConfiguredPatrolIntervalSec(db, cfg)) > 0) {
          const patrolJob = runHealthPatrol(db, { targetDomain: created.domain, targetSlug: created.slug }).catch(() => {});
          if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(patrolJob);
        }

        return jsonResponse({ link: created }, 201);
      }

      if (subPath === '/links' && method === 'PUT') {
        const body = await readJsonBody(request);
        const oldDomainCheck = normalizeAndValidateDomain(
          body.old_domain !== undefined ? body.old_domain : body.domain,
          { allowWildcard: true }
        );
        if (!oldDomainCheck.ok) return jsonResponse({ error: oldDomainCheck.error }, 400);

        const rawOldSlug = stripInvisibleChars(body.old_slug ?? body.slug);
        const oldCheck = normalizeAndValidateSlug(rawOldSlug, cfg.adminPath);
        const lookupOldSlug = oldCheck.ok ? oldCheck.slug : rawOldSlug.replace(/^\/+|\/+$/g, '');

        const existing = normalizeRow(
          await db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
            )
            .bind(oldDomainCheck.domain, lookupOldSlug)
            .first()
        );
        if (!existing) return jsonResponse({ error: '未找到要修改的短链接记录' }, 404);
        if (existing.locked) return jsonResponse({ error: '该链接已开启「防篡改锁定」，请先解锁后再修改' }, 423);

        const newDomainCheck = normalizeAndValidateDomain(
          body.domain !== undefined ? body.domain : existing.domain,
          { allowWildcard: true }
        );
        if (!newDomainCheck.ok) return jsonResponse({ error: newDomainCheck.error }, 400);
        if (newDomainCheck.domain !== '*') {
          const domExists = await db
            .prepare('SELECT domain FROM custom_domains WHERE domain = ?')
            .bind(newDomainCheck.domain)
            .first();
          if (!domExists) {
            return jsonResponse({ error: `域名 "${newDomainCheck.domain}" 尚未绑定，请先添加` }, 400);
          }
        }

        const newCheck = normalizeAndValidateSlug(body.slug, cfg.adminPath);
        if (!newCheck.ok) return jsonResponse({ error: newCheck.error }, 400);

        const targetsCheck = await parseAndValidateCandidateTargets(
          db,
          body,
          reqCtx,
          newCheck.slug,
          existing.targets,
          newDomainCheck.domain
        );
        if (!targetsCheck.ok) return jsonResponse({ error: targetsCheck.error }, 400);

        const nextBotRaw = body.twitter_bot_url === undefined ? existing.twitter_bot_url : body.twitter_bot_url;
        const botUrlCheck = await parseAndValidateOptionalRedirectUrl(
          db,
          nextBotRaw,
          reqCtx,
          newCheck.slug,
          newDomainCheck.domain,
          null,
          'X / Twitter 爬虫专用地址'
        );
        if (!botUrlCheck.ok) return jsonResponse({ error: botUrlCheck.error }, 400);

        const nextNonTwitterRaw =
          body.non_twitter_url === undefined ? existing.non_twitter_url : body.non_twitter_url;
        const nonTwitterUrlCheck = await parseAndValidateOptionalRedirectUrl(
          db,
          nextNonTwitterRaw,
          reqCtx,
          newCheck.slug,
          newDomainCheck.domain,
          null,
          '非 X / Twitter 来源跳转地址'
        );
        if (!nonTwitterUrlCheck.ok) return jsonResponse({ error: nonTwitterUrlCheck.error }, 400);

        const now = new Date().toISOString();
        const resetClicks = Boolean(body.reset_clicks);
        const nextClicks = resetClicks ? 0 : existing.clicks;
        const nextLastAccessed = resetClicks ? null : existing.last_accessed_at;
        const nextCode = Number(body.status_code) === 301 ? 301 : 302;
        const nextEnabled =
          body.enabled === undefined ? existing.enabled : body.enabled === false || body.enabled === 0 ? 0 : 1;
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
          const conflict = await db
            .prepare('SELECT slug FROM links WHERE domain = ? AND slug = ?')
            .bind(newDomainCheck.domain, newCheck.slug)
            .first();
          if (conflict) {
            return jsonResponse(
              { error: `目标规则 "${formatAuditRouteTarget(newDomainCheck.domain, newCheck.slug)}" 已被占用` },
              409
            );
          }

          const batchStmts = [
            db
              .prepare(
                `INSERT INTO links (domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
              )
              .bind(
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
              ),
            db.prepare('DELETE FROM links WHERE domain = ? AND slug = ?').bind(existing.domain, existing.slug),
          ];
          if (resetClicks) {
            batchStmts.push(
              db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?').bind(existing.domain, existing.slug),
              db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?').bind(newDomainCheck.domain, newCheck.slug),
              db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?').bind(existing.domain, existing.slug),
              db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?').bind(newDomainCheck.domain, newCheck.slug)
            );
          } else {
            batchStmts.push(
              db
                .prepare('UPDATE OR IGNORE link_click_ips SET domain = ?, slug = ? WHERE domain = ? AND slug = ?')
                .bind(newDomainCheck.domain, newCheck.slug, existing.domain, existing.slug),
              db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?').bind(existing.domain, existing.slug),
              db
                .prepare('UPDATE OR IGNORE link_twitter_sources SET domain = ?, slug = ? WHERE domain = ? AND slug = ?')
                .bind(newDomainCheck.domain, newCheck.slug, existing.domain, existing.slug),
              db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?').bind(existing.domain, existing.slug)
            );
          }
          await db.batch(batchStmts);
        } else {
          const batchStmts = [
            db
              .prepare(
                `UPDATE links
                 SET url = ?, targets_json = ?, status_code = ?, clicks = ?, note = ?, enabled = ?, locked = ?, smart_route = ?, wechat_tip = ?, twitter_bot_url = ?, non_twitter_url = ?, updated_at = ?, last_accessed_at = ?
                 WHERE domain = ? AND slug = ?`
              )
              .bind(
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
              ),
          ];
          if (resetClicks) {
            batchStmts.push(
              db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?').bind(newDomainCheck.domain, newCheck.slug),
              db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?').bind(newDomainCheck.domain, newCheck.slug)
            );
          }
          await db.batch(batchStmts);
        }

        const updated = normalizeRow(
          await db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
            )
            .bind(newDomainCheck.domain, newCheck.slug)
            .first()
        );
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
        if (resetClicks) diffParts.push('清零点击统计');
        await writeAudit(
          db,
          'LINK_UPDATE',
          formatAuditRouteTarget(updated.domain, updated.slug),
          diffParts.join(' | ') || '更新链接配置',
          reqCtx
        );

        if (updated.enabled && updated.targets.length > 1 && (await getConfiguredPatrolIntervalSec(db, cfg)) > 0) {
          const patrolJob = runHealthPatrol(db, { targetDomain: updated.domain, targetSlug: updated.slug }).catch(() => {});
          if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(patrolJob);
        }

        return jsonResponse({ link: updated });
      }

      if (subPath === '/links/toggle' && method === 'PATCH') {
        const body = await readJsonBody(request);
        const dc = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
        const sc = normalizeAndValidateSlug(body.slug, cfg.adminPath);
        if (!sc.ok) return jsonResponse({ error: sc.error }, 400);

        const existing = normalizeRow(
          await db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
            )
            .bind(dc.domain, sc.slug)
            .first()
        );
        if (!existing) return jsonResponse({ error: '未找到对应的短链接记录' }, 404);
        if (existing.locked) return jsonResponse({ error: '该链接已锁定，请先解锁后再更改启停状态' }, 423);

        const nextEnabled = body.enabled ? 1 : 0;
        const now = new Date().toISOString();
        await db
          .prepare('UPDATE links SET enabled = ?, updated_at = ? WHERE domain = ? AND slug = ?')
          .bind(nextEnabled, now, dc.domain, sc.slug)
          .run();
        await writeAudit(
          db,
          'LINK_TOGGLE',
          formatAuditRouteTarget(dc.domain, sc.slug),
          nextEnabled ? '启用跳转' : '暂停跳转',
          reqCtx
        );
        return jsonResponse({ link: { ...existing, enabled: nextEnabled, updated_at: now } });
      }

      if (subPath === '/links/lock' && method === 'PATCH') {
        const body = await readJsonBody(request);
        const dc = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
        const sc = normalizeAndValidateSlug(body.slug, cfg.adminPath);
        if (!sc.ok) return jsonResponse({ error: sc.error }, 400);

        const existing = normalizeRow(
          await db
            .prepare(
              'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
            )
            .bind(dc.domain, sc.slug)
            .first()
        );
        if (!existing) return jsonResponse({ error: '未找到对应的短链接记录' }, 404);

        const nextLocked = body.locked ? 1 : 0;
        const now = new Date().toISOString();
        await db
          .prepare('UPDATE links SET locked = ?, updated_at = ? WHERE domain = ? AND slug = ?')
          .bind(nextLocked, now, dc.domain, sc.slug)
          .run();
        await writeAudit(
          db,
          'LINK_LOCK',
          formatAuditRouteTarget(dc.domain, sc.slug),
          nextLocked ? '开启防篡改锁' : '解除防篡改锁',
          reqCtx
        );
        return jsonResponse({ link: { ...existing, locked: nextLocked, updated_at: now } });
      }

      if (subPath === '/links' && method === 'DELETE') {
        const body = await readJsonBody(request);
        const dc = normalizeAndValidateDomain(body.domain, { allowWildcard: true });
        if (!dc.ok) return jsonResponse({ error: dc.error }, 400);
        const rawSlug = stripInvisibleChars(body.slug);
        const sc = normalizeAndValidateSlug(rawSlug, cfg.adminPath);
        const targetSlug = sc.ok ? sc.slug : rawSlug.replace(/^\/+|\/+$/g, '');
        if (!targetSlug) return jsonResponse({ error: '请指定要删除的路径' }, 400);

        const existing = normalizeRow(
          await db
            .prepare('SELECT domain, slug, url, locked FROM links WHERE domain = ? AND slug = ?')
            .bind(dc.domain, targetSlug)
            .first()
        );
        if (existing && existing.locked) {
          return jsonResponse({ error: '该链接已开启「防篡改锁定」，禁止删除（请先解锁）' }, 423);
        }

        await db.batch([
          db.prepare('DELETE FROM links WHERE domain = ? AND slug = ?').bind(dc.domain, targetSlug),
          db.prepare('DELETE FROM link_click_ips WHERE domain = ? AND slug = ?').bind(dc.domain, targetSlug),
          db.prepare('DELETE FROM link_twitter_sources WHERE domain = ? AND slug = ?').bind(dc.domain, targetSlug),
        ]);
        if (existing) {
          await writeAudit(
            db,
            'LINK_DELETE',
            formatAuditRouteTarget(dc.domain, targetSlug),
            `已删除 (原目标: ${existing.url})`,
            reqCtx
          );
        }
        return jsonResponse({ ok: true });
      }

      if (subPath === '/import' && method === 'POST') {
        const body = await readJsonBody(request);
        const list = Array.isArray(body.links) ? body.links : [];
        if (list.length === 0) return jsonResponse({ error: '导入列表为空' }, 400);
        if (list.length > 500) return jsonResponse({ error: '单次最多支持导入 500 条记录' }, 400);

        const domRes = await db.prepare('SELECT domain FROM custom_domains').all();
        const validDomains = new Set((domRes.results || []).map((r) => String(r.domain)));

        let imported = 0;
        let skipped = 0;
        const now = new Date().toISOString();
        const pendingStmts = [];
        const upsertSql = `INSERT INTO links (domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at)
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
               WHERE links.locked = 0`;

        for (const raw of list) {
          if (!raw || typeof raw !== 'object') {
            skipped += 1;
            continue;
          }
          const dc = normalizeAndValidateDomain(raw.domain, { allowWildcard: true });
          if (!dc.ok || (dc.domain !== '*' && !validDomains.has(dc.domain))) {
            skipped += 1;
            continue;
          }
          const sc = normalizeAndValidateSlug(String(raw.slug || ''), cfg.adminPath);
          if (!sc.ok) {
            skipped += 1;
            continue;
          }
          const tc = await parseAndValidateCandidateTargets(db, raw, reqCtx, sc.slug, [], dc.domain, validDomains);
          if (!tc.ok) {
            skipped += 1;
            continue;
          }
          const bc = await parseAndValidateOptionalRedirectUrl(
            db,
            raw.twitter_bot_url,
            reqCtx,
            sc.slug,
            dc.domain,
            validDomains,
            'X / Twitter 爬虫专用地址'
          );
          if (!bc.ok) {
            skipped += 1;
            continue;
          }
          const ntc = await parseAndValidateOptionalRedirectUrl(
            db,
            raw.non_twitter_url,
            reqCtx,
            sc.slug,
            dc.domain,
            validDomains,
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
          const lastAccessedAt = raw.last_accessed_at ? sanitizeIsoDate(raw.last_accessed_at, null) : null;

          pendingStmts.push(
            db
              .prepare(upsertSql)
              .bind(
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
              )
          );
        }

        // 每 50 条一个 D1 batch，大幅降低网络往返耗时
        for (let i = 0; i < pendingStmts.length; i += 50) {
          const chunk = pendingStmts.slice(i, i + 50);
          const results = await db.batch(chunk);
          for (const res of results) {
            if (Number(res && res.meta && res.meta.changes) > 0) imported += 1;
            else skipped += 1;
          }
        }

        await writeAudit(db, 'LINK_IMPORT', 'batch', `成功导入 ${imported} 条，跳过 ${skipped} 条`, reqCtx);
        return jsonResponse({ ok: true, imported, skipped });
      }

      return jsonResponse({ error: '未知的 API 接口' }, 404);
    } catch (err) {
      if (err instanceof HttpError) return jsonResponse({ error: err.message }, err.status);
      console.error('CF Admin API Error:', err);
      return jsonResponse({ error: '服务器内部错误' }, 500);
    }
  }

  // ==========================================================================
  // Workers 主入口：fetch & scheduled
  // ==========================================================================

  async function handleFetch(request, env, ctx) {
    try {
      const db = env.DB;
      if (!db) {
        return jsonResponse({ error: '未绑定 D1 数据库 (binding: DB)' }, 500);
      }
      const cfg = parseEnvConfig(env);
      await ensureBootstrap(db, cfg);

      const url = new URL(request.url);
      const pathname = url.pathname;
      const method = request.method.toUpperCase();
      const clientIp =
        normalizeIp(request.headers.get('cf-connecting-ip')) ||
        normalizeIp((request.headers.get('x-forwarded-for') || '').split(',')[0]) ||
        '0.0.0.0';
      const userAgent = request.headers.get('user-agent') || '';
      const reqCtx = {
        url,
        host: url.host,
        origin: url.origin,
        isHttps: url.protocol === 'https:',
        clientIp,
        userAgent,
      };

      if (pathname === '/healthz') {
        const corsHeaders = {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
        };
        if (method === 'OPTIONS') {
          return new Response(null, { status: 204, headers: corsHeaders });
        }
        return jsonResponse({ status: 'ok', runtime: 'cloudflare-workers' }, 200, corsHeaders);
      }

      const isAdminAllowed = !cfg.ipAllowlist || cfg.ipAllowlist.has(clientIp);

      if (pathname.startsWith(cfg.apiPrefix)) {
        if (!isAdminAllowed) {
          return renderLandingOr404({ host: url.host, isRoot: false, slug: pathname.slice(1) });
        }
        return await handleAdminApi(request, db, cfg, reqCtx, ctx);
      }

      if (method !== 'GET' && method !== 'HEAD') {
        return new Response('Method Not Allowed', {
          status: 405,
          headers: { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }

      if (pathname === cfg.adminPath || pathname === cfg.adminPath + '/') {
        if (!isAdminAllowed) {
          return renderLandingOr404({ host: url.host, isRoot: false, slug: pathname.slice(1) });
        }
        return renderAdminHtmlResponse(cfg.adminPath);
      }

      if (pathname === '/favicon.ico') {
        return new Response(null, { status: 204, headers: { 'Cache-Control': 'public, max-age=86400' } });
      }
      if (pathname === '/robots.txt') {
        return new Response('User-agent: *\nDisallow:\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }

      let slug = '@';
      if (pathname !== '/') {
        try {
          slug = stripInvisibleChars(decodeURIComponent(pathname)).replace(/^\/+|\/+$/g, '') || '@';
        } catch {
          slug = pathname.replace(/^\/+|\/+$/g, '') || '@';
        }
      }

      const reqDomain = url.hostname.toLowerCase();
      const domainRec = await db
        .prepare('SELECT enabled FROM custom_domains WHERE domain = ?')
        .bind(reqDomain)
        .first();
      if (domainRec && Number(domainRec.enabled) === 0) {
        return renderLandingOr404({ host: url.host, isRoot: false, slug });
      }

      let link = normalizeRow(
        await db
          .prepare(
            'SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = ? AND slug = ?'
          )
          .bind(reqDomain, slug)
          .first()
      );
      if (!link) {
        link = normalizeRow(
          await db
            .prepare(
              "SELECT domain, slug, url, targets_json, status_code, clicks, note, enabled, locked, smart_route, wechat_tip, twitter_bot_url, non_twitter_url, created_at, updated_at, last_accessed_at FROM links WHERE domain = '*' AND slug = ?"
            )
            .bind(slug)
            .first()
        );
      }

      if (!link || !link.enabled) {
        return renderLandingOr404({ host: url.host, isRoot: slug === '@', slug });
      }

      // 0. X / Twitter 爬虫 (Twitterbot) 单独 302 跳转（0 写库、不计点击）
      if (link.twitter_bot_url && isTwitterBot(userAgent)) {
        const botTarget = mergeIncomingQuery(link.twitter_bot_url, url.searchParams);
        let safeBotLocation = botTarget;
        try {
          safeBotLocation = new URL(botTarget).toString();
        } catch {
          safeBotLocation = encodeURI(botTarget);
        }
        return new Response(null, {
          status: 302,
          headers: {
            Location: safeBotLocation,
            'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
            Vary: 'Referer, User-Agent',
            'Referrer-Policy': 'no-referrer',
          },
        });
      }

      const refererHeader = request.headers.get('referer') || '';

      // 0.5 按来源分流：若配置了非 X / Twitter 来源跳转地址，直接打开或非推特来源访问时 302 分流且不计入点击数（0 写库）
      if (link.non_twitter_url) {
        if (!isFromTwitterTraffic(userAgent, refererHeader)) {
          const fallbackTarget = mergeIncomingQuery(link.non_twitter_url, url.searchParams);
          let safeFallbackLocation = fallbackTarget;
          try {
            safeFallbackLocation = new URL(fallbackTarget).toString();
          } catch {
            safeFallbackLocation = encodeURI(fallbackTarget);
          }
          return new Response(null, {
            status: 302,
            headers: {
              Location: safeFallbackLocation,
              'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
              Vary: 'Referer, User-Agent',
              'X-Robots-Tag': 'noindex',
              'Referrer-Policy': 'no-referrer',
            },
          });
        }
      }

      const scheduleClick = () => {
        if (method !== 'GET') return;
        if (isAutomatedBot(userAgent, request)) return;
        const p = recordUniqueIpClick(db, link.domain, link.slug, clientIp, userAgent, refererHeader);
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(p);
      };

      // 1. 微信 / QQ 内置浏览器防拦引导
      if (method === 'GET' && link.wechat_tip && isWechatOrQqInApp(userAgent)) {
        scheduleClick();
        return renderWechatGuideResponse(url.toString());
      }

      // 2. 多候选备用链接客户端并发测速选线（仅面向真实浏览器，爬虫/社交预览机器人直接走下方 302 直跳以正常生成预览卡片）
      const acceptHeader = (request.headers.get('accept') || '').toLowerCase();
      if (
        method === 'GET' &&
        link.smart_route &&
        link.targets.length > 1 &&
        acceptHeader.includes('text/html') &&
        !isAutomatedBot(userAgent, request)
      ) {
        let alivePool = link.targets.filter((t) => t.healthy !== false).map((t) => t.url);
        if (alivePool.length === 0) alivePool = link.targets.map((t) => t.url);
        const ordered = [link.url, ...alivePool.filter((u) => u !== link.url)].map((u) =>
          mergeIncomingQuery(u, url.searchParams)
        );
        if (ordered.length > 1) {
          scheduleClick();
          return renderSmartRouteResponse(ordered);
        }
      }

      // 3. 常规 302 / 301 直跳（透传附加查询参数）
      const mergedUrl = mergeIncomingQuery(link.url, url.searchParams);
      let safeLocation = mergedUrl;
      try {
        safeLocation = new URL(mergedUrl).toString();
      } catch {
        safeLocation = encodeURI(mergedUrl);
      }

      // 启用了来源分流时强制 302 + no-store + Vary，防止同一浏览器在直接访问与推特访问间串缓存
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

      scheduleClick();
      return new Response(null, {
        status: statusCode,
        headers: redirectHeaders,
      });
    } catch (err) {
      console.error('Unhandled Worker Error:', err);
      return jsonResponse({ error: 'Internal Server Error' }, 500);
    }
  }

  async function handleScheduled(event, env, ctx) {
    const db = env.DB;
    if (!db) return;
    const cfg = parseEnvConfig(env);
    await ensureBootstrap(db, cfg);

    const now = Date.now();
    // 顺手清理过期的防爆破 IP 记录与过期会话，保持 D1 轻盈
    await db
      .batch([
        db
          .prepare('DELETE FROM login_attempts WHERE locked_until <= ? AND first_at < ?')
          .bind(now, now - loginLockoutMs),
        db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now),
      ])
      .catch(() => {});

    const intervalSec = await getConfiguredPatrolIntervalSec(db, cfg);
    if (intervalSec <= 0) return;

    const lastRow = await db.prepare("SELECT value FROM settings WHERE key = 'last_patrol_at'").first();
    if (lastRow && lastRow.value) {
      const elapsedSec = (Date.now() - Date.parse(String(lastRow.value))) / 1000;
      if (Number.isFinite(elapsedSec) && elapsedSec < intervalSec - 15) {
        return;
      }
    }

    const job = runHealthPatrol(db, { multiOnly: true });
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(job);
    } else {
      await job;
    }
  }

  return {
    fetch: handleFetch,
    scheduled: handleScheduled,
    runHealthPatrol,
  };
}

const defaultWorker = createWorkerHandler();
export default defaultWorker;
