import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import {
  createWorkerHandler,
  computeTotpCode,
  verifyTotpToken,
  probeUrlHealth,
  isFromTwitterTraffic,
  extractTwitterSourceInfo,
} from '../src/worker.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_SQL = fs.readFileSync(path.join(__dirname, '../schema.sql'), 'utf8');

/**
 * 基于 Node 24 原生 SQLite 的 Cloudflare D1 API 兼容测试适配器，
 * 附带写入 SQL 计数器，用来严格验证「重复 IP 0 次 UPDATE 写库优化」。
 */
function createMockD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);
  const metrics = { linkClickUpdates: 0, totalWrites: 0, rowsWritten: 0 };

  function makeStmt(sql, boundParams = []) {
    return {
      sql,
      params: boundParams,
      bind(...args) {
        return makeStmt(sql, args);
      },
      async first() {
        const row = sqlite.prepare(sql).get(...boundParams);
        return row === undefined ? null : row;
      },
      async all() {
        const results = sqlite.prepare(sql).all(...boundParams);
        return { success: true, results, meta: { changes: 0 } };
      },
      async run() {
        const upper = sql.trim().toUpperCase();
        if (upper.startsWith('INSERT') || upper.startsWith('UPDATE') || upper.startsWith('DELETE')) {
          metrics.totalWrites += 1;
          if (upper.startsWith('UPDATE LINKS SET CLICKS = CLICKS + 1')) {
            metrics.linkClickUpdates += 1;
          }
        }
        const info = sqlite.prepare(sql).run(...boundParams);
        const changed = Number(info.changes) || 0;
        if (upper.startsWith('INSERT') || upper.startsWith('UPDATE') || upper.startsWith('DELETE')) {
          metrics.rowsWritten += changed;
        }
        return {
          success: true,
          results: [],
          meta: { changes: changed, last_row_id: Number(info.lastInsertRowid) || 0 },
        };
      },
    };
  }

  return {
    metrics,
    close() {
      sqlite.close();
    },
    prepare(sql) {
      return makeStmt(sql, []);
    },
    async batch(stmts) {
      sqlite.exec('BEGIN');
      try {
        const out = [];
        for (const s of stmts) {
          out.push(await s.run());
        }
        sqlite.exec('COMMIT');
        return out;
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
    },
  };
}

function createWaitUntilCollector() {
  const pending = [];
  return {
    ctx: {
      waitUntil(p) {
        pending.push(Promise.resolve(p));
      },
    },
    async flush() {
      await Promise.all(pending.splice(0, pending.length));
    },
  };
}

async function callWorker(worker, env, url, init = {}) {
  const collector = createWaitUntilCollector();
  const req = new Request(url, init);
  const res = await worker.fetch(req, env, collector.ctx);
  await collector.flush();
  return res;
}

test('CF Workers 基础与安全：健康检查、CSP Nonce 内嵌脚本无语法错误、Web Crypto TOTP 标准向量与防 SSRF', async () => {
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(await computeTotpCode(rfcSecret, 1), '287082');
  const ok = await verifyTotpToken(rfcSecret, '287082', 59 * 1000, -1);
  assert.equal(ok.valid, true);
  assert.equal(ok.step, 1);
  const replay = await verifyTotpToken(rfcSecret, '287082', 59 * 1000, 1);
  assert.equal(replay.valid, false);
  assert.equal(replay.replayed, true);

  const ssrfBlocked = await probeUrlHealth('http://169.254.169.254/latest/meta-data/', {
    allowPrivate: false,
  });
  assert.equal(ssrfBlocked.healthy, false);

  const cgnatBlocked = await probeUrlHealth('http://100.100.100.200/latest/meta-data/', {
    allowPrivate: false,
  });
  assert.equal(cgnatBlocked.healthy, false);

  const db = createMockD1();
  const worker = createWorkerHandler({ pbkdf2Iterations: 1000 });
  const env = {
    DB: db,
    ADMIN_PASSWORD: 'StrongCfPassword#2026!',
    ADMIN_PATH: '/console-cf',
  };

  try {
    const health = await callWorker(worker, env, 'https://go.example.com/healthz');
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('access-control-allow-origin'), '*');
    assert.equal((await health.json()).runtime, 'cloudflare-workers');

    const defaultAdmin = await callWorker(worker, env, 'https://go.example.com/admin');
    assert.equal(defaultAdmin.status, 404);

    const adminRes = await callWorker(worker, env, 'https://go.example.com/console-cf');
    assert.equal(adminRes.status, 200);
    assert.match(adminRes.headers.get('content-security-policy') || '', /script-src 'nonce-/);
    const html = await adminRes.text();
    const m = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.ok(m, '后台页面应包含内嵌 Nonce 脚本');
    assert.doesNotThrow(() => new vm.Script(m[1]));
  } finally {
    db.close();
  }
});

test('CF Workers 防入侵：弱密码锁死、D1 分布式防爆破锁 IP、2FA 两步验证与单条防篡改锁', async () => {
  const dbWeak = createMockD1();
  const workerWeak = createWorkerHandler({ pbkdf2Iterations: 1000 });
  try {
    const lockedRes = await callWorker(
      workerWeak,
      { DB: dbWeak, ADMIN_PASSWORD: 'password123', ADMIN_PATH: '/admin' },
      'https://go.example.com/admin/api/login',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'ShortLinkAdmin' },
        body: JSON.stringify({ password: 'password123' }),
      }
    );
    assert.equal(lockedRes.status, 503);
  } finally {
    dbWeak.close();
  }

  const db = createMockD1();
  const worker = createWorkerHandler({ pbkdf2Iterations: 1000, maxLoginAttempts: 3, loginLockoutMs: 60_000 });
  const env = { DB: db, ADMIN_PASSWORD: 'StrongCfPassword#2026!', ADMIN_PATH: '/admin' };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '198.51.100.77',
  };

  try {
    // 连续 3 次错密触发 D1 分布式 IP 锁定
    for (let i = 1; i <= 3; i++) {
      const r = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
        method: 'POST',
        headers: baseHeaders,
        body: JSON.stringify({ password: 'wrong-' + i }),
      });
      assert.equal(r.status, i < 3 ? 401 : 429);
    }

    // 换正常 IP 登录并开启 2FA
    const okLogin = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: { ...baseHeaders, 'CF-Connecting-IP': '203.0.113.5' },
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(okLogin.status, 200);
    const cookie = (okLogin.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, 'CF-Connecting-IP': '203.0.113.5', Cookie: cookie };

    const setupData = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/security/totp/setup', {
        method: 'POST',
        headers: authed,
      })
    ).json();
    const stepNow = Math.floor(Date.now() / 1000 / 30);
    const enableRes = await callWorker(worker, env, 'https://go.example.com/admin/api/security/totp/enable', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        password: 'StrongCfPassword#2026!',
        totp_code: await computeTotpCode(setupData.secret, stepNow),
      }),
    });
    assert.equal(enableRes.status, 200);

    // 仅凭正确密码不带 2FA 码被拒
    const stolenPw = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: { ...baseHeaders, 'CF-Connecting-IP': '203.0.113.9' },
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(stolenPw.status, 401);
  } finally {
    db.close();
  }
});

test('CF Workers 核心路由：独立 IP 去重且重复 IP 0 次 UPDATE 写库、多域名优先级、CF 自动绑域与 X 爬虫 302 分流', async () => {
  const db = createMockD1();
  const cfCalls = [];
  const mockFetch = async (url, init = {}) => {
    const s = String(url);
    cfCalls.push({ method: init.method || 'GET', url: s });
    if (s.includes('/client/v4/zones')) {
      return new Response(
        JSON.stringify({ success: true, result: [{ id: 'zone-123', name: 'example.com' }] }),
        { status: 200 }
      );
    }
    if (s.includes('/workers/domains') && init.method === 'PUT') {
      return new Response(JSON.stringify({ success: true, result: { id: 'cf-dom-999' } }), { status: 200 });
    }
    if (s.includes('/workers/domains/cf-dom-999') && init.method === 'DELETE') {
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }
    if (s === 'https://vip.example.com/healthz') {
      return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
    }
    return new Response('OK', { status: 200 });
  };

  const worker = createWorkerHandler({ pbkdf2Iterations: 1000, fetchImpl: mockFetch });
  const env = {
    DB: db,
    ADMIN_PASSWORD: 'StrongCfPassword#2026!',
    ADMIN_PATH: '/admin',
    PRIMARY_DOMAINS: 'main.example.com',
    CF_API_TOKEN: 'mock-cf-token',
    CF_ACCOUNT_ID: 'acc-123',
    CF_WORKER_NAME: 'url-redirect',
  };

  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.1',
  };

  try {
    const login = await callWorker(worker, env, 'https://main.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 1. 添加自定义域名 vip.example.com（自动调用 CF Custom Domains API）
    const addDom = await callWorker(worker, env, 'https://main.example.com/admin/api/domains', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: 'vip.example.com', note: 'VIP 专属' }),
    });
    assert.equal(addDom.status, 201);
    const addDomJson = await addDom.json();
    assert.equal(addDomJson.domain.https_status, 'active');
    assert.equal(addDomJson.domain.cf_domain_id, 'cf-dom-999');

    // 验证通过同域 HTTPS 自身直判与浏览器端 client_probe 上报（彻底避开 CF Workers 自调 522）
    const selfVerify = await (
      await callWorker(worker, env, 'https://main.example.com/admin/api/domains/verify', {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({ domain: 'main.example.com' }),
      })
    ).json();
    assert.equal(selfVerify.ok, true);
    assert.equal(selfVerify.https_status, 'active');

    const clientVerify = await (
      await callWorker(worker, env, 'https://main.example.com/admin/api/domains/verify', {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({ domain: 'vip.example.com', client_probe: 'active' }),
      })
    ).json();
    assert.equal(clientVerify.ok, true);
    assert.equal(clientVerify.https_status, 'active');

    // 2. 创建通用路由 (*) 与专属域名路由 (vip.example.com) + X 爬虫分流 + 微信引导
    await callWorker(worker, env, 'https://main.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'go',
        url: 'https://global-target.example.org/app',
        twitter_bot_url: 'https://card.example.net/cover',
        wechat_tip: true,
      }),
    });
    await callWorker(worker, env, 'https://main.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: 'vip.example.com',
        slug: 'go',
        url: 'https://vip-target.example.org/app',
      }),
    });

    // 3. 验证多域名优先级 + 附加参数透传（携带真实手机浏览器 UA）
    const realUa = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';
    const hitMain = await callWorker(worker, env, 'https://main.example.com/go?ref=123', {
      headers: { 'CF-Connecting-IP': '198.51.100.10', 'User-Agent': realUa },
    });
    assert.equal(hitMain.status, 302);
    assert.equal(hitMain.headers.get('location'), 'https://global-target.example.org/app?ref=123');

    const hitVip = await callWorker(worker, env, 'https://vip.example.com/go', {
      headers: { 'CF-Connecting-IP': '198.51.100.10', 'User-Agent': realUa },
    });
    assert.equal(hitVip.status, 302);
    assert.equal(hitVip.headers.get('location'), 'https://vip-target.example.org/app');

    // 4. 验证同一 IP 再连续点击 5 次 main.example.com/go -> clicks 保持 1，且 0 次额外 UPDATE links 写入！
    const updatesBeforeRepeat = db.metrics.linkClickUpdates;
    for (let i = 0; i < 5; i++) {
      await callWorker(worker, env, 'https://main.example.com/go', {
        headers: { 'CF-Connecting-IP': '198.51.100.10', 'User-Agent': realUa },
      });
    }
    assert.equal(db.metrics.linkClickUpdates, updatesBeforeRepeat, '重复 IP 访问不得执行 UPDATE links 写库');

    // 4.5 验证常见搜索引擎/社媒/AI/监控爬虫、curl、空 UA 与 prefetch 预加载均照常跳转但 0 写库、0 计数
    const writesBeforeBots = db.metrics.totalWrites;
    const crawlerUas = [
      '',
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
      'Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)',
      'Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 Bytespider',
      'TelegramBot (like TwitterBot)',
      'facebookexternalhit/1.1',
      'GPTBot/1.0',
      'curl/8.5.0',
      'python-requests/2.31.0',
      'Mozilla/5.0 HeadlessChrome/125.0.0.0 Safari/537.36',
      'WhatsApp/2.23.20.0',
    ];
    for (let i = 0; i < crawlerUas.length; i++) {
      const r = await callWorker(worker, env, 'https://vip.example.com/go', {
        headers: { 'CF-Connecting-IP': `198.51.100.${100 + i}`, 'User-Agent': crawlerUas[i] },
      });
      assert.equal(r.status, 302);
    }
    const prefetchRes = await callWorker(worker, env, 'https://vip.example.com/go', {
      headers: {
        'CF-Connecting-IP': '198.51.100.220',
        'User-Agent': realUa,
        'Sec-Purpose': 'prefetch',
      },
    });
    assert.equal(prefetchRes.status, 302);
    assert.equal(db.metrics.totalWrites, writesBeforeBots, '所有爬虫与预加载请求应完全 0 D1 写库');

    const linksAfterBots = await (
      await callWorker(worker, env, 'https://main.example.com/admin/api/links', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.1' },
      })
    ).json();
    assert.equal(
      linksAfterBots.links.find((l) => l.domain === 'vip.example.com' && l.slug === 'go').clicks,
      1,
      '爬虫访问不应增加 vip.example.com/go 点击数'
    );

    // 5. 验证 Twitterbot 单独 302 且 0 写库、不计点击
    const writesBeforeBot = db.metrics.totalWrites;
    const botRes = await callWorker(worker, env, 'https://main.example.com/go?src=x', {
      headers: {
        'User-Agent': 'Twitterbot/1.0',
        Accept: 'text/html',
        'CF-Connecting-IP': '199.16.156.10',
      },
    });
    assert.equal(botRes.status, 302);
    assert.equal(botRes.headers.get('location'), 'https://card.example.net/cover?src=x');
    assert.equal(db.metrics.totalWrites, writesBeforeBot, 'Twitterbot 抓取应完全 0 D1 写库');

    // 6. 验证微信内置浏览器引导页脚本合法
    const wxRes = await callWorker(worker, env, 'https://main.example.com/go', {
      headers: {
        'User-Agent': 'Mozilla/5.0 (iPhone) MicroMessenger/8.0.50',
        'CF-Connecting-IP': '198.51.100.20',
      },
    });
    assert.equal(wxRes.status, 200);
    const wxHtml = await wxRes.text();
    assert.ok(wxHtml.includes('在默认浏览器中打开'));
    const wxScript = wxHtml.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.doesNotThrow(() => new vm.Script(wxScript[1]));

    // 7. 删专属路由后删自定义域名，触发 CF 自动解绑
    await callWorker(worker, env, 'https://main.example.com/admin/api/links', {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'vip.example.com', slug: 'go' }),
    });
    const delDom = await callWorker(worker, env, 'https://main.example.com/admin/api/domains', {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'vip.example.com' }),
    });
    assert.equal(delDom.status, 200);
    assert.ok(cfCalls.some((c) => c.method === 'DELETE' && c.url.includes('cf-dom-999')));
  } finally {
    db.close();
  }
});

test('CF Workers Cron 自动巡检故障切换与兼容 Docker 版 JSON 备份导入', async () => {
  const db = createMockD1();
  let line1Ok = false;
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.includes('line1.example.org')) {
      return line1Ok ? new Response('OK', { status: 200 }) : new Response('Forbidden', { status: 403 });
    }
    return new Response('OK', { status: 200 });
  };

  const worker = createWorkerHandler({ pbkdf2Iterations: 1000, fetchImpl: mockFetch });
  const env = { DB: db, ADMIN_PASSWORD: 'StrongCfPassword#2026!', ADMIN_PATH: '/admin' };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.1',
  };

  try {
    const login = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 使用与 Docker 版一致的备份格式导入多备用链
    const imp = await callWorker(worker, env, 'https://go.example.com/admin/api/import', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        links: [
          {
            domain: '*',
            slug: 'dl',
            targets: [{ url: 'https://line1.example.org/dl' }, { url: 'https://line2.example.org/dl' }],
            clicks: 99,
            locked: 1,
            smart_route: 1,
          },
        ],
      }),
    });
    assert.equal((await imp.json()).imported, 1);

    // 触发 Cloudflare Cron 定时巡检 -> line1 报 403 -> 自动无缝切至 line2
    const collector = createWaitUntilCollector();
    await worker.scheduled({ cron: '*/3 * * * *' }, env, collector.ctx);
    await collector.flush();

    const hitAfterFailover = await callWorker(worker, env, 'https://go.example.com/dl');
    assert.equal(hitAfterFailover.status, 302);
    assert.equal(hitAfterFailover.headers.get('location'), 'https://line2.example.org/dl');

    // 验证多备用池在真实浏览器 Accept: text/html 下输出测速页脚本无语法错误，
    // 而爬虫 / 社交卡片抓取器 / 空 UA 即使带 Accept: text/html 也直接 302 跳转（避免被测速页拦住导致无预览卡片）
    line1Ok = true;
    await callWorker(worker, env, 'https://go.example.com/admin/api/health-check', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'dl' }),
    });
    const writesBeforeSmartBots = db.metrics.totalWrites;
    for (const botUa of [
      'TelegramBot (like TwitterBot)',
      'facebookexternalhit/1.1',
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      '',
    ]) {
      const botSmartRes = await callWorker(worker, env, 'https://go.example.com/dl', {
        headers: {
          Accept: 'text/html,application/xhtml+xml',
          'User-Agent': botUa,
          'CF-Connecting-IP': '198.51.100.150',
        },
      });
      assert.equal(botSmartRes.status, 302, `爬虫/空UA (${botUa}) 命中 smart_route 应直接 302 跳转`);
      assert.equal(botSmartRes.headers.get('location'), 'https://line1.example.org/dl');
    }
    assert.equal(db.metrics.totalWrites, writesBeforeSmartBots, '爬虫访问 smart_route 不得写入 D1');

    const raceRes = await callWorker(worker, env, 'https://go.example.com/dl', {
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'User-Agent':
          'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1',
        'CF-Connecting-IP': '198.51.100.151',
      },
    });
    assert.equal(raceRes.status, 200);
    const raceHtml = await raceRes.text();
    const m = raceHtml.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.ok(m);
    assert.doesNotThrow(() => new vm.Script(m[1]));
  } finally {
    db.close();
  }
});

test('CF Workers 深度回归：保存即异步测活切换、公平轮巡不饿死、防自锁保护与 Cron 清理过期防爆破/会话', async () => {
  const db = createMockD1();
  const probedUrls = [];
  const mockFetch = async (url) => {
    const s = String(url);
    probedUrls.push(s);
    if (s.includes('dead-first.example.org')) {
      return new Response('Forbidden', { status: 403 });
    }
    return new Response('OK', { status: 200 });
  };

  // 将单轮上限设为 2，验证超过上限时按「从未检测 -> 最久未检测」公平轮巡
  const worker = createWorkerHandler({
    pbkdf2Iterations: 1000,
    fetchImpl: mockFetch,
    maxUrlsPerPatrol: 2,
  });
  const env = {
    DB: db,
    ADMIN_PASSWORD: 'StrongCfPassword#2026!',
    ADMIN_PATH: '/admin',
    PRIMARY_DOMAINS: 'main.example.com',
    HEALTH_CHECK_INTERVAL_SEC: '180',
  };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.88',
  };

  try {
    const login = await callWorker(worker, env, 'https://main.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 1. 新增自定义域名 ops.example.com，然后通过 ops.example.com 访问后台，验证禁止停用/删除当前管理域名（防自锁）
    const addOps = await callWorker(worker, env, 'https://main.example.com/admin/api/domains', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: 'ops.example.com', note: '备用后台域' }),
    });
    assert.equal(addOps.status, 201);

    const selfToggle = await callWorker(worker, env, 'https://ops.example.com/admin/api/domains/toggle', {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ domain: 'ops.example.com', enabled: false }),
    });
    assert.equal(selfToggle.status, 400);

    const selfDelete = await callWorker(worker, env, 'https://ops.example.com/admin/api/domains', {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'ops.example.com' }),
    });
    assert.equal(selfDelete.status, 400);

    // 2. 新建多备用链（首链 403、次链 200），无需等待 Cron，保存时通过 ctx.waitUntil 自动测活并切至次链
    const createRes = await callWorker(worker, env, 'https://main.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'instant',
        urls: ['https://dead-first.example.org/a', 'https://alive-second.example.org/b'],
        smart_route: false,
      }),
    });
    assert.equal(createRes.status, 201);

    const hitInstant = await callWorker(worker, env, 'https://main.example.com/instant', {
      headers: {
        'CF-Connecting-IP': '198.51.100.33',
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) Safari/604.1',
      },
    });
    assert.equal(hitInstant.status, 302);
    assert.equal(hitInstant.headers.get('location'), 'https://alive-second.example.org/b');

    // 3. 通过导入新增 2 条未检测的多备用链（共 4 个全新 URL），测试单轮上限=2 的公平轮巡
    const imp = await callWorker(worker, env, 'https://main.example.com/admin/api/import', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        links: [
          {
            domain: '*',
            slug: 'fair-a',
            targets: [{ url: 'https://fair-1.example.org/1' }, { url: 'https://fair-2.example.org/2' }],
          },
          {
            domain: '*',
            slug: 'fair-b',
            targets: [{ url: 'https://fair-3.example.org/3' }, { url: 'https://fair-4.example.org/4' }],
          },
        ],
      }),
    });
    assert.equal((await imp.json()).imported, 2);

    // 顺便插入一条过期会话与一条过期防爆破记录，验证 Cron 自动清理
    await db
      .prepare('INSERT INTO sessions (token_hash, pw_fingerprint, ip, ua, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind('expired-tok-hash-1', 'fp-1', '198.51.100.9', 'test', 1, 2)
      .run();
    await db
      .prepare('INSERT INTO login_attempts (ip, count, first_at, locked_until) VALUES (?, ?, ?, ?)')
      .bind('198.51.100.99', 5, 1, 2)
      .run();

    probedUrls.length = 0;
    const c1 = createWaitUntilCollector();
    await worker.scheduled({ cron: '*/3 * * * *' }, env, c1.ctx);
    await c1.flush();
    assert.equal(probedUrls.length, 2, '第 1 轮 Cron 最多检测 maxUrlsPerPatrol=2 个从未检测的 URL');

    // 模拟 3 分钟后下一轮 Cron 到期（将 last_patrol_at 回拨 4 分钟）
    await db
      .prepare("UPDATE settings SET value = ? WHERE key = 'last_patrol_at'")
      .bind(new Date(Date.now() - 4 * 60 * 1000).toISOString())
      .run();

    const c2 = createWaitUntilCollector();
    await worker.scheduled({ cron: '*/3 * * * *' }, env, c2.ctx);
    await c2.flush();
    assert.equal(probedUrls.length, 4, '第 2 轮 Cron 应优先覆盖另外 2 个从未检测的 URL');
    const uniqueProbed = new Set(probedUrls);
    for (const expected of [
      'https://fair-1.example.org/1',
      'https://fair-2.example.org/2',
      'https://fair-3.example.org/3',
      'https://fair-4.example.org/4',
    ]) {
      assert.ok(uniqueProbed.has(expected), `两轮公平轮巡后应覆盖 ${expected}`);
    }

    const expiredSess = await db
      .prepare('SELECT token_hash FROM sessions WHERE token_hash = ?')
      .bind('expired-tok-hash-1')
      .first();
    assert.equal(expiredSess, null, 'Cron 应自动清理过期会话');
    const expiredAttempt = await db
      .prepare('SELECT ip FROM login_attempts WHERE ip = ?')
      .bind('198.51.100.99')
      .first();
    assert.equal(expiredAttempt, null, 'Cron 应自动清理已解封的过期防爆破记录');
  } finally {
    db.close();
  }
});

test('CF Workers 按来源分流：直接/非推特来源跳兜底地址且 0 写库不计点击，推特多途径访问正常跳主目标并计点击，且支持旧库自动迁移', async () => {
  // 1. 单元测试 isFromTwitterTraffic 各途径识别边界
  const realSafariUa =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://t.co/abc1234'), true);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://x.com/user/status/123'), true);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://mobile.x.com/home'), true);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://twitter.com/user'), true);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://mobile.twitter.com/user'), true);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'android-app://com.twitter.android/'), true);
  assert.equal(isFromTwitterTraffic('Mozilla/5.0 (iPhone) Twitter for iPhone', ''), true);
  assert.equal(isFromTwitterTraffic('TwitterAndroid/10.20', ''), true);

  // 非推特或伪造后缀与爬虫均不可误判
  assert.equal(isFromTwitterTraffic(realSafariUa, ''), false);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://www.google.com/'), false);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://notx.com/'), false);
  assert.equal(isFromTwitterTraffic(realSafariUa, 'https://faket.co/abc'), false);
  assert.equal(isFromTwitterTraffic('Twitterbot/1.0', 'https://t.co/abc'), false);

  // 2. 模拟线上旧版 D1 数据库（不含 non_twitter_url 列），验证 ensureBootstrap 自动平滑加列
  const oldSchemaSql = SCHEMA_SQL.replace(/\s*non_twitter_url TEXT NOT NULL DEFAULT '',/, '');
  const sqliteOld = new DatabaseSync(':memory:');
  sqliteOld.exec(oldSchemaSql);
  const db = createMockD1();
  // 借用旧表验证独立 mock 适配器
  const oldMetrics = { totalWrites: 0 };
  const makeOldStmt = (sql, boundParams = []) => ({
    sql,
    params: boundParams,
    bind(...args) {
      return makeOldStmt(sql, args);
    },
    async first() {
      const row = sqliteOld.prepare(sql).get(...boundParams);
      return row === undefined ? null : row;
    },
    async all() {
      const results = sqliteOld.prepare(sql).all(...boundParams);
      return { success: true, results, meta: { changes: 0 } };
    },
    async run() {
      const upper = sql.trim().toUpperCase();
      if (upper.startsWith('INSERT') || upper.startsWith('UPDATE') || upper.startsWith('DELETE')) {
        oldMetrics.totalWrites += 1;
      }
      const info = sqliteOld.prepare(sql).run(...boundParams);
      return {
        success: true,
        results: [],
        meta: { changes: Number(info.changes) || 0, last_row_id: Number(info.lastInsertRowid) || 0 },
      };
    },
  });
  const oldDb = {
    prepare: (sql) => makeOldStmt(sql, []),
    async batch(stmts) {
      sqliteOld.exec('BEGIN');
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        sqliteOld.exec('COMMIT');
        return out;
      } catch (err) {
        sqliteOld.exec('ROLLBACK');
        throw err;
      }
    },
  };

  const worker = createWorkerHandler({ pbkdf2Iterations: 1000 });
  const env = { DB: oldDb, ADMIN_PASSWORD: 'StrongCfPassword#2026!', ADMIN_PATH: '/admin' };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.40',
  };

  try {
    const login = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 校验非法协议与防自环
    const badSplit = await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'offer',
        url: 'https://real-offer.example.org/landing',
        non_twitter_url: 'javascript:alert(1)',
      }),
    });
    assert.equal(badSplit.status, 400);

    // 创建按条配置了非推特来源兜底地址（速卖通）且同时带 Twitterbot 卡片地址与 301 的规则
    const createRes = await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'offer',
        url: 'https://real-offer.example.org/landing',
        status_code: 301,
        twitter_bot_url: 'https://card.example.net/preview',
        non_twitter_url: 'www.aliexpress.com/item/123.html',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()).link;
    assert.equal(created.non_twitter_url, 'https://www.aliexpress.com/item/123.html');

    // A. 直接打开（无 Referer）与其他网站来源 -> 302 跳速卖通，且 0 写库、0 点击
    const writesBeforeDirect = oldMetrics.totalWrites;
    const directHit = await callWorker(worker, env, 'https://go.example.com/offer?k=1', {
      headers: { 'User-Agent': realSafariUa, 'CF-Connecting-IP': '198.51.100.11' },
    });
    assert.equal(directHit.status, 302);
    assert.equal(directHit.headers.get('location'), 'https://www.aliexpress.com/item/123.html?k=1');
    assert.match(directHit.headers.get('vary') || '', /Referer/i);

    const googleHit = await callWorker(worker, env, 'https://go.example.com/offer', {
      headers: {
        'User-Agent': realSafariUa,
        Referer: 'https://www.google.com/',
        'CF-Connecting-IP': '198.51.100.12',
      },
    });
    assert.equal(googleHit.status, 302);
    assert.equal(googleHit.headers.get('location'), 'https://www.aliexpress.com/item/123.html');

    // B. Twitterbot 抓取卡片 -> 优先走 twitter_bot_url，且 0 写库、0 点击
    const botHit = await callWorker(worker, env, 'https://go.example.com/offer', {
      headers: { 'User-Agent': 'Twitterbot/1.0', 'CF-Connecting-IP': '199.16.156.11' },
    });
    assert.equal(botHit.status, 302);
    assert.equal(botHit.headers.get('location'), 'https://card.example.net/preview');
    assert.equal(oldMetrics.totalWrites, writesBeforeDirect, '直接打开、非推特来源与爬虫访问均不得写入 D1');

    // C. 从推特帖子点击（t.co / x.com / Android App）-> 强制 302 防串缓存跳转至真实目标，且正确计独立 IP 点击
    const fromTco = await callWorker(worker, env, 'https://go.example.com/offer?src=tw', {
      headers: {
        'User-Agent': realSafariUa,
        Referer: 'https://t.co/xyz9876',
        'CF-Connecting-IP': '198.51.100.21',
      },
    });
    assert.equal(fromTco.status, 302, '开启来源分流时即使规则为 301 也应强制 302 防缓存污染');
    assert.equal(fromTco.headers.get('location'), 'https://real-offer.example.org/landing?src=tw');
    assert.match(fromTco.headers.get('vary') || '', /Referer/i);

    const fromAndroidApp = await callWorker(worker, env, 'https://go.example.com/offer', {
      headers: {
        'User-Agent': realSafariUa,
        Referer: 'android-app://com.twitter.android/',
        'CF-Connecting-IP': '198.51.100.22',
      },
    });
    assert.equal(fromAndroidApp.status, 302);
    assert.equal(fromAndroidApp.headers.get('location'), 'https://real-offer.example.org/landing');

    const linksJson = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.40' },
      })
    ).json();
    const offerRow = linksJson.links.find((l) => l.slug === 'offer');
    assert.equal(offerRow.clicks, 2, '仅统计来自 X / Twitter 的 2 次有效独立 IP 访问，直接访问与非推特来源不计入');

    // D. 编辑清空 non_twitter_url 后，直接打开恢复跳转到主目标地址
    await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({
        old_slug: 'offer',
        slug: 'offer',
        url: 'https://real-offer.example.org/landing',
        non_twitter_url: '',
      }),
    });
    const directAfterClear = await callWorker(worker, env, 'https://go.example.com/offer', {
      headers: { 'User-Agent': realSafariUa, 'CF-Connecting-IP': '198.51.100.23' },
    });
    assert.equal(directAfterClear.status, 302);
    assert.equal(directAfterClear.headers.get('location'), 'https://real-offer.example.org/landing');
  } finally {
    sqliteOld.close();
    db.close();
  }
});

test('CF Workers 资源用量监控 (/api/usage 与 GraphQL 60s 缓存) 及 Cron 跳过单链省写入优化', async () => {
  const db = createMockD1();
  const probedUrls = [];
  let graphqlCalls = 0;

  const mockFetch = async (url, init = {}) => {
    const s = String(url);
    if (s === 'https://api.cloudflare.com/client/v4/graphql') {
      graphqlCalls += 1;
      const auth = (init.headers && (init.headers.Authorization || init.headers.authorization)) || '';
      if (auth !== 'Bearer valid-readonly-analytics-token-123456') {
        return new Response(JSON.stringify({ errors: [{ message: 'Authentication error' }] }), { status: 403 });
      }
      return new Response(
        JSON.stringify({
          data: {
            viewer: {
              accounts: [
                {
                  workersInvocationsAdaptive: [
                    { sum: { requests: 18500, errors: 2, subrequests: 900 }, dimensions: { scriptName: 'url-redirect' } },
                    { sum: { requests: 500, errors: 0, subrequests: 10 }, dimensions: { scriptName: 'other-worker' } },
                  ],
                  d1AnalyticsAdaptiveGroups: [
                    {
                      sum: { rowsRead: 62000, rowsWritten: 9800, readQueries: 20000, writeQueries: 4900 },
                      dimensions: { databaseId: '11111111-2222-3333-4444-555555555555' },
                    },
                    {
                      sum: { rowsRead: 1000, rowsWritten: 200, readQueries: 300, writeQueries: 100 },
                      dimensions: { databaseId: '99999999-8888-7777-6666-555555555555' },
                    },
                  ],
                },
              ],
            },
          },
        }),
        { status: 200 }
      );
    }
    probedUrls.push(s);
    return new Response('OK', { status: 200 });
  };

  const worker = createWorkerHandler({ pbkdf2Iterations: 1000, fetchImpl: mockFetch });
  const env = {
    DB: db,
    ADMIN_PASSWORD: 'StrongCfPassword#2026!',
    ADMIN_PATH: '/admin',
    CF_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
    CF_D1_DATABASE_ID: '11111111-2222-3333-4444-555555555555',
    CF_WORKER_NAME: 'url-redirect',
  };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.71',
  };

  try {
    const login = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 1. 仅创建一个单链接路由 -> Cron 定时巡检应跳过单链，0 探测、0 D1 写入！
    await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: '*', slug: 'single', url: 'https://single.example.org/a' }),
    });

    const rowsWrittenBeforeCron = db.metrics.rowsWritten;
    probedUrls.length = 0;
    const c1 = createWaitUntilCollector();
    await worker.scheduled({ cron: '*/3 * * * *' }, env, c1.ctx);
    await c1.flush();
    assert.equal(probedUrls.length, 0, '仅存在单链接路由时，Cron 定时巡检应跳过不探测');
    assert.equal(db.metrics.rowsWritten, rowsWrittenBeforeCron, 'Cron 跳过单链接路由时实际 D1 rowsWritten 应为 0');

    // 手动触发全量健康检测仍应检测单链接路由
    const manualRes = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/health-check', {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({}),
      })
    ).json();
    assert.equal(manualRes.checkedRoutes, 1);
    assert.deepEqual(probedUrls, ['https://single.example.org/a']);

    // 2. 未配置只读 Token 时调用 GET /api/usage：0 写库，返回本地实时存储体积与 Cron 估算
    const writesBeforeUsage = db.metrics.totalWrites;
    const usageNoToken = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/usage', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.71' },
      })
    ).json();
    assert.equal(db.metrics.totalWrites, writesBeforeUsage, 'GET /api/usage 应为纯只读 0 D1 写入');
    assert.equal(usageNoToken.analytics.configured, false);
    assert.equal(usageNoToken.analytics.accountIdConfigured, true);
    assert.ok(usageNoToken.local.databaseSizeBytes > 0, '本地数据库存储字节数应大于 0');
    assert.equal(usageNoToken.local.tables.links, 1);
    assert.equal(usageNoToken.local.tables.multiTargetLinks, 0);
    assert.equal(usageNoToken.local.estimatedDailyCronWrites, 0, '无多备用线路时预计 Cron 写入应为 0');

    // 3. 在线配置无效 Token 被拒绝且不写入 D1
    const badCfg = await callWorker(worker, env, 'https://go.example.com/admin/api/usage/config', {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ analytics_token: 'invalid-readonly-token-000000000000' }),
    });
    assert.equal(badCfg.status, 400);

    // 4. 在线配置有效只读 Token -> 验证通过并实时返回官方用量
    const okCfg = await callWorker(worker, env, 'https://go.example.com/admin/api/usage/config', {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ analytics_token: 'valid-readonly-analytics-token-123456' }),
    });
    assert.equal(okCfg.status, 200);
    const callsAfterSave = graphqlCalls;

    // 紧接着调用 GET /api/usage 应直接命中 60 秒内存缓存，不再请求 GraphQL
    const usageCached = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/usage', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.71' },
      })
    ).json();
    assert.equal(usageCached.analytics.configured, true);
    assert.equal(usageCached.analytics.cached, true);
    assert.equal(graphqlCalls, callsAfterSave, '60 秒内重复查询应命中缓存');
    assert.equal(usageCached.analytics.today.workersRequestsTotal, 19000);
    assert.equal(usageCached.analytics.today.workersRequestsThisScript, 18500);
    assert.equal(usageCached.analytics.today.d1RowsReadTotal, 63000);
    assert.equal(usageCached.analytics.today.d1RowsReadThisDb, 62000);
    assert.equal(usageCached.analytics.today.d1RowsWrittenTotal, 10000);
    assert.equal(usageCached.analytics.today.d1RowsWrittenThisDb, 9800);

    // 带 ?refresh=1 强制跳过缓存拉取最新数据
    const usageForced = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/usage?refresh=1', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.71' },
      })
    ).json();
    assert.equal(usageForced.analytics.cached, false);
    assert.equal(graphqlCalls, callsAfterSave + 1);

    // 5. 清除控制台保存的只读凭证 -> 恢复未配置状态
    const clearRes = await callWorker(worker, env, 'https://go.example.com/admin/api/usage/config', {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ clear: true }),
    });
    assert.equal(clearRes.status, 200);
    const usageAfterClear = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/usage', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.71' },
      })
    ).json();
    assert.equal(usageAfterClear.analytics.configured, false);
    assert.equal(usageAfterClear.analytics.source, 'none');
  } finally {
    db.close();
  }
});

test('CF Workers 推特来源帖子链接统计与排序：多路径多帖子排行、跨路径汇总、去重 0 重复写库与清空联动', async () => {
  const realUa =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';

  // 1. 单元测试 extractTwitterSourceInfo 归一化提取规则
  assert.deepEqual(extractTwitterSourceInfo(realUa, 'https://twitter.com/AliceDev/status/1890001?s=20&t=xyz'), {
    url: 'https://x.com/alicedev/status/1890001',
    type: 'post',
  });
  assert.deepEqual(extractTwitterSourceInfo(realUa, 'https://mobile.x.com/i/web/status/1890002/photo/1'), {
    url: 'https://x.com/i/web/status/1890002',
    type: 'post',
  });
  assert.deepEqual(extractTwitterSourceInfo(realUa, 'https://t.co/AbCdEf99'), {
    url: 'https://t.co/AbCdEf99',
    type: 'tco_link',
  });
  assert.deepEqual(extractTwitterSourceInfo(realUa, 'https://t.co/'), {
    url: 'https://t.co/',
    type: 'tco_origin',
  });
  assert.deepEqual(extractTwitterSourceInfo(realUa, 'android-app://com.twitter.android/'), {
    url: 'android-app://com.twitter.android/',
    type: 'app',
  });
  assert.deepEqual(extractTwitterSourceInfo('Mozilla/5.0 (iPhone) Twitter for iPhone', ''), {
    url: 'app://twitter-ios',
    type: 'app',
  });
  assert.equal(extractTwitterSourceInfo('Twitterbot/1.0', 'https://x.com/alice/status/1'), null);
  assert.equal(extractTwitterSourceInfo(realUa, 'https://www.google.com/'), null);

  const db = createMockD1();
  const worker = createWorkerHandler({ pbkdf2Iterations: 1000 });
  const env = { DB: db, ADMIN_PASSWORD: 'StrongCfPassword#2026!', ADMIN_PATH: '/admin' };
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'CF-Connecting-IP': '203.0.113.90',
  };

  try {
    const login = await callWorker(worker, env, 'https://go.example.com/admin/api/login', {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongCfPassword#2026!' }),
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...baseHeaders, Cookie: cookie };

    // 创建两条不同路径 /p1 与 /p2
    await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: '*', slug: 'p1', url: 'https://dest.example.org/p1', note: '活动1' }),
    });
    await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: '*', slug: 'p2', url: 'https://dest.example.org/p2', note: '活动2' }),
    });

    // /p1：帖子 A 被 3 个独立 IP 点击（且带不同域名/大小写/query，应自动归一为同一帖子），帖子 B 被 1 个 IP 点击
    const p1Visits = [
      { ip: '198.51.100.1', ref: 'https://x.com/UserA/status/1001?s=20' },
      { ip: '198.51.100.2', ref: 'https://twitter.com/usera/status/1001' },
      { ip: '198.51.100.3', ref: 'https://mobile.x.com/UserA/status/1001/' },
      { ip: '198.51.100.4', ref: 'https://x.com/userb/status/2002' },
    ];
    for (const v of p1Visits) {
      const r = await callWorker(worker, env, 'https://go.example.com/p1', {
        headers: { 'User-Agent': realUa, Referer: v.ref, 'CF-Connecting-IP': v.ip },
      });
      assert.equal(r.status, 302);
    }

    // 重复 IP 再点 /p1 -> 0 写库、来源点击不重复增加
    const rowsBeforeRepeat = db.metrics.rowsWritten;
    await callWorker(worker, env, 'https://go.example.com/p1', {
      headers: { 'User-Agent': realUa, Referer: 'https://x.com/usera/status/1001', 'CF-Connecting-IP': '198.51.100.1' },
    });
    assert.equal(db.metrics.rowsWritten, rowsBeforeRepeat, '重复 IP 访问不得增加来源统计写库');

    // /p2：帖子 B 被 2 个独立 IP 点击，t.co 短链被 1 个 IP 点击，Google 来源不计入推特来源统计
    const p2Visits = [
      { ip: '198.51.100.11', ref: 'https://x.com/userb/status/2002' },
      { ip: '198.51.100.12', ref: 'https://twitter.com/UserB/status/2002?t=abc' },
      { ip: '198.51.100.13', ref: 'https://t.co/ShortX99' },
      { ip: '198.51.100.14', ref: 'https://www.google.com/' },
    ];
    for (const v of p2Visits) {
      const r = await callWorker(worker, env, 'https://go.example.com/p2', {
        headers: { 'User-Agent': realUa, Referer: v.ref, 'CF-Connecting-IP': v.ip },
      });
      assert.equal(r.status, 302);
    }

    // 2. 验证 GET /links 返回每条路径的 twitter_source_count 与 twitter_clicks
    const linksData = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    const p1Row = linksData.links.find((l) => l.slug === 'p1');
    const p2Row = linksData.links.find((l) => l.slug === 'p2');
    assert.equal(p1Row.twitter_source_count, 2);
    assert.equal(p1Row.twitter_clicks, 4);
    assert.equal(p2Row.twitter_source_count, 2);
    assert.equal(p2Row.twitter_clicks, 3);
    assert.equal(p2Row.clicks, 4, '总独立点击含 Google 来源，但推特来源统计仅计推特访问');

    // 3. 验证按路径与来源排行 (group=route, sort=clicks_desc)
    const byRoute = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources?group=route&sort=clicks_desc', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(byRoute.summary.totalClicks, 7);
    assert.equal(byRoute.summary.totalSources, 3);
    assert.equal(byRoute.summary.totalRoutes, 2);
    assert.equal(byRoute.items[0].slug, 'p1');
    assert.equal(byRoute.items[0].source_url, 'https://x.com/usera/status/1001');
    assert.equal(byRoute.items[0].clicks, 3);
    assert.equal(byRoute.items[1].slug, 'p2');
    assert.equal(byRoute.items[1].source_url, 'https://x.com/userb/status/2002');
    assert.equal(byRoute.items[1].clicks, 2);

    // 4. 验证按单一路径筛选 (?domain=*&slug=p2)
    const onlyP2 = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources?domain=*&slug=p2', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(onlyP2.summary.totalClicks, 3);
    assert.equal(onlyP2.items.length, 2);
    assert.equal(onlyP2.items[0].source_url, 'https://x.com/userb/status/2002');
    assert.equal(onlyP2.items[1].source_url, 'https://t.co/ShortX99');
    assert.equal(onlyP2.items[1].source_type, 'tco_link');

    // 5. 验证按来源链接跨路径汇总 (group=source)：帖子 B 在 p1(1) + p2(2) 合计 3 次且 route_count=2
    const bySource = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources?group=source&sort=clicks_desc', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(bySource.items.length, 3);
    const mergedPostB = bySource.items.find((i) => i.source_url === 'https://x.com/userb/status/2002');
    assert.equal(mergedPostB.clicks, 3);
    assert.equal(mergedPostB.route_count, 2);

    // 6. 验证路径重命名联动保留统计、以及清空单路径统计
    await callWorker(worker, env, 'https://go.example.com/admin/api/links', {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ old_domain: '*', old_slug: 'p1', domain: '*', slug: 'p1-new', url: 'https://dest.example.org/p1' }),
    });
    const afterRename = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources?domain=*&slug=p1-new', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(afterRename.summary.totalClicks, 4, '重命名路径后应保留原有推特来源统计');

    await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources', {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: '*', slug: 'p1-new' }),
    });
    const afterClearOne = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(afterClearOne.summary.totalClicks, 3, '清空单路径统计后仅保留其余路径统计');

    await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources', {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ clear_all: true }),
    });
    const afterClearAll = await (
      await callWorker(worker, env, 'https://go.example.com/admin/api/stats/twitter-sources', {
        headers: { Cookie: cookie, 'CF-Connecting-IP': '203.0.113.90' },
      })
    ).json();
    assert.equal(afterClearAll.summary.totalClicks, 0);
    assert.equal(afterClearAll.items.length, 0);
  } finally {
    db.close();
  }
});
