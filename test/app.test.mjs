import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { DatabaseSync } from 'node:sqlite';
import { createApp, computeTotpCode, verifyTotpToken, probeUrlHealth } from '../src/app.mjs';

async function startTestServer(opts = {}) {
  const app = createApp({
    dbPath: ':memory:',
    adminPassword: 'StrongPassword#2026!',
    adminPath: '/admin',
    failDelayMs: 0,
    globalThrottleDelayMs: 0,
    healthCheckIntervalSec: 0, // 测试中手动触发巡检，避免后台定时器干扰
    probeRetryDelayMs: 10,
    probeTimeoutMs: 1500,
    ...opts,
  });
  const server = http.createServer(app.handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    app,
    port,
    baseUrl,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      app.close();
    },
  };
}

async function startMockUpstream(initialMode = 'ok') {
  let mode = initialMode; // 'ok' | '403' | '502' | 'reset' | 'redirect-app'
  const srv = http.createServer((req, res) => {
    if (mode === 'reset') {
      req.socket.destroy();
      return;
    }
    if (mode === '403') {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('CloudFront Error: The request could not be satisfied');
      return;
    }
    if (mode === '502') {
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end('Bad Gateway');
      return;
    }
    if (mode === 'redirect-app') {
      res.writeHead(302, { Location: 'itms-services://?action=download-manifest&url=https://example.com/a.plist' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
    res.end('OK-PAYLOAD');
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  return {
    url: `http://127.0.0.1:${port}/download?channel=bf3747a95cd9`,
    setMode(nextMode) {
      mode = nextMode;
    },
    async close() {
      await new Promise((resolve) => srv.close(resolve));
    },
  };
}

test('基础检查：健康检查、严格 CSP Nonce 安全头、前端内嵌脚本无语法错误与 RFC 6238 标准向量验证', async () => {
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(computeTotpCode(rfcSecret, 1), '287082');
  const check = verifyTotpToken(rfcSecret, '287082', 59 * 1000, -1);
  assert.equal(check.valid, true);
  assert.equal(check.step, 1);
  const replay = verifyTotpToken(rfcSecret, '287082', 59 * 1000, 1);
  assert.equal(replay.valid, false);
  assert.equal(replay.replayed, true);

  // 默认生产模式下探测器必须拦截云元数据/内网 SSRF 地址
  const ssrfBlocked = await probeUrlHealth('http://169.254.169.254/latest/meta-data/', {
    allowPrivate: false,
    retryDelayMs: 0,
  });
  assert.equal(ssrfBlocked.healthy, false);

  const srv = await startTestServer();
  try {
    const health = await fetch(`${srv.baseUrl}/healthz`);
    assert.equal(health.status, 200);

    const adminRes = await fetch(`${srv.baseUrl}/admin`);
    assert.equal(adminRes.status, 200);
    const csp = adminRes.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'nonce-/);

    const html = await adminRes.text();
    const match = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.ok(match, '管理后台应包含带 Nonce 的内嵌脚本');
    assert.doesNotThrow(() => {
      new vm.Script(match[1]);
    });
  } finally {
    await srv.close();
  }
});

test('核心新特性：多备用链接自动巡检、主域名失效 (ECONNRESET / 403 / 502) 自动无缝切换与恢复验证', async () => {
  const line1 = await startMockUpstream('ok');
  const line2 = await startMockUpstream('ok');
  const line3 = await startMockUpstream('redirect-app');
  const srv = await startTestServer({ allowPrivateHealthCheck: true });

  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    // 1. 创建一条绑定了 3 个候选下载链接的路由 /dl，并同时开启「防篡改锁」(locked: true)
    const createRes = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'dl',
        urls: [line1.url, line2.url, line3.url],
        locked: true,
        note: 'CloudFront 下载主备池',
      }),
    });
    assert.equal(createRes.status, 201);

    // 初始默认跳转到第 1 条主链接
    const vInitial = await fetch(`${srv.baseUrl}/dl`, { redirect: 'manual' });
    assert.equal(vInitial.status, 302);
    assert.equal(vInitial.headers.get('location'), line1.url);

    // 2. 模拟第 1 条主域名突然连接被重置阻断 (ECONNRESET，跟真实失效的 cloudfront 表现完全一致)
    line1.setMode('reset');

    // 执行巡检（验证即使开启了防篡改锁，系统内部自动故障切换依然正常生效！）
    const patrol1 = await (
      await fetch(`${srv.baseUrl}/admin/api/health-check`, {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({}),
      })
    ).json();
    assert.equal(patrol1.checkedRoutes, 1);
    assert.equal(patrol1.switchedRoutes, 1);
    assert.equal(patrol1.unhealthyRoutes, 0);

    // 用户再次访问 /dl，已自动无缝跳到正常的备用链接 #2！
    const vAfterFail1 = await fetch(`${srv.baseUrl}/dl`, { redirect: 'manual' });
    assert.equal(vAfterFail1.status, 302);
    assert.equal(vAfterFail1.headers.get('location'), line2.url);

    // 3. 模拟第 2 条域名也出现 CloudFront 403 封禁，应继续自动顺延切到第 3 条链接（支持 App 唤起协议 302）
    line2.setMode('403');
    const patrol2 = await (
      await fetch(`${srv.baseUrl}/admin/api/health-check`, {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({ slug: 'dl' }),
      })
    ).json();
    assert.equal(patrol2.switchedRoutes, 1);

    const vAfterFail2 = await fetch(`${srv.baseUrl}/dl`, { redirect: 'manual' });
    assert.equal(vAfterFail2.headers.get('location'), line3.url);

    // 4. 模拟第 1 条主链接恢复正常 -> 巡检后自动切回最高优先级的主链接 #1
    line1.setMode('ok');
    const patrol3 = await (
      await fetch(`${srv.baseUrl}/admin/api/health-check`, {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({}),
      })
    ).json();
    assert.equal(patrol3.switchedRoutes, 1);

    const vRecovered = await fetch(`${srv.baseUrl}/dl`, { redirect: 'manual' });
    assert.equal(vRecovered.headers.get('location'), line1.url);

    // 5. 验证审计日志已清晰记录每一次 AUTO_FAILOVER 自动故障切换轨迹
    const logsRes = await (
      await fetch(`${srv.baseUrl}/admin/api/security/logs`, { headers: { Cookie: cookie } })
    ).json();
    const failoverLogs = logsRes.logs.filter((l) => l.action === 'AUTO_FAILOVER');
    assert.ok(failoverLogs.length >= 3, '应完整记录历次自动切换审计日志');

    // 6. 验证动态调整巡检间隔接口
    const cfgRes = await fetch(`${srv.baseUrl}/admin/api/health-check/config`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ interval_sec: 60 }),
    });
    assert.equal(cfgRes.status, 200);
  } finally {
    await srv.close();
    await line1.close();
    await line2.close();
    await line3.close();
  }
});

test('安全防御 1：空密码、弱口令安全锁定，防暴力破解与 IP 白名单生效', async () => {
  for (const weakPw of ['', '1234567', 'admin123', 'password123']) {
    const srv = await startTestServer({ adminPassword: weakPw });
    try {
      assert.equal(srv.app.passwordConfigured, false);
      const loginAttempt = await fetch(`${srv.baseUrl}/admin/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'ShortLinkAdmin' },
        body: JSON.stringify({ password: weakPw }),
      });
      assert.equal(loginAttempt.status, 503);
    } finally {
      await srv.close();
    }
  }

  const srvRate = await startTestServer({ maxLoginAttempts: 3, loginLockoutMs: 60_000 });
  try {
    for (let i = 1; i <= 3; i++) {
      const res = await fetch(`${srvRate.baseUrl}/admin/api/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'ShortLinkAdmin',
          'X-Forwarded-For': `1.2.3.${i}, 203.0.113.50`,
        },
        body: JSON.stringify({ password: `wrong-${i}` }),
      });
      assert.equal(res.status, i < 3 ? 401 : 429);
    }
  } finally {
    await srvRate.close();
  }
});

test('安全防御 2 & 旧版平滑升级：2FA 两步验证防密码泄露登录、防篡改锁拦截外部篡改及旧库自动迁移', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'url-mig2-'));
  const dbFile = path.join(tmpDir, 'legacy.db');
  const legacyDb = new DatabaseSync(dbFile);
  legacyDb.exec(`
    CREATE TABLE links (
      slug TEXT PRIMARY KEY,
      url TEXT NOT NULL,
      status_code INTEGER NOT NULL DEFAULT 302,
      clicks INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_accessed_at TEXT
    );
    INSERT INTO links VALUES ('legacy', 'https://old-site.com/', 302, 42, '历史数据', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', NULL);
    CREATE TABLE link_click_ips (
      slug TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      PRIMARY KEY (slug, ip_hash)
    ) WITHOUT ROWID;
    INSERT INTO link_click_ips VALUES ('legacy', 'old-ip-hash-001');
  `);
  legacyDb.close();

  const srv = await startTestServer({ dbPath: dbFile });
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    // 验证旧库无 domain / targets_json / locked 列时自动平滑升级
    const listData = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    const legacyItem = listData.links.find((x) => x.slug === 'legacy');
    assert.ok(legacyItem);
    assert.equal(legacyItem.domain, '*');
    assert.equal(legacyItem.clicks, 42);
    assert.equal(legacyItem.targets.length, 1);

    // 锁定后禁止人工 API 篡改或删除
    await fetch(`${srv.baseUrl}/admin/api/links/lock`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ slug: 'legacy', locked: true }),
    });
    const tamperEdit = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ old_slug: 'legacy', slug: 'legacy', url: 'https://evil.com' }),
    });
    assert.equal(tamperEdit.status, 423);

    // 启用 2FA 后仅凭密码无法登录
    const setupRes = await (
      await fetch(`${srv.baseUrl}/admin/api/security/totp/setup`, {
        method: 'POST',
        headers: authed,
      })
    ).json();
    const stepNow = Math.floor(Date.now() / 1000 / 30);
    await fetch(`${srv.baseUrl}/admin/api/security/totp/enable`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        password: 'StrongPassword#2026!',
        totp_code: computeTotpCode(setupRes.secret, stepNow),
      }),
    });

    const stolenPw = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    assert.equal(stolenPw.status, 401);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('独立 IP 点击去重统计：同一 IP 多次访问不重复计数，不同 IP / 不同路径独立计数，清零统计后可重新计数', async () => {
  const srv = await startTestServer();
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'abc', url: 'https://example.com/a' }),
    });
    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'efg', url: 'https://example.com/b' }),
    });

    const humanUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36';

    // IP 1 连续点击 /abc 5 次 -> 只应计 1 次
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${srv.baseUrl}/abc`, {
        redirect: 'manual',
        headers: { 'X-Real-IP': '203.0.113.10', 'User-Agent': humanUa },
      });
      assert.equal(r.status, 302);
    }

    // 常见爬虫、curl 与 prefetch 预加载用不同 IP 访问 /abc -> 正常 302 但绝对不计入点击数
    const botUas = [
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      'Mozilla/5.0 (compatible; Baiduspider/2.0)',
      'TelegramBot (like TwitterBot)',
      'facebookexternalhit/1.1',
      'GPTBot/1.0',
      'curl/8.5.0',
      'python-requests/2.31.0',
      'Mozilla/5.0 HeadlessChrome/125.0.0.0',
    ];
    for (let i = 0; i < botUas.length; i++) {
      const r = await fetch(`${srv.baseUrl}/abc`, {
        redirect: 'manual',
        headers: { 'X-Real-IP': `198.51.100.${150 + i}`, 'User-Agent': botUas[i] },
      });
      assert.equal(r.status, 302);
    }
    await fetch(`${srv.baseUrl}/abc`, {
      redirect: 'manual',
      headers: { 'X-Real-IP': '198.51.100.240', 'User-Agent': humanUa, 'Sec-Purpose': 'prefetch' },
    });

    // IP 2 连续点击 /abc 3 次 -> /abc 累计应为 2 次（未被上方爬虫污染）
    for (let i = 0; i < 3; i++) {
      await fetch(`${srv.baseUrl}/abc`, {
        redirect: 'manual',
        headers: { 'X-Real-IP': '198.51.100.22', 'User-Agent': humanUa },
      });
    }

    // IP 1 点击另一条路径 /efg -> /efg 应正常计为 1 次
    await fetch(`${srv.baseUrl}/efg`, {
      redirect: 'manual',
      headers: { 'X-Real-IP': '203.0.113.10', 'User-Agent': humanUa },
    });

    const list1 = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    const abc1 = list1.links.find((x) => x.slug === 'abc');
    const efg1 = list1.links.find((x) => x.slug === 'efg');
    assert.equal(abc1.clicks, 2);
    assert.equal(efg1.clicks, 1);

    // 后台勾选「清零点击统计」保存后，IP 去重记录也同步清空，IP 1 再次访问可重新计为 1
    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({
        old_slug: 'abc',
        slug: 'abc',
        url: 'https://example.com/a',
        reset_clicks: true,
      }),
    });

    await fetch(`${srv.baseUrl}/abc`, {
      redirect: 'manual',
      headers: { 'X-Real-IP': '203.0.113.10', 'User-Agent': humanUa },
    });

    const list2 = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    const abc2 = list2.links.find((x) => x.slug === 'abc');
    assert.equal(abc2.clicks, 1);
  } finally {
    await srv.close();
  }
});

test('顺畅访问优化：客户端并发测速选线 HTML (过滤已知死链)、附加参数透传不覆盖原参、以及微信/QQ 防拦引导验证', async () => {
  const deadNode = await startMockUpstream('403');
  const fastNode = await startMockUpstream('ok');
  const backupNode = await startMockUpstream('ok');
  const srv = await startTestServer({ allowPrivateHealthCheck: true });

  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'go',
        urls: [deadNode.url, fastNode.url, backupNode.url],
        smart_route: true,
        wechat_tip: true,
      }),
    });

    // 1. 服务端先巡检剔除 403 死链 deadNode
    await fetch(`${srv.baseUrl}/admin/api/health-check`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'go' }),
    });

    // 2. 微信内置浏览器访问 -> 返回「在默认浏览器中打开」防拦引导页，脚本无语法错误
    const wxRes = await fetch(`${srv.baseUrl}/go?invite=888`, {
      redirect: 'manual',
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) MicroMessenger/8.0.50',
      },
    });
    assert.equal(wxRes.status, 200);
    const wxHtml = await wxRes.text();
    assert.ok(wxHtml.includes('在默认浏览器中打开'));
    const wxScript = wxHtml.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.ok(wxScript);
    assert.doesNotThrow(() => new vm.Script(wxScript[1]));

    // 3. 普通手机浏览器访问 (带额外参数 ?invite=888&channel=hack) -> 返回客户端并发测速页，
    //    已自动剔除 deadNode，包含 fastNode 与 backupNode，保留原 channel 参数并合并透传 invite=888
    const browserRes = await fetch(`${srv.baseUrl}/go?invite=888&channel=hack`, {
      redirect: 'manual',
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148 Safari/604.1',
      },
    });
    assert.equal(browserRes.status, 200);
    const raceHtml = await browserRes.text();
    assert.equal(raceHtml.includes(deadNode.url), false, '服务端已确认 403 失效的节点不应下发给客户端');
    assert.ok(raceHtml.includes('channel=bf3747a95cd9'), '原始 channel 参数不可被外部覆盖');
    assert.ok(raceHtml.includes('invite=888'), '附加参数 invite=888 应自动透传');
    const raceScript = raceHtml.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
    assert.ok(raceScript);
    assert.doesNotThrow(() => new vm.Script(raceScript[1]));

    // 4. 当仅剩 1 条存活节点时，浏览器访问无需渲染测速页，直接 0ms 返回 HTTP 302 直达！
    backupNode.setMode('502');
    await fetch(`${srv.baseUrl}/admin/api/health-check`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'go' }),
    });
    const singleAliveRes = await fetch(`${srv.baseUrl}/go?invite=777`, {
      redirect: 'manual',
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
      },
    });
    assert.equal(singleAliveRes.status, 302);
    assert.ok((singleAliveRes.headers.get('location') || '').includes('invite=777'));
  } finally {
    await srv.close();
    await deadNode.close();
    await fastNode.close();
    await backupNode.close();
  }
});

test('自定义多域名管理与按需 HTTPS (Caddy ask) 鉴权、专属路由优先级、防自环及停用拦截验证', async () => {
  const askToken = 'unit-test-ask-token-8f3c91';
  const srv = await startTestServer({
    primaryDomains: 'x.example.com',
    internalAskToken: askToken,
    serverPublicIp: '203.0.113.10',
    domainVerifier: async (domain) => ({
      status: 'active',
      resolvedIps: ['203.0.113.10'],
      message: `Mock verified HTTPS for ${domain}`,
    }),
  });

  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    // 1. Caddy On-Demand TLS 内部鉴权接口安全校验
    const noTokenAsk = await fetch(`${srv.baseUrl}/__internal/allow-domain?domain=x.example.com`);
    assert.equal(noTokenAsk.status, 404, '未携带内部密钥应直接隐身返回 404');

    const badTokenAsk = await fetch(`${srv.baseUrl}/__internal/allow-domain?domain=x.example.com&token=wrong`);
    assert.equal(badTokenAsk.status, 404);

    const primaryAsk = await fetch(
      `${srv.baseUrl}/__internal/allow-domain?domain=x.example.com&token=${askToken}`
    );
    assert.equal(primaryAsk.status, 200);
    assert.equal(await primaryAsk.text(), 'ok');

    const unknownAsk = await fetch(
      `${srv.baseUrl}/__internal/allow-domain?domain=evil.example.com&token=${askToken}`
    );
    assert.equal(unknownAsk.status, 403);

    const ipAsk = await fetch(
      `${srv.baseUrl}/__internal/allow-domain?domain=203.0.113.10&token=${askToken}`
    );
    assert.equal(ipAsk.status, 403);

    // 2. 登录后台并验证主域名保护
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    const domainsInit = await (
      await fetch(`${srv.baseUrl}/admin/api/domains`, { headers: { Cookie: cookie } })
    ).json();
    assert.equal(domainsInit.serverPublicIp, '203.0.113.10');
    assert.equal(domainsInit.domains.length, 1);
    assert.equal(domainsInit.domains[0].domain, 'x.example.com');
    assert.equal(domainsInit.domains[0].is_primary, 1);

    const delPrimary = await fetch(`${srv.baseUrl}/admin/api/domains`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'x.example.com' }),
    });
    assert.equal(delPrimary.status, 400);

    const disablePrimary = await fetch(`${srv.baseUrl}/admin/api/domains/toggle`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ domain: 'x.example.com', enabled: false }),
    });
    assert.equal(disablePrimary.status, 400);

    // 拒绝添加 IP 和内网保留域名
    for (const invalidDomain of ['203.0.113.10', 'localhost', 'bad_domain', '*.example.com']) {
      const badAdd = await fetch(`${srv.baseUrl}/admin/api/domains`, {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({ domain: invalidDomain }),
      });
      assert.equal(badAdd.status, 400, `非法域名 ${invalidDomain} 应被拒绝`);
    }

    // 3. 添加新自定义域名 y.example.com（含协议和大写测试自动归一化）
    const addRes = await fetch(`${srv.baseUrl}/admin/api/domains`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ domain: 'HTTPS://Y.Example.COM/path', note: '推广专用域' }),
    });
    assert.equal(addRes.status, 201);
    const addedData = await addRes.json();
    assert.equal(addedData.domain.domain, 'y.example.com');

    // 添加后 Caddy ask 接口立即放行自动签发 HTTPS
    const yAsk = await fetch(
      `${srv.baseUrl}/__internal/allow-domain?domain=y.example.com&token=${askToken}`
    );
    assert.equal(yAsk.status, 200);

    // 触发检测 / 签发 HTTPS 接口
    const verifyRes = await (
      await fetch(`${srv.baseUrl}/admin/api/domains/verify`, {
        method: 'POST',
        headers: authed,
        body: JSON.stringify({ domain: 'y.example.com' }),
      })
    ).json();
    assert.equal(verifyRes.ok, true);
    assert.equal(verifyRes.https_status, 'active');

    // 4. 创建通用路由 (* /abc) 与专属域名路由 (y.example.com /abc)，验证优先级与防自环
    const selfLoopRes = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'abc',
        url: 'https://y.example.com/abc',
      }),
    });
    assert.equal(selfLoopRes.status, 400, '通用规则指向已绑定的自定义域名同路径应被拦截防死循环');

    const createGlobal = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: '*',
        slug: 'abc',
        url: 'https://global.example.org/default',
      }),
    });
    assert.equal(createGlobal.status, 201);

    const createSpecial = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        domain: 'y.example.com',
        slug: 'abc',
        url: 'https://special.example.org/vip',
      }),
    });
    assert.equal(createSpecial.status, 201);

    // 通过 x.example.com 访问 /abc -> 命中通用规则
    const hitX = await fetch(`${srv.baseUrl}/abc`, {
      redirect: 'manual',
      headers: { 'X-Forwarded-Host': 'x.example.com', 'X-Real-IP': '198.51.100.1' },
    });
    assert.equal(hitX.status, 302);
    assert.equal(hitX.headers.get('location'), 'https://global.example.org/default');

    // 通过 y.example.com 访问 /abc -> 优先命中 y.example.com 专属规则
    const hitY = await fetch(`${srv.baseUrl}/abc`, {
      redirect: 'manual',
      headers: { 'X-Forwarded-Host': 'y.example.com', 'X-Real-IP': '198.51.100.1' },
    });
    assert.equal(hitY.status, 302);
    assert.equal(hitY.headers.get('location'), 'https://special.example.org/vip');

    // 5. 域名下存在专属规则时禁止直接删除（防断链）
    const delBlocked = await fetch(`${srv.baseUrl}/admin/api/domains`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'y.example.com' }),
    });
    assert.equal(delBlocked.status, 409);

    // 6. 停用 y.example.com 后，ask 拒绝签发且前台跳转返回 404
    const toggleOff = await fetch(`${srv.baseUrl}/admin/api/domains/toggle`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ domain: 'y.example.com', enabled: false }),
    });
    assert.equal(toggleOff.status, 200);

    const askDisabled = await fetch(
      `${srv.baseUrl}/__internal/allow-domain?domain=y.example.com&token=${askToken}`
    );
    assert.equal(askDisabled.status, 403);

    const hitDisabled = await fetch(`${srv.baseUrl}/abc`, {
      redirect: 'manual',
      headers: { 'X-Forwarded-Host': 'y.example.com' },
    });
    assert.equal(hitDisabled.status, 404);

    // 7. 清理专属路由后，成功删除自定义域名
    const delRoute = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'y.example.com', slug: 'abc' }),
    });
    assert.equal(delRoute.status, 200);

    const delOk = await fetch(`${srv.baseUrl}/admin/api/domains`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ domain: 'y.example.com' }),
    });
    assert.equal(delOk.status, 200);
  } finally {
    await srv.close();
  }
});

test('X / Twitter 爬虫专用 302 分流：Twitterbot 独享 302 指定卡片域名且不计点击，真实访客照常跳转', async () => {
  const srv = await startTestServer({ primaryDomains: 'x.example.com' });
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    // 1. 校验防自环与非法协议拦截
    const badProto = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'promo',
        url: 'https://real-target.example.org/app',
        twitter_bot_url: 'javascript:alert(1)',
      }),
    });
    assert.equal(badProto.status, 400);

    const selfLoop = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'promo',
        url: 'https://real-target.example.org/app',
        twitter_bot_url: 'https://x.example.com/promo',
      }),
    });
    assert.equal(selfLoop.status, 400);

    // 2. 创建带多备用链 + 301 + 微信提示 + X/Twitter 爬虫专用地址的短链
    const createRes = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'promo',
        urls: ['https://real-target-1.example.org/dl', 'https://real-target-2.example.org/dl'],
        status_code: 301,
        smart_route: true,
        wechat_tip: true,
        twitter_bot_url: 'card-display.example.net/show',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()).link;
    assert.equal(created.twitter_bot_url, 'https://card-display.example.net/show');

    // 3. Twitterbot GET/HEAD 请求：即使带 Accept: text/html 也必须单独 302 到卡片展示域名，且不计点击
    const botGet = await fetch(`${srv.baseUrl}/promo?ref=tw`, {
      redirect: 'manual',
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'User-Agent': 'Twitterbot/1.0',
        'X-Real-IP': '199.16.156.124',
      },
    });
    assert.equal(botGet.status, 302);
    assert.equal(botGet.headers.get('location'), 'https://card-display.example.net/show?ref=tw');

    const botHead = await fetch(`${srv.baseUrl}/promo`, {
      method: 'HEAD',
      redirect: 'manual',
      headers: {
        'User-Agent': 'Twitterbot/1.0',
        'X-Real-IP': '199.16.156.125',
      },
    });
    assert.equal(botHead.status, 302);
    assert.equal(botHead.headers.get('location'), 'https://card-display.example.net/show');

    const listAfterBot = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    assert.equal(listAfterBot.links.find((l) => l.slug === 'promo').clicks, 0, '爬虫访问不应计入点击数');

    // 4. 真实用户在 X App / 手机浏览器点击：绝不误判为爬虫，正常走真实目标页并计 1 次点击
    const realUser = await fetch(`${srv.baseUrl}/promo`, {
      redirect: 'manual',
      headers: {
        Accept: '*/*',
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) Twitter for iPhone',
        'X-Real-IP': '203.0.113.88',
      },
    });
    assert.equal(realUser.status, 301);
    assert.equal(realUser.headers.get('location'), 'https://real-target-1.example.org/dl');

    const listAfterUser = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    assert.equal(listAfterUser.links.find((l) => l.slug === 'promo').clicks, 1);

    // 5. 更新短链不传 twitter_bot_url 时应保留原值；显式传空字符串则清除爬虫分流
    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({
        old_slug: 'promo',
        slug: 'promo',
        url: 'https://real-target-1.example.org/dl',
        status_code: 302,
      }),
    });
    const stillBot = await fetch(`${srv.baseUrl}/promo`, {
      redirect: 'manual',
      headers: { 'User-Agent': 'Twitterbot/1.0' },
    });
    assert.equal(stillBot.headers.get('location'), 'https://card-display.example.net/show');

    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({
        old_slug: 'promo',
        slug: 'promo',
        url: 'https://real-target-1.example.org/dl',
        status_code: 302,
        twitter_bot_url: '',
      }),
    });
    const clearedBot = await fetch(`${srv.baseUrl}/promo`, {
      redirect: 'manual',
      headers: { 'User-Agent': 'Twitterbot/1.0' },
    });
    assert.equal(clearedBot.headers.get('location'), 'https://real-target-1.example.org/dl');
  } finally {
    await srv.close();
  }
});

test('按访问来源分流（Docker 版）：直接/非推特来源跳兜底地址且不计点击，推特来源正常跳转主目标并计点击', async () => {
  const srv = await startTestServer({ primaryDomains: 'x.example.com' });
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };
  const realUa =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    const createRes = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'split',
        url: 'https://target.example.org/real',
        non_twitter_url: 'https://www.aliexpress.com/',
        status_code: 301,
      }),
    });
    assert.equal(createRes.status, 201);

    // 直接打开（无 Referer）-> 302 跳速卖通，且不计点击
    const direct = await fetch(`${srv.baseUrl}/split`, {
      redirect: 'manual',
      headers: { 'User-Agent': realUa, 'X-Real-IP': '203.0.113.61' },
    });
    assert.equal(direct.status, 302);
    assert.equal(direct.headers.get('location'), 'https://www.aliexpress.com/');

    // 从推特 t.co 点击 -> 强制 302 跳真实目标，并计 1 次点击
    const fromTw = await fetch(`${srv.baseUrl}/split`, {
      redirect: 'manual',
      headers: {
        'User-Agent': realUa,
        Referer: 'https://t.co/demo123',
        'X-Real-IP': '203.0.113.62',
      },
    });
    assert.equal(fromTw.status, 302);
    assert.equal(fromTw.headers.get('location'), 'https://target.example.org/real');

    const list = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    assert.equal(list.links.find((l) => l.slug === 'split').clicks, 1);
  } finally {
    await srv.close();
  }
});

test('推特来源帖子链接统计与排序（Docker 版）：多路径排行、按来源汇总与清空统计', async () => {
  const srv = await startTestServer({ primaryDomains: 'x.example.com' });
  const headers = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };
  const realUa =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1';

  try {
    const login = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...headers, Cookie: cookie };

    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'a1', url: 'https://target.example.org/a1' }),
    });
    await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'a2', url: 'https://target.example.org/a2' }),
    });

    // /a1: 帖子 111 被 2 个 IP 点击；/a2: 帖子 111 被 1 个 IP 点击，t.co 短链被 1 个 IP 点击
    for (const [slug, ip, ref] of [
      ['a1', '203.0.113.101', 'https://x.com/AuthorX/status/111?s=20'],
      ['a1', '203.0.113.102', 'https://twitter.com/authorx/status/111'],
      ['a1', '203.0.113.101', 'https://x.com/authorx/status/111'], // 重复 IP 不重复计
      ['a2', '203.0.113.103', 'https://x.com/authorx/status/111'],
      ['a2', '203.0.113.104', 'https://t.co/DemoPost9'],
    ]) {
      const r = await fetch(`${srv.baseUrl}/${slug}`, {
        redirect: 'manual',
        headers: { 'User-Agent': realUa, Referer: ref, 'X-Real-IP': ip },
      });
      assert.equal(r.status, 302);
    }

    const byRoute = await (
      await fetch(`${srv.baseUrl}/admin/api/stats/twitter-sources?group=route&sort=clicks_desc`, {
        headers: { Cookie: cookie },
      })
    ).json();
    assert.equal(byRoute.summary.totalClicks, 4);
    assert.equal(byRoute.items[0].slug, 'a1');
    assert.equal(byRoute.items[0].source_url, 'https://x.com/authorx/status/111');
    assert.equal(byRoute.items[0].clicks, 2);

    const bySource = await (
      await fetch(`${srv.baseUrl}/admin/api/stats/twitter-sources?group=source&sort=clicks_desc`, {
        headers: { Cookie: cookie },
      })
    ).json();
    assert.equal(bySource.items[0].source_url, 'https://x.com/authorx/status/111');
    assert.equal(bySource.items[0].clicks, 3);
    assert.equal(bySource.items[0].route_count, 2);

    const delRes = await fetch(`${srv.baseUrl}/admin/api/stats/twitter-sources`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ clear_all: true }),
    });
    assert.equal(delRes.status, 200);
    const afterDel = await (
      await fetch(`${srv.baseUrl}/admin/api/stats/twitter-sources`, {
        headers: { Cookie: cookie },
      })
    ).json();
    assert.equal(afterDel.summary.totalClicks, 0);
  } finally {
    await srv.close();
  }
});
