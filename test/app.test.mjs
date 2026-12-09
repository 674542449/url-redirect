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

    // 验证旧库无 targets_json 和 locked 列时自动平滑升级
    const listData = await (
      await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie } })
    ).json();
    const legacyItem = listData.links.find((x) => x.slug === 'legacy');
    assert.ok(legacyItem);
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

    // IP 1 连续点击 /abc 5 次 -> 只应计 1 次
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${srv.baseUrl}/abc`, {
        redirect: 'manual',
        headers: { 'X-Real-IP': '203.0.113.10' },
      });
      assert.equal(r.status, 302);
    }

    // IP 2 连续点击 /abc 3 次 -> /abc 累计应为 2 次
    for (let i = 0; i < 3; i++) {
      await fetch(`${srv.baseUrl}/abc`, {
        redirect: 'manual',
        headers: { 'X-Real-IP': '198.51.100.22' },
      });
    }

    // IP 1 点击另一条路径 /efg -> /efg 应正常计为 1 次
    await fetch(`${srv.baseUrl}/efg`, {
      redirect: 'manual',
      headers: { 'X-Real-IP': '203.0.113.10' },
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
      headers: { 'X-Real-IP': '203.0.113.10' },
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
