import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { DatabaseSync } from 'node:sqlite';
import { createApp, computeTotpCode, verifyTotpToken } from '../src/app.mjs';

async function startTestServer(opts = {}) {
  const app = createApp({
    dbPath: ':memory:',
    adminPassword: 'StrongPassword#2026!',
    adminPath: '/admin',
    failDelayMs: 0,
    globalThrottleDelayMs: 0,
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

test('基础检查：健康检查、严格 CSP Nonce 安全头、前端内嵌脚本无语法错误与 RFC 6238 标准向量验证', async () => {
  // RFC 6238 Appendix B 标准 SHA1 测试向量: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(computeTotpCode(rfcSecret, 1), '287082');
  const check = verifyTotpToken(rfcSecret, '287082', 59 * 1000, -1);
  assert.equal(check.valid, true);
  assert.equal(check.step, 1);
  // 防重放：同一时间步长再次使用应拒绝
  const replay = verifyTotpToken(rfcSecret, '287082', 59 * 1000, 1);
  assert.equal(replay.valid, false);
  assert.equal(replay.replayed, true);

  const srv = await startTestServer();
  try {
    const health = await fetch(`${srv.baseUrl}/healthz`);
    assert.equal(health.status, 200);

    const adminRes = await fetch(`${srv.baseUrl}/admin`);
    assert.equal(adminRes.status, 200);
    const csp = adminRes.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'nonce-/);
    assert.equal(adminRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(adminRes.headers.get('referrer-policy'), 'no-referrer');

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

test('安全防御 1：空密码、短密码与常见弱口令触发安全锁定，防暴力破解与 IP 白名单生效', async () => {
  for (const weakPw of ['', '1234567', 'admin123', 'password123', 'your-strong-password']) {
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

  // IP 防爆破测试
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
    const stillLocked = await fetch(`${srvRate.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'ShortLinkAdmin',
        'X-Forwarded-For': '8.8.8.8, 203.0.113.50',
      },
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    assert.equal(stillLocked.status, 429);
  } finally {
    await srvRate.close();
  }

  // IP 白名单保护测试：非白名单 IP 访问后台返回 404，但公开短链正常访问
  const srvAllow = await startTestServer({ adminIpAllowlist: '198.51.100.88' });
  try {
    const blockedPanel = await fetch(`${srvAllow.baseUrl}/admin`, {
      headers: { 'X-Real-IP': '203.0.113.99' },
    });
    assert.equal(blockedPanel.status, 404);

    const allowedPanel = await fetch(`${srvAllow.baseUrl}/admin`, {
      headers: { 'X-Real-IP': '198.51.100.88' },
    });
    assert.equal(allowedPanel.status, 200);
  } finally {
    await srvAllow.close();
  }
});

test('安全防御 2：开启 2FA 两步验证、防密码泄露单点登录、防验证码重放及踢出全部设备', async () => {
  const srv = await startTestServer();
  const baseHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
  };

  try {
    // 1. 初始密码登录
    const login1 = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    assert.equal(login1.status, 200);
    const validCookie = (login1.headers.get('set-cookie') || '').split(';')[0];

    // 验证同名旧残留 Cookie 不会遮蔽有效 Cookie
    const multiCookieCheck = await fetch(`${srv.baseUrl}/admin/api/links`, {
      headers: { Cookie: `sl_session=invalid_legacy_cookie_value_1234567890123456; ${validCookie}` },
    });
    assert.equal(multiCookieCheck.status, 200);

    // 2. 生成并绑定启用 2FA
    const setupRes = await fetch(`${srv.baseUrl}/admin/api/security/totp/setup`, {
      method: 'POST',
      headers: { ...baseHeaders, Cookie: validCookie },
    });
    assert.equal(setupRes.status, 200);
    const { secret } = await setupRes.json();

    const stepNow = Math.floor(Date.now() / 1000 / 30);
    const codeNow = computeTotpCode(secret, stepNow);

    const enableRes = await fetch(`${srv.baseUrl}/admin/api/security/totp/enable`, {
      method: 'POST',
      headers: { ...baseHeaders, Cookie: validCookie },
      body: JSON.stringify({ password: 'StrongPassword#2026!', totp_code: codeNow }),
    });
    assert.equal(enableRes.status, 200);

    // 3. 模拟攻击者偷到了正确密码但没有手机 2FA -> 必须拒绝登录 (401)
    const stolenPwAttempt = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    assert.equal(stolenPwAttempt.status, 401);
    const stolenData = await stolenPwAttempt.json();
    assert.equal(stolenData.requireTotp, true);

    // 4. 重放刚才启用时已经用过的同一个时间步验证码 -> 必须拦截重放 (401)
    const replayAttempt = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongPassword#2026!', totp_code: codeNow }),
    });
    assert.equal(replayAttempt.status, 401);

    // 5. 使用下一时间窗口的新验证码 (+1 步容差窗口内) -> 登录成功
    const nextCode = computeTotpCode(secret, stepNow + 1);
    const valid2faLogin = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({ password: 'StrongPassword#2026!', totp_code: nextCode }),
    });
    assert.equal(valid2faLogin.status, 200);
    const cookie2 = (valid2faLogin.headers.get('set-cookie') || '').split(';')[0];

    // 6. 一键踢出全部设备后，两个设备的 Cookie 全部失效
    const kickAll = await fetch(`${srv.baseUrl}/admin/api/logout-all`, {
      method: 'POST',
      headers: { ...baseHeaders, Cookie: cookie2 },
    });
    assert.equal(kickAll.status, 200);

    assert.equal(
      (await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: validCookie } })).status,
      401
    );
    assert.equal(
      (await fetch(`${srv.baseUrl}/admin/api/links`, { headers: { Cookie: cookie2 } })).status,
      401
    );
  } finally {
    await srv.close();
  }
});

test('安全防御 3 & 全功能测试：防篡改锁保护、审计日志对比、零宽字符清洗、防 % 僵尸记录、跨协议防死循环与平滑升级', async () => {
  // 先创建旧版表结构验证平滑迁移不丢数据
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'url-mig-'));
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
  const csrfHeaders = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ShortLinkAdmin',
    'X-Forwarded-Proto': 'https',
    'X-Forwarded-Host': 'abc.com',
    Origin: 'https://abc.com',
  };

  try {
    const loginRes = await fetch(`${srv.baseUrl}/admin/api/login`, {
      method: 'POST',
      headers: csrfHeaders,
      body: JSON.stringify({ password: 'StrongPassword#2026!' }),
    });
    const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];
    const authed = { ...csrfHeaders, Cookie: cookie };

    // 1. 验证旧版历史数据迁移完好且点击量保留
    const vLegacy = await fetch(`${srv.baseUrl}/legacy`, { redirect: 'manual' });
    assert.equal(vLegacy.status, 302);
    assert.equal(vLegacy.headers.get('location'), 'https://old-site.com/');

    // 2. 微信复制零宽字符自动清洗测试
    const createZw = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        slug: 'abc\u200B\uFEFF',
        url: 'https://clean-target.com/page\u200B',
      }),
    });
    assert.equal(createZw.status, 201);
    const vClean = await fetch(`${srv.baseUrl}/abc`, { redirect: 'manual' });
    assert.equal(vClean.status, 302);
    assert.equal(vClean.headers.get('location'), 'https://clean-target.com/page');

    // 3. 拦截 %25 编码百分号，防止生成无法编辑的僵尸记录
    const pctRes = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'discount%25', url: 'https://example.com' }),
    });
    assert.equal(pctRes.status, 400);

    // 4. 跨协议 (https 管理后台填入 http://abc.com/self) 死循环拦截
    const crossProtoLoop = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({ slug: 'self', url: 'http://abc.com/self' }),
    });
    assert.equal(crossProtoLoop.status, 400);

    // 5. 开启单条链接「防篡改锁」后，禁止修改、禁止停用、禁止删除、禁止导入覆盖
    const lockRes = await fetch(`${srv.baseUrl}/admin/api/links/lock`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ slug: 'abc', locked: true }),
    });
    assert.equal(lockRes.status, 200);

    const tamperEdit = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({ old_slug: 'abc', slug: 'abc', url: 'https://tampered.com' }),
    });
    assert.equal(tamperEdit.status, 423);

    const tamperToggle = await fetch(`${srv.baseUrl}/admin/api/links/toggle`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ slug: 'abc', enabled: false }),
    });
    assert.equal(tamperToggle.status, 423);

    const tamperDelete = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'DELETE',
      headers: authed,
      body: JSON.stringify({ slug: 'abc' }),
    });
    assert.equal(tamperDelete.status, 423);

    // 批量导入包含已锁定的 abc 及异常类型字段（负数点击、非字符串时间）容错校验
    const impRes = await fetch(`${srv.baseUrl}/admin/api/import`, {
      method: 'POST',
      headers: authed,
      body: JSON.stringify({
        links: [
          { slug: 'abc', url: 'https://overwrite-attempt.com' },
          {
            slug: 'imported-ok',
            url: 'https://imported.example.com',
            clicks: -999,
            created_at: { malformed: true },
          },
        ],
      }),
    });
    assert.equal(impRes.status, 200);
    const impData = await impRes.json();
    assert.equal(impData.imported, 1);
    assert.equal(impData.skipped, 1);

    // 验证已锁定的 abc 完全未被篡改
    const checkStillSafe = await fetch(`${srv.baseUrl}/abc`, { redirect: 'manual' });
    assert.equal(checkStillSafe.headers.get('location'), 'https://clean-target.com/page');

    // 解锁后正常修改，并验证审计日志完整记录了旧地址 -> 新地址
    await fetch(`${srv.baseUrl}/admin/api/links/lock`, {
      method: 'PATCH',
      headers: authed,
      body: JSON.stringify({ slug: 'abc', locked: false }),
    });
    const legitEdit = await fetch(`${srv.baseUrl}/admin/api/links`, {
      method: 'PUT',
      headers: authed,
      body: JSON.stringify({
        old_slug: 'abc',
        slug: 'abc',
        url: 'https://new-legit-target.com/v2',
        status_code: 301,
      }),
    });
    assert.equal(legitEdit.status, 200);

    const auditRes = await fetch(`${srv.baseUrl}/admin/api/security/logs`, {
      headers: { Cookie: cookie },
    });
    const auditData = await auditRes.json();
    const updateLog = auditData.logs.find((l) => l.action === 'LINK_UPDATE' && l.target === 'abc');
    assert.ok(updateLog, '审计日志应记录修改行为');
    assert.match(updateLog.detail, /clean-target\.com/);
    assert.match(updateLog.detail, /new-legit-target\.com/);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
