/**
 * Cloudflare Workers 无服务器版前端页面渲染模块
 * 包含：前台状态/404页、微信/QQ 引导页、客户端并发极速测速选线页、可视化管理后台 SPA
 * 注意：内嵌 <script> 严格使用 CSP Nonce，且杜绝模板字符串内裸 \n / \/ 转义问题
 */

export function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function generateNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function renderLandingOr404({ host, isRoot, slug }) {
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

  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

export function renderWechatGuideResponse(currentUrl) {
  const nonce = generateNonce();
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

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`,
    },
  });
}

export function renderSmartRouteResponse(candidateUrls) {
  const nonce = generateNonce();
  const safeCandidatesJson = JSON.stringify(candidateUrls).replace(/</g, '\\u003c');
  const primaryEscaped = escapeHtml(candidateUrls[0]);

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

      setTimeout(function () {
        if (!jumped) document.getElementById('loadingBox').classList.remove('hidden');
      }, 350);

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

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src https: http:; img-src 'self' data: https: http:; base-uri 'none'; frame-ancestors 'none'`,
    },
  });
}

export function renderAdminHtmlResponse(adminPath) {
  const nonce = generateNonce();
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

    .usage-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }
    .usage-card {
      background: #ffffff;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
    }
    .usage-card-head {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
      margin-bottom: 6px;
    }
    .usage-card-title { font-size: 13px; font-weight: 600; color: var(--text); }
    .usage-card-pct { font-size: 12px; font-weight: 600; font-variant-numeric: tabular-nums; color: var(--muted); }
    .usage-card-val { font-size: 18px; font-weight: 600; font-variant-numeric: tabular-nums; color: var(--text); margin-bottom: 8px; }
    .usage-card-limit { font-size: 12px; font-weight: 400; color: var(--muted); }
    .progress-track {
      width: 100%;
      height: 7px;
      background: #e2e8f0;
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 8px;
    }
    .progress-bar {
      height: 100%;
      width: 0%;
      background: var(--primary);
      border-radius: 999px;
      transition: width 0.25s ease;
    }
    .progress-bar.warn { background: #d97706; }
    .progress-bar.danger { background: #b91c1c; }
    .usage-card-sub { font-size: 12px; color: var(--muted); line-height: 1.5; }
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
      <button id="usageBtn" class="btn btn-outline btn-sm" type="button">资源用量</button>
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
        请通过 <code>wrangler secret put ADMIN_PASSWORD</code> 配置不少于 <strong>8 位</strong> 的高强度管理员密码（禁止使用常见弱口令）。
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
              定时巡检配置了多条备用线路的启用规则（单链不消耗定时写库额度），主地址不可达时自动切换至备用线路。
            </div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center;">
            <select id="patrolIntervalSelect" class="select" style="width: auto; padding: 6px 10px; font-size: 13px;">
              <option value="180">每 3 分钟（推荐）</option>
              <option value="300">每 5 分钟</option>
              <option value="600">每 10 分钟</option>
              <option value="1800">每 30 分钟</option>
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

  <!-- 自定义域名与证书管理原生弹窗 -->
  <dialog id="domainsModal" class="native-dialog modal modal-lg" aria-labelledby="domainsModalTitle" closedby="any">
    <div class="modal-header">
      <h1 id="domainsModalTitle">域名管理</h1>
      <button id="closeDomainsModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
    </div>

    <div class="sec-box">
      <div style="font-weight: 600; font-size: 14px; margin-bottom: 6px;">域名接入说明</div>
      <div id="cfDomainGuideText" style="font-size: 12px; color: #334155; line-height: 1.7;">
        1. 请在下方录入需接入的自定义域名，并在 Cloudflare 控制台的 <strong>Settings &gt; Domains &amp; Routes &gt; Custom Domains</strong> 完成域名绑定。<br />
        2. 绑定完成后将自动签发并托管 HTTPS 证书，可点击列表中的「检测 HTTPS」验证连通状态。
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

  <!-- Cloudflare 资源用量与配额监控原生弹窗 -->
  <dialog id="usageModal" class="native-dialog modal modal-lg" aria-labelledby="usageModalTitle" closedby="any">
    <div class="modal-header">
      <h1 id="usageModalTitle">资源用量与配额监控</h1>
      <div style="display: flex; gap: 8px; align-items: center;">
        <button id="refreshUsageBtn" class="btn btn-outline btn-sm" type="button">刷新数据</button>
        <button id="closeUsageModalBtn" class="btn btn-outline btn-sm" type="button" aria-label="关闭">关闭</button>
      </div>
    </div>

    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; font-size: 12px; color: var(--muted);">
      <span id="usageResetMeta">统计周期：每日 00:00 UTC（北京时间 08:00）重置</span>
      <span id="usageSourceBadge" class="tag tag-302">加载中</span>
    </div>

    <div id="usageErrorBanner" class="lock-alert hidden" style="margin-bottom: 14px;"></div>

    <div class="usage-grid">
      <div class="usage-card">
        <div class="usage-card-head">
          <span class="usage-card-title">Workers 每日请求数</span>
          <span id="usageReqPct" class="usage-card-pct">--</span>
        </div>
        <div class="usage-card-val">
          <span id="usageReqVal">--</span>
          <span class="usage-card-limit"> / 100,000 次</span>
        </div>
        <div class="progress-track"><div id="usageReqBar" class="progress-bar"></div></div>
        <div id="usageReqSub" class="usage-card-sub">统计全账号 Workers 当日请求数</div>
      </div>

      <div class="usage-card">
        <div class="usage-card-head">
          <span class="usage-card-title">D1 每日写入行数</span>
          <span id="usageWritePct" class="usage-card-pct">--</span>
        </div>
        <div class="usage-card-val">
          <span id="usageWriteVal">--</span>
          <span class="usage-card-limit"> / 100,000 行</span>
        </div>
        <div class="progress-track"><div id="usageWriteBar" class="progress-bar"></div></div>
        <div id="usageWriteSub" class="usage-card-sub">爬虫、非推特分流及重复 IP 均为 0 写入</div>
      </div>

      <div class="usage-card">
        <div class="usage-card-head">
          <span class="usage-card-title">D1 每日读取行数</span>
          <span id="usageReadPct" class="usage-card-pct">--</span>
        </div>
        <div class="usage-card-val">
          <span id="usageReadVal">--</span>
          <span class="usage-card-limit"> / 5,000,000 行</span>
        </div>
        <div class="progress-track"><div id="usageReadBar" class="progress-bar"></div></div>
        <div id="usageReadSub" class="usage-card-sub">前台跳转均使用主键索引查询</div>
      </div>

      <div class="usage-card">
        <div class="usage-card-head">
          <span class="usage-card-title">D1 数据库存储占用</span>
          <span id="usageStoragePct" class="usage-card-pct">--</span>
        </div>
        <div class="usage-card-val">
          <span id="usageStorageVal">--</span>
          <span class="usage-card-limit"> / 500 MB（单库上限）</span>
        </div>
        <div class="progress-track"><div id="usageStorageBar" class="progress-bar"></div></div>
        <div id="usageStorageSub" class="usage-card-sub">实时读取当前数据库物理存储大小</div>
      </div>
    </div>

    <div class="sec-box">
      <div style="font-weight: 600; font-size: 13px; margin-bottom: 10px;">数据库实时记录与定时任务开销（本地只读统计，不消耗写入额度）</div>
      <div class="usage-kv-grid">
        <div class="usage-kv">
          <div class="usage-kv-label">路由规则 / 多线路</div>
          <div id="usageKvLinks" class="usage-kv-num">--</div>
        </div>
        <div class="usage-kv">
          <div class="usage-kv-label">独立 IP 去重记录</div>
          <div id="usageKvIps" class="usage-kv-num">--</div>
        </div>
        <div class="usage-kv">
          <div class="usage-kv-label">审计日志 / 在线会话</div>
          <div id="usageKvAudit" class="usage-kv-num">--</div>
        </div>
        <div class="usage-kv">
          <div class="usage-kv-label">预计每日 Cron 写入</div>
          <div id="usageKvCron" class="usage-kv-num">--</div>
        </div>
      </div>
    </div>

    <div class="sec-box" style="margin-bottom: 0;">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
        <div>
          <div style="font-weight: 600; font-size: 13px;">Cloudflare 官方实时计费接口配置</div>
          <div id="usageConfigDesc" style="font-size: 12px; color: var(--muted); margin-top: 3px;">
            配置仅含 Account Analytics: Read 只读权限的 API Token 后，可实时同步官方当日请求与 D1 读写配额。
          </div>
        </div>
        <div style="display: flex; gap: 8px;">
          <button id="toggleUsageConfigBtn" type="button" class="btn btn-outline btn-sm">配置只读凭证</button>
          <button id="clearUsageConfigBtn" type="button" class="btn btn-danger-ghost btn-sm hidden" style="border: 1px solid #fecaca;">清除凭证</button>
        </div>
      </div>

      <form id="usageConfigForm" class="hidden" style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border);">
        <div style="font-size: 12px; color: #334155; line-height: 1.7; margin-bottom: 10px;">
          在 Cloudflare 控制台前往 <strong>My Profile &gt; API Tokens &gt; Create Custom Token</strong>，权限仅需选择 <strong>Account &gt; Account Analytics &gt; Read</strong>，生成后粘贴下方验证保存（也可通过 <code>wrangler secret put CF_ANALYTICS_TOKEN</code> 配置）。
        </div>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-bottom: 10px;">
          <input id="usageAccountIdInput" type="text" class="input" placeholder="Cloudflare Account ID（已预设时可留空）" />
          <input id="usageTokenInput" type="password" class="input" placeholder="Cloudflare 只读 API Token" required autocomplete="off" />
        </div>
        <button id="saveUsageConfigBtn" type="submit" class="btn btn-primary btn-sm">验证并启用</button>
      </form>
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
      var cfAutoBindEnabled = false;
      var selectedCopyDomain = '';
      var currentPatrolInterval = 180;
      var toastTimer = null;
      var sessionRequiresTotp = false;

      document.getElementById('domainBadge').textContent = window.location.host;
      document.getElementById('slugOriginPrefix').textContent = origin + '/';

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
          if (item.domain.toLowerCase() === window.location.hostname.toLowerCase()) return origin;
          return 'https://' + item.domain;
        }
        if (selectedCopyDomain) {
          if (selectedCopyDomain.toLowerCase() === window.location.hostname.toLowerCase()) return origin;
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
        optAll.textContent = '全部域名';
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
          selectedCopyDomain = activeDomains.some(function (d) { return d.domain === prevCopy; }) ? prevCopy : activeDomains[0].domain;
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
        return { total: total, checkedCount: checkedCount, healthyCount: healthyCount, deadCount: deadCount, allDead: allDead, hasAbnormal: hasAbnormal };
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
            if (u.toLowerCase().indexOf(keyword) !== -1 || readableUrl(u).toLowerCase().indexOf(keyword) !== -1) return true;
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
          urlDiv.title = buildTargetsTooltip(item);
          urlDiv.textContent = readableUrl(item.url);
          urlTop.appendChild(urlDiv);

          var h = summarizeRouteHealth(item);
          var badge = document.createElement('span');
          badge.title = buildTargetsTooltip(item);
          if (h.allDead) {
            badge.className = 'tag tag-dead';
            var activeTarget = (item.targets && item.targets[item.active_index]) || {};
            badge.textContent = h.total > 1 ? ('全部异常 (0/' + h.total + ')') : ('异常 · ' + (activeTarget.last_status || '不可达'));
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
              await apiFetch('/links/toggle', { method: 'PATCH', body: { domain: item.domain || '*', slug: item.slug, enabled: chk.checked } });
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
          probeOneBtn.onclick = async function () {
            probeOneBtn.disabled = true;
            probeOneBtn.textContent = '检测中';
            try {
              var res = await apiFetch('/health-check', { method: 'POST', body: { domain: item.domain || '*', slug: item.slug } });
              showToast(
                res.switchedRoutes > 0
                  ? '检测到主线路异常，已自动切换至备用线路'
                  : (res.unhealthyRoutes > 0 ? '检测异常：当前目标地址不可用' : '目标地址检测正常'),
                res.unhealthyRoutes > 0
              );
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
              await apiFetch('/links/lock', { method: 'PATCH', body: { domain: item.domain || '*', slug: item.slug, locked: !item.locked } });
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
              await apiFetch('/links', { method: 'DELETE', body: { domain: item.domain || '*', slug: item.slug } });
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
          cfAutoBindEnabled = Boolean(data.cfAutoBindEnabled);
          syncDomainControls();
          document.getElementById('statTotalLinks').textContent = data.stats.totalLinks.toLocaleString();
          var domainSuffix = data.stats.totalDomains > 0 ? (' · ' + data.stats.activeDomains + ' 个绑定域名') : '';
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
              ? ('巡检周期：每 ' + Math.max(1, Math.round(currentPatrolInterval / 60)) + ' 分钟')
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
          if (err.status === 401) showView('login');
          else showToast(err.message, true);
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
        document.getElementById('domainSelect').value = isEdit ? (editItem.domain || '*') : '*';
        updateSlugPrefixPreview();

        var healthBox = document.getElementById('editTargetsHealthBox');
        healthBox.innerHTML = '';

        if (isEdit) {
          var targets = editItem.targets || [{ url: editItem.url }];
          document.getElementById('urlInput').value = targets.map(function (t) { return readableUrl(t.url); }).join(LF);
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
        var usageDlg = document.getElementById('usageModal');
        if (usageDlg && usageDlg.open) usageDlg.close();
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
            stTag.textContent = 'HTTPS 正常';
          } else if (d.https_status === 'error') {
            stTag.className = 'tag tag-dead';
            stTag.textContent = '未连通';
          } else {
            stTag.className = 'tag tag-failover';
            stTag.textContent = '待检测';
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
          verifyBtn.textContent = '检测 HTTPS';
          verifyBtn.disabled = !d.enabled;
          verifyBtn.onclick = async function () {
            verifyBtn.disabled = true;
            verifyBtn.textContent = '检测中...';
            try {
              var payload = { domain: d.domain };
              var isCurrentHttpsHost =
                window.location.protocol === 'https:' &&
                d.domain.toLowerCase() === window.location.hostname.toLowerCase();

              // 在 Cloudflare Workers 下由浏览器端发起真实公网探活（10 秒硬超时），避免同 Zone Worker 自调用触发 522 误报
              if (!isCurrentHttpsHost) {
                var probeCtrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
                var probeTimer = probeCtrl ? setTimeout(function () { probeCtrl.abort(); }, 10000) : null;
                try {
                  var probeRes = await fetch('https://' + d.domain + '/healthz', {
                    method: 'GET',
                    mode: 'cors',
                    cache: 'no-store',
                    credentials: 'omit',
                    signal: probeCtrl ? probeCtrl.signal : undefined
                  });
                  var probeJson = null;
                  try { probeJson = await probeRes.json(); } catch (e) {}
                  if (probeRes.ok && probeJson && probeJson.status === 'ok' && probeJson.runtime === 'cloudflare-workers') {
                    payload.client_probe = 'active';
                  } else {
                    payload.client_probe = 'error';
                    payload.client_error = probeRes.ok ? '目标域名未指向当前路由服务' : ('HTTP ' + probeRes.status);
                  }
                } catch (probeErr) {
                  payload.client_probe = 'error';
                  payload.client_error = (probeErr && probeErr.name === 'AbortError')
                    ? '连接超时 (10s)，请核实 DNS 与域名绑定配置'
                    : 'HTTPS 连接失败或尚未完成域名绑定';
                } finally {
                  if (probeTimer) clearTimeout(probeTimer);
                }
              }

              var res = await apiFetch('/domains/verify', { method: 'POST', body: payload });
              showToast(res.message, !res.ok);
              await loadDomainsOnly();
              await loadLinks();
            } catch (err) {
              showToast(err.message, true);
            } finally {
              verifyBtn.disabled = !d.enabled;
              verifyBtn.textContent = '检测 HTTPS';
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
                await apiFetch('/domains/toggle', { method: 'PATCH', body: { domain: d.domain, enabled: !d.enabled } });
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
              if (!window.confirm('确定要删除自定义域名 "' + d.domain + '" 吗？')) return;
              try {
                await apiFetch('/domains', { method: 'DELETE', body: { domain: d.domain } });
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
        cfAutoBindEnabled = Boolean(data.cfAutoBindEnabled);
        var guide = document.getElementById('cfDomainGuideText');
        if (cfAutoBindEnabled) {
          guide.textContent = '系统已启用 API 自动绑定：在下方添加托管于同一账户下的域名后，将自动完成接入并签发 HTTPS 证书。';
        }
        renderDomainsList();
      }

      async function openDomainsModal() {
        var dlg = document.getElementById('domainsModal');
        document.getElementById('securityModal').classList.add('hidden');
        // 原生 <dialog> 渲染在浏览器 top-layer，保留下方的 linkModal 草稿不丢失
        if (!dlg.open) dlg.showModal();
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
          USAGE_CONFIG: '变更资源监控配置',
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
        cols.forEach(function (label, idx) {
          var th = document.createElement('th');
          th.textContent = label;
          if (idx === 0 || idx === 3 || idx === 4) {
            if (groupMode === 'source' && idx === 3) th.style.textAlign = 'right';
          }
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

      function formatBytes(bytes) {
        var n = Number(bytes) || 0;
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
        return (n / (1024 * 1024)).toFixed(2) + ' MB';
      }

      function setUsageBar(barId, pctId, used, limit) {
        var bar = document.getElementById(barId);
        var pctEl = document.getElementById(pctId);
        if (used === null || used === undefined || !limit) {
          bar.style.width = '0%';
          bar.className = 'progress-bar';
          pctEl.textContent = '--';
          pctEl.style.color = '#64748b';
          return;
        }
        var ratio = (used / limit) * 100;
        var clamped = Math.min(100, Math.max(0, ratio));
        bar.style.width = clamped.toFixed(1) + '%';
        if (ratio >= 90) {
          bar.className = 'progress-bar danger';
          pctEl.style.color = '#b91c1c';
        } else if (ratio >= 70) {
          bar.className = 'progress-bar warn';
          pctEl.style.color = '#b45309';
        } else {
          bar.className = 'progress-bar';
          pctEl.style.color = '#1d4ed8';
        }
        pctEl.textContent = (ratio < 0.1 && used > 0 ? '<0.1' : ratio.toFixed(1)) + '%';
      }

      function renderUsageModal(data) {
        var limits = data.limits || {};
        var local = data.local || {};
        var tables = local.tables || {};
        var an = data.analytics || {};

        var metaParts = ['今日 (' + (data.todayUtc || '') + ' UTC)', data.resetWindow || ''];
        if (an.fetchedAt) metaParts.push('更新: ' + formatTime(an.fetchedAt) + (an.cached ? ' (缓存)' : ''));
        document.getElementById('usageResetMeta').textContent = metaParts.filter(Boolean).join(' · ');

        var srcBadge = document.getElementById('usageSourceBadge');
        var errBanner = document.getElementById('usageErrorBanner');
        if (an.error) {
          errBanner.textContent = an.error;
          errBanner.classList.remove('hidden');
        } else {
          errBanner.classList.add('hidden');
        }

        if (an.configured && an.today) {
          srcBadge.className = 'tag tag-safe';
          srcBadge.textContent = an.source === 'env' ? '官方实时数据 (环境变量)' : '官方实时数据';
          var t = an.today;

          document.getElementById('usageReqVal').textContent = (t.workersRequestsTotal || 0).toLocaleString();
          setUsageBar('usageReqBar', 'usageReqPct', t.workersRequestsTotal || 0, limits.workersRequestsDaily || 100000);
          document.getElementById('usageReqSub').textContent =
            '本服务 ' + (t.workersRequestsThisScript || 0).toLocaleString() + ' 次 · 异常 ' + (t.workersErrorsTotal || 0) + ' 次 · Cron 固定约 ' + (local.estimatedDailyCronRequests || 480) + ' 次/天';

          document.getElementById('usageWriteVal').textContent = (t.d1RowsWrittenTotal || 0).toLocaleString();
          setUsageBar('usageWriteBar', 'usageWritePct', t.d1RowsWrittenTotal || 0, limits.d1RowsWrittenDaily || 100000);
          document.getElementById('usageWriteSub').textContent =
            '本库 ' + (t.d1RowsWrittenThisDb || 0).toLocaleString() + ' 行 · 写查询 ' + (t.d1WriteQueriesTotal || 0).toLocaleString() + ' 次';

          document.getElementById('usageReadVal').textContent = (t.d1RowsReadTotal || 0).toLocaleString();
          setUsageBar('usageReadBar', 'usageReadPct', t.d1RowsReadTotal || 0, limits.d1RowsReadDaily || 5000000);
          document.getElementById('usageReadSub').textContent =
            '本库 ' + (t.d1RowsReadThisDb || 0).toLocaleString() + ' 行 · 读查询 ' + (t.d1ReadQueriesTotal || 0).toLocaleString() + ' 次';
        } else {
          srcBadge.className = an.configured ? 'tag tag-dead' : 'tag tag-301';
          srcBadge.textContent = an.configured ? '官方接口异常' : '仅本地指标（未接入只读 Token）';

          document.getElementById('usageReqVal').textContent = '未接入';
          setUsageBar('usageReqBar', 'usageReqPct', null, 0);
          document.getElementById('usageReqSub').textContent =
            '配置只读凭证后实时同步（含 Cron 固定 ' + (local.estimatedDailyCronRequests || 480) + ' 次/天）';

          document.getElementById('usageWriteVal').textContent = '未接入';
          setUsageBar('usageWriteBar', 'usageWritePct', null, 0);
          document.getElementById('usageWriteSub').textContent =
            '预计 Cron 定时写入约 ' + (local.estimatedDailyCronWrites || 0).toLocaleString() + ' 行/天（仅巡检多线路）';

          document.getElementById('usageReadVal').textContent = '未接入';
          setUsageBar('usageReadBar', 'usageReadPct', null, 0);
          document.getElementById('usageReadSub').textContent = '单次短链访问仅索引读取约 2-3 行';
        }

        // D1 存储占用始终可开箱展示
        var dbBytes = Number(local.databaseSizeBytes) || 0;
        document.getElementById('usageStorageVal').textContent = formatBytes(dbBytes);
        setUsageBar('usageStorageBar', 'usageStoragePct', dbBytes, limits.d1StorageBytes || (500 * 1024 * 1024));
        document.getElementById('usageStorageSub').textContent =
          '路由 ' + (tables.links || 0) + ' 条 · 去重 IP ' + (tables.clickIps || 0).toLocaleString() + ' 条 · 来源 ' + (tables.twitterSources || 0).toLocaleString() + ' 条';

        document.getElementById('usageKvLinks').textContent = (tables.links || 0) + ' / ' + (tables.multiTargetLinks || 0);
        document.getElementById('usageKvIps').textContent = (tables.clickIps || 0).toLocaleString();
        document.getElementById('usageKvAudit').textContent = (tables.auditLogs || 0) + ' / ' + (tables.activeSessions || 0);
        document.getElementById('usageKvCron').textContent = (local.estimatedDailyCronWrites || 0).toLocaleString() + ' 行/天';

        var cfgDesc = document.getElementById('usageConfigDesc');
        var toggleBtn = document.getElementById('toggleUsageConfigBtn');
        var clearBtn = document.getElementById('clearUsageConfigBtn');
        var accInput = document.getElementById('usageAccountIdInput');

        if (an.accountIdConfigured) {
          accInput.placeholder = 'Cloudflare Account ID（已识别 ' + an.accountIdMasked + '，可留空）';
          accInput.required = false;
        } else {
          accInput.placeholder = '请输入 32 位 Cloudflare Account ID';
          accInput.required = true;
        }

        if (an.source === 'env') {
          cfgDesc.textContent = '已通过环境变量接入 Cloudflare 官方实时用量监控（Account: ' + an.accountIdMasked + '）。';
          toggleBtn.classList.add('hidden');
          clearBtn.classList.add('hidden');
          document.getElementById('usageConfigForm').classList.add('hidden');
        } else if (an.source === 'db') {
          cfgDesc.textContent = '已接入 Cloudflare 官方实时用量监控（Account: ' + an.accountIdMasked + '）。';
          toggleBtn.classList.remove('hidden');
          toggleBtn.textContent = '更新凭证';
          clearBtn.classList.remove('hidden');
        } else {
          cfgDesc.textContent = '配置仅含 Account Analytics: Read 只读权限的 API Token 后，即可实时同步官方当日请求与 D1 读写配额。';
          toggleBtn.classList.remove('hidden');
          toggleBtn.textContent = '配置只读凭证';
          clearBtn.classList.add('hidden');
        }
      }

      async function loadUsageData(forceRefresh) {
        var btn = document.getElementById('refreshUsageBtn');
        btn.disabled = true;
        btn.textContent = '加载中...';
        try {
          var data = await apiFetch('/usage' + (forceRefresh ? '?refresh=1' : ''));
          renderUsageModal(data);
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = '刷新数据';
        }
      }

      async function openUsageModal() {
        var dlg = document.getElementById('usageModal');
        document.getElementById('securityModal').classList.add('hidden');
        document.getElementById('usageConfigForm').classList.add('hidden');
        if (!dlg.open) dlg.showModal();
        await loadUsageData(false);
      }

      async function openSecurityModal() {
        document.getElementById('enable2faForm').classList.add('hidden');
        document.getElementById('disable2faForm').classList.add('hidden');
        document.getElementById('securityModal').classList.remove('hidden');

        var sel = document.getElementById('patrolIntervalSelect');
        if ([0, 180, 300, 600, 1800].indexOf(currentPatrolInterval) !== -1) {
          sel.value = String(currentPatrolInterval);
        }

        try {
          var data = await apiFetch('/security/logs');
          var badge = document.getElementById('totpBadge');
          badge.textContent = data.totpEnabled ? '已启用' : '未启用';
          badge.className = 'tag ' + (data.totpEnabled ? 'tag-safe' : 'tag-301');

          document.getElementById('startSetup2faBtn').classList.toggle('hidden', Boolean(data.totpEnabled));
          document.getElementById('showDisable2faBtn').classList.toggle('hidden', !data.totpEnabled || data.totpSource === 'env');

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
            if (row.action === 'LOGIN_FAILED' || row.action === 'LINK_DELETE') left.style.color = '#dc2626';
            else if (row.action === 'AUTO_FAILOVER') left.style.color = '#d97706';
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
            meta.textContent = '来源: ' + (row.ip === 'system' ? '系统定时巡检' : (row.ip || '未知'));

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
            res.switchedRoutes + ' 条' + (res.unhealthyRoutes > 0 ? ('，不可用 ' + res.unhealthyRoutes + ' 条') : ''),
            res.unhealthyRoutes > 0
          );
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

      document.getElementById('usageBtn').onclick = openUsageModal;
      document.getElementById('refreshUsageBtn').onclick = function () { loadUsageData(true); };
      document.getElementById('closeUsageModalBtn').onclick = function () {
        var dlg = document.getElementById('usageModal');
        if (dlg && dlg.open) dlg.close();
      };
      document.getElementById('toggleUsageConfigBtn').onclick = function () {
        var f = document.getElementById('usageConfigForm');
        f.classList.toggle('hidden');
        if (!f.classList.contains('hidden')) {
          document.getElementById('usageTokenInput').focus();
        }
      };
      document.getElementById('clearUsageConfigBtn').onclick = async function () {
        if (!window.confirm('确认清除控制台保存的只读监控凭证？')) return;
        try {
          await apiFetch('/usage/config', { method: 'PUT', body: { clear: true } });
          showToast('已清除只读监控凭证');
          document.getElementById('usageConfigForm').classList.add('hidden');
          await loadUsageData(true);
        } catch (err) {
          showToast(err.message, true);
        }
      };
      document.getElementById('usageConfigForm').onsubmit = async function (e) {
        e.preventDefault();
        var btn = document.getElementById('saveUsageConfigBtn');
        btn.disabled = true;
        btn.textContent = '验证中...';
        try {
          var res = await apiFetch('/usage/config', {
            method: 'PUT',
            body: {
              account_id: document.getElementById('usageAccountIdInput').value.trim(),
              analytics_token: document.getElementById('usageTokenInput').value.trim()
            }
          });
          document.getElementById('usageTokenInput').value = '';
          document.getElementById('usageConfigForm').classList.add('hidden');
          showToast(res.message || '只读监控凭证已启用');
          await loadUsageData(false);
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = '验证并启用';
        }
      };

      document.getElementById('domainsBtn').onclick = openDomainsModal;
      document.getElementById('manageDomainsShortcutBtn').onclick = openDomainsModal;
      document.getElementById('closeDomainsModalBtn').onclick = function () {
        var dlg = document.getElementById('domainsModal');
        if (dlg && dlg.open) dlg.close();
      };
      document.getElementById('addDomainForm').onsubmit = async function (e) {
        e.preventDefault();
        var domainVal = document.getElementById('newDomainInput').value.trim();
        var noteVal = document.getElementById('newDomainNoteInput').value.trim();
        var btn = document.getElementById('addDomainSubmitBtn');
        btn.disabled = true;
        try {
          var res = await apiFetch('/domains', { method: 'POST', body: { domain: domainVal, note: noteVal } });
          document.getElementById('newDomainInput').value = '';
          document.getElementById('newDomainNoteInput').value = '';
          showToast(res.message || '域名已添加');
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
          navigator.clipboard.writeText(raw).then(function () { showToast('已复制 2FA 密钥'); });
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
        var lines = document.getElementById('urlInput').value.split(LF).map(function (s) { return s.trim(); }).filter(Boolean);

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
        a.download = 'shortlinks-cf-backup-' + new Date().toISOString().slice(0, 10) + '.json';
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
          var res = await apiFetch('/import', { method: 'POST', body: { links: list } });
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

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self' https:; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
    },
  });
}
