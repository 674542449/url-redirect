# 自定义域名短链接与路由跳转系统（高可用自动切换备用 + 防篡改安全版）

零第三方依赖、极低内存占用（约 35MB），基于 **Docker + Node.js 24 原生 HTTP & SQLite (WAL)** 构建的域名路由跳转管理系统。支持老版本数据卷无缝平滑升级。

### 核心功能与安全亮点
- **后台一键添加自定义域名 + 自动签发 HTTPS**：内置「域名与 HTTPS」管理面板，支持随时绑定多个自定义域名并配合 **Caddy v2 On-Demand TLS (`ask`)** 自动申请、部署及永久续期受信任的免费 SSL 证书；每条短链可选「全部域名通用 (`*`)」或绑定指定自定义域名独立跳转，且对未授权域名与直接扫描服务器 IP 严拒 TLS 握手。
- **X / Twitter 爬虫专用 302 分流（卡片域名展示）**：单条短链支持选填 X / Twitter 爬虫专用地址；检测到 `Twitterbot` 抓取卡片时单独返回 `302` 跳转至指定展示域名（且不计入点击统计），真实用户点击仍照常走主备目标页。
- **服务端死链巡检 + 客户端并发极速选线（双保险防墙/防封）**：服务端定时剔除 `403`/`404`/`502` 死链；当某条路由存在多个存活备用链接时，默认由访客手机浏览器现场对多个候选节点发起毫秒级并发握手竞速，**谁在访客当地网络（电信/联通/移动）最先连通就秒跳谁**——彻底解决「海外服务器测着正常，但国内部分地区被墙 (`ECONNRESET`) 打不开」的行业痛点！
- **微信 / QQ 防拦截引导 & 访问参数自动透传**：单条链接可按需勾选「微信/QQ 内打开提示用系统浏览器打开」（解决微信内无法下载 APK 或拦截问题）；访问短链附带的额外推广参数（如 `?invite=888`）自动透传拼接到目标网址且不覆盖原固有参数。
- **独立 IP 点击去重统计**：同一访客 IP 对同一路径多次点击仅计 1 次独立访问，重启或升级容器持久生效。
- **大文件下载链接零流量损耗巡检**：针对 `/download` 等安装包或大文件链接，探测器在收到响应头确认存活的瞬间立即截断响应流，绝不下载文件实体，不消耗服务器带宽。
- **多架构原生支持**：GitHub Actions 自动构建发布 **`linux/amd64` (x86_64)** 与 **`linux/arm64` (aarch64)** 双架构镜像。
- **内置两步验证 (2FA 动态口令)**：后台「安全与日志」支持一键绑定手机身份验证器（具备 30 秒时间步长防重放），开启后即使密码泄露也绝对无法进入后台。
- **单条链接「防篡改锁」**：核心路由一键加锁后禁止任何人工修改、暂停、删除或导入覆盖，但**完全不影响系统在您预设的备用链接池内自动做故障切换**。
- **全量安全审计日志**：自动记录历次登录成败 IP、链接修改前后对比，以及每一次 **`⚡ 失效自动切换备用链接`** 的时间与故障原因。

---

## 一、服务器快速部署 / 无缝升级（x86 & ARM 自动适配）

### 方式 1：单条命令直接拉取多架构镜像启动

```bash
docker run -d \
  --name url-redirect \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e ADMIN_PASSWORD='请替换为12位以上复杂强密码' \
  -e ADMIN_PATH='/admin' \
  -v $(pwd)/url-data:/app/data \
  ghcr.io/674542449/url-redirect:latest
```
*(若暂未使用 Nginx 反代，需先通过 `http://服务器IP:8080` 直接访问，可将 `-p 127.0.0.1:8080:8080` 改为 `-p 8080:8080`)*

### 方式 2：使用 Docker Compose 部署

```bash
git clone https://github.com/674542449/url-redirect.git
cd url-redirect

cat > .env << 'EOF'
BIND_IP=127.0.0.1
HOST_PORT=8080
ADMIN_PATH=/admin
ADMIN_PASSWORD=请替换为12位以上复杂强密码
ADMIN_IP_ALLOWLIST=
PRIMARY_DOMAINS=your-primary-domain.com
SERVER_PUBLIC_IP=你的服务器公网IP
INTERNAL_ASK_TOKEN=请替换为32位随机密钥
EOF

docker compose up -d
```

---

## 二、后台添加自定义域名与自动 HTTPS 配置说明

1. 使用仓库内置的 `Caddyfile.example` 配置 Caddy v2 反向代理，将 `ask` 中的 `token` 设为与容器 `INTERNAL_ASK_TOKEN` 一致的随机密钥。
2. 登录管理后台，点击右上角 **「域名与 HTTPS」**。
3. 在域名解析商处添加一条 **A 记录**指向你的服务器公网 IP，在面板中输入域名添加，点击 **「检测 / 签发 HTTPS」** 即可自动完成 SSL 证书签发与续期（若开启 Cloudflare 代理，请将 SSL/TLS 模式设为 **完全(严格) Full (Strict)**）。
4. 新建或编辑短链时，可自由选择 **「全部已绑定域名通用 (`*`)」** 或指定仅对某个自定义域名生效。

---

## 三、多备用链接自动切换使用说明

1. 登录管理后台，点击 **「+ 新建自定义跳转」**（或编辑已有路由）。
2. 在 **「目标跳转网址」** 多行文本框中，将你的主网址和多个备用网址**每行填 1 个**，例如：
   ```text
   https://d1-primary.cloudfront.net/download?channel=bf3747a95cd9
   https://d2-backup.cloudfront.net/download?channel=bf3747a95cd9
   https://d3-backup.cloudfront.net/download?channel=bf3747a95cd9
   ```
3. **跳转类型保持默认的 `302 临时跳转`**（确保切换备用域名后访客浏览器不会缓存旧的失效域名，全网立即生效）。
4. 保存后系统会立即对候选列表做一次存活检测，并在后台按设定周期（默认每 3 分钟，可在右上角「安全与日志」中改为 1/3/5/10 分钟）持续巡检：
   - 列表状态标签会直观显示 **`主备 3/3 正常`**、**`已切备用 #2 (2/3 可用)`** 或 **`全部失效 (0/3)`**，方便你及时补充新的备用域名。

---

## 五、Cloudflare Workers + D1 无服务器部署（0 服务器、0 源站 IP）

如果希望彻底免服务器运维、隐藏源站 IP 并享受 Cloudflare 全球边缘节点直跳，仓库已内置完整无服务器版，详见 [cloudflare/README.md](cloudflare/README.md)。

---

## 六、已部署老版本如何无缝升级

```bash
# Docker Compose 部署用户：
docker compose pull && docker compose up -d

# docker run 部署用户：拉取最新镜像后使用相同 -v 数据卷参数重建容器即可，历史数据与统计自动平滑迁移
docker pull ghcr.io/674542449/url-redirect:latest
```
