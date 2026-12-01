# 自定义域名短链接与路由跳转系统（Docker 多架构防篡改安全版）

零第三方依赖、极低内存占用（约 35MB），基于 **Docker + Node.js 24 原生 HTTP & SQLite (WAL)** 构建的域名路由跳转管理系统。支持已部署老版本无缝平滑升级，自动保留全部历史链接与点击统计。

### 核心与防篡改安全特性
- **多架构原生支持**：GitHub Actions 自动构建发布 **`linux/amd64` (x86_64)** 与 **`linux/arm64` (aarch64)** 双架构镜像，自动适配服务器架构。
- **内置两步验证 (2FA 动态口令)**：后台「安全与日志」支持一键绑定手机身份验证器（兼容 Microsoft / Google Authenticator、iOS 密码、1Password），具备 30 秒时间步长防重放；开启后**即使后台密码泄露，他人也绝对无法进入后台**。
- **单条链接「防篡改锁」**：核心短链可一键点击「锁定」，加锁状态下禁止任何修改、暂停、删除，批量导入时也会自动跳过保护，杜绝误改与覆盖。
- **全量安全审计日志**：自动记录近 500 条登录成功/失败拦截 IP，以及每一次链接修改前后的 **原网址 ➔ 新网址** 完整对比。
- **全局串行防爆破 + 弱口令熔断**：登录请求全局串行排队 + `scrypt` 慢哈希 + 单 IP 连续输错 5 次封禁 15 分钟，彻底瓦解代理池并发撞库；未设强密码时自动锁定后台 (`503`)。
- **隐蔽入口与可选 IP 白名单**：支持自定义 `ADMIN_PATH`（前后端路径同步隐匿，访问 `/admin` 返回 `404`）及 `ADMIN_IP_ALLOWLIST`（非白名单 IP 连登录页都无法看到）。

---

## 一、服务器快速部署 / 升级（x86 & ARM 自动适配）

### 方式 1：单条命令直接拉取多架构镜像启动（推荐最高安全配置）

> **防篡改黄金建议**：配合宝塔 / 1Panel / Nginx 开启 HTTPS 反代时，将端口写为 `-p 127.0.0.1:8080:8080`（仅本机反代可连接，公网无法直接扫描容器端口），并把 `ADMIN_PATH` 改成专属隐蔽路径，进入后台后再顺手开启 **2FA 两步验证**！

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
*(若暂未使用 Nginx，需先通过 `http://服务器IP:8080` 直接访问，可将 `-p 127.0.0.1:8080:8080` 改为 `-p 8080:8080`)*

### 方式 2：使用 Docker Compose 部署

```bash
git clone https://github.com/674542449/url-redirect.git
cd url-redirect

cat > .env << 'EOF'
BIND_IP=127.0.0.1
HOST_PORT=8080
ADMIN_PATH=/admin
ADMIN_PASSWORD=请替换为12位以上复杂强密码
# 可选：限制仅指定公网 IP 允许打开后台（多个 IP 用英文逗号分隔，留空则不限制）
ADMIN_IP_ALLOWLIST=
EOF

docker compose up -d
```

---

## 二、绑定你的域名（如 `abc.com`，强烈建议开启 HTTPS）

1. 在宝塔面板 / 1Panel 中新建网站 `abc.com`，一键申请 Let's Encrypt 免费 SSL 证书并开启**强制 HTTPS**（防止在公共网络下明文传输登录信息）。
2. 添加 **反向代理**，目标 URL 填写 `http://127.0.0.1:8080`。
3. 纯 Nginx 配置参考：

```nginx
server {
    listen 80;
    server_name abc.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
    }
}
```

---

## 三、已部署老版本如何无缝升级 & 应急维护

```bash
# 1. 无缝升级到最新安全版（数据卷自动平滑迁移，不丢任何链接与统计）
docker pull ghcr.io/674542449/url-redirect:latest
# 然后重启或重建容器（Compose 用户直接执行：docker compose pull && docker compose up -d）

# 2. 若更换手机丢失了 2FA 验证器，可在环境变量临时加上 -e RESET_2FA=true 启动一次即可重置 2FA
```
