# 自定义域名短链接与路由跳转系统（高可用自动切换备用 + 防篡改安全版）

零第三方依赖、极低内存占用（约 35MB），基于 **Docker + Node.js 24 原生 HTTP & SQLite (WAL)** 构建的域名路由跳转管理系统。支持老版本数据卷无缝平滑升级。

### 核心功能与安全亮点
- **多备用链接自动巡检与故障无缝切换**：每条路径支持按行填写多个候选目标链接（例如多个 CloudFront / CDN 下载域名）。后台默认每 **3 分钟**（可在后台随时改频率或手动一键测活）自动检测连通性；一旦发现当前网址失效（如 `ECONNRESET` 连接重置阻断、DNS 无法解析、超时、HTTP `403`/`404`/`5xx`），**自动无缝切换至下一个正常的备用网址**！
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
EOF

docker compose up -d
```

---

## 二、多备用链接自动切换使用说明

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

## 三、已部署老版本如何无缝升级

```bash
# Docker Compose 部署用户：
docker compose pull && docker compose up -d

# docker run 部署用户：拉取最新镜像后使用相同 -v 数据卷参数重建容器即可，历史数据与统计自动平滑迁移
docker pull ghcr.io/674542449/url-redirect:latest
```
