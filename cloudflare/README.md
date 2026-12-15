# Cloudflare Workers + D1 无服务器版部署说明

本目录为 **0 服务器、0 源站 IP 暴露** 的 Cloudflare Workers + D1 完整无服务器版本，保留与 Docker 版一致的全部核心特性（多域名管理、多备用链 Cron 自动巡检切换、客户端极速测速选线、微信/QQ 引导、X / Twitter 爬虫 302 分流、2FA 两步验证、防篡改锁、审计日志与独立 IP 点击去重），并针对 D1 做了 **重复 IP 0 次 `UPDATE` 写库优化**。

## 快速部署步骤

```bash
cd cloudflare

# 1. 登录你的 Cloudflare 账号
npx wrangler login

# 2. 创建 D1 数据库（记下返回的 database_id）
npx wrangler d1 create url-redirect-db

# 3. 复制配置模板为本地私有配置（已被 .gitignore 忽略，不会泄露）
cp wrangler.toml wrangler.local.toml
# 编辑 wrangler.local.toml：填入上一步生成的 database_id、你的 ADMIN_PATH 和 PRIMARY_DOMAINS

# 4. 初始化远端 D1 数据表
npx wrangler d1 execute url-redirect-db --remote --config wrangler.local.toml --file=schema.sql

# 5. 通过加密 Secret 设置 8 位以上后台强密码（绝不写进配置文件）
npx wrangler secret put ADMIN_PASSWORD --config wrangler.local.toml

# 6. 一键发布上线
npx wrangler deploy --config wrangler.local.toml
```

## 绑定自定义域名与自动 HTTPS

- **手动方式（零额外密钥）**：登录 Cloudflare 控制台 -> 进入该 Worker -> **Settings -> Domains & Routes -> Add Custom Domain**，填入你同账号下的自定义域名（如 `go.yourdomain.com`），数秒内自动签发并托管免费 Edge HTTPS 证书。
- **可选自动绑域**：如希望直接在管理后台点击「+ 添加域名」自动绑定同账号自定义域名，可额外设置加密 Secret：`CF_API_TOKEN`（需含 `Workers Scripts: Edit` + `Zone: Read`）及环境变量 `CF_ACCOUNT_ID`、`CF_WORKER_NAME`。

## 从 Docker 版一键迁移数据

直接登录原 Docker 版管理后台点击 **「导出备份」** 下载 JSON 文件，再登录 Cloudflare 无服务器版管理后台点击 **「导入」**，即可秒级完整迁移所有短链、备用池、X 爬虫分流配置与历史点击统计。
