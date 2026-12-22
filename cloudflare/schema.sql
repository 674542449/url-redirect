-- Cloudflare D1 (SQLite) 数据库初始化脚本
-- 支持重复幂等执行：wrangler d1 execute <db-name> --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS custom_domains (
  domain TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 1,
  is_primary INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  https_status TEXT NOT NULL DEFAULT 'pending',
  https_checked_at TEXT,
  cf_domain_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS links (
  domain TEXT NOT NULL DEFAULT '*',
  slug TEXT NOT NULL,
  url TEXT NOT NULL,
  targets_json TEXT NOT NULL DEFAULT '[]',
  status_code INTEGER NOT NULL DEFAULT 302,
  clicks INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  locked INTEGER NOT NULL DEFAULT 0,
  smart_route INTEGER NOT NULL DEFAULT 1,
  wechat_tip INTEGER NOT NULL DEFAULT 0,
  twitter_bot_url TEXT NOT NULL DEFAULT '',
  non_twitter_url TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_accessed_at TEXT,
  PRIMARY KEY (domain, slug)
);

CREATE INDEX IF NOT EXISTS idx_links_created_at ON links(created_at DESC);

CREATE TABLE IF NOT EXISTS link_click_ips (
  domain TEXT NOT NULL DEFAULT '*',
  slug TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  PRIMARY KEY (domain, slug, ip_hash)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS link_twitter_sources (
  domain TEXT NOT NULL DEFAULT '*',
  slug TEXT NOT NULL,
  source_url TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'x_page',
  clicks INTEGER NOT NULL DEFAULT 0,
  last_accessed_at TEXT,
  PRIMARY KEY (domain, slug, source_url)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_link_twitter_sources_clicks ON link_twitter_sources(clicks DESC);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  pw_fingerprint TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
  ip TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  first_at INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC);
