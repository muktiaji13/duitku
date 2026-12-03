const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const { getEnvConfig } = require("./env");

let pool = null;
let schemaReady = false;
let initPromise = null;
let lastInitError = null;

function safeDecode(val) {
  try {
    return decodeURIComponent(val);
  } catch (_) {
    return val;
  }
}

function parseDatabaseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    throw new Error("DATABASE_URL belum diatur di file .env");
  }

  const trimmed = rawUrl.trim().replace(/^['"]|['"]$/g, "");
  const withoutProto = trimmed.replace(/^mysql2?:\/\//i, "");
  const qIdx = withoutProto.indexOf("?");
  const mainPart = qIdx >= 0 ? withoutProto.slice(0, qIdx) : withoutProto;
  const queryPart = qIdx >= 0 ? withoutProto.slice(qIdx + 1) : "";

  const atIdx = mainPart.lastIndexOf("@");
  if (atIdx < 0) {
    throw new Error("Format DATABASE_URL tidak valid.");
  }

  const authPart = mainPart.slice(0, atIdx);
  const hostDbPart = mainPart.slice(atIdx + 1);

  const colonIdx = authPart.indexOf(":");
  const user = colonIdx >= 0 ? safeDecode(authPart.slice(0, colonIdx)) : safeDecode(authPart);
  const password = colonIdx >= 0 ? safeDecode(authPart.slice(colonIdx + 1)) : "";

  if (!password || password === "<PASSWORD>" || password === "PASSWORD") {
    const err = new Error(
      "Password TiDB di file .env masih berupa placeholder. Silakan isi password cluster TiDB Cloud yang valid."
    );
    err.code = "PLACEHOLDER_PASSWORD";
    throw err;
  }

  const slashIdx = hostDbPart.indexOf("/");
  const hostPort = slashIdx >= 0 ? hostDbPart.slice(0, slashIdx) : hostDbPart;
  const database = slashIdx >= 0 ? hostDbPart.slice(slashIdx + 1).trim() || "DuitKu" : "DuitKu";

  const portColonIdx = hostPort.lastIndexOf(":");
  const host = portColonIdx >= 0 ? hostPort.slice(0, portColonIdx) : hostPort;
  const port = portColonIdx >= 0 ? parseInt(hostPort.slice(portColonIdx + 1), 10) || 4000 : 4000;

  let ssl = {
    minVersion: "TLSv1.2",
    rejectUnauthorized: true
  };

  if (queryPart) {
    const params = new URLSearchParams(queryPart);
    const sslParam = params.get("ssl");
    if (sslParam) {
      try {
        const parsedSsl = JSON.parse(sslParam);
        ssl = { minVersion: "TLSv1.2", ...parsedSsl };
      } catch (_) {}
    }
  }

  return { host, port, user, password, database, ssl };
}

async function buildAndInitSchema() {
  const { databaseUrl } = getEnvConfig();
  const config = parseDatabaseUrl(databaseUrl);
  const connLimit = process.env.VERCEL ? 5 : 10;

  let nextPool = mysql.createPool({
    host: config.host,
    port: config.port,
    user: config.user,
    password: config.password,
    database: config.database,
    ssl: config.ssl,
    waitForConnections: true,
    connectionLimit: connLimit,
    queueLimit: 0,
    enableKeepAlive: true,
    keepAliveInitialDelay: 10000,
    connectTimeout: 15000
  });

  try {
    await nextPool.query("SELECT 1");
  } catch (err) {
    if (err && (err.code === "ER_BAD_DB_ERROR" || err.errno === 1049)) {
      await nextPool.end().catch(() => {});
      const bootstrapConn = await mysql.createConnection({
        host: config.host,
        port: config.port,
        user: config.user,
        password: config.password,
        ssl: config.ssl,
        connectTimeout: 15000
      });
      try {
        const safeDbName = config.database.replace(/[^a-zA-Z0-9_]/g, "");
        await bootstrapConn.query(`CREATE DATABASE IF NOT EXISTS \`${safeDbName}\``);
      } finally {
        await bootstrapConn.end();
      }
      nextPool = mysql.createPool({
        host: config.host,
        port: config.port,
        user: config.user,
        password: config.password,
        database: config.database,
        ssl: config.ssl,
        waitForConnections: true,
        connectionLimit: connLimit,
        queueLimit: 0,
        enableKeepAlive: true,
        keepAliveInitialDelay: 10000,
        connectTimeout: 15000
      });
    } else {
      await nextPool.end().catch(() => {});
      throw err;
    }
  }

  pool = nextPool;

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      short_name VARCHAR(60) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      google_id VARCHAR(128) DEFAULT NULL,
      auth_provider VARCHAR(30) NOT NULL DEFAULT 'local',
      email_verified TINYINT(1) NOT NULL DEFAULT 1,
      role VARCHAR(100) NOT NULL DEFAULT 'Personal',
      wallets_connected INT NOT NULL DEFAULT 0,
      monthly_income_target BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Idempotent column migrations for existing deployments
  try {
    await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS google_id VARCHAR(128) DEFAULT NULL");
    await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(30) NOT NULL DEFAULT 'local'");
    await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified TINYINT(1) NOT NULL DEFAULT 1");
  } catch (_) {}

  await pool.query(`
    CREATE TABLE IF NOT EXISTS email_otps (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      email VARCHAR(190) NOT NULL,
      purpose VARCHAR(32) NOT NULL DEFAULT 'register',
      otp_hash VARCHAR(255) NOT NULL,
      payload_json TEXT DEFAULT NULL,
      attempts INT NOT NULL DEFAULT 0,
      expires_at BIGINT NOT NULL,
      last_sent_at BIGINT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uniq_email_purpose (email, purpose)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS transactions (
      id VARCHAR(64) PRIMARY KEY,
      user_id BIGINT NOT NULL,
      title VARCHAR(255) NOT NULL,
      merchant VARCHAR(255) NOT NULL DEFAULT '',
      category VARCHAR(100) NOT NULL,
      type VARCHAR(20) NOT NULL,
      amount BIGINT NOT NULL,
      wallet VARCHAR(100) NOT NULL DEFAULT 'Dompet Utama',
      tx_date VARCHAR(20) NOT NULL,
      tx_time VARCHAR(10) NOT NULL DEFAULT '12:00',
      icon VARCHAR(64) NOT NULL DEFAULT 'receipt_long',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_tx_user_date (user_id, tx_date, created_at),
      CONSTRAINT fk_tx_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS budgets (
      id VARCHAR(64) PRIMARY KEY,
      user_id BIGINT NOT NULL,
      category VARCHAR(100) NOT NULL,
      title VARCHAR(150) NOT NULL,
      subtitle VARCHAR(255) NOT NULL DEFAULT '',
      limit_amount BIGINT NOT NULL,
      base_spent BIGINT NOT NULL DEFAULT 0,
      icon VARCHAR(64) NOT NULL DEFAULT 'pie_chart',
      rule_group VARCHAR(100) NOT NULL DEFAULT '50% Kebutuhan Pokok',
      is_savings_goal TINYINT(1) NOT NULL DEFAULT 0,
      locked TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_budget_user (user_id),
      CONSTRAINT fk_budget_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  // Separate Admin accounts table (distinct from regular `users` table)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(60) NOT NULL UNIQUE,
      name VARCHAR(120) NOT NULL,
      email VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      role_label VARCHAR(60) NOT NULL DEFAULT 'Super Admin',
      created_by BIGINT DEFAULT NULL,
      last_login_at TIMESTAMP NULL DEFAULT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Admin-to-user notification delivery tables
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_notifications (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT DEFAULT NULL,
      title VARCHAR(150) NOT NULL,
      message VARCHAR(500) NOT NULL,
      variant VARCHAR(20) NOT NULL DEFAULT 'info',
      sent_by_admin VARCHAR(120) NOT NULL DEFAULT 'Admin',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_notif_target (user_id, created_at)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_notification_reads (
      user_id BIGINT NOT NULL,
      notification_id BIGINT NOT NULL,
      read_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (user_id, notification_id)
    )
  `);

  // Device Web Push Subscriptions (RFC 8030 VAPID for OS/Device Push Notifications)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_push_subscriptions (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      user_id BIGINT NOT NULL,
      endpoint_hash CHAR(64) NOT NULL UNIQUE,
      endpoint TEXT NOT NULL,
      p256dh VARCHAR(255) NOT NULL,
      auth_secret VARCHAR(255) NOT NULL,
      user_agent VARCHAR(255) NOT NULL DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      INDEX idx_push_user (user_id),
      CONSTRAINT fk_push_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  // Seed initial bootstrap admin account if `admins` table is empty
  const [adminCountRows] = await pool.query("SELECT COUNT(*) AS cnt FROM admins");
  if (Number(adminCountRows[0]?.cnt || 0) === 0) {
    const {
      adminInitUsername,
      adminInitName,
      adminInitEmail,
      adminInitPassword
    } = getEnvConfig();
    if (adminInitEmail && adminInitPassword) {
      const passwordHash = await bcrypt.hash(adminInitPassword, 12);
      await pool.query(
        "INSERT IGNORE INTO admins (username, name, email, password_hash, role_label) VALUES (?, ?, ?, ?, 'Super Admin')",
        [adminInitUsername || "admin", adminInitName || "Administrator DuitKu", adminInitEmail, passwordHash]
      );
    }
  }

  schemaReady = true;
  lastInitError = null;
  return pool;
}

async function ensurePool() {
  if (pool && schemaReady) {
    return pool;
  }
  if (initPromise) {
    return initPromise;
  }
  initPromise = buildAndInitSchema().finally(() => {
    initPromise = null;
  });
  return initPromise;
}

async function initDatabaseOnStartup() {
  try {
    await ensurePool();
    console.log("✅ Terhubung ke TiDB Cloud & skema database (termasuk OTP & OAuth) siap.");
    return { ok: true };
  } catch (err) {
    lastInitError = err;
    console.warn("⚠️  Status koneksi TiDB:", err.message);
    return { ok: false, error: err.message, code: err.code };
  }
}

module.exports = {
  ensurePool,
  initDatabaseOnStartup
};
