const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { ensurePool } = require("../config/database");
const { getEnvConfig } = require("../config/env");
const { kirimOTP } = require("../services/email.service");
const { dispatchWebPushToTargets } = require("../services/push.service");

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || "").trim());
}

function isValidUsername(username) {
  return /^[a-z0-9_.-]{3,40}$/.test(String(username || "").trim());
}

function signAdminToken(admin) {
  const { jwtSecret } = getEnvConfig();
  return jwt.sign(
    {
      adminId: Number(admin.id),
      username: admin.username,
      email: admin.email,
      accountType: "admin"
    },
    jwtSecret,
    { algorithm: "HS256", expiresIn: "12h" }
  );
}

/**
 * POST /api/admin/auth/login
 * Authenticates strictly against the `admins` table (separate from `users`).
 */
async function loginAdmin(req, res, next) {
  try {
    const identifier = String(req.body?.identifier || req.body?.email || req.body?.username || "")
      .trim()
      .toLowerCase();
    const password = String(req.body?.password || "");

    const fields = {};
    if (!identifier) {
      fields.identifier = "Username atau email admin wajib diisi.";
    }
    if (!password) {
      fields.password = "Kata sandi admin wajib diisi.";
    }
    if (Object.keys(fields).length > 0) {
      return res.status(400).json({
        error: "Mohon lengkapi kredensial Admin terlebih dahulu.",
        fields
      });
    }

    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT id, username, name, email, password_hash, role_label, last_login_at, created_at FROM admins WHERE LOWER(username) = ? OR LOWER(email) = ? LIMIT 1",
      [identifier, identifier]
    );

    if (!rows.length) {
      return res.status(401).json({
        error: "Akun Admin tidak ditemukan atau kata sandi salah.",
        fields: { identifier: "Periksa kembali username atau email Admin." }
      });
    }

    const adminRow = rows[0];
    const matched = await bcrypt.compare(password, adminRow.password_hash);
    if (!matched) {
      return res.status(401).json({
        error: "Kata sandi Admin yang dimasukkan salah.",
        fields: { password: "Kata sandi tidak cocok." }
      });
    }

    await pool.query("UPDATE admins SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?", [adminRow.id]);

    const token = signAdminToken(adminRow);
    return res.json({
      message: `Selamat datang di Panel Admin, ${adminRow.name}!`,
      token,
      admin: {
        id: Number(adminRow.id),
        username: adminRow.username,
        name: adminRow.name,
        email: adminRow.email,
        roleLabel: adminRow.role_label || "Administrator"
      }
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/admin/auth/me
 */
async function getAdminMe(req, res) {
  return res.json({
    admin: req.admin
  });
}

/**
 * GET /api/admin/overview
 * Privacy-preserving platform overview: returns row counts & service status ONLY.
 * Zero financial amounts (income/expense/balance/budget limits) are ever queried.
 */
async function getAdminOverview(_req, res, next) {
  try {
    const pool = await ensurePool();
    const startPing = Date.now();
    await pool.query("SELECT 1");
    const dbLatencyMs = Date.now() - startPing;

    const [[userStats]] = await pool.query(`
      SELECT
        COUNT(*) AS total_users,
        SUM(CASE WHEN email_verified = 1 THEN 1 ELSE 0 END) AS verified_users,
        SUM(CASE WHEN auth_provider = 'google' THEN 1 ELSE 0 END) AS google_users,
        SUM(CASE WHEN auth_provider != 'google' THEN 1 ELSE 0 END) AS local_users
      FROM users
    `);

    const [[txCountRow]] = await pool.query("SELECT COUNT(*) AS cnt FROM transactions");
    const [[budgetCountRow]] = await pool.query("SELECT COUNT(*) AS cnt FROM budgets");
    const [[otpCountRow]] = await pool.query(
      "SELECT COUNT(*) AS cnt FROM email_otps WHERE expires_at > ?",
      [Date.now()]
    );
    const [[notifCountRow]] = await pool.query("SELECT COUNT(*) AS cnt FROM user_notifications");
    const [[adminCountRow]] = await pool.query("SELECT COUNT(*) AS cnt FROM admins");
    const [[pushSubCountRow]] = await pool.query("SELECT COUNT(*) AS cnt FROM user_push_subscriptions");

    const env = getEnvConfig();

    return res.json({
      privacyPolicy: "STRICT_ZERO_FINANCIAL_EXPOSURE",
      users: {
        total: Number(userStats?.total_users || 0),
        verified: Number(userStats?.verified_users || 0),
        google: Number(userStats?.google_users || 0),
        local: Number(userStats?.local_users || 0)
      },
      records: {
        transactionRowCount: Number(txCountRow?.cnt || 0),
        budgetRowCount: Number(budgetCountRow?.cnt || 0),
        activeOtpCount: Number(otpCountRow?.cnt || 0),
        notificationsSentCount: Number(notifCountRow?.cnt || 0),
        adminAccountCount: Number(adminCountRow?.cnt || 0),
        pushSubscribedDevices: Number(pushSubCountRow?.cnt || 0)
      },
      services: {
        tidbConnected: true,
        tidbLatencyMs: dbLatencyMs,
        resendConfigured: Boolean(env.resendApiKey),
        googleOAuthConfigured: Boolean(env.googleClientId && env.googleClientSecret),
        emailFrom: env.emailFrom,
        supportEmail: env.supportEmail,
        frontendUrl: env.frontendUrl,
        apiPublicUrl: env.apiPublicUrl,
        uptimeSeconds: Math.floor(process.uptime()),
        serverTime: new Date().toISOString()
      }
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/admin/users
 * Lists registered user accounts with safe metadata ONLY.
 * NEVER selects or exposes income, expense, balance, budget limits, or transaction titles.
 */
async function listUsersSafe(_req, res, next) {
  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(`
      SELECT
        u.id,
        u.name,
        u.email,
        u.role,
        u.auth_provider,
        u.email_verified,
        u.created_at,
        (SELECT COUNT(*) FROM transactions t WHERE t.user_id = u.id) AS tx_record_count,
        (SELECT COUNT(*) FROM budgets b WHERE b.user_id = u.id) AS budget_record_count
      FROM users u
      ORDER BY u.created_at DESC, u.id DESC
      LIMIT 200
    `);

    return res.json({
      privacyProtected: true,
      users: rows.map((r) => ({
        id: Number(r.id),
        name: r.name,
        email: r.email,
        role: r.role || "Personal",
        authProvider: r.auth_provider || "local",
        emailVerified: Boolean(r.email_verified),
        createdAt: r.created_at,
        txRecordCount: Number(r.tx_record_count || 0),
        budgetRecordCount: Number(r.budget_record_count || 0)
      }))
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/admin/admins
 */
async function listAdmins(_req, res, next) {
  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(`
      SELECT
        a.id,
        a.username,
        a.name,
        a.email,
        a.role_label,
        a.last_login_at,
        a.created_at,
        c.name AS created_by_name
      FROM admins a
      LEFT JOIN admins c ON c.id = a.created_by
      ORDER BY a.id ASC
    `);

    return res.json({
      admins: rows.map((r) => ({
        id: Number(r.id),
        username: r.username,
        name: r.name,
        email: r.email,
        roleLabel: r.role_label || "Administrator",
        lastLoginAt: r.last_login_at,
        createdAt: r.created_at,
        createdByName: r.created_by_name || "Sistem Awal"
      }))
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/admin/admins
 * Only an authenticated Admin can create another Admin account.
 */
async function createAdminAccount(req, res, next) {
  try {
    const username = String(req.body?.username || "")
      .trim()
      .toLowerCase();
    const name = String(req.body?.name || "").trim();
    const email = String(req.body?.email || "")
      .trim()
      .toLowerCase();
    const roleLabel = String(req.body?.roleLabel || "Administrator").trim().slice(0, 50) || "Administrator";
    const password = String(req.body?.password || "");

    const fields = {};
    if (!username) {
      fields.username = "Username admin wajib diisi.";
    } else if (!isValidUsername(username)) {
      fields.username = "Username hanya boleh huruf kecil, angka, titik, strip, atau garis bawah (3-40 karakter).";
    }

    if (!name || name.length < 2) {
      fields.name = "Nama lengkap admin minimal 2 karakter.";
    }

    if (!email) {
      fields.email = "Alamat email admin wajib diisi.";
    } else if (!isValidEmail(email)) {
      fields.email = "Format alamat email tidak valid.";
    }

    if (!password || password.length < 8) {
      fields.password = "Kata sandi admin minimal 8 karakter.";
    }

    if (Object.keys(fields).length > 0) {
      return res.status(400).json({
        error: "Mohon periksa kembali data akun Admin baru.",
        fields
      });
    }

    const pool = await ensurePool();
    const [existing] = await pool.query(
      "SELECT id, username, email FROM admins WHERE LOWER(username) = ? OR LOWER(email) = ? LIMIT 1",
      [username, email]
    );
    if (existing.length > 0) {
      const conflict = existing[0];
      const dupFields = {};
      if (conflict.username.toLowerCase() === username) {
        dupFields.username = "Username admin ini sudah digunakan.";
      }
      if (conflict.email.toLowerCase() === email) {
        dupFields.email = "Email admin ini sudah terdaftar.";
      }
      return res.status(409).json({
        error: "Username atau email Admin sudah terdaftar.",
        fields: dupFields
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const [result] = await pool.query(
      "INSERT INTO admins (username, name, email, password_hash, role_label, created_by) VALUES (?, ?, ?, ?, ?, ?)",
      [username, name, email, passwordHash, roleLabel, req.admin.adminId]
    );

    return res.status(201).json({
      message: `Akun Admin @${username} berhasil dibuat!`,
      admin: {
        id: Number(result.insertId),
        username,
        name,
        email,
        roleLabel
      }
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * DELETE /api/admin/admins/:id
 */
async function deleteAdminAccount(req, res, next) {
  try {
    const targetId = Number(req.params.id);
    if (!Number.isInteger(targetId) || targetId <= 0) {
      return res.status(400).json({ error: "ID Admin tidak valid." });
    }
    if (targetId === req.admin.adminId) {
      return res.status(400).json({
        error: "Kamu tidak dapat menghapus akun Admin yang sedang kamu gunakan saat ini."
      });
    }

    const pool = await ensurePool();
    const [result] = await pool.query("DELETE FROM admins WHERE id = ?", [targetId]);
    if (!result.affectedRows) {
      return res.status(404).json({ error: "Akun Admin tidak ditemukan." });
    }

    return res.json({ message: "Akun Admin berhasil dihapus." });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/admin/notifications/send
 * Sends an in-app notification to a specific user (`targetType = 'user'`) or all users (`targetType = 'all'`).
 */
async function sendNotificationToUser(req, res, next) {
  try {
    const targetType = req.body?.targetType === "user" ? "user" : "all";
    const targetUserId = targetType === "user" ? Number(req.body?.targetUserId) : null;
    const rawVariant = String(req.body?.variant || "info").toLowerCase();
    const variant = ["info", "success", "warning", "error"].includes(rawVariant) ? rawVariant : "info";
    const title = String(req.body?.title || "").trim();
    const message = String(req.body?.message || "").trim();

    const fields = {};
    if (targetType === "user" && (!Number.isInteger(targetUserId) || targetUserId <= 0)) {
      fields.targetUserId = "Pilih akun pengguna tujuan terlebih dahulu.";
    }
    if (!title || title.length < 2) {
      fields.title = "Judul notifikasi minimal 2 karakter.";
    } else if (title.length > 140) {
      fields.title = "Judul notifikasi maksimal 140 karakter.";
    }
    if (!message || message.length < 3) {
      fields.message = "Isi pesan notifikasi minimal 3 karakter.";
    } else if (message.length > 450) {
      fields.message = "Isi pesan notifikasi maksimal 450 karakter.";
    }

    if (Object.keys(fields).length > 0) {
      return res.status(400).json({
        error: "Mohon lengkapi data pengiriman notifikasi.",
        fields
      });
    }

    const pool = await ensurePool();
    let targetLabel = "Semua Pengguna (Broadcast)";
    if (targetType === "user") {
      const [uRows] = await pool.query("SELECT id, name, email FROM users WHERE id = ? LIMIT 1", [targetUserId]);
      if (!uRows.length) {
        return res.status(404).json({
          error: "Pengguna tujuan tidak ditemukan.",
          fields: { targetUserId: "Pengguna tidak ditemukan di database." }
        });
      }
      targetLabel = `${uRows[0].name} (${uRows[0].email})`;
    }

    const [result] = await pool.query(
      "INSERT INTO user_notifications (user_id, title, message, variant, sent_by_admin) VALUES (?, ?, ?, ?, ?)",
      [targetUserId, title, message, variant, req.admin.name]
    );
    const notifId = Number(result.insertId);

    // Immediately dispatch OS-level Web Push notification to user device(s)
    const pushStats = await dispatchWebPushToTargets(pool, {
      targetUserId,
      payload: {
        id: notifId,
        title,
        message,
        variant,
        tag: `duitku-notif-${notifId}`,
        url: "/index.html"
      }
    });

    const pushNote =
      pushStats.delivered > 0
        ? ` (${pushStats.delivered} perangkat menerima push langsung)`
        : " (tersimpan untuk push otomatis saat perangkat user aktif)";

    return res.status(201).json({
      message: `Notifikasi berhasil dikirim ke ${targetLabel}${pushNote}!`,
      pushStats,
      notification: {
        id: notifId,
        targetType,
        targetUserId,
        targetLabel,
        title,
        message,
        variant,
        sentByAdmin: req.admin.name
      }
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/admin/notifications
 */
async function listSentNotifications(_req, res, next) {
  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(`
      SELECT
        n.id,
        n.user_id,
        n.title,
        n.message,
        n.variant,
        n.sent_by_admin,
        n.created_at,
        u.name AS target_user_name,
        u.email AS target_user_email,
        (SELECT COUNT(*) FROM user_notification_reads r WHERE r.notification_id = n.id) AS read_count
      FROM user_notifications n
      LEFT JOIN users u ON u.id = n.user_id
      ORDER BY n.created_at DESC, n.id DESC
      LIMIT 25
    `);

    return res.json({
      notifications: rows.map((r) => ({
        id: Number(r.id),
        userId: r.user_id ? Number(r.user_id) : null,
        targetLabel: r.user_id
          ? `${r.target_user_name || "Pengguna"} (${r.target_user_email || "-"})`
          : "Semua Pengguna (Broadcast)",
        title: r.title,
        message: r.message,
        variant: r.variant || "info",
        sentByAdmin: r.sent_by_admin || "Admin",
        readCount: Number(r.read_count || 0),
        createdAt: r.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/admin/test/db
 * Live TiDB diagnostic test for Admin Testing Lab.
 */
async function testDatabaseHealth(_req, res, next) {
  try {
    const pool = await ensurePool();
    const t0 = Date.now();
    const [[versionRow]] = await pool.query("SELECT VERSION() AS db_version");
    const latencyMs = Date.now() - t0;

    const tablesToCheck = [
      "users",
      "admins",
      "transactions",
      "budgets",
      "email_otps",
      "user_notifications",
      "user_notification_reads",
      "user_push_subscriptions"
    ];
    const [tableRows] = await pool.query("SHOW TABLES");
    const existingSet = new Set(tableRows.map((row) => Object.values(row)[0]));
    const tableReport = tablesToCheck.map((name) => ({
      table: name,
      ready: existingSet.has(name)
    }));

    return res.json({
      ok: tableReport.every((t) => t.ready),
      latencyMs,
      engineVersion: versionRow?.db_version || "TiDB",
      tables: tableReport,
      checkedAt: new Date().toISOString()
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/admin/test/email
 * Live Resend OTP email delivery test for Admin Testing Lab.
 */
async function testEmailDelivery(req, res, next) {
  try {
    const targetEmail = String(req.body?.email || req.admin.email || "")
      .trim()
      .toLowerCase();
    if (!isValidEmail(targetEmail)) {
      return res.status(400).json({
        error: "Masukkan alamat email tujuan yang valid untuk tes pengiriman.",
        fields: { testEmail: "Format email tujuan tidak valid." }
      });
    }

    const sampleCode = String(Math.floor(100000 + Math.random() * 900000));
    const result = await kirimOTP(targetEmail, sampleCode, {
      recipientName: `${req.admin.name} (Tes Panel Admin)`,
      purpose: "register"
    });

    return res.json({
      ok: true,
      message: `Email uji coba berhasil dikirim ke ${targetEmail}!`,
      emailId: result.id || null
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  loginAdmin,
  getAdminMe,
  getAdminOverview,
  listUsersSafe,
  listAdmins,
  createAdminAccount,
  deleteAdminAccount,
  sendNotificationToUser,
  listSentNotifications,
  testDatabaseHealth,
  testEmailDelivery
};
