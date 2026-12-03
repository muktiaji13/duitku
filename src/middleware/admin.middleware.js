const jwt = require("jsonwebtoken");
const { getEnvConfig } = require("../config/env");
const { ensurePool } = require("../config/database");

async function requireAdmin(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";

  if (!token) {
    return res.status(401).json({
      error: "Sesi Admin tidak ditemukan. Silakan masuk melalui halaman Login Admin."
    });
  }

  let payload;
  try {
    const { jwtSecret } = getEnvConfig();
    payload = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
  } catch (_err) {
    return res.status(401).json({
      error: "Sesi Admin tidak valid atau telah berakhir. Silakan masuk kembali."
    });
  }

  // Strictly enforce separation from regular `users` tokens (API5:2023 BFLA defense)
  if (payload.accountType !== "admin" || !payload.adminId) {
    return res.status(403).json({
      error: "Akses ditolak. Akun pengguna biasa tidak memiliki izin ke Admin Panel."
    });
  }

  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT id, username, name, email, role_label, last_login_at, created_at FROM admins WHERE id = ? LIMIT 1",
      [payload.adminId]
    );
    if (!rows.length) {
      return res.status(401).json({
        error: "Akun Admin tidak ditemukan atau telah dicabut."
      });
    }

    req.admin = {
      adminId: Number(rows[0].id),
      username: rows[0].username,
      name: rows[0].name,
      email: rows[0].email,
      roleLabel: rows[0].role_label || "Administrator"
    };
    return next();
  } catch (dbErr) {
    return next(dbErr);
  }
}

module.exports = {
  requireAdmin
};
