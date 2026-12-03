const jwt = require("jsonwebtoken");
const { getEnvConfig } = require("../config/env");
const { ensurePool } = require("../config/database");

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";

  if (!token) {
    return res.status(401).json({
      error: "Sesi autentikasi tidak ditemukan. Silakan masuk terlebih dahulu."
    });
  }

  let payload;
  try {
    const { jwtSecret } = getEnvConfig();
    payload = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
  } catch (_err) {
    return res.status(401).json({
      error: "Sesi autentikasi tidak valid atau telah berakhir. Silakan masuk kembali."
    });
  }

  if (payload.accountType === "admin" || !payload.userId) {
    return res.status(401).json({
      error: "Token sesi ini khusus Admin dan tidak berlaku untuk akun pengguna biasa."
    });
  }

  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT id, email, name, short_name, role FROM users WHERE id = ? LIMIT 1",
      [payload.userId]
    );
    if (!rows.length) {
      return res.status(401).json({
        error: "Akun pengguna tidak ditemukan. Silakan masuk kembali."
      });
    }

    req.user = {
      userId: Number(rows[0].id),
      email: rows[0].email,
      name: rows[0].name
    };
    return next();
  } catch (dbErr) {
    return next(dbErr);
  }
}

module.exports = {
  requireAuth
};
