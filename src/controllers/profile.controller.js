const bcrypt = require("bcryptjs");
const { ensurePool } = require("../config/database");
const { fetchUserFullState } = require("../services/state.service");

async function updateProfile(req, res, next) {
  try {
    const pool = await ensurePool();
    const { name, role, monthlyIncomeTarget } = req.validated;
    const shortName = name.split(/\s+/)[0] || name;

    await pool.query(
      "UPDATE users SET name = ?, short_name = ?, role = ?, monthly_income_target = ? WHERE id = ?",
      [name, shortName, role, monthlyIncomeTarget, req.user.userId]
    );

    const state = await fetchUserFullState(pool, req.user.userId);
    return res.json({
      message: "Profil berhasil diperbarui.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function changePassword(req, res, next) {
  try {
    const currentPassword = String(req.body?.currentPassword || "");
    const newPassword = String(req.body?.newPassword || "");
    const fields = {};

    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT password_hash, auth_provider FROM users WHERE id = ? LIMIT 1",
      [req.user.userId]
    );
    if (!rows.length) {
      return res.status(404).json({ error: "Akun tidak ditemukan." });
    }

    const isGoogleOnly = rows[0].auth_provider === "google";

    if (!isGoogleOnly && !currentPassword) {
      fields.currentPassword = "Kata sandi saat ini wajib diisi.";
    }
    if (!newPassword) {
      fields.newPassword = "Kata sandi baru wajib diisi.";
    } else if (newPassword.length < 6) {
      fields.newPassword = "Kata sandi baru minimal 6 karakter.";
    } else if (newPassword.length > 128) {
      fields.newPassword = "Kata sandi baru maksimal 128 karakter.";
    }

    if (Object.keys(fields).length > 0) {
      return res.status(422).json({
        error: "Mohon periksa kolom kata sandi.",
        fields
      });
    }

    if (!isGoogleOnly) {
      const matches = await bcrypt.compare(currentPassword, rows[0].password_hash);
      if (!matches) {
        return res.status(401).json({
          error: "Kata sandi saat ini tidak sesuai.",
          fields: { currentPassword: "Kata sandi saat ini salah." }
        });
      }
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    const nextProvider = isGoogleOnly ? "both" : rows[0].auth_provider || "local";
    await pool.query("UPDATE users SET password_hash = ?, auth_provider = ? WHERE id = ?", [
      newHash,
      nextProvider,
      req.user.userId
    ]);

    return res.json({ message: "Kata sandi berhasil diperbarui." });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  updateProfile,
  changePassword
};
