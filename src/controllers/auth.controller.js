const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { ensurePool } = require("../config/database");
const { getEnvConfig } = require("../config/env");
const { fetchUserFullState } = require("../services/state.service");
const { kirimOTP } = require("../services/email.service");

const OTP_TTL_MS = 5 * 60 * 1000; // 5 menit sesuai spesifikasi
const OTP_RESEND_COOLDOWN_MS = 45 * 1000;
const MAX_OTP_ATTEMPTS = 5;

function signToken(userId, email) {
  const { jwtSecret } = getEnvConfig();
  return jwt.sign({ userId: Number(userId), email }, jwtSecret, {
    algorithm: "HS256",
    expiresIn: "14d"
  });
}

function generateSixDigitOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashOtp(email, purpose, otpCode) {
  const { jwtSecret } = getEnvConfig();
  return crypto
    .createHmac("sha256", jwtSecret)
    .update(`${email.toLowerCase()}:${purpose}:${otpCode}`)
    .digest("hex");
}

function safeTimingEqualHex(hexA, hexB) {
  try {
    const bufA = Buffer.from(String(hexA || ""), "hex");
    const bufB = Buffer.from(String(hexB || ""), "hex");
    if (bufA.length === 0 || bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  } catch (_) {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  String(cookieHeader)
    .split(";")
    .forEach((pair) => {
      const idx = pair.indexOf("=");
      if (idx > 0) {
        const k = pair.slice(0, idx).trim();
        const v = pair.slice(idx + 1).trim();
        out[k] = decodeURIComponent(v);
      }
    });
  return out;
}

/* =========================================================
 * 1. EMAIL REGISTRATION WITH RESEND OTP (2-STEP)
 * ========================================================= */
async function requestRegisterOtp(req, res, next) {
  try {
    const pool = await ensurePool();
    const { name, email, password, role } = req.validated;

    const [existing] = await pool.query("SELECT id FROM users WHERE email = ? LIMIT 1", [email]);
    if (existing.length > 0) {
      return res.status(409).json({
        error: "Alamat email ini sudah terdaftar.",
        fields: {
          email: "Email sudah digunakan. Silakan masuk atau gunakan email lain."
        }
      });
    }

    const now = Date.now();
    const [pendingRows] = await pool.query(
      "SELECT last_sent_at FROM email_otps WHERE email = ? AND purpose = 'register' LIMIT 1",
      [email]
    );
    if (pendingRows.length > 0) {
      const elapsed = now - Number(pendingRows[0].last_sent_at || 0);
      if (elapsed < OTP_RESEND_COOLDOWN_MS) {
        const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          error: `Tunggu ${waitSec} detik sebelum meminta kode OTP baru.`,
          retryAfterSeconds: waitSec
        });
      }
    }

    const otpCode = generateSixDigitOtp();
    const otpHash = hashOtp(email, "register", otpCode);
    const passwordHash = await bcrypt.hash(password, 12);
    const payloadJson = JSON.stringify({ name, role, passwordHash });
    const expiresAt = now + OTP_TTL_MS;

    // Send email via Resend first so we only store pending OTP if email dispatch succeeds
    await kirimOTP(email, otpCode, { recipientName: name, purpose: "register" });

    await pool.query(
      `INSERT INTO email_otps (email, purpose, otp_hash, payload_json, attempts, expires_at, last_sent_at)
       VALUES (?, 'register', ?, ?, 0, ?, ?)
       ON DUPLICATE KEY UPDATE
         otp_hash = VALUES(otp_hash),
         payload_json = VALUES(payload_json),
         attempts = 0,
         expires_at = VALUES(expires_at),
         last_sent_at = VALUES(last_sent_at)`,
      [email, otpHash, payloadJson, expiresAt, now]
    );

    return res.json({
      message: `Kode verifikasi OTP 6 digit telah dikirim ke ${email}.`,
      email,
      expiresInSeconds: 300,
      cooldownSeconds: 45
    });
  } catch (err) {
    return next(err);
  }
}

async function resendRegisterOtp(req, res, next) {
  try {
    const pool = await ensurePool();
    const { email } = req.validated;

    const [rows] = await pool.query(
      "SELECT payload_json, last_sent_at FROM email_otps WHERE email = ? AND purpose = 'register' LIMIT 1",
      [email]
    );
    if (!rows.length || !rows[0].payload_json) {
      return res.status(404).json({
        error: "Data pendaftaran tidak ditemukan. Silakan isi formulir pendaftaran kembali."
      });
    }

    const now = Date.now();
    const elapsed = now - Number(rows[0].last_sent_at || 0);
    if (elapsed < OTP_RESEND_COOLDOWN_MS) {
      const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsed) / 1000);
      return res.status(429).json({
        error: `Tunggu ${waitSec} detik sebelum mengirim ulang OTP.`,
        retryAfterSeconds: waitSec
      });
    }

    let parsed = {};
    try {
      parsed = JSON.parse(rows[0].payload_json);
    } catch (_) {}

    const otpCode = generateSixDigitOtp();
    const otpHash = hashOtp(email, "register", otpCode);
    const expiresAt = now + OTP_TTL_MS;

    await kirimOTP(email, otpCode, { recipientName: parsed.name, purpose: "register" });

    await pool.query(
      "UPDATE email_otps SET otp_hash = ?, attempts = 0, expires_at = ?, last_sent_at = ? WHERE email = ? AND purpose = 'register'",
      [otpHash, expiresAt, now, email]
    );

    return res.json({
      message: `Kode OTP baru telah dikirim ulang ke ${email}.`,
      expiresInSeconds: 300,
      cooldownSeconds: 45
    });
  } catch (err) {
    return next(err);
  }
}

async function verifyRegisterOtp(req, res, next) {
  try {
    const pool = await ensurePool();
    const { email, otp } = req.validated;

    const [rows] = await pool.query(
      "SELECT id, otp_hash, payload_json, attempts, expires_at FROM email_otps WHERE email = ? AND purpose = 'register' LIMIT 1",
      [email]
    );

    if (!rows.length) {
      return res.status(400).json({
        error: "Sesi verifikasi OTP tidak ditemukan. Silakan kirim ulang OTP.",
        fields: { otp: "Kode OTP tidak ditemukan atau sudah digunakan." }
      });
    }

    const record = rows[0];
    if (Date.now() > Number(record.expires_at)) {
      await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);
      return res.status(400).json({
        error: "Kode OTP sudah kedaluwarsa (lebih dari 5 menit). Silakan kirim ulang kode baru.",
        fields: { otp: "Kode OTP kedaluwarsa (berlaku 5 menit)." }
      });
    }

    if (Number(record.attempts) >= MAX_OTP_ATTEMPTS) {
      await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);
      return res.status(429).json({
        error: "Terlalu banyak percobaan OTP yang salah. Silakan minta kode baru.",
        fields: { otp: "Batas percobaan habis. Klik Kirim Ulang OTP." }
      });
    }

    const expectedHash = hashOtp(email, "register", otp);
    if (!safeTimingEqualHex(expectedHash, record.otp_hash)) {
      const nextAttempts = Number(record.attempts) + 1;
      await pool.query("UPDATE email_otps SET attempts = ? WHERE id = ?", [nextAttempts, record.id]);
      const remaining = Math.max(0, MAX_OTP_ATTEMPTS - nextAttempts);
      return res.status(400).json({
        error: "Kode verifikasi OTP tidak sesuai.",
        fields: {
          otp: remaining > 0 ? `Kode OTP salah (${remaining} percobaan tersisa).` : "Kode OTP salah. Silakan kirim ulang OTP."
        }
      });
    }

    let payload;
    try {
      payload = JSON.parse(record.payload_json || "{}");
    } catch (_) {
      payload = {};
    }

    if (!payload.name || !payload.passwordHash) {
      await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);
      return res.status(400).json({
        error: "Data pendaftaran tidak lengkap. Silakan ulangi pendaftaran."
      });
    }

    const [existing] = await pool.query("SELECT id FROM users WHERE email = ? LIMIT 1", [email]);
    if (existing.length > 0) {
      await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);
      return res.status(409).json({
        error: "Email ini sudah terdaftar. Silakan masuk.",
        fields: { email: "Email sudah terdaftar." }
      });
    }

    const shortName = payload.name.split(/\s+/)[0] || payload.name;
    const [insertRes] = await pool.query(
      `INSERT INTO users (name, short_name, email, password_hash, auth_provider, email_verified, role, wallets_connected, monthly_income_target)
       VALUES (?, ?, ?, ?, 'local', 1, ?, 0, 0)`,
      [payload.name, shortName, email, payload.passwordHash, payload.role || "Personal"]
    );

    await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);

    const userId = Number(insertRes.insertId);
    const state = await fetchUserFullState(pool, userId);
    const token = signToken(userId, email);

    return res.status(201).json({
      message: "Email terverifikasi! Akun DuitKu berhasil dibuat.",
      token,
      state
    });
  } catch (err) {
    return next(err);
  }
}

/* =========================================================
 * 2. FORGOT PASSWORD WITH RESEND OTP
 * ========================================================= */
async function requestForgotPasswordOtp(req, res, next) {
  try {
    const pool = await ensurePool();
    const { email } = req.validated;

    const [userRows] = await pool.query("SELECT id, name FROM users WHERE email = ? LIMIT 1", [email]);
    // Return generic success if email does not exist to prevent account enumeration
    if (!userRows.length) {
      return res.json({
        message: "Jika email terdaftar, kode OTP pemulihan kata sandi telah dikirimkan.",
        expiresInSeconds: 300
      });
    }

    const now = Date.now();
    const [pending] = await pool.query(
      "SELECT last_sent_at FROM email_otps WHERE email = ? AND purpose = 'reset_password' LIMIT 1",
      [email]
    );
    if (pending.length > 0) {
      const elapsed = now - Number(pending[0].last_sent_at || 0);
      if (elapsed < OTP_RESEND_COOLDOWN_MS) {
        const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          error: `Tunggu ${waitSec} detik sebelum meminta kode OTP baru.`
        });
      }
    }

    const otpCode = generateSixDigitOtp();
    const otpHash = hashOtp(email, "reset_password", otpCode);
    const expiresAt = now + OTP_TTL_MS;

    await kirimOTP(email, otpCode, {
      recipientName: userRows[0].name,
      purpose: "reset_password"
    });

    await pool.query(
      `INSERT INTO email_otps (email, purpose, otp_hash, payload_json, attempts, expires_at, last_sent_at)
       VALUES (?, 'reset_password', ?, NULL, 0, ?, ?)
       ON DUPLICATE KEY UPDATE
         otp_hash = VALUES(otp_hash),
         attempts = 0,
         expires_at = VALUES(expires_at),
         last_sent_at = VALUES(last_sent_at)`,
      [email, otpHash, expiresAt, now]
    );

    return res.json({
      message: "Kode OTP atur ulang kata sandi telah dikirim ke email kamu.",
      expiresInSeconds: 300
    });
  } catch (err) {
    return next(err);
  }
}

async function confirmForgotPasswordOtp(req, res, next) {
  try {
    const pool = await ensurePool();
    const { email, otp, newPassword } = req.validated;

    const [rows] = await pool.query(
      "SELECT id, otp_hash, attempts, expires_at FROM email_otps WHERE email = ? AND purpose = 'reset_password' LIMIT 1",
      [email]
    );
    if (!rows.length) {
      return res.status(400).json({
        error: "Kode OTP tidak valid atau sudah kedaluwarsa.",
        fields: { otp: "Kode OTP tidak ditemukan." }
      });
    }

    const record = rows[0];
    if (Date.now() > Number(record.expires_at) || Number(record.attempts) >= MAX_OTP_ATTEMPTS) {
      await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);
      return res.status(400).json({
        error: "Kode OTP kedaluwarsa atau batas percobaan habis. Minta kode baru.",
        fields: { otp: "Kode OTP sudah tidak berlaku." }
      });
    }

    const expectedHash = hashOtp(email, "reset_password", otp);
    if (!safeTimingEqualHex(expectedHash, record.otp_hash)) {
      await pool.query("UPDATE email_otps SET attempts = attempts + 1 WHERE id = ?", [record.id]);
      return res.status(400).json({
        error: "Kode OTP tidak sesuai.",
        fields: { otp: "Kode OTP salah." }
      });
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE users SET password_hash = ? WHERE email = ?", [newHash, email]);
    await pool.query("DELETE FROM email_otps WHERE id = ?", [record.id]);

    return res.json({
      message: "Kata sandi berhasil diatur ulang! Silakan masuk dengan kata sandi baru."
    });
  } catch (err) {
    return next(err);
  }
}

/* =========================================================
 * 3. STANDARD EMAIL + PASSWORD LOGIN
 * ========================================================= */
async function login(req, res, next) {
  try {
    const pool = await ensurePool();
    const { email, password } = req.validated;

    const [rows] = await pool.query(
      "SELECT id, email, password_hash, auth_provider FROM users WHERE email = ? LIMIT 1",
      [email]
    );
    if (!rows.length) {
      return res.status(401).json({
        error: "Email atau kata sandi salah.",
        fields: {
          password: "Email atau kata sandi tidak sesuai."
        }
      });
    }

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      const hint =
        user.auth_provider === "google"
          ? "Akun ini terdaftar menggunakan Google. Silakan klik tombol Lanjutkan dengan Google."
          : "Email atau kata sandi tidak sesuai.";
      return res.status(401).json({
        error: hint,
        fields: { password: hint }
      });
    }

    const state = await fetchUserFullState(pool, user.id);
    const token = signToken(user.id, user.email);

    return res.json({
      message: "Berhasil masuk!",
      token,
      state
    });
  } catch (err) {
    return next(err);
  }
}

/* =========================================================
 * 4. GOOGLE OAUTH 2.0 (SPLIT-SUBDOMAIN SAFE + CSRF STATE)
 * ========================================================= */
function resolveSafeFrontendReturnUrl(rawReturnTo) {
  const { frontendUrl, allowedOrigins } = getEnvConfig();
  const fallback = `${frontendUrl}/login.html`;
  if (!rawReturnTo) return fallback;
  try {
    const parsed = new URL(String(rawReturnTo));
    const origin = parsed.origin.replace(/\/$/, "");
    if (allowedOrigins.includes(origin) && (parsed.pathname === "/login.html" || parsed.pathname === "/login")) {
      return `${origin}${parsed.pathname}`;
    }
  } catch (_) {}
  return fallback;
}

function startGoogleOAuth(req, res) {
  const { googleClientId, googleClientSecret, googleCallbackUrl } = getEnvConfig();
  const returnUrl = resolveSafeFrontendReturnUrl(req.query.return_to);

  if (!googleClientId || !googleClientSecret) {
    const msg = encodeURIComponent(
      "GOOGLE_CLIENT_ID dan GOOGLE_CLIENT_SECRET belum diisi di file .env."
    );
    return res.redirect(`${returnUrl}#oauth_error=${msg}`);
  }

  const state = crypto.randomBytes(24).toString("hex");
  res.setHeader("Set-Cookie", [
    `duitku_oauth_state=${state}; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=600`,
    `duitku_oauth_return=${encodeURIComponent(returnUrl)}; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=600`
  ]);

  const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  authUrl.searchParams.set("client_id", googleClientId);
  authUrl.searchParams.set("redirect_uri", googleCallbackUrl);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("scope", "openid email profile");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("prompt", "select_account");

  return res.redirect(authUrl.toString());
}

async function handleGoogleOAuthCallback(req, res) {
  const cookies = parseCookies(req.headers.cookie);
  const returnUrl = resolveSafeFrontendReturnUrl(cookies.duitku_oauth_return);

  // Always clear one-time OAuth cookies
  res.setHeader("Set-Cookie", [
    "duitku_oauth_state=; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=0",
    "duitku_oauth_return=; Path=/api/auth/google; HttpOnly; SameSite=Lax; Max-Age=0"
  ]);

  if (req.query.error) {
    const msg = encodeURIComponent("Autentikasi Google dibatalkan.");
    return res.redirect(`${returnUrl}#oauth_error=${msg}`);
  }

  const code = String(req.query.code || "").trim();
  const stateParam = String(req.query.state || "").trim();
  const stateCookie = String(cookies.duitku_oauth_state || "").trim();

  if (!code || !stateParam || !stateCookie || !safeTimingEqualHex(stateParam, stateCookie)) {
    const msg = encodeURIComponent("Sesi keamanan OAuth tidak valid atau kedaluwarsa. Silakan coba lagi.");
    return res.redirect(`${returnUrl}#oauth_error=${msg}`);
  }

  const { googleClientId, googleClientSecret, googleCallbackUrl } = getEnvConfig();
  if (!googleClientId || !googleClientSecret) {
    const msg = encodeURIComponent("Konfigurasi Google OAuth belum lengkap di file .env.");
    return res.redirect(`${returnUrl}#oauth_error=${msg}`);
  }

  try {
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: googleClientId,
        client_secret: googleClientSecret,
        redirect_uri: googleCallbackUrl,
        grant_type: "authorization_code"
      }).toString()
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      throw new Error("Gagal menukarkan kode otorisasi Google.");
    }

    const profileRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const profile = await profileRes.json();

    if (!profileRes.ok || !profile.sub || !profile.email || !profile.email_verified) {
      throw new Error("Email akun Google belum terverifikasi.");
    }

    const email = String(profile.email).trim().toLowerCase();
    const googleId = String(profile.sub).trim();
    const displayName = String(profile.name || profile.given_name || email.split("@")[0]).trim().slice(0, 120);
    const shortName = displayName.split(/\s+/)[0] || displayName;

    const pool = await ensurePool();
    const [existingRows] = await pool.query(
      "SELECT id, auth_provider FROM users WHERE google_id = ? OR email = ? LIMIT 1",
      [googleId, email]
    );

    let userId;
    let isNewGoogleUser = false;

    if (existingRows.length > 0) {
      userId = Number(existingRows[0].id);
      const nextProvider = existingRows[0].auth_provider === "local" ? "both" : existingRows[0].auth_provider || "google";
      await pool.query(
        "UPDATE users SET google_id = ?, auth_provider = ?, email_verified = 1 WHERE id = ?",
        [googleId, nextProvider, userId]
      );
    } else {
      isNewGoogleUser = true;
      const randomPlaceholderSecret = crypto.randomBytes(32).toString("hex");
      const passwordHash = await bcrypt.hash(randomPlaceholderSecret, 12);

      const [insertRes] = await pool.query(
        `INSERT INTO users (name, short_name, email, password_hash, google_id, auth_provider, email_verified, role, wallets_connected, monthly_income_target)
         VALUES (?, ?, ?, ?, ?, 'google', 1, 'Personal', 0, 0)`,
        [displayName, shortName, email, passwordHash, googleId]
      );
      userId = Number(insertRes.insertId);
    }

    const token = signToken(userId, email);
    const hashParams = new URLSearchParams({
      oauth_token: token,
      ...(isNewGoogleUser ? { setup_username: "1" } : {})
    });

    return res.redirect(`${returnUrl}#${hashParams.toString()}`);
  } catch (err) {
    console.error("[Google OAuth Error]:", err.message);
    const msg = encodeURIComponent(err.message || "Gagal masuk dengan akun Google.");
    return res.redirect(`${returnUrl}#oauth_error=${msg}`);
  }
}

async function me(req, res, next) {
  try {
    const pool = await ensurePool();
    const state = await fetchUserFullState(pool, req.user.userId);
    if (!state) {
      return res.status(401).json({ error: "Akun tidak ditemukan." });
    }
    return res.json({ user: state.user });
  } catch (err) {
    return next(err);
  }
}

async function getPublicAuthConfig(_req, res) {
  const { googleClientId, supportEmail } = getEnvConfig();
  return res.json({
    googleEnabled: Boolean(googleClientId),
    supportEmail
  });
}

module.exports = {
  requestRegisterOtp,
  resendRegisterOtp,
  verifyRegisterOtp,
  requestForgotPasswordOtp,
  confirmForgotPasswordOtp,
  login,
  startGoogleOAuth,
  handleGoogleOAuthCallback,
  me,
  getPublicAuthConfig
};
