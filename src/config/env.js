const path = require("path");
const crypto = require("crypto");
const dotenv = require("dotenv");

const ENV_PATH = path.resolve(__dirname, "../../.env");
const EPHEMERAL_DEV_JWT_SECRET = crypto.randomBytes(32).toString("hex");
dotenv.config({ path: ENV_PATH, quiet: true });

function reloadEnv() {
  dotenv.config({ path: ENV_PATH, override: true, quiet: true });
}

function cleanEnvValue(val, fallback = "") {
  if (val === undefined || val === null) return fallback;
  return String(val).trim().replace(/^['"]|['"]$/g, "") || fallback;
}

function getEnvConfig() {
  reloadEnv();
  const port = parseInt(process.env.PORT || "3000", 10) || 3000;
  const jwtSecret = cleanEnvValue(process.env.JWT_SECRET, EPHEMERAL_DEV_JWT_SECRET);
  const databaseUrl = cleanEnvValue(process.env.DATABASE_URL, "");

  const vercelProdHost = cleanEnvValue(process.env.VERCEL_PROJECT_PRODUCTION_URL, "");
  const vercelPreviewHost = cleanEnvValue(process.env.VERCEL_URL, "");
  const defaultPublicBase = vercelProdHost
    ? `https://${vercelProdHost}`
    : vercelPreviewHost
    ? `https://${vercelPreviewHost}`
    : `http://localhost:${port}`;

  const frontendUrl = cleanEnvValue(process.env.FRONTEND_URL, defaultPublicBase).replace(/\/$/, "");
  const apiPublicUrl = cleanEnvValue(process.env.API_PUBLIC_URL, defaultPublicBase).replace(/\/$/, "");
  const serveWebStatic =
    cleanEnvValue(process.env.SERVE_WEB_STATIC, "true").toLowerCase() !== "false";

  const defaultOrigins = [
    "https://duitku.mukutist.my.id",
    "https://api-duitku.mukutist.my.id",
    frontendUrl,
    apiPublicUrl,
    vercelProdHost ? `https://${vercelProdHost}` : "",
    vercelPreviewHost ? `https://${vercelPreviewHost}` : "",
    `http://localhost:${port}`,
    `http://127.0.0.1:${port}`,
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://localhost",
    "http://localhost"
  ].filter(Boolean);
  const rawOrigins = cleanEnvValue(process.env.ALLOWED_ORIGINS, defaultOrigins.join(","));
  const allowedOrigins = Array.from(
    new Set(
      rawOrigins
        .split(",")
        .map((o) => o.trim().replace(/\/$/, ""))
        .filter(Boolean)
        .concat(defaultOrigins)
    )
  );

  const resendApiKey = cleanEnvValue(process.env.RESEND_API_KEY, "");
  const emailFrom = cleanEnvValue(process.env.EMAIL_FROM, "DuitKu <noreply@email.mukutist.my.id>");
  const supportEmail = cleanEnvValue(process.env.SUPPORT_EMAIL, "support_duitku@mukutist.my.id");

  const googleClientId = cleanEnvValue(process.env.GOOGLE_CLIENT_ID, "");
  const googleClientSecret = cleanEnvValue(process.env.GOOGLE_CLIENT_SECRET, "");
  const googleCallbackUrl = cleanEnvValue(
    process.env.GOOGLE_CALLBACK_URL,
    `${apiPublicUrl}/api/auth/google/callback`
  );

  const adminInitUsername = cleanEnvValue(process.env.ADMIN_INIT_USERNAME, "admin").toLowerCase();
  const adminInitName = cleanEnvValue(process.env.ADMIN_INIT_NAME, "Administrator DuitKu");
  const adminInitEmail = cleanEnvValue(process.env.ADMIN_INIT_EMAIL, "admin@mukutist.my.id").toLowerCase();
  const adminInitPassword = cleanEnvValue(process.env.ADMIN_INIT_PASSWORD, "");

  const vapidPublicKey = cleanEnvValue(process.env.VAPID_PUBLIC_KEY, "");
  const vapidPrivateKey = cleanEnvValue(process.env.VAPID_PRIVATE_KEY, "");
  const vapidSubject = cleanEnvValue(
    process.env.VAPID_SUBJECT,
    `mailto:${supportEmail || "support_duitku@mukutist.my.id"}`
  );

  return {
    port,
    jwtSecret,
    databaseUrl,
    frontendUrl,
    apiPublicUrl,
    serveWebStatic,
    allowedOrigins,
    resendApiKey,
    emailFrom,
    supportEmail,
    googleClientId,
    googleClientSecret,
    googleCallbackUrl,
    adminInitUsername,
    adminInitName,
    adminInitEmail,
    adminInitPassword,
    vapidPublicKey,
    vapidPrivateKey,
    vapidSubject,
    nodeEnv: process.env.NODE_ENV || "development"
  };
}

module.exports = {
  ENV_PATH,
  reloadEnv,
  getEnvConfig
};
