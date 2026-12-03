const cors = require("cors");
const { getEnvConfig } = require("../config/env");

function securityHeadersMiddleware(_req, res, next) {
  const { apiPublicUrl } = getEnvConfig();
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' https://cdn.tailwindcss.com https://cdn.jsdelivr.net",
      "worker-src 'self'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob: https://*.googleusercontent.com",
      `connect-src 'self' https://api-duitku.mukutist.my.id ${apiPublicUrl} https://*.vercel.app http://localhost:3000 http://127.0.0.1:3000`,
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ].join("; ")
  );
  next();
}

function createCorsMiddleware() {
  return cors({
    origin(origin, callback) {
      // Allow same-origin, server-to-server, and Cordova file:// (origin === 'null' only for Bearer token API)
      if (!origin || origin === "file://") return callback(null, true);
      const normalized = origin.replace(/\/$/, "");
      const { allowedOrigins } = getEnvConfig();
      if (
        allowedOrigins.includes(normalized) ||
        /^https:\/\/[a-z0-9-]+\.mukutist\.my\.id$/i.test(normalized)
      ) {
        return callback(null, true);
      }
      const err = new Error("Origin tidak diizinkan oleh kebijakan CORS.");
      err.status = 403;
      return callback(err);
    },
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
    maxAge: 600
  });
}

module.exports = {
  securityHeadersMiddleware,
  createCorsMiddleware
};
