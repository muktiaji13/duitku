function notFoundApiMiddleware(req, res, next) {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({
      error: `Endpoint API ${req.method} ${req.originalUrl} tidak ditemukan.`
    });
  }
  return next();
}

function errorMiddleware(err, _req, res, _next) {
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({
      error: "Format JSON yang dikirim tidak valid."
    });
  }

  if (err && err.code === "PLACEHOLDER_PASSWORD") {
    return res.status(503).json({
      error: err.message,
      code: "PLACEHOLDER_PASSWORD"
    });
  }

  if (err && err.status && err.status >= 400 && err.status < 500) {
    return res.status(err.status).json({
      error: err.message || "Permintaan ditolak."
    });
  }

  console.error("[DuitKu Internal Error]:", err?.message || err);
  return res.status(500).json({
    error: "Terjadi kendala pada layanan server. Silakan coba sesaat lagi."
  });
}

module.exports = {
  notFoundApiMiddleware,
  errorMiddleware
};
