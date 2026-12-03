const express = require("express");
const path = require("path");
const { getEnvConfig } = require("./config/env");
const {
  securityHeadersMiddleware,
  createCorsMiddleware
} = require("./middleware/security.middleware");
const {
  notFoundApiMiddleware,
  errorMiddleware
} = require("./middleware/error.middleware");
const apiRouter = require("./routes");

const app = express();
const WEB_DIR = path.join(__dirname, "../web");

app.disable("x-powered-by");
app.use(securityHeadersMiddleware);
app.use(createCorsMiddleware());
app.use(express.json({ limit: "150kb" }));

// Mount modular REST API (for api-duitku.mukutist.my.id)
app.use("/api", apiRouter);

// Optional static serving for local single-port convenience (set SERVE_WEB_STATIC=false on api-duitku.mukutist.my.id)
app.use((req, res, next) => {
  const { serveWebStatic } = getEnvConfig();
  if (!serveWebStatic) {
    if (req.path === "/") {
      return res.json({
        service: "DuitKu REST API",
        status: "online",
        docs: "/api/health"
      });
    }
    return res.status(404).json({ error: "Resource tidak ditemukan pada server API." });
  }
  return express.static(WEB_DIR, {
    extensions: ["html"],
    index: "index.html",
    dotfiles: "deny"
  })(req, res, next);
});

app.use(notFoundApiMiddleware);
app.use((_req, res) => {
  const { serveWebStatic } = getEnvConfig();
  if (!serveWebStatic) {
    return res.status(404).json({ error: "Endpoint tidak ditemukan." });
  }
  return res.status(404).sendFile(path.join(WEB_DIR, "login.html"));
});
app.use(errorMiddleware);

module.exports = app;
