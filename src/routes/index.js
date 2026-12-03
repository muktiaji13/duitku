const express = require("express");
const { ensurePool } = require("../config/database");
const { apiRateLimiter } = require("../middleware/rateLimit.middleware");

const authRoutes = require("./auth.routes");
const adminRoutes = require("./admin.routes");
const stateRoutes = require("./state.routes");
const syncRoutes = require("./sync.routes");
const transactionRoutes = require("./transaction.routes");
const budgetRoutes = require("./budget.routes");
const profileRoutes = require("./profile.routes");

const router = express.Router();

router.use(apiRateLimiter);

router.get("/health", async (_req, res, next) => {
  try {
    const pool = await ensurePool();
    await pool.query("SELECT 1");
    return res.json({ ok: true, database: "TiDB Cloud Connected" });
  } catch (err) {
    return next(err);
  }
});

router.use("/auth", authRoutes);
router.use("/admin", adminRoutes);
router.use("/state", stateRoutes);
router.use("/sync", syncRoutes);
router.use("/transactions", transactionRoutes);
router.use("/budgets", budgetRoutes);
router.use("/profile", profileRoutes);

module.exports = router;
