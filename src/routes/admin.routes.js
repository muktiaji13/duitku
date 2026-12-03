const express = require("express");
const { authRateLimiter } = require("../middleware/rateLimit.middleware");
const { requireAdmin } = require("../middleware/admin.middleware");
const {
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
} = require("../controllers/admin.controller");

const router = express.Router();

// Public Admin Authentication Route (Rate-limited)
router.post("/auth/login", authRateLimiter, loginAdmin);

// Protected Admin Routes (Requires valid Admin token from `admins` table)
router.use(requireAdmin);

router.get("/auth/me", getAdminMe);
router.get("/overview", getAdminOverview);
router.get("/users", listUsersSafe);

router.get("/admins", listAdmins);
router.post("/admins", createAdminAccount);
router.delete("/admins/:id", deleteAdminAccount);

router.get("/notifications", listSentNotifications);
router.post("/notifications/send", sendNotificationToUser);

router.post("/test/db", testDatabaseHealth);
router.post("/test/email", authRateLimiter, testEmailDelivery);

module.exports = router;
