const express = require("express");
const {
  getState,
  clearUserData,
  markNotificationsRead,
  pollUnreadNotifications,
  getVapidPublicKey,
  subscribeDevicePush,
  unsubscribeDevicePush
} = require("../controllers/state.controller");
const { requireAuth } = require("../middleware/auth.middleware");

const router = express.Router();

router.use(requireAuth);
router.get("/", getState);
router.post("/clear", clearUserData);
router.get("/notifications/poll", pollUnreadNotifications);
router.post("/notifications/read", markNotificationsRead);
router.get("/push/vapid-public-key", getVapidPublicKey);
router.post("/push/subscribe", subscribeDevicePush);
router.post("/push/unsubscribe", unsubscribeDevicePush);

module.exports = router;
