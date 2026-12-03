const express = require("express");
const { syncOfflineQueue } = require("../controllers/sync.controller");
const { requireAuth } = require("../middleware/auth.middleware");

const router = express.Router();

router.use(requireAuth);
router.post("/", syncOfflineQueue);

module.exports = router;
