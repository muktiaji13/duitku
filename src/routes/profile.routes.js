const express = require("express");
const { updateProfile, changePassword } = require("../controllers/profile.controller");
const { requireAuth } = require("../middleware/auth.middleware");
const { validateProfileUpdate } = require("../middleware/validate.middleware");
const { authRateLimiter } = require("../middleware/rateLimit.middleware");

const router = express.Router();

router.use(requireAuth);
router.put("/", validateProfileUpdate, updateProfile);
router.put("/password", authRateLimiter, changePassword);

module.exports = router;
