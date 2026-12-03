const express = require("express");
const {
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
} = require("../controllers/auth.controller");
const {
  validateRegister,
  validateOtpVerify,
  validateEmailOnly,
  validateResetPassword,
  validateLogin
} = require("../middleware/validate.middleware");
const { requireAuth } = require("../middleware/auth.middleware");
const { authRateLimiter } = require("../middleware/rateLimit.middleware");

const router = express.Router();

// Public auth config (support email & Google button status)
router.get("/config", getPublicAuthConfig);

// Email + Resend OTP 2-step Registration
router.post("/register/request-otp", authRateLimiter, validateRegister, requestRegisterOtp);
router.post("/register/resend-otp", authRateLimiter, validateEmailOnly, resendRegisterOtp);
router.post("/register/verify-otp", authRateLimiter, validateOtpVerify, verifyRegisterOtp);

// Forgot Password via Resend OTP
router.post("/forgot-password/request-otp", authRateLimiter, validateEmailOnly, requestForgotPasswordOtp);
router.post("/forgot-password/reset", authRateLimiter, validateResetPassword, confirmForgotPasswordOtp);

// Email + Password Login
router.post("/login", authRateLimiter, validateLogin, login);

// Google OAuth 2.0 Flow
router.get("/google", startGoogleOAuth);
router.get("/google/callback", handleGoogleOAuthCallback);

// Current Session User
router.get("/me", requireAuth, me);

module.exports = router;
