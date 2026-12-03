const express = require("express");
const {
  listTransactions,
  createTransaction,
  updateTransaction,
  deleteTransaction
} = require("../controllers/transaction.controller");
const { requireAuth } = require("../middleware/auth.middleware");
const {
  validateTransactionCreate,
  validateTransactionUpdate
} = require("../middleware/validate.middleware");

const router = express.Router();

router.use(requireAuth);
router.get("/", listTransactions);
router.post("/", validateTransactionCreate, createTransaction);
router.put("/:id", validateTransactionUpdate, updateTransaction);
router.delete("/:id", deleteTransaction);

module.exports = router;
