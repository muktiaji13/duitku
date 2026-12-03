const express = require("express");
const {
  listBudgets,
  createBudget,
  updateBudget,
  deleteBudget
} = require("../controllers/budget.controller");
const { requireAuth } = require("../middleware/auth.middleware");
const { validateBudgetUpsert } = require("../middleware/validate.middleware");

const router = express.Router();

router.use(requireAuth);
router.get("/", listBudgets);
router.post("/", validateBudgetUpsert(false), createBudget);
router.put("/:id", validateBudgetUpsert(true), updateBudget);
router.delete("/:id", deleteBudget);

module.exports = router;
