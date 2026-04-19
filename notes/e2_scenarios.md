# E2 Five Scenarios (One Page)

## Rekey Binding - Scenario Table

| Scenario | Code case | Expected | Observed | What we learned |
|---|---|---|---|---|
| 1) Coherent state package (`state1 + rekey1`) | `A_state1_coherent` | Pass | Pass (`script_ok=True`) | Baseline path is valid. |
| 2) Tampered settlement hash | `B_tampered_settlement_hash` | Fail | Fail (`script_ok=False`) | Message tampering is blocked by signature binding. |
| 3) Cross-state mix under unique per-state rekey | `C1_mixed_with_rekey1`, `C2_mixed_with_rekey2` | Fail | Fail (`script_ok=False`) | Unique per-state rekey blocks recombination. |
| 4) Rekey reused across states (bad design) | `D_rekey_reuse_risk` | Risk reappears | Pass (`script_ok=True`) | Rekey existence is not enough; rekey uniqueness is required. |
| 5) Equal-message edge case (`settlement == update`) | `E_equal_message_without_ineq`, `E_equal_message_with_ineq` | Without inequality: risky pass; with inequality: fail | Matches expectation | Inequality gate is a real protection, not decorative logic. |

---

## Quick takeaway

Rekey can act like a "same-state package lock" only when it is unique per state and paired with structural guards (like inequality checks).  
If rekey is reused, cross-state recombination risk comes back.

## Scope note

This is model-level evidence from a harness (`e2_rekey_binding.py`), not full script-interpreter/consensus proof.
