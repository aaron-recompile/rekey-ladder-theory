# E1 Three Scenarios (One Page)

## Naive Two-CSFS Non-Binding - Scenario Table

| Scenario | Code case | Expected | Observed | What we learned |
|---|---|---|---|---|
| 1) Coherent state1 package | `A_state1_coherent` | Pass | Pass (`script_ok=True`) | Baseline pairwise checks work in normal path. |
| 2) Coherent state2 package | `B_state2_coherent` | Pass | Pass (`script_ok=True`) | Behavior is consistent across another valid state. |
| 3) Cross-state mixed package (`state1 settlement + state2 update`) | `C_mixed_state1_settlement_plus_state2_update` | Should reveal non-binding if naive | Pass (`script_ok=True`) | Independent CSFS checks can both pass while joint state binding is absent. |

---

## Quick takeaway

In the naive two-check design, pairwise validity does not enforce same-state package validity.  
This is execution-level evidence for recombination risk.

## Scope note

This is model-level evidence from a harness (`e1_naive_non_binding.py`), not full script-interpreter/consensus proof.
