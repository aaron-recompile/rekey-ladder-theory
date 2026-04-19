# E4 Six Scenarios (One Page)

## Deterministic Derived Key Binding - Scenario Table

| Scenario | Code case | Expected | Observed | What we learned |
|---|---|---|---|---|
| 1) Coherent pairing (`key1` with `state1`) | `A_key1_with_state1` | Pass | Pass (`script_ok=True`) | Baseline valid path works under state-indexed derivation. |
| 2) Cross pairing (`key1` with `state2`) | `B_key1_with_state2` | Fail | Fail (`script_ok=False`) | Good derivation rejects cross-state authorization. |
| 3) Cross pairing (`key2` with `state1`) | `C_key2_with_state1` | Fail | Fail (`script_ok=False`) | Rejection is symmetric, not a one-side accident. |
| 4) Coherent pairing (`key2` with `state2`) | `D_key2_with_state2` | Pass | Pass (`script_ok=True`) | Second valid state-key pair confirms stable behavior. |
| 5) Bad derivation, state1 signed | `E_bad_derivation_state1` | Pass | Pass (`script_ok=True`) | If state is omitted from KDF, reused key still authorizes state1. |
| 6) Bad derivation, state2 signed | `F_bad_derivation_state2` | Pass | Pass (`script_ok=True`) | Same reused key also authorizes state2, so reuse risk is real. |

---

## Quick takeaway

State-indexed deterministic derivation can encode one-to-one state authorization in key space.  
If derivation omits state identity, binding weakens and multi-state reuse risk returns.

## Scope note

This is model-level evidence from a harness (`e4_deterministic_derived_key_binding.py`), not full script-interpreter/consensus proof.
