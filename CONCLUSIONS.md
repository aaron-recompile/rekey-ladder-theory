# E1-E4 One-Page Conclusion

## Research question

Can CSFS-based constructions enforce "same-state package binding" for update and settlement paths, and under what structural conditions?

## Stage-by-stage observations

| Stage | Core construction | Main observation | Boundary exposed |
|---|---|---|---|
| E1 | Naive two independent CSFS checks | Cross-state mixed package can still pass. | Pairwise validity does not imply joint state binding. |
| E2 | Per-state unique rekey + structural checks | Mixed-state recombination fails when rekey is unique. | If rekey is reused, risk returns. |
| E3 | Minimal key laddering (delegation chain) | Authorization can be enforced hop-by-hop. | Role confusion risk appears if role gate is removed. |
| E4 | Deterministic state-indexed key derivation | `key_n` verifies only matching `state_n` under good derivation. | If derivation omits state index, reused key authorizes multiple states. |

---

## Consolidated takeaway

CSFS is a verification primitive, not automatic same-state binding.
Binding quality comes from execution structure design:
- explicit message-source discipline,
- per-state uniqueness (rekey or state-indexed derivation),
- role/layout constraints in multi-hop authorization.

When these constraints are present, recombination attacks are blocked in the harness.
When they are weakened (naive checks, reused rekey, missing role gate, no state in KDF), recombination or confusion risk reappears.

## What this does not claim

- Not full script-interpreter or consensus-level proof.
- Not full adaptor-signature equivalence proof.
- Not complete economic/security quantification for production LN deployments.

## Artifact map

- E1: `code/e1_naive_non_binding.py`, `memo/e1_three_scenarios_one_page.md`
- E2: `code/e2_rekey_binding.py`, `memo/e2_five_scenarios_one_page.md`
- E3: `code/e3_minimal_key_laddering.py`, `memo/e3_hop_message_source_table.md`
- E4: `code/e4_deterministic_derived_key_binding.py`, `memo/e4_six_scenarios_one_page.md`
