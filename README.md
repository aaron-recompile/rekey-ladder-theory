# Rekey-Ladder Theory

Model-level adversarial tests for CSFS-based rekey/ladder constructions.
Four progressive experiments isolate **the structural conditions under which
joint state binding holds** — and show concretely where it breaks.

The constructions analyzed here originate from [Jeremy Rubin & Rearden's
December 2024 blog post](https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/)
on CSFS re-keying and laddering for Lightning Symmetry. This repository
focuses on **structural analysis** — when binding holds vs breaks under
adversarial input — using a Python harness that mirrors CSFS verification
without simulating Bitcoin Script execution.

For an on-chain implementation of the ladder + CTV construction, see
[`btcaaron/examples/eltoo`](https://github.com/aaron-recompile/btcaaron/tree/main/examples/eltoo).

## Why this matters

CSFS (`OP_CHECKSIGFROMSTACK`, BIP-348) is a verification primitive — given
`(sig, msg, pubkey)`, it returns a boolean. It does **not** automatically
imply state binding when used in multi-check constructions: pairwise validity
is not joint validity. Whether a construction binds an entire state package
(update + settlement, or a ladder of delegations) depends on the surrounding
discipline:

- per-state key uniqueness,
- explicit message-source typing,
- role gating across hops,
- state-indexed key derivation.

The four experiments below isolate one of these conditions per stage.

## The four stages

| Stage | Construction | Main observation | Boundary exposed |
|------|--------------|------------------|------------------|
| **E1** | Naive two independent CSFS checks | Cross-state mixed packages can still pass. | Pairwise validity does not imply joint state binding. |
| **E2** | Per-state unique rekey + structural checks | Mixed-state recombination fails when rekey is unique. | If rekey is reused, risk returns. |
| **E3** | Minimal key laddering (delegation chain) | Authorization can be enforced hop-by-hop. | Role confusion risk appears if the role gate is removed. |
| **E4** | Deterministic state-indexed key derivation | `key_n` verifies only matching `state_n` under good derivation. | If derivation omits the state index, a reused key authorizes multiple states. |

See [CONCLUSIONS.md](CONCLUSIONS.md) for the consolidated takeaway.

## How the harness works

Each experiment is a self-contained Python script that:

1. Constructs a small set of states (each with its own keys, rekey, settlement hash).
2. Generates Schnorr signatures over the appropriate messages using `secp256k1`.
3. Defines an "execution model" that mirrors what a Bitcoin Script of the
   relevant shape would check.
4. Runs each adversarial scenario through the model and records pass/fail.

The harness does **not** simulate Bitcoin Script bytecode — it models the
verification predicate. This is sufficient for analyzing whether a given
attack succeeds against a given binding discipline.

## Run

Requires Python 3.10+ and the `secp256k1` package:

```bash
pip install secp256k1
```

Each script is independent and prints scenario-by-scenario results:

```bash
python3 e1_naive_non_binding.py
python3 e2_rekey_binding.py
python3 e3_minimal_key_laddering.py
python3 e4_deterministic_derived_key_binding.py
```

Pass `--write-artifact <path>` to dump full per-scenario JSON output (E4 has
a reference dump in `outputs/`).

## Files

| Path | Role |
|------|------|
| `e1_naive_non_binding.py` | E1 stage: naive 2-CSFS, exhibits non-binding |
| `e2_rekey_binding.py` | E2 stage: per-state rekey restores binding (and how it can break again) |
| `e3_minimal_key_laddering.py` | E3 stage: minimal delegation chain, role-confusion analysis |
| `e4_deterministic_derived_key_binding.py` | E4 stage: state-indexed key derivation |
| `CONCLUSIONS.md` | One-page consolidated takeaway across E1-E4 |
| `notes/e1_scenarios.md` | E1 scenario table (3 cases) |
| `notes/e2_scenarios.md` | E2 scenario table (5 cases) |
| `notes/e3_hop_table.md` | E3 per-hop message-source typing table |
| `notes/e4_scenarios.md` | E4 scenario table (6 cases) |
| `outputs/e4_deterministic_derived_key_binding.json` | Reference output of E4 |

## What this is not

- **Not** a full Bitcoin Script interpreter or consensus-level proof.
- **Not** an adaptor-signature equivalence proof.
- **Not** a complete economic or security quantification for production LN deployments.

## License

[CC-BY-4.0](LICENSE) — share, adapt, with attribution.

## Related work

- [Rubin & Rearden, *CSFS Re-Keying and Laddering, Deterministic Update Rekeying, & Applications to LN-Symmetry*](https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/) (Dec 2024) — original construction sketches.
- [`btcaaron/examples/eltoo`](https://github.com/aaron-recompile/btcaaron/tree/main/examples/eltoo) — Inquisition signet on-chain implementation of the ladder + CTV variant.
- [`btcaaron/examples/braidpool`](https://github.com/aaron-recompile/btcaaron/tree/main/examples/braidpool) — APO + CTV variant of the same eltoo scenario.
