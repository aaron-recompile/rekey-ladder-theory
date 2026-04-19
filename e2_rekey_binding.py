"""
E2 - Rekey binding restoration (model-level).

Learning goal:
- Show how a per-state rekey can bind (update, settlement) into one state package.
- Show why rekey reuse across states reintroduces recombination risk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Dict, Any

import secp256k1


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _key_from_seed(seed: bytes) -> secp256k1.PrivateKey:
    sk = sha256(seed)
    return secp256k1.PrivateKey(sk, raw=True)


def _sign(sk: secp256k1.PrivateKey, msg32: bytes) -> bytes:
    return sk.schnorr_sign(msg32, None, raw=True)


def _verify(pub33: bytes, msg32: bytes, sig64: bytes) -> bool:
    pub = secp256k1.PublicKey(pub33, raw=True)
    return pub.schnorr_verify(msg32, sig64, None, raw=True)


def _rekey_check(
    rekey_pub: bytes,
    settlement_msg: bytes,
    settlement_sig: bytes,
    update_msg: bytes,
    update_sig: bytes,
    *,
    enforce_inequality: bool = True,
) -> Dict[str, bool]:
    settlement_ok = _verify(rekey_pub, settlement_msg, settlement_sig)
    update_ok = _verify(rekey_pub, update_msg, update_sig)
    inequality_ok = settlement_msg != update_msg if enforce_inequality else True
    script_ok = settlement_ok and update_ok and inequality_ok
    return {
        "settlement_ok": settlement_ok,
        "update_ok": update_ok,
        "inequality_ok": inequality_ok,
        "script_ok": script_ok,
    }


def build_e2_cases() -> Dict[str, Any]:
    # Per-state rekeys (good design)
    rekey1_sk = _key_from_seed(b"E2:rekey1")
    rekey2_sk = _key_from_seed(b"E2:rekey2")
    rekey1_pub = rekey1_sk.pubkey.serialize(compressed=True)
    rekey2_pub = rekey2_sk.pubkey.serialize(compressed=True)

    # State messages
    settlement_s1 = sha256(b"E2:state1:settlement_hash")
    update_s1 = sha256(b"E2:state1:update_hash")
    settlement_s2 = sha256(b"E2:state2:settlement_hash")
    update_s2 = sha256(b"E2:state2:update_hash")

    # Correct per-state signatures
    s_settle_sig_s1 = _sign(rekey1_sk, settlement_s1)
    s_update_sig_s1 = _sign(rekey1_sk, update_s1)
    s_settle_sig_s2 = _sign(rekey2_sk, settlement_s2)
    s_update_sig_s2 = _sign(rekey2_sk, update_s2)

    # Case A: coherent state1 with rekey1 (expected pass)
    case_a = _rekey_check(
        rekey1_pub, settlement_s1, s_settle_sig_s1, update_s1, s_update_sig_s1
    )

    # Case B: tamper settlement message while keeping state1 signatures (expected fail)
    case_b_tamper = _rekey_check(
        rekey1_pub, settlement_s2, s_settle_sig_s1, update_s1, s_update_sig_s1
    )

    # Case C: cross-state mix with strict single-rekey requirement (expected fail)
    # C1 use rekey1 for both checks, but update pair comes from state2/rekey2
    case_c1_mixed = _rekey_check(
        rekey1_pub, settlement_s1, s_settle_sig_s1, update_s2, s_update_sig_s2
    )
    # C2 use rekey2 for both checks, but settlement pair comes from state1/rekey1
    case_c2_mixed = _rekey_check(
        rekey2_pub, settlement_s1, s_settle_sig_s1, update_s2, s_update_sig_s2
    )

    # Case D: bad design simulation - reuse same rekey across states
    # Re-sign state2 messages with rekey1 (forbidden in secure design, intentional here)
    reused_settle_sig_s2 = _sign(rekey1_sk, settlement_s2)
    reused_update_sig_s2 = _sign(rekey1_sk, update_s2)
    case_d_reuse_risk = _rekey_check(
        rekey1_pub, settlement_s1, s_settle_sig_s1, update_s2, reused_update_sig_s2
    )

    # Case E: inequality gate demonstration (if messages equal)
    eq_msg = sha256(b"E2:equal_message_test")
    eq_sig = _sign(rekey1_sk, eq_msg)
    case_e_without_ineq = _rekey_check(
        rekey1_pub, eq_msg, eq_sig, eq_msg, eq_sig, enforce_inequality=False
    )
    case_e_with_ineq = _rekey_check(
        rekey1_pub, eq_msg, eq_sig, eq_msg, eq_sig, enforce_inequality=True
    )

    return {
        "rekeys": {
            "rekey1_pub_hex": rekey1_pub.hex(),
            "rekey2_pub_hex": rekey2_pub.hex(),
        },
        "cases": {
            "A_state1_coherent": case_a,
            "B_tampered_settlement_hash": case_b_tamper,
            "C1_mixed_with_rekey1": case_c1_mixed,
            "C2_mixed_with_rekey2": case_c2_mixed,
            "D_rekey_reuse_risk": case_d_reuse_risk,
            "E_equal_message_without_ineq": case_e_without_ineq,
            "E_equal_message_with_ineq": case_e_with_ineq,
        },
        "checks": {
            "E2_A_passes": case_a["script_ok"],
            "E2_B_tamper_fails": not case_b_tamper["script_ok"],
            "E2_C_mixed_fails_under_unique_rekey": (not case_c1_mixed["script_ok"]) and (not case_c2_mixed["script_ok"]),
            "E2_D_reuse_reintroduces_risk": case_d_reuse_risk["script_ok"],
            "E2_E_inequality_gate_blocks_equal_message": (case_e_without_ineq["script_ok"] and not case_e_with_ineq["script_ok"]),
        },
        "takeaway": (
            "Per-state unique rekey restores package binding. "
            "Rekey reuse across states can re-open recombination risk."
        ),
        "limits": [
            "Model-level harness, not full script interpreter execution.",
            "Demonstrates structure-level behavior, not full channel protocol safety.",
        ],
    }


def print_debug(report: Dict[str, Any]) -> None:
    print("[E2-0] Rekey binding model")
    print("[E2-1] A_state1_coherent ->", report["cases"]["A_state1_coherent"])
    print("[E2-2] B_tampered_settlement_hash ->", report["cases"]["B_tampered_settlement_hash"])
    print("[E2-3] C1_mixed_with_rekey1 ->", report["cases"]["C1_mixed_with_rekey1"])
    print("[E2-4] C2_mixed_with_rekey2 ->", report["cases"]["C2_mixed_with_rekey2"])
    print("[E2-5] D_rekey_reuse_risk ->", report["cases"]["D_rekey_reuse_risk"])
    print("[E2-6] E_equal_message_without_ineq ->", report["cases"]["E_equal_message_without_ineq"])
    print("[E2-7] E_equal_message_with_ineq ->", report["cases"]["E_equal_message_with_ineq"])

    print("[E2-8] PASS summary")
    for k, v in report["checks"].items():
        print(f"        {k} = {v}")

    print("[E2-9] Interpretation")
    print("        ", report["takeaway"])

    print("[E2-10] Limits")
    for item in report["limits"]:
        print("        -", item)


def write_outputs(report: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "e2_trace.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "e2_notes.txt").write_text(
        "E2 rekey binding model.\n"
        "Interpret terminal output first; use this artifact as secondary evidence.\n",
        encoding="utf-8",
    )
    print("[E2-11] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="E2 rekey binding model")
    parser.add_argument("--write-outputs", action="store_true", help="Write JSON/TXT outputs")
    args = parser.parse_args()

    report = build_e2_cases()
    print_debug(report)
    if args.write_outputs:
        write_outputs(report)


if __name__ == "__main__":
    main()
