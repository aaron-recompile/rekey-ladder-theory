"""
E1 - Naive two-CSFS non-binding (model-level).

Learning goal:
- Show why "two independent valid signatures" does NOT imply "joint state binding".

This script models a naive pattern:
  verify(settlement_sig, settlement_msg, settlement_pub) AND
  verify(update_sig, update_msg, update_pub)

If each check is independent, an attacker can mix values from different states
as long as each individual pair is valid.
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


def _naive_two_csfs_check(
    settlement_pub: bytes,
    settlement_msg: bytes,
    settlement_sig: bytes,
    update_pub: bytes,
    update_msg: bytes,
    update_sig: bytes,
) -> Dict[str, bool]:
    settlement_ok = _verify(settlement_pub, settlement_msg, settlement_sig)
    update_ok = _verify(update_pub, update_msg, update_sig)
    script_ok = settlement_ok and update_ok
    return {
        "settlement_ok": settlement_ok,
        "update_ok": update_ok,
        "script_ok": script_ok,
    }


def build_e1_cases() -> Dict[str, Any]:
    # Fixed deterministic keys for reproducibility
    settlement_sk = _key_from_seed(b"E1:settlement_sk")
    update_sk = _key_from_seed(b"E1:update_sk")
    settlement_pub = settlement_sk.pubkey.serialize(compressed=True)
    update_pub = update_sk.pubkey.serialize(compressed=True)

    # State 1 messages
    settlement_msg_s1 = sha256(b"state1:settlement_hash")
    update_msg_s1 = sha256(b"state1:update_hash")

    # State 2 messages
    settlement_msg_s2 = sha256(b"state2:settlement_hash")
    update_msg_s2 = sha256(b"state2:update_hash")

    # Sign each message with its respective key
    settlement_sig_s1 = _sign(settlement_sk, settlement_msg_s1)
    update_sig_s1 = _sign(update_sk, update_msg_s1)
    settlement_sig_s2 = _sign(settlement_sk, settlement_msg_s2)
    update_sig_s2 = _sign(update_sk, update_msg_s2)

    # Case A: coherent state1 pair
    case_a = _naive_two_csfs_check(
        settlement_pub, settlement_msg_s1, settlement_sig_s1,
        update_pub, update_msg_s1, update_sig_s1,
    )

    # Case B: coherent state2 pair
    case_b = _naive_two_csfs_check(
        settlement_pub, settlement_msg_s2, settlement_sig_s2,
        update_pub, update_msg_s2, update_sig_s2,
    )

    # Case C (attack style): cross-state mix
    # settlement from state1 + update from state2
    case_c_mixed = _naive_two_csfs_check(
        settlement_pub, settlement_msg_s1, settlement_sig_s1,
        update_pub, update_msg_s2, update_sig_s2,
    )

    # If mixed passes while state IDs differ, joint binding is absent.
    joint_binding_enforced = not case_c_mixed["script_ok"]

    return {
        "pubkeys": {
            "settlement_pub_hex": settlement_pub.hex(),
            "update_pub_hex": update_pub.hex(),
        },
        "state1": {
            "settlement_msg_hex": settlement_msg_s1.hex(),
            "update_msg_hex": update_msg_s1.hex(),
            "settlement_sig_hex": settlement_sig_s1.hex(),
            "update_sig_hex": update_sig_s1.hex(),
        },
        "state2": {
            "settlement_msg_hex": settlement_msg_s2.hex(),
            "update_msg_hex": update_msg_s2.hex(),
            "settlement_sig_hex": settlement_sig_s2.hex(),
            "update_sig_hex": update_sig_s2.hex(),
        },
        "cases": {
            "A_state1_coherent": case_a,
            "B_state2_coherent": case_b,
            "C_mixed_state1_settlement_plus_state2_update": case_c_mixed,
        },
        "checks": {
            "E1_A_passes": case_a["script_ok"],
            "E1_B_passes": case_b["script_ok"],
            "E1_C_mixed_also_passes": case_c_mixed["script_ok"],
            "E1_joint_binding_enforced": joint_binding_enforced,
        },
        "takeaway": (
            "If mixed case passes, independent CSFS checks verify pairwise validity but do not enforce joint state binding."
        ),
        "limits": [
            "This is a model-level harness, not full script interpreter execution.",
            "It demonstrates structural non-binding in naive independent checks.",
        ],
    }


def print_debug(report: Dict[str, Any]) -> None:
    print("[E1-0] Naive non-binding model")
    print("[E1-1] Case A (state1 coherent) ->", report["cases"]["A_state1_coherent"])
    print("[E1-2] Case B (state2 coherent) ->", report["cases"]["B_state2_coherent"])
    print("[E1-3] Case C (mixed state) ->", report["cases"]["C_mixed_state1_settlement_plus_state2_update"])

    print("[E1-4] PASS summary")
    print("        E1_A_passes =", report["checks"]["E1_A_passes"])
    print("        E1_B_passes =", report["checks"]["E1_B_passes"])
    print("        E1_C_mixed_also_passes =", report["checks"]["E1_C_mixed_also_passes"])
    print("        E1_joint_binding_enforced =", report["checks"]["E1_joint_binding_enforced"])

    print("[E1-5] Interpretation")
    print("        ", report["takeaway"])

    print("[E1-6] Limits")
    for item in report["limits"]:
        print("        -", item)


def write_outputs(report: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "e1_trace.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "e1_notes.txt").write_text(
        "E1 naive non-binding model.\n"
        "Interpret terminal output first; use this artifact as secondary evidence.\n",
        encoding="utf-8",
    )
    print("[E1-7] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="E1 naive non-binding model")
    parser.add_argument("--write-outputs", action="store_true", help="Write JSON/TXT outputs")
    args = parser.parse_args()

    report = build_e1_cases()
    print_debug(report)
    if args.write_outputs:
        write_outputs(report)


if __name__ == "__main__":
    main()
