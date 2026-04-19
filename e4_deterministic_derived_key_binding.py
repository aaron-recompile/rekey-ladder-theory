"""
E4 - Deterministic derived key binding (model-level).

Learning goal:
- Show that binding can be encoded in derived key space:
  key_n should authorize only state_n data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

import secp256k1


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sk_from_bytes(seed32: bytes) -> secp256k1.PrivateKey:
    return secp256k1.PrivateKey(seed32, raw=True)


def _sign(sk: secp256k1.PrivateKey, msg32: bytes) -> bytes:
    return sk.schnorr_sign(msg32, None, raw=True)


def _verify(pub33: bytes, msg32: bytes, sig64: bytes) -> bool:
    pub = secp256k1.PublicKey(pub33, raw=True)
    return pub.schnorr_verify(msg32, sig64, None, raw=True)


def derive_key_for_state(base_seed: bytes, locktime: int) -> secp256k1.PrivateKey:
    # Good derivation: includes state-disambiguating locktime/index.
    payload = b"DERIVE|BASE|" + base_seed + b"|LOCK|" + str(locktime).encode()
    return _sk_from_bytes(sha256(payload))


def derive_key_bad_no_state(base_seed: bytes) -> secp256k1.PrivateKey:
    # Bad derivation: ignores state index/locktime -> same key reused.
    payload = b"DERIVE|BASE|" + base_seed + b"|NO_STATE"
    return _sk_from_bytes(sha256(payload))


def state_message(locktime: int, label: str) -> bytes:
    payload = b"STATE|" + str(locktime).encode() + b"|" + label.encode()
    return sha256(payload)


def _single_check(pub33: bytes, msg32: bytes, sig64: bytes) -> Dict[str, bool]:
    ok = _verify(pub33, msg32, sig64)
    return {"verify_ok": ok, "script_ok": ok}


def build_e4_cases() -> Dict[str, Any]:
    base = sha256(b"E4:channel_base_key")
    lock1 = 500000123
    lock2 = 500000124

    key1_sk = derive_key_for_state(base, lock1)
    key2_sk = derive_key_for_state(base, lock2)
    key1_pub = key1_sk.pubkey.serialize(compressed=True)
    key2_pub = key2_sk.pubkey.serialize(compressed=True)

    msg1 = state_message(lock1, "update+settlement")
    msg2 = state_message(lock2, "update+settlement")

    sig1 = _sign(key1_sk, msg1)
    sig2 = _sign(key2_sk, msg2)

    # A: correct pairing (key1,msg1)
    case_a = _single_check(key1_pub, msg1, sig1)
    # B: cross pairing (key1,msg2,sig1) -> should fail
    case_b = _single_check(key1_pub, msg2, sig1)
    # C: cross pairing (key2,msg1,sig2) -> should fail
    case_c = _single_check(key2_pub, msg1, sig2)
    # D: correct pairing (key2,msg2)
    case_d = _single_check(key2_pub, msg2, sig2)

    # Boundary case: bad derivation ignoring state, same key reused.
    bad_sk = derive_key_bad_no_state(base)
    bad_pub = bad_sk.pubkey.serialize(compressed=True)
    bad_sig1 = _sign(bad_sk, msg1)
    bad_sig2 = _sign(bad_sk, msg2)
    case_e_bad_derivation_state1 = _single_check(bad_pub, msg1, bad_sig1)
    case_f_bad_derivation_state2 = _single_check(bad_pub, msg2, bad_sig2)

    # Pair matrix (good derivation): key_i with sig_j,msg_j
    matrix_rows: List[Dict[str, Any]] = []
    keys = [("key1", key1_pub), ("key2", key2_pub)]
    states = [("state1", msg1, sig1), ("state2", msg2, sig2)]
    for kname, kpub in keys:
        for sname, smsg, ssig in states:
            ok = _verify(kpub, smsg, ssig)
            matrix_rows.append({"key": kname, "state": sname, "verify_ok": ok})

    good_enforced = (
        case_a["script_ok"]
        and (not case_b["script_ok"])
        and (not case_c["script_ok"])
        and case_d["script_ok"]
    )

    bad_reuse_risk = (
        case_e_bad_derivation_state1["script_ok"]
        and case_f_bad_derivation_state2["script_ok"]
    )

    return {
        "params": {"lock1": lock1, "lock2": lock2},
        "derived_keys": {
            "key1_pub_hex": key1_pub.hex(),
            "key2_pub_hex": key2_pub.hex(),
            "bad_pub_hex": bad_pub.hex(),
        },
        "cases": {
            "A_key1_with_state1": case_a,
            "B_key1_with_state2": case_b,
            "C_key2_with_state1": case_c,
            "D_key2_with_state2": case_d,
            "E_bad_derivation_state1": case_e_bad_derivation_state1,
            "F_bad_derivation_state2": case_f_bad_derivation_state2,
        },
        "pair_matrix": matrix_rows,
        "checks": {
            "E4_A_passes": case_a["script_ok"],
            "E4_B_cross_fails": not case_b["script_ok"],
            "E4_C_cross_fails": not case_c["script_ok"],
            "E4_D_passes": case_d["script_ok"],
            "E4_good_derivation_enforces_state_binding": good_enforced,
            "E4_bad_derivation_reuse_risk_present": bad_reuse_risk,
        },
        "takeaway": (
            "State-indexed deterministic key derivation can encode binding in key space. "
            "If state is omitted from derivation, key reuse risk returns."
        ),
        "limits": [
            "Model-level harness, not full VM/interpreter proof.",
            "Uses simplified derivation function for controlled demonstration.",
        ],
    }


def print_debug(report: Dict[str, Any]) -> None:
    print("[E4-0] Deterministic derived key binding model")
    print("[E4-1] A_key1_with_state1 ->", report["cases"]["A_key1_with_state1"])
    print("[E4-2] B_key1_with_state2 ->", report["cases"]["B_key1_with_state2"])
    print("[E4-3] C_key2_with_state1 ->", report["cases"]["C_key2_with_state1"])
    print("[E4-4] D_key2_with_state2 ->", report["cases"]["D_key2_with_state2"])
    print("[E4-5] E_bad_derivation_state1 ->", report["cases"]["E_bad_derivation_state1"])
    print("[E4-6] F_bad_derivation_state2 ->", report["cases"]["F_bad_derivation_state2"])
    print("[E4-7] Pair matrix (good derivation)")
    for row in report["pair_matrix"]:
        print(
            f"        key={row['key']} state={row['state']} verify_ok={row['verify_ok']}"
        )
    print("[E4-8] checks ->", report["checks"])
    print("[E4-9] takeaway ->", report["takeaway"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--write-json",
        type=str,
        default="experiments/CSFS_Re-Keying_and_Laddering/outputs/e4_deterministic_derived_key_binding.json",
        help="Where to persist JSON report",
    )
    args = parser.parse_args()

    report = build_e4_cases()
    print_debug(report)

    out = Path(args.write_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[E4-10] wrote -> {out}")


if __name__ == "__main__":
    main()
