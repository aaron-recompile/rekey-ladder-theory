"""
E3 - Minimal Key Laddering (model-level).

Learning goal:
- Show how delegation chain structure can enforce binding without CAT concatenation.
- Compare valid chain vs broken chain vs role-confusion attempts.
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
    return secp256k1.PrivateKey(sha256(seed), raw=True)


def _sign(sk: secp256k1.PrivateKey, msg32: bytes) -> bytes:
    return sk.schnorr_sign(msg32, None, raw=True)


def _verify(pub33: bytes, msg32: bytes, sig64: bytes) -> bool:
    try:
        pub = secp256k1.PublicKey(pub33, raw=True)
        return pub.schnorr_verify(msg32, sig64, None, raw=True)
    except Exception:
        return False


def _m_key(pub33: bytes) -> bytes:
    return sha256(b"KEY|" + pub33)


def _m_data(label: bytes) -> bytes:
    return sha256(b"DATA|" + label)


def _check_2hop(
    ikey_pub: bytes,
    k1_pub: bytes,
    sig_ikey_to_k1: bytes,
    sig_k1_to_d1: bytes,
    d1_msg: bytes,
) -> Dict[str, bool]:
    hop1 = _verify(ikey_pub, _m_key(k1_pub), sig_ikey_to_k1)
    hop2 = _verify(k1_pub, d1_msg, sig_k1_to_d1)
    return {"hop1_ikey_to_k1_ok": hop1, "hop2_k1_to_d1_ok": hop2, "script_ok": hop1 and hop2}


def _check_3hop(
    ikey_pub: bytes,
    k1_pub: bytes,
    k2_pub: bytes,
    sig_ikey_to_k1: bytes,
    sig_k1_to_k2: bytes,
    sig_k2_to_d2: bytes,
    sig_k1_to_d1: bytes,
    d1_msg: bytes,
    d2_msg: bytes,
    *,
    enforce_role_chain: bool = True,
) -> Dict[str, bool]:
    hop1 = _verify(ikey_pub, _m_key(k1_pub), sig_ikey_to_k1)
    hop2 = _verify(k1_pub, _m_key(k2_pub), sig_k1_to_k2)
    hop3 = _verify(k2_pub, d2_msg, sig_k2_to_d2)
    hop4 = _verify(k1_pub, d1_msg, sig_k1_to_d1)

    # Modeled role-chain gate: if disabled, we skip delegation hop2 requirement.
    chain_gate_ok = hop2 if enforce_role_chain else True
    script_ok = hop1 and chain_gate_ok and hop3 and hop4
    return {
        "hop1_ikey_to_k1_ok": hop1,
        "hop2_k1_to_k2_ok": hop2,
        "hop3_k2_to_d2_ok": hop3,
        "hop4_k1_to_d1_ok": hop4,
        "role_chain_gate_ok": chain_gate_ok,
        "script_ok": script_ok,
    }


def build_e3_cases() -> Dict[str, Any]:
    # Deterministic keys
    ikey_sk = _key_from_seed(b"E3:ikey")
    k1_sk = _key_from_seed(b"E3:k1")
    k2_sk = _key_from_seed(b"E3:k2")
    kx_sk = _key_from_seed(b"E3:kx_fake")

    ikey_pub = ikey_sk.pubkey.serialize(compressed=True)
    k1_pub = k1_sk.pubkey.serialize(compressed=True)
    k2_pub = k2_sk.pubkey.serialize(compressed=True)
    kx_pub = kx_sk.pubkey.serialize(compressed=True)

    d1_msg = _m_data(b"d1")
    d2_msg = _m_data(b"d2")

    # Delegation signatures
    sig_ikey_to_k1 = _sign(ikey_sk, _m_key(k1_pub))
    sig_k1_to_k2 = _sign(k1_sk, _m_key(k2_pub))

    # Data signatures
    sig_k1_to_d1 = _sign(k1_sk, d1_msg)
    sig_k2_to_d2 = _sign(k2_sk, d2_msg)

    # 2-hop valid
    case_a_2hop_valid = _check_2hop(
        ikey_pub, k1_pub, sig_ikey_to_k1, sig_k1_to_d1, d1_msg
    )

    # 2-hop tamper: replace k1 pub with fake key
    case_b_2hop_k1_replaced = _check_2hop(
        ikey_pub, kx_pub, sig_ikey_to_k1, sig_k1_to_d1, d1_msg
    )

    # 3-hop valid
    case_c_3hop_valid = _check_3hop(
        ikey_pub, k1_pub, k2_pub,
        sig_ikey_to_k1, sig_k1_to_k2,
        sig_k2_to_d2, sig_k1_to_d1,
        d1_msg, d2_msg,
        enforce_role_chain=True,
    )

    # 3-hop tamper: replace k2 with fake key
    case_d_3hop_k2_replaced = _check_3hop(
        ikey_pub, k1_pub, kx_pub,
        sig_ikey_to_k1, sig_k1_to_k2,
        sig_k2_to_d2, sig_k1_to_d1,
        d1_msg, d2_msg,
        enforce_role_chain=True,
    )

    # Role confusion attempt: use a data signature where delegation signature is expected
    case_e_role_confusion = _check_3hop(
        ikey_pub, k1_pub, k2_pub,
        sig_ikey_to_k1, sig_k1_to_d1,  # wrong: should be sig_k1_to_k2
        sig_k2_to_d2, sig_k1_to_d1,
        d1_msg, d2_msg,
        enforce_role_chain=True,
    )

    # Modeled caution case: disable role-chain gate
    case_f_no_role_chain_gate = _check_3hop(
        ikey_pub, k1_pub, k2_pub,
        sig_ikey_to_k1, sig_k1_to_d1,  # wrong delegation sig reused
        sig_k2_to_d2, sig_k1_to_d1,
        d1_msg, d2_msg,
        enforce_role_chain=False,
    )

    return {
        "pubkeys": {
            "ikey_pub_hex": ikey_pub.hex(),
            "k1_pub_hex": k1_pub.hex(),
            "k2_pub_hex": k2_pub.hex(),
            "kx_fake_pub_hex": kx_pub.hex(),
        },
        "cases": {
            "A_2hop_valid": case_a_2hop_valid,
            "B_2hop_k1_replaced": case_b_2hop_k1_replaced,
            "C_3hop_valid": case_c_3hop_valid,
            "D_3hop_k2_replaced": case_d_3hop_k2_replaced,
            "E_role_confusion_attempt": case_e_role_confusion,
            "F_modeled_no_role_chain_gate": case_f_no_role_chain_gate,
        },
        "checks": {
            "E3_A_2hop_passes": case_a_2hop_valid["script_ok"],
            "E3_B_2hop_k1_replace_fails": not case_b_2hop_k1_replaced["script_ok"],
            "E3_C_3hop_passes": case_c_3hop_valid["script_ok"],
            "E3_D_3hop_k2_replace_fails": not case_d_3hop_k2_replaced["script_ok"],
            "E3_E_role_confusion_fails": not case_e_role_confusion["script_ok"],
            "E3_F_no_role_gate_can_be_risky": case_f_no_role_chain_gate["script_ok"],
        },
        "takeaway": (
            "Delegation chain structure can enforce role-specific binding. "
            "If role-chain constraints are removed, risk can reappear."
        ),
        "limits": [
            "Model-level harness, not full VM/interpreter proof.",
            "Role-chain gate in Case F is an explicit modeled switch for boundary demonstration.",
        ],
    }


def print_debug(report: Dict[str, Any]) -> None:
    print("[E3-0] Minimal key laddering model")
    print("[E3-1] A_2hop_valid ->", report["cases"]["A_2hop_valid"])
    print("[E3-2] B_2hop_k1_replaced ->", report["cases"]["B_2hop_k1_replaced"])
    print("[E3-3] C_3hop_valid ->", report["cases"]["C_3hop_valid"])
    print("[E3-4] D_3hop_k2_replaced ->", report["cases"]["D_3hop_k2_replaced"])
    print("[E3-5] E_role_confusion_attempt ->", report["cases"]["E_role_confusion_attempt"])
    print("[E3-6] F_modeled_no_role_chain_gate ->", report["cases"]["F_modeled_no_role_chain_gate"])

    print("[E3-7] PASS summary")
    for k, v in report["checks"].items():
        print(f"        {k} = {v}")

    print("[E3-8] Interpretation")
    print("        ", report["takeaway"])

    print("[E3-9] Limits")
    for item in report["limits"]:
        print("        -", item)


def write_outputs(report: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "e3_trace.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "e3_notes.txt").write_text(
        "E3 minimal key laddering model.\n"
        "Interpret terminal output first; use this artifact as secondary evidence.\n",
        encoding="utf-8",
    )
    print("[E3-10] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="E3 minimal key laddering model")
    parser.add_argument("--write-outputs", action="store_true", help="Write JSON/TXT outputs")
    args = parser.parse_args()

    report = build_e3_cases()
    print_debug(report)
    if args.write_outputs:
        write_outputs(report)


if __name__ == "__main__":
    main()
