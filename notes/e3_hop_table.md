# E3 Hop Message Source Table

## Why this table

In E3, each CSFS check verifies `(sig, msg, pubkey)`.  
The main confusion is where `msg` comes from.  
In this model, `msg` is Python-constructed, typed by role.

---

## Hop-by-hop message source

| Hop | Verification relation | msg source type | msg construction in code | Meaning |
|---|---|---|---|---|
| hop1 | `IKEY -> k1` | KEY-msg | `_m_key(k1_pub) = sha256(b"KEY\|" + k1_pub)` | Root key authorizes first delegated key |
| hop2 | `k1 -> k2` | KEY-msg | `_m_key(k2_pub) = sha256(b"KEY\|" + k2_pub)` | Delegation continues to next key |
| hop3 | `k2 -> d2` | DATA-msg | `_m_data("d2") = sha256(b"DATA\|" + b"d2")` | Delegated key authorizes data item d2 |
| hop4 | `k1 -> d1` | DATA-msg | `_m_data("d1") = sha256(b"DATA\|" + b"d1")` | Upper delegated key authorizes data item d1 |

---

## KEY-msg vs DATA-msg (quick distinction)

- **KEY-msg**: message represents a key-role object (`next key in chain`).
- **DATA-msg**: message represents a data-role object (`business/state variable`).

This separation is what makes role confusion detectable in the model.

## Scope note

This is model-level message construction for structure validation.  
It is not yet chain-derived transaction sighash/message semantics.
