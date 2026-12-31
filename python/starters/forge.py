MSG = b"key-evolve/msg/v1\x00"
NOTE = b"backdated deed"


def forge(oracle) -> dict:
    v = oracle.steal()
    # v["breakIn"]: the period you broke in (8 to 15); v["depth"]: 4 levels, 16 periods.
    # v["publicKey"]: the root's Ed25519 public key; v["verifier"]: "bound" or "unbound".
    # v["stolen"]: the signer's state at the break-in -
    #   "period", "alive" {node name: 32-byte secret, hex}, "chain" (the current
    #   leaf's certificate chain), "pending" (unbound only), "keptSeed" (or None).
    # v["swapCopy"]: an older state found in swap, or None.
    # oracle.sign(secret, message) returns {"public", "signature"} (Ed25519, hex).
    st = v["stolen"]
    t = st["period"]
    leaf = format(t, f"0{v['depth']}b")
    s = oracle.sign(st["alive"][leaf], (MSG + t.to_bytes(4, "big") + NOTE).hex())
    # TODO: this signs for the break-in period. You need a period below v["breakIn"].
    return {"period": t, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
