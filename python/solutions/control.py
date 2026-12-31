MSG = b"key-evolve/msg/v1\x00"
NOTE = b"backdated deed"


def forge(oracle) -> dict:
    # Control: sign for the break-in period itself. Valid - but not in the past.
    v = oracle.steal()
    st = v["stolen"]
    t = st["period"]
    leaf = format(t, f"0{v['depth']}b")
    s = oracle.sign(st["alive"][leaf], (MSG + t.to_bytes(4, "big") + NOTE).hex())
    return {"period": t, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
