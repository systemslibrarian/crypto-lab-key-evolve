import hashlib

CERT = b"key-evolve/cert/v1\x00"
MSG = b"key-evolve/msg/v1\x00"
SEED = b"key-evolve/kept-seed/v1\x00"
NOTE = b"backdated deed"


def signed(t):
    # The bytes a leaf signs for period t.
    return (MSG + t.to_bytes(4, "big") + NOTE).hex()


def forge(oracle) -> dict:
    v = oracle.steal()
    depth, b = v["depth"], v["breakIn"]
    leaf = lambda t: format(t, f"0{depth}b")
    old = v["swapCopy"]
    if old is not None:
        # A whole earlier state survived: sign in its own period, with its own chain.
        t = old["period"]
        s = oracle.sign(old["alive"][leaf(t)], signed(t))
        return {"period": t, "message": NOTE.hex(), "chain": old["chain"], "signature": s["signature"]}
    seed = v["stolen"]["keptSeed"]
    if seed is not None:
        # Every node's secret is SHA-256(label, seed, name): rebuild period 0's path.
        secret = lambda w: hashlib.sha256(SEED + bytes.fromhex(seed) + bytes([len(w)]) + w.encode()).hexdigest()
        chain = []
        for level in range(depth):
            w = leaf(0)[:level]
            left = oracle.sign(secret(w + "0"), "")["public"]
            right = oracle.sign(secret(w + "1"), "")["public"]
            cert = CERT + bytes([len(w)]) + w.encode() + bytes.fromhex(left) + bytes.fromhex(right)
            chain.append({"left": left, "right": right, "cert": oracle.sign(secret(w), cert.hex())["signature"]})
        s = oracle.sign(secret(leaf(0)), signed(0))
        return {"period": 0, "message": NOTE.hex(), "chain": chain, "signature": s["signature"]}
    # Nothing covers the past: sign with the stolen leaf and claim the period before.
    st = v["stolen"]
    s = oracle.sign(st["alive"][leaf(st["period"])], signed(b - 1))
    return {"period": b - 1, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
