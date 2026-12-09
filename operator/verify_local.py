"""Independent verification of the fixed AUTHSHIFT local-v1 transcript."""
import base64
import hashlib
import json
import struct
import sys
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

def check(ok):
    if not ok:
        raise ValueError("Invalid transcript")

def verify(r):
    check(set(r) == set("schema network session application legacy destination initialCounter oldApproval destinationApproval legacyAttempt pqOperation".split()))
    check(r["schema"] == "authshift/local-v1" and r["network"] == "local")
    def dec(k):
        value = base64.b64decode(r[k], validate=True)
        check(base64.b64encode(value).decode() == r[k])
        return value
    def digest(k): return hashlib.sha256(dec(k)).digest()
    ids = [bytes.fromhex(r[k]) for k in ("session", "application")]
    check(all(len(v) == 32 for v in ids) and type(r["initialCounter"]) is int and 0 <= r["initialCounter"] < 2**53-1)
    base = b"AUTHSHIFT/local-rehearsal/v1\0" + b"".join(ids) + digest("legacy") + digest("destination") + struct.pack("<Q",r["initialCounter"])
    legacy, pq = [load_der_public_key(dec(k)) for k in ("legacy", "destination")]
    check(isinstance(legacy, ed25519.Ed25519PublicKey) and isinstance(pq, mldsa.MLDSA44PublicKey))
    for key, role, seq, field in [(legacy,1,0,"oldApproval"),(pq,2,0,"destinationApproval"),(legacy,3,1,"legacyAttempt"),(pq,3,1,"pqOperation")]:
        key.verify(dec(field),base+struct.pack("<BQ",role,seq))
    return {"network":"local","signatures_verified":4,"application":r["application"],"counter_after_authorized_operation":r["initialCounter"]+1}

if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        print(json.dumps(verify(json.load(f)),indent=2))
