"""Local Falcon-512 signer for a disposable validator/Devnet fixture."""
import base64
import json
import os
import sys
from pqcrypto.sign import falcon_512

action, path = sys.argv[1:3]
if action == "create":
    public, secret = falcon_512.generate_keypair()
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        json.dump([base64.b64encode(k).decode() for k in (public, secret)], f)
else:
    with open(path) as f:
        public, secret = (base64.b64decode(k, validate=True) for k in json.load(f))
if action in ("create", "public"):
    result = public
elif action == "sign":
    message = bytes.fromhex(sys.argv[3])
    for _ in range(128):
        sig = falcon_512.sign(secret, message)
        if len(sig) <= 666 and sig[0] == 0x39 and falcon_512.verify(public, message, sig):
            result = sig.ljust(666, b"\0")
            break
    else:
        raise RuntimeError("No signature fit the program wire format")
else:
    raise ValueError("Unknown operation")
print(base64.b64encode(result).decode())
