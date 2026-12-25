#!/usr/bin/env python3
"""Print random Ed25519 cases signed by Python's cryptography package:
each valid signature is followed by the same one with a single bit flipped."""
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

for i in range(200):
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    msg = os.urandom(i % 97)
    sig = sk.sign(msg)
    broken = bytearray(sig)
    r = os.urandom(2)
    broken[r[0] % 64] ^= 1 << (r[1] % 8)
    for s, want in ((sig, 1), (bytes(broken), 0)):
        print(pk.hex(), msg.hex() or "-", s.hex(), want)
