"""demo.py: command line tour of AES and 3AES.

    python3 demo.py                 run the guided tour
    python3 demo.py trace           print every AES step for one block
    python3 demo.py encrypt "text"  3AES-CBC encrypt a message with random keys
"""

import os
import sys

from aes import encrypt_block, decrypt_block
from triple_aes import TripleAES, cbc_encrypt, cbc_decrypt

P = bytes.fromhex("00112233445566778899aabbccddeeff")
K1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
K2 = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
K3 = bytes.fromhex("202122232425262728292a2b2c2d2e2f")


def tour():
    print("1. Plain AES-128 (FIPS 197 Appendix C.1 vector)")
    c = encrypt_block(P, K1)
    print("   plaintext :", P.hex())
    print("   key       :", K1.hex())
    print("   ciphertext:", c.hex())
    print("   decrypted :", decrypt_block(c, K1).hex())
    print()

    print("2. 3AES with three independent keys: C = E_K3(D_K2(E_K1(P)))")
    trace = []
    t = TripleAES(K1, K2, K3)
    c3 = t.encrypt_block(P, trace)
    for name, value in trace:
        print("   %-11s %s" % (name, value.hex()))
    print("   decrypted  ", t.decrypt_block(c3).hex())
    print()

    print("3. Backward compatibility: with K1=K2=K3 the D cancels the first E")
    same = TripleAES(K1, K1, K1).encrypt_block(P)
    print("   3AES(K,K,K):", same.hex())
    print("   AES(K)     :", encrypt_block(P, K1).hex())
    print("   equal      :", same == encrypt_block(P, K1))
    print()

    print("4. A real message with CBC mode")
    msg = b"Triple AES: three times the work, almost no extra security."
    blob = cbc_encrypt(t, msg)
    print("   ciphertext:", blob.hex())
    print("   decrypted :", cbc_decrypt(t, blob).decode())


def trace_one():
    steps = []
    encrypt_block(P, K1, steps)
    for label, state in steps:
        print("%-24s %s" % (label, bytes(state).hex()))


def encrypt_text(text):
    keys = [os.urandom(16) for _ in range(3)]
    t = TripleAES(*keys)
    blob = cbc_encrypt(t, text.encode())
    for i, k in enumerate(keys, 1):
        print("K%d: %s" % (i, k.hex()))
    print("ciphertext (iv first):", blob.hex())
    print("round trip:", cbc_decrypt(t, blob).decode())


if __name__ == "__main__":
    if len(sys.argv) == 1:
        tour()
    elif sys.argv[1] == "trace":
        trace_one()
    elif sys.argv[1] == "encrypt" and len(sys.argv) > 2:
        encrypt_text(sys.argv[2])
    else:
        print(__doc__)
