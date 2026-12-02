"""mitm_demo.py: why people stack ciphers three times, not two.

We shrink the key space so the attack finishes in seconds. Real AES keys are
128+ bits, so only `bits` bits of each key vary here; the rest are zero.

Double AES, C = E_K2(E_K1(P)):
    Naive search: 2^(2*bits) tries.
    Meet in the middle: encrypt P under every K1, decrypt C under every K2,
    look for a matching middle value. Only about 2 * 2^bits work.
    So "double" gives you ONE extra bit of security, not doubling the bits.

Triple AES (EDE), C = E_K3(D_K2(E_K1(P))):
    Meet in the middle: build a table over every (K1, K2) pair, then try
    every K3. About 2^(2*bits) work, versus 2^(3*bits) naive.
    So three keys give 2 * keybits of security, not 3 * keybits.
    This is the same reason 3DES has 112 bits of security and not 168.

Usage:  python3 mitm_demo.py [double_bits] [triple_bits]
"""

import sys
import time

from aes import encrypt_block, decrypt_block
from triple_aes import TripleAES


def toy_key(n):
    """A 128-bit key where only the low 16 bits can be non-zero."""
    return n.to_bytes(2, "big") + bytes(14)


def attack_double(bits):
    space = 1 << bits
    k1, k2 = 0x2B % space, 0x71 % space  # secret keys we pretend not to know
    p = b"known plaintext!"
    c = encrypt_block(encrypt_block(p, toy_key(k1)), toy_key(k2))

    t0 = time.time()
    table = {}
    for a in range(space):                       # forward half
        table.setdefault(encrypt_block(p, toy_key(a)), []).append(a)
    found = []
    for b in range(space):                       # backward half
        mid = decrypt_block(c, toy_key(b))
        for a in table.get(mid, []):
            found.append((a, b))
    dt = time.time() - t0

    print("Double AES, %d-bit toy keys" % bits)
    print("  secret keys        : K1=%d K2=%d" % (k1, k2))
    print("  naive search       : %d tries" % (space * space))
    print("  meet in the middle : %d AES calls, %.2fs" % (2 * space, dt))
    print("  candidates found   : %s" % found)
    print()


def attack_triple(bits):
    space = 1 << bits
    k1, k2, k3 = 0x15 % space, 0x2A % space, 0x3F % space
    p = b"known plaintext!"
    c = TripleAES(toy_key(k1), toy_key(k2), toy_key(k3)).encrypt_block(p)

    t0 = time.time()
    table = {}
    for a in range(space):                       # every (K1, K2) pair
        e = encrypt_block(p, toy_key(a))
        for b in range(space):
            table.setdefault(decrypt_block(e, toy_key(b)), []).append((a, b))
    found = []
    for z in range(space):                       # every K3
        mid = decrypt_block(c, toy_key(z))
        for a, b in table.get(mid, []):
            found.append((a, b, z))
    dt = time.time() - t0

    print("Triple AES (EDE), %d-bit toy keys" % bits)
    print("  secret keys        : K1=%d K2=%d K3=%d" % (k1, k2, k3))
    print("  naive search       : %d tries" % (space ** 3))
    print("  meet in the middle : about %d AES calls, %.2fs" % (space * space + space + space, dt))
    print("  candidates found   : %s" % found)
    print()


if __name__ == "__main__":
    double_bits = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    triple_bits = int(sys.argv[2]) if len(sys.argv) > 2 else 6
    attack_double(double_bits)
    attack_triple(triple_bits)
    print("Scale this up: with real 128-bit keys the double attack costs about")
    print("2^129 and the triple attack about 2^256, both far beyond reach. But")
    print("AES-128 alone already costs 2^128, which is already out of reach, so")
    print("the extra bits buy nothing practical for three times the work. The")
    print("3DES trick existed because DES keys (56 bits) were too short.")
    print("AES keys are not.")
