"""triple_aes.py: 3AES, the 3DES (TDEA) construction applied to AES.

3DES computes   C = E_K3( D_K2( E_K1(P) ) )     (Encrypt-Decrypt-Encrypt, "EDE")
3AES does the same thing, with AES as the block cipher E.

Keying options, named after NIST SP 800-67 (the 3DES standard):
    1 : K1, K2, K3 all independent   (three-key)
    2 : K3 = K1                      (two-key)
    3 : K1 = K2 = K3                 (collapses to plain AES, which is why EDE
                                      uses a Decrypt in the middle: backward
                                      compatibility with single encryption)

Educational only. 3AES is not standardized and nobody should deploy it.
"""

import os

from aes import encrypt_block, decrypt_block

BLOCK = 16


class TripleAES:
    def __init__(self, k1, k2=None, k3=None):
        """TripleAES(k1, k2, k3) three-key, TripleAES(k1, k2) two-key,
        TripleAES(k1) single key (equivalent to AES)."""
        if k2 is None:
            k2 = k1
        if k3 is None:
            k3 = k1
        for k in (k1, k2, k3):
            if len(k) not in (16, 24, 32):
                raise ValueError("each key must be 16, 24 or 32 bytes")
        self.k1, self.k2, self.k3 = bytes(k1), bytes(k2), bytes(k3)

    def encrypt_block(self, block, trace=None):
        """C = E_K3( D_K2( E_K1(P) ) ). If trace is a list, the intermediate
        values are appended as ("name", bytes) pairs."""
        a = encrypt_block(block, self.k1)
        b = decrypt_block(a, self.k2)
        c = encrypt_block(b, self.k3)
        if trace is not None:
            trace.extend([("after E_K1", a), ("after D_K2", b), ("after E_K3", c)])
        return c

    def decrypt_block(self, block):
        """P = D_K1( E_K2( D_K3(C) ) ), the stages undone in reverse order."""
        a = decrypt_block(block, self.k3)
        b = encrypt_block(a, self.k2)
        return decrypt_block(b, self.k1)


# ---------------------------------------------------------------------------
# A tiny CBC mode so you can encrypt more than one block
# ---------------------------------------------------------------------------

def pad(data):
    """PKCS#7 padding."""
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    n = data[-1]
    if n < 1 or n > BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return data[:-n]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(cipher, plaintext, iv=None):
    """Returns iv + ciphertext. A fresh random IV is used unless one is given."""
    iv = os.urandom(BLOCK) if iv is None else iv
    data = pad(plaintext)
    out, prev = [iv], iv
    for i in range(0, len(data), BLOCK):
        prev = cipher.encrypt_block(_xor(data[i:i + BLOCK], prev))
        out.append(prev)
    return b"".join(out)


def cbc_decrypt(cipher, blob):
    iv, data = blob[:BLOCK], blob[BLOCK:]
    out, prev = [], iv
    for i in range(0, len(data), BLOCK):
        block = data[i:i + BLOCK]
        out.append(_xor(cipher.decrypt_block(block), prev))
        prev = block
    return unpad(b"".join(out))
