"""aes.py: a small, readable AES implementation for learning.

Pure Python, standard library only. NOT constant time and NOT for real use.
Follows FIPS 197 (see README for references).

State layout: a flat list of 16 bytes in column-major order, exactly as the
standard describes. Byte i of the block sits at row (i % 4), column (i // 4).
"""


# ---------------------------------------------------------------------------
# Finite field arithmetic in GF(2^8), modulus x^8 + x^4 + x^3 + x + 1 (0x11B)
# ---------------------------------------------------------------------------

def gmul(a, b):
    """Multiply two bytes in GF(2^8)."""
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        high = a & 0x80
        a = (a << 1) & 0xFF
        if high:
            a ^= 0x1B  # reduce by the AES polynomial
        b >>= 1
    return product


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sboxes():
    """Build the S-box from its definition instead of pasting a table.

    S(x) = affine_transform( inverse_in_GF(2^8)(x) ), with inverse(0) = 0.
    """
    inverse = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if gmul(a, b) == 1:
                inverse[a] = b
                break
    sbox = []
    for x in range(256):
        b = inverse[x]
        s = b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63
        sbox.append(s)
    inv_sbox = [0] * 256
    for x, s in enumerate(sbox):
        inv_sbox[s] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sboxes()

MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]


# ---------------------------------------------------------------------------
# The four round transformations (and their inverses)
# ---------------------------------------------------------------------------

def sub_bytes(s):
    return [SBOX[b] for b in s]


def inv_sub_bytes(s):
    return [INV_SBOX[b] for b in s]


def shift_rows(s):
    """Row r rotates left by r positions."""
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
    return out


def inv_shift_rows(s):
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[r + 4 * ((c + r) % 4)] = s[r + 4 * c]
    return out


def _mix(s, matrix):
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for k in range(4):
                v ^= gmul(matrix[r][k], col[k])
            out[r + 4 * c] = v
    return out


def mix_columns(s):
    return _mix(s, MIX)


def inv_mix_columns(s):
    return _mix(s, INV_MIX)


def add_round_key(s, round_key):
    return [a ^ b for a, b in zip(s, round_key)]


# ---------------------------------------------------------------------------
# Key expansion
# ---------------------------------------------------------------------------

def expand_key(key):
    """Return a list of (Nr + 1) round keys, each a list of 16 bytes."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]                 # RotWord
            t = [SBOX[b] for b in t]          # SubWord
            t[0] ^= rcon
            rcon = gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]          # extra SubWord for AES-256
        words.append([a ^ b for a, b in zip(words[i - nk], t)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(nr + 1)]


# ---------------------------------------------------------------------------
# Block encryption and decryption
# ---------------------------------------------------------------------------

def _check_block(block):
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")


def encrypt_block(block, key, trace=None):
    """Encrypt one 16-byte block. If trace is a list, (label, state) pairs
    are appended after every step so you can watch the cipher work."""
    _check_block(block)
    rks = expand_key(key)
    nr = len(rks) - 1

    def note(label, state):
        if trace is not None:
            trace.append((label, list(state)))

    s = list(block)
    note("input", s)
    s = add_round_key(s, rks[0])
    note("round 0 AddRoundKey", s)
    for r in range(1, nr):
        s = sub_bytes(s)
        note("round %d SubBytes" % r, s)
        s = shift_rows(s)
        note("round %d ShiftRows" % r, s)
        s = mix_columns(s)
        note("round %d MixColumns" % r, s)
        s = add_round_key(s, rks[r])
        note("round %d AddRoundKey" % r, s)
    s = sub_bytes(s)
    note("round %d SubBytes" % nr, s)
    s = shift_rows(s)
    note("round %d ShiftRows" % nr, s)
    s = add_round_key(s, rks[nr])
    note("round %d AddRoundKey" % nr, s)
    return bytes(s)


def decrypt_block(block, key, trace=None):
    """Decrypt one 16-byte block (the straightforward inverse cipher)."""
    _check_block(block)
    rks = expand_key(key)
    nr = len(rks) - 1

    def note(label, state):
        if trace is not None:
            trace.append((label, list(state)))

    s = list(block)
    note("input", s)
    s = add_round_key(s, rks[nr])
    note("round %d AddRoundKey" % nr, s)
    for r in range(nr - 1, 0, -1):
        s = inv_shift_rows(s)
        note("round %d InvShiftRows" % (r + 1), s)
        s = inv_sub_bytes(s)
        note("round %d InvSubBytes" % (r + 1), s)
        s = add_round_key(s, rks[r])
        note("round %d AddRoundKey" % r, s)
        s = inv_mix_columns(s)
        note("round %d InvMixColumns" % r, s)
    s = inv_shift_rows(s)
    note("round 1 InvShiftRows", s)
    s = inv_sub_bytes(s)
    note("round 1 InvSubBytes", s)
    s = add_round_key(s, rks[0])
    note("round 0 AddRoundKey", s)
    return bytes(s)
