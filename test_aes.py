"""Run with:  python3 -m unittest -v test_aes"""

import unittest

import aes
from aes import encrypt_block, decrypt_block, expand_key
from triple_aes import TripleAES, cbc_encrypt, cbc_decrypt, pad, unpad

H = bytes.fromhex


class FipsVectors(unittest.TestCase):
    """Known answers from FIPS 197 (Appendix B and C)."""

    PT = H("00112233445566778899aabbccddeeff")

    def check(self, key_hex, ct_hex):
        key = H(key_hex)
        ct = encrypt_block(self.PT, key)
        self.assertEqual(ct, H(ct_hex))
        self.assertEqual(decrypt_block(ct, key), self.PT)

    def test_aes128(self):
        self.check("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_aes192(self):
        self.check("000102030405060708090a0b0c0d0e0f1011121314151617",
                   "dda97ca4864cdfe06eaf70a0ec0d7191")

    def test_aes256(self):
        self.check("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                   "8ea2b7ca516745bfeafc49904b496089")

    def test_appendix_b(self):
        key = H("2b7e151628aed2a6abf7158809cf4f3c")
        pt = H("3243f6a8885a308d313198a2e0370734")
        self.assertEqual(encrypt_block(pt, key), H("3925841d02dc09fbdc118597196a0b32"))

    def test_key_expansion_last_round_key(self):
        # FIPS 197 Appendix A.1: final round key of the Appendix B key.
        rks = expand_key(H("2b7e151628aed2a6abf7158809cf4f3c"))
        self.assertEqual(bytes(rks[10]), H("d014f9a8c9ee2589e13f0cc8b6630ca6"))


class Pieces(unittest.TestCase):
    def test_sbox_spot_checks(self):
        self.assertEqual(aes.SBOX[0x00], 0x63)
        self.assertEqual(aes.SBOX[0x53], 0xED)  # worked example in FIPS 197
        self.assertEqual(aes.INV_SBOX[0x63], 0x00)

    def test_gmul_example(self):
        self.assertEqual(aes.gmul(0x57, 0x83), 0xC1)  # FIPS 197 section 4.2

    def test_inverse_steps(self):
        s = list(range(16))
        self.assertEqual(aes.inv_shift_rows(aes.shift_rows(s)), s)
        self.assertEqual(aes.inv_sub_bytes(aes.sub_bytes(s)), s)
        self.assertEqual(aes.inv_mix_columns(aes.mix_columns(s)), s)


class Triple(unittest.TestCase):
    PT = H("00112233445566778899aabbccddeeff")
    K1 = H("000102030405060708090a0b0c0d0e0f")
    K2 = H("101112131415161718191a1b1c1d1e1f")
    K3 = H("202122232425262728292a2b2c2d2e2f")

    def test_is_ede(self):
        expected = encrypt_block(decrypt_block(encrypt_block(self.PT, self.K1), self.K2), self.K3)
        self.assertEqual(TripleAES(self.K1, self.K2, self.K3).encrypt_block(self.PT), expected)

    def test_roundtrip(self):
        t = TripleAES(self.K1, self.K2, self.K3)
        self.assertEqual(t.decrypt_block(t.encrypt_block(self.PT)), self.PT)

    def test_option3_equals_single_aes(self):
        t = TripleAES(self.K1, self.K1, self.K1)
        self.assertEqual(t.encrypt_block(self.PT), encrypt_block(self.PT, self.K1))

    def test_two_key_form(self):
        t = TripleAES(self.K1, self.K2)
        self.assertEqual(t.k3, self.K1)
        self.assertEqual(t.decrypt_block(t.encrypt_block(self.PT)), self.PT)

    def test_mixed_key_sizes(self):
        t = TripleAES(self.K1, self.K2 + self.K3[:8], self.K3 + self.K1)
        self.assertEqual(t.decrypt_block(t.encrypt_block(self.PT)), self.PT)

    def test_cbc_roundtrip(self):
        t = TripleAES(self.K1, self.K2, self.K3)
        for n in (0, 1, 15, 16, 17, 100):
            msg = bytes(range(n))
            self.assertEqual(cbc_decrypt(t, cbc_encrypt(t, msg)), msg)

    def test_padding(self):
        self.assertEqual(unpad(pad(b"abc")), b"abc")
        self.assertEqual(len(pad(bytes(16))), 32)


if __name__ == "__main__":
    unittest.main()
