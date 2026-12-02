# 3AES: Triple AES, a learning repo

What happens if you build "Triple DES" out of AES instead of DES? This repo
answers that by building it, breaking a toy version of it, and letting you watch
every step in a browser.

**For learning only.** The code is slow, not constant time, and not reviewed.
Never use it to protect real data. Use a vetted library and an authenticated
mode such as AES-GCM instead.

## Quick start

Python 3.8 or newer. No installs, no dependencies.

```
python3 -m unittest -v test_aes     # 15 tests, FIPS 197 known answers
python3 demo.py                     # guided tour of AES and 3AES
python3 demo.py trace               # every AES step for one block
python3 mitm_demo.py                # meet-in-the-middle attack on a toy 3AES
open visualizer.html                # step-by-step visualization (any browser)
```

## Files

| File | What it is |
| --- | --- |
| `aes.py` | AES-128/192/256 from scratch. The S-box is computed from its math, not pasted. |
| `triple_aes.py` | The 3AES (EDE) construction, three keying options, and a small CBC mode. |
| `test_aes.py` | Unit tests using the official FIPS 197 test vectors. |
| `demo.py` | Command line tour, step trace, and a text encryptor. |
| `mitm_demo.py` | Runs the meet-in-the-middle attack on double and triple AES with tiny keys. |
| `visualizer.html` | Single page app, no libraries. Steps through all 3 stages and every round. |
| `README.md` | This file. |
| `LICENSE` | MIT. |

## Does "3AES" exist?

There is no standardized 3AES. NIST specified Triple DES (TDEA) in SP 800-67,
but nothing similar for AES, and for good reason (see below). The closest real
things are:

- **Cascades of different ciphers.** VeraCrypt offers cascades such as
  AES-Twofish-Serpent, where each block goes through three different ciphers
  with independent keys. [VeraCrypt docs](https://veracrypt.io/en/Cascades.html)
- **Multiple encryption in general**, studied since the 1970s for DES. Dinur,
  Dunkelman, Keller and Shamir extended the analysis to four or more stacked
  ciphers. [slides](https://www.iacr.org/conferences/eurocrypt2012/Rump/shamir.pdf)

So this repo's 3AES is a teaching device: take the exact 3DES recipe and swap
the cipher.

## How 3DES works, and how 3AES copies it

3DES applies the cipher three times with an Encrypt, Decrypt, Encrypt (EDE) pattern:

```
C = E_K3( D_K2( E_K1(P) ) )
P = D_K1( E_K2( D_K3(C) ) )
```

NIST SP 800-67 defines three keying options, and `TripleAES` supports the same:

| Option | Keys | Notes |
| --- | --- | --- |
| 1 | K1, K2, K3 independent | Strongest. |
| 2 | K3 = K1 | Two-key. Weaker, and later disallowed for 3DES. |
| 3 | K1 = K2 = K3 | The middle Decrypt cancels the first Encrypt, leaving a single cipher. |

Why Decrypt in the middle? With option 3 the machine behaves as plain single
encryption, so a triple-capable device could still talk to an old single-key
device. Try it: `python3 demo.py`, section 3.

## Why three, not two? Meet in the middle

The obvious fix for a short key is to encrypt twice with two keys, hoping to
double the key length. It does not work.

**Double encryption**, C = E_K2(E_K1(P)). Given one known plaintext and
ciphertext pair, encrypt P under every K1 and store the results, then decrypt C
under every K2 and look for a match. That costs about 2 x 2^n work instead of
2^(2n), so you gain 1 bit. Diffie and Hellman described this attack in 1977 and
Merkle and Hellman analysed it in 1981.

**Triple encryption** raises the cost to about 2^(2n), so three n-bit keys give
roughly 2n bits of security rather than 3n. This is why 3DES (3 x 56 = 168 key
bits) is rated at 112 bits of security.

`mitm_demo.py` shows both attacks succeeding against AES with the key space
shrunk to a few bits so it finishes in seconds. Raise the bit counts to see the
cost grow:

```
python3 mitm_demo.py 12 7
```

## Why nobody builds 3AES

3DES was a patch for a specific problem. 3AES does not have that problem.

1. **DES keys were too short.** 56 bits became brute-forceable. AES-128 has
   128 bits and AES-256 has 256. Nobody can brute-force either.
2. **DES blocks were too short.** 3DES has 64-bit blocks, which allows the
   "Sweet32" birthday attacks in CBC mode after about 2^32 blocks. AES has 128-bit blocks
   so this is not a concern.
3. **Cost.** 3AES is three times slower than AES for no practical gain.
4. **3DES is retired.** NIST disallowed TDEA for applying protection after 2023
   and withdrew SP 800-67 Rev. 2 on January 1, 2024.

If you want more margin, use AES-256. It is one pass and is already the larger
choice.

## The visualizer

Open `visualizer.html` in a browser. It is one file with no libraries and no
network access.

- Enter a plaintext and keys (or use "FIPS 197 example" or "Random keys").
- Pick a keying option. Option 3 shows the stages cancelling to plain AES.
- Step through all 123 steps with Back/Next, the slider, Play, or the arrow keys.
- Changed bytes are highlighted. AddRoundKey also shows the round key.
- Click a stage in the pipeline to jump to it.
- On load the page checks itself against the FIPS 197 test vector.

The visualizer uses AES-128 for readability. The Python code accepts 128, 192 and
256 bit keys.

## Suggested exercises

1. Run `python3 demo.py trace` and compare the output with the FIPS 197 Appendix B
   and C walkthroughs.
2. In `aes.py`, skip `mix_columns` in one round and see which test fails.
3. Change `TripleAES.encrypt_block` to Encrypt, Encrypt, Encrypt. Does option 3
   still equal plain AES? Why not?
4. Run `mitm_demo.py` with larger bit counts and graph the runtime against the
   key size.
5. Implement CTR mode in `triple_aes.py` and compare it with CBC.
6. In the visualizer, set K2 = K1 with option 1 and watch the first two stages
   (the Encrypt then Decrypt) return the original plaintext.

## References

Standards

- NIST, *FIPS 197: Advanced Encryption Standard (AES)*, 2001, updated May 9, 2023.
  https://csrc.nist.gov/pubs/fips/197/final
- Barker and Mouha, *NIST SP 800-67 Rev. 2: Recommendation for the Triple Data
  Encryption Algorithm (TDEA) Block Cipher*, 2017, withdrawn January 1, 2024.
  https://csrc.nist.gov/pubs/sp/800/67/r2/final
- NIST, *NIST to Withdraw Special Publication 800-67 Revision 2*, June 29, 2023.
  https://csrc.nist.gov/news/2023/nist-to-withdraw-sp-800-67-rev-2

Multiple encryption and meet in the middle

- Diffie and Hellman, "Exhaustive Cryptanalysis of the NBS Data Encryption
  Standard", *Computer* 10(6), 1977. (First proposal of the meet-in-the-middle attack.)
- Merkle and Hellman, "On the Security of Multiple Encryption", *Communications
  of the ACM* 24(7), 465-467, 1981. https://doi.org/10.1145/358699.358718
- van Oorschot and Wiener, "A Known-Plaintext Attack on Two-Key Triple
  Encryption", EUROCRYPT 1990. (Why option 2 is weaker than it looks.)
- Dinur, Dunkelman, Keller and Shamir, "Multiple Results on Multiple Encryption",
  EUROCRYPT 2012 rump session.
  https://www.iacr.org/conferences/eurocrypt2012/Rump/shamir.pdf
- Kaliski and Robshaw, "Multiple Encryption: Weighing Security and Performance",
  *Dr. Dobb's Journal*. https://www.drdobbs.com/algorithm-alley/184409815

Short blocks and why 3DES was retired

- Bhargavan and Leurent, "On the Practical (In-)Security of 64-bit Block
  Ciphers" (Sweet32), ACM CCS 2016. https://www.sweet32.info/

Real-world cascades

- VeraCrypt documentation, "Cascades of ciphers". https://veracrypt.io/en/Cascades.html

Background on AES itself

- Daemen and Rijmen, *The Design of Rijndael*, Springer, 2002. (By the authors of AES.)

## License

MIT. See `LICENSE`.
