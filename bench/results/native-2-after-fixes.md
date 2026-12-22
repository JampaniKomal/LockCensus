# Native set, second attempt (22 Dec 2026)

Not blind: the scanner was improved after the first attempt showed its gaps.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| pycryptodome-4.8.0-cp39-abi3-win_amd64 | 31 | 21 | 10 | 0 |
| argon2_cffi_bindings-26.2.0-cp315-abi3.abi3t-win_amd64 | 2 | 2 | 0 | 0 |
| bcrypt-5.1.0-cp39-abi3-win_amd64 | 2 | 2 | 0 | 1 |
| pynacl-1.6.2-cp38-abi3-win_amd64 | 12 | 9 | 3 | 0 |
| blake3-1.0.12-cp313-cp313-win_amd64 | 1 | 1 | 0 | 0 |
| TgCrypto-1.2.5-pp39-pypy39_pp73-win_amd64 | 1 | 1 | 0 | 0 |
| coincurve-21.0.0-cp313-cp313-win_amd64 | 2 | 2 | 0 | 0 |
| siphash24-1.9-cp313-cp313-win_amd64 | 1 | 1 | 0 | 0 |
| pqcrypto-1.0.0-cp39-abi3-win_amd64 | 10 | 10 | 0 | 0 |
| quantcrypt-1.0.1-cp313-cp313-win_amd64 | 6 | 5 | 1 | 0 |
| orjson-3.13.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| regex-2026.12.19-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| lz4-4.4.5-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| psutil-7.2.2-cp37-abi3-win_amd64 | 0 | 0 | 0 | 0 |
| markupsafe-3.0.4-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| mmh3-5.3.2-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| xxhash-4.1.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| rapidfuzz-4.0.1-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| zstandard-0.26.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |

native: 19 programs. Found 54 of 68 (79.4%). 0 misses are algorithms the program wrote itself. 1 false alarms, so 98.2% of what it reported was right. 9 of 9 programs without cryptography stayed clean.
took 817ms

pycryptodome-4.8.0-cp39-abi3-win_amd64.whl
  missed RC4: src/ARC4.c
  missed 3DES: src/DES3.c
  missed Salsa20: src/Salsa20.c
  missed KangarooTwelve: src/k12.c
  missed Poly1305: src/poly1305.c
  missed bcrypt: src/blowfish_eks.c
  missed scrypt: src/scrypt.c
  missed Argon2: src/argon2.c
  missed Curve25519: src/curve25519.c
  missed SLH-DSA: src/slhdsa.c

bcrypt-5.1.0-cp39-abi3-win_amd64.whl
  extra  PBKDF2: built-in Rust library pbkdf2 0.13.0 source path left in the program

pynacl-1.6.2-cp38-abi3-win_amd64.whl
  missed Salsa20: src/bindings/crypto_secretbox.h
  missed BLAKE2: src/bindings/crypto_generichash.h
  missed scrypt: src/bindings/crypto_pwhash.h

quantcrypt-1.0.1-cp313-cp313-win_amd64.whl
  missed SLH-DSA: quantcrypt/internal/constants.py: sphincs-shake-256f-simple
