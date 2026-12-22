# Native set, first attempt (22 Dec 2026)

The answer key was committed before this run (commit 13243ae). Nothing was tuned to these programs.

| Program | In the key | Found | Missed | False alarms |
|---|---:|---:|---:|---:|
| pycryptodome-4.8.0-cp39-abi3-win_amd64 | 31 | 17 | 14 | 0 |
| argon2_cffi_bindings-26.2.0-cp315-abi3.abi3t-win_amd64 | 2 | 0 | 2 | 0 |
| bcrypt-5.1.0-cp39-abi3-win_amd64 | 2 | 1 | 1 | 2 |
| pynacl-1.6.2-cp38-abi3-win_amd64 | 12 | 5 | 7 | 0 |
| blake3-1.0.12-cp313-cp313-win_amd64 | 1 | 0 | 1 | 1 |
| TgCrypto-1.2.5-pp39-pypy39_pp73-win_amd64 | 1 | 1 | 0 | 0 |
| coincurve-21.0.0-cp313-cp313-win_amd64 | 2 | 2 | 0 | 0 |
| siphash24-1.9-cp313-cp313-win_amd64 | 1 | 1 | 0 | 0 |
| pqcrypto-1.0.0-cp39-abi3-win_amd64 | 9 | 5 | 4 | 2 |
| quantcrypt-1.0.1-cp313-cp313-win_amd64 | 5 | 3 | 2 | 1 |
| orjson-3.13.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| regex-2026.12.19-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| lz4-4.4.5-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| psutil-7.2.2-cp37-abi3-win_amd64 | 0 | 0 | 0 | 0 |
| markupsafe-3.0.4-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| mmh3-5.3.2-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| xxhash-4.1.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| rapidfuzz-4.0.1-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |
| zstandard-0.26.0-cp313-cp313-win_amd64 | 0 | 0 | 0 | 0 |

native: 19 programs. Found 35 of 66 (53.0%). 0 misses are algorithms the program wrote itself. 6 false alarms, so 85.4% of what it reported was right. 9 of 9 programs without cryptography stayed clean.

pycryptodome-4.8.0-cp39-abi3-win_amd64.whl
  missed RC4: src/ARC4.c
  missed DES: src/DES.c
  missed 3DES: src/DES3.c
  missed Salsa20: src/Salsa20.c
  missed AEGIS: src/aegis.c
  missed Ascon: src/ascon_aead.c
  missed SHA-512: src/SHA512.c
  missed KangarooTwelve: src/k12.c
  missed Poly1305: src/poly1305.c
  missed bcrypt: src/blowfish_eks.c
  missed scrypt: src/scrypt.c
  missed Argon2: src/argon2.c
  missed Curve25519: src/curve25519.c
  missed SLH-DSA: src/slhdsa.c

argon2_cffi_bindings-26.2.0-cp315-abi3.abi3t-win_amd64.whl
  missed Argon2: extras/libargon2/src/core.c
  missed BLAKE2: extras/libargon2/src/blake2/blake2b.c

bcrypt-5.1.0-cp39-abi3-win_amd64.whl
  missed bcrypt: src/_bcrypt/Cargo.toml: bcrypt and bcrypt-pbkdf
  extra  Blowfish: built-in file position 0x323c8 Blowfish P-array
  extra  SHA-256: built-in file position 0x3970c SHA-256 round constants

pynacl-1.6.2-cp38-abi3-win_amd64.whl
  missed AEGIS: src/bindings/crypto_aead.h: aegis256
  missed ChaCha20: src/bindings/crypto_aead.h: chacha20poly1305
  missed Poly1305: src/bindings/crypto_aead.h
  missed Salsa20: src/bindings/crypto_secretbox.h
  missed BLAKE2: src/bindings/crypto_generichash.h
  missed Argon2: src/bindings/crypto_pwhash.h
  missed scrypt: src/bindings/crypto_pwhash.h

blake3-1.0.12-cp313-cp313-win_amd64.whl
  missed BLAKE3: Cargo.toml: blake3
  extra  SipHash: built-in file position 0x58300 SipHash start values

pqcrypto-1.0.0-cp39-abi3-win_amd64.whl
  missed SLH-DSA: Cargo.toml: backbone-sphincs
  missed Classic McEliece: Cargo.toml: backbone-mceliece
  missed HQC: Cargo.toml: backbone-hqc
  missed SNTRUP761: Cargo.toml: backbone-sntrup
  extra  AES: built-in file position 0x1b64e9 AES processor instructions
  extra  SipHash: built-in file position 0x1c9fc9 SipHash start values

quantcrypt-1.0.1-cp313-cp313-win_amd64.whl
  missed FN-DSA: quantcrypt/internal/constants.py: falcon-512
  missed SLH-DSA: quantcrypt/internal/constants.py: sphincs-shake-256f-simple
  extra  ChaCha20: built-in file position 0x18e20 ChaCha20 or Salsa20 constant
