# The exam

How much of the cryptography in real software does LockCensus find, and how often is it wrong?

## The result that counts

19 programs the scanner had never seen, with the scanner frozen and the answers written down first. One run.

| Kind | Programs | Found | False alarms | Crypto-free programs that stayed clean |
|---|---:|---:|---:|---:|
| Java | 8 | 23 of 25 (92%) | 0 | 3 of 3 |
| .NET | 6 | 11 of 14 (79%) | 2 | 2 of 3 |
| Native (C, C++, Rust) | 5 | 5 of 6 (83%) | 0 | 3 of 3 |
| **All** | **19** | **39 of 45 (87%)** | **2** | **8 of 9** |

This is a small sample, so treat 87% as "most of it", not as an exact figure.

## How it was done

1. Pick released programs from Maven Central, NuGet and PyPI. Their source code is public.
2. Read the source and write down which algorithms each program uses, with the file and line. That is the answer key.
3. Commit the key. Only then run the scanner on the compiled program.
4. Record the first score as it is, then improve the scanner, then test on new programs.

Nothing was ever run. `sha256.txt` pins every file, so anyone can repeat it:

    go run ./bench fetch
    go run ./bench score -v

## The whole story, first attempts included

72 more programs were used to improve the scanner. The first attempt on each set was blind. The later ones were not.

| Set | Programs | First attempt, blind | Now |
|---|---:|---:|---:|
| Java | 32 | 171 of 258 (66%) | 249 of 258 (97%) |
| .NET | 21 | 34 of 82 (41%) | 81 of 83 (98%) |
| Native | 19 | 35 of 66 (53%) | 54 of 68 (79%) |

The bad .NET start was mostly one bug: archives were closed while they were still being read, so whole files were
skipped at random. With only that fixed, the same code found 76 of 83. Every attempt is in `results/`.

Three answers were added to the keys after a first attempt, because the scanner was right and the key was not. They are
marked "corrected", with the source line. Two packages were left out, and the key files say why.

## What it misses, and why

- **Algorithms without fixed numbers.** RC4, scrypt, ZipCrypto and SLH-DSA have no table to recognise. If a program
  brings its own copy, only a class name can give it away, and then the scanner asks the vendor instead of claiming it.
- **Names that arrive from outside.** H2 accepts an algorithm name from the user's SQL. The code never names one.
- **Sharing.** ChaCha20 and Salsa20 use the same text, and X25519 and Ed25519 the same curve. In native code the report
  names one, or the family.

## Where it is wrong

- **Helper code nobody calls.** Humanizer contains general SHA-256 and SHA-512 helpers. The scanner says "used", because
  code in the program asks for them. It does not check whether anything calls that code. Both false alarms come from this.
