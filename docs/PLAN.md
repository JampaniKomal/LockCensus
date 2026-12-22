# LockCensus: plan

**In one line:** point it at a vendor's software folder, and it lists the encryption inside, says what is really used,
and says what must change before quantum computers arrive.

Last updated: 22 Dec 2026. Status words: DONE, NOW, NEXT, LATER.

## The problem

A bank buys software and gets only compiled files: no source code. It still has to answer "what encryption is in here, and
which parts will a quantum computer break?" CERT-In's BOM guidelines (version 2.0, July 2025, section 8) ask suppliers for
this list, called a CBOM. They also ask for something most tools skip: *"Clearly distinguish between libraries that implement
cryptographic algorithms and applications that use them."*

## What already exists, and what is different here

| Tool | What it reads | What it leaves out |
|---|---|---|
| CBOMkit, cdxgen | Source code, key and certificate files | Compiled vendor programs |
| SHORsighted | Native Windows EXE and DLL files | .NET and Java. Tested on its author's own small programs, not on shipped software |
| cbom-extract | Java, as a Maven or Gradle plugin | Needs the vendor's build setup |

LockCensus reads **native Windows, .NET and Java files together**, because one vendor folder often holds all three. It keeps
"used" apart from "only shipped", and it is tested on real released software.

## The main idea: three levels of proof

| Level | Meaning |
|---|---|
| **Used** | The program's own code asks for the algorithm. We can name the class or function. |
| **Built in** | The algorithm's fixed number tables are inside the program file. It may or may not be used. |
| **Shipped** | It sits in a crypto library that came along. Nothing we saw asks for it. |

Anything that cannot be decided is listed as a question for the vendor. It is never guessed and never hidden.

## Phases

### Phase 0. Research and decision: DONE
- Checked similar tools, the CERT-In field list and published detection research.
- **Done when:** the gap is written down. It is, above.

### Phase 1. Foundation: DONE
- Algorithm catalogue: names, standard IDs, strength, quantum verdict, replacement.
- Reads the many ways programs spell a name (`AES/GCM/NoPadding`, `aes-256-gcm`, `ECDH_P256`).
- **Done when:** tests pass, including text that must *not* match.

### Phase 2. Readers: DONE
| Part | Status |
|---|---|
| 2a. Java classes, following names through helper methods and fields | DONE |
| 2b. Windows file reader (imports, versions, signatures) | DONE |
| 2c. .NET assemblies | DONE |
| 2d. Native code: Windows crypto calls, OpenSSL and similar libraries | DONE |
| 2e. Built-in number tables, each one calculated from its standard and not copied | DONE |
| 2f. Certificates, private keys and keystores left in the folder | DONE |

- **Done when:** each reader finds planted cryptography, stays quiet on programs that only mention names, and survives
  damaged files.

### Phase 3. The scanner: DONE
- Walk a folder, and open JAR, WAR, ZIP and single-file .NET programs inside it, with limits against zip bombs.
- Combine all readers, decide the level of proof, and separate libraries from the program.
- **Done when:** one command scans a mixed folder.

### Phase 4. Reports: DONE
- Terminal summary, CycloneDX 1.6 CBOM, CERT-In table (CSV) and a web page a non-technical reader can follow.
- A ready list of questions for the vendor.
- `diff`: compare two versions and show whether the vendor really removed an old algorithm.
- **Done when:** the CBOM passes the official CycloneDX schema, and private keys never appear in any report.
- **Result:** both hold, for all 94 downloaded packages.

### Phase 5. The exam: DONE, and the most important phase
- 91 real released programs: 72 to learn from and 19 for the final blind test. The right answers come from their published source code, and are written down **before**
  the scanner runs.
- Includes programs with no cryptography, to catch false alarms.
- **Done when:** a page shows what was found, missed and wrong, with the reasons, even if the numbers are not pretty.
- **Result:** 39 of 45 found (87%) on programs it had never seen, with 2 false alarms. See [bench/README.md](../bench/README.md).

### Phase 6. Release: NOW
- README, how-it-works guide, limits and automatic tests on GitHub: DONE.
- A downloadable program: the build is ready and runs when a version is tagged. Waiting for the decision to publish.
- **Done when:** a stranger can scan a folder in two minutes.

### After version 1: LATER
- Linux programs, installer files (MSI) and Go programs.
- Tracing which code the program really reaches. Both false alarms in the final test come from helpers that nothing calls.

## Rules

1. Never run the software being scanned.
2. Never print or store a private key.
3. Never say "no cryptography". Say "none found", and list what could not be read.
4. Finding a table proves presence, not use. The report must say so.
5. No accuracy claim without a test anyone can repeat.
