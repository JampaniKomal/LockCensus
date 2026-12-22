# How it works

LockCensus never runs a program. It reads the file the way a loader or a debugger would, and collects reasons to believe that
an algorithm is there.

## 1. Open everything

It walks the folder and opens packages inside packages. Limits on size, depth and packing ratio stop files that are built to
exhaust a scanner. Whatever cannot be opened goes on the "not read" list.

## 2. Read each program in its own way

**Java and .NET.** Compiled Java and .NET code still names the methods it calls, such as `Cipher.getInstance`. The algorithm
is an argument: `"AES/GCM/NoPadding"`. Often that text comes from somewhere else, so LockCensus walks through the
instructions of each method and follows the value: through variables, fields, helper methods, lists and subclasses. If the
value stays unknown, it says so.

**Native Windows programs.** These call Windows or OpenSSL by name. LockCensus finds those calls in the machine code and looks
at what was loaded just before, such as the text `AES` or the number that stands for MD5.

**Number tables.** A program can also carry the algorithm itself, without calling anyone. Most algorithms need fixed numbers,
such as the AES S-box or the SHA-256 constants. LockCensus searches for them. It does not store copied tables: it calculates
each one from the published standard, and tests check the results.

**Certificates and keys.** It looks for them in files, in keystores and inside the programs. It reports the type and size of
a private key. It never prints or saves the key.

## 3. Decide what the proof is worth

| What was seen | Level |
|---|---|
| A call in the program's own code | Used |
| Number tables inside the program | Built in |
| Either of them, in a crypto library or runtime | Shipped |
| Only a class name such as `Rc4Engine` | A question for the vendor |

This follows the CERT-In guidelines, which ask to "clearly distinguish between libraries that implement cryptographic
algorithms and applications that use them". In the CycloneDX file, a user *depends on* an algorithm and a library *provides*
it.

## 4. Judge and report

A catalogue holds the facts for each algorithm: its strength, whether a quantum computer breaks it, and the replacement. The
CycloneDX report is tested against the official schema for version 1.6, on every package of the exam.

## Safety of the scanner itself

The files it reads come from outside, so they are treated as hostile.

- It starts no programs and opens no network connections.
- The file readers were tested with millions of randomly damaged files.
- Names from the files are made harmless before they go into the web page or the table.
- The web page contains no scripts and loads nothing.

## Where things are

| Folder | What it does |
|---|---|
| `cmd/lockcensus` | The command |
| `internal/scan` | Opens packages, combines the evidence |
| `internal/java`, `internal/dotnet`, `internal/native` | One reader per kind of program |
| `internal/pefile` | Reads the Windows file format |
| `internal/tables` | Calculates and finds number tables |
| `internal/keys` | Certificates, keys and keystores |
| `internal/catalog` | What is known about each algorithm |
| `internal/report` | The five report formats and `diff` |
| `bench` | The exam |
