# LockCensus

**What encryption is inside the software you bought, and what must change before quantum computers arrive?**

Point LockCensus at a vendor's program folder. It reads the compiled files and lists the encryption inside. You do not need
the source code. It never runs the software and never goes online.

![The report as a web page: two methods are unsafe today, four could be broken by a quantum computer, each with its replacement](docs/page.png)

## Why

A bank or hospital buys software and gets only compiled files. It still has to know which parts a quantum computer will
break. India's CERT-In asks software suppliers for exactly this list, called a CBOM, in its
[BOM guidelines](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf). LockCensus
lets the buyer check it.

## What makes it different

- **One vendor folder often mixes three kinds of program.** LockCensus reads native Windows, .NET and Java files together,
  also inside JAR, ZIP, NuGet and single-file .NET packages.
- **It keeps "used" apart from "only came along".** A crypto library contains hundreds of algorithms. What matters is which
  ones the program asks for.
- **It says what it does not know.** Anything unclear becomes a question for the vendor. Anything unread is listed.
- **It was tested on real software, with the answers written down first.** See below.

## Use it

You need [Go](https://go.dev/dl/) 1.27 or newer to build it:

```
go build ./cmd/lockcensus
```

```
lockcensus scan "C:\Program Files\Vendor App"                               a summary on the screen
lockcensus scan "C:\Program Files\Vendor App" -format html -o report.html   a page anyone can read
lockcensus scan "C:\Program Files\Vendor App" -format cyclonedx -o cbom.json   a CBOM for other tools
lockcensus scan "C:\Program Files\Vendor App" -format csv -o cbom.csv       the CERT-In table
lockcensus diff old-version new-version                                     did the vendor really remove it?
```

A finished example is in [docs/sample-report.html](docs/sample-report.html). Download it and open it in a browser.

## How to read the result

| Proof | Meaning |
|---|---|
| **Used** | The program's own code asks for it. The report names the place. |
| **Built in** | Its number tables are inside the program. It may or may not run. |
| **Shipped** | It is in a library or runtime that came along. Nothing seen asks for it. |

| Result | Meaning |
|---|---|
| **Unsafe today** | Broken, or retired by experts. |
| **Quantum risk** | Fine today. A large quantum computer would break it. |
| **Depends** | Can be used well or badly. Ask the vendor. |
| **OK**, **Quantum safe** | Nothing to do. |

## How good is it?

On 19 released programs it had never seen, with the answers taken from their source code beforehand:

- it found **39 of 45** algorithms (87%),
- it was **wrong twice**,
- and it reported nothing in **8 of 9** programs that contain no cryptography.

That is a small sample. The method, every attempt including the bad first ones, and the reasons for each kind of miss are in
[bench/README.md](bench/README.md). Anyone can repeat it.

## What it cannot do

- **Prove that there is no encryption.** It can only say that it found none.
- **See algorithms without fixed numbers**, such as RC4 or scrypt, when a native program brings its own copy.
- **Know whether helper code ever runs.** "Used" means that code in the program asks for it.
- **Read** Linux programs, scripts, installers such as MSI, or programs that hide their code. The report lists these.

## More

- [How it works](docs/how-it-works.md)
- [The plan, and what is next](docs/PLAN.md)

MIT licence.
