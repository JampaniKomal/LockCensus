"""List the places in C# source archives that ask for cryptography.

Usage: python -I callsites_cs.py source.zip ... [-- folder-filter]

It helps a person write the answer key. It shares no code with the scanner. Test,
sample and benchmark folders are left out, because they are not in the package.
"""
import collections, re, sys, zipfile

KINDS = [
    r"\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_\d+|Shake\d+|HMACMD5|HMACSHA\d+|HMACSHA3_\d+|HMACRIPEMD160|RIPEMD160|Aes|AesGcm|AesCcm|AesManaged|AesCryptoServiceProvider|TripleDES|DES|RC2|RSA|DSA|ECDsa|ECDiffieHellman|Rijndael|ChaCha20Poly1305|HKDF|Rfc2898DeriveBytes|MLKem|MLDsa|X25519\w*|KeyedHashAlgorithm|HashAlgorithm|SymmetricAlgorithm|IncrementalHash|CryptoConfig|RandomNumberGenerator)\.(\w+)",
    r"\bnew\s+((?:MD5|SHA1|SHA256|SHA384|SHA512|HMAC\w*|RIPEMD160|Aes\w*|TripleDES\w*|DES\w*|RC2\w*|RC4\w*|RSA\w*|DSA\w*|ECDsa\w*|ECDiffie\w*|Rfc2898DeriveBytes|PasswordDeriveBytes|Rijndael\w*|ChaCha\w*|\w+Engine|\w+Digest|HMac|CMac|\w*Poly1305\w*|\w+KeyPairGenerator|\w+Signer|\w+Agreement|\w+ParametersGenerator|\w+BytesGenerator|\w*Kem\w*|SignedCms|EnvelopedCms)\b)\s*(\(|\{)",
    r"\b(HashAlgorithmName|HashAlgorithmNames)\.(\w+)",
    r"\b(SslProtocols)\.(\w+)",
    r"\b(ECCurve\.NamedCurves)\.(\w+)",
    r"\b(DigestUtilities|CipherUtilities|MacUtilities|SignerUtilities|GeneratorUtilities|AgreementUtilities|WrapperUtilities)\.(\w+)\s*\(([^)]*)",
    r"(BCrypt|NCrypt|Crypt)(\w+)\(",
    r"\"((?:MD5|SHA-?\d+|HMAC\w*|AES\w*|RSA\w*|PBKDF2\w*|SCRAM[\w-]+|DES\w*|RC4\w*)[\w/.-]*)\"",
]
SKIP = re.compile(r"(?i)(^|[/.])(\w*tests?|\w*benchmarks?|samples?|\w*examples?|docs?|toys|sandbox|tools?|build|testing|docfx|fuzz\w*)([/.]|$)")


def main(args):
    only = ""
    if "--" in args:
        i = args.index("--")
        args, only = args[:i], args[i + 1]
    for path in args:
        print("##", path)
        found = collections.OrderedDict()
        archive = zipfile.ZipFile(path)
        for name in archive.namelist():
            inner = name.split("/", 1)[-1]
            if not name.endswith(".cs") or SKIP.search(inner.rsplit("/", 1)[0]) or only not in inner:
                continue
            for number, line in enumerate(archive.read(name).decode("utf-8-sig", "replace").split("\n"), 1):
                text = line.strip()
                if text.startswith(("//", "*")) or re.match(r"(global )?using [^(]*;", text) and "(" not in text:
                    continue
                for kind in KINDS:
                    for m in re.finditer(kind, text):
                        key = " ".join(g.strip() for g in m.groups() if g and g not in "({")[:90]
                        found.setdefault(key, []).append(f"{inner.rsplit('/', 1)[-1]}:{number}")
        for key, places in sorted(found.items()):
            print(f"  {key} | {places[0]}" + (f" +{len(places) - 1}" if len(places) > 1 else ""))


main(sys.argv[1:])
