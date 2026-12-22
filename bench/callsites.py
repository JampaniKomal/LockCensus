"""List the places where Java source code asks for cryptography.

This helps a person write the answer key. It reads source text only and shares
no code or idea with the scanner, which reads compiled files.

Usage: python bench/callsites.py bench/cache/java/NAME-sources.jar
"""
import re
import sys
import zipfile

API = re.compile(
    r"\b(Cipher|Mac|MessageDigest|Signature|KeyPairGenerator|KeyGenerator|KeyFactory|KeyAgreement|SecretKeyFactory"
    r"|AlgorithmParameters|AlgorithmParameterGenerator|KEM)\s*\.\s*getInstance\s*\(|\bnew\s+(SecretKeySpec|ECGenParameterSpec)\s*\("
    r"|\bnew\s+(\w+(?:Engine|Digest|Signer|Agreement|KeyPairGenerator|BytesGenerator|ParametersGenerator)|HMac)\s*\("
    r"|\b(DigestUtils|HmacUtils|Hashing|BCrypt|JWSAlgorithm|JWEAlgorithm|EncryptionMethod)\s*\.\s*(\w+)")
LITERAL = re.compile(r'^\s*"([^"]+)"')


def strip_comments(text):
    """Blank out comments but keep line numbers."""
    pattern = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*'
    return re.sub(pattern, lambda m: m[0] if m[0][0] in "\"'" else re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)


def arguments(text, start):
    """Return the text between the bracket at start and its partner."""
    depth, i, quote = 1, start, False
    while i < len(text) and depth:
        c = text[i]
        if c == '"' and text[i - 1] != "\\":
            quote = not quote
        elif not quote:
            depth += {"(": 1, ")": -1}.get(c, 0)
        i += 1
    return " ".join(text[start:i - 1].split())


def split(args):
    parts, depth, quote, current = [], 0, False, ""
    for c in args:
        if c == '"':
            quote = not quote
        if not quote:
            depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(c, 0)
            if c == "," and depth == 0:
                parts.append(current.strip())
                current = ""
                continue
        current += c
    return parts + [current.strip()]


def main(path):
    literal, other = {}, []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith((".java", ".kt")):
                continue
            text = strip_comments(z.read(name).decode("utf-8", "replace"))
            for m in API.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                place = f"{name.rsplit('/', 1)[-1]}:{line}"
                if m[4]:
                    other.append((place, f"{m[4]}.{m[5]}"))
                    continue
                args = split(arguments(text, m.end()))
                value = args[-1] if m[2] == "SecretKeySpec" else args[0]
                what = m[1] or m[2] or m[3]
                hit = LITERAL.match(value)
                if hit and not m[3]:
                    literal.setdefault(f"{what} {hit[1]}", []).append(place)
                else:
                    other.append((place, f"{what}({', '.join(args)})"[:150]))
    print("##", path.replace("\\", "/").rsplit("/", 1)[-1].replace("-sources.jar", ""))
    for key, places in sorted(literal.items()):
        print("  =", key, "|", places[0], f"+{len(places) - 1}" if len(places) > 1 else "")
    for place, what in other:
        print("  ?", place, what)


for arg in sys.argv[1:]:
    main(arg)
