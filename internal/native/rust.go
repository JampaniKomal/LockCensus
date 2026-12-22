package native

import (
	"bytes"
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
)

// Crate is a Rust building block compiled into a program.
type Crate struct {
	Name, Version string
	Algorithms    []catalog.Variant // what its name says it does, if anything
}

// Rust programs keep the source paths of their building blocks for error
// messages, such as crates.io-1949cf8c6b5b557f\blake3-1.8.9\src\lib.rs.
var cratePath = regexp.MustCompile(`crates\.io-[0-9a-f]{16}[\\/]([a-z][a-z0-9_-]*?)-(\d+\.\d+\.\d+)[\w.+-]*[\\/]`)

// Rust reports whether b was built with Rust.
func Rust(b []byte) bool { return bytes.Contains(b, []byte("/rustc/")) }

// Crates lists the building blocks that left a trace in a Rust program.
func Crates(b []byte) []Crate {
	seen := map[string]bool{}
	var out []Crate
	for _, m := range cratePath.FindAllSubmatch(b, -1) {
		c := Crate{Name: string(m[1]), Version: string(m[2])}
		if key := c.Name + " " + c.Version; !seen[key] {
			seen[key] = true
			c.Algorithms = crateAlgorithms(c.Name)
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Crate) int { return cmp.Compare(a.Name+a.Version, b.Name+b.Version) })
	return out
}

// crateNames maps the usual names. Crates that hold several algorithms, such as
// sha2 and ring, are left to the search for tables, which sees what is really in.
var crateNames = map[string]string{
	"aes": "AES", "aes-gcm": "AES", "aes-gcm-siv": "AES", "aes-siv": "AES", "des": "DES", "blowfish": "Blowfish", "twofish": "Twofish", "serpent": "Serpent", "camellia": "Camellia", "cast5": "CAST5",
	"idea": "IDEA", "rc2": "RC2", "rc4": "RC4", "rc5": "RC5", "sm4": "SM4", "aria": "ARIA", "chacha20": "ChaCha20", "chacha20poly1305": "ChaCha20-Poly1305", "salsa20": "Salsa20", "ascon-aead": "Ascon", "aegis": "AEGIS",
	"md2": "MD2", "md4": "MD4", "md-5": "MD5", "md5": "MD5", "sha-1": "SHA-1", "sha1": "SHA-1", "ripemd": "RIPEMD-160", "whirlpool": "Whirlpool", "sm3": "SM3", "blake2": "BLAKE2", "blake3": "BLAKE3", "poly1305": "Poly1305",
	"argon2": "Argon2", "rust-argon2": "Argon2", "bcrypt": "bcrypt", "bcrypt-pbkdf": "bcrypt", "scrypt": "scrypt", "pbkdf2": "PBKDF2", "hkdf": "HKDF", "hmac": "HMAC", "rsa": "RSA", "dsa": "DSA",
	"x25519-dalek": "X25519", "ed25519-dalek": "Ed25519", "ed25519-compact": "Ed25519", "curve25519-dalek": "Curve25519", "ecdsa": "ECDSA", "crypto_box": "X25519", "elgamal": "ElGamal",
	"ml-kem": "ML-KEM", "ml-dsa": "ML-DSA", "slh-dsa": "SLH-DSA", "fips203": "ML-KEM", "fips204": "ML-DSA", "fips205": "SLH-DSA",
}

var crateCurves = map[string]string{"p192": "P-192", "p224": "P-224", "p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1", "secp256k1": "secp256k1", "secp256k1-sys": "secp256k1", "libsecp256k1": "secp256k1", "bp256": "brainpoolP256r1", "bp384": "brainpoolP384r1"}

// postQuantum names appear at the end of crate names, such as pqcrypto-hqc.
var postQuantum = map[string]string{
	"ml-kem": "ML-KEM", "mlkem": "ML-KEM", "kyber": "Kyber", "ml-dsa": "ML-DSA", "mldsa": "ML-DSA", "dilithium": "Dilithium", "slh-dsa": "SLH-DSA", "sphincs": "SLH-DSA", "sphincsplus": "SLH-DSA",
	"falcon": "FN-DSA", "hqc": "HQC", "mceliece": "Classic McEliece", "classicmceliece": "Classic McEliece", "sntrup": "NTRU Prime", "ntruprime": "NTRU Prime", "ntru": "NTRU", "frodo": "FrodoKEM", "bike": "BIKE", "lms": "LMS", "xmss": "XMSS",
}

func crateAlgorithms(name string) []catalog.Variant {
	if f, ok := crateNames[name]; ok {
		return []catalog.Variant{{Family: f}}
	}
	if c, ok := crateCurves[name]; ok {
		return []catalog.Variant{{Family: "EC", Curve: c}}
	}
	for rest := name; rest != ""; {
		if f, ok := postQuantum[rest]; ok {
			return []catalog.Variant{{Family: f}}
		}
		_, rest, _ = strings.Cut(rest, "-")
	}
	return nil
}
