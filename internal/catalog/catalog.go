// Package catalog holds what LockCensus knows about cryptographic algorithms:
// how each one is named, what it is for, and what a quantum computer does to it.
package catalog

import (
	"fmt"
	"strings"
)

// Verdict says what the owner of the software should do about an algorithm.
type Verdict string

const (
	// Unsafe algorithms are already breakable or retired today.
	Unsafe Verdict = "unsafe-today"
	// Replace algorithms are fine today but fall to a large quantum computer.
	Replace Verdict = "quantum-vulnerable"
	// Check means the answer depends on something the files do not show.
	Check Verdict = "depends"
	// OK algorithms have no known practical attack, quantum or not.
	OK Verdict = "ok"
	// QuantumSafe algorithms were designed to survive a quantum computer.
	QuantumSafe Verdict = "quantum-safe"
)

// Rank orders verdicts from most to least urgent.
func (v Verdict) Rank() int {
	switch v {
	case Unsafe:
		return 0
	case Replace:
		return 1
	case Check:
		return 2
	case OK:
		return 3
	default:
		return 4
	}
}

// Family is one row of the algorithm table.
type Family struct {
	Name      string
	Primitive string   // CycloneDX 1.6 primitive name
	Functions []string // CycloneDX 1.6 cryptoFunctions names
	Verdict   Verdict
	Why       string // one plain sentence
	MoveTo    string // what to use instead, empty when nothing is needed
	Bits      int    // classical strength when it does not depend on a key size
}

var (
	fnHash  = []string{"digest"}
	fnEnc   = []string{"keygen", "encrypt", "decrypt"}
	fnAE    = []string{"keygen", "encrypt", "decrypt", "tag"}
	fnSign  = []string{"keygen", "sign", "verify"}
	fnAgree = []string{"keygen", "keyderive"}
	fnKEM   = []string{"keygen", "encapsulate", "decapsulate"}
	fnMAC   = []string{"tag"}
	fnKDF   = []string{"keyderive"}
)

const (
	whyShor    = "A large quantum computer can work out the private key from the public key."
	whyShorKex = "A large quantum computer can work out the shared key, so traffic recorded today can be read later."
	toKEM      = "ML-KEM (FIPS 203), usually combined with X25519 during the move"
	toSig      = "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
	toAES      = "AES-256-GCM"
	toSHA2     = "SHA-256 or stronger"
	why64      = "Its 64-bit blocks repeat after a few gigabytes, which leaks data."
	whyFine    = "No practical attack is known, and a quantum computer does not change that."
	whyPQ      = "Designed to survive a quantum computer."
)

var families = map[string]Family{}

func add(primitive string, functions []string, v Verdict, bits int, why, moveTo string, names ...string) {
	for _, n := range names {
		families[n] = Family{Name: n, Primitive: primitive, Functions: functions, Verdict: v, Why: why, MoveTo: moveTo, Bits: bits}
	}
}

func init() {
	// Public key algorithms that Shor's algorithm breaks.
	add("pke", []string{"keygen", "encrypt", "decrypt", "sign", "verify"}, Replace, 0, whyShor, "ML-KEM for encryption, ML-DSA for signatures", "RSA")
	add("signature", fnSign, Replace, 0, whyShor, toSig, "ECDSA", "EdDSA", "Ed25519", "Ed448", "SM2")
	add("signature", fnSign, Replace, 0, "Retired for new signatures by FIPS 186-5, and a quantum computer breaks it.", toSig, "DSA")
	add("key-agree", fnAgree, Replace, 0, whyShorKex, toKEM, "DH", "ECDH", "X25519", "X448", "ECMQV")
	add("pke", fnEnc, Replace, 0, whyShorKex, toKEM, "ElGamal", "ECIES")
	add("other", []string{"keygen"}, Replace, 0, whyShor, "ML-KEM for key exchange, ML-DSA for signatures", "EC", "Curve25519")

	// Post-quantum algorithms.
	add("kem", fnKEM, QuantumSafe, 0, whyPQ, "", "ML-KEM", "HQC", "NTRU", "FrodoKEM", "BIKE", "Classic McEliece", "NTRU Prime")
	add("kem", fnKEM, QuantumSafe, 0, "The draft version of ML-KEM. It does not interoperate with the final standard.", "ML-KEM (FIPS 203)", "Kyber")
	add("signature", fnSign, QuantumSafe, 0, whyPQ, "", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA")
	add("signature", fnSign, QuantumSafe, 0, "The draft version of ML-DSA. It does not interoperate with the final standard.", "ML-DSA (FIPS 204)", "Dilithium")

	// Symmetric ciphers.
	add("block-cipher", fnEnc, OK, 0, whyFine, "", "AES", "Camellia", "ARIA", "Twofish", "Serpent", "SM4")
	add("block-cipher", fnEnc, OK, 128, "No practical attack is known, but it is a retired regional standard.", toAES, "SEED")
	add("ae", fnAE, OK, 256, whyFine, "", "ChaCha20-Poly1305", "XSalsa20-Poly1305", "AEGIS")
	add("ae", fnAE, OK, 128, whyFine, "", "Ascon")
	add("stream-cipher", fnEnc, OK, 256, whyFine, "", "ChaCha20", "Salsa20")
	add("block-cipher", fnEnc, Unsafe, 56, "Its 56-bit key can be tried in full in about a day.", toAES, "DES")
	add("block-cipher", fnEnc, Unsafe, 112, "NIST stopped allowing it for encryption after 2023. "+why64, toAES, "3DES")
	add("block-cipher", fnEnc, Unsafe, 0, why64, toAES, "Blowfish", "IDEA", "CAST5", "RC5", "RC2", "Skipjack", "GOST 28147", "XTEA")
	add("stream-cipher", fnEnc, Unsafe, 0, "The original ZIP password scheme. Known free tools break it in minutes.", "AES-256, which newer ZIP files support", "ZipCrypto")
	add("stream-cipher", fnEnc, Unsafe, 0, "Its output is not random enough, and TLS banned it in 2015.", toAES, "RC4")

	// Hashes.
	add("hash", fnHash, Unsafe, 0, "Two different files with the same hash can be made in seconds.", toSHA2, "MD4", "MD5")
	add("hash", fnHash, Unsafe, 0, "Declared unsafe and retired in 2011 (RFC 6149). Collisions are far easier to find than its design promised.", toSHA2, "MD2")
	add("hash", fnHash, Unsafe, 0, "Two different files with the same hash have been made in practice. NIST retires it by the end of 2030.", toSHA2, "SHA-1")
	add("hash", fnHash, OK, 0, whyFine, "", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA-512/224",
		"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "Keccak", "BLAKE2", "BLAKE2b", "BLAKE2s", "BLAKE3", "SM3", "Whirlpool")
	add("hash", fnHash, Unsafe, 0, "Its 128-bit security design is outdated and it is rarely checked.", toSHA2, "RIPEMD-128", "RIPEMD-256")
	add("hash", fnHash, OK, 80, "No practical attack is known, but its 160-bit output is short by today's standard.", toSHA2, "RIPEMD-160", "Tiger")
	add("xof", fnHash, OK, 0, whyFine, "", "SHAKE128", "SHAKE256")

	// Message authentication and key derivation.
	add("mac", fnMAC, OK, 0, whyFine, "", "HMAC", "CMAC", "Poly1305", "GMAC", "SipHash")
	add("kdf", fnKDF, OK, 0, whyFine, "", "PBKDF2", "HKDF", "scrypt", "Argon2", "SP800-108")
	add("kdf", fnKDF, OK, 0, "Still a sound way to store passwords.", "", "bcrypt")
	add("kdf", fnKDF, Unsafe, 0, "An early password method (PKCS #5 v1.5 or PKCS #12) that is quick to guess against.", "PBKDF2, scrypt or Argon2, with AES-256-GCM", "PBE", "PBKDF1")
}

// Lookup returns the facts about a family.
func Lookup(name string) (Family, bool) {
	f, ok := families[name]
	return f, ok
}

// Variant is one concrete use of an algorithm, such as AES with a 256-bit key
// in GCM mode. Unknown details are left empty rather than guessed.
type Variant struct {
	Family string `json:"family"`
	Bits   int    `json:"bits,omitempty"`  // key size
	Mode   string `json:"mode,omitempty"`  // gcm, cbc, ecb ...
	Curve  string `json:"curve,omitempty"` // P-256, secp256k1 ...
	Hash   string `json:"hash,omitempty"`  // hash used inside a MAC, KDF or signature
	Set    string `json:"set,omitempty"`   // parameter set, such as 768 in ML-KEM-768
	Use    string `json:"use,omitempty"`   // "signature" or "encryption", for RSA
	Cipher string `json:"cipher,omitempty"`
}

// Name is the readable name, and also the key that merges equal findings.
func (v Variant) Name() string {
	mode := strings.ToUpper(v.Mode)
	switch v.Family {
	case "HMAC":
		return joinDash("HMAC", v.Hash)
	case "PBKDF2":
		if v.Hash != "" {
			return "PBKDF2-HMAC-" + v.Hash
		}
		return "PBKDF2"
	case "HKDF", "SP800-108":
		return joinDash(v.Family, v.Hash)
	case "PBE":
		return "PBE" + withParts(v.Hash, v.Cipher)
	case "RSA", "DSA", "ECDSA", "SM2":
		base := v.Family
		if v.Family == "RSA" && (v.Mode == "pss" || v.Mode == "oaep") {
			base = "RSA-" + mode
		}
		if v.Bits > 0 {
			base = fmt.Sprintf("%s-%d", base, v.Bits)
		}
		base = joinDash(base, v.Curve)
		switch {
		case v.Hash != "" && v.Use != "encryption":
			return base + " with " + v.Hash
		case v.Use != "":
			return base + " " + v.Use
		}
		return base
	}
	n := v.Family
	if v.Set != "" {
		n += "-" + v.Set
	}
	if v.Bits > 0 {
		n = fmt.Sprintf("%s-%d", n, v.Bits)
	}
	return joinDash(joinDash(n, v.Curve), mode)
}

func joinDash(a, b string) string {
	if b == "" {
		return a
	}
	return a + "-" + b
}

func withParts(hash, cipher string) string {
	var parts []string
	if hash != "" {
		parts = append(parts, hash)
	}
	if cipher != "" {
		parts = append(parts, cipher)
	}
	if len(parts) == 0 {
		return ""
	}
	return " with " + strings.Join(parts, " and ")
}

// Families lists every algorithm family a variant relies on. SHA-256 with RSA
// relies on both.
func (v Variant) Families() []string {
	out := []string{v.Family}
	for _, extra := range []string{v.Hash, v.Cipher} {
		if extra != "" && extra != v.Family {
			out = append(out, extra)
		}
	}
	return out
}

// Verdict decides what to do about this exact variant and says why.
func (v Variant) Verdict() (Verdict, string, string) {
	f, ok := families[v.Family]
	if !ok {
		return OK, "", ""
	}
	switch {
	case (v.Family == "RSA" || v.Family == "DSA" || v.Family == "DH") && v.Bits > 0 && v.Bits < 2048:
		return Unsafe, fmt.Sprintf("A %d-bit key is too short today, even without a quantum computer.", v.Bits), f.MoveTo
	case ecFamily(v.Family) && curveBits(v.Curve) > 0 && curveBits(v.Curve) < 224:
		return Unsafe, fmt.Sprintf("The %s curve gives only about %d-bit strength, below the 112 bits NIST allows today.", v.Curve, curveBits(v.Curve)/2), f.MoveTo
	case f.Primitive == "signature" || v.Family == "RSA":
		if v.Hash == "MD5" || v.Hash == "SHA-1" || v.Hash == "MD2" || v.Hash == "MD4" {
			return Unsafe, "It signs a " + v.Hash + " hash, and those can be forged today.", f.MoveTo
		}
	case v.Family == "AES" && v.Mode == "ecb":
		return Check, "ECB mode encrypts equal blocks to equal output. That is unsafe for data, and fine as a building block inside another method, as in QUIC.", toAES
	case v.Hash == "SHA-1" && f.Verdict == OK:
		return OK, "Still sound in this role, but NIST retires SHA-1 everywhere by the end of 2030.", "the same method with SHA-256"
	case v.Hash == "MD5" && f.Verdict == OK:
		return Unsafe, "MD5 is retired, also in this role.", "the same method with SHA-256"
	}
	return f.Verdict, f.Why, f.MoveTo
}

// ClassicalBits estimates the strength against ordinary computers, following
// NIST SP 800-57 part 1. It returns 0 when the key size is not known.
func (v Variant) ClassicalBits() int {
	switch v.Family {
	case "RSA", "DSA", "DH", "ElGamal":
		switch {
		case v.Bits == 0:
			return 0
		case v.Bits >= 15360:
			return 256
		case v.Bits >= 7680:
			return 192
		case v.Bits >= 3072:
			return 128
		case v.Bits >= 2048:
			return 112
		case v.Bits >= 1024:
			return 80
		default:
			return 56
		}
	case "ECDSA", "ECDH", "EC", "ECMQV", "ECIES":
		return curveBits(v.Curve) / 2
	case "Ed25519", "X25519", "Curve25519", "SM2":
		return 128
	case "Ed448", "X448":
		return 224
	case "AES", "Camellia", "ARIA", "Twofish", "Serpent":
		return v.Bits
	case "SM4":
		return 128
	case "ML-KEM", "ML-DSA":
		return map[string]int{"512": 128, "768": 192, "1024": 256, "44": 128, "65": 192, "87": 256}[v.Set]
	case "SHA-224", "SHA-512/224", "SHA3-224":
		return 112
	case "SHA-256", "SHA-512/256", "SHA3-256", "SM3", "BLAKE2s", "BLAKE3":
		return 128
	case "SHA-384", "SHA3-384":
		return 192
	case "SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool":
		return 256
	}
	return families[v.Family].Bits
}

// QuantumLevel is the NIST post-quantum security category, 1 to 5. Zero means
// a quantum computer breaks it. ok is false when the level is not known.
func (v Variant) QuantumLevel() (level int, ok bool) {
	f := families[v.Family]
	if f.Verdict == Replace {
		return 0, true
	}
	switch v.Family {
	case "AES":
		switch v.Bits {
		case 128:
			return 1, true
		case 192:
			return 3, true
		case 256:
			return 5, true
		}
	case "ML-KEM", "ML-DSA":
		l, ok := map[string]int{"512": 1, "768": 3, "1024": 5, "44": 2, "65": 3, "87": 5}[v.Set]
		return l, ok
	case "SHA-256", "SHA3-256":
		return 2, true
	case "SHA-384", "SHA3-384":
		return 4, true
	}
	return 0, false
}

// ecFamily reports whether the family takes its strength from an elliptic curve.
func ecFamily(family string) bool {
	switch family {
	case "ECDSA", "ECDH", "EC", "ECMQV", "ECIES":
		return true
	}
	return false
}

func curveBits(c string) int {
	switch c {
	case "P-192":
		return 192
	case "P-224":
		return 224
	case "P-256", "secp256k1", "brainpoolP256r1":
		return 256
	case "P-384", "brainpoolP384r1":
		return 384
	case "P-521", "brainpoolP512r1":
		return 512
	}
	return 0
}

// Primitive returns the CycloneDX primitive for this variant.
func (v Variant) Primitive() string {
	switch v.Mode {
	case "gcm", "ccm", "ocb", "eax", "gcm-siv":
		return "ae"
	}
	if v.Family == "RSA" && (v.Use == "signature" || (v.Hash != "" && v.Use != "encryption")) {
		return "signature"
	}
	return families[v.Family].Primitive
}

// Functions returns the CycloneDX crypto functions for this variant.
func (v Variant) Functions() []string {
	switch v.Primitive() {
	case "ae":
		return fnAE
	case "signature":
		return fnSign
	}
	return families[v.Family].Functions
}
