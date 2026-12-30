package catalog

import (
	"regexp"
	"strings"
)

// bouncy maps Bouncy Castle class names to algorithms. The Java and the .NET
// editions share these names, apart from upper and lower case.
var bouncy = map[string]Variant{
	"aesengine": {Family: "AES"}, "aesfastengine": {Family: "AES"}, "aeslightengine": {Family: "AES"}, "rijndaelengine": {Family: "AES"}, "aeswrapengine": {Family: "AES", Mode: "wrap"},
	"desengine": {Family: "DES"}, "desedeengine": {Family: "3DES"}, "desedewrapengine": {Family: "3DES", Mode: "wrap"}, "blowfishengine": {Family: "Blowfish"},
	"rc2engine": {Family: "RC2"}, "rc4engine": {Family: "RC4"}, "ideaengine": {Family: "IDEA"}, "cast5engine": {Family: "CAST5"}, "rc564engine": {Family: "RC5"}, "rc532engine": {Family: "RC5"},
	"camelliaengine": {Family: "Camellia"}, "ariaengine": {Family: "ARIA"}, "seedengine": {Family: "SEED"}, "sm4engine": {Family: "SM4"}, "twofishengine": {Family: "Twofish"},
	"serpentengine": {Family: "Serpent"}, "skipjackengine": {Family: "Skipjack"}, "gost28147engine": {Family: "GOST 28147"},
	"chachaengine": {Family: "ChaCha20"}, "chacha7539engine": {Family: "ChaCha20"}, "salsa20engine": {Family: "Salsa20"}, "chacha20poly1305": {Family: "ChaCha20-Poly1305"},
	"rsaengine": {Family: "RSA"}, "rsablindedengine": {Family: "RSA"}, "elgamalengine": {Family: "ElGamal"}, "sm2engine": {Family: "SM2"}, "iesengine": {Family: "ECIES"},

	"md2digest": {Family: "MD2"}, "md4digest": {Family: "MD4"}, "md5digest": {Family: "MD5"}, "sha1digest": {Family: "SHA-1"}, "sha224digest": {Family: "SHA-224"},
	"sha256digest": {Family: "SHA-256"}, "sha384digest": {Family: "SHA-384"}, "sha512digest": {Family: "SHA-512"}, "sha512tdigest": {Family: "SHA-512/256"},
	"keccakdigest": {Family: "Keccak"}, "ripemd160digest": {Family: "RIPEMD-160"}, "whirlpooldigest": {Family: "Whirlpool"}, "tigerdigest": {Family: "Tiger"},
	"sm3digest": {Family: "SM3"}, "blake2bdigest": {Family: "BLAKE2b"}, "blake2sdigest": {Family: "BLAKE2s"}, "blake3digest": {Family: "BLAKE3"}, "shakedigest": {Family: "SHAKE256"},

	"rsadigestsigner": {Family: "RSA", Use: "signature"}, "psssigner": {Family: "RSA", Use: "signature", Mode: "pss"}, "genericsigner": {Family: "RSA", Use: "signature"},
	"ecdsasigner": {Family: "ECDSA"}, "dsasigner": {Family: "DSA"}, "ed25519signer": {Family: "Ed25519"}, "ed448signer": {Family: "Ed448"}, "sm2signer": {Family: "SM2"},
	"ecdhbasicagreement": {Family: "ECDH"}, "ecdhcbasicagreement": {Family: "ECDH"}, "dhbasicagreement": {Family: "DH"}, "dhagreement": {Family: "DH"},
	"x25519agreement": {Family: "X25519"}, "x448agreement": {Family: "X448"}, "ecmqvbasicagreement": {Family: "ECMQV"},

	// Static classes in Math.EC.Rfc7748 and Rfc8032.
	"ed25519": {Family: "Ed25519"}, "ed448": {Family: "Ed448"}, "x25519": {Family: "X25519"}, "x448": {Family: "X448"},

	"hmac": {Family: "HMAC"}, "cmac": {Family: "CMAC"}, "poly1305": {Family: "Poly1305"}, "gmac": {Family: "GMAC"},
	"rsakeypairgenerator": {Family: "RSA"}, "eckeypairgenerator": {Family: "EC"}, "dhkeypairgenerator": {Family: "DH"}, "dsakeypairgenerator": {Family: "DSA"},
	"ed25519keypairgenerator": {Family: "Ed25519"}, "x25519keypairgenerator": {Family: "X25519"},
	"pkcs5s2parametersgenerator": {Family: "PBKDF2"}, "pkcs5s1parametersgenerator": {Family: "PBKDF1"}, "pkcs12parametersgenerator": {Family: "PBE"},
	"hkdfbytesgenerator": {Family: "HKDF"}, "scrypt": {Family: "scrypt"}, "bcrypt": {Family: "bcrypt"}, "openbsdbcrypt": {Family: "bcrypt"}, "argon2bytesgenerator": {Family: "Argon2"},

	"mlkemgenerator": {Family: "ML-KEM"}, "mlkemextractor": {Family: "ML-KEM"}, "mlkemkeypairgenerator": {Family: "ML-KEM"}, "mldsasigner": {Family: "ML-DSA"}, "mldsakeypairgenerator": {Family: "ML-DSA"},
	"slhdsasigner": {Family: "SLH-DSA"}, "kyberkemgenerator": {Family: "Kyber"}, "kyberkeypairgenerator": {Family: "Kyber"}, "dilithiumsigner": {Family: "Dilithium"},
	"xmsssigner": {Family: "XMSS"}, "lmssigner": {Family: "LMS"}, "falconsigner": {Family: "FN-DSA"}, "sntruprimekeypairgenerator": {Family: "NTRU Prime"}, "sntruprimekemgenerator": {Family: "NTRU Prime"}, "sntruprimekemextractor": {Family: "NTRU Prime"},
	"ntrukeypairgenerator": {Family: "NTRU"}, "hqckeypairgenerator": {Family: "HQC"}, "frodokeypairgenerator": {Family: "FrodoKEM"}, "cmcekeypairgenerator": {Family: "Classic McEliece"}, "bikekeypairgenerator": {Family: "BIKE"},
}

var bouncyPackage = regexp.MustCompile(`(?i)(^|\.)org\.bouncycastle\.(crypto|pqc|math\.ec\.rfc(7748|8032))\.`)

// BouncyClass maps a full Bouncy Castle class name to an algorithm. Copies that
// a vendor moved into its own package still match.
func BouncyClass(name string) (Variant, bool) {
	if !bouncyPackage.MatchString(name) {
		return Variant{}, false
	}
	v, ok := bouncy[strings.ToLower(name[strings.LastIndexByte(name, '.')+1:])]
	return v, ok
}

// library lists packages that implement or wrap cryptography. Code inside them
// calls algorithms on someone else's behalf, so it does not count as use.
var library = regexp.MustCompile(`(?i)(^|\.)(` + strings.Join([]string{
	`org\.bouncycastle`, `org\.spongycastle`, `org\.conscrypt`, `com\.google\.crypto\.tink`, `org\.jasypt`, `com\.nimbusds\.jose`, `io\.jsonwebtoken`,
	`com\.auth0\.jwt`, `org\.jose4j`, `org\.apache\.xml\.security`, `org\.apache\.wss4j`, `org\.apache\.commons\.codec`, `org\.apache\.commons\.crypto`,
	`com\.google\.common\.hash`, `org\.mindrot\.jbcrypt`, `org\.springframework\.security\.crypto`, `org\.wildfly\.security`, `at\.favre\.lib`,
	`com\.jcraft\.jsch`, `org\.apache\.sshd`, `net\.schmizz\.sshj`, `com\.hierynomus\.sshj`, `com\.sun\.crypto`, `sun\.security`, `com\.sun\.net\.ssl`, `sun\.net\.www`, `iaik`, `com\.rsa\.(jsafe|cryptoj)`,
	`System\.Security\.Cryptography`, `Internal\.Cryptography`, `Interop\.(BCrypt|NCrypt|Crypt32)`, `System\.Net\.Security`, `System\.IdentityModel`, `Microsoft\.IdentityModel`,
	`NSec\.Cryptography`, `Sodium`, `BCrypt\.Net`, `Renci\.SshNet`, `Jose`, `JWT`, `Konscious\.Security\.Cryptography`, `Microsoft\.AspNetCore\.(DataProtection|Cryptography)`, `CryptSharp`,
}, `|`) + `)(\.|$)`)

// CryptoLibrary reports whether a class belongs to a crypto library.
func CryptoLibrary(class string) bool { return library.MatchString(class) }

// platform lists the Java and .NET runtimes. A program that brings its own
// runtime along does not use everything the runtime can do.
var platform = regexp.MustCompile(`^(java|javax|jdk|sun|com\.sun|org\.(ietf\.jgss|jcp)|System|Internal|Interop|MS|mscorlib|Windows|Microsoft\.(Win32|CSharp|VisualBasic|NETCore|AspNetCore|Extensions|CodeAnalysis))(\.|$)`)

// Platform reports whether a class belongs to the Java or .NET runtime.
func Platform(class string) bool { return platform.MatchString(class) }

// TLSVerdict says what to do about a TLS version.
func TLSVerdict(version string) (Verdict, string, string) {
	switch version {
	case "SSL 2.0", "SSL 3.0":
		return Unsafe, "Broken for years. It must not be switched on.", "TLS 1.3"
	case "TLS 1.0", "TLS 1.1":
		return Unsafe, "Retired by the internet standards body in 2021 (RFC 8996).", "TLS 1.3"
	case "TLS 1.2":
		return Replace, "Safe today when set up well, but its key exchange has no quantum-safe option.", "TLS 1.3 with an ML-KEM hybrid key exchange"
	case "TLS 1.3":
		return Check, "Safe today. Against quantum computers it depends on whether both sides choose an ML-KEM hybrid key exchange.", "an ML-KEM hybrid key exchange, such as X25519MLKEM768"
	}
	return Check, "The program leaves the TLS version to its library or to Windows.", "TLS 1.3 with an ML-KEM hybrid key exchange"
}
