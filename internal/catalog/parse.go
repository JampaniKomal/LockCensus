package catalog

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Parse turns an algorithm name, as programs write it, into a Variant. It
// understands Java names (AES/GCM/NoPadding, SHA256withRSA), Windows CNG names
// (ECDH_P256) and the common spellings (aes-256-gcm). It reports false for
// anything it does not recognise, so callers never have to guess.
func Parse(name string) (Variant, bool) {
	s := strings.ToUpper(strings.TrimSpace(name))
	if s == "" || len(s) > 80 {
		return Variant{}, false
	}
	if v, ok := fixed[s]; ok {
		return v, true
	}
	if v, ok := byOID()[s]; ok {
		return v, true
	}
	if v, ok := parsePBE(s); ok {
		return v, true
	}
	if v, ok := parseSignature(s); ok {
		return v, true
	}
	if h, ok := strings.CutPrefix(s, "HMAC"); ok {
		h = strings.TrimLeft(h, "-_/ ")
		if h == "" {
			return Variant{Family: "HMAC"}, true
		}
		if f, ok := hash(h); ok {
			return Variant{Family: "HMAC", Hash: f}, true
		}
		return Variant{}, false
	}
	if h, ok := strings.CutPrefix(s, "HKDF-"); ok {
		if f, ok := hash(strings.TrimPrefix(h, "HMAC-")); ok {
			return Variant{Family: "HKDF", Hash: f}, true
		}
		return Variant{}, false
	}
	if f, ok := hash(s); ok {
		return Variant{Family: f}, true
	}
	return parseCipher(s)
}

// fixed lists names that need no further parsing.
var fixed = map[string]Variant{
	"RSA": {Family: "RSA"}, "RSASSA-PSS": {Family: "RSA", Use: "signature", Mode: "pss"}, "RSA_SIGN": {Family: "RSA", Use: "signature"},
	"RSA-PSS": {Family: "RSA", Use: "signature", Mode: "pss"}, "RSA-OAEP": {Family: "RSA", Use: "encryption", Mode: "oaep"},
	"DSA": {Family: "DSA"}, "ECDSA": {Family: "ECDSA"}, "SM2": {Family: "SM2"},
	"EC": {Family: "EC"}, "ECDH": {Family: "ECDH"}, "ECDHC": {Family: "ECDH"}, "ECCDH": {Family: "ECDH"}, "ECMQV": {Family: "ECMQV"},
	"DH": {Family: "DH"}, "DIFFIEHELLMAN": {Family: "DH"}, "DIFFIE-HELLMAN": {Family: "DH"}, "ELGAMAL": {Family: "ElGamal"},
	"ECIES": {Family: "ECIES"}, "EDDSA": {Family: "EdDSA"}, "ED25519": {Family: "Ed25519"}, "ED448": {Family: "Ed448"},
	"X25519": {Family: "X25519"}, "X448": {Family: "X448"}, "XDH": {Family: "X25519"}, "CURVE25519": {Family: "Curve25519"},
	"ML-KEM": {Family: "ML-KEM"}, "ML-KEM-512": {Family: "ML-KEM", Set: "512"}, "ML-KEM-768": {Family: "ML-KEM", Set: "768"}, "ML-KEM-1024": {Family: "ML-KEM", Set: "1024"},
	"MLKEM": {Family: "ML-KEM"}, "MLKEM512": {Family: "ML-KEM", Set: "512"}, "MLKEM768": {Family: "ML-KEM", Set: "768"}, "MLKEM1024": {Family: "ML-KEM", Set: "1024"},
	"ML-DSA": {Family: "ML-DSA"}, "ML-DSA-44": {Family: "ML-DSA", Set: "44"}, "ML-DSA-65": {Family: "ML-DSA", Set: "65"}, "ML-DSA-87": {Family: "ML-DSA", Set: "87"},
	"SLH-DSA": {Family: "SLH-DSA"}, "KYBER": {Family: "Kyber"}, "DILITHIUM": {Family: "Dilithium"}, "SPHINCSPLUS": {Family: "SLH-DSA"},
	"FALCON": {Family: "FN-DSA"}, "FN-DSA": {Family: "FN-DSA"}, "LMS": {Family: "LMS"}, "HSS/LMS": {Family: "LMS"}, "XMSS": {Family: "XMSS"},
	"HQC": {Family: "HQC"}, "NTRU": {Family: "NTRU"}, "SNTRUP761": {Family: "NTRU Prime"}, "XTEA": {Family: "XTEA"}, "ZIPCRYPTO": {Family: "ZipCrypto"}, "AEGIS": {Family: "AEGIS"}, "ASCON": {Family: "Ascon"}, "TEA": {Family: "XTEA"}, "SIPHASH": {Family: "SipHash"}, "BIKE": {Family: "BIKE"}, "FRODO": {Family: "FrodoKEM"}, "CMCE": {Family: "Classic McEliece"},
	"SCRYPT": {Family: "scrypt"}, "BCRYPT": {Family: "bcrypt"}, "PBKDF2": {Family: "PBKDF2"}, "HKDF": {Family: "HKDF"},
	"ARGON2": {Family: "Argon2"}, "ARGON2ID": {Family: "Argon2"}, "ARGON2I": {Family: "Argon2"}, "SP800_108_CTR_HMAC": {Family: "SP800-108"},
	"AES-GMAC": {Family: "AES", Mode: "gmac"}, "AES-CMAC": {Family: "AES", Mode: "cmac"}, "AESCMAC": {Family: "AES", Mode: "cmac"},
	"CHACHA20-POLY1305": {Family: "ChaCha20-Poly1305"}, "CHACHA20_POLY1305": {Family: "ChaCha20-Poly1305"}, "CHACHA20POLY1305": {Family: "ChaCha20-Poly1305"},
	"POLY1305": {Family: "Poly1305"}, "SHA1PRNG": {},
	"ECDH_P256": {Family: "ECDH", Curve: "P-256"}, "ECDH_P384": {Family: "ECDH", Curve: "P-384"}, "ECDH_P521": {Family: "ECDH", Curve: "P-521"},
	"ECDSA_P256": {Family: "ECDSA", Curve: "P-256"}, "ECDSA_P384": {Family: "ECDSA", Curve: "P-384"}, "ECDSA_P521": {Family: "ECDSA", Curve: "P-521"},
	// JWT names, RFC 7518.
	"RS256": {Family: "RSA", Hash: "SHA-256"}, "RS384": {Family: "RSA", Hash: "SHA-384"}, "RS512": {Family: "RSA", Hash: "SHA-512"},
	"PS256": {Family: "RSA", Hash: "SHA-256", Mode: "pss"}, "PS384": {Family: "RSA", Hash: "SHA-384", Mode: "pss"}, "PS512": {Family: "RSA", Hash: "SHA-512", Mode: "pss"},
	"ES256": {Family: "ECDSA", Curve: "P-256", Hash: "SHA-256"}, "ES384": {Family: "ECDSA", Curve: "P-384", Hash: "SHA-384"}, "ES512": {Family: "ECDSA", Curve: "P-521", Hash: "SHA-512"},
	"HS256": {Family: "HMAC", Hash: "SHA-256"}, "HS384": {Family: "HMAC", Hash: "SHA-384"}, "HS512": {Family: "HMAC", Hash: "SHA-512"},
}

func init() {
	// SHA1PRNG is a random generator, not a hash the program chose.
	delete(fixed, "SHA1PRNG")
}

var hashes = map[string]string{
	"MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA": "SHA-1", "SHA1": "SHA-1", "SHA-1": "SHA-1",
	"SHA224": "SHA-224", "SHA-224": "SHA-224", "SHA256": "SHA-256", "SHA-256": "SHA-256", "SHA2-256": "SHA-256",
	"SHA384": "SHA-384", "SHA-384": "SHA-384", "SHA512": "SHA-512", "SHA-512": "SHA-512",
	"SHA512/256": "SHA-512/256", "SHA-512/256": "SHA-512/256", "SHA512-256": "SHA-512/256", "SHA512/224": "SHA-512/224", "SHA-512/224": "SHA-512/224",
	"SHA3-224": "SHA3-224", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
	"KECCAK-256": "Keccak", "KECCAK256": "Keccak", "KECCAK": "Keccak", "KECCAK-512": "Keccak",
	"SHAKE128": "SHAKE128", "SHAKE-128": "SHAKE128", "SHAKE256": "SHAKE256", "SHAKE-256": "SHAKE256",
	"RIPEMD160": "RIPEMD-160", "RIPEMD-160": "RIPEMD-160", "RMD160": "RIPEMD-160", "RIPEMD128": "RIPEMD-128", "RIPEMD-128": "RIPEMD-128", "RIPEMD256": "RIPEMD-256", "RIPEMD-256": "RIPEMD-256", "WHIRLPOOL": "Whirlpool", "TIGER": "Tiger",
	"BLAKE2B": "BLAKE2b", "BLAKE2B-256": "BLAKE2b", "BLAKE2B-512": "BLAKE2b", "BLAKE2B512": "BLAKE2b", "BLAKE2S": "BLAKE2s", "BLAKE2S-256": "BLAKE2s", "BLAKE2S256": "BLAKE2s",
	"BLAKE3": "BLAKE3", "SM3": "SM3",
}

func hash(s string) (string, bool) {
	h, ok := hashes[s]
	return h, ok
}

var pbeHash = regexp.MustCompile(`^(?:HMAC)?(MD2|MD5|SHA-?1|SHA-?\d{3}|SHA|RIPEMD160)`)

func parsePBE(s string) (Variant, bool) {
	if h, ok := strings.CutPrefix(s, "PBKDF2WITHHMAC"); ok {
		h, _, _ = strings.Cut(h, "AND8BIT")
		if f, ok := hash(strings.TrimLeft(h, "-_/")); ok {
			return Variant{Family: "PBKDF2", Hash: f}, true
		}
		return Variant{Family: "PBKDF2"}, true
	}
	rest, ok := strings.CutPrefix(s, "PBE")
	if !ok {
		return Variant{}, false
	}
	v := Variant{Family: "PBE"}
	rest, ok = strings.CutPrefix(strings.TrimLeft(rest, "-_"), "WITH")
	if !ok {
		return v, rest == ""
	}
	if strings.HasPrefix(rest, "HMACSHA") {
		// The Java names PBEWithHmacSHA256AndAES_256 are PBES2: PBKDF2 and AES.
		v.Family = "PBKDF2"
	}
	if m := pbeHash.FindStringSubmatch(rest); m != nil {
		v.Hash, _ = hash(m[1])
	}
	_, c, _ := strings.Cut(rest, "AND")
	switch {
	case strings.Contains(c, "AES"):
		v.Cipher = "AES"
	case strings.Contains(c, "DESEDE"), strings.Contains(c, "TRIPLEDES"), strings.Contains(c, "3-KEY"), strings.Contains(c, "2-KEY"):
		v.Cipher = "3DES"
	case strings.Contains(c, "DES"):
		v.Cipher = "DES"
	case strings.Contains(c, "RC2"):
		v.Cipher = "RC2"
	case strings.Contains(c, "RC4"):
		v.Cipher = "RC4"
	case strings.Contains(c, "TWOFISH"):
		v.Cipher = "Twofish"
	case strings.Contains(c, "IDEA"):
		v.Cipher = "IDEA"
	}
	return v, true
}

func parseSignature(s string) (Variant, bool) {
	h, alg, ok := strings.Cut(s, "WITH")
	if !ok {
		return Variant{}, false
	}
	h = strings.TrimRight(h, "-_/ ")
	alg = strings.TrimLeft(alg, "-_/ ")
	v := Variant{}
	switch {
	case strings.HasPrefix(alg, "RSA"):
		v.Family = "RSA"
		if strings.Contains(alg, "PSS") || strings.Contains(alg, "MGF1") { // SHA256withRSA/PSS, SHA256withRSAandMGF1
			v.Mode = "pss"
		}
	case strings.HasPrefix(alg, "ECDSA"), alg == "PLAIN-ECDSA", alg == "CVC-ECDSA", alg == "ECDDSA":
		v.Family = "ECDSA"
	case strings.HasPrefix(alg, "DSA"), alg == "DETDSA":
		v.Family = "DSA"
	case alg == "SM2":
		v.Family = "SM2"
	default:
		return Variant{}, false
	}
	switch {
	case h == "NONE" || h == "RAW":
		if v.Family == "RSA" {
			v.Use = "signature"
		}
	default:
		f, ok := hash(h)
		if !ok {
			return Variant{}, false
		}
		v.Hash = f
	}
	return v, true
}

var (
	ciphers = map[string]string{
		"AES": "AES", "RIJNDAEL": "AES", "AESWRAP": "AES", "DES": "DES", "DESX": "DES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "3DES": "3DES", "TDEA": "3DES", "DES-EDE3": "3DES",
		"3DES_112": "3DES", "DESEDEWRAP": "3DES", "DES3": "3DES",
		"BLOWFISH": "Blowfish", "BF": "Blowfish", "RC2": "RC2", "RC4": "RC4", "ARCFOUR": "RC4", "ARC4": "RC4", "RC5": "RC5", "IDEA": "IDEA", "CAST5": "CAST5", "CAST-128": "CAST5",
		"CAMELLIA": "Camellia", "ARIA": "ARIA", "SEED": "SEED", "SM4": "SM4", "TWOFISH": "Twofish", "SERPENT": "Serpent", "SKIPJACK": "Skipjack",
		"CHACHA20": "ChaCha20", "CHACHA": "ChaCha20", "SALSA20": "Salsa20", "GOST28147": "GOST 28147", "RSA": "RSA", "ELGAMAL": "ElGamal", "ECIES": "ECIES",
	}
	modes      = map[string]bool{"ECB": true, "CBC": true, "CTR": true, "GCM": true, "CCM": true, "CFB": true, "OFB": true, "CTS": true, "XTS": true, "OCB": true, "EAX": true, "CFB8": true, "CFB1": true, "CFB128": true, "KW": true, "KWP": true, "SIV": true, "GCM-SIV": true, "PCBC": true, "WRAP": true}
	keySizes   = map[string]bool{"40": true, "56": true, "64": true, "112": true, "128": true, "168": true, "192": true, "256": true}
	sizedAlone = regexp.MustCompile(`^(AES|CAMELLIA|ARIA)(\d{3})$`)
)

// parseCipher reads "AES/GCM/NoPadding", "AES_256/CBC/PKCS5Padding",
// "aes-256-gcm" and "RSA/ECB/OAEPWithSHA-256AndMGF1Padding".
func parseCipher(s string) (Variant, bool) {
	base, rest, jca := strings.Cut(s, "/")
	v := Variant{}
	if m := sizedAlone.FindStringSubmatch(base); m != nil {
		base = m[1] + "-" + m[2]
	}
	if f, ok := ciphers[base]; ok {
		v.Family = f
	} else {
		parts := strings.FieldsFunc(base, func(r rune) bool { return r == '-' || r == '_' })
		if len(parts) < 2 {
			return Variant{}, false
		}
		f, ok := ciphers[parts[0]]
		if !ok {
			return Variant{}, false
		}
		v.Family = f
		for _, p := range parts[1:] {
			switch {
			case keySizes[p] && v.Bits == 0:
				v.Bits, _ = strconv.Atoi(p)
			case modes[p] && v.Mode == "":
				v.Mode = strings.ToLower(p)
			case p == "EDE3" || p == "EDE":
				v.Family = "3DES"
			default:
				return Variant{}, false
			}
		}
	}
	if base == "AESWRAP" || base == "DESEDEWRAP" {
		v.Mode = "wrap"
	}
	if jca {
		mode, padding, _ := strings.Cut(rest, "/")
		switch {
		case v.Family == "RSA":
			v.Use = "encryption"
			if strings.HasPrefix(padding, "OAEP") {
				v.Mode = "oaep"
			}
		case modes[mode]:
			v.Mode = strings.ToLower(mode)
		case mode == "NONE" || mode == "":
		default:
			return Variant{}, false
		}
	}
	if v.Family == "DES" || v.Family == "3DES" {
		v.Bits = 0 // the size is part of the name
	}
	if v.Mode == "wrap" || v.Mode == "kw" || v.Mode == "kwp" {
		v.Mode = "wrap"
	}
	return v, true
}

// Curve gives curve names one spelling.
func Curve(name string) (string, bool) {
	c, ok := curves[strings.ToLower(strings.TrimSpace(name))]
	return c, ok
}

var curves = map[string]string{
	"secp192r1": "P-192", "prime192v1": "P-192", "p-192": "P-192", "nistp192": "P-192",
	"secp224r1": "P-224", "p-224": "P-224", "nistp224": "P-224",
	"secp256r1": "P-256", "prime256v1": "P-256", "p-256": "P-256", "nistp256": "P-256", "ecdsa_p256": "P-256",
	"secp384r1": "P-384", "p-384": "P-384", "nistp384": "P-384",
	"secp521r1": "P-521", "p-521": "P-521", "nistp521": "P-521",
	"secp256k1": "secp256k1", "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1", "brainpoolp512r1": "brainpoolP512r1",
}

var suite = regexp.MustCompile(`^(?:TLS|SSL)_(?:[A-Z0-9]+_)+(?:WITH_)?[A-Z0-9_]+$`)

// CipherSuite reports whether s is an IANA style TLS cipher suite name.
func CipherSuite(s string) bool {
	return suite.MatchString(s) && (strings.Contains(s, "_WITH_") || strings.HasPrefix(s, "TLS_AES_") || strings.HasPrefix(s, "TLS_CHACHA20_"))
}

// weakSuiteParts are the parts of a cipher suite name that make it unsafe
// today: no encryption, no authentication, export strength, or a retired
// cipher or hash.
var weakSuiteParts = map[string]string{
	"NULL": "no encryption", "ANON": "no check of who is on the other side", "EXPORT": "export strength", "EXPORT1024": "export strength",
	"RC4": "RC4", "RC2": "RC2", "DES": "DES", "DES40": "DES", "3DES": "3DES", "IDEA": "IDEA", "MD5": "MD5",
}

// WeakSuites returns the named cipher suites that are unsafe today, and why.
func WeakSuites(suites []string) (weak, reasons []string) {
	for _, s := range suites {
		bad := false
		for part := range strings.SplitSeq(strings.ToUpper(s), "_") {
			if why, ok := weakSuiteParts[part]; ok {
				bad = true
				if !slices.Contains(reasons, why) {
					reasons = append(reasons, why)
				}
			}
		}
		if bad {
			weak = append(weak, s)
		}
	}
	return weak, reasons
}

// TLSVersion reads the protocol names programs use, such as TLSv1.2.
func TLSVersion(s string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SSL", "TLS", "DEFAULT":
		return "", true
	case "SSLV2":
		return "SSL 2.0", true
	case "SSLV2HELLO":
		// Only the old greeting format. It does not switch SSL 2.0 on.
		return "", false
	case "SSLV3":
		return "SSL 3.0", true
	case "TLSV1", "TLSV1.0":
		return "TLS 1.0", true
	case "TLSV1.1":
		return "TLS 1.1", true
	case "TLSV1.2":
		return "TLS 1.2", true
	case "TLSV1.3":
		return "TLS 1.3", true
	case "DTLS", "DTLSV1.2":
		return "DTLS 1.2", true
	}
	return "", false
}

// uris maps the last part of the XML signature and encryption names (W3C and
// RFC 6931) to plain ones.
var uris = map[string]string{
	"rsa-sha1": "SHA1withRSA", "rsa-sha256": "SHA256withRSA", "rsa-sha384": "SHA384withRSA", "rsa-sha512": "SHA512withRSA", "rsa-md5": "MD5withRSA", "dsa-sha1": "SHA1withDSA",
	"ecdsa-sha1": "SHA1withECDSA", "ecdsa-sha256": "SHA256withECDSA", "ecdsa-sha384": "SHA384withECDSA", "ecdsa-sha512": "SHA512withECDSA",
	"hmac-sha1": "HmacSHA1", "hmac-sha256": "HmacSHA256", "hmac-sha384": "HmacSHA384", "hmac-sha512": "HmacSHA512", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
	"aes128-cbc": "AES-128-CBC", "aes192-cbc": "AES-192-CBC", "aes256-cbc": "AES-256-CBC", "tripledes-cbc": "DES-EDE3-CBC", "aes128-gcm": "AES-128-GCM", "aes256-gcm": "AES-256-GCM",
	"rsa-1_5": "RSA/ECB/PKCS1Padding", "rsa-oaep-mgf1p": "RSA/ECB/OAEPPadding",
}

// ParseAny is Parse plus the web addresses that XML signatures use as names.
func ParseAny(s string) (Variant, bool) {
	if strings.HasPrefix(s, "http://www.w3.org/") {
		_, frag, _ := strings.Cut(s, "#")
		if n, ok := uris[frag]; ok {
			return Parse(n)
		}
		return Variant{}, false
	}
	return Parse(s)
}

// IdentifierName reads the names that Bouncy Castle gives to standard object
// identifiers, such as RC2_CBC, id_aes256_GCM and sha256WithRSAEncryption.
func IdentifierName(field string) (string, bool) {
	n := strings.TrimSuffix(strings.TrimPrefix(field, "id_"), "Encryption")
	n = strings.NewReplacer("des_EDE3_CBC", "DES-EDE3-CBC", "ecdsa_with_", "", "id_", "").Replace(n)
	if strings.HasPrefix(field, "ecdsa_with_") {
		n += "withECDSA"
	}
	for _, try := range []string{n, strings.ReplaceAll(n, "_", "-")} {
		if _, ok := Parse(try); ok {
			return try, true
		}
	}
	return "", false
}
