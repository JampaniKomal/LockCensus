package catalog

import (
	"strings"
	"sync"
)

// OID returns the object identifier for a variant, or "" when the standard
// needs a detail (such as the key size) that the file did not reveal.
func (v Variant) OID() string {
	key := v.Family
	switch v.Family {
	case "AES":
		if v.Bits == 0 || v.Mode == "" {
			return ""
		}
		base := map[int]int{128: 0, 192: 20, 256: 40}
		arc := map[string]int{"ecb": 1, "cbc": 2, "ofb": 3, "cfb": 4, "wrap": 5, "gcm": 6, "ccm": 7}
		b, ok1 := base[v.Bits]
		a, ok2 := arc[v.Mode]
		if !ok1 || !ok2 {
			return ""
		}
		return "2.16.840.1.101.3.4.1." + itoa(b+a)
	case "3DES", "DES", "RC2":
		if v.Mode != "" && v.Mode != "cbc" || v.Mode == "" {
			return ""
		}
	case "RSA", "DSA", "ECDSA", "HMAC":
		// RSA-PSS has one identifier. The hash goes into its parameters.
		if v.Family == "RSA" && v.Mode == "pss" {
			return oids["RSA-PSS"]
		}
		if v.Family == "RSA" && v.Mode == "oaep" {
			return oids["RSA-OAEP"]
		}
		if v.Hash != "" {
			return oids[v.Family+"+"+v.Hash]
		}
	case "ML-KEM", "ML-DSA":
		key += "-" + v.Set
	}
	return oids[key]
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

var oids = map[string]string{
	"RSA": "1.2.840.113549.1.1.1", "RSA-OAEP": "1.2.840.113549.1.1.7", "RSA-PSS": "1.2.840.113549.1.1.10", "RSA+MD5": "1.2.840.113549.1.1.4", "RSA+SHA-1": "1.2.840.113549.1.1.5", "RSA+SHA-224": "1.2.840.113549.1.1.14",
	"RSA+SHA-256": "1.2.840.113549.1.1.11", "RSA+SHA-384": "1.2.840.113549.1.1.12", "RSA+SHA-512": "1.2.840.113549.1.1.13",
	"EC": "1.2.840.10045.2.1", "ECDSA": "1.2.840.10045.2.1", "ECDSA+SHA-1": "1.2.840.10045.4.1", "ECDSA+SHA-224": "1.2.840.10045.4.3.1",
	"ECDSA+SHA-256": "1.2.840.10045.4.3.2", "ECDSA+SHA-384": "1.2.840.10045.4.3.3", "ECDSA+SHA-512": "1.2.840.10045.4.3.4",
	"DSA": "1.2.840.10040.4.1", "DSA+SHA-1": "1.2.840.10040.4.3", "DSA+SHA-256": "2.16.840.1.101.3.4.3.2",
	"DH": "1.2.840.113549.1.3.1", "ECDH": "1.3.132.1.12",
	"X25519": "1.3.101.110", "X448": "1.3.101.111", "Ed25519": "1.3.101.112", "Ed448": "1.3.101.113",
	"MD2": "1.2.840.113549.2.2", "MD4": "1.2.840.113549.2.4", "MD5": "1.2.840.113549.2.5", "SHA-1": "1.3.14.3.2.26",
	"SHA-256": "2.16.840.1.101.3.4.2.1", "SHA-384": "2.16.840.1.101.3.4.2.2", "SHA-512": "2.16.840.1.101.3.4.2.3", "SHA-224": "2.16.840.1.101.3.4.2.4",
	"SHA-512/224": "2.16.840.1.101.3.4.2.5", "SHA-512/256": "2.16.840.1.101.3.4.2.6",
	"SHA3-224": "2.16.840.1.101.3.4.2.7", "SHA3-256": "2.16.840.1.101.3.4.2.8", "SHA3-384": "2.16.840.1.101.3.4.2.9", "SHA3-512": "2.16.840.1.101.3.4.2.10",
	"SHAKE128": "2.16.840.1.101.3.4.2.11", "SHAKE256": "2.16.840.1.101.3.4.2.12", "RIPEMD-160": "1.3.36.3.2.1",
	"HMAC+SHA-1": "1.2.840.113549.2.7", "HMAC+SHA-224": "1.2.840.113549.2.8", "HMAC+SHA-256": "1.2.840.113549.2.9", "HMAC+SHA-384": "1.2.840.113549.2.10", "HMAC+SHA-512": "1.2.840.113549.2.11",
	"DES": "1.3.14.3.2.7", "3DES": "1.2.840.113549.3.7", "RC2": "1.2.840.113549.3.2", "RC4": "1.2.840.113549.3.4",
	"PBKDF2": "1.2.840.113549.1.5.12", "scrypt": "1.3.6.1.4.1.11591.4.11", "ChaCha20-Poly1305": "1.2.840.113549.1.9.16.3.18",
	"ML-KEM-512": "2.16.840.1.101.3.4.4.1", "ML-KEM-768": "2.16.840.1.101.3.4.4.2", "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
	"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
	"SM2": "1.2.156.10197.1.301", "SM3": "1.2.156.10197.1.401",
}

// byOID finds an algorithm by its object identifier, which some programs use
// in place of a name.
var byOID = sync.OnceValue(func() map[string]Variant {
	out := map[string]Variant{}
	for name, oid := range oids {
		family, hash, _ := strings.Cut(name, "+")
		v := Variant{Family: family, Hash: hash}
		switch name {
		case "RSA-PSS":
			v = Variant{Family: "RSA", Use: "signature", Mode: "pss"}
		case "RSA-OAEP":
			v = Variant{Family: "RSA", Use: "encryption", Mode: "oaep"}
		}
		for _, f := range []string{"ML-KEM", "ML-DSA"} {
			if set, ok := strings.CutPrefix(name, f+"-"); ok {
				v = Variant{Family: f, Set: set}
			}
		}
		if old, taken := out[oid]; !taken || len(v.Name()) < len(old.Name()) {
			out[oid] = v
		}
	}
	for bits, base := range map[int]int{128: 0, 192: 20, 256: 40} {
		for mode, arc := range map[string]int{"ecb": 1, "cbc": 2, "ofb": 3, "cfb": 4, "wrap": 5, "gcm": 6, "ccm": 7} {
			out["2.16.840.1.101.3.4.1."+itoa(base+arc)] = Variant{Family: "AES", Bits: bits, Mode: mode}
		}
	}
	return out
})
