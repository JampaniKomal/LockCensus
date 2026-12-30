package catalog

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	tests := map[string]string{
		"AES":                                   "AES",
		"AES/GCM/NoPadding":                     "AES-GCM",
		"aes-256-gcm":                           "AES-256-GCM",
		"AES_256/CBC/PKCS5Padding":              "AES-256-CBC",
		"AES256":                                "AES-256",
		"AESWrap":                               "AES-WRAP",
		"DESede/CBC/PKCS5Padding":               "3DES-CBC",
		"DES-EDE3-CBC":                          "3DES-CBC",
		"RC4":                                   "RC4",
		"ARCFOUR":                               "RC4",
		"SHA-256":                               "SHA-256",
		"sha1":                                  "SHA-1",
		"SHA":                                   "SHA-1",
		"SHA3-512":                              "SHA3-512",
		"SHA256withRSA":                         "RSA with SHA-256",
		"SHA512WITHRSAANDMGF1":                  "RSA-PSS with SHA-512",
		"SHA256withRSA/PSS":                     "RSA-PSS with SHA-256",
		"RSASSA-PSS":                            "RSA-PSS signature",
		"PS256":                                 "RSA-PSS with SHA-256",
		"NONEwithRSA":                           "RSA signature",
		"SHA384withECDSA":                       "ECDSA with SHA-384",
		"SHA1withDSA":                           "DSA with SHA-1",
		"HmacSHA256":                            "HMAC-SHA-256",
		"PBKDF2WithHmacSHA1":                    "PBKDF2-HMAC-SHA-1",
		"PBEWithMD5AndDES":                      "PBE with MD5 and DES",
		"PBEWITHSHA256AND256BITAES-CBC-BC":      "PBE with SHA-256 and AES",
		"PBEWithHmacSHA256AndAES_256":           "PBKDF2-HMAC-SHA-256",
		"RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "RSA-OAEP encryption",
		"RSA/ECB/PKCS1Padding":                  "RSA encryption",
		"ECDH_P256":                             "ECDH-P-256",
		"ML-KEM-768":                            "ML-KEM-768",
		"ChaCha20-Poly1305":                     "ChaCha20-Poly1305",
		"RS256":                                 "RSA with SHA-256",
	}
	for in, want := range tests {
		v, ok := Parse(in)
		if !ok {
			t.Errorf("Parse(%q) did not recognise the name", in)
			continue
		}
		if got := v.Name(); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseRejectsOtherText(t *testing.T) {
	for _, in := range []string{"", "hello", "AES is great", "RSAKey", "SHA1PRNG", "X.509", "PKCS12", "JKS", "NativePRNG", "UTF-8", "SunX509", "AES/FOO/BAR", "DESK", "aes-256-foo"} {
		if v, ok := Parse(in); ok {
			t.Errorf("Parse(%q) = %q, want no match", in, v.Name())
		}
	}
}

func TestVerdict(t *testing.T) {
	tests := []struct {
		v    Variant
		want Verdict
	}{
		{Variant{Family: "RSA"}, Replace},
		{Variant{Family: "RSA", Bits: 1024}, Unsafe},
		{Variant{Family: "RSA", Bits: 4096}, Replace},
		{Variant{Family: "RSA", Hash: "SHA-1"}, Unsafe},
		{Variant{Family: "ECDSA", Hash: "SHA-256"}, Replace},
		{Variant{Family: "AES", Mode: "gcm"}, OK},
		{Variant{Family: "AES", Mode: "ecb"}, Check},
		{Variant{Family: "HMAC", Hash: "SHA-1"}, OK},
		{Variant{Family: "HMAC", Hash: "MD5"}, Unsafe},
		{Variant{Family: "MD5"}, Unsafe},
		{Variant{Family: "ML-KEM", Set: "768"}, QuantumSafe},
		{Variant{Family: "MD2"}, Unsafe},
		{Variant{Family: "ECDSA", Curve: "P-192", Hash: "SHA-256"}, Unsafe},
		{Variant{Family: "ECDH", Curve: "P-192"}, Unsafe},
		{Variant{Family: "EC", Curve: "P-224"}, Replace},
		{Variant{Family: "ECDSA", Curve: "P-256"}, Replace},
		{Variant{Family: "RSA", Mode: "pss", Hash: "SHA-256"}, Replace},
	}
	for _, tt := range tests {
		got, why, _ := tt.v.Verdict()
		if got != tt.want {
			t.Errorf("%s: verdict %q, want %q", tt.v.Name(), got, tt.want)
		}
		if why == "" {
			t.Errorf("%s: no reason given", tt.v.Name())
		}
	}
}

// Every name Parse can produce must have facts behind it.
func TestEveryNameHasFacts(t *testing.T) {
	check := func(v Variant) {
		for _, f := range v.Families() {
			if _, ok := Lookup(f); !ok {
				t.Errorf("no catalogue row for %q", f)
			}
		}
	}
	for _, v := range fixed {
		check(v)
	}
	for _, h := range hashes {
		check(Variant{Family: h})
	}
	for _, c := range ciphers {
		check(Variant{Family: c})
	}
}

func TestOID(t *testing.T) {
	// The first two are the examples CERT-In prints in its guidelines.
	tests := map[string]string{
		"AES_128/GCM/NoPadding": "2.16.840.1.101.3.4.1.6",
		"SHA512withRSA":         "1.2.840.113549.1.1.13",
		"aes-256-cbc":           "2.16.840.1.101.3.4.1.42",
		"AES":                   "",
		"SHA-256":               "2.16.840.1.101.3.4.2.1",
		"ML-DSA-65":             "2.16.840.1.101.3.4.3.18",
		// RFC 8017 appendix C: PSS has one identifier, whatever the hash.
		"SHA256withRSA/PSS": "1.2.840.113549.1.1.10",
		"PS512":             "1.2.840.113549.1.1.10",
		"RSA-OAEP":          "1.2.840.113549.1.1.7",
		"SHA256withRSA":     "1.2.840.113549.1.1.11",
	}
	for in, want := range tests {
		v, _ := Parse(in)
		if got := v.OID(); got != want {
			t.Errorf("OID(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestCipherSuite(t *testing.T) {
	for s, want := range map[string]bool{
		"TLS_RSA_WITH_AES_128_CBC_SHA": true, "TLS_AES_256_GCM_SHA384": true, "SSL_RSA_WITH_RC4_128_MD5": true,
		"TLS_VERSION": false, "TLS_CLIENT_AUTH": false, "SSL_CTX_NEW": false,
	} {
		if CipherSuite(s) != want {
			t.Errorf("CipherSuite(%q) = %v", s, !want)
		}
	}
}

// MD2 is retired, but it cannot be broken "in seconds" like MD5. The reason
// shown to the reader must not say so.
func TestMD2Reason(t *testing.T) {
	_, why, _ := Variant{Family: "MD2"}.Verdict()
	if why == "" || why == families["MD5"].Why {
		t.Errorf("MD2 reason = %q, want its own", why)
	}
}

func TestOIDRoundTrip(t *testing.T) {
	for _, oid := range []string{"1.2.840.113549.1.1.10", "1.2.840.113549.1.1.7"} {
		v, ok := Parse(oid)
		if !ok {
			t.Fatalf("Parse(%s) did not recognise the identifier", oid)
		}
		if got := v.OID(); got != oid {
			t.Errorf("Parse(%s).OID() = %s", oid, got)
		}
	}
}

func TestTLSVersion(t *testing.T) {
	for in, want := range map[string]string{"TLSv1.2": "TLS 1.2", "SSLv3": "SSL 3.0", "SSLv2": "SSL 2.0"} {
		if got, ok := TLSVersion(in); !ok || got != want {
			t.Errorf("TLSVersion(%q) = %q, %v", in, got, ok)
		}
	}
	// SSLv2Hello only allows the old greeting. It does not switch SSL 2.0 on,
	// whatever the spelling.
	for _, in := range []string{"SSLv2Hello", "SSLV2HELLO", "sslv2hello"} {
		if got, ok := TLSVersion(in); ok {
			t.Errorf("TLSVersion(%q) = %q, want no match", in, got)
		}
	}
}

func TestWeakSuites(t *testing.T) {
	weak, reasons := WeakSuites([]string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA",
		"SSL_RSA_WITH_RC4_128_MD5", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_NULL_SHA256", "SSL_RSA_EXPORT_WITH_DES40_CBC_SHA",
	})
	if want := []string{"SSL_RSA_WITH_RC4_128_MD5", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_NULL_SHA256", "SSL_RSA_EXPORT_WITH_DES40_CBC_SHA"}; !slices.Equal(weak, want) {
		t.Errorf("weak = %q, want %q", weak, want)
	}
	if !slices.Contains(reasons, "RC4") || !slices.Contains(reasons, "no encryption") {
		t.Errorf("reasons = %q", reasons)
	}
}
