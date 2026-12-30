// Package keys finds certificates, private keys and keystores that are lying in
// a software package. It never puts key material into its results.
package keys

import (
	"crypto/dsa" //nolint:staticcheck // old certificates still hold DSA keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"path"
	"strings"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
)

// Certificate describes one certificate.
type Certificate struct {
	File        string          `json:"file"`
	Subject     string          `json:"subject"`
	Issuer      string          `json:"issuer"`
	NotBefore   time.Time       `json:"notBefore"`
	NotAfter    time.Time       `json:"notAfter"`
	Key         catalog.Variant `json:"key"`
	Signature   catalog.Variant `json:"signature"`
	Purpose     string          `json:"purpose,omitempty"`
	Fingerprint string          `json:"sha256"`
	Count       int             `json:"count,omitempty"` // for a trust store: how many are inside
}

const signer = "signs this file"

// Signs says whether the certificate is the publisher's signature on a program.
func (c Certificate) Signs() bool { return c.Purpose == signer }

// Owner is the short name of whom the certificate belongs to.
func (c Certificate) Owner() string {
	for part := range strings.SplitSeq(strings.ReplaceAll(c.Subject, `\,`, "\x00"), ",") {
		if name, ok := strings.CutPrefix(part, "CN="); ok {
			return strings.ReplaceAll(name, "\x00", ",")
		}
	}
	return c.Subject
}

// Key describes a private key or a keystore. It holds no secret.
type Key struct {
	File      string          `json:"file"`
	Kind      string          `json:"kind"` // "private key", "encrypted private key", "keystore"
	Algorithm catalog.Variant `json:"algorithm"`
	Known     bool            `json:"known"` // whether the algorithm could be read
	Note      string          `json:"note,omitempty"`
}

// trustStore is the number of certificates from which a file is treated as a
// list of trusted authorities, not as the vendor's own certificates.
const trustStore = 15

// Scan looks for certificates and keys in one file.
func Scan(file string, b []byte) (certs []Certificate, keys []Key) {
	add := func(c *x509.Certificate) { certs = append(certs, describe(file, c)) }
	for block := range blocks(b) {
		switch {
		case strings.HasSuffix(block.Type, "CERTIFICATE"):
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				add(c)
			}
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			keys = append(keys, privateKey(file, block))
		case block.Type == "PKCS7":
			for _, c := range PKCS7(block.Bytes) {
				add(c)
			}
		}
	}
	switch strings.ToLower(path.Ext(file)) {
	case ".cer", ".crt", ".der":
		if c, err := x509.ParseCertificate(b); err == nil {
			add(c)
		}
	case ".p7b", ".p7c":
		for _, c := range PKCS7(b) {
			add(c)
		}
	case ".pfx", ".p12":
		keys = append(keys, Key{File: file, Kind: "keystore", Note: "PKCS #12, protected by a password"})
	case ".snk":
		if bits, ok := strongName(b); ok {
			keys = append(keys, Key{File: file, Kind: "private key", Algorithm: catalog.Variant{Family: "RSA", Bits: bits}, Known: true, Note: ".NET strong-name key"})
		}
	}
	if len(b) > 12 {
		switch binary.BigEndian.Uint32(b) {
		case 0xFEEDFEED, 0xCECECECE:
			c, k := javaStore(file, b)
			certs, keys = append(certs, c...), append(keys, k...)
		}
	}
	return summarise(certs), keys
}

func summarise(certs []Certificate) []Certificate {
	if len(certs) < trustStore {
		return certs
	}
	// A list of trusted authorities would drown everything else.
	c := certs[0]
	return []Certificate{{File: c.File, Subject: "trust store", Issuer: "various", Purpose: "list of trusted authorities", Count: len(certs), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Key: catalog.Variant{Family: "RSA"}}}
}

func privateKey(file string, block *pem.Block) Key {
	k := Key{File: file, Kind: "private key"}
	if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		k.Kind = "encrypted private key"
		return k
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "DSA PRIVATE KEY":
		k.Algorithm, k.Known = catalog.Variant{Family: "DSA"}, true
		return k
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		k.Note = strings.ToLower(block.Type)
		return k
	}
	if err != nil {
		k.Note = "damaged, or not a real key"
		return k
	}
	if s, ok := key.(interface{ Public() any }); ok {
		k.Algorithm, k.Known = publicKey(s.Public())
	} else {
		switch p := key.(type) {
		case *rsa.PrivateKey:
			k.Algorithm, k.Known = publicKey(&p.PublicKey)
		case *ecdsa.PrivateKey:
			k.Algorithm, k.Known = publicKey(&p.PublicKey)
		case ed25519.PrivateKey:
			k.Algorithm, k.Known = catalog.Variant{Family: "Ed25519"}, true
		}
	}
	return k
}

func publicKey(p any) (catalog.Variant, bool) {
	switch k := p.(type) {
	case *rsa.PublicKey:
		return catalog.Variant{Family: "RSA", Bits: k.N.BitLen()}, true
	case *ecdsa.PublicKey:
		return catalog.Variant{Family: "EC", Curve: k.Params().Name}, true
	case ed25519.PublicKey:
		return catalog.Variant{Family: "Ed25519"}, true
	case *dsa.PublicKey:
		return catalog.Variant{Family: "DSA", Bits: k.P.BitLen()}, true
	}
	return catalog.Variant{}, false
}

var signatures = map[x509.SignatureAlgorithm]string{
	x509.MD2WithRSA: "MD2withRSA", x509.MD5WithRSA: "MD5withRSA", x509.SHA1WithRSA: "SHA1withRSA", x509.SHA256WithRSA: "SHA256withRSA", x509.SHA384WithRSA: "SHA384withRSA", x509.SHA512WithRSA: "SHA512withRSA",
	x509.SHA256WithRSAPSS: "SHA256withRSA/PSS", x509.SHA384WithRSAPSS: "SHA384withRSA/PSS", x509.SHA512WithRSAPSS: "SHA512withRSA/PSS", x509.DSAWithSHA1: "SHA1withDSA", x509.DSAWithSHA256: "SHA256withDSA",
	x509.ECDSAWithSHA1: "SHA1withECDSA", x509.ECDSAWithSHA256: "SHA256withECDSA", x509.ECDSAWithSHA384: "SHA384withECDSA", x509.ECDSAWithSHA512: "SHA512withECDSA", x509.PureEd25519: "Ed25519",
}

func describe(file string, c *x509.Certificate) Certificate {
	sum := sha256.Sum256(c.Raw)
	out := Certificate{File: file, Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: hex.EncodeToString(sum[:])}
	out.Key, _ = publicKey(c.PublicKey)
	out.Signature, _ = catalog.Parse(signatures[c.SignatureAlgorithm])
	return out
}

// Signers returns the certificate that signed a program, which is the first
// one that is not an authority.
func Signers(file string, pkcs7 []byte) []Certificate {
	for _, c := range PKCS7(pkcs7) {
		if !c.IsCA {
			d := describe(file, c)
			d.Purpose = signer
			return []Certificate{d}
		}
	}
	return nil
}

// PKCS7 takes the certificates out of a PKCS #7 signature.
func PKCS7(b []byte) []*x509.Certificate {
	var outer struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(b, &outer); err != nil {
		return nil
	}
	var signed struct {
		Version      int
		Digests      asn1.RawValue
		Content      asn1.RawValue
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &signed); err != nil {
		return nil
	}
	var out []*x509.Certificate
	for rest := signed.Certificates.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			break
		}
		if c, err := x509.ParseCertificate(raw.FullBytes); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// strongName reads the key size of a .NET signing key pair.
func strongName(b []byte) (int, bool) {
	if len(b) < 20 || b[0] != 0x07 || string(b[8:12]) != "RSA2" {
		return 0, false
	}
	return int(binary.LittleEndian.Uint32(b[12:])), true
}

// javaStore reads the public part of a JKS or JCEKS keystore. The certificates
// inside are not encrypted, so this needs no password.
func javaStore(file string, b []byte) (certs []Certificate, keys []Key) {
	defer func() { _ = recover() }() // a damaged store gives what was read so far
	kind := "JKS"
	if binary.BigEndian.Uint32(b) == 0xCECECECE {
		kind = "JCEKS"
	}
	p := 4
	u4 := func() int { p += 4; return int(binary.BigEndian.Uint32(b[p-4:])) }
	utf := func() string {
		n := int(binary.BigEndian.Uint16(b[p:]))
		p += 2 + n
		return string(b[p-n : p])
	}
	take := func(n int) []byte { p += n; return b[p-n : p] }
	cert := func() *x509.Certificate {
		utf() // type
		c, _ := x509.ParseCertificate(take(u4()))
		return c
	}
	u4() // version
	for range u4() {
		tag := u4()
		utf()   // alias
		take(8) // date
		switch tag {
		case 1:
			take(u4()) // the encrypted key
			k := Key{File: file, Kind: "keystore", Note: kind + " keystore holding a private key"}
			for i := range u4() {
				if c := cert(); c != nil && i == 0 {
					k.Algorithm, k.Known = publicKey(c.PublicKey)
					certs = append(certs, describe(file, c))
				}
			}
			keys = append(keys, k)
		case 2:
			if c := cert(); c != nil {
				certs = append(certs, describe(file, c))
			}
		default: // a secret key, stored as a Java object that has no length
			keys = append(keys, Key{File: file, Kind: "keystore", Note: kind + " keystore holding a secret key"})
			return certs, keys
		}
	}
	return certs, keys
}
