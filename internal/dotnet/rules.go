package dotnet

import (
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

const crypto = "System.Security.Cryptography."

// kind describes a .NET class that stands for one algorithm.
type kind struct {
	v    catalog.Variant
	role model.Role
}

// classes maps class names, without their Managed, Cng and similar endings, to
// algorithms.
var classes = map[string]kind{
	"Aes": {catalog.Variant{Family: "AES"}, model.RoleCipher}, "Rijndael": {catalog.Variant{Family: "AES"}, model.RoleCipher},
	"AesGcm": {catalog.Variant{Family: "AES", Mode: "gcm"}, model.RoleCipher}, "AesCcm": {catalog.Variant{Family: "AES", Mode: "ccm"}, model.RoleCipher},
	"TripleDES": {catalog.Variant{Family: "3DES"}, model.RoleCipher}, "DES": {catalog.Variant{Family: "DES"}, model.RoleCipher}, "RC2": {catalog.Variant{Family: "RC2"}, model.RoleCipher},
	"ChaCha20Poly1305": {catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher},
	"MD5":              {catalog.Variant{Family: "MD5"}, model.RoleDigest}, "SHA1": {catalog.Variant{Family: "SHA-1"}, model.RoleDigest}, "SHA256": {catalog.Variant{Family: "SHA-256"}, model.RoleDigest},
	"SHA384": {catalog.Variant{Family: "SHA-384"}, model.RoleDigest}, "SHA512": {catalog.Variant{Family: "SHA-512"}, model.RoleDigest}, "RIPEMD160": {catalog.Variant{Family: "RIPEMD-160"}, model.RoleDigest},
	"SHA3_256": {catalog.Variant{Family: "SHA3-256"}, model.RoleDigest}, "SHA3_384": {catalog.Variant{Family: "SHA3-384"}, model.RoleDigest}, "SHA3_512": {catalog.Variant{Family: "SHA3-512"}, model.RoleDigest},
	"Shake128": {catalog.Variant{Family: "SHAKE128"}, model.RoleDigest}, "Shake256": {catalog.Variant{Family: "SHAKE256"}, model.RoleDigest},
	"HMACMD5": {catalog.Variant{Family: "HMAC", Hash: "MD5"}, model.RoleMAC}, "HMACSHA1": {catalog.Variant{Family: "HMAC", Hash: "SHA-1"}, model.RoleMAC}, "HMACSHA256": {catalog.Variant{Family: "HMAC", Hash: "SHA-256"}, model.RoleMAC},
	"HMACSHA384": {catalog.Variant{Family: "HMAC", Hash: "SHA-384"}, model.RoleMAC}, "HMACSHA512": {catalog.Variant{Family: "HMAC", Hash: "SHA-512"}, model.RoleMAC}, "HMACRIPEMD160": {catalog.Variant{Family: "HMAC", Hash: "RIPEMD-160"}, model.RoleMAC},
	"HMACSHA3_256": {catalog.Variant{Family: "HMAC", Hash: "SHA3-256"}, model.RoleMAC}, "HMACSHA3_512": {catalog.Variant{Family: "HMAC", Hash: "SHA3-512"}, model.RoleMAC},
	"MACTripleDES": {catalog.Variant{Family: "3DES", Mode: "cbc-mac"}, model.RoleMAC},
	"RSA":          {catalog.Variant{Family: "RSA"}, model.RoleKeyPair}, "DSA": {catalog.Variant{Family: "DSA"}, model.RoleKeyPair}, "ECDsa": {catalog.Variant{Family: "ECDSA"}, model.RoleKeyPair},
	"ECDiffieHellman":            {catalog.Variant{Family: "ECDH"}, model.RoleAgreement},
	"RSAPKCS1SignatureFormatter": {catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature}, "RSAPKCS1SignatureDeformatter": {catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature},
	"RSAOAEPKeyExchangeFormatter": {catalog.Variant{Family: "RSA", Use: "encryption", Mode: "oaep"}, model.RoleCipher}, "RSAOAEPKeyExchangeDeformatter": {catalog.Variant{Family: "RSA", Use: "encryption", Mode: "oaep"}, model.RoleCipher},
	"RSAPKCS1KeyExchangeFormatter": {catalog.Variant{Family: "RSA", Use: "encryption"}, model.RoleCipher}, "RSAPKCS1KeyExchangeDeformatter": {catalog.Variant{Family: "RSA", Use: "encryption"}, model.RoleCipher},
	"Rfc2898DeriveBytes": {catalog.Variant{Family: "PBKDF2"}, model.RoleKDF}, "PasswordDeriveBytes": {catalog.Variant{Family: "PBKDF1"}, model.RoleKDF}, "HKDF": {catalog.Variant{Family: "HKDF"}, model.RoleKDF},
	"MLKem": {catalog.Variant{Family: "ML-KEM"}, model.RoleAgreement}, "MLDsa": {catalog.Variant{Family: "ML-DSA"}, model.RoleSignature}, "SlhDsa": {catalog.Variant{Family: "SLH-DSA"}, model.RoleSignature},
}

// class looks up a System.Security.Cryptography class.
func class(owner string) (kind, bool) {
	n, ok := strings.CutPrefix(owner, crypto)
	if !ok {
		return kind{}, false
	}
	for _, end := range []string{"", "CryptoServiceProvider", "Managed", "Cng", "OpenSsl"} {
		if base, ok := strings.CutSuffix(n, end); ok {
			if k, ok := classes[base]; ok {
				return k, true
			}
		}
	}
	return kind{}, false
}

// byName maps methods that take an algorithm name. The value is the role and
// the position of the name.
var byName = map[string]struct {
	role model.Role
	arg  int
}{
	crypto + "SymmetricAlgorithm.Create": {model.RoleCipher, 0}, crypto + "HashAlgorithm.Create": {model.RoleDigest, 0}, crypto + "HMAC.Create": {model.RoleMAC, 0},
	crypto + "KeyedHashAlgorithm.Create": {model.RoleMAC, 0}, crypto + "AsymmetricAlgorithm.Create": {model.RoleKeyPair, 0}, crypto + "CryptoConfig.CreateFromName": {model.RoleKey, 0},
	crypto + "IncrementalHash.CreateHash": {model.RoleDigest, 0}, crypto + "IncrementalHash.CreateHMAC": {model.RoleMAC, 0},
	crypto + "ECCurve.CreateFromFriendlyName":    {model.RoleCurve, 0},
	crypto + "Xml.SignedXml.set_SignatureMethod": {model.RoleSignature, 0}, crypto + "Xml.SignedInfo.set_SignatureMethod": {model.RoleSignature, 0}, crypto + "Xml.Reference.set_DigestMethod": {model.RoleDigest, 0},
	"Microsoft.IdentityModel.Tokens.SigningCredentials..ctor": {model.RoleSignature, 1}, "System.IdentityModel.Tokens.SigningCredentials..ctor": {model.RoleSignature, 1},
	"Org.BouncyCastle.Security.CipherUtilities.GetCipher": {model.RoleCipher, 0}, "Org.BouncyCastle.Security.DigestUtilities.GetDigest": {model.RoleDigest, 0},
	"Org.BouncyCastle.Security.DigestUtilities.CalculateDigest": {model.RoleDigest, 0}, "Org.BouncyCastle.Security.MacUtilities.GetMac": {model.RoleMAC, 0}, "Org.BouncyCastle.Security.MacUtilities.CalculateMac": {model.RoleMAC, 0},
	"Org.BouncyCastle.Security.SignerUtilities.GetSigner": {model.RoleSignature, 0}, "Org.BouncyCastle.Security.GeneratorUtilities.GetKeyPairGenerator": {model.RoleKeyPair, 0},
	"Org.BouncyCastle.Security.AgreementUtilities.GetBasicAgreement": {model.RoleAgreement, 0},
}

// tlsFlags reads the SslProtocols and SecurityProtocolType numbers.
func tlsFlags(n int64) []string {
	var out []string
	for _, f := range []struct {
		bits int64
		name string
	}{{12, "SSLv2"}, {48, "SSLv3"}, {192, "TLSv1"}, {768, "TLSv1.1"}, {3072, "TLSv1.2"}, {12288, "TLSv1.3"}} {
		if n&f.bits != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

// cipherModes reads the CipherMode numbers.
var cipherModes = map[int64]string{1: "cbc", 2: "ecb", 3: "ofb", 4: "cfb", 5: "cts"}

// namedCurve reads ECCurve.NamedCurves.get_nistP256 and similar.
func namedCurve(name string) (string, bool) {
	return catalog.Curve(strings.TrimPrefix(name, "get_"))
}

// cngAlgorithm reads CngAlgorithm.get_ECDiffieHellmanP256 and similar.
func cngAlgorithm(name string) (catalog.Variant, bool) {
	n := strings.TrimPrefix(name, "get_")
	for prefix, family := range map[string]string{"ECDiffieHellman": "ECDH", "ECDsa": "ECDSA"} {
		if c, ok := strings.CutPrefix(n, prefix); ok {
			curve, _ := catalog.Curve("nist" + c)
			return catalog.Variant{Family: family, Curve: curve}, true
		}
	}
	return catalog.Parse(n)
}

// postQuantum reads MLKemAlgorithm.get_MLKem768 and MLDsaAlgorithm.get_MLDsa65.
func postQuantum(name string) (catalog.Variant, bool) {
	n := strings.TrimPrefix(name, "get_")
	if s, ok := strings.CutPrefix(n, "MLKem"); ok {
		return catalog.Variant{Family: "ML-KEM", Set: s}, true
	}
	if s, ok := strings.CutPrefix(n, "MLDsa"); ok {
		return catalog.Variant{Family: "ML-DSA", Set: s}, true
	}
	return catalog.Variant{}, false
}
