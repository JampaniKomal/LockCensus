package java

import (
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

// rule describes one API that asks for cryptography. arg is the position of the
// algorithm name among the arguments.
type rule struct {
	role  model.Role
	arg   int
	fixed *catalog.Variant
	own   bool // the class implements the algorithm itself
}

// rules maps "owner.method" to what the call asks for.
var rules = map[string]rule{
	"javax/crypto/Cipher.getInstance":                                 {role: model.RoleCipher},
	"javax/crypto/Mac.getInstance":                                    {role: model.RoleMAC},
	"javax/crypto/KeyGenerator.getInstance":                           {role: model.RoleKey},
	"javax/crypto/KeyAgreement.getInstance":                           {role: model.RoleAgreement},
	"javax/crypto/SecretKeyFactory.getInstance":                       {role: model.RoleKDF},
	"javax/crypto/KEM.getInstance":                                    {role: model.RoleAgreement},
	"java/security/MessageDigest.getInstance":                         {role: model.RoleDigest},
	"java/security/Signature.getInstance":                             {role: model.RoleSignature},
	"java/security/KeyPairGenerator.getInstance":                      {role: model.RoleKeyPair},
	"java/security/KeyFactory.getInstance":                            {role: model.RoleKeyPair},
	"java/security/AlgorithmParameters.getInstance":                   {role: model.RoleKey},
	"java/security/AlgorithmParameterGenerator.getInstance":           {role: model.RoleKey},
	"javax/crypto/spec/SecretKeySpec.<init>":                          {role: model.RoleKey, arg: -1},
	"java/security/spec/ECGenParameterSpec.<init>":                    {role: model.RoleCurve},
	"org/bouncycastle/jce/ECNamedCurveTable.getParameterSpec":         {role: model.RoleCurve},
	"org/bouncycastle/crypto/ec/CustomNamedCurves.getByName":          {role: model.RoleCurve},
	"org/bouncycastle/asn1/x9/ECNamedCurveTable.getByName":            {role: model.RoleCurve},
	"javax/net/ssl/SSLContext.getInstance":                            {role: model.RoleTLS},
	"javax/net/ssl/SSLSocket.setEnabledProtocols":                     {role: model.RoleTLS},
	"javax/net/ssl/SSLServerSocket.setEnabledProtocols":               {role: model.RoleTLS},
	"javax/net/ssl/SSLEngine.setEnabledProtocols":                     {role: model.RoleTLS},
	"javax/net/ssl/SSLParameters.setProtocols":                        {role: model.RoleTLS},
	"javax/net/ssl/SSLSocket.setEnabledCipherSuites":                  {role: model.RoleSuite},
	"javax/net/ssl/SSLServerSocket.setEnabledCipherSuites":            {role: model.RoleSuite},
	"javax/net/ssl/SSLEngine.setEnabledCipherSuites":                  {role: model.RoleSuite},
	"javax/net/ssl/SSLParameters.setCipherSuites":                     {role: model.RoleSuite},
	"org/apache/commons/codec/digest/DigestUtils.getDigest":           {role: model.RoleDigest},
	"org/apache/commons/codec/digest/DigestUtils.<init>":              {role: model.RoleDigest},
	"org/bouncycastle/operator/jcajce/JcaContentSignerBuilder.<init>": {role: model.RoleSignature},

	// A class that extends one of these is an implementation of its own.
	"java/security/MessageDigest.<init>":    {role: model.RoleDigest, own: true},
	"java/security/Signature.<init>":        {role: model.RoleSignature, own: true},
	"java/security/KeyPairGenerator.<init>": {role: model.RoleKeyPair, own: true},
}

// match finds the rule for a call, including families of helper methods whose
// name carries the algorithm.
func match(owner, name string) (rule, bool) {
	if r, ok := rules[owner+"."+name]; ok {
		return r, true
	}
	fixed := func(role model.Role, v catalog.Variant) (rule, bool) { return rule{role: role, fixed: &v}, true }
	dotted := strings.ReplaceAll(owner, "/", ".")
	switch {
	case owner == "org/apache/commons/codec/digest/DigestUtils":
		// md5Hex, sha256, sha3_512Hex, updateSha1 and so on.
		n := strings.ToLower(strings.TrimPrefix(name, "update"))
		n = strings.TrimSuffix(strings.TrimPrefix(n, "get"), "hex")
		n = strings.TrimSuffix(n, "digest")
		if v, ok := catalog.Parse(strings.NewReplacer("sha3_", "sha3-", "sha512_", "sha512/").Replace(n)); ok {
			return fixed(model.RoleDigest, v)
		}
	case owner == "org/apache/commons/codec/digest/HmacUtils" && strings.HasPrefix(name, "hmac"):
		// Plain hmac() works with whatever the constructor was given.
		if v, ok := catalog.Parse(strings.TrimSuffix(name, "Hex")); ok && v.Hash != "" {
			return fixed(model.RoleMAC, v)
		}
	case owner == "com/google/common/hash/Hashing":
		if v, ok := catalog.Parse(name); ok {
			return fixed(model.RoleDigest, v)
		}
	case name == "<init>" || name == "hashpw" || name == "generate" || strings.Contains(owner, "/rfc7748/") || strings.Contains(owner, "/rfc8032/"):
		switch {
		case strings.HasSuffix(owner, "/jbcrypt/BCrypt"), strings.HasSuffix(owner, "security/crypto/bcrypt/BCrypt"), strings.HasSuffix(owner, "/BCryptPasswordEncoder"):
			return fixed(model.RoleKDF, catalog.Variant{Family: "bcrypt"})
		case strings.HasSuffix(owner, "/SCryptPasswordEncoder"):
			return fixed(model.RoleKDF, catalog.Variant{Family: "scrypt"})
		case strings.HasSuffix(owner, "/Argon2PasswordEncoder"):
			return fixed(model.RoleKDF, catalog.Variant{Family: "Argon2"})
		case strings.HasSuffix(owner, "/Pbkdf2PasswordEncoder"):
			return fixed(model.RoleKDF, catalog.Variant{Family: "PBKDF2"})
		}
		if v, ok := catalog.BouncyClass(dotted); ok {
			return fixed(model.RoleKey, v)
		}
	case owner == "com/auth0/jwt/algorithms/Algorithm":
		n := strings.NewReplacer("HMAC", "HS", "RSA", "RS", "ECDSA", "ES").Replace(name)
		if v, ok := catalog.Parse(n); ok {
			return fixed(model.RoleSignature, v)
		}
	}
	return rule{}, false
}

// constantField recognises algorithms that libraries offer as constants, such
// as JWSAlgorithm.RS256.
func constantField(owner, name string) (rule, bool) {
	fixed := func(role model.Role, v catalog.Variant) (rule, bool) { return rule{role: role, fixed: &v}, true }
	switch owner {
	case "io/jsonwebtoken/SignatureAlgorithm", "com/nimbusds/jose/JWSAlgorithm":
		if v, ok := catalog.Parse(name); ok {
			return fixed(model.RoleSignature, v)
		}
		if name == "EdDSA" {
			return fixed(model.RoleSignature, catalog.Variant{Family: "EdDSA"})
		}
	case "com/nimbusds/jose/JWEAlgorithm":
		switch {
		case strings.HasPrefix(name, "RSA"):
			return fixed(model.RoleCipher, catalog.Variant{Family: "RSA", Use: "encryption"})
		case strings.HasPrefix(name, "ECDH"):
			return fixed(model.RoleAgreement, catalog.Variant{Family: "ECDH"})
		}
	case "com/nimbusds/jose/EncryptionMethod":
		if v, ok := map[string]catalog.Variant{
			"A128GCM": {Family: "AES", Bits: 128, Mode: "gcm"}, "A192GCM": {Family: "AES", Bits: 192, Mode: "gcm"}, "A256GCM": {Family: "AES", Bits: 256, Mode: "gcm"},
			"A128CBC_HS256": {Family: "AES", Bits: 128, Mode: "cbc"}, "A256CBC_HS512": {Family: "AES", Bits: 256, Mode: "cbc"},
		}[name]; ok {
			return fixed(model.RoleCipher, v)
		}
	}
	return rule{}, false
}

// passThrough lists methods that hand back (nearly) the string they were given.
var passThrough = map[string]bool{
	"java/lang/String.toUpperCase": true, "java/lang/String.toLowerCase": true, "java/lang/String.trim": true, "java/lang/String.toString": true,
	"java/lang/String.intern": true, "java/lang/String.valueOf": true, "java/lang/String.strip": true, "java/util/Objects.requireNonNull": true,
	"java/lang/Object.toString": true, "org/bouncycastle/asn1/ASN1ObjectIdentifier.getId": true, "org/bouncycastle/asn1/ASN1ObjectIdentifier.toString": true,
}
