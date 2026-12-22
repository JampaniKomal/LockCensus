// Package native reads compiled Windows programs that are not .NET. It works
// from the functions a program takes from crypto libraries and from the
// arguments it passes to them.
package native

import (
	"regexp"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

// symbol is what a function name reveals.
type symbol struct {
	v    catalog.Variant
	role model.Role
}

var (
	evpCipher = regexp.MustCompile(`^EVP_(aes|aria|camellia|des_ede3|des_ede|des|desx|bf|cast5|rc2|rc4|idea|seed|sm4|chacha20)(?:_(\d+))?(?:_(ecb|cbc|cfb\d*|ofb|ctr|gcm|ccm|xts|ocb|wrap|wrap_pad|siv|poly1305|cbc_hmac_sha\d+|hmac_md5))?$`)
	evpDigest = regexp.MustCompile(`^EVP_(md2|md4|md5|sha|sha1|sha224|sha256|sha384|sha512|sha512_256|sha3_224|sha3_256|sha3_384|sha3_512|shake128|shake256|blake2b512|blake2s256|ripemd160|sm3|whirlpool)$`)
	lowLevel  = regexp.MustCompile(`^(?:private_)?(AES|DES|DES3|BF|RC2|RC4|IDEA|CAST|SEED|Camellia|MD2|MD4|MD5|SHA|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160|WHIRLPOOL|SM3|SM4|ChaCha20)_?(?:Init|Update|Final|Transform|set_|encrypt|decrypt|cbc|ecb|cfb|ofb|ctr|ige|wrap|unwrap|ede3|ncbc|key_|string_|options|ctr128|bi_)`)
	mbed      = regexp.MustCompile(`^mbedtls_(aes|des3|des|arc4|blowfish|camellia|aria|chachapoly|chacha20|md2|md4|md5|sha1|sha256|sha512|ripemd160|rsa|ecdsa|ecdh|dhm|gcm|ccm|pkcs5_pbkdf2_hmac|hkdf|cmac|poly1305)_`)
)

var evpFamily = map[string]string{
	"aes": "AES", "aria": "ARIA", "camellia": "Camellia", "des_ede3": "3DES", "des_ede": "3DES", "des": "DES", "desx": "DES", "bf": "Blowfish", "cast5": "CAST5",
	"rc2": "RC2", "rc4": "RC4", "idea": "IDEA", "seed": "SEED", "sm4": "SM4", "chacha20": "ChaCha20",
}

var lowFamily = map[string]string{
	"AES": "AES", "DES": "DES", "DES3": "3DES", "BF": "Blowfish", "RC2": "RC2", "RC4": "RC4", "IDEA": "IDEA", "CAST": "CAST5", "SEED": "SEED", "Camellia": "Camellia",
	"MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA": "SHA-1", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
	"RIPEMD160": "RIPEMD-160", "WHIRLPOOL": "Whirlpool", "SM3": "SM3", "SM4": "SM4", "ChaCha20": "ChaCha20",
}

var mbedFamily = map[string]symbol{
	"aes": {catalog.Variant{Family: "AES"}, model.RoleCipher}, "des3": {catalog.Variant{Family: "3DES"}, model.RoleCipher}, "des": {catalog.Variant{Family: "DES"}, model.RoleCipher},
	"arc4": {catalog.Variant{Family: "RC4"}, model.RoleCipher}, "blowfish": {catalog.Variant{Family: "Blowfish"}, model.RoleCipher}, "camellia": {catalog.Variant{Family: "Camellia"}, model.RoleCipher},
	"aria": {catalog.Variant{Family: "ARIA"}, model.RoleCipher}, "chachapoly": {catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher}, "chacha20": {catalog.Variant{Family: "ChaCha20"}, model.RoleCipher},
	"md2": {catalog.Variant{Family: "MD2"}, model.RoleDigest}, "md4": {catalog.Variant{Family: "MD4"}, model.RoleDigest}, "md5": {catalog.Variant{Family: "MD5"}, model.RoleDigest}, "sha1": {catalog.Variant{Family: "SHA-1"}, model.RoleDigest},
	"sha256": {catalog.Variant{Family: "SHA-256"}, model.RoleDigest}, "sha512": {catalog.Variant{Family: "SHA-512"}, model.RoleDigest}, "ripemd160": {catalog.Variant{Family: "RIPEMD-160"}, model.RoleDigest},
	"rsa": {catalog.Variant{Family: "RSA"}, model.RoleKeyPair}, "ecdsa": {catalog.Variant{Family: "ECDSA"}, model.RoleSignature}, "ecdh": {catalog.Variant{Family: "ECDH"}, model.RoleAgreement}, "dhm": {catalog.Variant{Family: "DH"}, model.RoleAgreement},
	"pkcs5_pbkdf2_hmac": {catalog.Variant{Family: "PBKDF2"}, model.RoleKDF}, "hkdf": {catalog.Variant{Family: "HKDF"}, model.RoleKDF}, "cmac": {catalog.Variant{Family: "CMAC"}, model.RoleMAC}, "poly1305": {catalog.Variant{Family: "Poly1305"}, model.RoleMAC},
}

// byPrefix lists function name beginnings, most specific first.
var byPrefix = []struct {
	prefix string
	list   []symbol
}{
	// OpenSSL public key functions.
	{"RSA_public_encrypt", []symbol{{catalog.Variant{Family: "RSA", Use: "encryption"}, model.RoleCipher}}},
	{"RSA_private_decrypt", []symbol{{catalog.Variant{Family: "RSA", Use: "encryption"}, model.RoleCipher}}},
	{"RSA_sign", []symbol{{catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature}}},
	{"RSA_verify", []symbol{{catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature}}},
	{"RSA_private_encrypt", []symbol{{catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature}}},
	{"RSA_public_decrypt", []symbol{{catalog.Variant{Family: "RSA", Use: "signature"}, model.RoleSignature}}},
	{"RSA_", []symbol{{catalog.Variant{Family: "RSA"}, model.RoleKeyPair}}},
	{"DSA_", []symbol{{catalog.Variant{Family: "DSA"}, model.RoleSignature}}},
	{"DH_", []symbol{{catalog.Variant{Family: "DH"}, model.RoleAgreement}}},
	{"ECDSA_", []symbol{{catalog.Variant{Family: "ECDSA"}, model.RoleSignature}}},
	{"ECDH_", []symbol{{catalog.Variant{Family: "ECDH"}, model.RoleAgreement}}},
	{"EC_KEY_", []symbol{{catalog.Variant{Family: "EC"}, model.RoleKeyPair}}},
	{"HMAC_", []symbol{{catalog.Variant{Family: "HMAC"}, model.RoleMAC}}},
	{"CMAC_", []symbol{{catalog.Variant{Family: "CMAC"}, model.RoleMAC}}},
	{"PKCS5_PBKDF2_HMAC_SHA1", []symbol{{catalog.Variant{Family: "PBKDF2", Hash: "SHA-1"}, model.RoleKDF}}},
	{"PKCS5_PBKDF2_HMAC", []symbol{{catalog.Variant{Family: "PBKDF2"}, model.RoleKDF}}},
	{"EVP_PBE_scrypt", []symbol{{catalog.Variant{Family: "scrypt"}, model.RoleKDF}}},
	{"EVP_BytesToKey", []symbol{{catalog.Variant{Family: "PBKDF1"}, model.RoleKDF}}},
	// libsodium.
	{"crypto_secretbox_xchacha20poly1305", []symbol{{catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher}}},
	{"crypto_secretbox", []symbol{{catalog.Variant{Family: "XSalsa20-Poly1305"}, model.RoleCipher}}},
	{"crypto_box", []symbol{{catalog.Variant{Family: "X25519"}, model.RoleAgreement}, {catalog.Variant{Family: "XSalsa20-Poly1305"}, model.RoleCipher}}},
	{"crypto_kx", []symbol{{catalog.Variant{Family: "X25519"}, model.RoleAgreement}, {catalog.Variant{Family: "BLAKE2b"}, model.RoleDigest}}},
	{"crypto_scalarmult_ed25519", []symbol{{catalog.Variant{Family: "Curve25519"}, model.RoleAgreement}}},
	{"crypto_scalarmult", []symbol{{catalog.Variant{Family: "X25519"}, model.RoleAgreement}}},
	{"crypto_sign", []symbol{{catalog.Variant{Family: "Ed25519"}, model.RoleSignature}}},
	{"crypto_aead_aes256gcm", []symbol{{catalog.Variant{Family: "AES", Bits: 256, Mode: "gcm"}, model.RoleCipher}}},
	{"crypto_aead_chacha20poly1305", []symbol{{catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher}}},
	{"crypto_aead_xchacha20poly1305", []symbol{{catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher}}},
	{"crypto_secretstream_xchacha20poly1305", []symbol{{catalog.Variant{Family: "ChaCha20-Poly1305"}, model.RoleCipher}}},
	{"crypto_pwhash_scrypt", []symbol{{catalog.Variant{Family: "scrypt"}, model.RoleKDF}}},
	{"crypto_pwhash", []symbol{{catalog.Variant{Family: "Argon2"}, model.RoleKDF}}},
	{"crypto_generichash", []symbol{{catalog.Variant{Family: "BLAKE2b"}, model.RoleDigest}}},
	{"crypto_hash_sha256", []symbol{{catalog.Variant{Family: "SHA-256"}, model.RoleDigest}}},
	{"crypto_hash", []symbol{{catalog.Variant{Family: "SHA-512"}, model.RoleDigest}}},
	{"crypto_auth_hmacsha256", []symbol{{catalog.Variant{Family: "HMAC", Hash: "SHA-256"}, model.RoleMAC}}},
	{"crypto_auth", []symbol{{catalog.Variant{Family: "HMAC", Hash: "SHA-512"}, model.RoleMAC}}},
	// Old hash functions that Windows itself exports.
	{"MD4Init", []symbol{{catalog.Variant{Family: "MD4"}, model.RoleDigest}}},
	{"MD5Init", []symbol{{catalog.Variant{Family: "MD5"}, model.RoleDigest}}},
	{"A_SHAInit", []symbol{{catalog.Variant{Family: "SHA-1"}, model.RoleDigest}}},
}

// lookup reads an imported function name.
func lookup(name string) []symbol {
	if m := evpCipher.FindStringSubmatch(name); m != nil {
		v := catalog.Variant{Family: evpFamily[m[1]]}
		switch {
		case m[1] == "chacha20" && m[3] == "poly1305":
			v.Family = "ChaCha20-Poly1305"
		default:
			if v.Family == "AES" || v.Family == "ARIA" || v.Family == "Camellia" {
				v.Bits = number(m[2])
			}
			v.Mode = strings.TrimSuffix(strings.TrimRight(m[3], "0123456789"), "_pad")
			if strings.HasPrefix(v.Mode, "cbc") {
				v.Mode = "cbc"
			}
			if v.Mode == "hmac_md" {
				v.Mode = ""
			}
		}
		return []symbol{{v, model.RoleCipher}}
	}
	if m := evpDigest.FindStringSubmatch(name); m != nil {
		n := strings.NewReplacer("sha512_256", "sha512/256", "sha3_", "sha3-", "blake2b512", "blake2b", "blake2s256", "blake2s").Replace(m[1])
		if v, ok := catalog.Parse(n); ok {
			return []symbol{{v, model.RoleDigest}}
		}
	}
	if m := mbed.FindStringSubmatch(name); m != nil {
		if s, ok := mbedFamily[m[1]]; ok {
			return []symbol{s}
		}
		return nil
	}
	if m := lowLevel.FindStringSubmatch(name); m != nil {
		v := catalog.Variant{Family: lowFamily[m[1]]}
		f, _ := catalog.Lookup(v.Family)
		role := model.RoleCipher
		if f.Primitive == "hash" {
			role = model.RoleDigest
		}
		if m[1] == "DES" && strings.Contains(name, "ede3") {
			v.Family = "3DES"
		}
		return []symbol{{v, role}}
	}
	for _, p := range byPrefix {
		if strings.HasPrefix(name, p.prefix) {
			return p.list
		}
	}
	return nil
}

func number(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// cryptoDLL recognises DLLs that exist to provide cryptography.
var cryptoDLL = regexp.MustCompile(`(?i)^(lib)?(crypto|ssl|eay32|ssleay32|sodium|mbedtls|mbedcrypto|mbedx509|tfpsacrypto|wolfssl|gcrypt|nettle|hogweed|gnutls|botan|cryptopp|tomcrypt|bearssl|nss3|nssutil3|softokn3|freebl3|smime3|ssh2|ssh|gpgme|oqs|argon2|scrypt|msys-crypto|msys-ssl)(-[\w.]+)*(_[\w.]+)*\.dll$|^(msys-|cyg)?(crypto|ssl|gcrypt|nettle|hogweed|gnutls)-[\w.]+\.dll$|^(bcrypt|bcryptprimitives|ncrypt|rsaenh|dssenh|cryptsp|cryptbase|crypt32|schannel)\.dll$|^(libeay32|ssleay32)(md)?\.dll$`)

// Library reports whether a DLL name belongs to a crypto library.
func Library(name string) bool { return cryptoDLL.MatchString(name) }

// Symbol reads a function name that .NET code imports from a native library.
func Symbol(name string) []Found {
	var out []Found
	for _, s := range lookup(name) {
		out = append(out, Found{Variant: s.v, Role: s.role, API: name})
	}
	return out
}

// ExportsCrypto reports whether a DLL offers a well-known crypto interface to
// others, whatever the file is called.
func ExportsCrypto(exports []string) bool {
	for _, e := range exports {
		switch e {
		case "EVP_EncryptInit_ex", "EVP_DigestInit_ex", "SSL_CTX_new", "mbedtls_aes_init", "sodium_init", "gcry_cipher_open", "wolfSSL_Init", "gnutls_global_init", "nettle_aes256_encrypt", "NSS_Initialize", "libssh2_session_init_ex", "BCryptEncrypt":
			return true
		}
	}
	return false
}
