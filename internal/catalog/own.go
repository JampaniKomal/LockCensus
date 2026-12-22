package catalog

import "strings"

// ownNames maps class names that programs give to their own copies of an
// algorithm, once endings such as Cipher and Managed are gone.
var ownNames = map[string]string{
	"rc4": "RC4", "arc4": "RC4", "arcfour": "RC4", "rc2": "RC2", "des": "DES", "unixcrypt": "DES", "tripledes": "3DES", "desede": "3DES", "blowfish": "Blowfish", "twofish": "Twofish",
	"xtea": "XTEA", "tea": "XTEA", "serpent": "Serpent", "aes": "AES", "rijndael": "AES", "chacha20": "ChaCha20", "salsa20": "Salsa20", "sm4": "SM4", "pkzipclassic": "ZipCrypto", "zipcrypto": "ZipCrypto",
	"md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "ripemd160": "RIPEMD-160", "whirlpool": "Whirlpool", "sm3": "SM3",
	"blake2b": "BLAKE2b", "blake2s": "BLAKE2s", "blake3": "BLAKE3", "poly1305": "Poly1305", "siphash": "SipHash",
}

// OwnClass reads an algorithm from a class name such as RC4Cipher. A name alone
// proves nothing, so callers need to know more before they report it.
func OwnClass(name string) (Variant, bool) {
	n := strings.ToLower(name[strings.LastIndexAny(name, "./+$")+1:])
	for _, end := range []string{"", "managed", "cipher", "digest", "hash", "engine", "algorithm", "impl", "spi", "cryptoserviceprovider"} {
		if base, ok := strings.CutSuffix(n, end); ok {
			if f, ok := ownNames[base]; ok {
				return Variant{Family: f}, true
			}
		}
	}
	return Variant{}, false
}
