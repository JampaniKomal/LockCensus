package native

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/pefile"
)

// Found is one algorithm that a native program asks for.
type Found struct {
	Variant catalog.Variant
	Role    model.Role
	API     string
	Where   string
	Weak    bool // the name was found in the file, but not at the call itself
}

// Result is what one native program reveals.
type Result struct {
	Found []Found
	// Open lists crypto functions whose algorithm could not be read.
	Open []string
	// TLS names the library that provides TLS, if the program uses one.
	TLS []string
}

// Read analyses a native program.
func Read(f *pefile.File) Result {
	var r Result
	slots := map[uint32]string{}
	cng, tls := false, map[string]bool{}
	for _, im := range f.Imports() {
		if _, ok := windows[im.Name]; ok {
			slots[im.Slot] = im.Name
			cng = cng || strings.HasPrefix(im.Name, "BCrypt") || strings.HasPrefix(im.Name, "NCrypt")
			continue
		}
		switch {
		case strings.HasPrefix(im.Name, "SSL_CTX_new"), strings.HasPrefix(im.Name, "mbedtls_ssl_setup"), im.Name == "gnutls_init", im.Name == "wolfSSL_CTX_new":
			tls[im.DLL] = true
		case strings.HasPrefix(im.Name, "WinHttpOpen") && im.Name != "WinHttpOpenRequest":
			tls["Windows (WinHTTP)"] = true
		case strings.HasPrefix(im.Name, "InternetOpen"):
			tls["Windows (WinINet)"] = true
		case strings.HasPrefix(im.Name, "AcquireCredentialsHandle") && bytes.Contains(f.Data, pefile.Wide("Microsoft Unified Security Protocol Provider")):
			tls["Windows (Schannel)"] = true
		}
		if strings.HasPrefix(im.DLL, "kernel") || strings.HasPrefix(im.DLL, "user32") || strings.HasPrefix(im.DLL, "api-ms-") {
			continue
		}
		for _, s := range lookup(im.Name) {
			r.Found = append(r.Found, Found{Variant: s.v, Role: s.role, API: im.Name, Where: "imported from " + im.DLL})
		}
	}
	for t := range tls {
		r.TLS = append(r.TLS, t)
	}
	slices.Sort(r.TLS)
	if len(slots) > 0 {
		r.calls(f, slots, cng)
	}
	return r
}

// calls reads the algorithm names passed to Windows and OpenSSL functions.
func (r *Result) calls(f *pefile.File, slots map[uint32]string, cng bool) {
	missed := map[string]bool{}
	named := false
	lastAES := -1
	for _, s := range callSites(f, slots) {
		where := fmt.Sprintf("code at 0x%x", s.rva)
		if s.kind == kindMode {
			mode, ok := strings.CutPrefix(s.text, "ChainingMode")
			if ok && lastAES >= 0 && mode != "N/A" {
				r.Found[lastAES].Variant.Mode = strings.ToLower(mode)
				lastAES = -1
			}
			continue
		}
		v, ok := catalog.Parse(s.text)
		if !ok {
			// A handle that came from a variable is normal: it was opened by
			// BCryptOpenAlgorithmProvider, which is checked on its own. "RNG"
			// asks for random numbers, which is not an algorithm choice.
			if s.kind != kindHandle && s.text != "RNG" {
				missed[s.function] = true
			}
			continue
		}
		role := roleOf(v)
		if s.mac {
			v, role = catalog.Variant{Family: "HMAC", Hash: v.Family}, model.RoleMAC
		}
		named = true
		r.Found = append(r.Found, Found{Variant: v, Role: role, API: s.function + "(" + s.text + ")", Where: where})
		if s.kind == kindWide && (v.Family == "AES" || v.Family == "3DES") {
			lastAES = len(r.Found) - 1
		}
	}
	// When a call hides its argument, or the code is for a processor this
	// scanner cannot read, look for the names themselves. Windows wants them as
	// UTF-16 text, which is rare enough to be a fair clue.
	if cng && (len(missed) > 0 || !named) {
		for _, v := range wideNames(f) {
			if !slices.ContainsFunc(r.Found, func(x Found) bool { return x.Variant.Family == v.Family }) {
				r.Found = append(r.Found, Found{Variant: v, Role: roleOf(v), API: "Windows CNG", Where: "algorithm name stored in the program", Weak: true})
			}
		}
	}
	for fn := range missed {
		r.Open = append(r.Open, fn)
	}
	slices.Sort(r.Open)
}

func roleOf(v catalog.Variant) model.Role {
	f, _ := catalog.Lookup(v.Family)
	switch f.Primitive {
	case "hash", "xof":
		return model.RoleDigest
	case "mac":
		return model.RoleMAC
	case "kdf":
		return model.RoleKDF
	case "key-agree":
		return model.RoleAgreement
	case "signature":
		return model.RoleSignature
	case "pke":
		return model.RoleKeyPair
	}
	return model.RoleCipher
}

var cngNames = []string{"AES", "3DES", "3DES_112", "DES", "DESX", "RC2", "RC4", "MD2", "MD4", "MD5", "SHA1", "SHA256", "SHA384", "SHA512", "RSA", "RSA_SIGN", "DSA", "DH",
	"ECDSA_P256", "ECDSA_P384", "ECDSA_P521", "ECDSA", "ECDH_P256", "ECDH_P384", "ECDH_P521", "ECDH", "PBKDF2", "AES-GMAC", "AES-CMAC", "CHACHA20_POLY1305", "ML-KEM", "ML-DSA", "SHA3-256", "SHA3-384", "SHA3-512"}

// wideNames finds whole UTF-16 strings that are exactly a CNG algorithm name.
func wideNames(f *pefile.File) []catalog.Variant {
	var out []catalog.Variant
	for _, n := range cngNames {
		key := append(append([]byte{0, 0}, pefile.Wide(n)...), 0, 0)
		for _, s := range f.Sections {
			if s.Name == ".rsrc" || s.Executable || !bytes.Contains(f.Bytes(s), key) {
				continue
			}
			if v, ok := catalog.Parse(n); ok {
				out = append(out, v)
			}
			break
		}
	}
	return out
}

// banner matches the version text that crypto libraries carry.
var banners = []struct {
	name string
	re   *regexp.Regexp
}{
	{"OpenSSL", regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips)? +\d+ \w{3} \d{4}`)},
	{"LibreSSL", regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`)},
	{"wolfSSL", regexp.MustCompile(`wolfSSL (\d+\.\d+\.\d+)`)},
	{"Mbed TLS", regexp.MustCompile(`(?i)mbed ?TLS (\d+\.\d+\.\d+)`)},
	{"GnuTLS", regexp.MustCompile(`GnuTLS (\d+\.\d+\.\d+)`)},
	{"Libgcrypt", regexp.MustCompile(`Libgcrypt (\d+\.\d+\.\d+)`)},
	{"Botan", regexp.MustCompile(`Botan (\d+\.\d+\.\d+)`)},
	{"libssh2", regexp.MustCompile(`SSH-2\.0-libssh2_(\d+\.\d+\.\d+)`)},
	{"BoringSSL", regexp.MustCompile(`(BoringSSL)\x00`)},
}

// Embedded names a known crypto library compiled into the file.
func Embedded(b []byte) (name, version string) {
	for _, x := range banners {
		if m := x.re.FindSubmatch(b); m != nil {
			v := string(m[1])
			if v == x.name {
				v = ""
			}
			return x.name, v
		}
	}
	return "", ""
}
