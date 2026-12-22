package java

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/model"
)

// found reads classes and returns "API: name" for every resolved name, plus
// "API: ~hint" for partly known names and "API: open" for unknown ones.
func found(t *testing.T, files ...string) []string {
	t.Helper()
	all := model.NewCode()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java", f))
		if err != nil {
			t.Fatal(err)
		}
		code, _, err := Read(f, b)
		if err != nil {
			t.Fatal(err)
		}
		all.Add(code)
	}
	var out []string
	resolver := model.NewResolver(all)
	for _, c := range all.Calls {
		strs, hints, open := resolver.Resolve(c.Arg)
		for _, s := range strs {
			out = append(out, c.API+": "+s)
		}
		for _, h := range hints {
			out = append(out, c.API+": ~"+h)
		}
		if open {
			out = append(out, c.API+": open")
		}
		for _, n := range c.Bits.Ints {
			out = append(out, c.API+": "+strings.Join(strs, "")+" "+itoa(n))
		}
	}
	slices.Sort(out)
	return out
}

func itoa(n int64) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func compare(t *testing.T, got, want []string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestDirectCalls(t *testing.T) {
	compare(t, found(t, "classes/demo/Direct.class"), []string{
		"Cipher.getInstance: AES/GCM/NoPadding",
		"Cipher.getInstance: DESede/CBC/PKCS5Padding",
		"Cipher.getInstance: AES",
		"MessageDigest.getInstance: MD5",
		"Mac.getInstance: HmacSHA256",
		"Signature.getInstance: SHA256withRSA",
		"SecretKeyFactory.getInstance: PBKDF2WithHmacSHA512",
		"SSLContext.getInstance: TLSv1.2",
		"SSLSocket.setEnabledProtocols: TLSv1.1",
		"SSLSocket.setEnabledProtocols: TLSv1.3",
		"SSLSocket.setEnabledCipherSuites: TLS_RSA_WITH_AES_128_CBC_SHA",
		"KeyPairGenerator.getInstance: RSA",
		"KeyPairGenerator.getInstance: RSA 1024",
		"KeyGenerator.getInstance: AES",
		"KeyGenerator.getInstance: AES 256",
		"KeyPairGenerator.getInstance: EC",
		"new ECGenParameterSpec: secp384r1",
	})
}

func TestIndirectCalls(t *testing.T) {
	want := []string{
		"MessageDigest.getInstance: SHA-384", // through the constructor and a field
		"MessageDigest.getInstance: SHA-512", // through a helper method
		"Mac.getInstance: HmacSHA1",
		"Signature.getInstance: SHA1withRSA",
		"Signature.getInstance: SHA256withECDSA",
		"Cipher.getInstance: ~Blowfish/?/PKCS5Padding",
		"Cipher.getInstance: AES/CTR/NoPadding",
		"Cipher.getInstance: open", // the default above can be configured away
		"Cipher.getInstance: open", // read from the environment
	}
	// Java 9 changed how strings are joined, so both forms are tested.
	for _, dir := range []string{"classes", "classes8"} {
		t.Run(dir, func(t *testing.T) { compare(t, found(t, dir+"/demo/Indirect.class"), slices.Clone(want)) })
	}
}

func TestNamesAloneAreNotUse(t *testing.T) {
	compare(t, found(t, "classes/demo/Quiet.class"), nil)
}

func TestDamagedClass(t *testing.T) {
	b, err := os.ReadFile("../../testdata/java/classes/demo/Direct.class")
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(b) {
		if _, _, err := Read("cut", b[:n]); err == nil {
			t.Fatalf("no error for a class cut at %d bytes", n)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, name := range []string{"Direct", "Indirect", "Quiet"} {
		b, err := os.ReadFile("../../testdata/java/classes/demo/" + name + ".class")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = Read("fuzz", b) })
}

// Damaged files must neither stop the scan nor slow it down.
func TestDamagedFilesFinishQuickly(t *testing.T) {
	b, err := os.ReadFile("../../testdata/java/classes/demo/Indirect.class")
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(1, 2))
	for n := range 2000 {
		c := bytes.Clone(b)
		for range 1 + r.IntN(4) {
			c[r.IntN(len(c))] = byte(r.IntN(256))
		}
		start := time.Now()
		_, _, _ = Read("damaged", c)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("input %d took %v", n, d)
		}
	}
}
