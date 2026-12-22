package dotnet

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/pefile"
)

const sample = "../../testdata/dotnet/Sample.dll"

func readSample(t *testing.T) (*model.Code, Info) {
	t.Helper()
	b, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	pe, err := pefile.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	code, info, err := Read("Sample.dll", pe)
	if err != nil {
		t.Fatal(err)
	}
	return code, info
}

// describe turns the calls made inside one class into short lines.
func describe(code *model.Code, class string) []string {
	var out []string
	resolver := model.NewResolver(code)
	for _, c := range code.Calls {
		if !strings.HasPrefix(c.Where, class+".") {
			continue
		}
		line := strings.TrimPrefix(c.Where, class+".") + ": " + c.API
		if c.Fixed != nil {
			out = append(out, line+" = "+c.Fixed.Name()+extra(c))
			continue
		}
		strs, _, open := resolver.Resolve(c.Arg)
		for _, s := range strs {
			out = append(out, line+" = "+s)
		}
		if open {
			out = append(out, line+" = open")
		}
	}
	slices.Sort(out)
	return out
}

func extra(c model.Call) string {
	s := ""
	if len(c.Bits.Ints) > 0 {
		s += fmt.Sprintf(" bits=%d", c.Bits.Ints[0])
	}
	if c.Mode != "" {
		s += " mode=" + c.Mode
	}
	return s
}

func compare(t *testing.T, got, want []string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestDirectCalls(t *testing.T) {
	code, _ := readSample(t)
	compare(t, describe(code, "Demo.Direct"), []string{
		"Ciphers: Aes.Create = AES bits=256 mode=ecb",
		"Ciphers: new TripleDESCryptoServiceProvider = 3DES",
		"Ciphers: new AesGcm = AES-GCM",
		"Hashes: MD5.Create = MD5",
		"Hashes: new HMACSHA256 = HMAC-SHA-256",
		"Hashes: SHA512.HashData = SHA-512",
		"Signatures: RSA.Create = RSA bits=1024",
		"Signatures: NamedCurves.get_nistP384 = EC-P-384",
		"Signatures: ECDsa.Create = ECDSA",
		"Signatures: ECDsa.SignData = ECDSA with SHA-384",
		"Signatures: RSA.Encrypt = RSA encryption",
		"Signatures: RSA.SignData = RSA with SHA-256",
		"Passwords: new Rfc2898DeriveBytes = PBKDF2-HMAC-SHA-1",
		"Passwords: new Rfc2898DeriveBytes = PBKDF2-HMAC-SHA-256",
		"OldTls: ServicePointManager.set_SecurityProtocol = TLSv1",
		"OldTls: ServicePointManager.set_SecurityProtocol = TLSv1.2",
		"InAsync: SHA1.HashData = SHA-1",
	})
}

func TestIndirectCalls(t *testing.T) {
	code, _ := readSample(t)
	compare(t, describe(code, "Demo.Indirect"), []string{
		"FromConstructor: HashAlgorithm.Create = MD5",
		"Helper: HashAlgorithm.Create = SHA256",
		"FromField: CryptoConfig.CreateFromName = SHA384",
		"EitherOr: SymmetricAlgorithm.Create = DES",
		"EitherOr: SymmetricAlgorithm.Create = AES",
		"Unknown: CryptoConfig.CreateFromName = open",
	})
}

func TestNamesAloneAreNotUse(t *testing.T) {
	code, _ := readSample(t)
	compare(t, describe(code, "Demo.Quiet"), nil)
}

func TestInfo(t *testing.T) {
	_, info := readSample(t)
	if info.Name != "Sample" || info.Version != "1.2.3.0" {
		t.Errorf("got %q %q", info.Name, info.Version)
	}
	if len(info.Native) != 1 || info.Native[0] != [2]string{"bcrypt.dll", "BCryptOpenAlgorithmProvider"} {
		t.Errorf("native calls: %v", info.Native)
	}
	if info.Protector != "" {
		t.Errorf("unexpected protector %q", info.Protector)
	}
}

func FuzzRead(f *testing.F) {
	b, err := os.ReadFile(sample)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if pe, err := pefile.Open(b); err == nil {
			_, _, _ = Read("fuzz", pe)
		}
	})
}

// Damaged files must neither stop the scan nor slow it down.
func TestDamagedFilesFinishQuickly(t *testing.T) {
	b, err := os.ReadFile(sample)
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
		if pe, err := pefile.Open(c); err == nil {
			_, _, _ = Read("damaged", pe)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("input %d took %v", n, d)
		}
	}
}
