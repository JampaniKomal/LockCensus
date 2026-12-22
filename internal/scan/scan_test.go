package scan

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/JampaniKomal/LockCensus/internal/model"
)

// pack makes a ZIP file on disk and returns its path.
func pack(t *testing.T, name string, files map[string][]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, zipped(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func zipped(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for n, b := range files {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scan(t *testing.T, path string) *model.Report {
	t.Helper()
	r, err := Scan(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Workers read the files of an archive in parallel. The archive used to be
// closed before they were done, so whole packages came back empty at random.
func TestEveryFileInAnArchiveIsRead(t *testing.T) {
	const programs = 60
	sample := read(t, "dotnet/Sample.dll")
	files := map[string][]byte{}
	for i := range programs {
		files[fmt.Sprintf("lib/%d/Sample.dll", i)] = sample
	}
	direct := pack(t, "package.nupkg", files)
	nested := pack(t, "outer.zip", map[string][]byte{"inner/package.nupkg": zipped(t, files)})
	for range 5 {
		for _, p := range []string{direct, nested} {
			r := scan(t, p)
			if r.Programs != programs || len(r.Limits) > 0 {
				t.Fatalf("%s: read %d of %d programs, limits %v", filepath.Base(p), r.Programs, programs, r.Limits)
			}
		}
	}
}

// names lists what a report found, for short comparisons.
func names(r *model.Report) []string {
	var out []string
	for _, a := range r.Algorithms {
		out = append(out, a.Name+" "+string(a.Level))
	}
	slices.Sort(out)
	return out
}

// small is a Windows program with extra bytes at its end.
func small(t *testing.T, extra []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "small.exe")
	if err := os.WriteFile(p, append(read(t, "native/small.exe"), extra...), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var smallUses = []string{"AES-CBC used", "ECDSA-P-256 used", "MD5 used"}

func TestWindowsCallsAreRead(t *testing.T) {
	if got := names(scan(t, small(t, nil))); !slices.Equal(got, smallUses) {
		t.Errorf("got %v, want %v", got, smallUses)
	}
}

// Every signed file holds the publisher's RSA signature. It says nothing about
// what the program does.
func TestPublisherSignatureIsNotAFinding(t *testing.T) {
	header, _ := hex.DecodeString("3031300d060960864801650304020105000420")
	block := append(make([]byte, 8), header...)
	block = append(block, make([]byte, 64-len(block)%8)...)
	p := small(t, block)
	if got := names(scan(t, p)); len(got) != len(smallUses)+1 {
		t.Fatalf("outside a signature the header should be found, got %v", got)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	security := int(binary.LittleEndian.Uint32(b[0x3c:])) + 24 + 112 + 4*8
	binary.LittleEndian.PutUint32(b[security:], uint32(len(b)-len(block)))
	binary.LittleEndian.PutUint32(b[security+4:], uint32(len(block)))
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := names(scan(t, p)); !slices.Equal(got, smallUses) {
		t.Errorf("got %v, want %v", got, smallUses)
	}
}

// Git prints the version of an OpenSSL that sits in another file.
func TestVersionTextIsNotALibrary(t *testing.T) {
	r := scan(t, small(t, []byte("\x00OpenSSL 3.5.0 8 Apr 2025\x00")))
	for _, c := range r.Components {
		if c.Inside != "" {
			t.Errorf("a version text was taken for a compiled-in %s", c.Inside)
		}
	}
}

// BLAKE2b and BLAKE2s share this table, so the report must not pick one.
func TestBlake2TableIsNotSpecific(t *testing.T) {
	order, _ := hex.DecodeString("0e0a0408090f0d06010c00020b070503")
	got := names(scan(t, small(t, order)))
	if want := append([]string{"AES-CBC used", "BLAKE2 built-in"}, smallUses[1:]...); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRustLibrariesAreRead(t *testing.T) {
	extra := []byte(`/rustc/0123456789abcdef/library/core C:\Users\x\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\blake3-1.8.9\src\lib.rs /crates.io-1949cf8c6b5b557f/pqcrypto-hqc-0.2.1/src/a.rs`)
	for _, w := range []uint32{0x70736575, 0x736f6d65, 0x6e646f6d, 0x646f7261, 0x6e657261, 0x6c796765, 0x79746573, 0x74656462} { // SipHash
		extra = binary.LittleEndian.AppendUint32(extra, w)
	}
	got := strings.Join(names(scan(t, small(t, extra))), ", ")
	if want := "AES-CBC used, BLAKE3 built-in, ECDSA-P-256 used, HQC built-in, MD5 used"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestLockedArchiveIsReported(t *testing.T) {
	p := pack(t, "locked.zip", map[string][]byte{"a.dll": read(t, "dotnet/Sample.dll")})
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte("PK\x01\x02")) // the list of contents says whether a password is needed
	b[i+8] |= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r := scan(t, p)
	if len(r.Limits) != 1 || !strings.Contains(r.Limits[0].Text, "password") {
		t.Errorf("limits: %v", r.Limits)
	}
}
