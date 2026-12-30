package scan

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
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

// lock marks one file in a ZIP as protected by a password, in the list of
// contents, which is where readers look.
func lock(t *testing.T, b []byte, file string) {
	t.Helper()
	for i := 0; ; i++ {
		j := bytes.Index(b[i:], []byte("PK\x01\x02"))
		if j < 0 {
			t.Fatalf("%s is not in the archive", file)
		}
		i += j
		n := int(binary.LittleEndian.Uint16(b[i+28:]))
		if string(b[i+46:i+46+n]) == file {
			b[i+8] |= 1
			return
		}
	}
}

// One locked file used to stop the whole archive, so the other files in it,
// and everything they use, went missing.
func TestOneLockedFileDoesNotHideTheRest(t *testing.T) {
	b := zipped(t, map[string][]byte{"a.dll": read(t, "dotnet/Sample.dll"), "secret.txt": []byte("hidden")})
	lock(t, b, "secret.txt")
	p := filepath.Join(t.TempDir(), "mixed.zip")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r := scan(t, p)
	if r.Programs != 1 || len(r.Algorithms) == 0 {
		t.Errorf("the open file was not read: %d programs, %v", r.Programs, names(r))
	}
	if got := notes(r.Limits); !strings.Contains(got, "1 of 2 files in it are protected by a password") {
		t.Errorf("limits: %q", got)
	}
}

func notes(list []model.Note) string {
	var s []string
	for _, n := range list {
		s = append(s, n.File+": "+n.Text)
	}
	return strings.Join(s, "\n")
}

// What cannot be read must be said, or the report looks more complete than it is.
func TestUnreadFilesAreReported(t *testing.T) {
	r := scan(t, pack(t, "app.zip", map[string][]byte{"a/app.js": []byte("let a = 1"), "b.js": []byte("let b = 2"), "tool.py": []byte("import os"), "setup.msi": []byte("\xd0\xcf\x11\xe0 rest"), "data.bin": []byte("7z\xbc\xaf\x27\x1c rest")}))
	got := notes(r.Limits)
	for _, want := range []string{"3 script files (JavaScript and Python)", "app.zip!/setup.msi: an archive or installer", "app.zip!/data.bin: an archive or installer"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
}

func TestSetupProgramIsReported(t *testing.T) {
	r := scan(t, small(t, []byte("\xef\xbe\xad\xdeNullsoftInst and compressed files")))
	if got := notes(r.Limits); !strings.Contains(got, "made with NSIS") {
		t.Errorf("limits: %q", got)
	}
	if got := notes(scan(t, small(t, nil)).Limits); got != "" {
		t.Errorf("a normal program has limits: %q", got)
	}
}

// Launchers for Java programs carry the JAR at their end.
func TestArchiveAttachedToAProgramIsRead(t *testing.T) {
	jar := zipped(t, map[string][]byte{"demo/Direct.class": read(t, "java/classes/demo/Direct.class")})
	r := scan(t, small(t, jar))
	found := false
	for _, a := range r.Algorithms {
		for _, e := range a.Evidence {
			found = found || strings.Contains(e.File, "(attached archive)")
		}
	}
	if !found {
		t.Errorf("nothing from the attached JAR in %v", names(r))
	}
}

func TestPrivateKeyInAProgramRaisesAQuestion(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	text := bytes.TrimSpace(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	r := scan(t, small(t, append(text, 0)))
	if len(r.Keys) != 1 || !strings.Contains(notes(r.Questions), "private key that is not protected") {
		t.Errorf("keys %+v, questions %q", r.Keys, notes(r.Questions))
	}
}

// Linux programs and Electron apps are listed, not read. They are listed
// without loading them, because they can be very large.
func TestUnreadProgramsAreListed(t *testing.T) {
	dir := t.TempDir()
	elf := append([]byte("\x7fELF"), make([]byte, 1<<20)...)
	for name, b := range map[string][]byte{"tool": elf, "resources/app.asar": []byte("{}"), "bundle.zip": zipped(t, map[string][]byte{"lib/tool.so": elf})} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := notes(scan(t, dir).Limits)
	for _, want := range []string{"tool: a Linux program", "resources/app.asar: an Electron app", "bundle.zip!/lib/tool.so: a Linux program"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
}

// Links are not followed. One that leads outside the folder, or nowhere,
// must still be listed, or the report looks more complete than it is.
func TestLinksOutsideAreListed(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "crypto.dll")
	if err := os.WriteFile(target, read(t, "dotnet/Sample.dll"), 0o600); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(inside, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{"crypto.dll": target, "gone.dll": filepath.Join(outside, "missing.dll"), "same.txt": inside} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Skip("this system cannot make links:", err)
		}
	}
	got := notes(scan(t, dir).Limits)
	for _, want := range []string{"crypto.dll: a link to a place outside the folder", "gone.dll: a link that leads nowhere"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "same.txt") {
		t.Errorf("a link inside the folder is listed:\n%s", got)
	}
}

// A program that switches on an RC4 suite by name was only told "depends".
func TestWeakCipherSuiteIsUnsafe(t *testing.T) {
	s := &scanner{report: &model.Report{}}
	e := model.Evidence{Level: model.Used, File: "app.jar", What: "SSLSocket.setEnabledCipherSuites"}
	s.tls = []tlsProof{{suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", e: e}, {suite: "SSL_RSA_WITH_RC4_128_MD5", e: e}}
	s.mergeProtocols()
	if len(s.report.Protocols) != 1 {
		t.Fatalf("protocols: %+v", s.report.Protocols)
	}
	p := s.report.Protocols[0]
	if p.Verdict != catalog.Unsafe || !strings.Contains(p.Why, "SSL_RSA_WITH_RC4_128_MD5") || strings.Contains(p.Why, "GCM") {
		t.Errorf("verdict %q, why %q", p.Verdict, p.Why)
	}
	// Good suites alone keep the old answer.
	s = &scanner{report: &model.Report{}}
	s.tls = []tlsProof{{suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", e: e}}
	s.mergeProtocols()
	if p := s.report.Protocols[0]; p.Verdict == catalog.Unsafe {
		t.Errorf("a good suite is unsafe: %q", p.Why)
	}
}

// linkFolder makes a link to a folder. Windows needs no special rights for a
// junction, and Go does not call one a link.
func linkFolder(t *testing.T, to, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, to).CombinedOutput(); err != nil {
			t.Skipf("this system cannot make links: %v %s", err, out)
		}
	} else if err := os.Symlink(to, link); err != nil {
		t.Skip("this system cannot make links:", err)
	}
}

// A folder given as a link was reported as empty, with no word about it.
func TestFolderGivenAsALink(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "a.dll"), read(t, "dotnet/Sample.dll"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFolder(t, outside, filepath.Join(dir, "app"))
	r := scan(t, filepath.Join(dir, "app"))
	if r.Programs != 1 || len(r.Algorithms) == 0 || r.Target != "app" || r.Components[0].File != "a.dll" {
		t.Errorf("%d programs in %q, %+v", r.Programs, r.Target, r.Components)
	}
	// The same link inside a scanned folder is not followed, but it is listed.
	r = scan(t, dir)
	if got := notes(r.Limits); r.Programs != 0 || !strings.Contains(got, "app: a link") {
		t.Errorf("%d programs, limits: %q", r.Programs, got)
	}
}

// The padding of RSA encryption has to survive until the report. Block cipher
// modes found nearby say nothing about RSA.
func TestRSAPaddingIsKept(t *testing.T) {
	for in, want := range map[string]string{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "RSA-OAEP encryption 1.2.840.113549.1.1.7", "RSA/ECB/PKCS1Padding": "RSA encryption 1.2.840.113549.1.1.1"} {
		v, ok := catalog.Parse(in)
		if !ok {
			t.Fatalf("Parse(%q) failed", in)
		}
		v = refine(v, model.Call{Role: model.RoleCipher, Mode: "cbc"})
		if got := v.Name() + " " + v.OID(); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}
