package report

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/scan"
)

var testdata = filepath.Join("..", "..", "testdata")

// schema loads the official CycloneDX 1.6 schema.
func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	const base = "http://cyclonedx.org/schema/"
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		f, err := os.Open(filepath.Join(testdata, "cyclonedx", name))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(base+name, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(base + "bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// valid checks a CBOM against the schema, and checks what the schema cannot:
// every reference must point to something that exists, and only once.
func valid(t *testing.T, s *jsonschema.Schema, r *model.Report) {
	t.Helper()
	b := write(t, CycloneDX, r)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(doc); err != nil {
		t.Errorf("%s: not valid CycloneDX: %v", r.Target, err)
	}
	var out bom
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{target: true}
	for _, c := range out.Components {
		if refs[c.Ref] {
			t.Errorf("%s: %s is defined twice", r.Target, c.Ref)
		}
		refs[c.Ref] = true
	}
	need := func(from, ref string) {
		if ref != "" && !refs[ref] {
			t.Errorf("%s: %s points to %s, which does not exist", r.Target, from, ref)
		}
	}
	for _, d := range out.Dependencies {
		for _, ref := range append(append([]string{d.Ref}, d.DependsOn...), d.Provides...) {
			need(d.Ref, ref)
		}
	}
	for _, c := range out.Components {
		if c.Crypto == nil {
			continue
		}
		if m := c.Crypto.Material; m != nil {
			need(c.Ref, m.Algorithm)
		}
		if k := c.Crypto.Certificate; k != nil {
			need(c.Ref, k.Signature)
			need(c.Ref, k.Key)
		}
	}
}

func write(t *testing.T, f func(io.Writer, *model.Report) error, r *model.Report) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := f(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func text(w io.Writer, r *model.Report) error { Text(w, r); return nil }

func asJSON(w io.Writer, r *model.Report) error { return json.NewEncoder(w).Encode(r) }

func variant(t *testing.T, name string) catalog.Variant {
	t.Helper()
	v, ok := catalog.Parse(name)
	if !ok {
		t.Fatalf("%s is not known", name)
	}
	return v
}

func algo(t *testing.T, name string, level model.Level, file string) model.Algorithm {
	t.Helper()
	v := variant(t, name)
	verdict, why, moveTo := v.Verdict()
	return model.Algorithm{Name: v.Name(), Variant: v, Level: level, Verdict: verdict, Why: why, MoveTo: moveTo, Evidence: []model.Evidence{{Level: level, File: file, What: name}}}
}

// folder is a small vendor package: programs of all three kinds, a certificate
// and a private key. It returns the secret so that tests can look for it.
func folder(t *testing.T) (dir string, secret []string) {
	t.Helper()
	dir = t.TempDir()
	for _, name := range []string{"native/small.exe", "dotnet/Sample.dll", "java/classes/demo/Direct.class"} {
		b, err := os.ReadFile(filepath.Join(testdata, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "vendor.example"}, NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0)}
	cert, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for name, b := range map[string][]byte{"server.key": private, "server.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(private), "\n")[1:3] {
		secret = append(secret, line[:20])
	}
	return dir, append(secret, new(big.Int).SetBytes(raw).Text(16), new(big.Int).SetBytes(raw).String())
}

func TestCycloneDXIsValid(t *testing.T) {
	s := schema(t)
	dir, _ := folder(t)
	r, err := scan.Scan(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Algorithms) == 0 || len(r.Keys) != 1 || len(r.Certificates) != 1 {
		t.Fatalf("the test folder gave %d algorithms, %d keys and %d certificates", len(r.Algorithms), len(r.Keys), len(r.Certificates))
	}
	valid(t, s, r)
	valid(t, s, &model.Report{Tool: "LockCensus", Target: "empty"})
	t.Run("schema rejects mistakes", func(t *testing.T) {
		bad := strings.Replace(string(write(t, CycloneDX, r)), `"assetType": "algorithm"`, `"assetType": "cipher"`, 1)
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(bad))
		if err != nil {
			t.Fatal(err)
		}
		if s.Validate(doc) == nil {
			t.Error("a wrong asset type passed, so the check checks nothing")
		}
	})
}

// The packages of the exam are not in the repository. Get them with
// "go run ./bench fetch".
func TestCycloneDXIsValidForRealSoftware(t *testing.T) {
	var list []string
	for _, kind := range []string{"java", "dotnet", "native"} {
		found, _ := filepath.Glob(filepath.Join("..", "..", "bench", "cache", kind, "*"))
		for _, p := range found {
			if !strings.HasSuffix(p, "-sources.jar") {
				list = append(list, p)
			}
		}
	}
	if len(list) == 0 || testing.Short() {
		t.Skip("no downloaded packages")
	}
	s := schema(t)
	for _, p := range list {
		t.Run(filepath.Base(p), func(t *testing.T) {
			t.Parallel()
			r, err := scan.Scan(p, "test")
			if err != nil {
				t.Fatal(err)
			}
			valid(t, s, r)
			write(t, HTML, r)
			write(t, CSV, r)
		})
	}
}

func TestSecretsNeverAppear(t *testing.T) {
	dir, secret := folder(t)
	r, err := scan.Scan(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(io.Writer, *model.Report) error{"text": text, "html": HTML, "csv": CSV, "cyclonedx": CycloneDX, "json": asJSON} {
		got := string(write(t, f, r))
		if !strings.Contains(got, "server.key") {
			t.Errorf("%s does not mention the key file", name)
		}
		for _, s := range secret {
			if strings.Contains(strings.ToLower(got), strings.ToLower(s)) {
				t.Errorf("%s contains part of the private key", name)
			}
		}
	}
}

// Programs that use an algorithm depend on it. Files that carry one provide it.
func TestUsersAndImplementationsAreKeptApart(t *testing.T) {
	r := &model.Report{
		Target:     "app",
		Components: []model.Component{{File: "app.exe", Role: "program"}, {File: "libcrypto.dll", Role: "crypto library"}},
		Algorithms: []model.Algorithm{algo(t, "AES-256-GCM", model.Used, "app.exe"), algo(t, "RSA", model.Shipped, "libcrypto.dll")},
	}
	var out bom
	if err := json.Unmarshal(write(t, CycloneDX, r), &out); err != nil {
		t.Fatal(err)
	}
	for _, d := range out.Dependencies {
		switch d.Ref {
		case "file-1":
			if !slices.Equal(d.DependsOn, []string{"algorithm-aes-256-gcm"}) || len(d.Provides) > 0 {
				t.Errorf("app.exe: %+v", d)
			}
		case "file-2":
			if !slices.Equal(d.Provides, []string{"algorithm-rsa"}) || len(d.DependsOn) > 0 {
				t.Errorf("libcrypto.dll: %+v", d)
			}
		}
	}
	if out.Components[1].Type != "library" {
		t.Errorf("libcrypto.dll is a %s", out.Components[1].Type)
	}
}

func TestSpreadsheetFormulasAreHarmless(t *testing.T) {
	a := algo(t, "AES", model.Used, `=HYPERLINK("http://example.invalid","open")`)
	rows, err := csv.NewReader(bytes.NewReader(write(t, CSV, &model.Report{Algorithms: []model.Algorithm{a}}))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if got := rows[1][slices.Index(rows[0], "Found In")]; !strings.HasPrefix(got, "'=") {
		t.Errorf("a spreadsheet would run %q", got)
	}
}

func TestPageEscapesNames(t *testing.T) {
	const bad = `<script>alert(1)</script>`
	r := &model.Report{Target: bad, Algorithms: []model.Algorithm{algo(t, "MD5", model.Used, bad)}, Questions: []model.Note{{File: bad, Text: bad}}, Limits: []model.Note{{File: bad, Text: bad}}}
	if strings.Contains(string(write(t, HTML, r)), "<script") {
		t.Error("a file name became part of the page")
	}
}

func TestPageSaysWhatMatters(t *testing.T) {
	for want, r := range map[string]*model.Report{
		"1 method that is unsafe today":                           {Algorithms: []model.Algorithm{algo(t, "MD5", model.Used, "a")}},
		"1 method that a quantum computer could break":            {Algorithms: []model.Algorithm{algo(t, "ECDSA", model.Used, "a")}},
		"Nothing the program was seen using needs to be replaced": {Algorithms: []model.Algorithm{algo(t, "AES-256-GCM", model.Used, "a"), algo(t, "MD5", model.Shipped, "b")}},
		"nothing shows that the program itself uses it":           {Algorithms: []model.Algorithm{algo(t, "MD5", model.Shipped, "a")}},
		"That is not proof that there is none":                    {},
	} {
		if got := string(write(t, HTML, r)); !strings.Contains(got, want) {
			i := strings.Index(got, `class="answer"`)
			t.Errorf("want %q, got %s", want, got[i:i+300])
		}
	}
}

func TestCompare(t *testing.T) {
	old := &model.Report{Target: "v1", Algorithms: []model.Algorithm{algo(t, "MD5", model.Used, "a"), algo(t, "RSA", model.Used, "a"), algo(t, "AES", model.Used, "a")}, Protocols: []model.Protocol{{Name: "TLS", Version: "TLS 1.0", Level: model.Used, Verdict: catalog.Unsafe}}}
	now := &model.Report{Target: "v2", Algorithms: []model.Algorithm{algo(t, "RSA", model.Shipped, "a"), algo(t, "AES", model.Used, "a"), algo(t, "ML-KEM-768", model.Used, "a")}, Limits: []model.Note{{File: "x", Text: "locked"}}}
	var got []string
	for _, c := range Compare(old, now) {
		s := c.Name
		if c.Old != nil {
			s += " " + string(c.Old.Level)
		}
		s += " >"
		if c.New != nil {
			s += " " + string(c.New.Level)
		}
		got = append(got, s)
	}
	if want := []string{"MD5 used >", "TLS 1.0 used >", "RSA used > shipped", "ML-KEM-768 > used"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	var buf bytes.Buffer
	Diff(&buf, old, now)
	if !strings.Contains(buf.String(), "1 part of the new version could not be read") {
		t.Errorf("no warning about unread parts:\n%s", buf.String())
	}
	// Unread parts of the old version can make an algorithm look new.
	buf.Reset()
	Diff(&buf, now, old)
	if !strings.Contains(buf.String(), "1 part of the old version could not be read, so something may only look new") {
		t.Errorf("no warning about unread parts of the old version:\n%s", buf.String())
	}
}

func TestReportSurvivesJSON(t *testing.T) {
	dir, _ := folder(t)
	r, err := scan.Scan(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	var back model.Report
	if err := json.Unmarshal(write(t, asJSON, r), &back); err != nil {
		t.Fatal(err)
	}
	if c := Compare(r, &back); len(c) > 0 {
		t.Errorf("a saved report differs from the scan: %+v", c)
	}
	if !bytes.Equal(write(t, CycloneDX, r), write(t, CycloneDX, &back)) {
		t.Error("a saved report gives a different CBOM")
	}
}
