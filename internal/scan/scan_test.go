package scan

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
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
