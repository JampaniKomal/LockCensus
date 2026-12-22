package pefile

import (
	"os"
	"testing"
)

// The test binary itself is a real program, so on Windows it makes a good sample.
func TestOpenOwnBinary(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPE(b) {
		t.Skip("not running on Windows")
	}
	f, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, im := range f.Imports() {
		if im.DLL == "kernel32.dll" && im.Name == "WriteFile" {
			found = true
			if f.Offset(im.Slot) < 0 {
				t.Error("import slot is outside the file")
			}
		}
	}
	if !found {
		t.Error("kernel32.dll WriteFile is missing from the imports")
	}
	if _, ok := f.Managed(); ok {
		t.Error("a Go program is not a .NET assembly")
	}
}

func FuzzOpen(f *testing.F) {
	if b, err := os.ReadFile("../../testdata/dotnet/Sample.dll"); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Open(b)
		if err != nil {
			return
		}
		p.Imports()
		p.Exports()
		p.Version()
		p.Signatures()
		p.Packed()
	})
}
