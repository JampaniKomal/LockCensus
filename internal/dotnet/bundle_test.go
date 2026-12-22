package dotnet

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"
)

// bundle builds a single-file program in the layout that .NET 6 and later use.
func bundle(t *testing.T, plain, packed []byte) []byte {
	t.Helper()
	var z bytes.Buffer
	w, err := flate.NewWriter(&z, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(packed); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	b := append([]byte("MZ"), make([]byte, 100)...)
	mark := len(b)
	b = append(append(b, make([]byte, 8)...), bundleMark...)
	first := len(b)
	b = append(b, plain...)
	second := len(b)
	b = append(b, z.Bytes()...)
	binary.LittleEndian.PutUint64(b[mark:], uint64(len(b)))
	u4 := func(n int) { b = binary.LittleEndian.AppendUint32(b, uint32(n)) }
	u8 := func(n int) { b = binary.LittleEndian.AppendUint64(b, uint64(n)) }
	text := func(s string) { b = append(append(b, byte(len(s))), s...) }
	u4(6)
	u4(0)
	u4(2)
	text("id")
	b = append(b, make([]byte, 40)...)
	for _, e := range []struct {
		off, size, packed int
		name              string
	}{{first, len(plain), 0, "app.dll"}, {second, len(packed), z.Len(), "lib/crypto.dll"}} {
		u8(e.off)
		u8(e.size)
		u8(e.packed)
		b = append(b, 1)
		text(e.name)
	}
	return b
}

func TestBundle(t *testing.T) {
	plain, packed := []byte("plain file"), bytes.Repeat([]byte("packed file "), 50)
	b := bundle(t, plain, packed)
	got := Bundle(b)
	if len(got) != 2 || got[0].Path != "app.dll" || got[1].Path != "lib/crypto.dll" {
		t.Fatalf("got %+v", got)
	}
	for i, want := range [][]byte{plain, packed} {
		if data, err := got[i].Open(); err != nil || !bytes.Equal(data, want) || got[i].Size() != int64(len(want)) {
			t.Errorf("%s: %q, %v", got[i].Path, data, err)
		}
	}
	for n := range b { // a cut file must not stop the scan
		Bundle(b[:n])
	}
	if Bundle([]byte("MZ an ordinary program")) != nil {
		t.Error("an ordinary program is not a bundle")
	}
}

func TestBundleRefusesToUnpackMoreThanItClaims(t *testing.T) {
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, 9)
	_, _ = w.Write(make([]byte, 1<<20))
	_ = w.Close()
	if b, err := (Entry{data: z.Bytes(), size: 10, zip: true}).Open(); err == nil || len(b) > 11 {
		t.Errorf("unpacked %d bytes, error %v", len(b), err)
	}
}
