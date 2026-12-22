package tables

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"slices"
	"testing"
)

// The expected values come from the published standards. If the arithmetic in
// math.go is wrong anywhere, one of these fails.
func TestCalculatedTables(t *testing.T) {
	sbox, inverse := aesSBox()
	k512, rc := sha512K(), keccakRC()
	kem := centred(nttRoots(17, 3329, 1<<16, 7), 3329)
	dsa := centred(nttRoots(1753, 8380417, 1<<32, 8), 8380417)
	tests := []struct {
		name      string
		got, want any
	}{
		{"AES S-box start", hex.EncodeToString(sbox[:8]), "637c777bf26b6fc5"},
		{"AES S-box end", hex.EncodeToString(sbox[248:]), "41992d0fb054bb16"},
		{"AES inverse start", hex.EncodeToString(inverse[:8]), "52096ad53036a538"},
		{"AES round table", aesRound(sbox)[0], uint32(0xc66363a5)},
		{"SHA-512 K first", k512[0], uint64(0x428a2f98d728ae22)},
		{"SHA-512 K last", k512[79], uint64(0x6c44198c4a475817)},
		{"SHA-256 K last", sha256K()[63], uint32(0xc67178f2)},
		{"SHA-1 K", []uint32{scaledRoot(2, 2), scaledRoot(3, 2), scaledRoot(5, 2), scaledRoot(10, 2)}, []uint32{0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6}},
		{"RIPEMD-160 K", []uint32{scaledRoot(2, 3), scaledRoot(3, 3), scaledRoot(5, 3), scaledRoot(7, 3), scaledRoot(7, 2)}, []uint32{0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0xa953fd4e}},
		{"MD5 T first", md5T()[0], uint32(0xd76aa478)},
		{"MD5 T last", md5T()[63], uint32(0xeb86d391)},
		{"SHA-3 RC", []uint64{rc[0], rc[1], rc[2], rc[23]}, []uint64{1, 0x8082, 0x800000000000808a, 0x8000000080008008}},
		{"pi", hex.EncodeToString(piBits(256)[:16]), "c90fdaa22168c234c4c6628b80dc1cd1"},
		{"e", hex.EncodeToString(eBits(256)[:16]), "adf85458a2bb4a9aafdc5620273d3cf1"},
		{"Blowfish P", blowfishP()[:4], []uint32{0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344}},
		{"DES round table", desSP()[:4], []uint32{0x01010400, 0x00000000, 0x00010000, 0x01010404}},
		{"FN-DSA table", nttRoots(7, 12289, 1<<16, 10)[:8], []int64{4091, 7888, 11060, 11208, 6960, 4342, 6275, 9759}},
		{"Ascon-Hash256 start", asconStart(0x0000080100cc0002)[:2], []uint64{0x9b1e5494e934d681, 0x4bc3a01e333751d2}},
		{"ML-KEM table", kem[:8], []int64{-1044, -758, -359, -1517, 1493, 1422, 287, 202}},
		{"ML-DSA table", dsa[1:8], []int64{25847, -2608894, -518909, 237124, -777960, -876248, 466468}},
	}
	for _, tt := range tests {
		if !equal(tt.got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, tt.got, tt.want)
		}
	}
}

func equal(a, b any) bool {
	switch x := a.(type) {
	case []uint32:
		return slices.Equal(x, b.([]uint32))
	case []uint64:
		return slices.Equal(x, b.([]uint64))
	case []int64:
		return slices.Equal(x, b.([]int64))
	}
	return a == b
}

func noise(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// Every pattern must be found when it is hidden in random bytes.
func TestFindEveryPattern(t *testing.T) {
	for _, list := range get().patterns {
		for _, p := range list {
			b := append(noise(1001, 7), p.b...)
			b = append(b, noise(1000, 8)...)
			if !slices.ContainsFunc(Find(b), func(h Hit) bool { return h.Variant == p.v && h.Offset == 1001 }) {
				t.Errorf("%s (%x) was not found", p.what, p.b)
			}
		}
	}
}

// Curve numbers with long runs of FF or 00 used to match unrelated programs.
func TestRunsOfOneByteAreQuiet(t *testing.T) {
	for _, fill := range []byte{0x00, 0xFF, 0x01} {
		b := append([]byte{0x01}, bytes.Repeat([]byte{fill}, 4096)...)
		if hits := Find(append(b, 0x01, 0xFE)); len(hits) != 0 {
			t.Errorf("a run of %x matched %v", fill, hits)
		}
	}
}

func TestFindScatteredConstants(t *testing.T) {
	for _, c := range get().clusters {
		var b []byte
		if c.not != nil {
			b = append(b, noise(64, 99)...)
		}
		for i, w := range c.words {
			b = append(b, noise(7+i%5, uint64(i))...)
			b = append(b, le32([]uint32{w})...)
		}
		if hits := Find(b); !slices.ContainsFunc(hits, func(h Hit) bool { return h.Variant == c.v }) {
			t.Errorf("%s was not found, got %v", c.what, hits)
		}
		// One constant alone is a coincidence, not an algorithm.
		if hits := Find(append(noise(50, 3), le32(c.words[:1])...)); len(hits) != 0 {
			t.Errorf("%s: one number was enough to match: %v", c.what, hits)
		}
	}
}

// The SHA-512 constants hold all SHA-256 constants, so SHA-512 code used to be
// reported as both.
func TestSHA512IsNotSHA256(t *testing.T) {
	var spread []byte
	for i, k := range sha512K() {
		spread = append(append(spread, 0x48, 0xB8), le64([]uint64{k})...)
		spread = append(spread, noise(3+i%4, uint64(i))...)
	}
	for name, b := range map[string][]byte{"table": le64(sha512K()), "in code": spread} {
		hits := Find(b)
		if len(hits) != 1 || hits[0].Variant.Family != "SHA-512" {
			t.Errorf("%s: got %v, want SHA-512 only", name, hits)
		}
	}
}

func TestNoiseIsQuiet(t *testing.T) {
	b := noise(32<<20, 42)
	if hits := Find(b); len(hits) != 0 {
		t.Errorf("found algorithms in random bytes: %v", hits)
	}
	if hits := Instructions(b); len(hits) != 0 {
		t.Errorf("found instructions in random bytes: %v", hits)
	}
}

func TestInstructions(t *testing.T) {
	enc, last := []byte{0x66, 0x0F, 0x38, 0xDC, 0xC1}, []byte{0x66, 0x0F, 0x38, 0xDD, 0xC2}
	full := append(bytes.Repeat(enc, 9), last...)
	if hits := Instructions(append(full, 0, 0, 0, 0)); len(hits) != 1 || hits[0].Variant.Family != "AES" {
		t.Errorf("full AES: got %v", hits)
	}
	// Hash maps in Go and Rust use AES rounds without the final one.
	if hits := Instructions(append(bytes.Repeat(enc, 9), 0, 0, 0, 0)); len(hits) != 0 {
		t.Errorf("hash map code was taken for AES: %v", hits)
	}
}

func BenchmarkFind(b *testing.B) {
	data := noise(8<<20, 1)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		Find(data)
	}
}
