// Package tables finds algorithms by the fixed numbers they cannot work
// without. AES needs its S-box and SHA-256 needs its 64 round constants, no
// matter who wrote the code. A match proves the algorithm is present. It does
// not prove that anything uses it.
package tables

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
)

// Hit is one algorithm found in a block of bytes.
type Hit struct {
	Variant catalog.Variant
	What    string // the table that matched
	Offset  int
}

// pattern is a run of bytes that identifies an algorithm.
type pattern struct {
	v    catalog.Variant
	what string
	b    []byte
}

// cluster is a set of 32-bit numbers that compilers scatter through the code
// instead of keeping in a table. Enough of them close together is a match.
type cluster struct {
	v      catalog.Variant
	what   string
	words  []uint32
	need   int
	window int
	not    []uint32 // numbers that mean it is a different algorithm after all
	low    []uint32 // for each word, the number right before it that makes it half of a longer one
}

type index struct {
	first    [1 << 16]bool // quick test on the first two bytes
	patterns map[uint32][]*pattern
	words    map[uint32][]wordRef
	clusters []cluster
}

type wordRef struct{ cluster, word int }

// veto is the word number of a "not" entry.
const veto = -1

const minPattern = 16

// distinctive picks the first part of a table that changes often enough to be a
// fingerprint. The order of the P-521 curve, for one, starts with a long run of
// FF, and that matches half the programs in the world. 32 bytes are enough for
// most tables. Small numbers stored in 8 bytes each are mostly zeros and need more.
func distinctive(b []byte) []byte {
	const need = 12
	for size := 32; size <= 128; size *= 2 {
		for i := 0; i == 0 || i+size <= len(b); i++ {
			part := b[i:min(i+size, len(b))]
			changes := 0
			for k := 1; k < len(part); k++ {
				if part[k] != part[k-1] {
					changes++
				}
			}
			if len(part) >= minPattern && changes >= need {
				return part
			}
		}
	}
	return nil
}

var get = sync.OnceValue(build)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func build() *index {
	x := &index{patterns: map[uint32][]*pattern{}, words: map[uint32][]wordRef{}}
	add := func(v catalog.Variant, what string, forms ...[]byte) {
		for _, b := range forms {
			b = distinctive(b)
			if b == nil {
				panic("pattern too weak: " + what)
			}
			key := binary.LittleEndian.Uint32(b)
			x.patterns[key] = append(x.patterns[key], &pattern{v, what, b})
		}
	}
	fam := func(n string) catalog.Variant { return catalog.Variant{Family: n} }

	// AES.
	sbox, inverse := aesSBox()
	add(fam("AES"), "AES S-box", sbox[:])
	add(fam("AES"), "AES inverse S-box", inverse[:])
	round := aesRound(sbox)
	for r := range 4 {
		turned := make([]uint32, len(round))
		for i, w := range round {
			turned[i] = w>>(8*r) | w<<(32-8*r)
		}
		add(fam("AES"), "AES round table", le32(turned), be32(turned), repeated(le32(turned), 4))
	}

	// Hashes.
	k256 := sha256K()
	add(fam("SHA-256"), "SHA-256 round constants", le32(k256), be32(k256), repeated(le32(k256), 16))
	k512 := sha512K()
	add(fam("SHA-512"), "SHA-512 round constants", le64(k512), be64(k512), repeated(le64(k512), 16))
	add(fam("Keccak"), "SHA-3 round constants", le64(keccakRC()), be64(keccakRC()))
	add(fam("MD2"), "MD2 table", unhex("292e43c9a2d87c013d3654a1ecf00613"))
	add(fam("Whirlpool"), "Whirlpool S-box", unhex("1823c6e887b8014f36a6d2f5796f9152"), unhex("18186018c07830d823238c2305af4626"))
	order := unhex("0e0a0408090f0d06010c00020b070503") // the second row, as the first is just 0 to 15
	add(fam("BLAKE2"), "BLAKE2 message order", order, widened(order, 4), widened(order, 8))
	order = unhex("0206030a0700040d010b0c05090e0f08")
	add(fam("BLAKE3"), "BLAKE3 message order", order, widened(order, 4), widened(order, 8))
	for _, iv := range []uint64{0x0000080100cc0002, 0x0000080000cc0003} { // Ascon-Hash256 and Ascon-XOF128
		add(fam("Ascon"), "Ascon start values", le64(asconStart(iv)), be64(asconStart(iv)))
	}

	// Older and regional ciphers.
	add(fam("DES"), "DES S-box", desBox1)
	for _, order := range [][]byte{desPC1, desPC2} {
		fromZero := slices.Clone(order)
		for i := range fromZero {
			fromZero[i]--
		}
		for _, o := range [][]byte{order, fromZero} {
			add(fam("DES"), "DES key bit order", o, widened(o, 4))
		}
	}
	// Two tables that most fast versions share, starting with Eric Young's.
	add(fam("DES"), "DES key table", le32([]uint32{0, 0x10, 0x20000000, 0x20000010, 0x10000, 0x10010, 0x20010000, 0x20010010}))
	add(fam("DES"), "DES round table", le32([]uint32{0x00820200, 0x00020000, 0x80800000, 0x80820200, 0x00800000, 0x80020200, 0x80020000, 0x80800000}))
	add(fam("DES"), "DES round table", le32(desSP()), be32(desSP()), le32([]uint32{0x02080800, 0x00080000, 0x02000002, 0x02080802, 0x02000000, 0x00080802, 0x00080002, 0x02000002}))
	pi := blowfishP()
	add(fam("Blowfish"), "Blowfish P-array", le32(pi), be32(pi))
	add(fam("RC2"), "RC2 table", unhex("d978f9c419ddb5ed28e9fd794aa0d89d"))
	cast := []uint32{0x30fb40d4, 0x9fa0ff0b, 0x6beccd2f, 0x3f258c7a}
	add(fam("CAST5"), "CAST5 S-box", le32(cast), be32(cast))
	camellia := unhex("70822cecb327c0e5e4855735ea0cae41")
	var wideCamellia []uint32
	for _, s := range camellia[:8] {
		wideCamellia = append(wideCamellia, uint32(s)*0x01010100)
	}
	add(fam("Camellia"), "Camellia S-box", camellia, le32(wideCamellia), be32(wideCamellia))
	add(fam("SM4"), "SM4 S-box", unhex("d690e9fecce13db716b614c228fb2c05"))
	add(fam("SEED"), "SEED table", le32([]uint32{0x2989a1a8, 0x05858184, 0x16c6d2d4, 0x13c3d3d0}), unhex("a985d6d3541dac255d43181e51fcca63"))
	add(fam("ARIA"), "ARIA S-box", unhex("e24e54fc944ac2cc620d466a3c4d8bd1"))
	add(fam("Twofish"), "Twofish table", unhex("a967b3e804fda3769a928078e4ddd138"))
	add(fam("ChaCha20"), "ChaCha20 or Salsa20 constant", []byte("expand 32-byte k"))
	add(fam("AEGIS"), "AEGIS constants", unhex("000101020305080d1522375990e97962"), unhex("db3d18556dc22ff12011314273b528dd"))
	for _, text := range []string{"OrpheanBeholderScryDoubt", "OxychromaticBlowfishSwatDynamite"} {
		// Compilers like to split the end off, so 16 bytes have to do.
		add(fam("bcrypt"), "bcrypt text", []byte(text[:16]), wordSwapped(text[:16]), utf16(text))
	}

	// Argon2 has no numbers of its own, but it writes its name into every hash.
	for _, text := range []string{"argon2id", "Argon2id"} {
		key := binary.LittleEndian.Uint32([]byte(text))
		x.patterns[key] = append(x.patterns[key], &pattern{fam("Argon2"), fmt.Sprintf("text %q", text), []byte(text)})
	}

	// Elliptic curves, as bytes and as little-endian machine words.
	for _, c := range nistCurves() {
		for _, v := range c.values {
			add(catalog.Variant{Family: "EC", Curve: c.name}, c.name+" curve numbers", v, reversed(v))
		}
	}
	for name, values := range map[string][]string{
		"secp256k1":       {"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"},
		"brainpoolP256r1": {"a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377"},
	} {
		for _, v := range values {
			add(catalog.Variant{Family: "EC", Curve: name}, name+" curve numbers", unhex(v), reversed(unhex(v)))
		}
	}
	add(fam("SM2"), "SM2 curve numbers", unhex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123"), reversed(unhex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123")))
	d := unhex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
	add(fam("Curve25519"), "Curve25519 numbers", d, reversed(d),
		le32s([]int64{-10913610, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719}),
		le64([]uint64{929955233495203, 466365720129213, 1662059464998953, 2033849074728123}),
		unhex("edd3f55c1a631258d69cf7a2def9de14"))

	// Diffie-Hellman groups: RFC 3526 builds its primes from pi, RFC 7919 from e.
	piHead, eHead := piBits(256), eBits(256)
	add(fam("DH"), "RFC 3526 Diffie-Hellman prime", piHead, reversed(piHead[:16]))
	add(fam("DH"), "RFC 7919 Diffie-Hellman prime", eHead, reversed(eHead[:16]))

	// RSA has no table of its own, but PKCS #1 signatures carry these headers.
	for hash, head := range map[string]string{
		"MD5": "3020300c06082a864886f70d020505000410", "SHA-256": "3031300d060960864801650304020105000420",
		"SHA-384": "3041300d060960864801650304020205000430", "SHA-512": "3051300d060960864801650304020305000440",
	} {
		add(catalog.Variant{Family: "RSA", Use: "signature", Hash: hash}, "RSA signature header for "+hash, unhex(head))
	}

	// Post-quantum schemes.
	const qKEM, qDSA = 3329, 8380417
	plain, mont := nttRoots(17, qKEM, 1, 7), nttRoots(17, qKEM, 1<<16, 7)
	add(fam("ML-KEM"), "ML-KEM number table", le16s(plain[1:]), le16s(mont[1:]), le16s(centred(mont, qKEM)[1:]), le16s(centred(plain, qKEM)[1:]))
	plain, mont = nttRoots(1753, qDSA, 1, 8), nttRoots(1753, qDSA, 1<<32, 8)
	add(fam("FN-DSA"), "FN-DSA number table", le16s(nttRoots(7, 12289, 1<<16, 10)))
	add(fam("ML-DSA"), "ML-DSA number table", le32s(plain[1:]), le32s(mont[1:]), le32s(centred(mont, qDSA)[1:]), le32s(centred(plain, qDSA)[1:]))

	// Constants that usually sit inside the code.
	x.clusters = []cluster{
		{v: fam("SHA-1"), what: "SHA-1 round constants", words: []uint32{scaledRoot(2, 2), scaledRoot(3, 2), scaledRoot(5, 2), scaledRoot(10, 2)}, need: 4, window: 8 << 10},
		// MD4 uses two of the four SHA-1 numbers, and RIPEMD-160 uses those two as well.
		{v: fam("MD4"), what: "MD4 round constants", words: []uint32{scaledRoot(2, 2), scaledRoot(3, 2)}, need: 2, window: 8 << 10, not: []uint32{scaledRoot(5, 2), scaledRoot(10, 2), scaledRoot(2, 3), scaledRoot(7, 2)}},
		{v: fam("MD5"), what: "MD5 round constants", words: md5T(), need: 40, window: 16 << 10},
		{v: fam("RIPEMD-160"), what: "RIPEMD-160 round constants", words: []uint32{scaledRoot(2, 3), scaledRoot(3, 3), scaledRoot(5, 3), scaledRoot(7, 3), scaledRoot(7, 2)}, need: 5, window: 16 << 10},
		// The first halves of the SHA-512 constants are the SHA-256 constants.
		{v: fam("SHA-256"), what: "SHA-256 round constants", words: k256, need: 40, window: 16 << 10, low: lowHalves(k512)[:64]},
		{v: fam("SHA-512"), what: "SHA-512 round constants", words: lowHalves(k512), need: 50, window: 16 << 10},
		{v: fam("ChaCha20"), what: "ChaCha20 or Salsa20 constant", words: []uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}, need: 4, window: 1 << 10},
		// Poly1305 clears the same bits of its key in every version. How they are spread depends on the word size.
		{v: fam("Poly1305"), what: "Poly1305 key mask", words: []uint32{0x3ffff03, 0x3ffc0ff, 0x3f03fff}, need: 3, window: 1 << 10},
		{v: fam("Poly1305"), what: "Poly1305 key mask", words: []uint32{0x0fffffff, 0xffc0ffff, 0xfffffc0f}, need: 3, window: 256},
		{v: fam("SM3"), what: "SM3 start values", words: []uint32{0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e}, need: 8, window: 1 << 10},
		// The text "somepseudorandomlygeneratedbytes", as numbers.
		{v: fam("SipHash"), what: "SipHash start values", words: []uint32{0x70736575, 0x736f6d65, 0x6e646f6d, 0x646f7261, 0x6e657261, 0x6c796765, 0x79746573, 0x74656462}, need: 8, window: 1 << 10},
	}
	for c, cl := range x.clusters {
		for w, word := range cl.words {
			x.words[word] = append(x.words[word], wordRef{c, w})
		}
		for _, word := range cl.not {
			x.words[word] = append(x.words[word], wordRef{c, veto})
		}
	}
	mark := func(key uint32) { x.first[uint16(key)] = true }
	for key := range x.patterns {
		mark(key)
	}
	for key := range x.words {
		mark(key)
	}
	return x
}

type wordHit struct{ word, offset int }

// Find reports every algorithm whose table appears in b, once each.
func Find(b []byte) []Hit {
	x := get()
	seen := map[string]bool{}
	var out []Hit
	report := func(v catalog.Variant, what string, off int) {
		if key := v.Name(); !seen[key] {
			seen[key] = true
			out = append(out, Hit{v, what, off})
		}
	}
	loose := make([][]wordHit, len(x.clusters))
	for i := 0; i+4 <= len(b); i++ {
		if !x.first[uint16(b[i])|uint16(b[i+1])<<8] {
			continue
		}
		key := binary.LittleEndian.Uint32(b[i:])
		for _, p := range x.patterns[key] {
			if i+len(p.b) <= len(b) && string(b[i:i+len(p.b)]) == string(p.b) {
				report(p.v, p.what, i)
			}
		}
		for _, r := range x.words[key] {
			if low := x.clusters[r.cluster].low; low != nil && i >= 4 && binary.LittleEndian.Uint32(b[i-4:]) == low[r.word] {
				continue
			}
			loose[r.cluster] = append(loose[r.cluster], wordHit{r.word, i})
		}
	}
	for c, hits := range loose {
		if off, ok := x.clusters[c].match(hits); ok {
			report(x.clusters[c].v, x.clusters[c].what, off)
		}
	}
	slices.SortStableFunc(out, func(a, b Hit) int { return a.Offset - b.Offset })
	return out
}

// match slides a window over the hits, which are in file order, and counts the
// different numbers inside it.
func (c cluster) match(hits []wordHit) (int, bool) {
	if c.not != nil && slices.ContainsFunc(hits, func(h wordHit) bool { return h.word == veto }) {
		return 0, false
	}
	count := map[int]int{}
	start := 0
	for end, h := range hits {
		count[h.word]++
		for hits[end].offset-hits[start].offset > c.window {
			w := hits[start].word
			if count[w]--; count[w] == 0 {
				delete(count, w)
			}
			start++
		}
		if len(count) >= c.need {
			return hits[start].offset, true
		}
	}
	return 0, false
}

// Instructions looks for the processor's own AES and SHA instructions in
// machine code for x86 and x64. Go and Rust also use single AES rounds to hash
// map keys, so a match needs the final-round instruction as well.
func Instructions(code []byte) []Hit {
	var out []Hit
	const span = 256
	type seen struct{ round, last, key int }
	aes := seen{-span, -span, 0}
	rounds := 0
	var aesDone, shaDone, sha1Done bool
	sha := map[byte]int{}
	for i := 0; i+4 < len(code); i++ {
		if code[i] != 0x0F || code[i+1] != 0x38 {
			continue
		}
		op := code[i+2]
		switch {
		case op >= 0xDC && op <= 0xDF && !aesDone:
			if i == 0 || (code[i-1] != 0x66 && (i < 2 || code[i-2] != 0x66)) {
				continue
			}
			if i-aes.round > span {
				rounds = 0
			}
			aes.round = i
			if op == 0xDC || op == 0xDE {
				rounds++
			} else if rounds >= 3 {
				aesDone = true
				out = append(out, Hit{catalog.Variant{Family: "AES"}, "AES processor instructions", i})
			}
		case op >= 0xC8 && op <= 0xCD:
			sha[op] = i + 1
			near := func(ops ...byte) bool {
				for _, o := range ops {
					if sha[o] == 0 || i-sha[o] > span {
						return false
					}
				}
				return true
			}
			if !shaDone && near(0xCB, 0xCC, 0xCD) {
				shaDone = true
				out = append(out, Hit{catalog.Variant{Family: "SHA-256"}, "SHA-256 processor instructions", i})
			}
			if !sha1Done && near(0xC8, 0xC9, 0xCA) {
				sha1Done = true
				out = append(out, Hit{catalog.Variant{Family: "SHA-1"}, "SHA-1 processor instructions", i})
			}
		}
	}
	return out
}

// wordSwapped is how a text looks when code keeps it as 32-bit numbers.
func wordSwapped(s string) []byte {
	b := []byte(s)
	for i := 0; i+4 <= len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	return b
}

// utf16 is how .NET stores a text.
func utf16(s string) []byte {
	var b []byte
	for i := range len(s) {
		b = append(b, s[i], 0)
	}
	return b
}
