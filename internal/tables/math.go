package tables

import (
	"crypto/elliptic"
	"encoding/binary"
	"math"
	"math/big"
	"math/bits"
	"slices"
)

// This file calculates the fixed numbers inside each algorithm from the
// definition in its standard. Nothing here is copied from a crypto library, so
// a typing mistake cannot hide: the tests compare the results with known values.

// aesSBox builds the AES S-box (FIPS 197, section 5.1.1): the inverse of each
// byte in GF(2^8), followed by a fixed bit mix.
func aesSBox() (sbox, inverse [256]byte) {
	mul := func(a, b byte) byte {
		var p byte
		for ; b != 0; b >>= 1 {
			if b&1 != 0 {
				p ^= a
			}
			hi := a & 0x80
			a <<= 1
			if hi != 0 {
				a ^= 0x1b
			}
		}
		return p
	}
	for i := range 256 {
		var inv byte
		for j := 1; j < 256 && i != 0; j++ {
			if mul(byte(i), byte(j)) == 1 {
				inv = byte(j)
				break
			}
		}
		s := inv ^ bits.RotateLeft8(inv, 1) ^ bits.RotateLeft8(inv, 2) ^ bits.RotateLeft8(inv, 3) ^ bits.RotateLeft8(inv, 4) ^ 0x63
		sbox[i], inverse[s] = s, byte(i)
	}
	return sbox, inverse
}

// aesRound builds the 32-bit lookup table that fast AES code uses. Each word
// holds an S-box output multiplied by 2, 1, 1 and 3.
func aesRound(sbox [256]byte) []uint32 {
	out := make([]uint32, 8)
	for i := range out {
		s := uint32(sbox[i])
		s2 := s << 1
		if s2 > 0xff {
			s2 ^= 0x11b
		}
		out[i] = s2<<24 | s<<16 | s<<8 | (s2 ^ s)
	}
	return out
}

func primes(n int) []int64 {
	var out []int64
	for c := int64(2); len(out) < n; c++ {
		if !slices.ContainsFunc(out, func(p int64) bool { return c%p == 0 }) {
			out = append(out, c)
		}
	}
	return out
}

// rootBits returns the first n bits after the point of the k-th root of p.
func rootBits(p int64, k, n int) uint64 {
	target := new(big.Int).Lsh(big.NewInt(p), uint(k*n))
	lo, hi := big.NewInt(0), new(big.Int).Lsh(big.NewInt(p), uint(n))
	for lo.Cmp(hi) < 0 { // binary search for floor(root)
		mid := new(big.Int).Add(lo, hi)
		mid.Add(mid, big.NewInt(1)).Rsh(mid, 1)
		if new(big.Int).Exp(mid, big.NewInt(int64(k)), nil).Cmp(target) <= 0 {
			lo = mid
		} else {
			hi = mid.Sub(mid, big.NewInt(1))
		}
	}
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))
	return new(big.Int).And(lo, mask).Uint64()
}

// sha512K: cube roots of the first 80 primes (FIPS 180-4). SHA-256 uses the
// first half of the first 64.
func sha512K() []uint64 {
	var out []uint64
	for _, p := range primes(80) {
		out = append(out, rootBits(p, 3, 64))
	}
	return out
}

func sha256K() []uint32 {
	var out []uint32
	for _, k := range sha512K()[:64] {
		out = append(out, uint32(k>>32))
	}
	return out
}

// scaledRoot returns 2^30 times the k-th root of p, the pattern behind the
// SHA-1 and RIPEMD-160 round constants.
func scaledRoot(p int64, k int) uint32 {
	return uint32(math.Pow(float64(p), 1/float64(k)) * (1 << 30))
}

// md5T: 2^32 times the sine of 1 to 64 (RFC 1321).
func md5T() []uint32 {
	out := make([]uint32, 64)
	for i := range out {
		out[i] = uint32(math.Abs(math.Sin(float64(i+1))) * (1 << 32))
	}
	return out
}

// keccakRC: round constants from an 8-bit shift register (FIPS 202).
func keccakRC() []uint64 {
	out := make([]uint64, 24)
	r := byte(1)
	for i := range out {
		for j := range 7 {
			if r&1 != 0 {
				out[i] |= 1 << (1<<j - 1)
			}
			if r&0x80 != 0 {
				r = r<<1 ^ 0x71
			} else {
				r <<= 1
			}
		}
	}
	return out
}

// piBits returns the first n bits of pi, starting at its leading 11 (binary),
// using Machin's formula: pi = 16 arctan(1/5) - 4 arctan(1/239).
func piBits(n int) []byte {
	const guard = 64
	one := new(big.Int).Lsh(big.NewInt(1), uint(n+guard))
	arctan := func(x int64) *big.Int {
		sum, term := new(big.Int), new(big.Int).Div(one, big.NewInt(x))
		for i := int64(1); term.Sign() != 0; i += 2 {
			t := new(big.Int).Div(term, big.NewInt(i))
			if i%4 == 1 {
				sum.Add(sum, t)
			} else {
				sum.Sub(sum, t)
			}
			term.Div(term, big.NewInt(x*x))
		}
		return sum
	}
	pi := arctan(5)
	pi.Mul(pi, big.NewInt(16)).Sub(pi, new(big.Int).Mul(arctan(239), big.NewInt(4)))
	return pi.Rsh(pi, guard+2).Bytes() // pi has two bits before the point
}

// eBits returns the first n bits of e, which also has two bits before the point.
func eBits(n int) []byte {
	const guard = 64
	term := new(big.Int).Lsh(big.NewInt(1), uint(n+guard))
	sum := new(big.Int).Set(term)
	for i := int64(1); term.Sign() != 0; i++ {
		term.Div(term, big.NewInt(i))
		sum.Add(sum, term)
	}
	return sum.Rsh(sum, guard+2).Bytes()
}

// blowfishP: the digits of pi after the point.
func blowfishP() []uint32 {
	frac := new(big.Int).SetBytes(piBits(8*36 + 2))
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 8*36), big.NewInt(1))
	b := frac.And(frac, mask).FillBytes(make([]byte, 36))
	out := make([]uint32, 9)
	for i := range out {
		out[i] = binary.BigEndian.Uint32(b[4*i:])
	}
	return out
}

// nttRoots lists the powers of a root of unity in bit-reversed order, as the
// lattice schemes ML-KEM and ML-DSA store them. scale is 1, or the Montgomery
// factor used by most code.
func nttRoots(root, q, scale int64, logN int) []int64 {
	out := make([]int64, 1<<logN)
	for i := range out {
		e := int64(bits.Reverse32(uint32(i)) >> (32 - logN))
		v := new(big.Int).Exp(big.NewInt(root), big.NewInt(e), big.NewInt(q))
		v.Mul(v, big.NewInt(scale)).Mod(v, big.NewInt(q))
		out[i] = v.Int64()
	}
	return out
}

// centred moves values from 0..q-1 to the range around zero.
func centred(in []int64, q int64) []int64 {
	out := slices.Clone(in)
	for i, v := range out {
		if v > q/2 {
			out[i] = v - q
		}
	}
	return out
}

// desBox1 is the first DES S-box (FIPS 46-3). The designers chose these numbers
// by hand, so they cannot be calculated.
var desBox1 = []byte{
	14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
	0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
	4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
	15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
}

// desSP combines S-box 1 with the P permutation, as fast DES code does.
func desSP() []uint32 {
	perm := []int{16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25}
	out := make([]uint32, 8)
	for i := range out {
		row, col := (i>>4&2)|i&1, i>>1&15
		in := uint32(desBox1[row*16+col]) << 28
		var v uint32
		for j, from := range perm {
			v |= in >> (32 - from) & 1 << (31 - j)
		}
		out[i] = bits.RotateLeft32(v, 1)
	}
	return out
}

type curve struct {
	name   string
	values [][]byte // order, b and the base point, big-endian
}

func nistCurves() []curve {
	var out []curve
	for _, c := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		p := c.Params()
		size := (p.BitSize + 7) / 8
		out = append(out, curve{p.Name, [][]byte{p.N.FillBytes(make([]byte, size)), p.B.FillBytes(make([]byte, size)), p.Gx.FillBytes(make([]byte, size))}})
	}
	return out
}

func le32(w []uint32) []byte {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func be32(w []uint32) []byte {
	var b []byte
	for _, x := range w {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func le64(w []uint64) []byte {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint64(b, x)
	}
	return b
}

func be64(w []uint64) []byte {
	var b []byte
	for _, x := range w {
		b = binary.BigEndian.AppendUint64(b, x)
	}
	return b
}

func le16s(w []int64) []byte {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint16(b, uint16(x))
	}
	return b
}

func le32s(w []int64) []byte {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint32(b, uint32(x))
	}
	return b
}

func reversed(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}

// repeated writes every group of n bytes twice, a layout that OpenSSL uses so
// that wide vector instructions can load two copies at once.
func repeated(b []byte, n int) []byte {
	var out []byte
	for i := 0; i+n <= len(b); i += n {
		out = append(out, b[i:i+n]...)
		out = append(out, b[i:i+n]...)
	}
	return out
}

// desPC1 and desPC2 say which key bits DES uses, in which order (FIPS 46-3).
var (
	desPC1 = []byte{57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4}
	desPC2 = []byte{14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32}
)

// asconStart runs the Ascon permutation of SP 800-232 once over a start value.
// Programs keep the result as a table to save that work.
func asconStart(iv uint64) []uint64 {
	s := [5]uint64{iv}
	for i := range uint64(12) {
		s[2] ^= 0xf0 - i*0x10 + i
		s[0] ^= s[4]
		s[4] ^= s[3]
		s[2] ^= s[1]
		var t [5]uint64
		for k := range t {
			t[k] = ^s[k] & s[(k+1)%5]
		}
		for k := range s {
			s[k] ^= t[(k+1)%5]
		}
		s[1] ^= s[0]
		s[0] ^= s[4]
		s[3] ^= s[2]
		s[2] = ^s[2]
		for k, turn := range [5][2]int{{19, 28}, {61, 39}, {1, 6}, {10, 17}, {7, 41}} {
			s[k] ^= bits.RotateLeft64(s[k], -turn[0]) ^ bits.RotateLeft64(s[k], -turn[1])
		}
	}
	return s[:]
}

// lowHalves returns the second 32 bits of each number.
func lowHalves(in []uint64) []uint32 {
	out := make([]uint32, len(in))
	for i, v := range in {
		out[i] = uint32(v)
	}
	return out
}

// widened stores each byte as a little-endian number of the given size.
func widened(b []byte, size int) []byte {
	out := make([]byte, len(b)*size)
	for i, v := range b {
		out[i*size] = v
	}
	return out
}
