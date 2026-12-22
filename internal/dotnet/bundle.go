package dotnet

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
)

// bundleMark is the fixed value that .NET puts in a single-file program, right
// after the position of the file list. It is the SHA-256 of ".net core bundle".
var bundleMark = []byte{
	0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
	0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
}

// Entry is one file packed inside a single-file program.
type Entry struct {
	Path string
	data []byte
	size int64 // unpacked size, when data is compressed
	zip  bool
}

// Size is the unpacked size.
func (e Entry) Size() int64 { return e.size }

// Open unpacks the entry.
func (e Entry) Open() ([]byte, error) {
	if !e.zip {
		return e.data, nil
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(e.data)), e.size+1))
	if err == nil && int64(len(out)) > e.size {
		err = errors.New("packed file is larger than it claims")
	}
	return out, err
}

// Bundle lists the files inside a single-file .NET program. It returns nil for
// any other program.
func Bundle(b []byte) (out []Entry) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	i := bytes.Index(b, bundleMark)
	if i < 8 {
		return nil
	}
	p := int64(binary.LittleEndian.Uint64(b[i-8:]))
	if p <= 0 || p >= int64(len(b)) { // zero in a program that is not bundled
		return nil
	}
	i8 := func() int64 { p += 8; return int64(binary.LittleEndian.Uint64(b[p-8:])) }
	text := func() string {
		n, shift := int64(0), 0
		for {
			c := b[p]
			p++
			n |= int64(c&0x7f) << shift
			if c&0x80 == 0 {
				break
			}
			shift += 7
		}
		p += n
		return string(b[p-n : p])
	}
	major := binary.LittleEndian.Uint32(b[p:])
	count := binary.LittleEndian.Uint32(b[p+8:])
	p += 12
	text() // bundle id
	if major >= 2 {
		p += 40 // positions of two settings files, and flags
	}
	for range min(count, 20000) {
		e := Entry{}
		off := i8()
		e.size = i8()
		stored := e.size
		if major >= 6 {
			if packed := i8(); packed > 0 {
				stored, e.zip = packed, true
			}
		}
		p++ // file type
		e.Path = text()
		e.data = b[off : off+stored]
		out = append(out, e)
	}
	return out
}
