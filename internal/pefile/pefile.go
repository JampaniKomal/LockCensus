// Package pefile reads Windows EXE and DLL files: sections, imports, exports,
// version details and signatures. Every read is bounds-checked, because the
// scanner opens files it does not trust.
package pefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"unicode/utf16"
)

// Section is one mapped part of the file.
type Section struct {
	Name       string
	RVA, Size  uint32 // where it sits in memory
	Off, Raw   uint32 // where it sits in the file
	Executable bool
}

// Dir is one entry of the data directory table.
type Dir struct{ RVA, Size uint32 }

// Data directory numbers used here.
const (
	dirExport   = 0
	dirImport   = 1
	dirResource = 2
	dirSecurity = 4
	dirDelay    = 13
	dirCLR      = 14
)

// File is an opened PE file.
type File struct {
	Data     []byte
	Machine  uint16
	Is64     bool
	Base     uint64
	Sections []Section
	Dirs     [16]Dir
}

// Machine types whose code the scanner can read.
const (
	MachineX86 = 0x14c
	MachineX64 = 0x8664
)

// Import is one function taken from another DLL.
type Import struct {
	DLL  string // lower case
	Name string // empty for an import by number
	Slot uint32 // RVA of the pointer that calls go through
}

func u16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func u32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

func u64(b []byte, off int) uint64 {
	if off < 0 || off+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[off:])
}

// IsPE reports whether b starts like an EXE or DLL.
func IsPE(b []byte) bool {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := int(u32(b, 0x3c))
	return off > 0 && off+4 <= len(b) && string(b[off:off+4]) == "PE\x00\x00"
}

// Open reads the headers.
func Open(b []byte) (*File, error) {
	if !IsPE(b) {
		return nil, errors.New("not a Windows program file")
	}
	h := int(u32(b, 0x3c)) + 4
	f := &File{Data: b, Machine: u16(b, h)}
	count, optSize := int(u16(b, h+2)), int(u16(b, h+16))
	opt := h + 20
	dirs := 0
	switch u16(b, opt) {
	case 0x10b:
		f.Base = uint64(u32(b, opt+28))
		dirs = opt + 96
	case 0x20b:
		f.Is64 = true
		f.Base = u64(b, opt+24)
		dirs = opt + 112
	default:
		return nil, errors.New("unknown program header")
	}
	for i := range min(int(u32(b, dirs-4)), 16) {
		f.Dirs[i] = Dir{u32(b, dirs+8*i), u32(b, dirs+8*i+4)}
	}
	if count > 200 {
		return nil, errors.New("too many sections")
	}
	for i := range count {
		s := opt + optSize + 40*i
		if s+40 > len(b) {
			break
		}
		f.Sections = append(f.Sections, Section{
			Name: strings.TrimRight(string(b[s:s+8]), "\x00"), Size: u32(b, s+8), RVA: u32(b, s+12),
			Raw: u32(b, s+16), Off: u32(b, s+20), Executable: u32(b, s+36)&0x20000000 != 0,
		})
	}
	return f, nil
}

// Bytes returns the section's contents in the file.
func (f *File) Bytes(s Section) []byte {
	start := min(uint64(s.Off), uint64(len(f.Data)))
	end := min(start+uint64(s.Raw), uint64(len(f.Data)))
	return f.Data[start:end]
}

// Offset turns a memory address (RVA) into a file position, or -1.
func (f *File) Offset(rva uint32) int {
	for _, s := range f.Sections {
		if rva >= s.RVA && uint64(rva) < uint64(s.RVA)+uint64(s.Raw) {
			off := uint64(rva-s.RVA) + uint64(s.Off)
			if off < uint64(len(f.Data)) {
				return int(off)
			}
		}
	}
	return -1
}

// RVA turns a file position into a memory address, or 0.
func (f *File) RVA(off int) uint32 {
	for _, s := range f.Sections {
		if uint64(off) >= uint64(s.Off) && uint64(off) < uint64(s.Off)+uint64(s.Raw) {
			return uint32(off) - s.Off + s.RVA
		}
	}
	return 0
}

// From returns the file contents starting at an RVA.
func (f *File) From(rva uint32) []byte {
	off := f.Offset(rva)
	if off < 0 {
		return nil
	}
	return f.Data[off:]
}

// Text reads zero-ended plain text at an RVA.
func (f *File) Text(rva uint32) string {
	b := f.From(rva)
	for i := range min(len(b), 512) {
		if b[i] == 0 {
			return string(b[:i])
		}
	}
	return ""
}

// Managed returns the .NET header directory, if the file is a .NET assembly.
func (f *File) Managed() (Dir, bool) {
	d := f.Dirs[dirCLR]
	return d, d.RVA != 0 && d.Size != 0
}

const maxImports = 100_000

// Imports lists the functions the file takes from other DLLs, including those
// loaded only when first used.
func (f *File) Imports() []Import {
	var out []Import
	size := uint32(4)
	if f.Is64 {
		size = 8
	}
	read := func(dll string, names, slots uint32) {
		for i := uint32(0); len(out) < maxImports; i += size {
			b := f.From(names + i)
			var v uint64
			var ordinal bool
			if f.Is64 {
				v = u64(b, 0)
				ordinal = v>>63 != 0
			} else {
				v = uint64(u32(b, 0))
				ordinal = v>>31 != 0
			}
			if v == 0 {
				return
			}
			im := Import{DLL: dll, Slot: slots + i}
			if !ordinal && v <= math.MaxUint32 {
				im.Name = f.Text(uint32(v) + 2)
			}
			out = append(out, im)
		}
	}
	if d := f.Dirs[dirImport]; d.RVA != 0 {
		for i := uint32(0); i < 4096*20; i += 20 {
			b := f.From(d.RVA + i)
			names, name, slots := u32(b, 0), u32(b, 12), u32(b, 16)
			if name == 0 || slots == 0 {
				break
			}
			if names == 0 {
				names = slots
			}
			read(strings.ToLower(f.Text(name)), names, slots)
		}
	}
	if d := f.Dirs[dirDelay]; d.RVA != 0 {
		for i := uint32(0); i < 4096*32; i += 32 {
			b := f.From(d.RVA + i)
			name, slots, names := u32(b, 4), u32(b, 12), u32(b, 16)
			if name == 0 || u32(b, 0)&1 == 0 { // old absolute form
				break
			}
			read(strings.ToLower(f.Text(name)), names, slots)
		}
	}
	return out
}

// Exports lists the functions the file offers to others.
func (f *File) Exports() []string {
	d := f.Dirs[dirExport]
	if d.RVA == 0 {
		return nil
	}
	b := f.From(d.RVA)
	n, table := min(u32(b, 24), maxImports), u32(b, 32)
	t := f.From(table)
	var out []string
	for i := range int(n) {
		rva := u32(t, 4*i)
		if rva == 0 {
			break
		}
		out = append(out, f.Text(rva))
	}
	return out
}

// Version returns the ProductName, ProductVersion, CompanyName and similar
// fields that Explorer shows under Details.
func (f *File) Version() map[string]string {
	d := f.Dirs[dirResource]
	if d.RVA == 0 {
		return nil
	}
	b := f.From(d.RVA)
	if uint64(d.Size) < uint64(len(b)) {
		b = b[:d.Size]
	}
	start := find16(b, "StringFileInfo")
	if start < 0 {
		return nil
	}
	b = b[start:]
	if len(b) > 1<<16 {
		b = b[:1<<16]
	}
	out := map[string]string{}
	for _, key := range []string{"ProductName", "ProductVersion", "FileVersion", "CompanyName", "FileDescription", "InternalName", "OriginalFilename"} {
		i := find16(b, key)
		if i < 6 {
			continue
		}
		words := int(u16(b, i-4)) // length of the value in characters
		p := i + 2*len(key) + 2
		p = (p-i+6+3)&^3 + i - 6 // values start on a four-byte boundary
		if v := strings.TrimSpace(text16(b, p, words)); v != "" {
			out[key] = v
		}
	}
	return out
}

func find16(b []byte, s string) int {
	return bytes.Index(b, append(Wide(s), 0, 0))
}

// Wide encodes s the way Windows stores text, as UTF-16.
func Wide(s string) []byte {
	var out []byte
	for _, r := range utf16.Encode([]rune(s)) {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

func text16(b []byte, off, n int) string {
	var w []uint16
	for i := range n {
		c := u16(b, off+2*i)
		if c == 0 {
			break
		}
		w = append(w, c)
	}
	return string(utf16.Decode(w))
}

// WideText reads zero-ended UTF-16 text at an RVA.
func (f *File) WideText(rva uint32, limit int) string {
	return text16(f.From(rva), 0, limit)
}

// Signatures returns the PKCS #7 blocks of the publisher's code signature.
func (f *File) Signatures() [][]byte {
	d := f.Dirs[dirSecurity] // for this one entry, RVA is a file position
	if d.RVA == 0 || uint64(d.RVA)+uint64(d.Size) > uint64(len(f.Data)) {
		return nil
	}
	b := f.Data[d.RVA : d.RVA+d.Size]
	var out [][]byte
	for len(b) > 8 && len(out) < 8 {
		n := int(u32(b, 0))
		if n < 8 || n > len(b) {
			break
		}
		if u16(b, 6) == 2 {
			out = append(out, b[8:n])
		}
		b = b[min((n+7)&^7, len(b)):]
	}
	return out
}

// Program returns the file with the publisher's signature blanked out. The
// signature uses cryptography too, but that says nothing about the program.
func (f *File) Program() []byte {
	d := f.Dirs[dirSecurity]
	if d.RVA == 0 || uint64(d.RVA)+uint64(d.Size) > uint64(len(f.Data)) {
		return f.Data
	}
	b := bytes.Clone(f.Data)
	clear(b[d.RVA : d.RVA+d.Size])
	return b
}

// end is where the last section stops. Anything after it was added later.
func (f *File) end() int {
	n := 0
	for _, s := range f.Sections {
		n = max(n, int(s.Off)+int(s.Raw))
	}
	return n
}

// Installer names the tool that made a setup program, or returns "". The real
// files are compressed inside it.
func (f *File) Installer() string {
	for _, s := range f.Sections {
		if s.Name == ".wixburn" {
			return "WiX"
		}
	}
	rest := f.Data[min(f.end(), len(f.Data)):]
	switch {
	case bytes.Contains(rest[:min(len(rest), 1<<20)], []byte("NullsoftInst")):
		return "NSIS"
	case bytes.Contains(f.Data, []byte("Inno Setup Setup Data (")):
		return "Inno Setup"
	case bytes.HasPrefix(rest, []byte("7z\xbc\xaf\x27\x1c")), bytes.HasPrefix(rest, []byte(";!@Install@!UTF-8!")):
		return "7-Zip"
	case strings.EqualFold(f.Version()["InternalName"], "Wextract"):
		return "IExpress"
	}
	return ""
}

// Packed names the packer or protector that hides the file's real code, if a
// known one was used.
func (f *File) Packed() string {
	for _, s := range f.Sections {
		n := strings.ToLower(s.Name)
		switch {
		case strings.HasPrefix(n, "upx"):
			return "UPX"
		case strings.HasPrefix(n, ".vmp"):
			return "VMProtect"
		case strings.HasPrefix(n, ".themida"), strings.HasPrefix(n, ".winlice"):
			return "Themida"
		case strings.HasPrefix(n, ".aspack"):
			return "ASPack"
		case strings.HasPrefix(n, ".enigma"):
			return "Enigma"
		case strings.HasPrefix(n, ".mpress"):
			return "MPRESS"
		}
	}
	return ""
}
