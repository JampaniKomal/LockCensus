package native

import (
	"golang.org/x/arch/x86/x86asm"

	"github.com/JampaniKomal/LockCensus/internal/pefile"
)

// watched lists the Windows functions whose arguments name an algorithm. args
// says which argument holds it, counting from 1.
type watched struct {
	arg  int
	kind string // how to read it: see the constants below
}

const (
	kindWide   = "wide"   // UTF-16 name, such as L"AES"
	kindAnsi   = "ansi"   // plain name, such as "AES-256-GCM"
	kindMode   = "mode"   // UTF-16 chaining mode
	kindID     = "id"     // CryptoAPI number
	kindHandle = "handle" // fixed CNG handle, new in Windows 10
)

var windows = map[string]watched{
	"BCryptOpenAlgorithmProvider": {2, kindWide},
	"NCryptCreatePersistedKey":    {3, kindWide},
	"BCryptSetProperty":           {3, kindMode},
	"CryptCreateHash":             {2, kindID},
	"CryptDeriveKey":              {2, kindID},
	"CryptGenKey":                 {2, kindID},
	"BCryptHash":                  {1, kindHandle},
	"BCryptCreateHash":            {1, kindHandle},
	"BCryptGenerateSymmetricKey":  {1, kindHandle},
	"BCryptGenerateKeyPair":       {1, kindHandle},
	"BCryptImportKeyPair":         {1, kindHandle},
	"BCryptDeriveKeyPBKDF2":       {1, kindHandle},
	// OpenSSL functions that take a name.
	"EVP_get_cipherbyname": {1, kindAnsi},
	"EVP_get_digestbyname": {1, kindAnsi},
	"EVP_CIPHER_fetch":     {2, kindAnsi},
	"EVP_MD_fetch":         {2, kindAnsi},
}

// calgs maps CryptoAPI algorithm numbers (wincrypt.h) to names.
var calgs = map[int64]string{
	0x8001: "MD2", 0x8002: "MD4", 0x8003: "MD5", 0x8004: "SHA1", 0x8009: "HMAC", 0x800c: "SHA256", 0x800d: "SHA384", 0x800e: "SHA512",
	0x6601: "DES", 0x6602: "RC2", 0x6603: "3DES", 0x6604: "DESX", 0x6609: "3DES", 0x660d: "RC5", 0x660e: "AES-128", 0x660f: "AES-192", 0x6610: "AES-256", 0x6611: "AES", 0x6801: "RC4",
	0x2400: "RSA", 0xa400: "RSA", 0x2200: "DSA", 0x2203: "ECDSA", 0xaa01: "DH", 0xaa02: "DH", 0xaa05: "ECDH", 0xae06: "ECDH",
	1: "RSA", 2: "RSA", // AT_KEYEXCHANGE and AT_SIGNATURE, which the standard providers make with RSA
}

// handles maps the fixed handles in bcrypt.h to names.
var handles = map[int64]string{
	0x01: "MD2", 0x11: "MD4", 0x21: "MD5", 0x31: "SHA1", 0x41: "SHA256", 0x51: "SHA384", 0x61: "SHA512", 0x71: "RC4",
	0x91: "HMACMD5", 0xa1: "HMACSHA1", 0xb1: "HMACSHA256", 0xc1: "HMACSHA384", 0xd1: "HMACSHA512", 0xe1: "RSA", 0xf1: "ECDSA", 0x101: "AES-CMAC", 0x111: "AES-GMAC",
	0x141: "3DES-CBC", 0x151: "3DES-ECB", 0x161: "3DES-CFB", 0x171: "3DES-CBC", 0x181: "3DES-ECB", 0x191: "3DES-CFB", 0x1a1: "AES-CBC", 0x1b1: "AES-ECB", 0x1c1: "AES-CFB", 0x1d1: "AES-CCM", 0x1e1: "AES-GCM",
	0x1f1: "DES-CBC", 0x201: "DES-ECB", 0x211: "DES-CFB", 0x221: "DESX", 0x231: "DESX", 0x241: "DESX", 0x251: "RC2-CBC", 0x261: "RC2-ECB", 0x271: "RC2-CFB",
	0x281: "DH", 0x291: "ECDH", 0x2a1: "ECDH_P256", 0x2b1: "ECDH_P384", 0x2c1: "ECDH_P521", 0x2d1: "DSA", 0x2e1: "ECDSA_P256", 0x2f1: "ECDSA_P384", 0x301: "ECDSA_P521", 0x311: "RSA_SIGN",
	0x331: "PBKDF2", 0x341: "SP800_108_CTR_HMAC", 0x381: "AES-XTS", 0x391: "HKDF", 0x3a1: "CHACHA20_POLY1305", 0x3b1: "SHA3-256", 0x3c1: "SHA3-384", 0x3d1: "SHA3-512",
}

// callSite is one call to a watched function, with the arguments that could be
// read from the instructions just before it.
type callSite struct {
	function string
	rva      uint32
	kind     string
	text     string // algorithm or mode name, empty when it could not be read
	mac      bool   // a hash opened for use as an HMAC
}

// operand is what the scanner knows about a register or a pushed argument.
type operand struct {
	number  int64
	address uint32 // RVA, when the value points into the file
	ok      bool
}

// callSites steps through the machine code of f and reads the arguments of
// each call to a watched function. slots maps import slots to function names.
func callSites(f *pefile.File, slots map[uint32]string) []callSite {
	mode := 32
	switch f.Machine {
	case pefile.MachineX64:
		mode = 64
	case pefile.MachineX86:
	default:
		return nil
	}
	thunks := map[uint32]string{}
	var out []callSite
	// The first pass finds jump stubs that some compilers put before imports.
	for pass := range 2 {
		for _, s := range f.Sections {
			if s.Executable {
				w := &sweep{f: f, mode: mode, slots: slots, thunks: thunks, base: s.RVA, code: f.Bytes(s)}
				if pass == 0 {
					w.findThunks()
				} else {
					out = append(out, w.run()...)
				}
			}
		}
	}
	return out
}

type sweep struct {
	f      *pefile.File
	mode   int
	slots  map[uint32]string
	thunks map[uint32]string
	base   uint32
	code   []byte

	regs   map[x86asm.Reg]operand
	pushed []operand
}

// slotAt turns the memory operand of an indirect call or jump into an RVA.
func (w *sweep) slotAt(m x86asm.Mem, next uint32) (uint32, bool) {
	if m.Index != 0 {
		return 0, false
	}
	switch {
	case w.mode == 64 && m.Base == x86asm.RIP:
		return next + uint32(int32(m.Disp)), true
	case w.mode == 32 && m.Base == 0:
		return uint32(m.Disp) - uint32(w.f.Base), true
	}
	return 0, false
}

func (w *sweep) findThunks() {
	for i := 0; i+6 <= len(w.code); i++ {
		if w.code[i] != 0xFF || w.code[i+1] != 0x25 {
			continue
		}
		inst, err := x86asm.Decode(w.code[i:], w.mode)
		if err != nil {
			continue
		}
		if m, ok := inst.Args[0].(x86asm.Mem); ok {
			if slot, ok := w.slotAt(m, w.base+uint32(i+inst.Len)); ok && w.slots[slot] != "" {
				w.thunks[w.base+uint32(i)] = w.slots[slot]
			}
		}
	}
}

// full widens a 32-bit register name to its 64-bit parent, because writing one
// changes the other.
func full(r x86asm.Reg) x86asm.Reg {
	switch {
	case r >= x86asm.EAX && r <= x86asm.R15L:
		return r - x86asm.EAX + x86asm.RAX
	case r >= x86asm.AX && r <= x86asm.R15W:
		return r - x86asm.AX + x86asm.RAX
	}
	return r
}

func (w *sweep) reset() {
	w.regs = map[x86asm.Reg]operand{}
	w.pushed = w.pushed[:0]
}

func (w *sweep) run() []callSite {
	var out []callSite
	w.reset()
	for i := 0; i < len(w.code); {
		inst, err := x86asm.Decode(w.code[i:], w.mode)
		if err != nil || inst.Len == 0 {
			i++
			w.reset()
			continue
		}
		at := w.base + uint32(i)
		i += inst.Len
		next := w.base + uint32(i)
		switch inst.Op {
		case x86asm.MOV, x86asm.LEA, x86asm.XOR:
			w.assign(inst, next)
		case x86asm.PUSH:
			w.pushed = append(w.pushed, w.read(inst.Args[0], next))
			if len(w.pushed) > 32 {
				w.pushed = append(w.pushed[:0], w.pushed[16:]...)
			}
		case x86asm.CALL:
			if name := w.target(inst.Args[0], next); name != "" {
				out = append(out, w.site(name, at))
			}
			// The callee may change these registers.
			for _, r := range []x86asm.Reg{x86asm.RAX, x86asm.RCX, x86asm.RDX, x86asm.R8, x86asm.R9, x86asm.R10, x86asm.R11} {
				delete(w.regs, r)
			}
			w.pushed = w.pushed[:0]
		case x86asm.RET, x86asm.INT:
			w.reset()
		default:
			if r, ok := inst.Args[0].(x86asm.Reg); ok && inst.Op != x86asm.CMP && inst.Op != x86asm.TEST {
				delete(w.regs, full(r))
			}
		}
	}
	return out
}

func (w *sweep) target(a x86asm.Arg, next uint32) string {
	switch t := a.(type) {
	case x86asm.Mem:
		if slot, ok := w.slotAt(t, next); ok {
			return w.slots[slot]
		}
	case x86asm.Rel:
		return w.thunks[next+uint32(int32(t))]
	case x86asm.Reg: // the slot was loaded into a register first
		if v := w.regs[full(t)]; v.ok {
			return w.slots[v.address]
		}
	}
	return ""
}

func (w *sweep) assign(inst x86asm.Inst, next uint32) {
	dst, ok := inst.Args[0].(x86asm.Reg)
	if !ok {
		return
	}
	switch {
	case inst.Op == x86asm.XOR:
		if inst.Args[1] == inst.Args[0] {
			w.regs[full(dst)] = operand{ok: true}
			return
		}
		delete(w.regs, full(dst))
	case inst.Op == x86asm.LEA:
		if m, ok := inst.Args[1].(x86asm.Mem); ok {
			if a, ok := w.slotAt(m, next); ok {
				w.regs[full(dst)] = operand{address: a, ok: true}
				return
			}
			// lea edx,[rax+8003h] after xor eax,eax is a compact way to load a number.
			if b := w.regs[full(m.Base)]; m.Index == 0 && b.ok && b.address == 0 && m.Base != 0 {
				w.regs[full(dst)] = operand{number: b.number + m.Disp, ok: true}
				return
			}
		}
		delete(w.regs, full(dst))
	default:
		v := w.read(inst.Args[1], next)
		if m, isMem := inst.Args[1].(x86asm.Mem); isMem {
			// Loading an import slot, so that later calls go through the register.
			v = operand{}
			if slot, ok := w.slotAt(m, next); ok && w.slots[slot] != "" {
				v = operand{address: slot, ok: true}
			}
		}
		if v.ok {
			w.regs[full(dst)] = v
		} else {
			delete(w.regs, full(dst))
		}
	}
}

func (w *sweep) read(a x86asm.Arg, _ uint32) operand {
	switch t := a.(type) {
	case x86asm.Imm:
		o := operand{number: int64(t), ok: true}
		if rva := uint64(uint32(t)) - w.f.Base; w.mode == 32 && rva < 1<<31 && w.f.Offset(uint32(rva)) >= 0 {
			o.address = uint32(rva)
		}
		return o
	case x86asm.Reg:
		return w.regs[full(t)]
	}
	return operand{}
}

// argument reads argument n of the call about to happen.
func (w *sweep) argument(n int) operand {
	if w.mode == 64 {
		return w.regs[[]x86asm.Reg{0, x86asm.RCX, x86asm.RDX, x86asm.R8, x86asm.R9}[n]]
	}
	if i := len(w.pushed) - n; i >= 0 { // the last push is the first argument
		return w.pushed[i]
	}
	return operand{}
}

func (w *sweep) site(name string, at uint32) callSite {
	rule := windows[name]
	s := callSite{function: name, rva: at, kind: rule.kind}
	a := w.argument(rule.arg)
	if !a.ok {
		return s
	}
	switch rule.kind {
	case kindID:
		s.text = calgs[a.number&0xffff]
	case kindHandle:
		s.text = handles[a.number]
	case kindAnsi:
		if a.address != 0 {
			s.text = w.f.Text(a.address)
		}
	default:
		if a.address != 0 {
			s.text = w.f.WideText(a.address, 40)
		}
		if name == "BCryptOpenAlgorithmProvider" {
			flags := w.argument(4)
			s.mac = flags.ok && flags.number&8 != 0
		}
	}
	return s
}
