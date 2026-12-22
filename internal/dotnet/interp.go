package dotnet

import (
	"encoding/binary"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/pefile"
	"github.com/JampaniKomal/LockCensus/internal/value"
)

// Read finds every request for cryptography in one assembly.
func Read(file string, pe *pefile.File) (*model.Code, Info, error) {
	a, err := open(pe)
	if err != nil {
		return nil, Info{}, err
	}
	out := model.NewCode()
	for row := 1; row <= a.rows[tMethod]; row++ {
		code := a.body(row)
		if len(code) == 0 {
			continue
		}
		owner := a.typeName(tTypeDef, a.methType[row])
		name := a.str(a.col(tMethod, row, 3))
		sig, _ := parseSignature(a.blob(a.col(tMethod, row, 4)))
		w := &walker{asm: a, code: code, file: file, caller: owner, where: readable(owner, name), out: out}
		w.run(callee{owner: owner, name: name, sig: sig})
	}
	for r := 1; r <= a.rows[tTypeDef]; r++ {
		if t, p := a.ref(tTypeDef, r, 3); p != 0 {
			name, parent := a.typeName(tTypeDef, r), a.typeName(t, p)
			if !strings.HasPrefix(parent, "System.") {
				out.Super[name] = parent
			}
			if v, ok := catalog.OwnClass(name); ok && parent != "System.Enum" {
				out.Calls = append(out.Calls, model.Call{File: file, Where: name, Caller: name, API: "class " + name, Fixed: &v, Table: true, Guess: !ownParent[strings.TrimPrefix(parent, crypto)]})
			}
		}
	}
	for r := 1; r <= a.rows[tInterfaceImpl]; r++ {
		if t, p := a.ref(tInterfaceImpl, r, 1); p != 0 {
			if parent := a.typeName(t, p); parent != "" && !strings.HasPrefix(parent, "System.") {
				child := a.typeName(tTypeDef, a.col(tInterfaceImpl, r, 0))
				out.Interfaces[child] = append(out.Interfaces[child], parent)
			}
		}
	}
	return out, a.info(), nil
}

// ownParent lists the classes that .NET code extends to add an algorithm.
var ownParent = map[string]bool{"HashAlgorithm": true, "KeyedHashAlgorithm": true, "HMAC": true, "SymmetricAlgorithm": true, "MD5": true, "SHA1": true, "SHA256": true, "SHA384": true, "SHA512": true, "RIPEMD160": true, "DES": true, "TripleDES": true, "RC2": true, "Rijndael": true, "Aes": true}

// readable undoes the names the compiler invents. An async method Foo becomes a
// class <Foo>d__3 with a method MoveNext; the report should say Foo.
func readable(owner, name string) string {
	outer, inner, ok := strings.Cut(owner, "+<")
	if ok {
		if m, _, ok := strings.Cut(inner, ">"); ok && m != "" {
			return outer + "." + m
		}
		return outer
	}
	return owner + "." + name
}

type walker struct {
	asm    *assembly
	code   []byte
	file   string
	where  string
	caller string
	out    *model.Code

	f     value.Frame
	live  bool
	saved map[int]value.Frame
	calls []*model.Call
	self  callee
}

func (w *walker) run(self callee) {
	defer func() {
		_ = recover() // damaged or deliberately broken code must not stop the scan
		for _, c := range w.calls {
			w.out.Calls = append(w.out.Calls, *c)
		}
	}()
	w.self = self
	w.saved = map[int]value.Frame{}
	// Arguments use keys from 0; local variables are stored from locals up.
	w.f = value.Frame{Locals: map[int]value.Value{}}
	w.live = true
	slot := 0
	if self.sig.this {
		slot = 1
	}
	for i, t := range self.sig.types {
		if textType(t) || t == etI4 {
			w.f.Locals[slot+i] = value.Value{Params: []value.Param{{Method: self.key(), Index: i}}}
		}
	}
	for pc := 0; pc < len(w.code); {
		if s, ok := w.saved[pc]; ok {
			if w.live {
				w.f = value.Merge(w.f, s)
			} else {
				w.f = s
			}
			delete(w.saved, pc)
		} else if !w.live {
			w.f.Stack = nil // an exception handler, or code reached by a jump back
		}
		w.live = true
		pc = w.step(pc)
	}
}

const locals = 1 << 20

func (w *walker) branch(from, target int) {
	if target <= from {
		return
	}
	if old, ok := w.saved[target]; ok {
		w.saved[target] = value.Merge(old, w.f)
	} else {
		w.saved[target] = w.f.Clone()
	}
}

func (w *walker) pop(n int) {
	for range n {
		w.f.Pop()
	}
}

// step handles one instruction and returns the position of the next.
func (w *walker) step(pc int) int {
	f, code := &w.f, w.code
	op := int(code[pc])
	i4 := func() int { return int(int32(binary.LittleEndian.Uint32(code[pc+1:]))) }
	unknown := value.Value{}
	switch {
	case op == 0xFE:
		return w.stepWide(pc)
	case op <= 0x01:
	case op <= 0x05: // ldarg
		f.Push(f.Locals[op-0x02])
	case op <= 0x09: // ldloc
		f.Push(f.Locals[locals+op-0x06])
	case op <= 0x0D: // stloc
		f.Locals[locals+op-0x0A] = f.Pop()
	case op == 0x0E || op == 0x0F:
		f.Push(f.Locals[int(code[pc+1])])
		return pc + 2
	case op == 0x10:
		f.Locals[int(code[pc+1])] = f.Pop()
		return pc + 2
	case op == 0x11 || op == 0x12:
		f.Push(f.Locals[locals+int(code[pc+1])])
		return pc + 2
	case op == 0x13:
		f.Locals[locals+int(code[pc+1])] = f.Pop()
		return pc + 2
	case op == 0x14:
		f.Push(unknown)
	case op <= 0x1E: // ldc.i4 -1 to 8
		f.Push(value.Int(int64(op - 0x16)))
	case op == 0x1F:
		f.Push(value.Int(int64(int8(code[pc+1]))))
		return pc + 2
	case op == 0x20:
		f.Push(value.Int(int64(i4())))
		return pc + 5
	case op == 0x21 || op == 0x23:
		f.Push(unknown)
		return pc + 9
	case op == 0x22:
		f.Push(unknown)
		return pc + 5
	case op == 0x25:
		f.Push(f.Top(0))
	case op == 0x26:
		f.Pop()
	case op == 0x27: // jmp
		w.live = false
		return pc + 5
	case op == 0x28 || op == 0x6F || op == 0x73:
		w.call(op, i4())
		return pc + 5
	case op == 0x29: // calli
		if s, ok := parseSignature(w.asm.blob(w.asm.col(tStandAloneSig, i4()&0xffffff, 0))); ok {
			w.pop(len(s.types) + 1)
			if s.this {
				f.Pop()
			}
			if s.returns {
				f.Push(unknown)
			}
		}
		return pc + 5
	case op == 0x2A:
		if w.self.sig.text {
			if v := f.Pop(); worthKeeping(v) {
				w.out.Returned[w.self.key()] = value.Union(w.out.Returned[w.self.key()], v)
			}
		}
		w.live = false
	case op <= 0x37: // short branches
		w.jump(pc, pc+2+int(int8(code[pc+1])), op-0x2B)
		return pc + 2
	case op <= 0x44: // long branches
		w.jump(pc, pc+5+i4(), op-0x38)
		return pc + 5
	case op == 0x45: // switch
		f.Pop()
		n := i4()
		next := pc + 5 + 4*n
		for i := range n {
			w.branch(pc, next+int(int32(binary.LittleEndian.Uint32(code[pc+5+4*i:]))))
		}
		return next
	case op <= 0x50: // load through a pointer
		f.Push(f.Pop())
	case op <= 0x57:
		w.pop(2)
	case op <= 0x64: // arithmetic
		a, b := f.Pop(), f.Pop()
		if op == 0x60 && len(a.Ints) == 1 && len(b.Ints) == 1 { // or: combined flags
			f.Push(value.Int(a.Ints[0] | b.Ints[0]))
		} else {
			f.Push(unknown)
		}
	case op <= 0x6E: // negate, invert, convert
		f.Push(f.Pop())
	case op == 0x70:
		w.pop(2)
		return pc + 5
	case op == 0x71, op == 0x74, op == 0x8C, op == 0xA5: // ldobj, castclass, box, unbox.any
		return pc + 5
	case op == 0x72:
		if s, ok := w.asm.userString(i4() & 0xffffff); ok {
			f.Push(value.Str(s))
		} else {
			f.Push(unknown)
		}
		return pc + 5
	case op == 0x75: // isinst
		return pc + 5
	case op == 0x76:
	case op == 0x79:
		f.Pop()
		f.Push(unknown)
		return pc + 5
	case op == 0x7A:
		w.live = false
	case op == 0x7B || op == 0x7C: // ldfld
		f.Pop()
		f.Push(value.Value{Fields: []string{w.asm.fieldName(i4())}})
		return pc + 5
	case op == 0x7D: // stfld
		v := f.Pop()
		f.Pop()
		w.store(i4(), v)
		return pc + 5
	case op == 0x7E || op == 0x7F: // ldsfld
		f.Push(value.Value{Fields: []string{w.asm.fieldName(i4())}})
		return pc + 5
	case op == 0x80: // stsfld
		w.store(i4(), f.Pop())
		return pc + 5
	case op == 0x81:
		w.pop(2)
		return pc + 5
	case op <= 0x8B:
	case op == 0x8D: // newarr
		f.Pop()
		f.Push(value.Value{Parts: &[]value.Value{}})
		return pc + 5
	case op == 0x8E:
		f.Pop()
		f.Push(unknown)
	case op == 0x8F, op == 0xA3: // ldelema, ldelem
		f.Pop()
		f.Pop()
		f.Push(unknown)
		return pc + 5
	case op <= 0x9A: // ldelem
		f.Pop()
		arr := f.Pop()
		v := unknown
		v.Fields = arr.Fields
		if op == 0x9A && arr.Parts != nil {
			for _, p := range *arr.Parts {
				v = value.Union(v, p)
			}
		}
		f.Push(v)
	case op <= 0xA2 || op == 0xA4: // stelem
		v := f.Pop()
		f.Pop()
		if arr := f.Pop(); arr.Parts != nil && len(*arr.Parts) < 512 && len(v.Strs) > 0 {
			*arr.Parts = append(*arr.Parts, v)
		}
		if op == 0xA4 {
			return pc + 5
		}
	case op == 0xC2 || op == 0xC6:
		f.Pop()
		f.Push(unknown)
		return pc + 5
	case op == 0xD0:
		f.Push(unknown)
		return pc + 5
	case op >= 0xD6 && op <= 0xDB:
		w.pop(2)
		f.Push(unknown)
	case op == 0xDC:
		w.live = false
	case op == 0xDD:
		f.Stack = nil
		w.branch(pc, pc+5+i4())
		w.live = false
		return pc + 5
	case op == 0xDE:
		f.Stack = nil
		w.branch(pc, pc+2+int(int8(code[pc+1])))
		w.live = false
		return pc + 2
	case op == 0xDF:
		w.pop(2)
	}
	return pc + 1
}

// jump handles both sizes of branch. kind 0 always jumps, 1 and 2 test one
// value, the rest compare two.
func (w *walker) jump(pc, target, kind int) {
	switch {
	case kind == 0:
		w.branch(pc, target)
		w.live = false
	case kind <= 2:
		w.f.Pop()
		w.branch(pc, target)
	default:
		w.pop(2)
		w.branch(pc, target)
	}
}

// stepWide handles instructions that start with 0xFE.
func (w *walker) stepWide(pc int) int {
	f := &w.f
	op := w.code[pc+1]
	n := func() int { return int(binary.LittleEndian.Uint16(w.code[pc+2:])) }
	switch op {
	case 0x00:
		f.Push(value.Value{})
	case 0x01, 0x02, 0x03, 0x04, 0x05:
		w.pop(2)
		f.Push(value.Value{})
	case 0x06, 0x1C:
		f.Push(value.Value{})
		return pc + 6
	case 0x07:
		f.Pop()
		f.Push(value.Value{})
		return pc + 6
	case 0x09, 0x0A:
		f.Push(f.Locals[n()])
		return pc + 4
	case 0x0B:
		f.Locals[n()] = f.Pop()
		return pc + 4
	case 0x0C, 0x0D:
		f.Push(f.Locals[locals+n()])
		return pc + 4
	case 0x0E:
		f.Locals[locals+n()] = f.Pop()
		return pc + 4
	case 0x0F, 0x1D:
		f.Pop()
		f.Push(value.Value{})
	case 0x11:
		f.Pop()
	case 0x12, 0x19:
		return pc + 3
	case 0x15:
		f.Pop()
		return pc + 6
	case 0x16:
		return pc + 6
	case 0x17, 0x18:
		w.pop(3)
	case 0x1A:
		w.live = false
	}
	return pc + 2
}

func (w *walker) store(token int, v value.Value) {
	if worthKeeping(v) {
		name := w.asm.fieldName(token)
		w.out.Stored[name] = value.Union(w.out.Stored[name], v)
	}
}

// worthKeeping limits what is remembered between methods to values that can
// still turn out to be an algorithm name.
func worthKeeping(v value.Value) bool {
	for _, s := range v.Strs {
		if known(s) {
			return true
		}
	}
	return len(v.Params)+len(v.Fields)+len(v.Calls)+len(v.Joins) > 0 || v.Parts != nil && len(*v.Parts) > 0
}

func known(s string) bool {
	_, ok := catalog.ParseAny(s)
	return ok
}

func (w *walker) call(op, token int) {
	f := &w.f
	c, ok := w.asm.callee(token)
	if !ok {
		f.Stack = nil // the stack can no longer be trusted
		f.Push(value.Value{})
		return
	}
	args := make([]value.Value, len(c.sig.types))
	for i := len(args) - 1; i >= 0; i-- {
		args[i] = f.Pop()
	}
	var self value.Value
	isNew := op == 0x73
	if c.sig.this && !isNew {
		self = f.Pop()
	}
	result := w.effect(c, self, args)
	if isNew || c.sig.returns {
		f.Push(result)
	}
}

// effect works out what a call means and what it returns.
func (w *walker) effect(c callee, self value.Value, args []value.Value) value.Value {
	full := c.owner + "." + c.name
	switch {
	case c.owner == "System.String":
		switch c.name {
		case "Concat":
			if len(args) == 1 && args[0].Parts != nil {
				return value.Value{}
			}
			return value.Text(args)
		case "ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant", "Trim", "ToString":
			return self
		}
		return value.Value{}
	case !strings.HasPrefix(c.owner, "System.") && !strings.HasPrefix(c.owner, "Microsoft.IdentityModel.") && !strings.HasPrefix(c.owner, "Org.BouncyCastle.") && !strings.Contains(c.owner, "BCrypt"):
		w.pass(c, args)
		if c.sig.returns && c.sig.text {
			return value.Value{Calls: []*value.Result{{Method: c.key(), Args: args}}}
		}
		return value.Value{}
	}

	if r, ok := byName[full]; ok && r.arg < len(args) && len(args) > r.arg {
		if len(args) == 1 || args[r.arg].Known() || r.arg > 0 {
			id, call := w.site(c, r.role)
			call.Arg = args[r.arg]
			return value.Value{Sites: []int{id}}
		}
	}
	switch c.owner {
	case crypto + "HashAlgorithmName":
		if n, ok := strings.CutPrefix(c.name, "get_"); ok {
			return value.Str(n)
		}
		if c.name == ".ctor" && len(args) == 1 {
			return args[0]
		}
		return value.Value{}
	case crypto + "ECCurve+NamedCurves":
		if curve, ok := namedCurve(c.name); ok {
			return w.fixed(c, model.RoleCurve, catalog.Variant{Family: "EC", Curve: curve})
		}
		return value.Value{}
	case crypto + "CngAlgorithm":
		if v, ok := cngAlgorithm(c.name); ok && strings.HasPrefix(c.name, "get_") {
			return w.fixed(c, model.RoleKey, v)
		}
		return value.Value{}
	case crypto + "MLKemAlgorithm", crypto + "MLDsaAlgorithm":
		if v, ok := postQuantum(c.name); ok {
			return w.fixed(c, model.RoleKey, v)
		}
		return value.Value{}
	case crypto + "SymmetricAlgorithm":
		w.setting(c.name, self, args)
		return value.Value{}
	case "System.Net.ServicePointManager":
		if c.name == "set_SecurityProtocol" {
			w.tls(c, args)
		}
		return value.Value{}
	case "System.Net.Security.SslStream":
		if strings.HasPrefix(c.name, "AuthenticateAs") && len(args) >= 4 {
			w.tls(c, args)
		}
		return value.Value{}
	case "System.Net.Security.SslClientAuthenticationOptions", "System.Net.Security.SslServerAuthenticationOptions":
		if c.name == "set_EnabledSslProtocols" {
			w.tls(c, args)
		}
		return value.Value{}
	case "System.Net.Http.HttpClientHandler", "System.Net.Http.WinHttpHandler":
		if c.name == "set_SslProtocols" {
			w.tls(c, args)
		}
		return value.Value{}
	case "BCrypt.Net.BCrypt":
		return w.fixed(c, model.RoleKDF, catalog.Variant{Family: "bcrypt"})
	}
	if v, ok := catalog.BouncyClass(c.owner); ok && (c.name == ".ctor" || strings.Contains(c.owner, ".Rfc")) {
		return w.fixed(c, model.RoleKey, v)
	}
	k, ok := class(c.owner)
	if !ok {
		return value.Value{}
	}
	return w.classCall(c, k, self, args)
}

// classCall handles calls on classes such as Aes, SHA256 and RSA.
func (w *walker) classCall(c callee, k kind, self value.Value, args []value.Value) value.Value {
	hash := ""
	for i, a := range args {
		if (c.sig.types[i] == etValueType || c.sig.types[i] == etString || c.sig.types[i] == etClass || c.sig.types[i] == 0x1c) && len(a.Strs) == 1 {
			if v, ok := catalog.Parse(a.Strs[0]); ok {
				if f, _ := catalog.Lookup(v.Family); f.Primitive == "hash" {
					hash = v.Family
				}
			}
		}
	}
	v := k.v
	role := k.role
	switch {
	case strings.HasPrefix(c.name, "set_") || strings.HasPrefix(c.name, "get_"):
		w.setting(c.name, self, args)
		return value.Value{}
	case c.name == ".ctor" || c.name == "Create" || strings.HasPrefix(c.name, "HashData") || strings.HasPrefix(c.name, "TryHashData") || c.name == "GenerateKey" || c.name == "Pbkdf2" || strings.HasPrefix(c.name, "DeriveKey") || c.name == "Expand" || c.name == "Extract":
		if v.Family == "PBKDF2" || v.Family == "HKDF" {
			if v.Hash = hash; hash == "" && v.Family == "PBKDF2" && len(args) > 0 {
				v.Hash = "SHA-1" // what .NET uses when the code does not say
				for _, t := range c.sig.types {
					if t == etValueType { // a hash was given but could not be read
						v.Hash = ""
					}
				}
			}
		}
		result := w.fixed(c, role, v)
		if len(args) >= 1 && c.sig.types[0] == etI4 && (v.Family == "RSA" || v.Family == "DSA") {
			w.calls[result.Sites[0]].Bits = args[0]
		}
		return result
	case strings.Contains(c.name, "Sign") || strings.Contains(c.name, "Verify"):
		if v.Family == "RSA" || v.Family == "ECDSA" || v.Family == "DSA" {
			v.Hash = hash
			if v.Family == "RSA" {
				v.Use = "signature"
			}
			// The hash often comes from a property that a subclass fills in.
			for i, a := range args {
				if hash == "" && c.sig.types[i] == etValueType && len(a.Calls)+len(a.Fields)+len(a.Params) > 0 {
					_, call := w.site(c, model.RoleDigest)
					call.Arg = a
				}
			}
			return w.fixed(c, model.RoleSignature, v)
		}
	case strings.Contains(c.name, "Encrypt") || strings.Contains(c.name, "Decrypt"):
		if v.Family == "RSA" {
			v.Use = "encryption"
			return w.fixed(c, model.RoleCipher, v)
		}
	case strings.HasPrefix(c.name, "DeriveKeyFrom"):
		return w.fixed(c, model.RoleAgreement, v)
	}
	return value.Value{}
}

// setting records a key size or block mode on the cipher object it belongs to.
func (w *walker) setting(name string, self value.Value, args []value.Value) {
	oneShot := map[string]string{"EncryptCbc": "cbc", "DecryptCbc": "cbc", "EncryptEcb": "ecb", "DecryptEcb": "ecb", "EncryptCfb": "cfb", "DecryptCfb": "cfb"}
	for _, s := range self.Sites {
		switch name {
		case "set_KeySize":
			w.calls[s].Bits = args[0]
		case "set_Mode":
			if len(args) == 1 && len(args[0].Ints) == 1 {
				w.calls[s].Mode = cipherModes[args[0].Ints[0]]
			}
		default:
			if m, ok := oneShot[name]; ok {
				w.calls[s].Mode = m
			}
		}
	}
}

func (w *walker) tls(c callee, args []value.Value) {
	for i, a := range args {
		if c.sig.types[i] != etValueType {
			continue
		}
		_, call := w.site(c, model.RoleTLS)
		for _, n := range a.Ints {
			call.Arg = value.Union(call.Arg, value.Value{Strs: tlsFlags(n)})
			if n == 0 {
				call.Arg = value.Union(call.Arg, value.Str("TLS")) // let Windows choose
			}
		}
		if len(a.Ints) == 0 {
			call.Arg = a
		}
		return
	}
}

func (w *walker) site(c callee, role model.Role) (int, *model.Call) {
	short := c.owner[strings.LastIndexAny(c.owner, ".+")+1:]
	api := short + "." + c.name
	if c.name == ".ctor" {
		api = "new " + short
	}
	call := &model.Call{File: w.file, Where: w.where, Caller: w.caller, API: api, Role: role}
	w.calls = append(w.calls, call)
	return len(w.calls) - 1, call
}

func (w *walker) fixed(c callee, role model.Role, v catalog.Variant) value.Value {
	id, call := w.site(c, role)
	call.Fixed = &v
	return value.Value{Sites: []int{id}}
}

func (w *walker) pass(c callee, args []value.Value) {
	for i, a := range args {
		if textType(c.sig.types[i]) && worthKeeping(a) {
			p := value.Param{Method: c.key(), Index: i}
			w.out.Passed[p] = value.Union(w.out.Passed[p], a)
		}
	}
}
