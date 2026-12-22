package java

import (
	"encoding/binary"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/value"
)

// Read finds every request for cryptography in one compiled class.
func Read(file string, b []byte) (*model.Code, string, error) {
	c, err := parse(b)
	if err != nil {
		return nil, "", err
	}
	out := model.NewCode()
	name := strings.ReplaceAll(c.name, "/", ".")
	if c.super != "" {
		out.Super[c.name] = c.super
	}
	if !c.interesting() {
		return out, name, nil
	}
	for i := range c.methods {
		m := &c.methods[i]
		if len(m.code) == 0 {
			continue
		}
		w := &walker{class: c, method: m, file: file, where: name + "." + m.name, caller: name, out: out}
		w.run()
	}
	return out, name, nil
}

// interesting skips classes that neither name a crypto API nor hold a string
// that is an algorithm name. That is most of them, and it saves most of the time.
func (c *class) interesting() bool {
	for _, k := range c.pool {
		switch k.tag {
		case tagString:
			if s := c.text(k.a); known(s) {
				return true
			}
		case tagMethod, tagField, tagInterface:
			owner := c.className(k.a)
			name := c.text(c.at(k.b).a)
			if _, ok := match(owner, name); ok {
				return true
			}
			if _, ok := constantField(owner, name); ok {
				return true
			}
		}
	}
	return false
}

// known reports whether a string names an algorithm, a curve, a TLS version or
// a TLS cipher suite.
func known(s string) bool {
	if _, ok := catalog.Parse(s); ok {
		return true
	}
	if _, ok := catalog.Curve(s); ok {
		return true
	}
	if _, ok := catalog.TLSVersion(s); ok {
		return true
	}
	return catalog.CipherSuite(s)
}

// walker steps through one method, following values instead of running code.
type walker struct {
	class  *class
	method *method
	file   string
	where  string
	caller string
	out    *model.Code

	f     value.Frame
	live  bool
	saved map[int]value.Frame // frames waiting at branch targets
	calls []*model.Call       // calls found in this method, indexed by site
}

func (w *walker) run() {
	defer func() {
		// Damaged or deliberately broken bytecode must not stop the scan.
		_ = recover()
		for _, c := range w.calls {
			w.out.Calls = append(w.out.Calls, *c)
		}
	}()
	w.saved = map[int]value.Frame{}
	w.f = value.Frame{Locals: map[int]value.Value{}}
	w.live = true
	slot := 0
	if !w.method.static {
		slot = 1
	}
	in, _ := params(w.method.desc)
	key := w.class.name + "." + w.method.name + w.method.desc
	for i, t := range in {
		if t == "Ljava/lang/String;" || t == "[Ljava/lang/String;" || t == "I" {
			w.f.Locals[slot] = value.Value{Params: []value.Param{{Method: key, Index: i}}}
		}
		slot++
		if wideType(t) {
			slot++
		}
	}
	handler := map[int]bool{}
	for _, h := range w.method.handlers {
		handler[h] = true
	}
	code := w.method.code
	for pc := 0; pc < len(code); {
		if handler[pc] {
			w.f.Stack = []value.Value{{}}
			w.live = true
		} else if s, ok := w.saved[pc]; ok {
			if w.live {
				w.f = value.Merge(w.f, s)
			} else {
				w.f = s
			}
			w.live = true
		} else if !w.live {
			// Only reachable by a jump back. Start with an empty stack.
			w.f.Stack = nil
			w.live = true
		}
		delete(w.saved, pc)
		pc = w.step(code, pc)
	}
}

// branch keeps the current frame for a jump target further down.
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

func s2(b []byte) int { return int(int16(binary.BigEndian.Uint16(b))) }
func s4(b []byte) int { return int(int32(binary.BigEndian.Uint32(b))) }
func u2(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

var wide = value.Value{Wide: true}

// step handles one instruction and returns the position of the next.
func (w *walker) step(code []byte, pc int) int {
	f := &w.f
	op := int(code[pc])
	switch {
	case op == 0: // nop
	case op == 1: // aconst_null
		f.Push(value.Value{})
	case op <= 8: // iconst
		f.Push(value.Int(int64(op - 3)))
	case op <= 10:
		f.Push(wide)
	case op <= 13:
		f.Push(value.Value{})
	case op <= 15:
		f.Push(wide)
	case op == 16: // bipush
		f.Push(value.Int(int64(int8(code[pc+1]))))
		return pc + 2
	case op == 17: // sipush
		f.Push(value.Int(int64(s2(code[pc+1:]))))
		return pc + 3
	case op == 18:
		w.load(int(code[pc+1]))
		return pc + 2
	case op == 19:
		w.load(u2(code[pc+1:]))
		return pc + 3
	case op == 20:
		f.Push(wide)
		return pc + 3
	case op <= 25: // load with index
		w.loadLocal(int(code[pc+1]), op == 22 || op == 24)
		return pc + 2
	case op <= 45: // load with built-in index
		n := op - 26
		w.loadLocal(n%4, n/4 == 1 || n/4 == 3)
	case op <= 53: // array load
		f.Pop()
		arr := f.Pop()
		var v value.Value
		if op == 50 && arr.Parts != nil {
			for _, p := range *arr.Parts {
				v = value.Union(v, p)
			}
		}
		v.Wide = op == 47 || op == 49
		f.Push(v)
	case op <= 58: // store with index
		f.Locals[int(code[pc+1])] = f.Pop()
		return pc + 2
	case op <= 78: // store with built-in index
		f.Locals[(op-59)%4] = f.Pop()
	case op <= 86: // array store
		v := f.Pop()
		f.Pop()
		if arr := f.Pop(); op == 83 && arr.Parts != nil && len(*arr.Parts) < 512 {
			*arr.Parts = append(*arr.Parts, v)
		}
	case op <= 95:
		w.shuffle(op)
	case op <= 115: // arithmetic
		f.Pop()
		f.Pop()
		f.Push(value.Value{Wide: op%2 == 1})
	case op <= 119: // negate
		f.Pop()
		f.Push(value.Value{Wide: op%2 == 1})
	case op <= 131: // shifts and bit operations
		f.Pop()
		f.Pop()
		f.Push(value.Value{Wide: op%2 == 1})
	case op == 132: // iinc
		delete(f.Locals, int(code[pc+1]))
		return pc + 3
	case op <= 147: // conversions
		v := f.Pop()
		switch op {
		case 133, 135, 138, 140, 141, 143:
			v = wide
		case 145, 146, 147:
		default:
			v = value.Value{}
		}
		f.Push(v)
	case op <= 152: // comparisons
		f.Pop()
		f.Pop()
		f.Push(value.Value{})
	case op <= 158: // if against zero
		f.Pop()
		w.branch(pc, pc+s2(code[pc+1:]))
		return pc + 3
	case op <= 166: // if with two values
		f.Pop()
		f.Pop()
		w.branch(pc, pc+s2(code[pc+1:]))
		return pc + 3
	case op == 167: // goto
		w.branch(pc, pc+s2(code[pc+1:]))
		w.live = false
		return pc + 3
	case op == 168: // jsr, only in very old classes
		f.Push(value.Value{})
		w.branch(pc, pc+s2(code[pc+1:]))
		f.Pop()
		return pc + 3
	case op == 169:
		w.live = false
		return pc + 2
	case op == 170 || op == 171:
		return w.tableJump(code, pc, op)
	case op <= 177: // return
		w.live = false
	case op <= 181:
		w.field(op, u2(code[pc+1:]))
		return pc + 3
	case op <= 185:
		w.invoke(op, u2(code[pc+1:]))
		if op == 185 {
			return pc + 5
		}
		return pc + 3
	case op == 186:
		w.dynamic(u2(code[pc+1:]))
		return pc + 5
	case op == 187:
		w.create(u2(code[pc+1:]))
		return pc + 3
	case op == 188:
		f.Pop()
		f.Push(value.Value{})
		return pc + 2
	case op == 189:
		f.Pop()
		f.Push(value.Value{Parts: &[]value.Value{}})
		return pc + 3
	case op == 190:
		f.Pop()
		f.Push(value.Value{})
	case op == 191:
		w.live = false
	case op == 192: // checkcast keeps the value
		return pc + 3
	case op == 193:
		f.Pop()
		f.Push(value.Value{})
		return pc + 3
	case op <= 195:
		f.Pop()
	case op == 196: // wide
		return w.wideOp(code, pc)
	case op == 197:
		for range int(code[pc+3]) {
			f.Pop()
		}
		f.Push(value.Value{})
		return pc + 4
	case op <= 199:
		f.Pop()
		w.branch(pc, pc+s2(code[pc+1:]))
		return pc + 3
	case op == 200:
		w.branch(pc, pc+s4(code[pc+1:]))
		w.live = false
		return pc + 5
	}
	return pc + 1
}

func (w *walker) loadLocal(i int, isWide bool) {
	v := w.f.Locals[i]
	v.Wide = isWide
	w.f.Push(v)
}

func (w *walker) wideOp(code []byte, pc int) int {
	op, i := int(code[pc+1]), u2(code[pc+2:])
	switch {
	case op == 132:
		delete(w.f.Locals, i)
		return pc + 6
	case op <= 25:
		w.loadLocal(i, op == 22 || op == 24)
	case op >= 54 && op <= 58:
		w.f.Locals[i] = w.f.Pop()
	}
	return pc + 4
}

func (w *walker) tableJump(code []byte, pc, op int) int {
	w.f.Pop()
	p := (pc + 4) &^ 3
	w.branch(pc, pc+s4(code[p:]))
	n, stride, first := 0, 4, 0
	if op == 170 {
		n = s4(code[p+8:]) - s4(code[p+4:]) + 1
		p += 12
	} else {
		n = s4(code[p+4:])
		p += 8
		stride, first = 8, 4
	}
	for i := range n {
		w.branch(pc, pc+s4(code[p+i*stride+first:]))
	}
	w.live = false
	return p + n*stride
}

// shuffle handles pop, dup and swap. In Java's rules a long or double counts
// as two places, but here it is one value, so each case checks for that.
func (w *walker) shuffle(op int) {
	f := &w.f
	switch op {
	case 87:
		f.Pop()
	case 88:
		if !f.Pop().Wide {
			f.Pop()
		}
	case 89:
		f.Push(f.Top(0))
	case 90:
		a, b := f.Pop(), f.Pop()
		f.Push(a)
		f.Push(b)
		f.Push(a)
	case 91:
		a, b := f.Pop(), f.Pop()
		if b.Wide {
			f.Push(a)
			f.Push(b)
			f.Push(a)
			return
		}
		c := f.Pop()
		f.Push(a)
		f.Push(c)
		f.Push(b)
		f.Push(a)
	case 92:
		if a := f.Top(0); a.Wide {
			f.Push(a)
			return
		}
		a, b := f.Top(0), f.Top(1)
		f.Push(b)
		f.Push(a)
	case 93:
		a := f.Pop()
		if a.Wide {
			b := f.Pop()
			f.Push(a)
			f.Push(b)
			f.Push(a)
			return
		}
		b, c := f.Pop(), f.Pop()
		for _, v := range []value.Value{b, a, c, b, a} {
			f.Push(v)
		}
	case 94:
		a, b := f.Pop(), f.Pop()
		if a.Wide {
			if b.Wide {
				f.Push(a)
				f.Push(b)
				f.Push(a)
				return
			}
			c := f.Pop()
			for _, v := range []value.Value{a, c, b, a} {
				f.Push(v)
			}
			return
		}
		c := f.Pop()
		if c.Wide {
			for _, v := range []value.Value{b, a, c, b, a} {
				f.Push(v)
			}
			return
		}
		d := f.Pop()
		for _, v := range []value.Value{b, a, d, c, b, a} {
			f.Push(v)
		}
	case 95:
		a, b := f.Pop(), f.Pop()
		f.Push(a)
		f.Push(b)
	}
}

func (w *walker) load(i int) {
	k := w.class.at(i)
	switch k.tag {
	case tagString:
		w.f.Push(value.Str(w.class.text(k.a)))
	case tagInt:
		w.f.Push(value.Int(k.n))
	default:
		w.f.Push(value.Value{})
	}
}

func (w *walker) site(r rule, owner, name string) (int, *model.Call) {
	c := &model.Call{File: w.file, Where: w.where, Caller: w.caller, API: apiName(owner, name), Role: r.role, Fixed: r.fixed}
	w.calls = append(w.calls, c)
	return len(w.calls) - 1, c
}

func apiName(owner, name string) string {
	short := owner[strings.LastIndexByte(owner, '/')+1:]
	if name == "<init>" {
		return "new " + short
	}
	return short + "." + name
}

func (w *walker) field(op, i int) {
	f := &w.f
	owner, name, desc := w.class.member(i)
	key := owner + "." + name
	switch op {
	case 178, 180: // getstatic, getfield
		if op == 180 {
			f.Pop()
		} else if r, ok := constantField(owner, name); ok {
			w.site(r, owner, name)
		}
		v := value.Value{Wide: wideType(desc)}
		if desc == "Ljava/lang/String;" || desc == "[Ljava/lang/String;" {
			v.Fields = []string{key}
		}
		f.Push(v)
	default: // putstatic, putfield
		v := f.Pop()
		if op == 181 {
			f.Pop()
		}
		if desc == "Ljava/lang/String;" && worthKeeping(v) || desc == "[Ljava/lang/String;" && v.Parts != nil {
			w.out.Stored[key] = value.Union(w.out.Stored[key], v)
		}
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
	return len(v.Params) > 0 || len(v.Hints) > 0
}

func (w *walker) create(i int) {
	owner := w.class.className(i)
	if owner == "java/lang/StringBuilder" || owner == "java/lang/StringBuffer" {
		w.f.Push(value.Value{Parts: &[]value.Value{}})
		return
	}
	w.f.Push(value.Value{})
}

func (w *walker) invoke(op, i int) {
	f := &w.f
	owner, name, desc := w.class.member(i)
	in, out := params(desc)
	args := make([]value.Value, len(in))
	for k := len(in) - 1; k >= 0; k-- {
		args[k] = f.Pop()
	}
	var self value.Value
	if op != 184 { // everything but invokestatic has a receiver
		self = f.Pop()
	}
	result := value.Value{Wide: wideType(out)}
	full := owner + "." + name

	switch {
	case owner == "java/lang/StringBuilder" || owner == "java/lang/StringBuffer":
		result = builder(self, name, args, in)
	case passThrough[full]:
		result = self
		if op == 184 && len(args) > 0 {
			result = args[0]
		}
	case (full == "java/lang/System.getProperty" || full == "java/util/Properties.getProperty" || full == "java/util/Map.getOrDefault") && len(args) == 2:
		// The second argument is the default when nothing is configured.
		result = args[1]
		result.Fields = append([]string{"(configuration)"}, result.Fields...)
	case full == "java/lang/String.concat" && len(args) == 1:
		result = value.Text([]value.Value{self, args[0]})
	case (name == "initialize" || name == "init") && len(in) > 0 && in[0] == "I":
		for _, s := range self.Sites {
			w.calls[s].Bits = args[0]
		}
	default:
		if r, ok := match(owner, name); ok {
			w.record(r, owner, name, in, args, &result)
		} else if !strings.HasPrefix(owner, "java/") && !strings.HasPrefix(owner, "javax/") {
			w.pass(full+desc, args)
		}
	}
	if out != "V" {
		f.Push(result)
	}
}

func (w *walker) record(r rule, owner, name string, in []string, args []value.Value, result *value.Value) {
	n := r.arg
	if n < 0 {
		n = len(args) - 1
	}
	if r.fixed == nil && (n < 0 || n >= len(args) || (in[n] != "Ljava/lang/String;" && in[n] != "[Ljava/lang/String;")) {
		return // an overload that takes an object, not a name
	}
	id, c := w.site(r, owner, name)
	if r.fixed == nil {
		c.Arg = args[n]
	}
	result.Sites = []int{id}
}

func (w *walker) pass(method string, args []value.Value) {
	for i, a := range args {
		keep := a.Parts != nil && len(*a.Parts) > 0
		for _, s := range a.Strs {
			keep = keep || known(s)
		}
		if keep {
			p := value.Param{Method: method, Index: i}
			w.out.Passed[p] = value.Union(w.out.Passed[p], a)
		}
	}
}

func builder(self value.Value, name string, args []value.Value, in []string) value.Value {
	switch name {
	case "<init>", "append":
		if self.Parts != nil && len(args) == 1 && (name == "append" || in[0] == "Ljava/lang/String;") && len(*self.Parts) < 64 {
			*self.Parts = append(*self.Parts, args[0])
		}
		return self
	case "toString":
		if self.Parts != nil {
			return value.Text(*self.Parts)
		}
	}
	return value.Value{}
}

// dynamic handles invokedynamic. Since Java 9 it is how "a" + b is compiled.
func (w *walker) dynamic(i int) {
	k := w.class.at(i)
	nt := w.class.at(k.b)
	name, desc := w.class.text(nt.a), w.class.text(nt.b)
	in, out := params(desc)
	args := make([]value.Value, len(in))
	for j := len(in) - 1; j >= 0; j-- {
		args[j] = w.f.Pop()
	}
	result := value.Value{Wide: wideType(out)}
	if name == "makeConcatWithConstants" && k.a < len(w.class.bootstraps) && len(w.class.bootstraps[k.a]) > 0 {
		recipe := w.class.text(w.class.at(w.class.bootstraps[k.a][0]).a)
		var parts []value.Value
		next := 0
		for _, piece := range strings.SplitAfter(recipe, "\x01") {
			text, hole := strings.CutSuffix(piece, "\x01")
			parts = append(parts, value.Str(text))
			if hole && next < len(args) {
				parts = append(parts, args[next])
				next++
			}
		}
		result = value.Text(parts)
	}
	if out != "V" {
		w.f.Push(result)
	}
}
