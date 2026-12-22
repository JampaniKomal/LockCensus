package model

import (
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/value"
)

// Role says what a program is asking a crypto API for. The same name can mean
// different things: "RSA" is encryption to a cipher, and signing to a signature.
type Role string

const (
	RoleCipher    Role = "cipher"
	RoleDigest    Role = "digest"
	RoleMAC       Role = "mac"
	RoleSignature Role = "signature"
	RoleKeyPair   Role = "key pair"
	RoleKey       Role = "key"
	RoleAgreement Role = "key agreement"
	RoleKDF       Role = "key derivation"
	RoleCurve     Role = "curve"
	RoleTLS       Role = "tls version"
	RoleSuite     Role = "tls cipher suite"
)

// Call is one place where code asks for cryptography.
type Call struct {
	File   string // path inside the package
	Where  string // class and method
	Caller string // class name with dots, used to tell libraries from the program
	API    string // what was called, such as Cipher.getInstance
	Role   Role

	Fixed *catalog.Variant // set when the API itself names the algorithm
	Arg   value.Value      // the algorithm name otherwise
	Bits  value.Value      // key size, when set nearby
	Mode  string           // block mode, when set nearby
	Table bool             // found as a table of numbers, not as a call
}

// Code is everything the Java and .NET readers learn from one file.
type Code struct {
	Calls []Call
	// Passed holds algorithm names handed to a method parameter. It lets the
	// scanner see through small helper methods such as hash("SHA-256").
	Passed map[value.Param]value.Value
	// Stored holds what the code writes into each field.
	Stored map[string]value.Value
	// Returned holds what each method can hand back.
	Returned map[string]value.Value
	// Super maps a class to its parent, and Interfaces to what it implements.
	Super      map[string]string
	Interfaces map[string][]string
}

// NewCode returns an empty Code.
func NewCode() *Code {
	return &Code{Passed: map[value.Param]value.Value{}, Stored: map[string]value.Value{}, Returned: map[string]value.Value{}, Super: map[string]string{}, Interfaces: map[string][]string{}}
}

// Add merges other into c.
func (c *Code) Add(other *Code) {
	c.Calls = append(c.Calls, other.Calls...)
	for k, v := range other.Passed {
		c.Passed[k] = value.Union(c.Passed[k], v)
	}
	for k, v := range other.Stored {
		c.Stored[k] = value.Union(c.Stored[k], v)
	}
	for k, v := range other.Returned {
		c.Returned[k] = value.Union(c.Returned[k], v)
	}
	for k, v := range other.Super {
		c.Super[k] = v
	}
	for k, v := range other.Interfaces {
		c.Interfaces[k] = v
	}
}

// Resolver answers what a value can be, across the whole package.
type Resolver struct {
	code *Code
	// below maps a class to the classes that extend it, because code often
	// sets a field or overrides a method in a subclass.
	below map[string][]string
}

// NewResolver prepares to answer questions about c.
func NewResolver(c *Code) *Resolver {
	r := &Resolver{code: c, below: map[string][]string{}}
	for child, parent := range c.Super {
		r.below[parent] = append(r.below[parent], child)
	}
	for child, parents := range c.Interfaces {
		for _, parent := range parents {
			r.below[parent] = append(r.below[parent], child)
		}
	}
	return r
}

// EnumName is a made-up field that holds the names of an enum's constants.
const EnumName = ".<name>"

// limits on how far a value is followed.
const (
	maxDepth   = 12
	maxResults = 64
)

// lookup collects what the table says about owner.member and about the same
// member in classes below and above owner.
func (r *Resolver) lookup(table map[string]value.Value, name string) (value.Value, bool) {
	out, ok := table[name]
	cut := memberDot(name)
	if cut < 0 {
		return out, ok
	}
	owner, member := name[:cut], name[cut:]
	seen := 0
	var down func(class string)
	down = func(class string) {
		for _, child := range r.below[class] {
			if seen++; seen > 500 {
				return
			}
			if v, found := table[child+member]; found {
				out, ok = value.Union(out, v), true
			}
			down(child)
		}
	}
	down(owner)
	if !ok { // inherited from a parent
		for class, i := r.code.Super[owner], 0; class != "" && i < 20 && !ok; class, i = r.code.Super[class], i+1 {
			out, ok = table[class+member]
		}
	}
	return out, ok
}

// memberDot finds the dot between a class and its member. Method names carry
// their parameters, which can hold dots too.
func memberDot(name string) int {
	end := len(name)
	if i := strings.IndexByte(name, '('); i >= 0 {
		end = i
	}
	i := strings.LastIndexByte(name[:end], '.')
	if i > 0 && name[i-1] == '.' { // .ctor and .cctor in .NET
		i--
	}
	return i
}

// Resolve follows a value through fields, parameters and method results until
// it finds actual strings. Partly known strings come back in hints, with
// value.Hole for the missing part. open is true when a source stayed unknown.
func (r *Resolver) Resolve(v value.Value) (strs, hints []string, open bool) {
	seen := map[any]bool{}
	var walk func(v value.Value, depth int) (texts []string, open bool)
	walk = func(v value.Value, depth int) (texts []string, open bool) {
		if !v.Known() || depth > maxDepth {
			return nil, true
		}
		add := func(s string) {
			if len(texts) < maxResults && !slices.Contains(texts, s) {
				texts = append(texts, s)
			}
		}
		follow := func(next value.Value) {
			more, o := walk(next, depth+1)
			for _, s := range more {
				add(s)
			}
			open = open || o
		}
		from := func(kind any, table map[string]value.Value, name string) {
			if seen[kind] {
				return
			}
			seen[kind] = true
			if next, ok := r.lookup(table, name); ok {
				follow(next)
			} else if !strings.HasSuffix(name, EnumName) {
				open = true
			}
			delete(seen, kind)
		}
		for _, s := range v.Strs {
			add(s)
		}
		if v.Parts != nil {
			for _, p := range *v.Parts {
				follow(p)
			}
		}
		for _, f := range v.Fields {
			from("field "+f, r.code.Stored, f)
		}
		for _, m := range v.Calls {
			from("call "+m, r.code.Returned, m)
		}
		for _, p := range v.Params {
			if seen[p] {
				continue
			}
			seen[p] = true
			if next, ok := r.passed(p); ok {
				follow(next)
			} else {
				open = true
			}
			delete(seen, p)
		}
		for _, j := range v.Joins {
			whole := []string{""}
			for _, part := range *j {
				options, _ := walk(part, depth+1)
				if len(options) == 0 {
					options = []string{value.Hole}
				}
				var next []string
				for _, a := range whole {
					for _, b := range options {
						if len(next) < maxResults && len(a)+len(b) < 200 {
							next = append(next, a+b)
						}
					}
				}
				whole = next
			}
			for _, s := range whole {
				add(s)
			}
		}
		return texts, open
	}
	texts, open := walk(v, 0)
	for _, s := range texts {
		if strings.Contains(s, value.Hole) {
			hints = append(hints, s)
		} else {
			strs = append(strs, s)
		}
	}
	return strs, hints, open
}

// passed collects what callers hand to a parameter. Calls through a subclass
// name the subclass.
func (r *Resolver) passed(p value.Param) (value.Value, bool) {
	out, ok := r.code.Passed[p]
	cut := memberDot(p.Method)
	if cut < 0 || strings.Contains(p.Method, "<init>") || strings.Contains(p.Method, "..ctor") {
		return out, ok
	}
	owner, member := p.Method[:cut], p.Method[cut:]
	for _, child := range r.below[owner] {
		if v, found := r.code.Passed[value.Param{Method: child + member, Index: p.Index}]; found {
			out, ok = value.Union(out, v), true
		}
	}
	return out, ok
}
