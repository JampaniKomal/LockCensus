package model

import (
	"github.com/JampaniKomal/lockcensus/internal/catalog"
	"github.com/JampaniKomal/lockcensus/internal/value"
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
	Hash  string           // hash, when chosen nearby
}

// Code is everything the Java and .NET readers learn from one file.
type Code struct {
	Calls []Call
	// Passed holds algorithm names handed to a method parameter. It lets the
	// scanner see through small helper methods such as hash("SHA-256").
	Passed map[value.Param]value.Value
	// Stored holds what the code writes into each field.
	Stored map[string]value.Value
	// Super maps a class to its parent.
	Super map[string]string
}

// NewCode returns an empty Code.
func NewCode() *Code {
	return &Code{Passed: map[value.Param]value.Value{}, Stored: map[string]value.Value{}, Super: map[string]string{}}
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
	for k, v := range other.Super {
		c.Super[k] = v
	}
}

// Resolve follows a value through fields and parameters until it finds actual
// strings. open is true when some possible source stayed unknown.
func (c *Code) Resolve(v value.Value) (strs, hints []string, open bool) {
	seenF, seenP := map[string]bool{}, map[value.Param]bool{}
	seenS := map[string]bool{}
	var walk func(v value.Value, depth int)
	walk = func(v value.Value, depth int) {
		if !v.Known() || depth > 6 {
			open = true
			return
		}
		for _, s := range v.Strs {
			if !seenS[s] {
				seenS[s] = true
				strs = append(strs, s)
			}
		}
		hints = append(hints, v.Hints...)
		if v.Parts != nil {
			for _, p := range *v.Parts {
				walk(p, depth+1)
			}
		}
		for _, f := range v.Fields {
			if seenF[f] {
				continue
			}
			seenF[f] = true
			if s, ok := c.Stored[f]; ok {
				walk(s, depth+1)
			} else {
				open = true
			}
		}
		for _, p := range v.Params {
			if seenP[p] {
				continue
			}
			seenP[p] = true
			if s, ok := c.Passed[p]; ok {
				walk(s, depth+1)
			} else {
				open = true
			}
		}
	}
	walk(v, 0)
	return strs, hints, open
}
