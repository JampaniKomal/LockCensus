package scan

import (
	"fmt"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/value"
)

// settle decides what one call in Java or .NET code asks for. When the code
// does not say, the call becomes a question for the vendor.
func (s *scanner) settle(c model.Call) {
	level := model.Used
	if catalog.CryptoLibrary(c.Caller) || catalog.Platform(c.Caller) {
		level = model.Shipped
	}
	evidence := func(what string) model.Evidence {
		return model.Evidence{Level: level, File: c.File, Where: strings.TrimPrefix(c.Where, "System."), What: what}
	}
	if c.Table && level == model.Used {
		level = model.BuiltIn
	}
	if c.Guess {
		if level == model.BuiltIn {
			s.guesses = append(s.guesses, c)
		}
		return
	}
	if c.Fixed != nil {
		s.proofs = append(s.proofs, proof{refine(*c.Fixed, c), evidence(c.API)})
		return
	}
	names, hints, open := s.resolver.Resolve(c.Arg)
	for _, n := range names {
		what := fmt.Sprintf("%s(%q)", c.API, n)
		switch c.Role {
		case model.RoleTLS:
			if v, ok := catalog.TLSVersion(n); ok {
				s.tls = append(s.tls, tlsProof{version: v, e: evidence(what)})
			}
		case model.RoleSuite:
			if catalog.CipherSuite(n) {
				s.tls = append(s.tls, tlsProof{suite: n, e: evidence(c.API)})
			}
		case model.RoleCurve:
			if curve, ok := catalog.Curve(n); ok {
				s.proofs = append(s.proofs, proof{catalog.Variant{Family: "EC", Curve: curve}, evidence(what)})
			} else if v, ok := catalog.ParseAny(n); ok {
				s.proofs = append(s.proofs, proof{v, evidence(what)})
			}
		default:
			if v, ok := catalog.ParseAny(n); ok {
				s.proofs = append(s.proofs, proof{refine(v, c), evidence(what)})
			}
		}
	}
	for _, h := range hints {
		// "AES/?/NoPadding" still says AES. "?/CBC" says nothing.
		family, _, _ := strings.Cut(h, "/")
		v, ok := catalog.Parse(family)
		if !ok || strings.Contains(family, value.Hole) {
			open = true
			continue
		}
		s.proofs = append(s.proofs, proof{refine(v, c), evidence(fmt.Sprintf("%s(%q)", c.API, h))})
	}
	if !open || level != model.Used || c.Role == model.RoleTLS || c.Role == model.RoleSuite {
		return
	}
	text := fmt.Sprintf("%s picks its %s algorithm while it runs (%s).", strings.TrimPrefix(c.Where, "System."), c.Role, c.API)
	if len(names) > 0 {
		text += fmt.Sprintf(" We saw %s. Can it be set to anything else?", strings.Join(names, ", "))
	} else {
		text += " Which algorithms can it use, and what is the default?"
	}
	s.question(c.File, text)
}

// refine adds what the surrounding code revealed about an algorithm.
func refine(v catalog.Variant, c model.Call) catalog.Variant {
	if v.Mode == "" {
		v.Mode = c.Mode
	}
	if len(c.Bits.Ints) == 1 && v.Bits == 0 {
		n := int(c.Bits.Ints[0])
		switch v.Family {
		case "RSA", "DSA", "DH":
			if n >= 512 && n <= 16384 {
				v.Bits = n
			}
		case "AES", "Camellia", "ARIA":
			if n == 128 || n == 192 || n == 256 {
				v.Bits = n
			}
		case "EC", "ECDSA", "ECDH":
			if curve, ok := map[int]string{224: "P-224", 256: "P-256", 384: "P-384", 521: "P-521"}[n]; ok && v.Curve == "" {
				v.Curve = curve
			}
		}
	}
	switch c.Role {
	case model.RoleCipher:
		if v.Family == "RSA" {
			v.Use = "encryption"
			if v.Mode != "oaep" { // block cipher modes mean nothing here
				v.Mode = ""
			}
		}
		// Java uses ECB when the name does not mention a mode.
		if c.API == "Cipher.getInstance" && v.Mode == "" && len(c.Arg.Joins) == 0 {
			if f, _ := catalog.Lookup(v.Family); f.Primitive == "block-cipher" {
				v.Mode = "ecb"
			}
		}
	case model.RoleMAC:
		if f, _ := catalog.Lookup(v.Family); f.Primitive == "hash" { // CreateHMAC(HashAlgorithmName.SHA1)
			v = catalog.Variant{Family: "HMAC", Hash: v.Family}
		}
	case model.RoleSignature:
		if v.Family == "RSA" && v.Hash == "" {
			v.Use = "signature"
		}
	}
	return v
}

// ask turns class names into questions, unless the algorithm was found anyway.
func (s *scanner) ask() {
	found := map[string]bool{}
	for _, p := range s.proofs {
		found[p.v.Family] = true
	}
	for _, g := range s.guesses {
		if f := g.Fixed.Family; !found[f] {
			s.question(g.File, fmt.Sprintf("The program has a class of its own named %s. Does it use %s, and for what?", g.Where, f))
		}
	}
}
