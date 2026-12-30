package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

// These types hold the part of CycloneDX 1.6 that a CBOM needs.
type (
	bom struct {
		Schema       string       `json:"$schema"`
		Format       string       `json:"bomFormat"`
		Spec         string       `json:"specVersion"`
		Serial       string       `json:"serialNumber"`
		Version      int          `json:"version"`
		Metadata     metadata     `json:"metadata"`
		Components   []component  `json:"components"`
		Dependencies []dependency `json:"dependencies,omitempty"`
	}
	metadata struct {
		Time       string     `json:"timestamp"`
		Tools      tools      `json:"tools"`
		Component  component  `json:"component"`
		Properties []property `json:"properties,omitempty"`
	}
	tools struct {
		Components []component `json:"components"`
	}
	component struct {
		Type       string     `json:"type"`
		Ref        string     `json:"bom-ref,omitempty"`
		Publisher  string     `json:"publisher,omitempty"`
		Name       string     `json:"name"`
		Version    string     `json:"version,omitempty"`
		Crypto     *crypto    `json:"cryptoProperties,omitempty"`
		Evidence   *evidence  `json:"evidence,omitempty"`
		Properties []property `json:"properties,omitempty"`
	}
	property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	evidence struct {
		Occurrences []occurrence `json:"occurrences"`
	}
	occurrence struct {
		Location string `json:"location"`
		Symbol   string `json:"symbol,omitempty"`
		Context  string `json:"additionalContext,omitempty"`
	}
	crypto struct {
		Asset       string         `json:"assetType"`
		Algorithm   *algorithm     `json:"algorithmProperties,omitempty"`
		Certificate *certificate   `json:"certificateProperties,omitempty"`
		Material    *material      `json:"relatedCryptoMaterialProperties,omitempty"`
		Protocol    *protocolProps `json:"protocolProperties,omitempty"`
		OID         string         `json:"oid,omitempty"`
	}
	algorithm struct {
		Primitive string   `json:"primitive"`
		Set       string   `json:"parameterSetIdentifier,omitempty"`
		Curve     string   `json:"curve,omitempty"`
		Mode      string   `json:"mode,omitempty"`
		Padding   string   `json:"padding,omitempty"`
		Functions []string `json:"cryptoFunctions,omitempty"`
		Classical *int     `json:"classicalSecurityLevel,omitempty"`
		Quantum   *int     `json:"nistQuantumSecurityLevel,omitempty"`
	}
	certificate struct {
		Subject   string `json:"subjectName"`
		Issuer    string `json:"issuerName"`
		NotBefore string `json:"notValidBefore"`
		NotAfter  string `json:"notValidAfter"`
		Signature string `json:"signatureAlgorithmRef,omitempty"`
		Key       string `json:"subjectPublicKeyRef,omitempty"`
		Format    string `json:"certificateFormat"`
	}
	material struct {
		Type      string `json:"type"`
		Algorithm string `json:"algorithmRef,omitempty"`
		Size      int    `json:"size,omitempty"`
	}
	protocolProps struct {
		Type    string  `json:"type"`
		Version string  `json:"version,omitempty"`
		Suites  []suite `json:"cipherSuites,omitempty"`
	}
	suite struct {
		Name string `json:"name"`
	}
	dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn,omitempty"`
		Provides  []string `json:"provides,omitempty"`
	}
)

// target is the reference of the scanned package itself.
const target = "package"

// CycloneDX writes a CBOM. A program that asks for an algorithm "depends on" it,
// and a file that carries the algorithm "provides" it. That is how the standard
// separates users of cryptography from implementations.
func CycloneDX(w io.Writer, r *model.Report) error {
	b := builder{parts: []component{}, algorithms: map[string]bool{}, uses: map[string]map[string]bool{}, provides: map[string]map[string]bool{}, files: map[string]string{}}
	out := bom{
		Schema: "http://cyclonedx.org/schema/bom-1.6.schema.json", Format: "CycloneDX", Spec: "1.6", Version: 1,
		Metadata: metadata{
			Time:      r.Time.Format(time.RFC3339),
			Tools:     tools{[]component{{Type: "application", Name: r.Tool, Version: r.Version}}},
			Component: component{Type: "application", Ref: target, Name: r.Target},
		},
	}
	for _, q := range r.Questions {
		out.Metadata.Properties = append(out.Metadata.Properties, property{"lockcensus:question", q.File + ": " + q.Text})
	}
	for _, l := range r.Limits {
		out.Metadata.Properties = append(out.Metadata.Properties, property{"lockcensus:not-read", l.File + ": " + l.Text})
	}
	for i, c := range r.Components {
		ref := fmt.Sprintf("file-%d", i+1)
		b.files[c.File] = ref
		k := component{Type: "application", Ref: ref, Name: c.Name, Version: c.Version, Publisher: c.Vendor, Properties: properties("file", c.File, "kind", c.Kind, "role", c.Role, "inside", c.Inside)}
		switch c.Role {
		case "crypto library":
			k.Type = "library"
		case "runtime":
			k.Type = "platform"
		}
		if k.Name == "" {
			k.Name = c.File
		}
		b.parts = append(b.parts, k)
	}
	for _, a := range r.Algorithms {
		ref := b.algorithm(a.Variant)
		c := &b.parts[len(b.parts)-1]
		c.Properties = properties("proof", string(a.Level), "verdict", string(a.Verdict), "why", a.Why, "replace-with", a.MoveTo)
		c.Evidence = b.link(ref, a.Evidence)
	}
	for _, p := range r.Protocols {
		ref := "protocol-" + slug(ProtocolName(p))
		c := component{Type: "cryptographic-asset", Ref: ref, Name: ProtocolName(p), Crypto: &crypto{Asset: "protocol", Protocol: &protocolProps{Type: "tls", Version: strings.TrimPrefix(p.Version, "TLS ")}}}
		for _, s := range p.Suites {
			c.Crypto.Protocol.Suites = append(c.Crypto.Protocol.Suites, suite{s})
		}
		c.Properties = properties("proof", string(p.Level), "verdict", string(p.Verdict), "why", p.Why, "replace-with", p.MoveTo)
		c.Evidence = b.link(ref, p.Evidence)
		b.parts = append(b.parts, c)
	}
	for i, k := range r.Keys {
		m := &material{Type: "private-key", Size: k.Algorithm.Bits}
		if k.Kind == "keystore" {
			m.Type = "other"
		}
		if k.Known {
			m.Algorithm = b.algorithm(k.Algorithm)
		}
		b.parts = append(b.parts, component{
			Type: "cryptographic-asset", Ref: fmt.Sprintf("key-%d", i+1), Name: k.Kind, Crypto: &crypto{Asset: "related-crypto-material", Material: m},
			Evidence: &evidence{[]occurrence{{Location: k.File}}}, Properties: properties("note", k.Note),
		})
	}
	for i, c := range r.Certificates {
		if c.Count > 0 {
			b.parts = append(b.parts, component{Type: "file", Ref: fmt.Sprintf("certificate-%d", i+1), Name: c.File, Properties: properties("kind", fmt.Sprintf("trust store with %d certificates", c.Count))})
			continue
		}
		key := fmt.Sprintf("certificate-%d-key", i+1)
		b.parts = append(b.parts,
			component{Type: "cryptographic-asset", Ref: key, Name: "public key of " + c.Subject, Crypto: &crypto{Asset: "related-crypto-material", Material: &material{Type: "public-key", Algorithm: b.algorithm(c.Key), Size: c.Key.Bits}}},
			component{
				Type: "cryptographic-asset", Ref: fmt.Sprintf("certificate-%d", i+1), Name: c.Subject, Evidence: &evidence{[]occurrence{{Location: c.File}}}, Properties: properties("purpose", c.Purpose, "sha256", c.Fingerprint),
				Crypto: &crypto{Asset: "certificate", Certificate: &certificate{
					Subject: c.Subject, Issuer: c.Issuer, NotBefore: c.NotBefore.Format(time.RFC3339), NotAfter: c.NotAfter.Format(time.RFC3339), Signature: b.algorithm(c.Signature), Key: key, Format: "X.509",
				}},
			})
	}
	out.Components = b.parts
	out.Dependencies = b.dependencies()
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	h := sha256.Sum256(raw) // the same scan always gets the same number
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	out.Serial = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(out)
}

type builder struct {
	parts          []component
	algorithms     map[string]bool   // references already written
	files          map[string]string // file name to reference
	uses, provides map[string]map[string]bool
}

// algorithm adds an algorithm once and returns its reference.
func (b *builder) algorithm(v catalog.Variant) string {
	if v.Family == "" {
		return ""
	}
	ref := "algorithm-" + slug(v.Name())
	if b.algorithms[ref] {
		return ref
	}
	b.algorithms[ref] = true
	p := &algorithm{Primitive: v.Primitive(), Curve: v.Curve, Mode: mode(v), Padding: padding(v), Functions: v.Functions(), Set: v.Set}
	if p.Primitive == "" {
		p.Primitive = "unknown"
	}
	if p.Set == "" && v.Bits > 0 {
		p.Set = fmt.Sprint(v.Bits)
	}
	if n := v.ClassicalBits(); n > 0 {
		p.Classical = &n
	}
	if n, ok := v.QuantumLevel(); ok {
		p.Quantum = &n
	}
	b.parts = append(b.parts, component{Type: "cryptographic-asset", Ref: ref, Name: v.Name(), Crypto: &crypto{Asset: "algorithm", Algorithm: p, OID: v.OID()}})
	return ref
}

// mode maps to the modes that CycloneDX knows.
func mode(v catalog.Variant) string {
	switch v.Mode {
	case "", "oaep", "pss": // RSA paddings, not block cipher modes
		return ""
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr":
		return v.Mode
	}
	return "other"
}

// padding names the RSA padding where CycloneDX has a word for it.
func padding(v catalog.Variant) string {
	if v.Family == "RSA" && v.Mode == "oaep" {
		return "oaep"
	}
	return ""
}

// link records which file uses or carries the asset, and lists the places.
func (b *builder) link(asset string, list []model.Evidence) *evidence {
	out := &evidence{}
	for _, e := range list {
		out.Occurrences = append(out.Occurrences, occurrence{Location: e.File, Symbol: e.Where, Context: string(e.Level) + ": " + e.What})
		file, ok := b.files[e.File]
		if !ok {
			file = target
		}
		kind := b.provides
		if e.Level == model.Used {
			kind = b.uses
		}
		if kind[file] == nil {
			kind[file] = map[string]bool{}
		}
		kind[file][asset] = true
	}
	return out
}

func (b *builder) dependencies() []dependency {
	refs := slices.Sorted(maps.Values(b.files))
	contents := slices.Clone(refs)
	for asset := range b.uses[target] {
		contents = append(contents, asset)
	}
	slices.Sort(contents)
	out := []dependency{{Ref: target, DependsOn: contents, Provides: slices.Sorted(maps.Keys(b.provides[target]))}}
	for _, ref := range refs {
		if len(b.uses[ref])+len(b.provides[ref]) > 0 {
			out = append(out, dependency{Ref: ref, DependsOn: slices.Sorted(maps.Keys(b.uses[ref])), Provides: slices.Sorted(maps.Keys(b.provides[ref]))})
		}
	}
	return out
}

// properties pairs names and values, and leaves empty ones out.
func properties(pairs ...string) []property {
	var out []property
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, property{"lockcensus:" + pairs[i], pairs[i+1]})
		}
	}
	return out
}

func slug(s string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.':
			return r
		}
		return '-'
	}, s))
}
