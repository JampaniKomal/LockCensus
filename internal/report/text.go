// Package report writes scan results for people and for other tools.
package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

var verdictText = map[catalog.Verdict]string{
	catalog.Unsafe: "UNSAFE TODAY", catalog.Replace: "QUANTUM RISK", catalog.Check: "DEPENDS", catalog.OK: "ok", catalog.QuantumSafe: "QUANTUM SAFE",
}

var levelTitle = map[model.Level]string{
	model.Used:    "USED: the program's own code asks for these",
	model.BuiltIn: "BUILT IN: inside a program file, may or may not be used",
	model.Shipped: "SHIPPED: inside a library or runtime that came along",
}

var levels = []model.Level{model.Used, model.BuiltIn, model.Shipped}

// Text writes the terminal summary.
func Text(w io.Writer, r *model.Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("%s: %d files looked at, %d with program code", r.Target, r.Files, r.Programs)
	for _, level := range levels {
		var rows []model.Algorithm
		for _, a := range r.Algorithms {
			if a.Level == level {
				rows = append(rows, a)
			}
		}
		if len(rows) == 0 {
			continue
		}
		p("\n%s", levelTitle[level])
		for _, a := range rows {
			p("  %-13s %-30s %s", verdictText[a.Verdict], a.Name, where(a.Evidence))
		}
	}
	if len(r.Protocols) > 0 {
		p("\nSECURE CONNECTIONS")
		for _, t := range r.Protocols {
			p("  %-13s %-30s %s", verdictText[t.Verdict], ProtocolName(t), where(t.Evidence))
		}
	}
	if len(r.Certificates)+len(r.Keys) > 0 {
		p("\nCERTIFICATES AND KEYS")
		for _, k := range r.Keys {
			name := k.Kind
			if k.Known {
				name += ", " + k.Algorithm.Name()
			}
			p("  %-44s %s", name, k.File)
		}
		for _, c := range r.Certificates {
			if c.Count > 0 {
				p("  %-44s %s", fmt.Sprintf("trust store with %d certificates", c.Count), c.File)
				continue
			}
			if c.Signs() {
				p("  %-44s %s", "signed by "+c.Owner()+", "+c.Key.Name(), c.File)
				continue
			}
			p("  %-44s %s", "certificate, "+c.Key.Name()+", until "+c.NotAfter.Format("2 Jan 2006"), c.File)
		}
	}
	notes := func(title string, list []model.Note) {
		if len(list) == 0 {
			return
		}
		p("\n%s", title)
		for i, n := range list {
			if i == 15 {
				p("  ... and %d more in the full report", len(list)-i)
				break
			}
			p("  - %s: %s", n.File, n.Text)
		}
	}
	notes("ASK THE VENDOR", r.Questions)
	notes("NOT READ", r.Limits)
	if len(r.Algorithms)+len(r.Protocols) == 0 {
		p("\nNo cryptography was found. That is not proof that there is none: see what could not be read.")
	}
}

// ProtocolName is the readable name of a TLS entry.
func ProtocolName(t model.Protocol) string {
	switch {
	case t.Version != "":
		return t.Version
	case len(t.Suites) > 0:
		return fmt.Sprintf("TLS, %d named cipher suites", len(t.Suites))
	}
	return "TLS, version not fixed"
}

// where shortens the evidence to one line: the first place and how many more.
func where(list []model.Evidence) string {
	if len(list) == 0 {
		return ""
	}
	e := list[0]
	s := e.File
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	s += ", " + e.What
	if len(list) > 1 {
		s += fmt.Sprintf(" (+%d more)", len(list)-1)
	}
	return s
}

// files lists the different files in a list of evidence.
func files(list []model.Evidence) []string {
	var out []string
	for _, e := range list {
		if !slices.Contains(out, e.File) {
			out = append(out, e.File)
		}
	}
	return out
}
