package model

import (
	"time"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/keys"
)

// Level says how strong the proof is.
type Level string

const (
	// Used means the program's own code asks for the algorithm.
	Used Level = "used"
	// BuiltIn means the algorithm is inside the program file, but nothing shows
	// whether it runs.
	BuiltIn Level = "built-in"
	// Shipped means the algorithm sits in a library or runtime that came along.
	Shipped Level = "shipped"
)

// Rank orders levels from strongest to weakest.
func (l Level) Rank() int {
	switch l {
	case Used:
		return 0
	case BuiltIn:
		return 1
	}
	return 2
}

// Evidence is one reason to believe an algorithm is there.
type Evidence struct {
	Level Level  `json:"level"`
	File  string `json:"file"`
	Where string `json:"where,omitempty"` // class and method, or an address
	What  string `json:"what"`            // the call or the table
	Weak  bool   `json:"weak,omitempty"`
}

// Algorithm is one algorithm with everything that proves it.
type Algorithm struct {
	Name     string          `json:"name"`
	Variant  catalog.Variant `json:"variant"`
	Level    Level           `json:"level"`
	Verdict  catalog.Verdict `json:"verdict"`
	Why      string          `json:"why"`
	MoveTo   string          `json:"moveTo,omitempty"`
	Evidence []Evidence      `json:"evidence"`
}

// Protocol is a TLS version, or a TLS cipher suite list, that code asks for.
type Protocol struct {
	Name     string          `json:"name"`
	Version  string          `json:"version,omitempty"`
	Suites   []string        `json:"suites,omitempty"`
	Level    Level           `json:"level"`
	Verdict  catalog.Verdict `json:"verdict"`
	Why      string          `json:"why"`
	MoveTo   string          `json:"moveTo,omitempty"`
	Evidence []Evidence      `json:"evidence"`
}

// Component is one program file or library in the package.
type Component struct {
	File    string `json:"file"`
	Kind    string `json:"kind"` // "Windows program", ".NET assembly", "Java archive"
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	Role    string `json:"role"`             // "program", "crypto library" or "runtime"
	Inside  string `json:"inside,omitempty"` // crypto library compiled into it
	SHA256  string `json:"sha256,omitempty"`
}

// Note is something the scan could not settle.
type Note struct {
	File string `json:"file"`
	Text string `json:"text"`
}

// Report is the result of one scan.
type Report struct {
	Tool         string             `json:"tool"`
	Version      string             `json:"version"`
	Target       string             `json:"target"`
	Time         time.Time          `json:"time"`
	Files        int                `json:"files"`    // files looked at, also inside archives
	Programs     int                `json:"programs"` // of those, files with code that was read
	Components   []Component        `json:"components"`
	Algorithms   []Algorithm        `json:"algorithms"`
	Protocols    []Protocol         `json:"protocols"`
	Certificates []keys.Certificate `json:"certificates"`
	Keys         []keys.Key         `json:"keys"`
	Questions    []Note             `json:"questions"` // to ask the vendor
	Limits       []Note             `json:"limits"`    // what could not be read
}
