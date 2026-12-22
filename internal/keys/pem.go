package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"iter"
	"regexp"
	"strings"
)

// maxPEM is the longest text between a BEGIN and an END line that is read.
const maxPEM = 1 << 20

var (
	begin     = []byte("-----BEGIN ")
	beginWide = wide("-----BEGIN ")
	pemType   = regexp.MustCompile(`^[A-Z0-9 #]{3,40}$`)
)

// blocks finds PEM blocks in any file. In a text file they follow the rules. In
// a program they are string constants: without a line break at the end, with
// two bytes per letter (.NET, Windows), or with "\n" written out (JSON).
func blocks(b []byte) iter.Seq[*pem.Block] {
	return func(yield func(*pem.Block) bool) {
		for rest := b; ; {
			i := bytes.Index(rest, begin)
			if i < 0 {
				break
			}
			rest = rest[i:]
			if p := block(rest[:min(len(rest), maxPEM)]); p != nil && !yield(p) {
				return
			}
			rest = rest[len(begin):]
		}
		for rest := b; ; {
			i := bytes.Index(rest, beginWide)
			if i < 0 {
				return
			}
			rest = rest[i:]
			if p := block(narrow(rest[:min(len(rest), 2*maxPEM)])); p != nil && !yield(p) {
				return
			}
			rest = rest[len(beginWide):]
		}
	}
}

// block decodes the PEM block at the start of b. It returns nil when there is
// no content, as in the many programs that only know the BEGIN line.
func block(b []byte) *pem.Block {
	kind, _, ok := strings.Cut(string(b[len(begin):min(len(b), len(begin)+50)]), "-----")
	if !ok || !pemType.MatchString(kind) {
		return nil
	}
	end := []byte("-----END " + kind + "-----")
	n := bytes.Index(b, end)
	if n < 0 || bytes.Contains(b[len(begin):n], begin) {
		return nil
	}
	text := string(b[:n+len(end)])
	text = strings.NewReplacer(`\r`, "", `\n`, "\n").Replace(text)
	if p, _ := pem.Decode([]byte(text + "\n")); p != nil && len(p.Bytes) > 0 {
		return p
	}
	// Everything on one line.
	text = strings.TrimSuffix(strings.TrimPrefix(text, "-----BEGIN "+kind+"-----"), string(end))
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return &pem.Block{Type: kind, Bytes: raw}
}

func wide(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, c := range []byte(s) {
		out = append(out, c, 0)
	}
	return out
}

// narrow turns two bytes per letter into one, up to the first other letter.
func narrow(b []byte) []byte {
	out := make([]byte, 0, len(b)/2)
	for i := 0; i+1 < len(b) && b[i+1] == 0; i += 2 {
		out = append(out, b[i])
	}
	return out
}
