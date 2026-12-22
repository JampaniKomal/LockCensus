package scan

import (
	"archive/zip"
	"bytes"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// unread counts the files that this version cannot look into. They are reported
// in one line per kind, so that thousands of scripts do not hide the rest.
type unread struct {
	scripts  map[string]int
	archives []string
}

var scriptTypes = map[string]string{
	".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".py": "Python", ".pyc": "Python", ".rb": "Ruby", ".php": "PHP",
	".pl": "Perl", ".pm": "Perl", ".sh": "shell", ".ps1": "PowerShell", ".psm1": "PowerShell", ".vbs": "VBScript", ".lua": "Lua", ".jsp": "JSP", ".aspx": "ASP.NET",
}

// closed says whether a file is an archive or installer that cannot be opened.
func closed(name string, head []byte) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".msi", ".msp", ".msm", ".cab", ".7z", ".rar", ".tar", ".tgz", ".txz", ".deb", ".rpm", ".iso", ".dmg", ".pkg":
		return true
	}
	h := string(head)
	return strings.HasPrefix(h, "MSCF") || strings.HasPrefix(h, "7z\xbc\xaf") || strings.HasPrefix(h, "Rar!") || strings.HasPrefix(h, "\x1f\x8b") && strings.Contains(strings.ToLower(name), ".tar")
}

func (s *scanner) countScript(name string) {
	if kind := scriptTypes[strings.ToLower(path.Ext(name))]; kind != "" {
		if s.unread.scripts == nil {
			s.unread.scripts = map[string]int{}
		}
		s.unread.scripts[kind]++
	}
}

func (s *scanner) countClosed(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unread.archives = append(s.unread.archives, name)
}

// reportUnread writes the counts down as limits.
func (s *scanner) reportUnread() {
	if m := s.unread.scripts; len(m) > 0 {
		total := 0
		for _, n := range m {
			total += n
		}
		kinds := slices.Sorted(maps.Keys(m))
		s.limit("(whole package)", fmt.Sprintf("%d script files (%s) were only searched for certificates and keys. Tools that read source code can check them", total, list(kinds)))
	}
	if a := s.unread.archives; len(a) > 0 {
		slices.Sort(a)
		for i, name := range a {
			if i == 20 {
				s.limit("(whole package)", fmt.Sprintf("%d more archives or installers cannot be opened", len(a)-i))
				break
			}
			s.limit(name, "an archive or installer that cannot be opened. Unpack or install it, then scan that folder")
		}
	}
}

// attached opens a ZIP that is glued to the end of a program. Launchers for Java
// programs and self-extracting archives are built like that.
func attached(b []byte) *bytes.Reader {
	if !bytes.Contains(b[max(0, len(b)-1<<16-22):], []byte("PK\x05\x06")) {
		return nil
	}
	r := bytes.NewReader(b)
	if z, err := zip.NewReader(r, r.Size()); err != nil || len(z.File) == 0 {
		return nil
	}
	return r
}
