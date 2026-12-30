package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/model"
)

// Change is one algorithm or TLS version that differs between two versions of
// the same software.
type Change struct {
	Name     string
	Old, New *row // nil when absent on that side
}

// Compare lists what changed between two scans, worst first.
func Compare(old, now *model.Report) []Change {
	before, after := rows(old), rows(now)
	find := func(list []row, name string) *row {
		if i := slices.IndexFunc(list, func(x row) bool { return x.Name == name }); i >= 0 {
			return &list[i]
		}
		return nil
	}
	var out []Change
	for i := range after {
		x := &after[i]
		if o := find(before, x.Name); o == nil || o.Level != x.Level {
			out = append(out, Change{x.Name, o, x})
		}
	}
	for i := range before {
		if x := &before[i]; find(after, x.Name) == nil {
			out = append(out, Change{x.Name, x, nil})
		}
	}
	either := func(c Change) *row {
		if c.New != nil {
			return c.New
		}
		return c.Old
	}
	slices.SortStableFunc(out, func(a, b Change) int {
		if d := either(a).Verdict.Rank() - either(b).Verdict.Rank(); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// Diff writes the differences for a person.
func Diff(w io.Writer, old, now *model.Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("From %s to %s", old.Target, now.Target)
	var gone, added, moved []Change
	for _, c := range Compare(old, now) {
		switch {
		case c.New == nil:
			gone = append(gone, c)
		case c.Old == nil:
			added = append(added, c)
		default:
			moved = append(moved, c)
		}
	}
	section := func(title string, list []Change, line func(Change) string) {
		if len(list) == 0 {
			return
		}
		p("\n%s", title)
		for _, c := range list {
			p("  %s", line(c))
		}
	}
	section("NO LONGER FOUND", gone, func(c Change) string {
		return fmt.Sprintf("%-13s %-30s was %s", verdictText[c.Old.Verdict], c.Name, c.Old.Level)
	})
	section("NEW", added, func(c Change) string {
		return fmt.Sprintf("%-13s %-30s %s", verdictText[c.New.Verdict], c.Name, where(c.New.Evidence))
	})
	section("CHANGED", moved, func(c Change) string {
		return fmt.Sprintf("%-13s %-30s was %s, now %s", verdictText[c.New.Verdict], c.Name, c.Old.Level, c.New.Level)
	})
	if len(gone)+len(added)+len(moved) == 0 {
		p("\nThe same encryption was found in both.")
	}
	if n := len(now.Limits); n > 0 {
		p("\nCareful: %s of the new version could not be read, so something may only look removed.", count(n, "part"))
	}
	if n := len(old.Limits); n > 0 {
		p("\nCareful: %s of the old version could not be read, so something may only look new.", count(n, "part"))
	}
}

// count writes "1 file" or "3 files".
func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
