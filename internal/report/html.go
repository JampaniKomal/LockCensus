package report

import (
	_ "embed"
	"html/template"
	"io"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

//go:embed page.html
var page string

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{
	"verdict":  func(v catalog.Verdict) string { return verdictWords[v] },
	"protocol": ProtocolName,
	"count":    count,
	"files":    files,
	"base":     func(s string) string { return s[strings.LastIndexByte(s, '/')+1:] },
	"first": func(n int, list []model.Evidence) []model.Evidence {
		return list[:min(n, len(list))]
	},
	"less": func(a, b int) int { return a - b },
}).Parse(page))

// row is one line of the main tables: an algorithm or a TLS version.
type row struct {
	Name, Why, MoveTo string
	Verdict           catalog.Verdict
	Level             model.Level
	Evidence          []model.Evidence
}

// rows joins algorithms and TLS versions, worst first.
func rows(r *model.Report) []row {
	var all []row
	for _, a := range r.Algorithms {
		all = append(all, row{a.Name, a.Why, a.MoveTo, a.Verdict, a.Level, a.Evidence})
	}
	for _, t := range r.Protocols {
		all = append(all, row{ProtocolName(t), t.Why, t.MoveTo, t.Verdict, t.Level, t.Evidence})
	}
	slices.SortStableFunc(all, func(a, b row) int { return a.Verdict.Rank() - b.Verdict.Rank() })
	return all
}

type group struct {
	Title, Meaning string
	Rows           []row
}

var groupText = map[model.Level][2]string{
	model.Used:    {"Used by the program", "The program's own code asks for these. They matter most."},
	model.BuiltIn: {"Built into the program", "These are inside the program file. We cannot tell whether they ever run."},
	model.Shipped: {"Came along in a library", "These sit in a library or runtime in the same folder. Nothing we saw asks for them."},
}

// HTML writes a page that explains the result to someone who is not technical.
// It is one file, loads nothing from the internet and runs no scripts.
func HTML(w io.Writer, r *model.Report) error {
	all := rows(r)
	data := struct {
		*model.Report
		Groups        []group
		First         []row // what to act on: used and not fine
		Unsafe, Break int
		Used, Rest    int
	}{Report: r}
	for _, level := range levels {
		g := group{Title: groupText[level][0], Meaning: groupText[level][1]}
		for _, x := range all {
			if x.Level == level {
				g.Rows = append(g.Rows, x)
			}
		}
		if len(g.Rows) > 0 {
			data.Groups = append(data.Groups, g)
		}
	}
	for _, x := range all {
		if x.Level != model.Used {
			data.Rest++
			continue
		}
		data.Used++
		switch x.Verdict {
		case catalog.Unsafe:
			data.Unsafe++
		case catalog.Replace:
			data.Break++
		default:
			continue
		}
		data.First = append(data.First, x)
	}
	return pageTemplate.Execute(w, data)
}
