// Command lockcensus lists the cryptography inside compiled software.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/report"
	"github.com/JampaniKomal/LockCensus/internal/scan"
)

// version is set when a release is built.
var version = "dev"

const usage = `LockCensus lists the encryption inside compiled Windows, .NET and Java software.
It reads files only. It never runs them and never goes online.

  lockcensus scan <file or folder>        show what is inside
  lockcensus diff <old> <new>             compare two versions
  lockcensus version

For diff, <old> and <new> can also be reports saved with "scan -format json".

Options for scan:
`

var formats = map[string]func(io.Writer, *model.Report) error{
	"text":      func(w io.Writer, r *model.Report) error { report.Text(w, r); return nil },
	"html":      report.HTML,
	"cyclonedx": report.CycloneDX,
	"csv":       report.CSV,
	"json": func(w io.Writer, r *model.Report) error {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	},
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "lockcensus:", err)
		}
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "text", "text, html (a page for people), cyclonedx (a CBOM), csv (the CERT-In table) or json")
	output := flags.String("o", "", "write to this file instead of the screen")
	flags.Usage = func() {
		fmt.Fprint(stderr, usage)
		flags.PrintDefaults()
	}
	if len(args) == 0 {
		flags.Usage()
		return flag.ErrHelp
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return nil
	case "scan":
		paths, err := parse(flags, args[1:])
		if err != nil {
			return err
		}
		if len(paths) != 1 {
			return errors.New("give one file or folder to scan")
		}
		write := formats[*format]
		if write == nil {
			return fmt.Errorf("unknown format %q. Use %s", *format, strings.Join(slices.Sorted(maps.Keys(formats)), ", "))
		}
		r, err := scan.Scan(paths[0], version)
		if err != nil {
			return err
		}
		if *output == "" {
			return write(stdout, r)
		}
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		return errors.Join(write(f, r), f.Close())
	case "diff":
		if len(args) != 3 {
			return errors.New("give the old and the new version")
		}
		old, err := load(args[1])
		if err != nil {
			return err
		}
		now, err := load(args[2])
		if err != nil {
			return err
		}
		report.Diff(stdout, old, now)
		return nil
	case "help", "-h", "-help", "--help":
		flags.Usage()
		return nil
	}
	flags.Usage()
	return fmt.Errorf("unknown command %q", args[0])
}

// parse reads options before and after the path.
func parse(flags *flag.FlagSet, args []string) (paths []string, err error) {
	for len(args) > 0 {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		if args = flags.Args(); len(args) > 0 {
			paths, args = append(paths, args[0]), args[1:]
		}
	}
	return paths, nil
}

// load reads a saved report, or scans when the path is something else.
func load(path string) (*model.Report, error) {
	if strings.EqualFold(filepath.Ext(path), ".json") {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var r model.Report
		if json.Unmarshal(b, &r) == nil && r.Tool == "LockCensus" {
			return &r, nil
		}
	}
	return scan.Scan(path, version)
}
