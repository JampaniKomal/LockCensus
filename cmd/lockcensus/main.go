// Command lockcensus lists the cryptography inside compiled software.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/JampaniKomal/LockCensus/internal/report"
	"github.com/JampaniKomal/LockCensus/internal/scan"
)

// version is set when a release is built.
var version = "dev"

const usage = `LockCensus lists the encryption inside compiled Windows, .NET and Java software.
It reads files only. It never runs them and never goes online.

  lockcensus scan <file or folder>      show a summary
  lockcensus version

Options for scan:
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "lockcensus:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	scanFlags := flag.NewFlagSet("scan", flag.ContinueOnError)
	scanFlags.SetOutput(stderr)
	asJSON := scanFlags.Bool("json", false, "print everything as JSON")
	scanFlags.Usage = func() {
		fmt.Fprint(stderr, usage)
		scanFlags.PrintDefaults()
	}
	if len(args) == 0 {
		scanFlags.Usage()
		return flag.ErrHelp
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return nil
	case "scan":
		if err := scanFlags.Parse(args[1:]); err != nil {
			return err
		}
		if scanFlags.NArg() != 1 {
			return errors.New("give one file or folder to scan")
		}
		r, err := scan.Scan(scanFlags.Arg(0), version)
		if err != nil {
			return err
		}
		if *asJSON {
			e := json.NewEncoder(stdout)
			e.SetIndent("", "  ")
			return e.Encode(r)
		}
		report.Text(stdout, r)
		return nil
	}
	scanFlags.Usage()
	return flag.ErrHelp
}
