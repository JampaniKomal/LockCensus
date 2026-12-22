package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = "../../testdata/dotnet/Sample.dll"

func lockcensus(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errs bytes.Buffer
	err := run(args, &out, &errs)
	return out.String() + errs.String(), err
}

func TestScanFormats(t *testing.T) {
	for format, want := range map[string]string{
		"text": "USED: the program's own code asks for these", "html": "<!DOCTYPE html>", "json": `"tool": "LockCensus"`,
		"cyclonedx": `"specVersion": "1.6"`, "csv": "Asset Type,Name,Primitive",
	} {
		// Options work on both sides of the path.
		for _, args := range [][]string{{"scan", "-format", format, sample}, {"scan", sample, "-format", format}} {
			if out, err := lockcensus(t, args...); err != nil || !strings.Contains(out, want) {
				t.Errorf("%v: error %v, and %q is missing", args, err, want)
			}
		}
	}
}

func TestOutputFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "report.html")
	if out, err := lockcensus(t, "scan", sample, "-format", "html", "-o", p); err != nil || out != "" {
		t.Fatalf("error %v, output %q", err, out)
	}
	if b, err := os.ReadFile(p); err != nil || !bytes.Contains(b, []byte("Encryption inside Sample.dll")) {
		t.Errorf("the page was not written: %v", err)
	}
}

func TestDiffReadsProgramsAndSavedReports(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "old.json")
	if _, err := lockcensus(t, "scan", sample, "-format", "json", "-o", saved); err != nil {
		t.Fatal(err)
	}
	if out, err := lockcensus(t, "diff", saved, sample); err != nil || !strings.Contains(out, "The same encryption was found in both") {
		t.Errorf("error %v, output %s", err, out)
	}
	if out, err := lockcensus(t, "diff", saved, "../../testdata/java/classes"); err != nil || !strings.Contains(out, "NEW") {
		t.Errorf("error %v, output %s", err, out)
	}
}

func TestMistakesAreExplained(t *testing.T) {
	for want, args := range map[string][]string{
		"give one file or folder":     {"scan"},
		"unknown format \"pdf\"":      {"scan", sample, "-format", "pdf"},
		"give the old and the new":    {"diff", sample},
		"unknown command \"destroy\"": {"destroy"},
		"no-such-folder":              {"scan", "no-such-folder"},
	} {
		if _, err := lockcensus(t, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", args, err, want)
		}
	}
}
