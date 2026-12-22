// Command bench marks LockCensus against answer keys written from source code.
//
//	go run ./bench fetch            download the test programs
//	go run ./bench score [-v]       scan them and compare with the keys
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/scan"
)

// answer is one line of an answer key.
type answer struct {
	name, source string
	own          bool // the program implements it itself
	optional     bool // the source cannot settle it, so it counts neither way
}

type program struct {
	id      string
	set     string // the name of its answer key
	kind    string // java, dotnet or native
	answers []answer
}

func main() {
	verbose := flag.Bool("v", false, "list every miss and false alarm")
	set := flag.String("set", "", "only this answer key, such as java or java-fresh")
	if len(os.Args) < 2 {
		fmt.Println("usage: bench fetch | score")
		os.Exit(2)
	}
	command := os.Args[1]
	_ = flag.CommandLine.Parse(os.Args[2:])
	programs, err := load(*set)
	if err == nil {
		switch command {
		case "fetch":
			err = fetch(programs)
		case "score":
			err = score(os.Stdout, programs, *verbose)
		default:
			err = errors.New("unknown command " + command)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func load(only string) ([]program, error) {
	files, err := filepath.Glob("bench/key-*.txt")
	if err != nil || len(files) == 0 {
		return nil, errors.New("run this from the top folder of the project")
	}
	var out []program
	for _, name := range files {
		set := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(name), "key-"), ".txt")
		kind, _, _ := strings.Cut(set, "-")
		if only != "" && set != only {
			continue
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		for lines := bufio.NewScanner(f); lines.Scan(); {
			line := strings.TrimSpace(lines.Text())
			switch {
			case line == "" || line[0] == '#' || line == "none":
			case strings.HasPrefix(line, "program "):
				out = append(out, program{id: strings.TrimPrefix(line, "program "), set: set, kind: kind})
			default:
				part := strings.Split(line, " | ")
				a := answer{name: part[0], own: len(part) > 2 && part[2] == "own", optional: len(part) > 2 && part[2] == "optional"}
				if len(part) > 1 {
					a.source = part[1]
				}
				p := &out[len(out)-1]
				p.answers = append(p.answers, a)
			}
		}
	}
	return out, nil
}

// url says where a program comes from. Only public package registries are used.
func (p program) url() string {
	part := strings.Split(p.id, ":")
	switch p.kind {
	case "java":
		g, a, v := part[0], part[1], part[2]
		return fmt.Sprintf("https://repo1.maven.org/maven2/%s/%s/%s/%s-%s.jar", strings.ReplaceAll(g, ".", "/"), a, v, a, v)
	case "dotnet":
		n, v := strings.ToLower(part[0]), part[1]
		return fmt.Sprintf("https://api.nuget.org/v3-flatcontainer/%s/%s/%s.%s.nupkg", n, v, n, v)
	}
	return p.id // PyPI hashes its download addresses, so fetch asks the index for them
}

func (p program) file() string {
	return filepath.Join("bench", "cache", p.kind, path.Base(p.url()))
}

const sums = "bench/sha256.txt"

func readSums() map[string]string {
	out := map[string]string{}
	b, _ := os.ReadFile(sums)
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 2 {
			out[f[1]] = f[0]
		}
	}
	return out
}

// fetch downloads the programs and checks them against the recorded hashes. A
// program without a recorded hash gets one, which should then be committed.
func fetch(programs []program) error {
	known := readSums()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed []string
	slots := make(chan struct{}, 8)
	client := &http.Client{Timeout: 5 * time.Minute}
	for _, p := range programs {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			sum, err := get(client, p)
			mu.Lock()
			defer mu.Unlock()
			name := path.Base(p.url())
			switch want := known[name]; {
			case err != nil:
				failed = append(failed, name+": "+err.Error())
			case want == "":
				known[name] = sum
			case want != sum:
				failed = append(failed, name+": its hash differs from the recorded one")
			}
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "\n"))
	}
	var lines []string
	for name, sum := range known {
		lines = append(lines, sum+"  "+name+"\n")
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[66:], b[66:]) })
	return os.WriteFile(sums, []byte(strings.Join(lines, "")), 0o644)
}

func get(client *http.Client, p program) (string, error) {
	if b, err := os.ReadFile(p.file()); err == nil {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:]), nil
	}
	from := p.url()
	if p.kind == "native" {
		var err error
		if from, err = wheel(client, p.id); err != nil {
			return "", err
		}
	}
	r, err := client.Get(from)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", errors.New(r.Status)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p.file()), 0o755); err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), os.WriteFile(p.file(), b, 0o644)
}

// wheel asks PyPI where a file is.
func wheel(client *http.Client, file string) (string, error) {
	part := strings.Split(file, "-")
	r, err := client.Get("https://pypi.org/pypi/" + part[0] + "/" + part[1] + "/json")
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var d struct {
		URLs []struct{ Filename, URL string } `json:"urls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
		return "", err
	}
	for _, u := range d.URLs {
		if u.Filename == file {
			return u.URL, nil
		}
	}
	return "", errors.New("not on PyPI any more")
}

// mark is the result for one program.
type mark struct {
	program
	found, missed []answer
	extra         []model.Algorithm
}

// key reduces a finding to what the answer keys list: the algorithm with its
// hash or its purpose. Key sizes, modes and curves are left out.
func key(kind string, v catalog.Variant) string {
	v.Bits, v.Mode, v.Curve, v.Set = 0, "", "", ""
	if kind != "java" && (v.Family == "RSA" || v.Family == "DSA" || v.Family == "ECDSA") {
		v.Hash, v.Use = "", ""
	}
	if kind == "native" {
		if same, ok := sameNumbers[v.Family]; ok {
			v.Family = same
		}
	}
	return v.Name()
}

// sameNumbers joins algorithms that share all their fixed numbers. See key-native.txt.
var sameNumbers = map[string]string{
	"SHA-224": "SHA-256", "SHA-384": "SHA-512", "SHA-512/256": "SHA-512", "X25519": "Curve25519", "Ed25519": "Curve25519", "EdDSA": "Curve25519", "BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2",
	"SHA3-224": "Keccak", "SHA3-256": "Keccak", "SHA3-384": "Keccak", "SHA3-512": "Keccak", "SHAKE128": "Keccak", "SHAKE256": "Keccak", "ECDSA": "EC", "ECDH": "EC",
}

func examine(p program) (mark, error) {
	m := mark{program: p}
	r, err := scan.Scan(p.file(), "bench")
	if err != nil {
		return m, err
	}
	got := map[string]model.Algorithm{}
	for _, a := range r.Algorithms {
		if k := key(p.kind, a.Variant); got[k].Name == "" {
			got[k] = a
		}
	}
	want := map[string]bool{}
	for _, a := range p.answers {
		k := a.name
		if v, ok := catalog.Parse(a.name); ok {
			k = key(p.kind, v)
		}
		want[k] = true
		if a.optional {
			continue
		}
		if _, ok := got[k]; ok {
			m.found = append(m.found, a)
		} else {
			m.missed = append(m.missed, a)
		}
	}
	for k, a := range got {
		if !want[k] {
			m.extra = append(m.extra, a)
		}
	}
	slices.SortFunc(m.extra, func(a, b model.Algorithm) int { return strings.Compare(a.Name, b.Name) })
	m.answers = slices.DeleteFunc(slices.Clone(m.answers), func(a answer) bool { return a.optional })
	return m, nil
}

func score(w io.Writer, programs []program, verbose bool) error {
	marks := make([]mark, len(programs))
	errs := make([]error, len(programs))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	start := time.Now()
	for i, p := range programs {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			marks[i], errs[i] = examine(p)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Fprintf(w, "| Program | In the key | Found | Missed | False alarms |\n|---|---:|---:|---:|---:|\n")
	type total struct{ programs, want, found, missedOwn, extra, clean, cleanOK int }
	totals := map[string]*total{}
	for _, m := range marks {
		name := path.Base(m.url())
		name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".jar"), ".nupkg"), ".whl")
		fmt.Fprintf(w, "| %s | %d | %d | %d | %d |\n", name, len(m.answers), len(m.found), len(m.missed), len(m.extra))
		t := totals[m.set]
		if t == nil {
			t = &total{}
			totals[m.set] = t
		}
		t.programs++
		t.want += len(m.answers)
		t.found += len(m.found)
		t.extra += len(m.extra)
		for _, a := range m.missed {
			if a.own {
				t.missedOwn++
			}
		}
		if len(m.answers) == 0 {
			t.clean++
			if len(m.extra) == 0 {
				t.cleanOK++
			}
		}
	}
	for _, set := range slices.Sorted(maps.Keys(totals)) {
		t := totals[set]
		if t == nil {
			continue
		}
		fmt.Fprintf(w, "\n%s: %d programs. Found %d of %d (%.1f%%). %d misses are algorithms the program wrote itself. ", set, t.programs, t.found, t.want, percent(t.found, t.want), t.missedOwn)
		fmt.Fprintf(w, "%d false alarms, so %.1f%% of what it reported was right. %d of %d programs without cryptography stayed clean.\n", t.extra, percent(t.found, t.found+t.extra), t.cleanOK, t.clean)
	}
	fmt.Fprintf(os.Stderr, "took %s\n", time.Since(start).Round(time.Millisecond))
	if !verbose {
		return nil
	}
	for _, m := range marks {
		if len(m.missed)+len(m.extra) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", m.id)
		for _, a := range m.missed {
			own := ""
			if a.own {
				own = " (own)"
			}
			fmt.Fprintf(w, "  missed %s%s: %s\n", a.name, own, a.source)
		}
		for _, a := range m.extra {
			fmt.Fprintf(w, "  extra  %s: %s %s %s\n", a.Name, a.Level, a.Evidence[0].Where, a.Evidence[0].What)
		}
	}
	return nil
}

func percent(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}
