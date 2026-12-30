// Package scan walks a software package, hands each file to the right reader
// and joins the results into one report.
package scan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/dotnet"
	"github.com/JampaniKomal/LockCensus/internal/java"
	"github.com/JampaniKomal/LockCensus/internal/keys"
	"github.com/JampaniKomal/LockCensus/internal/model"
	"github.com/JampaniKomal/LockCensus/internal/native"
	"github.com/JampaniKomal/LockCensus/internal/pefile"
	"github.com/JampaniKomal/LockCensus/internal/tables"
)

// Limits protect the scanner from files that are built to exhaust it.
const (
	maxFile    = 1 << 30 // largest single file
	maxTotal   = 16 << 30
	maxEntries = 1_000_000
	maxDepth   = 6    // archives inside archives
	maxRatio   = 1000 // unpacked size against packed size
	maxText    = 4 << 20
)

// Scan reads the file or folder at target.
func Scan(target, version string) (*model.Report, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	s := &scanner{
		code: model.NewCode(), slots: make(chan struct{}, min(runtime.NumCPU(), 8)),
		report: &model.Report{Tool: "LockCensus", Version: version, Target: filepath.Base(absolute(target)), Time: time.Now().UTC().Truncate(time.Second)},
		notes:  map[model.Note]bool{},
	}
	if !info.IsDir() {
		s.disk(target, filepath.Base(target), info.Size())
	} else {
		root := absolute(target)
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		// The folder itself may be a link, and WalkDir does not enter those.
		err = filepath.WalkDir(root+string(filepath.Separator), func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if err != nil {
				s.limit(rel, "could not be opened: "+plain(err))
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				s.link(root, p, rel)
				return nil
			}
			if d.Type()&fs.ModeIrregular != 0 { // Windows has links to folders that Go does not call links
				s.limit(rel, "a link or another special file, so it was not followed. Scan the place it leads to as well")
				return nil
			}
			if !d.Type().IsRegular() { // folders, and devices or pipes
				return nil
			}
			info, err := d.Info()
			if err != nil {
				s.limit(rel, "could not be opened: "+plain(err))
				return nil
			}
			s.disk(p, rel, info.Size())
			return nil
		})
	}
	s.wait.Wait()
	if err != nil {
		return nil, err
	}
	s.finish()
	return s.report, nil
}

// link is never followed, because it may lead outside the folder. A link to
// another place in the folder is read there. Any other link is reported, so
// the report does not look more complete than it is.
func (s *scanner) link(root, p, rel string) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		s.limit(rel, "a link that leads nowhere")
		return
	}
	if inside, err := filepath.Rel(root, real); err == nil && inside != ".." && !strings.HasPrefix(inside, ".."+string(filepath.Separator)) {
		return
	}
	s.limit(rel, "a link to a place outside the folder, so it was not followed. Scan that place too")
}

func absolute(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// plain drops the local path from an error, so reports do not reveal it.
func plain(err error) string {
	if e, ok := err.(*fs.PathError); ok {
		return e.Err.Error()
	}
	return err.Error()
}

type scanner struct {
	slots chan struct{}
	wait  sync.WaitGroup

	mu       sync.Mutex
	report   *model.Report
	code     *model.Code
	resolver *model.Resolver
	proofs   []proof
	tls      []tlsProof
	guesses  []model.Call
	notes    map[model.Note]bool
	total    int64
	files    int
	unread   unread
}

// proof is one algorithm with one piece of evidence, before merging.
type proof struct {
	v catalog.Variant
	e model.Evidence
}

type tlsProof struct {
	version string
	suite   string
	e       model.Evidence
}

// run does the work on another goroutine when one is free, and right here when
// not. That keeps both speed and memory use in check, also for deep archives.
func (s *scanner) run(f func()) {
	select {
	case s.slots <- struct{}{}:
		s.wait.Go(func() {
			defer func() { <-s.slots }()
			f()
		})
	default:
		f()
	}
}

func (s *scanner) limit(file, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := model.Note{File: file, Text: text}
	if !s.notes[n] {
		s.notes[n] = true
		s.report.Limits = append(s.report.Limits, n)
	}
}

// admit counts a file against the overall limits.
func (s *scanner) admit(name string, size int64) bool {
	s.mu.Lock()
	s.files++
	s.total += size
	over := s.files > maxEntries || s.total > maxTotal
	s.report.Files = s.files
	s.countScript(name)
	s.mu.Unlock()
	if size > maxFile {
		s.limit(name, "larger than 1 GB, so it was skipped")
		return false
	}
	if over {
		s.limit("(whole package)", "too large to read completely, so the scan stopped early")
		return false
	}
	return true
}

func (s *scanner) disk(p, name string, size int64) {
	if !s.admit(name, size) {
		return
	}
	s.run(func() {
		f, err := os.Open(p)
		if err != nil {
			s.limit(name, "could not be opened: "+plain(err))
			return
		}
		defer f.Close()
		head := make([]byte, 4)
		n, _ := io.ReadFull(f, head)
		if isZip(head[:n]) {
			// The workers read from f, so it must stay open until they are done.
			var busy sync.WaitGroup
			s.archive(name, f, size, 0, &busy)
			busy.Wait()
			return
		}
		if closed(name, head[:n]) {
			s.countClosed(name)
			return
		}
		if note := notRead(name, head[:n]); note != "" {
			s.limit(name, note) // no need to load it, which can be a gigabyte
			return
		}
		if !worthReading(name, head[:n], size) {
			return
		}
		b := make([]byte, size)
		if _, err := f.ReadAt(b, 0); err != nil && err != io.EOF {
			s.limit(name, "could not be read: "+plain(err))
			return
		}
		s.file(name, b, 0)
	})
}

// notRead says why a file is listed but not read, from its first bytes and
// its name. It is empty for files that are read.
func notRead(name string, head []byte) string {
	switch {
	case len(head) >= 4 && string(head[:4]) == "\x7fELF":
		return "a Linux program. This version reads Windows, .NET and Java files only"
	case strings.EqualFold(path.Ext(name), ".asar"):
		return "an Electron app. Its JavaScript code is not read"
	}
	return ""
}

func isZip(b []byte) bool { return len(b) >= 4 && string(b[:4]) == "PK\x03\x04" }

var textFiles = regexp.MustCompile(`(?i)\.(pem|crt|cer|der|key|p7b|p7c|pfx|p12|jks|keystore|truststore|jceks|bks|snk|pub|conf|cfg|config|ini|properties|xml|json|ya?ml|txt|env|sh|bat|cmd|ps1|sql|js|py)$`)

// worthReading avoids loading files that cannot hold anything of interest.
func worthReading(name string, head []byte, size int64) bool {
	if len(head) < 4 {
		return false
	}
	switch binary.BigEndian.Uint32(head) {
	case 0xCAFEBABE, 0xFEEDFEED, 0xCECECECE:
		return true
	}
	if head[0] == 'M' && head[1] == 'Z' {
		return true
	}
	return size <= maxText && (textFiles.MatchString(name) || path.Base(name) == "cacerts" || string(head) == "----")
}

// archive reads a ZIP file, which includes JAR, WAR, EAR and NuGet packages.
func (s *scanner) archive(name string, r io.ReaderAt, size int64, depth int, busy *sync.WaitGroup) {
	if depth >= maxDepth {
		s.limit(name, "archives are nested too deeply to open")
		return
	}
	z, err := zip.NewReader(r, size)
	if err != nil {
		s.limit(name, "damaged archive")
		return
	}
	var classes []*zip.File
	comp := model.Component{File: name, Kind: "archive", Role: "program"}
	entries, locked := 0, 0
	defer func() {
		// One locked file must not hide the others, so only that file is skipped.
		switch {
		case locked == 0:
		case locked == entries:
			s.limit(name, "protected by a password, so its contents were not read")
		default:
			s.limit(name, fmt.Sprintf("%d of %d files in it are protected by a password and were not read", locked, entries))
		}
	}()
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		entries++
		inner := name + "!/" + strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Name, "\\", "/")), "/")
		if f.Flags&1 != 0 {
			locked++
			continue
		}
		if f.UncompressedSize64 > maxFile || f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > maxRatio && f.UncompressedSize64 > 100<<20 {
			s.limit(inner, "unpacks to a suspicious size, so it was skipped")
			continue
		}
		if !s.admit(inner, int64(f.UncompressedSize64)) {
			continue
		}
		lower := strings.ToLower(f.Name)
		switch {
		case strings.HasSuffix(lower, ".class"):
			classes = append(classes, f)
		case strings.HasSuffix(lower, "/pom.properties"):
			if b, err := unzip(f); err == nil && comp.Name == "" {
				comp.Name, comp.Version = property(b, "artifactId"), property(b, "version")
				comp.Vendor = property(b, "groupId")
			}
		case lower == "meta-inf/manifest.mf":
			if b, err := unzip(f); err == nil {
				manifest(&comp, b)
			}
		case strings.HasPrefix(lower, "meta-inf/") && (strings.HasSuffix(lower, ".rsa") || strings.HasSuffix(lower, ".dsa") || strings.HasSuffix(lower, ".ec")):
			if b, err := unzip(f); err == nil {
				s.certificates(keys.Signers(name, b), nil)
			}
		default:
			s.entry(inner, f, depth, busy)
		}
	}
	if len(classes) == 0 {
		return
	}
	comp.Kind = "Java archive"
	s.classes(name, comp, classes)
}

func (s *scanner) entry(inner string, f *zip.File, depth int, busy *sync.WaitGroup) {
	rc, err := f.Open()
	if err != nil {
		s.limit(inner, "could not be unpacked")
		return
	}
	head := make([]byte, 4)
	n, _ := io.ReadFull(rc, head)
	rc.Close()
	zipped := isZip(head[:n])
	if !zipped && closed(inner, head[:n]) {
		s.countClosed(inner)
		return
	}
	if note := notRead(inner, head[:n]); !zipped && note != "" {
		s.limit(inner, note)
		return
	}
	if !zipped && !worthReading(inner, head[:n], int64(f.UncompressedSize64)) {
		return
	}
	busy.Add(1)
	s.run(func() {
		defer busy.Done()
		b, err := unzip(f)
		if err != nil {
			s.limit(inner, "could not be unpacked")
			return
		}
		if zipped {
			s.archive(inner, bytes.NewReader(b), int64(len(b)), depth+1, busy)
			return
		}
		s.file(inner, b, depth+1)
	})
}

func unzip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, int64(f.UncompressedSize64)+1))
	if errors.Is(err, zip.ErrChecksum) || errors.Is(err, zip.ErrFormat) && uint64(len(b)) == f.UncompressedSize64 {
		return b, nil // all bytes arrived; only the archive's own bookkeeping is off
	}
	return b, err
}

func property(b []byte, key string) string {
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func manifest(c *model.Component, b []byte) {
	get := func(keys ...string) string {
		for _, k := range keys {
			for line := range strings.Lines(string(b)) {
				if v, ok := strings.CutPrefix(line, k+": "); ok {
					return strings.TrimSpace(v)
				}
			}
		}
		return ""
	}
	if c.Name == "" {
		c.Name = get("Implementation-Title", "Bundle-Name", "Specification-Title")
	}
	if c.Version == "" {
		c.Version = get("Implementation-Version", "Bundle-Version", "Specification-Version")
	}
	if c.Vendor == "" {
		c.Vendor = get("Implementation-Vendor", "Bundle-Vendor", "Specification-Vendor")
	}
}

// classes reads all classes of one Java archive.
func (s *scanner) classes(name string, comp model.Component, files []*zip.File) {
	all := model.NewCode()
	library, runtime := 0, 0
	damaged := 0
	for _, f := range files {
		b, err := unzip(f)
		if err != nil {
			damaged++
			continue
		}
		code, class, err := java.Read(name, b)
		if err != nil {
			damaged++
			continue
		}
		s.certificates(keys.Scan(name+"!/"+f.Name, b))
		all.Add(code)
		if catalog.CryptoLibrary(class) {
			library++
		} else if catalog.Platform(class) {
			runtime++
		}
	}
	if damaged > 0 {
		s.limit(name, fmt.Sprintf("%d of %d classes are damaged and were skipped", damaged, len(files)))
	}
	switch {
	case library*2 > len(files):
		comp.Role = "crypto library"
	case runtime*2 > len(files):
		comp.Role = "runtime"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.report.Programs++
	s.report.Components = append(s.report.Components, comp)
	s.code.Add(all)
}

func (s *scanner) component(c model.Component) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.report.Programs++
	s.report.Components = append(s.report.Components, c)
}

func (s *scanner) certificates(c []keys.Certificate, k []keys.Key) {
	if len(c)+len(k) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.report.Certificates = append(s.report.Certificates, c...)
	s.report.Keys = append(s.report.Keys, k...)
}

func (s *scanner) add(p ...proof) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofs = append(s.proofs, p...)
}

// file reads one file that is not an archive.
func (s *scanner) file(name string, b []byte, depth int) {
	switch {
	case pefile.IsPE(b):
		s.program(name, b, depth)
	case len(b) > 8 && binary.BigEndian.Uint32(b) == 0xCAFEBABE && binary.BigEndian.Uint16(b[6:]) >= 45:
		code, class, err := java.Read(name, b)
		if err != nil {
			s.limit(name, "damaged Java class")
			return
		}
		s.certificates(keys.Scan(name, b))
		role := "program"
		if catalog.CryptoLibrary(class) {
			role = "crypto library"
		}
		s.mu.Lock()
		s.report.Programs++
		s.report.Components = append(s.report.Components, model.Component{File: name, Kind: "Java class", Name: class, Role: role})
		s.code.Add(code)
		s.mu.Unlock()
	case notRead(name, b) != "":
		s.limit(name, notRead(name, b))
	default:
		s.certificates(keys.Scan(name, b))
	}
}

// program reads an EXE or DLL.
func (s *scanner) program(name string, b []byte, depth int) {
	pe, err := pefile.Open(b)
	if err != nil {
		s.limit(name, "damaged Windows program")
		return
	}
	version := pe.Version()
	sum := sha256.Sum256(b)
	comp := model.Component{
		File: name, Kind: "Windows program", Name: version["ProductName"], Version: version["ProductVersion"], Vendor: version["CompanyName"],
		Role: "program", SHA256: hex.EncodeToString(sum[:]),
	}
	for _, sig := range pe.Signatures() {
		s.certificates(keys.Signers(name, sig), nil)
	}
	if packer := pe.Packed(); packer != "" {
		s.limit(name, "packed with "+packer+", which hides its real code. Ask the vendor for an unpacked copy")
	}
	if tool := pe.Installer(); tool != "" {
		s.limit(name, "a setup program made with "+tool+". The software inside it was not read. Install it, then scan that folder")
	}
	if r := attached(b); r != nil {
		s.archive(name+"!/(attached archive)", r, r.Size(), depth+1, new(sync.WaitGroup))
	}
	if entries := dotnet.Bundle(b); entries != nil && depth < maxDepth {
		for _, e := range entries {
			inner := name + "!/" + e.Path
			if !s.admit(inner, e.Size()) {
				continue
			}
			s.run(func() {
				if data, err := e.Open(); err == nil {
					s.file(inner, data, depth+1)
				} else {
					s.limit(inner, "could not be unpacked")
				}
			})
		}
	}
	if _, ok := pe.Managed(); ok {
		s.assembly(name, pe, &comp)
	} else {
		s.native(name, pe, &comp)
	}
	s.component(comp)
	s.certificates(keys.Scan(name, b))
}

var runtimeProduct = regexp.MustCompile(`(?i)OpenJDK|Java\(TM\) Platform|Java Platform SE|Microsoft® \.NET|Microsoft® Visual (Studio|C\+\+)|Microsoft \.NET`)

func (s *scanner) assembly(name string, pe *pefile.File, comp *model.Component) {
	comp.Kind = ".NET assembly"
	code, info, err := dotnet.Read(name, pe)
	if err != nil {
		s.limit(name, "its .NET details are damaged or hidden, so only a basic check was possible")
		s.native(name, pe, comp)
		return
	}
	if info.Name != "" {
		comp.Name = info.Name
	}
	if comp.Version == "" {
		comp.Version = info.Version
	}
	switch {
	case catalog.CryptoLibrary(info.Name) || strings.HasPrefix(strings.ToLower(info.Name), "bouncycastle"):
		comp.Role = "crypto library"
	case catalog.Platform(info.Name) || info.Name == "netstandard" || info.Name == "WindowsBase":
		comp.Role = "runtime"
	}
	if info.Protector != "" {
		s.limit(name, "scrambled with "+info.Protector+", so names chosen in its code may be hidden")
	}
	if comp.Role != "program" {
		for i := range code.Calls { // whatever a library calls, the program did not
			code.Calls[i].Caller = "System." + code.Calls[i].Caller
		}
	}
	level := model.BuiltIn
	if comp.Role != "program" {
		level = model.Shipped
	}
	hits := tables.Find(pe.Program())
	bcrypt := slices.ContainsFunc(hits, func(h tables.Hit) bool { return h.Variant.Family == "bcrypt" })
	for _, h := range hits {
		if bcrypt && h.Variant.Family == "Blowfish" {
			continue // bcrypt is built on the Blowfish tables
		}
		s.add(proof{h.Variant, model.Evidence{Level: level, File: name, Where: fmt.Sprintf("file position 0x%x", h.Offset), What: h.What}})
	}
	for _, im := range info.Native {
		for _, f := range native.Symbol(im[1]) {
			l := model.Used
			if comp.Role != "program" {
				l = model.Shipped
			}
			s.add(proof{f.Variant, model.Evidence{Level: l, File: name, Where: "imported from " + im[0], What: im[1]}})
		}
	}
	s.mu.Lock()
	s.code.Add(code)
	s.mu.Unlock()
}

func (s *scanner) native(name string, pe *pefile.File, comp *model.Component) {
	exports := pe.Exports()
	lib, version := native.Embedded(pe.Data)
	switch {
	case native.Library(path.Base(name)) || native.ExportsCrypto(exports):
		comp.Role = "crypto library"
		if lib != "" {
			comp.Name, comp.Version = lib, version
		}
	case runtimeProduct.MatchString(comp.Name):
		comp.Role = "runtime"
	}
	hits := tables.Find(pe.Program())
	// Some programs, Git for one, only print the version of a library that
	// sits in another file. A compiled-in copy brings its tables along.
	if comp.Role == "program" && lib != "" && len(hits) >= 5 {
		comp.Inside = strings.TrimSpace(lib + " " + version)
	}
	built, used := model.BuiltIn, model.Used
	if comp.Role != "program" {
		built, used = model.Shipped, model.Shipped
	}
	if native.Rust(pe.Data) {
		// Every Rust hash map runs SipHash to spread its keys. That is not cryptography.
		hits = slices.DeleteFunc(hits, func(h tables.Hit) bool { return h.Variant.Family == "SipHash" })
		crates := native.Crates(pe.Data)
		bcrypt := slices.ContainsFunc(crates, func(c native.Crate) bool { return c.Name == "bcrypt" || c.Name == "bcrypt-pbkdf" })
		for _, c := range crates {
			if bcrypt && c.Name == "blowfish" {
				continue // bcrypt is built on it
			}
			for _, v := range c.Algorithms {
				s.add(proof{v, model.Evidence{Level: built, File: name, Where: "Rust library " + c.Name + " " + c.Version, What: "source path left in the program"}})
			}
		}
	}
	if slices.ContainsFunc(hits, func(h tables.Hit) bool { return h.Variant.Family == "bcrypt" }) && lib == "" {
		hits = slices.DeleteFunc(hits, func(h tables.Hit) bool { return h.Variant.Family == "Blowfish" }) // bcrypt is built on these tables
	}
	r := native.Read(pe)
	for _, f := range r.Found {
		s.add(proof{f.Variant, model.Evidence{Level: used, File: name, Where: f.Where, What: f.API, Weak: f.Weak}})
	}
	if pe.Machine == pefile.MachineX64 || pe.Machine == pefile.MachineX86 {
		for _, sec := range pe.Sections {
			if sec.Executable {
				for _, h := range tables.Instructions(pe.Bytes(sec)) {
					h.Offset += int(sec.Off)
					hits = append(hits, h)
				}
			}
		}
	}
	for _, h := range hits {
		what := h.What
		if comp.Inside != "" {
			what += " (inside " + comp.Inside + ")"
		}
		s.add(proof{h.Variant, model.Evidence{Level: built, File: name, Where: fmt.Sprintf("file position 0x%x", h.Offset), What: what}})
	}
	if comp.Role != "program" {
		return
	}
	for _, t := range r.TLS {
		s.mu.Lock()
		s.tls = append(s.tls, tlsProof{e: model.Evidence{Level: model.Used, File: name, What: "TLS from " + t}})
		s.mu.Unlock()
	}
	if len(r.Open) > 0 {
		s.question(name, "It asks "+list(r.Open)+" for cryptography, but the algorithm could not be read. Which algorithms does it use here?")
	}
	if comp.Inside != "" {
		s.question(name, "It has "+comp.Inside+" compiled in. Which of its algorithms and TLS versions are switched on?")
	}
}

func (s *scanner) question(file, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := model.Note{File: file, Text: text}
	if !s.notes[n] {
		s.notes[n] = true
		s.report.Questions = append(s.report.Questions, n)
	}
}

func list(items []string) string {
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// finish turns the collected calls and proofs into the final report.
func (s *scanner) finish() {
	s.resolver = model.NewResolver(s.code)
	for _, c := range s.code.Calls {
		s.settle(c)
	}
	s.ask()
	s.reportUnread()
	for _, k := range s.report.Keys {
		if k.Kind == "private key" {
			s.question(k.File, "It contains a private key that is not protected. Everyone who has this software has the key too. What does it protect?")
		}
	}
	s.mergeAlgorithms()
	s.mergeProtocols()
	r := s.report
	r.Certificates = uniqueCertificates(r.Certificates)
	slices.SortFunc(r.Components, func(a, b model.Component) int { return strings.Compare(a.File, b.File) })
	slices.SortFunc(r.Keys, func(a, b keys.Key) int { return strings.Compare(a.File, b.File) })
	byFile := func(a, b model.Note) int { return strings.Compare(a.File+a.Text, b.File+b.Text) }
	slices.SortFunc(r.Questions, byFile)
	slices.SortFunc(r.Limits, byFile)
}

func uniqueCertificates(in []keys.Certificate) []keys.Certificate {
	slices.SortStableFunc(in, func(a, b keys.Certificate) int { return strings.Compare(a.File, b.File) })
	seen := map[string]bool{}
	var out []keys.Certificate
	for _, c := range in {
		// The same publisher signs every file, so list that certificate once.
		if key := c.Fingerprint + c.Purpose; c.Fingerprint == "" || !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

func compareEvidence(a, b model.Evidence) int {
	if d := a.Level.Rank() - b.Level.Rank(); d != 0 {
		return d
	}
	return strings.Compare(a.File+a.Where+a.What, b.File+b.Where+b.What)
}

func (s *scanner) mergeAlgorithms() {
	byName := map[string]*model.Algorithm{}
	for _, p := range s.proofs {
		n := p.v.Name()
		a := byName[n]
		if a == nil {
			a = &model.Algorithm{Name: n, Variant: p.v, Level: p.e.Level}
			a.Verdict, a.Why, a.MoveTo = p.v.Verdict()
			byName[n] = a
		}
		if p.e.Level.Rank() < a.Level.Rank() {
			a.Level = p.e.Level
		}
		if !slices.Contains(a.Evidence, p.e) {
			a.Evidence = append(a.Evidence, p.e)
		}
	}
	for _, a := range byName {
		slices.SortFunc(a.Evidence, compareEvidence)
		s.report.Algorithms = append(s.report.Algorithms, *a)
	}
	slices.SortFunc(s.report.Algorithms, func(a, b model.Algorithm) int {
		if d := a.Level.Rank() - b.Level.Rank(); d != 0 {
			return d
		}
		if d := a.Verdict.Rank() - b.Verdict.Rank(); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
}

func (s *scanner) mergeProtocols() {
	byName := map[string]*model.Protocol{}
	for _, t := range s.tls {
		p := byName[t.version]
		if p == nil {
			p = &model.Protocol{Name: "TLS", Version: t.version, Level: t.e.Level}
			p.Verdict, p.Why, p.MoveTo = catalog.TLSVerdict(t.version)
			byName[t.version] = p
		}
		if t.e.Level.Rank() < p.Level.Rank() {
			p.Level = t.e.Level
		}
		if t.suite != "" && !slices.Contains(p.Suites, t.suite) {
			p.Suites = append(p.Suites, t.suite)
		}
		if !slices.Contains(p.Evidence, t.e) {
			p.Evidence = append(p.Evidence, t.e)
		}
	}
	for _, p := range byName {
		slices.SortFunc(p.Evidence, compareEvidence)
		slices.Sort(p.Suites)
		if weak, reasons := catalog.WeakSuites(p.Suites); len(weak) > 0 {
			// A suite the program switches on by name says more than the version.
			p.Verdict, p.MoveTo = catalog.Unsafe, "TLS 1.3, or TLS 1.2 suites with ECDHE and AES-GCM"
			names := strings.Join(weak[:min(3, len(weak))], ", ")
			if len(weak) > 3 {
				names += fmt.Sprintf(" and %d more", len(weak)-3)
			}
			p.Why = fmt.Sprintf("It switches on cipher suites that are unsafe today, because of %s: %s.", list(reasons), names)
		}
		s.report.Protocols = append(s.report.Protocols, *p)
	}
	slices.SortFunc(s.report.Protocols, func(a, b model.Protocol) int { return strings.Compare(a.Version, b.Version) })
}
