package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/JampaniKomal/LockCensus/internal/catalog"
	"github.com/JampaniKomal/LockCensus/internal/model"
)

// certInColumns are the CBOM fields of table 9 in the CERT-In BOM guidelines,
// version 2.0. The last five are ours.
var certInColumns = []string{
	"Asset Type", "Name", "Primitive", "Mode", "Crypto Functions", "Classical Security Level", "OID", "List",
	"Id", "State", "Size", "Creation Date", "Activation Date",
	"Version", "Cipher Suites",
	"Subject Name", "Issuer Name", "Not Valid Before", "Not Valid After", "Signature Algorithm Reference", "Subject Public Key Reference", "Certificate Format", "Certificate Extension",
	"Proof", "Verdict", "Why", "Replace With", "Found In",
}

// CSV writes the CERT-In table. What a compiled file cannot reveal, such as the
// state of a key, stays empty for the supplier to fill in.
func CSV(w io.Writer, r *model.Report) error {
	out := csv.NewWriter(w)
	write := func(cells map[string]string) error {
		row := make([]string, len(certInColumns))
		for i, c := range certInColumns {
			row[i] = harmless(cells[c])
		}
		return out.Write(row)
	}
	if err := out.Write(certInColumns); err != nil {
		return err
	}
	const day = "2006-01-02"
	var rows []map[string]string
	for _, a := range r.Algorithms {
		v := a.Variant
		row := map[string]string{
			"Asset Type": "algorithm", "Name": a.Name, "Primitive": v.Primitive(), "Mode": strings.ToUpper(v.Mode), "Crypto Functions": strings.Join(v.Functions(), ", "), "OID": v.OID(), "List": strings.Join(v.Families(), ", "),
			"Proof": string(a.Level), "Verdict": verdictWords[a.Verdict], "Why": a.Why, "Replace With": a.MoveTo, "Found In": strings.Join(files(a.Evidence), "; "),
		}
		if n := v.ClassicalBits(); n > 0 {
			row["Classical Security Level"] = fmt.Sprint(n)
		}
		rows = append(rows, row)
	}
	for _, k := range r.Keys {
		row := map[string]string{"Asset Type": "key", "Name": k.Kind, "Why": k.Note, "Found In": k.File}
		if k.Known {
			row["List"] = k.Algorithm.Name()
		}
		if k.Algorithm.Bits > 0 {
			row["Size"] = fmt.Sprint(k.Algorithm.Bits)
		}
		rows = append(rows, row)
	}
	for _, p := range r.Protocols {
		rows = append(rows, map[string]string{
			"Asset Type": "protocol", "Name": "TLS", "Version": p.Version, "Cipher Suites": strings.Join(p.Suites, ", "),
			"Proof": string(p.Level), "Verdict": verdictWords[p.Verdict], "Why": p.Why, "Replace With": p.MoveTo, "Found In": strings.Join(files(p.Evidence), "; "),
		})
	}
	for _, c := range r.Certificates {
		if c.Count > 0 {
			rows = append(rows, map[string]string{"Asset Type": "certificate", "Name": fmt.Sprintf("trust store with %d certificates", c.Count), "Certificate Format": "X.509", "Found In": c.File})
			continue
		}
		rows = append(rows, map[string]string{
			"Asset Type": "certificate", "Name": c.Subject, "Subject Name": c.Subject, "Issuer Name": c.Issuer, "Not Valid Before": c.NotBefore.Format(day), "Not Valid After": c.NotAfter.Format(day),
			"Signature Algorithm Reference": c.Signature.Name(), "Subject Public Key Reference": c.Key.Name(), "Certificate Format": "X.509", "Why": c.Purpose, "Found In": c.File,
		})
	}
	for _, row := range rows {
		if err := write(row); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}

// verdictWords are short enough for a table and clear without a legend.
var verdictWords = map[catalog.Verdict]string{
	catalog.Unsafe: "Unsafe today", catalog.Replace: "Breakable by a quantum computer", catalog.Check: "Depends on its settings", catalog.OK: "OK", catalog.QuantumSafe: "Quantum safe",
}

// harmless stops a spreadsheet from running text out of a scanned file as a formula.
func harmless(s string) string {
	if s != "" && slices.Contains([]byte("=+-@\t\r"), s[0]) {
		return "'" + s
	}
	return s
}
