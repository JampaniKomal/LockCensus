package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// pair makes a throwaway key and a certificate for it.
func pair(t *testing.T) (key, cert []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err = x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Vendor, Inc.", Country: []string{"IN"}}, NotAfter: time.Now().AddDate(1, 0, 0)}
	cert, err = x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// Programs keep a key as a string constant, and not as a tidy text file.
func TestPrivateKeyInsideAProgram(t *testing.T) {
	der, _ := pair(t)
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	bare := strings.TrimSpace(text)
	lines := strings.Split(bare, "\n")
	for name, b := range map[string][]byte{
		"text file":             []byte(text),
		"Windows line breaks":   []byte(strings.ReplaceAll(text, "\n", "\r\n")),
		"C string":              []byte("MZ\x00junk\x00" + bare + "\x00more junk"),
		"C string, twice ended": []byte("x\x00" + text + "\x00y"),
		"two bytes per letter":  append(append([]byte{1, 2, 3}, wide(bare)...), 9, 9, 9),
		"JSON":                  []byte(`{"private_key": "` + strings.ReplaceAll(text, "\n", `\n`) + `"}`),
		"one line":              []byte("key=" + lines[0] + strings.Join(lines[1:len(lines)-1], "") + lines[len(lines)-1] + ";"),
	} {
		_, k := Scan("app.exe", b)
		if len(k) != 1 || k[0].Kind != "private key" || k[0].Algorithm.Name() != "EC-P-256" {
			t.Errorf("%s: got %+v", name, k)
		}
	}
}

// Every TLS library knows these lines. That does not make it hold a key.
func TestMarkersAloneAreNotAKey(t *testing.T) {
	for _, s := range []string{
		"-----BEGIN PRIVATE KEY-----\x00-----END PRIVATE KEY-----\x00",
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN %s-----\n-----END %s-----",
		"-----BEGIN PRIVATE KEY-----\nthis is not a key at all!\n-----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n",
		"-----BEGIN ",
	} {
		if c, k := Scan("ssl.dll", []byte(s)); len(c)+len(k) > 0 {
			t.Errorf("%q gave %+v %+v", s, c, k)
		}
		if c, k := Scan("ssl.dll", wide(s)); len(c)+len(k) > 0 {
			t.Errorf("wide %q gave %+v %+v", s, c, k)
		}
	}
}

func TestEncryptedKeyIsNamedSo(t *testing.T) {
	for _, s := range []string{
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nMIIBAAAA\n-----END RSA PRIVATE KEY-----\n",
	} {
		if _, k := Scan("a.pem", []byte(s)); len(k) != 1 || k[0].Kind != "encrypted private key" {
			t.Errorf("got %+v", k)
		}
	}
}

func TestCertificates(t *testing.T) {
	_, der := pair(t)
	c, _ := Scan("server.crt", der)
	if len(c) != 1 || c[0].Key.Name() != "EC-P-256" || c[0].Signature.Name() != "ECDSA with SHA-256" {
		t.Fatalf("got %+v", c)
	}
	if got := c[0].Owner(); got != "Vendor, Inc." {
		t.Errorf("owner is %q", got)
	}
	one := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if c, _ := Scan("roots.pem", bytes.Repeat(one, 40)); len(c) != 1 || c[0].Count != 40 {
		t.Errorf("a trust store gave %d entries", len(c))
	}
}

// store builds a Java keystore with one private key and its certificate.
func store(cert []byte) []byte {
	var b []byte
	u4 := func(n int) { b = binary.BigEndian.AppendUint32(b, uint32(n)) }
	utf := func(s string) { b = append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...) }
	u4(0xFEEDFEED)
	u4(2)
	u4(1)
	u4(1)
	utf("server")
	b = append(b, make([]byte, 8)...)
	u4(4)
	b = append(b, "lock"...)
	u4(1)
	utf("X.509")
	u4(len(cert))
	return append(b, cert...)
}

func TestJavaKeystore(t *testing.T) {
	_, der := pair(t)
	b := store(der)
	c, k := Scan("server.jks", b)
	if len(c) != 1 || len(k) != 1 || k[0].Kind != "keystore" || k[0].Algorithm.Name() != "EC-P-256" {
		t.Fatalf("got %+v %+v", c, k)
	}
	for n := range b { // a damaged store must never stop the scan
		Scan("server.jks", b[:n])
	}
}

func FuzzScan(f *testing.F) {
	f.Add("a.pem", []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"))
	f.Add("a.jks", store([]byte("0123")))
	f.Add("a.dll", wide("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"))
	f.Fuzz(func(_ *testing.T, name string, b []byte) { Scan(name, b) })
}
