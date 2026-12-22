// Package dotnet reads .NET assemblies and finds the places where their code
// asks for cryptography. It follows ECMA-335 and never loads the assembly.
package dotnet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strings"
	"unicode/utf16"

	"github.com/JampaniKomal/LockCensus/internal/pefile"
)

// Metadata table numbers, ECMA-335 II.22.
const (
	tModule = iota
	tTypeRef
	tTypeDef
	tFieldPtr
	tField
	tMethodPtr
	tMethod
	tParamPtr
	tParam
	tInterfaceImpl
	tMemberRef
	tConstant
	tCustomAttribute
	tFieldMarshal
	tDeclSecurity
	tClassLayout
	tFieldLayout
	tStandAloneSig
	tEventMap
	tEventPtr
	tEvent
	tPropertyMap
	tPropertyPtr
	tProperty
	tMethodSemantics
	tMethodImpl
	tModuleRef
	tTypeSpec
	tImplMap
	tFieldRVA
	tEncLog
	tEncMap
	tAssembly
	tAssemblyProcessor
	tAssemblyOS
	tAssemblyRef
	tAssemblyRefProcessor
	tAssemblyRefOS
	tFile
	tExportedType
	tManifestResource
	tNestedClass
	tGenericParam
	tMethodSpec
	tGenericParamConstraint
	tableCount
)

// Column kinds. Values below tableCount mean "index into that table".
const (
	cU2 = 100 + iota
	cU4
	cStr
	cGUID
	cBlob
	cTypeDefOrRef
	cHasConstant
	cHasCustomAttribute
	cHasFieldMarshal
	cHasDeclSecurity
	cMemberRefParent
	cHasSemantics
	cMethodDefOrRef
	cMemberForwarded
	cImplementation
	cCustomAttributeType
	cResolutionScope
	cTypeOrMethodDef
)

var schema = [tableCount][]int{
	tModule:                 {cU2, cStr, cGUID, cGUID, cGUID},
	tTypeRef:                {cResolutionScope, cStr, cStr},
	tTypeDef:                {cU4, cStr, cStr, cTypeDefOrRef, tField, tMethod},
	tFieldPtr:               {tField},
	tField:                  {cU2, cStr, cBlob},
	tMethodPtr:              {tMethod},
	tMethod:                 {cU4, cU2, cU2, cStr, cBlob, tParam},
	tParamPtr:               {tParam},
	tParam:                  {cU2, cU2, cStr},
	tInterfaceImpl:          {tTypeDef, cTypeDefOrRef},
	tMemberRef:              {cMemberRefParent, cStr, cBlob},
	tConstant:               {cU2, cHasConstant, cBlob},
	tCustomAttribute:        {cHasCustomAttribute, cCustomAttributeType, cBlob},
	tFieldMarshal:           {cHasFieldMarshal, cBlob},
	tDeclSecurity:           {cU2, cHasDeclSecurity, cBlob},
	tClassLayout:            {cU2, cU4, tTypeDef},
	tFieldLayout:            {cU4, tField},
	tStandAloneSig:          {cBlob},
	tEventMap:               {tTypeDef, tEvent},
	tEventPtr:               {tEvent},
	tEvent:                  {cU2, cStr, cTypeDefOrRef},
	tPropertyMap:            {tTypeDef, tProperty},
	tPropertyPtr:            {tProperty},
	tProperty:               {cU2, cStr, cBlob},
	tMethodSemantics:        {cU2, tMethod, cHasSemantics},
	tMethodImpl:             {tTypeDef, cMethodDefOrRef, cMethodDefOrRef},
	tModuleRef:              {cStr},
	tTypeSpec:               {cBlob},
	tImplMap:                {cU2, cMemberForwarded, cStr, tModuleRef},
	tFieldRVA:               {cU4, tField},
	tEncLog:                 {cU4, cU4},
	tEncMap:                 {cU4},
	tAssembly:               {cU4, cU2, cU2, cU2, cU2, cU4, cBlob, cStr, cStr},
	tAssemblyProcessor:      {cU4},
	tAssemblyOS:             {cU4, cU4, cU4},
	tAssemblyRef:            {cU2, cU2, cU2, cU2, cU4, cBlob, cStr, cStr, cBlob},
	tAssemblyRefProcessor:   {cU4, tAssemblyRef},
	tAssemblyRefOS:          {cU4, cU4, cU4, tAssemblyRef},
	tFile:                   {cU4, cStr, cBlob},
	tExportedType:           {cU4, cU4, cStr, cStr, cImplementation},
	tManifestResource:       {cU4, cU4, cStr, cImplementation},
	tNestedClass:            {tTypeDef, tTypeDef},
	tGenericParam:           {cU2, cU2, cTypeOrMethodDef, cStr},
	tMethodSpec:             {cMethodDefOrRef, cBlob},
	tGenericParamConstraint: {tGenericParam, cTypeDefOrRef},
}

// coded lists the tables a coded index can point to. Its tag is the position.
var coded = map[int][]int{
	cTypeDefOrRef: {tTypeDef, tTypeRef, tTypeSpec},
	cHasConstant:  {tField, tParam, tProperty},
	cHasCustomAttribute: {tMethod, tField, tTypeRef, tTypeDef, tParam, tInterfaceImpl, tMemberRef, tModule, tDeclSecurity, tProperty, tEvent, tStandAloneSig,
		tModuleRef, tTypeSpec, tAssembly, tAssemblyRef, tFile, tExportedType, tManifestResource, tGenericParam, tGenericParamConstraint, tMethodSpec},
	cHasFieldMarshal:     {tField, tParam},
	cHasDeclSecurity:     {tTypeDef, tMethod, tAssembly},
	cMemberRefParent:     {tTypeDef, tTypeRef, tModuleRef, tMethod, tTypeSpec},
	cHasSemantics:        {tEvent, tProperty},
	cMethodDefOrRef:      {tMethod, tMemberRef},
	cMemberForwarded:     {tField, tMethod},
	cImplementation:      {tFile, tAssemblyRef, tExportedType},
	cCustomAttributeType: {-1, -1, tMethod, tMemberRef, -1},
	cResolutionScope:     {tModule, tModuleRef, tAssemblyRef, tTypeRef},
	cTypeOrMethodDef:     {tTypeDef, tMethod},
}

// assembly gives access to the metadata of one file.
type assembly struct {
	pe      *pefile.File
	strings []byte
	us      []byte
	blobs   []byte
	rows    [64]int
	size    [tableCount]int      // bytes per row
	offs    [tableCount][]colPos // where each column sits
	data    [tableCount][]byte

	nested    map[int]int // nested type to the type around it
	fieldType []int       // owner type of each field, by row
	methType  []int       // owner type of each method, by row
}

type colPos struct{ off, width, kind int }

var errMeta = errors.New("damaged .NET metadata")

func open(pe *pefile.File) (a *assembly, err error) {
	defer func() {
		if recover() != nil {
			a, err = nil, errMeta
		}
	}()
	dir, ok := pe.Managed()
	if !ok {
		return nil, errors.New("not a .NET assembly")
	}
	cli := pe.From(dir.RVA)
	if len(cli) < 72 {
		return nil, errMeta
	}
	root := pe.From(binary.LittleEndian.Uint32(cli[8:]))
	if len(root) < 20 || string(root[:4]) != "BSJB" {
		return nil, errMeta
	}
	a = &assembly{pe: pe}
	p := 16 + int(binary.LittleEndian.Uint32(root[12:]))
	n := int(binary.LittleEndian.Uint16(root[p+2:]))
	p += 4
	var tables []byte
	for range n {
		off, size := binary.LittleEndian.Uint32(root[p:]), binary.LittleEndian.Uint32(root[p+4:])
		end := bytes.IndexByte(root[p+8:], 0)
		name := string(root[p+8 : p+8+end])
		p += 8 + (end+4)&^3
		s := root[off : uint64(off)+uint64(size)]
		switch name {
		case "#~", "#-":
			tables = s
		case "#Strings":
			a.strings = s
		case "#US":
			a.us = s
		case "#Blob":
			a.blobs = s
		}
	}
	if tables == nil {
		return nil, errMeta
	}
	return a, a.layout(tables)
}

func (a *assembly) layout(t []byte) error {
	heaps, valid := t[6], binary.LittleEndian.Uint64(t[8:])
	p := 24
	for i := range 64 {
		if valid>>i&1 != 0 {
			a.rows[i] = int(binary.LittleEndian.Uint32(t[p:]))
			p += 4
		}
	}
	if heaps&0x40 != 0 { // extra data after the row counts, seen in edit-and-continue files
		p += 4
	}
	width := func(kind int) int {
		wide := false
		switch {
		case kind < tableCount:
			wide = a.rows[kind] > 0xffff
		case kind == cU2:
			return 2
		case kind == cU4:
			return 4
		case kind == cStr:
			wide = heaps&1 != 0
		case kind == cGUID:
			wide = heaps&2 != 0
		case kind == cBlob:
			wide = heaps&4 != 0
		default:
			targets := coded[kind]
			tag := bits.Len(uint(len(targets) - 1))
			for _, x := range targets {
				if x >= 0 && a.rows[x] >= 1<<(16-tag) {
					wide = true
				}
			}
		}
		if wide {
			return 4
		}
		return 2
	}
	for i := range tableCount {
		off := 0
		for _, kind := range schema[i] {
			w := width(kind)
			a.offs[i] = append(a.offs[i], colPos{off, w, kind})
			off += w
		}
		a.size[i] = off
		if a.rows[i] == 0 {
			continue
		}
		end := p + off*a.rows[i]
		if end > len(t) || end < p {
			return errMeta
		}
		a.data[i] = t[p:end]
		p = end
	}
	a.owners()
	return nil
}

// col reads one cell. Rows count from 1.
func (a *assembly) col(table, row, col int) int {
	if row < 1 || row > a.rows[table] {
		return 0
	}
	c := a.offs[table][col]
	b := a.data[table][(row-1)*a.size[table]+c.off:]
	if c.width == 2 {
		return int(binary.LittleEndian.Uint16(b))
	}
	return int(binary.LittleEndian.Uint32(b))
}

// ref reads a coded index and returns the table and row it points to.
func (a *assembly) ref(table, row, col int) (int, int) {
	v := a.col(table, row, col)
	targets := coded[a.offs[table][col].kind]
	tag := bits.Len(uint(len(targets) - 1))
	i := v & (1<<tag - 1)
	if i >= len(targets) {
		return -1, 0
	}
	return targets[i], v >> tag
}

func (a *assembly) str(i int) string {
	if i <= 0 || i >= len(a.strings) {
		return ""
	}
	end := bytes.IndexByte(a.strings[i:], 0)
	if end < 0 {
		return ""
	}
	return string(a.strings[i : i+end])
}

// compressed reads the variable-length numbers used in blobs.
func compressed(b []byte) (n, size int) {
	switch {
	case len(b) >= 1 && b[0]&0x80 == 0:
		return int(b[0]), 1
	case len(b) >= 2 && b[0]&0xc0 == 0x80:
		return int(b[0]&0x3f)<<8 | int(b[1]), 2
	case len(b) >= 4:
		return int(b[0]&0x1f)<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), 4
	}
	return 0, 0
}

func (a *assembly) blob(i int) []byte {
	if i <= 0 || i >= len(a.blobs) {
		return nil
	}
	n, s := compressed(a.blobs[i:])
	if s == 0 || i+s+n > len(a.blobs) {
		return nil
	}
	return a.blobs[i+s : i+s+n]
}

// userString reads a string literal used in code.
func (a *assembly) userString(i int) (string, bool) {
	if i <= 0 || i >= len(a.us) {
		return "", false
	}
	n, s := compressed(a.us[i:])
	if s == 0 || n < 1 || i+s+n > len(a.us) {
		return "", false
	}
	b := a.us[i+s : i+s+n-1]
	w := make([]uint16, len(b)/2)
	for k := range w {
		w[k] = binary.LittleEndian.Uint16(b[2*k:])
	}
	return string(utf16.Decode(w)), true
}

func (a *assembly) owners() {
	a.nested = map[int]int{}
	for r := 1; r <= a.rows[tNestedClass]; r++ {
		a.nested[a.col(tNestedClass, r, 0)] = a.col(tNestedClass, r, 1)
	}
	a.fieldType = make([]int, a.rows[tField]+1)
	a.methType = make([]int, a.rows[tMethod]+1)
	for r := 1; r <= a.rows[tTypeDef]; r++ {
		f0, f1 := a.col(tTypeDef, r, 4), a.rows[tField]+1
		m0, m1 := a.col(tTypeDef, r, 5), a.rows[tMethod]+1
		if r < a.rows[tTypeDef] {
			f1, m1 = a.col(tTypeDef, r+1, 4), a.col(tTypeDef, r+1, 5)
		}
		for i := max(f0, 1); i < min(f1, len(a.fieldType)); i++ {
			a.fieldType[i] = r
		}
		for i := max(m0, 1); i < min(m1, len(a.methType)); i++ {
			a.methType[i] = r
		}
	}
}

// typeName names a type, with "+" between a nested type and the one around it.
func (a *assembly) typeName(table, row int) string {
	return a.typeNameDepth(table, row, 0)
}

func (a *assembly) typeNameDepth(table, row, depth int) string {
	if depth > 8 {
		return ""
	}
	switch table {
	case tTypeRef:
		name, ns := a.str(a.col(tTypeRef, row, 1)), a.str(a.col(tTypeRef, row, 2))
		if t, r := a.ref(tTypeRef, row, 0); t == tTypeRef && r != 0 {
			return a.typeNameDepth(t, r, depth+1) + "+" + name
		}
		return dotted(ns, name)
	case tTypeDef:
		name, ns := a.str(a.col(tTypeDef, row, 1)), a.str(a.col(tTypeDef, row, 2))
		if outer, ok := a.nested[row]; ok && outer != row {
			return a.typeNameDepth(tTypeDef, outer, depth+1) + "+" + name
		}
		return dotted(ns, name)
	case tTypeSpec: // a generic type: use its open form
		b := a.blob(a.col(tTypeSpec, row, 0))
		if len(b) > 2 && b[0] == 0x15 {
			v, _ := compressed(b[2:])
			t := [...]int{tTypeDef, tTypeRef, tTypeSpec, -1}[v&3]
			return a.typeNameDepth(t, v>>2, depth+1)
		}
	}
	return ""
}

func dotted(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "." + name
}

// signature describes a method: its parameters and whether it returns a value.
type signature struct {
	this    bool
	returns bool
	text    bool   // returns a string or an array
	types   []byte // element type of each parameter
}

// Element types, ECMA-335 II.23.1.16.
const (
	etVoid      = 0x01
	etI4        = 0x08
	etString    = 0x0e
	etPtr       = 0x0f
	etByRef     = 0x10
	etValueType = 0x11
	etClass     = 0x12
	etVar       = 0x13
	etArray     = 0x14
	etGeneric   = 0x15
	etFnPtr     = 0x1b
	etObject    = 0x1c
	etSZArray   = 0x1d
	etMVar      = 0x1e
	etModReq    = 0x1f
	etModOpt    = 0x20
	etPinned    = 0x45
	etSentinel  = 0x41
)

func parseSignature(b []byte) (s signature, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(b) == 0 {
		return s, false
	}
	conv := b[0]
	s.this = conv&0x20 != 0
	p := 1
	if conv&0x10 != 0 {
		_, n := compressed(b[p:])
		p += n
	}
	count, n := compressed(b[p:])
	p += n
	et, p := skipType(b, p)
	s.returns = et != etVoid
	s.text = textType(et)
	for range count {
		if p < len(b) && b[p] == etSentinel {
			p++
		}
		et, p = skipType(b, p)
		s.types = append(s.types, et)
	}
	return s, true
}

// skipType steps over one type and returns its main element type.
func skipType(b []byte, p int) (byte, int) {
	t := b[p]
	p++
	switch t {
	case etModReq, etModOpt:
		_, n := compressed(b[p:])
		return skipType(b, p+n)
	case etPtr, etByRef, etPinned:
		_, p = skipType(b, p)
	case etSZArray:
		_, p = skipType(b, p)
	case etValueType, etClass, etVar, etMVar:
		_, n := compressed(b[p:])
		p += n
	case etArray:
		_, p = skipType(b, p)
		_, n := compressed(b[p:]) // rank
		p += n
		for range 2 { // sizes, then lower bounds
			c, n := compressed(b[p:])
			p += n
			for range c {
				_, n = compressed(b[p:])
				p += n
			}
		}
	case etGeneric:
		_, p = skipType(b, p)
		c, n := compressed(b[p:])
		p += n
		for range c {
			_, p = skipType(b, p)
		}
	case etFnPtr:
		conv := b[p]
		p++
		if conv&0x10 != 0 {
			_, n := compressed(b[p:])
			p += n
		}
		c, n := compressed(b[p:])
		p += n
		for range c + 1 {
			_, p = skipType(b, p)
		}
	}
	return t, p
}

// callee is a method that code calls.
type callee struct {
	owner, name string
	sig         signature
}

func (c callee) key() string { return fmt.Sprintf("%s.%s(%x)", c.owner, c.name, c.sig.types) }

// callee resolves a method token.
func (a *assembly) callee(token int) (callee, bool) {
	table, row := token>>24, token&0xffffff
	if table == tMethodSpec {
		table, row = a.ref(tMethodSpec, row, 0)
	}
	var c callee
	var sig []byte
	switch table {
	case tMethod:
		if row < 1 || row >= len(a.methType) {
			return c, false
		}
		c.owner, c.name = a.typeName(tTypeDef, a.methType[row]), a.str(a.col(tMethod, row, 3))
		sig = a.blob(a.col(tMethod, row, 4))
	case tMemberRef:
		t, r := a.ref(tMemberRef, row, 0)
		c.owner, c.name = a.typeName(t, r), a.str(a.col(tMemberRef, row, 1))
		sig = a.blob(a.col(tMemberRef, row, 2))
	default:
		return c, false
	}
	s, ok := parseSignature(sig)
	c.sig = s
	return c, ok
}

// fieldName resolves a field token to "Type.Field".
func (a *assembly) fieldName(token int) string {
	table, row := token>>24, token&0xffffff
	switch table {
	case tField:
		if row >= 1 && row < len(a.fieldType) {
			return a.typeName(tTypeDef, a.fieldType[row]) + "." + a.str(a.col(tField, row, 1))
		}
	case tMemberRef:
		t, r := a.ref(tMemberRef, row, 0)
		return a.typeName(t, r) + "." + a.str(a.col(tMemberRef, row, 1))
	}
	return ""
}

// body returns the IL code of a method.
func (a *assembly) body(row int) []byte {
	rva := uint32(a.col(tMethod, row, 0))
	impl := a.col(tMethod, row, 1)
	if rva == 0 || impl&3 != 0 { // native code
		return nil
	}
	b := a.pe.From(rva)
	switch {
	case len(b) > 0 && b[0]&3 == 2:
		return b[1:min(1+int(b[0]>>2), len(b))]
	case len(b) >= 12 && b[0]&3 == 3:
		n := uint64(binary.LittleEndian.Uint32(b[4:]))
		return b[12:min(12+n, uint64(len(b)))]
	}
	return nil
}

// Info is what the assembly says about itself.
type Info struct {
	Name, Version string
	Protector     string      // name of the tool that scrambled it, if recognised
	Native        [][2]string // native functions it calls: DLL and function name
}

func (a *assembly) info() Info {
	var in Info
	if a.rows[tAssembly] > 0 {
		in.Name = a.str(a.col(tAssembly, 1, 7))
		in.Version = fmt.Sprintf("%d.%d.%d.%d", a.col(tAssembly, 1, 1), a.col(tAssembly, 1, 2), a.col(tAssembly, 1, 3), a.col(tAssembly, 1, 4))
	}
	for r := 1; r <= a.rows[tImplMap]; r++ {
		dll := strings.ToLower(a.str(a.col(tModuleRef, a.col(tImplMap, r, 3), 0)))
		if !strings.Contains(dll, ".") {
			dll += ".dll"
		}
		in.Native = append(in.Native, [2]string{dll, a.str(a.col(tImplMap, r, 2))})
	}
	for _, table := range []int{tTypeDef, tTypeRef} {
		for r := 1; r <= a.rows[table] && in.Protector == ""; r++ {
			name := a.str(a.col(table, r, 1))
			for _, m := range []string{"ConfusedByAttribute", "DotfuscatorAttribute", "SmartAssembly", "ObfuscatedByGoliath", "BabelObfuscatorAttribute", "CryptoObfuscator", "ObfuscatedByAgileDotNetAttribute", "NETGuard", "YanoAttribute", "PoweredByAttribute"} {
				if strings.Contains(name, m) {
					in.Protector = strings.TrimSuffix(m, "Attribute")
				}
			}
		}
	}
	return in
}

// textType lists the types that can carry a name. Generic parameters and object
// are among them because of helpers such as T NotNull<T>(T value), and value types
// because of HashAlgorithmName.
func textType(et byte) bool {
	return et == etString || et == etSZArray || et == etVar || et == etMVar || et == etObject || et == etValueType
}
