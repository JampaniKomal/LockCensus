// Package java reads compiled Java classes and finds the places where they ask
// for cryptography. It never runs the code.
package java

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// class is the part of a .class file that the scanner needs.
type class struct {
	name, super string
	interfaces  []string
	pool        []constant
	methods     []method
	bootstraps  [][]int // constant pool indexes of bootstrap arguments
}

type constant struct {
	tag  byte
	a, b int    // indexes or raw value halves
	s    string // text of a Utf8 entry
	n    int64  // value of a number
}

type method struct {
	name, desc string
	static     bool
	code       []byte
	handlers   []int
}

const (
	tagUtf8      = 1
	tagInt       = 3
	tagFloat     = 4
	tagLong      = 5
	tagDouble    = 6
	tagClass     = 7
	tagString    = 8
	tagField     = 9
	tagMethod    = 10
	tagInterface = 11
	tagNameType  = 12
	tagHandle    = 15
	tagMType     = 16
	tagDynamic   = 17
	tagIndy      = 18
	tagModule    = 19
	tagPackage   = 20
)

var errShort = errors.New("class file ends too early")

// reader walks a byte slice and panics with errShort at the end. Parse turns
// that panic back into an error, which keeps the parsing code readable.
type reader struct {
	b   []byte
	pos int
}

func (r *reader) need(n int) []byte {
	if n < 0 || r.pos+n > len(r.b) {
		panic(errShort)
	}
	p := r.b[r.pos : r.pos+n]
	r.pos += n
	return p
}
func (r *reader) u1() int { return int(r.need(1)[0]) }
func (r *reader) u2() int { return int(binary.BigEndian.Uint16(r.need(2))) }
func (r *reader) u4() int { return int(binary.BigEndian.Uint32(r.need(4))) }

func parse(b []byte) (c *class, err error) {
	defer func() {
		if p := recover(); p != nil {
			c, err = nil, fmt.Errorf("damaged class file: %v", p)
		}
	}()
	r := &reader{b: b}
	if r.u4() != 0xCAFEBABE {
		return nil, errors.New("not a class file")
	}
	r.need(4) // version
	c = &class{pool: make([]constant, r.u2())}
	for i := 1; i < len(c.pool); i++ {
		k := constant{tag: byte(r.u1())}
		wide := false
		switch k.tag {
		case tagUtf8:
			k.s = string(r.need(r.u2()))
		case tagInt:
			k.n = int64(int32(r.u4()))
		case tagFloat:
			k.n = int64(math.Float32frombits(uint32(r.u4())))
		case tagLong:
			k.n = int64(binary.BigEndian.Uint64(r.need(8)))
			wide = true
		case tagDouble:
			r.need(8)
			wide = true
		case tagClass, tagString, tagMType, tagModule, tagPackage:
			k.a = r.u2()
		case tagField, tagMethod, tagInterface, tagNameType, tagDynamic, tagIndy:
			k.a, k.b = r.u2(), r.u2()
		case tagHandle:
			k.a, k.b = r.u1(), r.u2()
		default:
			return nil, fmt.Errorf("unknown constant tag %d", k.tag)
		}
		c.pool[i] = k
		if wide {
			i++ // long and double take two pool places
		}
	}
	r.need(2) // access flags
	c.name = c.className(r.u2())
	c.super = c.className(r.u2())
	for range r.u2() {
		c.interfaces = append(c.interfaces, c.className(r.u2()))
	}
	for range r.u2() { // fields
		r.need(6)
		skipAttributes(r)
	}
	for range r.u2() { // methods
		flags := r.u2()
		m := method{static: flags&0x0008 != 0, name: c.text(r.u2()), desc: c.text(r.u2())}
		for range r.u2() {
			name := c.text(r.u2())
			body := &reader{b: r.need(r.u4())}
			if name != "Code" {
				continue
			}
			body.need(4) // max stack, max locals
			m.code = body.need(body.u4())
			for range body.u2() {
				body.need(4)
				m.handlers = append(m.handlers, body.u2())
				body.need(2)
			}
		}
		c.methods = append(c.methods, m)
	}
	for range r.u2() { // class attributes
		name := c.text(r.u2())
		body := &reader{b: r.need(r.u4())}
		if name != "BootstrapMethods" {
			continue
		}
		for range body.u2() {
			body.need(2)
			args := make([]int, body.u2())
			for i := range args {
				args[i] = body.u2()
			}
			c.bootstraps = append(c.bootstraps, args)
		}
	}
	return c, nil
}

func skipAttributes(r *reader) {
	for range r.u2() {
		r.need(2)
		r.need(r.u4())
	}
}

func (c *class) at(i int) constant {
	if i <= 0 || i >= len(c.pool) {
		return constant{}
	}
	return c.pool[i]
}

func (c *class) text(i int) string      { return c.at(i).s }
func (c *class) className(i int) string { return c.text(c.at(i).a) }

// member resolves a field or method reference to owner, name and descriptor.
func (c *class) member(i int) (owner, name, desc string) {
	k := c.at(i)
	nt := c.at(k.b)
	return c.className(k.a), c.text(nt.a), c.text(nt.b)
}

// params splits a method descriptor into its parameter types and return type.
func params(desc string) (in []string, out string) {
	if len(desc) == 0 || desc[0] != '(' {
		return nil, "V"
	}
	i := 1
	for i < len(desc) && desc[i] != ')' {
		start := i
		for i < len(desc) && desc[i] == '[' {
			i++
		}
		if i < len(desc) && desc[i] == 'L' {
			for i < len(desc) && desc[i] != ';' {
				i++
			}
		}
		i++
		if i > len(desc) {
			return in, "V"
		}
		in = append(in, desc[start:i])
	}
	if i+1 > len(desc) {
		return in, "V"
	}
	return in, desc[i+1:]
}

func wideType(t string) bool { return t == "J" || t == "D" }
