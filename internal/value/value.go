// Package value holds the small abstract values that the Java and .NET readers
// carry while they step through code. A value is what could be known about a
// variable without running the program: the strings or numbers it may hold, or
// where it came from (a parameter, a field).
package value

import "slices"

// limit keeps merged values small. Real algorithm choices never come near it.
const limit = 12

// Param points at parameter Index of the method called Method.
type Param struct {
	Method string
	Index  int
}

// Value is one abstract value. The zero Value means "nothing is known".
type Value struct {
	Strs   []string // possible string contents
	Hints  []string // partly known strings, with Hole for the missing parts
	Ints   []int64  // possible numbers
	Params []Param  // parameters it may come from
	Fields []string // fields it may come from
	Sites  []int    // crypto calls in the same method that may have produced it
	Parts  *[]Value // contents of an array or a string builder under construction
	Wide   bool     // takes two stack slots in Java (long, double)
}

// Hole marks the unknown part of a hint.
const Hole = "?"

// Str returns a value holding one known string.
func Str(s string) Value { return Value{Strs: []string{s}} }

// Int returns a value holding one known number.
func Int(n int64) Value { return Value{Ints: []int64{n}} }

// Known reports whether anything at all is known about v.
func (v Value) Known() bool {
	return len(v.Strs)+len(v.Hints)+len(v.Ints)+len(v.Params)+len(v.Fields)+len(v.Sites) > 0 || v.Parts != nil
}

// Union returns a value that may be a or b.
func Union(a, b Value) Value {
	return Value{
		Strs:   join(a.Strs, b.Strs),
		Hints:  join(a.Hints, b.Hints),
		Ints:   join(a.Ints, b.Ints),
		Params: join(a.Params, b.Params),
		Fields: join(a.Fields, b.Fields),
		Sites:  join(a.Sites, b.Sites),
		Parts:  either(a.Parts, b.Parts),
		Wide:   a.Wide || b.Wide,
	}
}

func either(a, b *[]Value) *[]Value {
	if a != nil {
		return a
	}
	return b
}

func join[T comparable](a, b []T) []T {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	out := a
	for _, x := range b {
		if !slices.Contains(out, x) {
			if len(out) >= limit {
				break
			}
			// Clip, so that appending never writes into a shared array.
			out = append(slices.Clip(out), x)
		}
	}
	return out
}

// Text joins the parts of a string builder. Unknown parts become Hole.
func Text(parts []Value) Value {
	full, s := true, ""
	for _, p := range parts {
		switch {
		case len(p.Strs) == 1:
			s += p.Strs[0]
		case len(p.Ints) == 1 && p.Ints[0] >= 0:
			s += itoa(p.Ints[0])
		default:
			full = false
			s += Hole
		}
		if len(s) > 200 {
			return Value{}
		}
	}
	if full {
		return Str(s)
	}
	return Value{Hints: []string{s}}
}

func itoa(n int64) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// Frame is the state at one point in a method: its stack and local variables.
type Frame struct {
	Stack  []Value
	Locals map[int]Value
}

// Clone copies a frame so that two branches cannot disturb each other.
func (f Frame) Clone() Frame {
	c := Frame{Stack: slices.Clone(f.Stack), Locals: make(map[int]Value, len(f.Locals))}
	for k, v := range f.Locals {
		c.Locals[k] = v
	}
	return c
}

// Merge combines the frames of two branches that meet.
func Merge(a, b Frame) Frame {
	if len(a.Stack) != len(b.Stack) {
		// Damaged or obfuscated code. Keep the locals, forget the stack.
		a.Stack = nil
	}
	out := a.Clone()
	for i := range out.Stack {
		out.Stack[i] = Union(a.Stack[i], b.Stack[i])
	}
	for k, v := range b.Locals {
		if old, ok := out.Locals[k]; ok {
			out.Locals[k] = Union(old, v)
		} else {
			out.Locals[k] = v
		}
	}
	return out
}

// Push adds v to the stack.
func (f *Frame) Push(v Value) { f.Stack = append(f.Stack, v) }

// Pop removes the top value. An empty stack gives an unknown value.
func (f *Frame) Pop() Value {
	if len(f.Stack) == 0 {
		return Value{}
	}
	v := f.Stack[len(f.Stack)-1]
	f.Stack = f.Stack[:len(f.Stack)-1]
	return v
}

// Top returns the value n places below the top without removing it.
func (f *Frame) Top(n int) Value {
	if i := len(f.Stack) - 1 - n; i >= 0 {
		return f.Stack[i]
	}
	return Value{}
}
