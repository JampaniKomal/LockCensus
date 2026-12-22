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
	Strs   []string   // possible string contents
	Ints   []int64    // possible numbers
	Params []Param    // parameters it may come from
	Fields []string   // fields it may come from
	Calls  []*Result  // method calls that may have returned it
	Joins  []*[]Value // texts put together from several values
	Sites  []int      // crypto calls in the same method that may have produced it
	Parts  *[]Value   // contents of an array or a string builder under construction
	Wide   bool       // takes two stack slots in Java (long, double)
}

// Result is what one method call handed back. The arguments are kept, so that a
// helper such as checkNotNull(name) does not lose the name it was given.
type Result struct {
	Method string
	Args   []Value
}

// Hole marks the unknown part of a joined text.
const Hole = "?"

// Str returns a value holding one known string.
func Str(s string) Value { return Value{Strs: []string{s}} }

// Int returns a value holding one known number.
func Int(n int64) Value { return Value{Ints: []int64{n}} }

// Known reports whether anything at all is known about v.
func (v Value) Known() bool {
	return len(v.Strs)+len(v.Ints)+len(v.Params)+len(v.Fields)+len(v.Calls)+len(v.Joins)+len(v.Sites) > 0 || v.Parts != nil
}

// Union returns a value that may be a or b.
func Union(a, b Value) Value {
	return Value{
		Strs:   join(a.Strs, b.Strs),
		Ints:   join(a.Ints, b.Ints),
		Params: join(a.Params, b.Params),
		Fields: join(a.Fields, b.Fields),
		Calls:  join(a.Calls, b.Calls),
		Joins:  join(a.Joins, b.Joins),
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

// Text joins the parts of a string. When some are not known yet, the parts are
// kept, because they may be found out later.
func Text(parts []Value) Value {
	s := ""
	for _, p := range parts {
		switch {
		case len(p.Strs) == 1 && len(p.Params)+len(p.Fields)+len(p.Calls)+len(p.Joins) == 0:
			s += p.Strs[0]
		case len(p.Ints) == 1 && p.Ints[0] >= 0 && len(p.Strs) == 0:
			s += itoa(p.Ints[0])
		default:
			kept := slices.Clone(parts)
			return Value{Joins: []*[]Value{&kept}}
		}
	}
	return Str(s)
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
