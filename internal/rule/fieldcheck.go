package rule

import (
	"fmt"
	"slices"
	"strings"

	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/builtin"
	"github.com/expr-lang/expr/parser"

	"github.com/ardikabs/anydiff/pkg/model"
)

// FieldIssue is one member access in a rule's `when` that names a field the
// data shape does not have. A rule with such an access evaluates it to nil
// instead of failing, so without this check a typo silently disables the rule.
type FieldIssue struct {
	// Pos is the rune offset in the expression of the offending property (the
	// string literal for a ["key"] access, the identifier for an unknown root).
	Pos int
	// Field is the unknown name.
	Field string
	// Path renders where it was looked up: "env" for a root identifier,
	// otherwise a dotted path with [] for a list element and <key> for the
	// value of a free-form-keyed map, e.g. "data.digest.changes.updates[]".
	Path string
	// Known lists the names that are valid at Path, sorted.
	Known []string
}

// Message renders the issue as one line.
func (i FieldIssue) Message() string {
	return fmt.Sprintf("unknown field %q in %s (known: %s)", i.Field, i.Path, strings.Join(i.Known, ", "))
}

// adaptersHavingPath lists the adapters whose schema does have Field at Path,
// so a rule without adapter: can be told which adapter its fields belong to.
func adaptersHavingPath(issue FieldIssue) []string {
	var out []string
	for _, adapter := range []string{model.AdapterTerraform, model.AdapterKubernetes, model.AdapterRepo} {
		at := schemaForAdapter(adapter).resolve(issue.Path)
		if at != nil && at.kind == kindObject && at.fields[issue.Field] != nil {
			out = append(out, adapter)
		}
	}
	return out
}

// checkWhenFields parses an expr `when` and reports every member access that
// names a field missing from schema, in source order, one issue per distinct
// (Field, Path). Only a parse failure (or an internal panic, which it recovers)
// is an error. Accesses it cannot type, such as results of map(), function
// calls or dynamic keys, are never reported.
func checkWhenFields(when string, schema *fieldSchema) (issues []FieldIssue, err error) {
	defer func() {
		if r := recover(); r != nil {
			issues, err = nil, fmt.Errorf("field check panicked: %v", r)
		}
	}()

	tree, err := parser.Parse(when)
	if err != nil {
		return nil, fmt.Errorf("parse expr: %w", err)
	}
	if schema == nil {
		return nil, nil
	}

	w := &walker{root: schema}
	w.walk(tree.Node, scope{})

	slices.SortStableFunc(w.issues, func(a, b FieldIssue) int { return a.Pos - b.Pos })
	type key struct{ field, path string }
	seen := map[key]bool{}
	for _, issue := range w.issues {
		k := key{issue.Field, issue.Path}
		if seen[k] {
			continue
		}
		seen[k] = true
		issues = append(issues, issue)
	}
	return issues, nil
}

// fieldType is what the walk knows about the value of an expression: its
// schema (nil when unknown) and the path it was reached by, for messages.
type fieldType struct {
	schema *fieldSchema
	path   string
}

// elem is the element type when t is a typed list.
func (t fieldType) elem() fieldType {
	if t.schema != nil && t.schema.kind == kindArray {
		return fieldType{t.schema.elem, t.path + "[]"}
	}
	return fieldType{}
}

// sameList is t when it is a list, for operations that return a list of the same
// elements (filtering, sorting, reversing, taking or slicing). Anything else
// yields an unknown type.
func (t fieldType) sameList() fieldType {
	if t.schema != nil && t.schema.kind == kindArray {
		return t
	}
	return fieldType{}
}

func (t fieldType) typed() bool { return t.schema.structured() }

type scope struct {
	pointer fieldType // what # and .field refer to inside a predicate
	lets    *binding
}

type binding struct {
	name string
	typ  fieldType
	next *binding
}

func (s scope) withPointer(t fieldType) scope {
	s.pointer = t
	return s
}

func (s scope) withLet(name string, t fieldType) scope {
	s.lets = &binding{name, t, s.lets}
	return s
}

func (s scope) lookup(name string) (fieldType, bool) {
	for b := s.lets; b != nil; b = b.next {
		if b.name == name {
			return b.typ, true
		}
	}
	return fieldType{}, false
}

type walker struct {
	root   *fieldSchema
	issues []FieldIssue
}

func (w *walker) report(pos int, field, path string, known []string) {
	w.issues = append(w.issues, FieldIssue{Pos: pos, Field: field, Path: path, Known: slices.Clone(known)})
}

// collectionBuiltins take a list followed by a predicate whose # and .field
// refer to one element of that list.
var collectionBuiltins = map[string]bool{
	"all": true, "none": true, "any": true, "one": true, "filter": true,
	"map": true, "count": true, "sum": true, "find": true, "findIndex": true,
	"findLast": true, "findLastIndex": true, "groupBy": true, "sortBy": true,
	"reduce": true,
}

// walk checks node and returns the type of its value. Anything the walk does
// not model returns the zero fieldType (unknown), which stops checking below it.
func (w *walker) walk(node ast.Node, sc scope) fieldType {
	switch n := node.(type) {
	case nil:
		return fieldType{}

	case *ast.IdentifierNode:
		return w.identifier(n, sc)

	case *ast.PointerNode:
		if n.Name == "" {
			return sc.pointer
		}
		return fieldType{} // #index, #acc

	case *ast.MemberNode:
		return w.member(n, sc)

	case *ast.ChainNode:
		return w.walk(n.Node, sc)

	case *ast.BuiltinNode:
		return w.builtin(n, sc)

	case *ast.CallNode:
		// A bare callee is a function name, not a variable.
		if _, bare := n.Callee.(*ast.IdentifierNode); !bare {
			w.walk(n.Callee, sc)
		}
		for _, arg := range n.Arguments {
			w.walk(arg, sc)
		}
		return fieldType{}

	case *ast.BinaryNode:
		left := w.walk(n.Left, sc)
		right := w.walk(n.Right, sc)
		if n.Operator == "??" {
			if left.typed() || !right.typed() {
				return left
			}
			return right
		}
		return fieldType{}

	case *ast.ConditionalNode:
		w.walk(n.Cond, sc)
		a := w.walk(n.Exp1, sc)
		b := w.walk(n.Exp2, sc)
		if a.typed() && a == b {
			return a
		}
		return fieldType{}

	case *ast.VariableDeclaratorNode:
		value := w.walk(n.Value, sc)
		return w.walk(n.Expr, sc.withLet(n.Name, value))

	case *ast.SequenceNode:
		var last fieldType
		for _, sub := range n.Nodes {
			last = w.walk(sub, sc)
		}
		return last

	case *ast.PredicateNode:
		// Only collection builtins give # a type; see builtin.
		w.walk(n.Node, sc.withPointer(fieldType{}))
		return fieldType{}

	case *ast.UnaryNode:
		w.walk(n.Node, sc)
		return fieldType{}

	case *ast.SliceNode:
		coll := w.walk(n.Node, sc)
		w.walk(n.From, sc)
		w.walk(n.To, sc)
		return coll.sameList()

	case *ast.ArrayNode:
		for _, sub := range n.Nodes {
			w.walk(sub, sc)
		}
		return fieldType{}

	case *ast.MapNode:
		for _, pair := range n.Pairs {
			w.walk(pair, sc)
		}
		return fieldType{}

	case *ast.PairNode:
		w.walk(n.Key, sc)
		w.walk(n.Value, sc)
		return fieldType{}
	}
	return fieldType{}
}

func (w *walker) identifier(n *ast.IdentifierNode, sc scope) fieldType {
	if t, ok := sc.lookup(n.Value); ok {
		return t
	}
	if s, ok := w.root.fields[n.Value]; ok {
		return fieldType{s, n.Value}
	}
	if _, isBuiltin := builtin.Index[n.Value]; isBuiltin || strings.HasPrefix(n.Value, "$") {
		return fieldType{}
	}
	w.report(n.Location().From, n.Value, "env", w.root.names)
	return fieldType{}
}

func (w *walker) member(n *ast.MemberNode, sc scope) fieldType {
	obj := w.walk(n.Node, sc)
	if n.Method {
		return fieldType{} // the property names a method, not a field
	}

	switch p := n.Property.(type) {
	case *ast.StringNode:
		return w.field(obj, p.Value, p.Location().From)
	case *ast.IntegerNode:
		return obj.elem()
	case *ast.UnaryNode:
		if _, isInt := p.Node.(*ast.IntegerNode); isInt && p.Operator == "-" {
			return obj.elem()
		}
	}
	w.walk(n.Property, sc) // dynamic key: check what it reads, but its result is unknown
	return fieldType{}
}

func (w *walker) field(obj fieldType, name string, pos int) fieldType {
	s := obj.schema
	if s == nil {
		return fieldType{}
	}
	switch s.kind {
	case kindObject:
		if f, ok := s.fields[name]; ok {
			return fieldType{f, obj.path + "." + name}
		}
		w.report(pos, name, obj.path, s.names)
	case kindMap:
		return fieldType{s.elem, obj.path + "." + keyPlaceholder}
	}
	return fieldType{}
}

func (w *walker) builtin(n *ast.BuiltinNode, sc scope) fieldType {
	if len(n.Arguments) == 0 {
		return fieldType{}
	}
	coll := w.walk(n.Arguments[0], sc)
	elem := coll.elem()

	for _, arg := range n.Arguments[1:] {
		if p, ok := arg.(*ast.PredicateNode); ok && collectionBuiltins[n.Name] {
			w.walk(p.Node, sc.withPointer(elem))
			continue
		}
		w.walk(arg, sc)
	}

	switch n.Name {
	case "filter", "sort", "sortBy", "reverse", "take":
		return coll.sameList()
	case "first", "last", "find", "findLast":
		return elem
	}
	return fieldType{}
}
