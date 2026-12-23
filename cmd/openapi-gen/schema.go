package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"
)

// schema is the subset of an OpenAPI 3.0 schema object the generator emits. The
// zero value matches any JSON value.
type schema struct {
	Ref      *component
	Type     string
	Format   string
	Desc     string
	Nullable bool
	Enum     []string
	Items    *schema
	Props    []*property
	Extra    *schema // additionalProperties
	OneOf    []*schema
}

type property struct {
	Name     string
	Schema   *schema
	Required bool
}

func (s *schema) any() bool {
	return s == nil || s.Ref == nil && s.Type == "" && len(s.OneOf) == 0
}

func (s *schema) prop(name string) *property {
	for _, p := range s.Props {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// component is a named Go struct published under components/schemas. A struct
// used in both directions gets one component each way: encoding/json always
// writes a field without omitempty but never requires it in input.
type component struct {
	typ    *types.TypeName
	input  bool
	name   string
	schema *schema
}

type componentKey struct {
	typ   *types.TypeName
	input bool
}

type typeSchemas struct {
	src        *source
	components map[componentKey]*component
}

func newTypeSchemas(s *source) *typeSchemas {
	return &typeSchemas{src: s, components: map[componentKey]*component{}}
}

// of returns the JSON schema encoding/json gives a value of type t.
func (ts *typeSchemas) of(t types.Type, input bool) *schema {
	switch t := t.(type) {
	case *types.Alias:
		return ts.of(types.Unalias(t), input)
	case *types.Pointer:
		s := *ts.of(t.Elem(), input)
		s.Nullable = !s.any()
		return &s
	case *types.Named:
		return ts.named(t, input)
	case *types.Basic:
		return basicSchema(t)
	case *types.Slice:
		if b, ok := t.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Uint8 {
			return &schema{Type: "string", Format: "byte", Nullable: true}
		}
		// encoding/json writes a nil slice or map as null.
		return &schema{Type: "array", Items: ts.of(t.Elem(), input), Nullable: true}
	case *types.Array:
		return &schema{Type: "array", Items: ts.of(t.Elem(), input)}
	case *types.Map:
		return &schema{Type: "object", Extra: ts.of(t.Elem(), input), Nullable: true}
	case *types.Struct:
		return ts.structure(t, input)
	}
	return &schema{}
}

func basicSchema(t *types.Basic) *schema {
	switch info := t.Info(); {
	case info&types.IsBoolean != 0:
		return &schema{Type: "boolean"}
	case info&types.IsInteger != 0:
		if t.Kind() == types.Int64 {
			return &schema{Type: "integer", Format: "int64"}
		}
		return &schema{Type: "integer"}
	case info&types.IsFloat != 0:
		return &schema{Type: "number"}
	case info&types.IsString != 0:
		return &schema{Type: "string"}
	}
	return &schema{}
}

func (ts *typeSchemas) named(t *types.Named, input bool) *schema {
	obj := t.Obj()
	path := ""
	if obj.Pkg() != nil {
		path = obj.Pkg().Path()
	}
	switch path + "." + obj.Name() {
	case "time.Time":
		return &schema{Type: "string", Format: "date-time"}
	case "time.Duration":
		return &schema{Type: "integer", Format: "int64", Desc: "Nanoseconds."}
	case "encoding/json.RawMessage", "encoding/json/jsontext.Value", "error":
		// Newer Go versions declare RawMessage as an alias of jsontext.Value.
		return &schema{}
	case "encoding/json.Number":
		return &schema{Type: "number"}
	case modulePath + "/server.companyScopeInputs":
		// Its UnmarshalJSON accepts both forms.
		structured := t.Underlying().(*types.Slice).Elem()
		return &schema{Type: "array", Items: &schema{OneOf: []*schema{{Type: "string"}, ts.of(structured, input)}}}
	}
	if m := lookupMethod(t, "MarshalText"); m {
		return &schema{Type: "string"}
	}
	if _, ok := t.Underlying().(*types.Struct); !ok {
		s := *ts.of(t.Underlying(), input)
		if doc := collapse(ts.src.commentAt(obj)); doc != "" && s.Type == "string" {
			s.Desc = doc
		}
		return &s
	}
	key := componentKey{obj, input}
	c := ts.components[key]
	if c == nil {
		c = &component{typ: obj, input: input}
		ts.components[key] = c
		c.schema = ts.structure(t.Underlying().(*types.Struct), input)
		c.schema.Desc = collapse(ts.src.commentAt(obj))
	}
	return &schema{Ref: c}
}

func lookupMethod(t types.Type, name string) bool {
	obj, _, _ := types.LookupFieldOrMethod(t, true, nil, name)
	_, ok := obj.(*types.Func)
	return ok
}

func (ts *typeSchemas) structure(t *types.Struct, input bool) *schema {
	out := &schema{Type: "object"}
	var promoted []*property
	for i := range t.NumFields() {
		f := t.Field(i)
		tag := reflect.StructTag(t.Tag(i)).Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if tag == "-" {
			continue
		}
		if f.Embedded() && name == "" {
			ft := f.Type()
			if p, ok := ft.(*types.Pointer); ok {
				ft = p.Elem()
			}
			if st, ok := ft.Underlying().(*types.Struct); ok {
				promoted = append(promoted, ts.structure(st, input).Props...)
				continue
			}
		}
		if !f.Exported() {
			continue
		}
		if name == "" {
			name = f.Name()
		}
		s := ts.of(f.Type(), input)
		optional := false
		for o := range strings.SplitSeq(opts, ",") {
			switch o {
			case "omitempty", "omitzero":
				optional = true
			case "string":
				s = &schema{Type: "string"}
			}
		}
		c := *s
		if optional && !input {
			c.Nullable = false // left out instead of null
		}
		if doc := collapse(ts.src.commentAt(f)); doc != "" {
			c.Desc = doc
		}
		required := !optional
		if input {
			var values []string
			values, required = ts.src.fieldUse(f)
			if len(values) > 0 && c.Ref == nil {
				c.Desc = strings.TrimSpace(c.Desc + " " + specialValues(values))
			}
		}
		out.Props = append(out.Props, &property{Name: name, Schema: &c, Required: required})
	}
	for _, p := range promoted { // an outer field hides an embedded one
		if out.prop(p.Name) == nil {
			out.Props = append(out.Props, p)
		}
	}
	return out
}

// dynamic reports whether t says little about the JSON it encodes to, so the
// values stored in it are worth tracing.
func dynamic(t types.Type) bool {
	switch t := types.Unalias(t).(type) {
	case *types.Interface:
		return true
	case *types.Named:
		_, ok := t.Underlying().(*types.Interface)
		return ok
	case *types.Map:
		return dynamic(t.Elem())
	case *types.Slice:
		return dynamic(t.Elem())
	}
	return false
}

// value returns the schema of the JSON written for expression e.
func (w *walker) value(e ast.Expr, sc *scope, depth int) *schema {
	e, sc = w.resolve(e, sc)
	t := w.info.TypeOf(e)
	if t == nil || depth > 12 {
		return &schema{}
	}
	if b, ok := t.(*types.Basic); ok {
		if b.Kind() == types.UntypedNil {
			return &schema{Nullable: true}
		}
		return basicSchema(b)
	}
	lit, isLit := e.(*ast.CompositeLit)
	if m, ok := t.Underlying().(*types.Map); ok && isLit {
		return w.mapLiteral(lit, m, sc, depth)
	}
	if !dynamic(t) {
		s := w.typeSchemas.of(t, false)
		if isLit || isMake(e) {
			c := *s
			c.Nullable = false
			return &c
		}
		return s
	}
	out := &schema{}
	_, isSlice := t.Underlying().(*types.Slice)
	_, isMap := t.Underlying().(*types.Map)
	switch {
	case isSlice:
		out = &schema{Type: "array", Items: nil}
	case isMap:
		out = &schema{Type: "object"}
	}
	switch e := e.(type) {
	case *ast.CompositeLit: // a slice of dynamic values
		for _, el := range e.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			out.Items = merge(out.Items, w.value(el, sc, depth+1))
		}
	case *ast.Ident:
		return w.variable(e, out, sc, depth)
	case *ast.CallExpr:
		return w.callValue(e, 0, out, sc, depth)
	}
	return out
}

func isMake(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "make"
}

func (w *walker) mapLiteral(lit *ast.CompositeLit, m *types.Map, sc *scope, depth int) *schema {
	out := &schema{Type: "object"}
	for _, el := range lit.Elts {
		kv := el.(*ast.KeyValueExpr)
		v := w.value(kv.Value, sc, depth+1)
		keys := w.strings(kv.Key, sc, 0)
		if len(keys) != 1 {
			out.Extra = merge(out.Extra, v)
			continue
		}
		out.Props = append(out.Props, &property{Name: keys[0], Schema: v, Required: true})
	}
	if len(lit.Elts) == 0 && !dynamic(m) {
		out.Extra = w.typeSchemas.of(m.Elem(), false)
	}
	return out
}

// variable merges everything assigned to a dynamically typed variable: whole
// values, m[key] = v, and append.
func (w *walker) variable(id *ast.Ident, base *schema, sc *scope, depth int) *schema {
	obj := w.object(id)
	if w.tracing[obj] {
		return base
	}
	w.tracing[obj] = true
	defer delete(w.tracing, obj)

	var whole *schema
	type entry struct {
		key string
		s   *schema
	}
	var entries []entry
	var extra *schema
	use, home := id.Pos(), w.enclosingFunc(id)
	for _, d := range w.defs[obj] {
		// A key set after this use is not in the value written here.
		if d.key != nil && d.expr.Pos() > use && w.enclosingFunc(d.expr) == home {
			continue
		}
		switch {
		case d.elem:
			// for _, v := range xs
			if x := w.value(d.expr, sc, depth+1); x.Items != nil {
				whole = merge(whole, x.Items)
			} else if x.Extra != nil {
				whole = merge(whole, x.Extra)
			}
		case d.key != nil:
			v := w.value(d.expr, sc, depth+1)
			keys := w.strings(d.key, sc, 0)
			if len(keys) == 0 {
				extra = merge(extra, v)
				if extra.any() {
					extra = &schema{}
				}
			}
			for _, k := range keys {
				entries = append(entries, entry{k, v})
			}
		case d.multi:
			whole = merge(whole, w.callValue(d.expr, d.index, &schema{}, sc, depth))
		default:
			whole = merge(whole, w.value(d.expr, sc, depth+1))
		}
	}
	if whole == nil {
		whole = base
	}
	if w.zero[obj] {
		whole = merge(whole, &schema{Nullable: true}) // null until something is assigned
	}
	if len(entries) == 0 && extra == nil {
		return whole
	}
	if whole.Type == "" && whole.Ref == nil {
		whole = &schema{Type: "object"}
	}
	c := *whole
	c.Props = slices.Clone(whole.Props)
	for _, e := range entries {
		if p := c.prop(e.key); p != nil {
			q := *p
			q.Schema = merge(p.Schema, e.s)
			c.Props[slices.Index(c.Props, p)] = &q
		} else {
			c.Props = append(c.Props, &property{Name: e.key, Schema: e.s, Required: w.unconditional(obj, e.key)})
		}
	}
	if extra != nil {
		c.Extra = merge(c.Extra, extra)
	}
	return &c
}

// unconditional reports whether m[key] = v runs in the block that declares m.
func (w *walker) unconditional(obj types.Object, key string) bool {
	var home ast.Node
	for id, o := range w.info.Defs {
		if o == obj {
			home = w.block(id)
		}
	}
	for _, d := range w.defs[obj] {
		if d.key == nil {
			continue
		}
		if k, ok := w.constString(d.key); ok && k == key && home != nil && w.block(d.key) == home {
			return true
		}
	}
	return false
}

func (w *source) enclosingFunc(n ast.Node) ast.Node {
	for n = w.parents[n]; n != nil; n = w.parents[n] {
		switch n.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return n
		}
	}
	return nil
}

func (w *source) block(n ast.Node) ast.Node {
	for n = w.parents[n]; n != nil; n = w.parents[n] {
		switch n.(type) {
		case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
			return n
		}
	}
	return nil
}

func (w *walker) callValue(e ast.Expr, index int, base *schema, sc *scope, depth int) *schema {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		// v, ok := m[k] or v, ok := x.(T)
		if t := w.info.TypeOf(e); t != nil && index == 0 {
			if tup, ok := t.(*types.Tuple); ok {
				t = tup.At(0).Type()
			}
			if !dynamic(t) {
				return w.typeSchemas.of(t, false)
			}
		}
		return base
	}
	if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "append" && index == 0 {
		out := &schema{Type: "array"}
		if s := w.value(call.Args[0], sc, depth+1); s.Type == "array" {
			out.Items = s.Items
		}
		for _, a := range call.Args[1:] {
			if call.Ellipsis != token.NoPos {
				if s := w.value(a, sc, depth+1); s.Items != nil {
					out.Items = merge(out.Items, s.Items)
				}
				continue
			}
			out.Items = merge(out.Items, w.value(a, sc, depth+1))
		}
		return out
	}
	if fn := w.callee(call); fn != nil {
		if res := fn.Signature().Results(); index < res.Len() && !dynamic(res.At(index).Type()) {
			return w.typeSchemas.of(res.At(index).Type(), false)
		}
	}
	var out *schema
	w.eachReturn(call, index, sc, func(r ast.Expr, in *scope) {
		if id, ok := ast.Unparen(r).(*ast.Ident); ok && id.Name == "nil" {
			return // returned next to an error
		}
		out = merge(out, w.value(r, in, depth+1))
	})
	if out == nil {
		return base
	}
	return out
}

// merge returns a schema that accepts what a or b accept. Objects are merged
// property by property; a property is required only if both sides require it.
func merge(a, b *schema) *schema {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case a.any() && b.any():
		return a
	case a.any() && a.Nullable, b.any() && b.Nullable:
		s := *a
		if a.any() {
			s = *b
		}
		s.Nullable = true
		return &s
	case a.any():
		return b
	case b.any():
		return a
	}
	if a.Ref != nil || b.Ref != nil || a.Type != b.Type || len(a.OneOf)+len(b.OneOf) > 0 {
		return union(a, b)
	}
	out := *a
	out.Nullable = a.Nullable || b.Nullable
	switch a.Type {
	case "array":
		out.Items = merge(a.Items, b.Items)
	case "object":
		out.Props = nil
		for _, p := range a.Props {
			q := *p
			if o := b.prop(p.Name); o != nil {
				q.Schema = merge(p.Schema, o.Schema)
				q.Required = p.Required && o.Required
			} else {
				q.Required = false
			}
			out.Props = append(out.Props, &q)
		}
		for _, p := range b.Props {
			if a.prop(p.Name) == nil {
				q := *p
				q.Required = false
				out.Props = append(out.Props, &q)
			}
		}
		out.Extra = merge(a.Extra, b.Extra)
	}
	return &out
}

func union(a, b *schema) *schema {
	out := &schema{}
	add := func(s *schema) {
		c := *s
		out.Nullable = out.Nullable || c.Nullable
		c.Nullable = false
		for _, have := range out.OneOf {
			if have.Ref != nil && have.Ref == c.Ref || reflect.DeepEqual(have, &c) {
				return
			}
			if have.Type == "array" && c.Type == "array" {
				*have = *merge(have, &c)
				return
			}
		}
		out.OneOf = append(out.OneOf, &c)
	}
	for _, s := range []*schema{a, b} {
		if len(s.OneOf) == 0 {
			add(s)
			continue
		}
		out.Nullable = out.Nullable || s.Nullable
		for _, o := range s.OneOf {
			add(o)
		}
	}
	if len(out.OneOf) == 1 {
		one := *out.OneOf[0]
		one.Nullable = out.Nullable
		return &one
	}
	return out
}

// collapse joins a comment's lines.
func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }
