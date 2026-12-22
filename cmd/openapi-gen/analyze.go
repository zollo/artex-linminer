package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"net/http"
	"slices"
	"strings"
)

// route is one registered API route and what its handler does.
type route struct {
	Method, Path string
	Perm         string // Public, Authenticated or Manager
	Handler      string // "" for a closure
	Doc          string

	params    []*param
	body      []*bodyUse
	form      []*formField
	responses map[int]*response // 0 = status not known statically
	header    string            // last Content-Type set on the writer
}

type param struct {
	In, Name string
	Type     string // integer, number, boolean or string
	Values   []string
	List     bool // comma-separated
}

type bodyUse struct {
	typ      types.Type
	optional bool
	raw      bool // read as bytes, not decoded into a Go type
}

type formField struct {
	Name   string
	File   bool
	Single bool // the handler reads one file
}

type response struct {
	content  map[string]*schema
	messages []string
	schemas  []*schema
}

// scope binds the parameters of the function being walked to the caller's
// expressions, so a value can be traced from a helper back to the handler.
type scope struct {
	parent *scope
	bind   map[types.Object]bound
	root   *walker
	depth  int
}

type bound struct {
	expr ast.Expr
	in   *scope
}

const maxDepth = 12

type walker struct {
	*source
	types    *typeSchemas
	route    *route
	req, wri types.Object
	active   map[ast.Node]bool
	tracing  map[types.Object]bool
}

// routes returns every s.handle registration in source order.
func (s *source) routes() ([]*route, error) {
	ts := newTypeSchemas(s)
	s.typeSchemas = ts
	var out []*route
	var firstErr error
	for _, f := range s.files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 4 {
				return true
			}
			if fn := s.callee(call); fn == nil || fn.Name() != "handle" || fn.Pkg() != s.pkg {
				return true
			}
			permSel, _ := call.Args[2].(*ast.SelectorExpr)
			w := &walker{source: s, types: ts}
			patterns := w.strings(call.Args[1], &scope{root: w}, 0)
			if len(patterns) == 0 || permSel == nil {
				firstErr = fmt.Errorf("%s: cannot evaluate this route registration", s.fset.Position(call.Pos()))
				return false
			}
			for _, p := range patterns {
				method, path, _ := strings.Cut(p, " ")
				r := &route{Method: method, Path: path, Perm: permSel.Sel.Name, responses: map[int]*response{}}
				s.analyze(r, call.Args[3])
				out = append(out, r)
			}
			return true
		})
	}
	return out, firstErr
}

func (s *source) analyze(r *route, handler ast.Expr) {
	var ftype *ast.FuncType
	var body *ast.BlockStmt
	switch h := ast.Unparen(handler).(type) {
	case *ast.FuncLit:
		ftype, body = h.Type, h.Body
	case *ast.SelectorExpr:
		if decl := s.funcs[s.info.Uses[h.Sel]]; decl != nil {
			ftype, body = decl.Type, decl.Body
			r.Handler, r.Doc = decl.Name.Name, strings.TrimSpace(decl.Doc.Text())
		}
	}
	if body == nil {
		return
	}
	w := &walker{source: s, types: s.typeSchemas, route: r, active: map[ast.Node]bool{}, tracing: map[types.Object]bool{}}
	var params []types.Object
	for _, f := range ftype.Params.List {
		for _, name := range f.Names {
			params = append(params, s.info.Defs[name])
		}
		if len(f.Names) == 0 {
			params = append(params, nil)
		}
	}
	w.wri, w.req = params[0], params[1]
	w.walk(body, &scope{root: w})
}

// --- value tracing ---------------------------------------------------------

func (sc *scope) lookup(obj types.Object) (bound, bool) {
	for ; sc != nil; sc = sc.parent {
		if b, ok := sc.bind[obj]; ok {
			return b, true
		}
	}
	return bound{}, false
}

// resolve follows parameter bindings to the expression the caller passed.
func (w *walker) resolve(e ast.Expr, sc *scope) (ast.Expr, *scope) {
	for range 50 {
		e = ast.Unparen(e)
		id, ok := e.(*ast.Ident)
		if !ok {
			return e, sc
		}
		b, ok := sc.lookup(w.object(id))
		if !ok {
			return e, sc
		}
		e, sc = b.expr, b.in
	}
	return e, sc
}

func (w *walker) isObject(e ast.Expr, sc *scope, want types.Object) bool {
	e, _ = w.resolve(e, sc)
	id, ok := e.(*ast.Ident)
	return ok && want != nil && w.object(id) == want
}

func (w *walker) isRequest(e ast.Expr, sc *scope) bool { return w.isObject(e, sc, w.req) }
func (w *walker) isWriter(e ast.Expr, sc *scope) bool  { return w.isObject(e, sc, w.wri) }

// isQuery reports whether e is the request's parsed query string.
func (w *walker) isQuery(e ast.Expr, sc *scope) bool {
	e, sc = w.resolve(e, sc)
	switch e := e.(type) {
	case *ast.Ident:
		for _, d := range w.defs[w.object(e)] {
			if d.key == nil && !d.elem && w.isQuery(d.expr, sc) {
				return true
			}
		}
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Query" {
			return false
		}
		u, ok := sel.X.(*ast.SelectorExpr)
		return ok && u.Sel.Name == "URL" && w.isRequest(u.X, sc)
	}
	return false
}

// isBody reports whether e is, wraps or was read from the request body.
func (w *walker) isBody(e ast.Expr, sc *scope, depth int) bool {
	if depth > 6 {
		return false
	}
	e, sc = w.resolve(e, sc)
	switch e := e.(type) {
	case *ast.Ident:
		for _, d := range w.defs[w.object(e)] {
			if d.key == nil && !d.elem && d.index == 0 && w.isBody(d.expr, sc, depth+1) {
				return true
			}
		}
	case *ast.SelectorExpr:
		return e.Sel.Name == "Body" && w.isRequest(e.X, sc)
	case *ast.CallExpr:
		if fn := w.callee(e); fn == nil || fn.Pkg() == nil || !slices.Contains([]string{"io", "bytes", "net/http", "encoding/json", "bufio"}, fn.Pkg().Path()) {
			return false
		}
		for _, a := range e.Args {
			if w.isBody(a, sc, depth+1) {
				return true
			}
		}
	}
	return false
}

// strings returns the constant strings e can evaluate to.
func (w *walker) strings(e ast.Expr, sc *scope, depth int) []string {
	if depth > 6 {
		return nil
	}
	if v, ok := w.constString(e); ok {
		return []string{v}
	}
	e, sc = w.resolve(e, sc)
	if v, ok := w.constString(e); ok {
		return []string{v}
	}
	var out []string
	switch e := e.(type) {
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return nil
		}
		for _, a := range w.strings(e.X, sc, depth+1) {
			for _, b := range w.strings(e.Y, sc, depth+1) {
				out = append(out, a+b)
			}
		}
	case *ast.Ident:
		for _, d := range w.defs[w.object(e)] {
			if !d.elem {
				if !d.multi && d.key == nil {
					out = append(out, w.strings(d.expr, sc, depth+1)...)
				}
				continue
			}
			for _, el := range w.elements(d.expr, sc) {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if el = kv.Value; d.key != nil {
						el = kv.Key
					}
				}
				out = append(out, w.strings(el, sc, depth+1)...)
			}
		}
	case *ast.SelectorExpr:
		// A field of a range variable over a literal slice of structs.
		id, ok := e.X.(*ast.Ident)
		if !ok {
			return nil
		}
		for _, d := range w.defs[w.object(id)] {
			if !d.elem {
				continue
			}
			for _, el := range w.elements(d.expr, sc) {
				lit, ok := el.(*ast.CompositeLit)
				if !ok {
					continue
				}
				if v := w.fieldOf(lit, e.Sel.Name); v != nil {
					out = append(out, w.strings(v, sc, depth+1)...)
				}
			}
		}
	}
	return out
}

// elements returns the elements of a composite literal, or of the literal a
// variable is defined as.
func (w *walker) elements(e ast.Expr, sc *scope) []ast.Expr {
	e, _ = w.resolve(e, sc)
	switch e := e.(type) {
	case *ast.CompositeLit:
		return e.Elts
	case *ast.Ident:
		for _, d := range w.defs[w.object(e)] {
			if lit, ok := ast.Unparen(d.expr).(*ast.CompositeLit); ok && d.key == nil && !d.elem {
				return lit.Elts
			}
		}
	}
	return nil
}

func (w *walker) fieldOf(lit *ast.CompositeLit, name string) ast.Expr {
	st, ok := w.info.TypeOf(lit).Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for i, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == name {
				return kv.Value
			}
		} else if i < st.NumFields() && st.Field(i).Name() == name {
			return el
		}
	}
	return nil
}

// ints returns the constant integers e can evaluate to.
func (w *walker) ints(e ast.Expr, sc *scope, depth int) []int {
	if depth > 6 {
		return nil
	}
	if v, ok := w.constInt(e); ok {
		return []int{v}
	}
	e, sc = w.resolve(e, sc)
	if v, ok := w.constInt(e); ok {
		return []int{v}
	}
	var out []int
	switch e := e.(type) {
	case *ast.Ident:
		for _, d := range w.defs[w.object(e)] {
			if d.elem || d.key != nil {
				continue
			}
			if d.multi {
				out = append(out, w.returnedInts(d.expr, d.index, sc, depth)...)
			} else {
				out = append(out, w.ints(d.expr, sc, depth+1)...)
			}
		}
	case *ast.CallExpr:
		out = w.returnedInts(e, 0, sc, depth)
	}
	// 0 is the zero value of a status variable that is set before use.
	out = slices.DeleteFunc(out, func(v int) bool { return v < 100 || v > 599 })
	slices.Sort(out)
	return slices.Compact(out)
}

func (w *walker) returnedInts(e ast.Expr, index int, sc *scope, depth int) []int {
	var out []int
	w.eachReturn(e, index, sc, func(r ast.Expr, in *scope) { out = append(out, w.ints(r, in, depth+1)...) })
	return out
}

// eachReturn calls f with result number index of every return statement of the
// server function that call invokes.
func (w *walker) eachReturn(e ast.Expr, index int, sc *scope, f func(ast.Expr, *scope)) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	var ftype *ast.FuncType
	var body *ast.BlockStmt
	if fn := w.callee(call); fn != nil && w.funcs[fn] != nil {
		ftype, body = w.funcs[fn].Type, w.funcs[fn].Body
	} else if lit := w.closure(call.Fun, sc); lit != nil {
		ftype, body = lit.Type, lit.Body
	}
	if body == nil || ftype.Results == nil || sc.depth >= maxDepth {
		return false
	}
	in := w.enter(call, ftype, sc)
	var named []*ast.Ident
	for _, r := range ftype.Results.List {
		named = append(named, r.Names...)
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		switch {
		case index < len(ret.Results) && len(ret.Results) > 1, len(ret.Results) == 1 && index == 0 && ftype.Results.NumFields() == 1:
			found = true
			f(ret.Results[index], in)
		case len(ret.Results) == 1:
			found = w.eachReturn(ret.Results[0], index, in, f) || found
		case len(ret.Results) == 0 && index < len(named):
			found = true
			f(named[index], in)
		}
		return true
	})
	return found
}

// closure returns the function literal a local variable holds.
func (w *walker) closure(fun ast.Expr, sc *scope) *ast.FuncLit {
	fun, _ = w.resolve(fun, sc)
	id, ok := fun.(*ast.Ident)
	if !ok {
		return nil
	}
	for _, d := range w.defs[w.object(id)] {
		if lit, ok := ast.Unparen(d.expr).(*ast.FuncLit); ok {
			return lit
		}
	}
	return nil
}

func (w *walker) enter(call *ast.CallExpr, ftype *ast.FuncType, sc *scope) *scope {
	in := &scope{root: sc.root, depth: sc.depth + 1, bind: map[types.Object]bound{}}
	if w.callee(call) == nil {
		in.parent = sc // a closure sees its enclosing function's bindings
	}
	i := 0
	for _, f := range ftype.Params.List {
		if _, variadic := f.Type.(*ast.Ellipsis); variadic {
			break
		}
		for _, name := range f.Names {
			if i < len(call.Args) {
				if obj := w.info.Defs[name]; obj != nil {
					in.bind[obj] = bound{call.Args[i], sc}
				}
			}
			i++
		}
		if len(f.Names) == 0 {
			i++
		}
	}
	return in
}

// --- handler walk ----------------------------------------------------------

func (w *walker) walk(body *ast.BlockStmt, sc *scope) {
	if body == nil || w.active[body] || sc.depth > maxDepth {
		return
	}
	w.active[body] = true
	defer delete(w.active, body)
	skip := map[ast.Node]bool{}
	w.prune(body.List, sc, skip)
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil || skip[n] {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncLit:
			// A closure held in a variable is walked where it is called.
			if as, ok := w.parents[n].(*ast.AssignStmt); ok && len(as.Lhs) == 1 {
				return false
			}
		case *ast.CallExpr:
			w.call(n, sc)
		case *ast.IndexExpr:
			w.index(n, sc)
		}
		return true
	})
}

// prune marks the statements that cannot run for the route's method, for
// handlers that serve several methods.
func (w *walker) prune(list []ast.Stmt, sc *scope, skip map[ast.Node]bool) {
	for i, st := range list {
		ifs, ok := st.(*ast.IfStmt)
		if !ok {
			continue
		}
		taken, known := w.methodCond(ifs.Cond, sc)
		if !known {
			continue
		}
		var run []ast.Stmt
		if taken {
			run = ifs.Body.List
			if ifs.Else != nil {
				skip[ifs.Else] = true
			}
		} else {
			skip[ifs.Body] = true
			if b, ok := ifs.Else.(*ast.BlockStmt); ok {
				run = b.List
			}
		}
		if len(run) == 0 {
			continue
		}
		if _, ends := run[len(run)-1].(*ast.ReturnStmt); ends {
			for _, rest := range list[i+1:] {
				skip[rest] = true
			}
			return
		}
	}
}

func (w *walker) methodCond(e ast.Expr, sc *scope) (value, known bool) {
	b, ok := ast.Unparen(e).(*ast.BinaryExpr)
	if !ok || b.Op != token.EQL && b.Op != token.NEQ {
		return false, false
	}
	sel, ok := b.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Method" || !w.isRequest(sel.X, sc) {
		return false, false
	}
	m, ok := w.constString(b.Y)
	return (m == w.route.Method) == (b.Op == token.EQL), ok
}

func (w *walker) call(call *ast.CallExpr, sc *scope) {
	fn := w.callee(call)
	sel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)

	if fn != nil && fn.Pkg() == w.pkg {
		switch fn.Name() {
		case "writeJSON":
			w.respond(call.Args[1], w.value(call.Args[2], sc, 0), "", sc)
			return
		case "writeErr":
			w.respond(call.Args[1], nil, w.message(call.Args[2], sc), sc)
			return
		case "decode":
			w.decoded(call, call.Args[2], sc)
			return
		}
	}
	if sel != nil && fn != nil {
		w.method(call, sel, fn, sc)
	}

	// Follow helpers that receive the request, the writer or the query.
	relevant := false
	for _, a := range call.Args {
		if w.isRequest(a, sc) || w.isWriter(a, sc) || w.isQuery(a, sc) || w.isBody(a, sc, 0) {
			relevant = true
		}
	}
	if lit := w.closure(call.Fun, sc); fn == nil && lit != nil {
		w.walk(lit.Body, w.enter(call, lit.Type, sc))
	} else if fn != nil && relevant && w.funcs[fn] != nil {
		decl := w.funcs[fn]
		w.walk(decl.Body, w.enter(call, decl.Type, sc))
	}
}

func (w *walker) method(call *ast.CallExpr, sel *ast.SelectorExpr, fn *types.Func, sc *scope) {
	pkg := ""
	if fn.Pkg() != nil {
		pkg = fn.Pkg().Path()
	}
	name := pkg + "." + fn.Name()
	arg := func(i int) []string {
		if i >= len(call.Args) {
			return nil
		}
		return w.strings(call.Args[i], sc, 0)
	}
	switch name {
	case "net/url.Get", "net/url.Has":
		if w.isQuery(sel.X, sc) {
			for _, n := range arg(0) {
				w.param("query", n, call)
			}
		}
	case "net/http.PathValue":
		if w.isRequest(sel.X, sc) {
			for _, n := range arg(0) {
				w.param("path", n, call)
			}
		}
	case "net/http.Get": // Header.Get
		if h, ok := sel.X.(*ast.SelectorExpr); ok && h.Sel.Name == "Header" && w.isRequest(h.X, sc) {
			for _, n := range arg(0) {
				if n == "Last-Event-ID" { // the rest are transport headers
					w.param("header", n, call)
				}
			}
		}
	case "net/http.FormFile":
		for _, n := range arg(0) {
			w.formField(n, true, true)
		}
	case "net/http.FormValue", "net/http.PostFormValue":
		for _, n := range arg(0) {
			w.formField(n, false, true)
		}
	case "net/http.Set":
		h, ok := sel.X.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return
		}
		if hs, ok := h.Fun.(*ast.SelectorExpr); !ok || hs.Sel.Name != "Header" || !w.isWriter(hs.X, sc) {
			return
		}
		if n := arg(0); len(n) == 1 && n[0] == "Content-Type" {
			for _, ct := range arg(1) {
				ct, _, _ = strings.Cut(ct, ";")
				w.header(ct)
			}
		}
	case "net/http.WriteHeader":
		if w.isWriter(sel.X, sc) {
			w.respondRaw(w.ints(call.Args[0], sc, 0))
		}
	case "net/http.ServeContent", "net/http.ServeFile":
		if len(call.Args) > 0 && w.isWriter(call.Args[0], sc) && w.route.header == "" {
			w.header("application/octet-stream")
		}
	case "net/http.Redirect":
		w.respondRaw(w.ints(call.Args[3], sc, 0))
	case "encoding/json.Decode":
		if w.isBody(sel.X, sc, 0) {
			w.decoded(call, call.Args[0], sc)
		}
	case "encoding/json.Unmarshal":
		if w.isBody(call.Args[0], sc, 0) {
			w.decoded(call, call.Args[1], sc)
		}
	case "io.ReadAll":
		if w.isBody(call.Args[0], sc, 0) {
			w.route.body = append(w.route.body, &bodyUse{raw: true})
		}
	case "encoding/json.Encode":
		// json.NewEncoder(w).Encode(v) after setting the headers by hand.
		e, _ := w.resolve(sel.X, sc)
		if id, ok := e.(*ast.Ident); ok && len(w.defs[w.object(id)]) > 0 {
			e = w.defs[w.object(id)][0].expr
		}
		if enc, ok := e.(*ast.CallExpr); ok && len(enc.Args) == 1 && w.isWriter(enc.Args[0], sc) {
			w.response(200).content["application/json"] = w.value(call.Args[0], sc, 0)
		}
	}
}

func (w *walker) index(e *ast.IndexExpr, sc *scope) {
	if w.isQuery(e.X, sc) {
		for _, n := range w.strings(e.Index, sc, 0) {
			w.param("query", n, nil)
		}
		return
	}
	// r.MultipartForm.File["x"] and r.MultipartForm.Value["x"]
	sel, ok := e.X.(*ast.SelectorExpr)
	if !ok {
		return
	}
	form, ok := sel.X.(*ast.SelectorExpr)
	if !ok || form.Sel.Name != "MultipartForm" || !w.isRequest(form.X, sc) {
		return
	}
	for _, n := range w.strings(e.Index, sc, 0) {
		w.formField(n, sel.Sel.Name == "File", false)
	}
}

func (w *walker) formField(name string, file, single bool) {
	for _, f := range w.route.form {
		if f.Name == name {
			return
		}
	}
	w.route.form = append(w.route.form, &formField{name, file, single})
}

func (w *walker) header(contentType string) {
	w.route.header = contentType
	w.response(200).content[contentType] = nil
}

func (w *walker) response(code int) *response {
	r := w.route.responses[code]
	if r == nil {
		r = &response{content: map[string]*schema{}}
		w.route.responses[code] = r
	}
	return r
}

func (w *walker) respondRaw(codes []int) {
	for _, c := range codes {
		w.response(c)
	}
}

func (w *walker) respond(code ast.Expr, v *schema, message string, sc *scope) {
	codes := w.ints(code, sc, 0)
	if len(codes) == 0 {
		codes = []int{0}
	}
	for _, c := range codes {
		r := w.response(c)
		if v != nil {
			if v.Ref != nil && v.Nullable {
				// Handlers answer 404 or 500 before writing a nil pointer.
				v = &schema{Ref: v.Ref}
			}
			r.schemas = append(r.schemas, v)
		} else if message != "" && !slices.Contains(r.messages, message) {
			r.messages = append(r.messages, message)
		}
	}
}

// message returns the constant part of an error message, or "".
func (w *walker) message(e ast.Expr, sc *scope) string {
	if v := w.strings(e, sc, 0); len(v) == 1 {
		return strings.TrimSpace(v[0])
	}
	return ""
}

func (w *walker) decoded(call *ast.CallExpr, target ast.Expr, sc *scope) {
	target, _ = w.resolve(target, sc)
	t := w.info.TypeOf(target)
	if u, ok := target.(*ast.UnaryExpr); ok && u.Op == token.AND {
		t = w.info.TypeOf(u.X)
	} else if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	if t == nil || types.Identical(t.Underlying(), types.NewStruct(nil, nil)) {
		return // decoding into struct{} only checks for trailing data
	}
	optional := false
	switch p := w.parents[call].(type) {
	case *ast.ExprStmt:
		optional = true
	case *ast.AssignStmt:
		if id, ok := p.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
			optional = true
		}
		// if err := decode(...); err != nil && !errors.Is(err, io.EOF)
		if ifs, ok := w.parents[p].(*ast.IfStmt); ok {
			ast.Inspect(ifs.Cond, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "EOF" {
					optional = true
				}
				return true
			})
		}
	}
	for _, b := range w.route.body {
		if b.typ != nil && types.Identical(b.typ, t) {
			return
		}
	}
	w.route.body = append(w.route.body, &bodyUse{typ: t, optional: optional})
}

// --- parameters ------------------------------------------------------------

func (w *walker) param(in, name string, read ast.Expr) {
	var p *param
	for _, q := range w.route.params {
		if q.In == in && q.Name == name {
			p = q
		}
	}
	if p == nil {
		p = &param{In: in, Name: name, Type: "string"}
		w.route.params = append(w.route.params, p)
	}
	if read != nil {
		w.usage(read, p, map[types.Object]bool{}, 0)
	}
}

// usage infers a parameter's type and recognised values from what the server
// does with the string it reads.
func (w *source) usage(n ast.Node, p *param, seen map[types.Object]bool, depth int) {
	if depth > 5 {
		return
	}
	follow := func(obj types.Object) {
		if obj == nil || seen[obj] {
			return
		}
		seen[obj] = true
		for _, id := range w.usesOf(obj) {
			w.usage(id, p, seen, depth+1)
		}
	}
	value := func(e ast.Expr) {
		if v, ok := w.constString(e); ok && v != "" && !slices.Contains(p.Values, v) {
			p.Values = append(p.Values, v)
		}
	}
	switch parent := w.parents[n].(type) {
	case *ast.ParenExpr:
		w.usage(parent, p, seen, depth)
	case *ast.BinaryExpr:
		if parent.Op == token.EQL || parent.Op == token.NEQ {
			if parent.X == n {
				value(parent.Y)
			} else {
				value(parent.X)
			}
		}
	case *ast.SwitchStmt:
		if parent.Tag == n {
			for _, c := range parent.Body.List {
				for _, e := range c.(*ast.CaseClause).List {
					value(e)
				}
			}
		}
	case *ast.AssignStmt:
		for i, rhs := range parent.Rhs {
			if rhs == n && len(parent.Lhs) == len(parent.Rhs) {
				if id, ok := parent.Lhs[i].(*ast.Ident); ok {
					follow(w.object(id))
				}
			}
		}
	case *ast.CallExpr:
		fn := w.callee(parent)
		if fn == nil || fn.Pkg() == nil {
			return
		}
		arg := slices.IndexFunc(parent.Args, func(a ast.Expr) bool { return ast.Node(a) == n })
		if arg < 0 {
			return
		}
		switch fn.Pkg().Name() + "." + fn.Name() {
		case "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "server.atoiDefault":
			p.Type = "integer"
		case "strconv.ParseFloat":
			p.Type = "number"
		case "strconv.ParseBool":
			p.Type = "boolean"
		case "strings.TrimSpace", "strings.ToLower", "strings.ToUpper":
			w.usage(parent, p, seen, depth+1)
		case "strings.EqualFold":
			value(parent.Args[1-arg])
		case "strings.Split", "strings.SplitSeq":
			if v, _ := w.constString(parent.Args[1]); v == "," && arg == 0 {
				p.List = true
			}
		default:
			if w.funcs[fn] != nil {
				sig := fn.Signature()
				if arg < sig.Params().Len() {
					follow(sig.Params().At(arg))
				}
			}
		}
	}
}

func (s *source) usesOf(obj types.Object) []*ast.Ident {
	if s.uses == nil {
		s.uses = map[types.Object][]*ast.Ident{}
		for id, o := range s.info.Uses {
			if _, ok := o.(*types.Var); ok {
				s.uses[o] = append(s.uses[o], id)
			}
		}
		for _, ids := range s.uses {
			slices.SortFunc(ids, func(a, b *ast.Ident) int { return int(a.Pos() - b.Pos()) })
		}
	}
	return s.uses[obj]
}

func statusText(code int) string {
	if t := http.StatusText(code); t != "" {
		return t
	}
	return fmt.Sprintf("Status %d", code)
}

// fieldUse reports the constant strings the server compares a request field
// with, and whether a handler that owns the (unnamed) request type answers 400
// when the field is empty.
func (s *source) fieldUse(f *types.Var) (values []string, required bool) {
	p := &param{}
	for _, id := range s.usesOf(f) {
		sel, ok := s.parents[id].(*ast.SelectorExpr)
		if !ok {
			continue
		}
		s.usage(sel, p, map[types.Object]bool{f: true}, 0)
		required = required || s.rejectsEmpty(sel)
	}
	return p.Values, required && s.unnamedStruct(f)
}

// unnamedStruct reports whether f belongs to a struct type written inside a
// function. Such a type serves one handler, so its checks apply to every use.
func (s *source) unnamedStruct(f *types.Var) bool {
	for id, o := range s.info.Defs {
		if o == f {
			return s.enclosingFunc(id) != nil
		}
	}
	return false
}

// rejectsEmpty matches if x.F == "" || ... { writeErr(w, 400, ...) }, with x.F
// possibly inside strings.TrimSpace.
func (s *source) rejectsEmpty(sel ast.Expr) bool {
	var n ast.Node = sel
	if call, ok := s.parents[n].(*ast.CallExpr); ok {
		if fn := s.callee(call); fn == nil || fn.Name() != "TrimSpace" {
			return false
		}
		n = call
	}
	cmp, ok := s.parents[n].(*ast.BinaryExpr)
	if !ok || cmp.Op != token.EQL {
		return false
	}
	empty := false
	if v, ok := s.constString(cmp.Y); ok && v == "" {
		empty = true
	}
	if id, ok := cmp.Y.(*ast.Ident); ok && id.Name == "nil" {
		empty = true
	}
	if !empty {
		return false
	}
	n = cmp
	for {
		b, ok := s.parents[n].(*ast.BinaryExpr)
		if !ok {
			break
		}
		if b.Op != token.LOR {
			return false
		}
		n = b
	}
	ifs, ok := s.parents[n].(*ast.IfStmt)
	if !ok || ast.Node(ifs.Cond) != n || len(ifs.Body.List) == 0 {
		return false
	}
	if _, nested := s.block(ifs).(*ast.CaseClause); nested || s.enclosingFunc(ifs) != s.parents[s.block(ifs)] {
		return false // only checked in some branch
	}
	st, ok := ifs.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := st.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 3 {
		return false
	}
	code, _ := s.constInt(call.Args[1])
	fn := s.callee(call)
	return fn != nil && fn.Name() == "writeErr" && code == 400
}

func specialValues(values []string) string {
	return "Values with special handling: " + strings.Join(quoteAll(values), ", ") + "."
}
