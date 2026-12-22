package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const modulePath = "github.com/Autumn-27/artex"

// source is the type-checked server package plus the indexes the analysis uses.
type source struct {
	fset  *token.FileSet
	pkg   *types.Package
	info  *types.Info
	files []*ast.File

	funcs   map[types.Object]*ast.FuncDecl
	parents map[ast.Node]ast.Node
	// defs lists the expressions assigned to each variable, in source order.
	defs map[types.Object][]definition
	// zero marks variables declared without a value.
	zero map[types.Object]bool
	// comments caches doc comments of module files by file and line.
	comments map[string]map[int]string

	uses        map[types.Object][]*ast.Ident
	typeSchemas *typeSchemas
}

// definition is one assignment to a variable. index is the result position when
// expr is a call with several results; elem is set for range variables, where
// expr is the ranged-over operand. key is set for m[key] = expr.
type definition struct {
	expr  ast.Expr
	index int
	multi bool
	elem  bool
	key   ast.Expr
}

type listedPackage struct {
	Dir        string
	ImportPath string
	Export     string
	GoFiles    []string
}

func loadServer(root string) (*source, error) {
	cmd := exec.Command("go", "list", "-export", "-deps", "-json=Dir,ImportPath,Export,GoFiles", "./server")
	cmd.Dir = root
	// Fixed target, so the output does not depend on the developer's machine.
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list ./server: %w\n%s", err, stderr.String())
	}
	exports := map[string]string{}
	var server listedPackage
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		exports[p.ImportPath] = p.Export
		if p.ImportPath == modulePath+"/server" {
			server = p
		}
	}
	if server.Dir == "" {
		return nil, errors.New("package " + modulePath + "/server not found")
	}

	s := &source{
		fset:     token.NewFileSet(),
		funcs:    map[types.Object]*ast.FuncDecl{},
		parents:  map[ast.Node]ast.Node{},
		defs:     map[types.Object][]definition{},
		zero:     map[types.Object]bool{},
		comments: map[string]map[int]string{},
		info: &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
			Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
		},
	}
	for _, name := range server.GoFiles {
		f, err := parser.ParseFile(s.fset, filepath.Join(server.Dir, name), nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, f)
	}
	conf := types.Config{Importer: importer.ForCompiler(s.fset, "gc", func(path string) (io.ReadCloser, error) {
		file := exports[path]
		if file == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	if s.pkg, err = conf.Check(server.ImportPath, s.fset, s.files, s.info); err != nil {
		return nil, err
	}
	s.index()
	return s, nil
}

func (s *source) index() {
	for _, f := range s.files {
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				s.parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			switch n := n.(type) {
			case *ast.FuncDecl:
				if obj := s.info.Defs[n.Name]; obj != nil {
					s.funcs[obj] = n
				}
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					if len(n.Rhs) == len(n.Lhs) {
						s.define(lhs, definition{expr: n.Rhs[i]})
					} else {
						s.define(lhs, definition{expr: n.Rhs[0], index: i, multi: true})
					}
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					switch {
					case len(n.Values) == 0:
						if obj := s.info.Defs[name]; obj != nil {
							s.zero[obj] = true
						}
					case len(n.Values) == len(n.Names):
						s.define(name, definition{expr: n.Values[i]})
					case len(n.Values) == 1:
						s.define(name, definition{expr: n.Values[0], index: i, multi: true})
					}
				}
			case *ast.RangeStmt:
				if n.Value != nil {
					s.define(n.Value, definition{expr: n.X, elem: true})
				}
				if n.Key != nil {
					if _, isMap := s.info.TypeOf(n.X).Underlying().(*types.Map); isMap {
						s.define(n.Key, definition{expr: n.X, elem: true, key: n.Key})
					}
				}
			}
			return true
		})
	}
}

func (s *source) define(lhs ast.Expr, d definition) {
	switch lhs := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if obj := s.object(lhs); obj != nil {
			s.defs[obj] = append(s.defs[obj], d)
		}
	case *ast.IndexExpr:
		if id, ok := ast.Unparen(lhs.X).(*ast.Ident); ok {
			if obj := s.object(id); obj != nil {
				d.key = lhs.Index
				s.defs[obj] = append(s.defs[obj], d)
			}
		}
	}
}

func (s *source) object(id *ast.Ident) types.Object {
	if obj := s.info.Defs[id]; obj != nil {
		return obj
	}
	return s.info.Uses[id]
}

// callee returns the static function or method a call invokes, or nil.
func (s *source) callee(call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		id = fun
	case *ast.SelectorExpr:
		id = fun.Sel
	default:
		return nil
	}
	fn, _ := s.info.Uses[id].(*types.Func)
	return fn
}

func (s *source) constString(e ast.Expr) (string, bool) {
	if tv := s.info.Types[e]; tv.Value != nil && tv.Value.Kind() == constant.String {
		return constant.StringVal(tv.Value), true
	}
	return "", false
}

func (s *source) constInt(e ast.Expr) (int, bool) {
	if tv := s.info.Types[e]; tv.Value != nil && tv.Value.Kind() == constant.Int {
		n, ok := constant.Int64Val(tv.Value)
		return int(n), ok
	}
	return 0, false
}

// commentAt returns the comment attached to the declaration of obj, for objects
// declared in this module. Export data keeps file and line, not the comments.
func (s *source) commentAt(obj types.Object) string {
	if obj == nil || obj.Pkg() == nil || !strings.HasPrefix(obj.Pkg().Path(), modulePath) {
		return ""
	}
	pos := s.fset.Position(obj.Pos())
	if pos.Filename == "" {
		return ""
	}
	lines, ok := s.comments[pos.Filename]
	if !ok {
		lines = fileComments(pos.Filename)
		s.comments[pos.Filename] = lines
	}
	return lines[pos.Line]
}

// fileComments maps the line of each field and type name to its comment.
func fileComments(name string) map[int]string {
	out := map[int]string{}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
	if err != nil {
		return out
	}
	record := func(pos token.Pos, groups ...*ast.CommentGroup) {
		for _, g := range groups {
			if text := strings.TrimSpace(g.Text()); text != "" {
				out[fset.Position(pos).Line] = text
				return
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Field:
			for _, id := range n.Names {
				record(id.Pos(), n.Doc, n.Comment)
			}
		case *ast.GenDecl:
			for _, spec := range n.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					record(ts.Name.Pos(), ts.Doc, n.Doc, ts.Comment)
				}
			}
		}
		return true
	})
	return out
}
