// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
)

// The part of the reader for Go, where the syntax is read as a whole.

type goProjectReader struct {
	file *projectFile
	sets map[string]bool // Fields that get a value later: signer.hash = md5.New
	base int

	classes map[string]*projectClass
}

func (file *projectFile) readGo(ctx context.Context, packs func(place string) string) {
	set := token.NewFileSet()
	tree, err := parser.ParseFile(set, "input.go", file.text, parser.SkipObjectResolution)
	if err != nil || ctx.Err() != nil {
		file.broken = err != nil
		return
	}
	r := goProjectReader{file: file, base: set.File(tree.FileStart).Base()}
	file.pack, file.base = tree.Name.Name, r.base
	for _, item := range tree.Imports {
		path, err := strconv.Unquote(item.Path.Value)
		if err != nil {
			continue
		}
		name := ""
		if item.Name != nil {
			name = item.Name.Name
		} else if name = packs(path); name == "" {
			name = goPackageName(path)
		}
		give(file.top.names, name, projectName{path: path, name: "*"})
	}
	r.apart(tree)
	file.goDeclared = tree.Decls
	for _, declared := range tree.Decls {
		if ctx.Err() != nil {
			return
		}
		switch declared := declared.(type) {
		case *ast.FuncDecl:
			r.function(ctx, declared)
		case *ast.GenDecl:
			r.values(declared, file.top)
			r.calls(ctx, declared, file.top)
		}
	}
	for _, class := range file.classes {
		for field := range class.sets {
			if r.sets[field] {
				class.sets[field] = ""
			}
		}
	}
}

func (r *goProjectReader) at(pos token.Pos) int { return int(pos) - r.base }

// goType is the name of a type, without a pointer: keys.Signer.
func goType(value ast.Expr) string {
	for {
		switch one := value.(type) {
		case *ast.StarExpr:
			value = one.X
		case *ast.ParenExpr:
			value = one.X
		case *ast.IndexExpr: // Signer[T]
			value = one.X
		case *ast.Ident:
			return one.Name
		case *ast.SelectorExpr:
			if pack, plain := one.X.(*ast.Ident); plain {
				return pack.Name + "." + one.Sel.Name
			}
			return ""
		default:
			return ""
		}
	}
}

func (r *goProjectReader) function(ctx context.Context, declared *ast.FuncDecl) {
	function := newProjectFunction(r.file, declared.Name.Name, r.file.top, nil, r.at(declared.Pos()))
	function.to, function.node = r.at(declared.End()), declared
	if declared.Body == nil {
		return
	}
	function.body = r.at(declared.Body.Lbrace) + 1
	r.file.functions = append(r.file.functions, function)
	var list []projectParameter
	for _, field := range declared.Type.Params.List {
		kind := goType(field.Type)
		_, rest := field.Type.(*ast.Ellipsis)
		if len(field.Names) == 0 {
			list = append(list, projectParameter{typed: kind, rest: rest})
		}
		for _, name := range field.Names {
			list = append(list, projectParameter{name: name.Name, typed: kind, rest: rest, optional: rest})
		}
	}
	function.takes(list)
	if results := declared.Type.Results; results != nil && len(results.List) != 0 {
		function.gives = goType(results.List[0].Type)
		for _, field := range results.List {
			for _, name := range field.Names {
				give(function.names, name.Name, typeNamed(goType(field.Type)))
			}
		}
	}
	if declared.Recv != nil && len(declared.Recv.List) == 1 {
		of := goType(declared.Recv.List[0].Type)
		class := r.class(of)
		function.class, function.bound = class, true
		class.methods[function.name] = append(class.methods[function.name], function)
		for _, name := range declared.Recv.List[0].Names {
			function.receiver = name.Name
			give(function.names, name.Name, projectName{typed: of})
		}
	} else if function.name != "init" && function.name != "_" {
		give(r.file.top.names, function.name, projectName{function: function})
	}
	r.calls(ctx, declared.Body, function)
	r.goMaker(function)
}

func typeNamed(kind string) projectName { return projectName{typed: kind, unclear: kind == ""} }

// class gives the type of this name. Its methods can be in other files.
func (r *goProjectReader) class(name string) *projectClass {
	if known := r.classes[name]; known != nil {
		return known
	}
	class := &projectClass{name: name, file: r.file, function: r.file.top, names: map[string]*projectName{}, methods: map[string][]*projectFunction{}}
	r.file.classes = append(r.file.classes, class)
	if r.classes == nil {
		r.classes = map[string]*projectClass{}
	}
	r.classes[name] = class
	return class
}

// values keeps the types and the variables that are declared.
func (r *goProjectReader) values(declared *ast.GenDecl, function *projectFunction) {
	for _, spec := range declared.Specs {
		switch spec := spec.(type) {
		case *ast.TypeSpec:
			if function != r.file.top {
				give(function.names, spec.Name.Name, projectName{unclear: true})
				continue
			}
			class := r.class(spec.Name.Name)
			class.from, class.to = r.at(spec.Pos()), r.at(spec.End())
			switch kind := spec.Type.(type) {
			case *ast.StructType:
				for _, field := range kind.Fields.List {
					of := goType(field.Type)
					for _, name := range field.Names {
						give(class.names, name.Name, typeNamed(of))
					}
					if len(field.Names) != 0 || of == "" {
						continue
					}
					give(class.names, of[strings.LastIndexByte(of, '.')+1:], typeNamed(of)) // signer.Maker.Make(1024)
					if len(class.bases) == projectBases {
						class.like = unnamed // It can have more than is known.
						continue
					}
					class.bases = append(class.bases, of)
				}
			case *ast.InterfaceType:
				class.shape = true
			case *ast.ArrayType, *ast.MapType, *ast.ChanType:
				class.like = unnamed // What is in it has functions of its own.
			default:
				if of := goType(kind); of != "" && spec.Assign.IsValid() { // type Signer = keys.Signer
					class.bases = append(class.bases, of)
				} else if of != "" && !goBuiltins[of] {
					class.like = of // type Signer keys.Signer, which has its functions when that is an interface.
				}
			}
		case *ast.ValueSpec:
			for i, name := range spec.Names {
				what := projectName{typed: goType(spec.Type)}
				if spec.Type == nil {
					what = projectName{unclear: true}
					if len(spec.Values) == len(spec.Names) {
						what = r.holds(spec.Values[i])
					} else if i == 0 && len(spec.Values) == 1 {
						what = r.holds(spec.Values[0])
					}
				}
				give(function.names, name.Name, what)
				if function == r.file.top && len(spec.Values) == len(spec.Names) {
					if table, plain := spec.Values[i].(*ast.CompositeLit); plain {
						if _, plain := table.Type.(*ast.MapType); plain {
							if r.file.goTables == nil {
								r.file.goTables = map[string]*ast.CompositeLit{}
							}
							r.file.goTables[name.Name] = table
						}
					}
				}
			}
		}
	}
}

// holds says what a value is.
func (r *goProjectReader) holds(value ast.Expr) projectName {
	switch one := value.(type) {
	case *ast.UnaryExpr:
		if one.Op == token.AND {
			return r.holds(one.X)
		}
	case *ast.ParenExpr:
		return r.holds(one.X)
	case *ast.CompositeLit:
		return typeNamed(goType(one.Type))
	case *ast.CallExpr:
		if name, plain := one.Fun.(*ast.Ident); plain && name.Name == "new" && len(one.Args) == 1 {
			return typeNamed(goType(one.Args[0]))
		}
		if callee := goCallee(one.Fun, 0); callee != "" {
			return projectName{holds: callee + "()"}
		}
	case *ast.Ident, *ast.SelectorExpr:
		if callee := goCallee(one, 0); callee != "" {
			return projectName{holds: callee}
		}
	case *ast.TypeAssertExpr:
		if one.Type != nil {
			return typeNamed(goType(one.Type))
		}
	}
	return projectName{unclear: true}
}

// A goLiteral is an object that is made without a function, with the fields that
// get a value. It has no fields when they are not named: Signer{sha256.New}.
type goLiteral struct {
	inner  bool // The type is that of the list around it: Makers{{sha256.New}}.
	typed  string
	fields []string
}

// literal notes these, also those in a list that has their type: []Signer{{...}}.
func (r *goProjectReader) literal(one *ast.CompositeLit) {
	note := func(typed string, elements []ast.Expr, inside bool) {
		if typed == "" || len(elements) == 0 {
			return
		}
		made := goLiteral{typed: typed, inner: inside}
		for _, element := range elements {
			if pair, keyed := element.(*ast.KeyValueExpr); keyed {
				if name, plain := pair.Key.(*ast.Ident); plain {
					made.fields = append(made.fields, name.Name)
				}
			}
		}
		r.file.made = append(r.file.made, made)
	}
	var within func(kind ast.Expr, elements []ast.Expr, depth int)
	within = func(kind ast.Expr, elements []ast.Expr, depth int) {
		var inner ast.Expr
		switch kind := kind.(type) {
		case *ast.ArrayType:
			inner = kind.Elt
		case *ast.MapType:
			inner = kind.Value
		}
		for _, element := range elements {
			if pair, keyed := element.(*ast.KeyValueExpr); keyed {
				element = pair.Value
			}
			of, plain := element.(*ast.CompositeLit)
			if !plain || of.Type != nil {
				continue
			}
			switch inner.(type) {
			case *ast.ArrayType, *ast.MapType:
				if depth < 8 {
					within(inner, of.Elts, depth+1)
				}
			case nil:
				note(goType(kind), of.Elts, true)
			default:
				note(goType(inner), of.Elts, false)
			}
		}
	}
	switch one.Type.(type) {
	case nil:
	case *ast.ArrayType, *ast.MapType:
		within(one.Type, one.Elts, 0)
	default:
		note(goType(one.Type), one.Elts, false)
		within(one.Type, one.Elts, 0)
	}
}

// goCallee writes a name such as keys.New().Sign.
func goCallee(value ast.Expr, depth int) string {
	if depth == 16 {
		return ""
	}
	switch one := value.(type) {
	case *ast.Ident:
		return one.Name
	case *ast.ParenExpr:
		return goCallee(one.X, depth+1)
	case *ast.IndexExpr:
		return goCallee(one.X, depth+1) // make[T]
	case *ast.UnaryExpr:
		if made, is := one.X.(*ast.CompositeLit); is && one.Op == token.AND {
			return goCallee(made, depth+1)
		}
	case *ast.CompositeLit:
		if name := goType(one.Type); name != "" { // keys.Maker{}.Make(1024)
			return name + "()"
		}
	case *ast.CallExpr:
		if name := goCallee(one.Fun, depth+1); name != "" {
			return name + "()"
		}
	case *ast.IndexListExpr:
		return goCallee(one.X, depth+1) // make[K, V]
	case *ast.SelectorExpr:
		if _, part := one.X.(*ast.IndexExpr); part {
			return "" // makers["rsa"].Make
		}
		if name := goCallee(one.X, depth+1); name != "" {
			return name + "." + one.Sel.Name
		}
	}
	return ""
}

// goUnnamed gives the last part of a name whose first part is no name, as in
// build := (*keys.Maker).Make.
func goUnnamed(value ast.Expr) string {
	if one, dotted := value.(*ast.SelectorExpr); dotted && goCallee(one, 0) == "" {
		return one.Sel.Name
	}
	return ""
}

// gives keeps a name that is given on: Maker{Make: keys.Make}.
func (r *goProjectReader) gives(value ast.Expr) {
	switch value.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		r.file.handsOn = append(r.file.handsOn, value)
	}
}

func (r *goProjectReader) calls(ctx context.Context, body ast.Node, function *projectFunction) {
	change := func(target ast.Expr) {
		if name, plain := target.(*ast.Ident); plain {
			if function.changed == nil {
				function.changed = map[string]int{}
			}
			function.changed[name.Name]++
		}
	}
	steps := 0
	excused := map[ast.Node]bool{}
	ast.Inspect(body, func(node ast.Node) bool {
		if steps++; steps%1024 == 0 && ctx.Err() != nil {
			return false
		}
		switch one := node.(type) {
		case *ast.CallExpr:
			callee := goCallee(one.Fun, 0)
			if field, dotted := one.Fun.(*ast.SelectorExpr); callee == "" && dotted {
				callee = unnamed + "." + field.Sel.Name // one.(Maker).Make(1024)
			}
			if callee == "" {
				break
			}
			if last := strings.LastIndexByte(callee, '.'); last > longestCallee {
				callee = unnamed + callee[last:]
			}
			start := one.Fun.Pos()
			if name, dotted := one.Fun.(*ast.SelectorExpr); dotted {
				start = name.Sel.Pos()
			}
			r.file.calls = append(r.file.calls, projectCall{callee: callee, function: function, class: function.class, start: r.at(start), open: r.at(one.Lparen) + 1})
			r.file.nodes = append(r.file.nodes, one)
		case *ast.GenDecl:
			if function != r.file.top {
				r.values(one, function)
			}
		case *ast.IfStmt:
			if function.node != nil && slices.Contains(function.node.Body.List, ast.Stmt(one)) {
				r.goFallback(one, excused)
			}
		case *ast.CompositeLit:
			r.literal(one)
			for _, element := range one.Elts {
				if pair, keyed := element.(*ast.KeyValueExpr); keyed {
					element = pair.Value
				}
				r.gives(element)
			}
		case *ast.SendStmt:
			r.gives(one.Value)
		case *ast.ReturnStmt:
			for _, result := range one.Results {
				r.gives(result)
			}
		case *ast.AssignStmt:
			if excused[one] {
				break
			}
			for i, target := range one.Lhs {
				if len(one.Rhs) == len(one.Lhs) && (one.Tok == token.ASSIGN || goUnnamed(one.Rhs[i]) != "") {
					r.gives(one.Rhs[i])
				}
				if field, dotted := target.(*ast.SelectorExpr); dotted {
					if r.sets == nil {
						r.sets = map[string]bool{}
					}
					r.sets[field.Sel.Name] = true
				}
				name, plain := target.(*ast.Ident)
				if !plain || name.Name == "_" {
					continue
				}
				change(target)
				what := projectName{unclear: true}
				if one.Tok == token.DEFINE || one.Tok == token.ASSIGN {
					if len(one.Rhs) == len(one.Lhs) {
						what = r.holds(one.Rhs[i])
					} else if i == 0 {
						what = r.holds(one.Rhs[0]) // signer, err := NewSigner()
					}
				}
				if known := function.names[name.Name]; known != nil && known.typed != "" {
					if one.Tok == token.ASSIGN {
						continue // It keeps its type.
					}
					what = projectName{unclear: true} // Another one with the same name.
				}
				if name.Name != "err" {
					give(function.names, name.Name, what)
				}
			}
		case *ast.IncDecStmt:
			change(one.X)
		case *ast.UnaryExpr:
			if one.Op == token.AND {
				change(one.X)
			}
		case *ast.RangeStmt:
			for _, target := range []ast.Expr{one.Key, one.Value} {
				if name, plain := target.(*ast.Ident); plain && name.Name != "_" {
					change(target)
					give(function.names, name.Name, projectName{unclear: true})
				}
			}
		case *ast.FuncLit:
			for _, field := range one.Type.Params.List {
				for _, name := range field.Names {
					change(name)
					give(function.names, name.Name, typeNamed(goType(field.Type)))
				}
			}
		}
		return true
	})
}

// apart gives a package another name where a function has a value of the same
// name in a different place: keys.Make(1024), and then keys := store.New().
func (r *goProjectReader) apart(tree *ast.File) {
	type span struct{ from, to token.Pos }
	for _, declared := range tree.Decls {
		spans := map[string][]span{}
		var around []ast.Node
		note := func(one ast.Expr, from token.Pos) {
			name, plain := one.(*ast.Ident)
			if !plain || r.file.top.names[name.Name] == nil {
				return
			}
			end := declared.End()
			for i := len(around) - 1; i >= 0; i-- {
				switch around[i].(type) {
				case *ast.BlockStmt, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.CaseClause, *ast.CommClause, *ast.FuncLit, *ast.FuncDecl:
					end = around[i].End()
				default:
					continue
				}
				break
			}
			spans[name.Name] = append(spans[name.Name], span{from, end})
		}
		fields := func(kind *ast.FuncType, body *ast.BlockStmt) {
			for _, list := range []*ast.FieldList{kind.Params, kind.Results} {
				if list == nil || body == nil {
					continue
				}
				for _, field := range list.List {
					for _, name := range field.Names {
						note(name, body.Pos())
					}
				}
			}
		}
		ast.Inspect(declared, func(node ast.Node) bool {
			if node == nil {
				around = around[:len(around)-1]
				return false
			}
			around = append(around, node)
			switch one := node.(type) {
			case *ast.FuncDecl:
				fields(one.Type, one.Body)
				if one.Recv != nil && one.Body != nil {
					for _, field := range one.Recv.List {
						for _, name := range field.Names {
							note(name, one.Body.Pos())
						}
					}
				}
			case *ast.FuncLit:
				fields(one.Type, one.Body)
			case *ast.AssignStmt:
				if one.Tok == token.DEFINE {
					for _, left := range one.Lhs {
						note(left, one.End())
					}
				}
			case *ast.RangeStmt:
				if one.Tok == token.DEFINE {
					note(one.Key, one.Body.Pos())
					note(one.Value, one.Body.Pos())
				}
			case *ast.ValueSpec:
				if len(around) > 2 {
					for _, name := range one.Names {
						note(name, one.End())
					}
				}
			}
			return true
		})
		if len(spans) == 0 {
			continue
		}
		ast.Inspect(declared, func(node ast.Node) bool {
			one, dotted := node.(*ast.SelectorExpr)
			if !dotted {
				return true
			}
			name, plain := one.X.(*ast.Ident)
			if !plain || len(spans[name.Name]) == 0 || slices.ContainsFunc(spans[name.Name], func(in span) bool { return name.Pos() >= in.from && name.Pos() < in.to }) {
				return true
			}
			other := name.Name + packageMark
			r.file.top.names[other], name.Name = r.file.top.names[name.Name], other
			return true
		})
	}
}

// packageMark comes after the name of a package in such a place.
const packageMark = "\x01"
