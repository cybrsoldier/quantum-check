// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
)

// A crate can give a library another name in one file, as in
// pub(crate) use ring as ring_like; in crypto/ring/mod.rs, and use it in
// another, as in use super::ring_like::signature; in crypto/ring/sign.rs.
// crateModules reads the module file that such a path names, once per scan,
// and says which known crates the name stands for. Only lines that start at
// the left edge count, so a use inside mod tests { } or a function does not.

type crateModulesKey struct{}

// crateModules is shared by the Rust files of one scan.
type crateModules struct {
	read  func(name string) ([]byte, bool) // A file of the scan, by its path in the folder.
	names map[string]map[string][]string   // By module file: the names that stand for crates.
	found map[string]bool                  // By module file: if it is there.

	ctx       context.Context
	own       func(name string) ([]byte, bool) // The same, also for a file that the ignore file names.
	list      func(folder string) []string     // The names of the Rust files in a folder.
	listed    map[string][]string              // By folder: these names.
	modules   map[string]*rustBrings           // By file: the files that it brings.
	users     map[string]map[string][]string   // By folder: which files have a module without a test.
	exact     map[string][]string              // By file: which files use it by its path.
	paths     map[string][]string              // By the end of a path: the same, when the whole path is not clear.
	unclear   map[string][]string              // By folder of a crate: which files bring others that are not known.
	testPaths map[string]bool                  // By file: if a test uses it by its path.
	tests     map[string]bool                  // By file: if it is there only for tests.
}

func newCrateModules(ctx context.Context, read, own func(string) ([]byte, bool), list func(string) []string) *crateModules {
	return &crateModules{
		read: read, names: map[string]map[string][]string{}, found: map[string]bool{},
		ctx: ctx, own: own, list: list, listed: map[string][]string{}, modules: map[string]*rustBrings{}, users: map[string]map[string][]string{}, exact: map[string][]string{}, paths: map[string][]string{}, unclear: map[string][]string{}, testPaths: map[string]bool{}, tests: map[string]bool{},
	}
}

// rustFileKey holds the path of the Rust file that is read.
type rustFileKey struct{}

func withRustFile(ctx context.Context, modules *crateModules, name string) context.Context {
	return context.WithValue(context.WithValue(ctx, crateModulesKey{}, modules), rustFileKey{}, name)
}

var (
	// pub(crate) use ring as ring_like; and extern crate ring as ring_like;
	crateAlias = regexp.MustCompile(`(?m)^(?:#\[[^\]\n]*\][ \t]*)*(?:pub(?:\([^)\n]*\))?[ \t]+)?(?:use[ \t]+(?:::)?|extern[ \t]+crate[ \t]+)([A-Za-z_][A-Za-z0-9_]*)[ \t]+as[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*;`)
	// pub use ring::*; in a module of its own.
	crateGlob = regexp.MustCompile(`(?m)^(?:#\[[^\]\n]*\][ \t]*)*pub(?:\([^)\n]*\))?[ \t]+use[ \t]+(?:::)?([A-Za-z_][A-Za-z0-9_]*)::\*[ \t]*;`)
)

// moduleCrates gives the known crates that a name in a module stands for.
// up is how many times super comes first; root says the path starts with
// crate. It gives nothing when it cannot tell.
func (s *boundSource) moduleCrates(name string, up int, root bool) []string {
	modules, _ := s.work.ctx.Value(crateModulesKey{}).(*crateModules)
	file, _ := s.work.ctx.Value(rustFileKey{}).(string)
	if modules == nil || file == "" {
		return nil
	}
	// The folder that holds the children of this file's module.
	dir, base := path.Dir(file), path.Base(file)
	for _, part := range strings.Split(dir, "/") {
		if part == "bin" || part == "examples" || part == "tests" || part == "benches" {
			return nil // Each file there is a crate of its own.
		}
	}
	children := path.Join(dir, strings.TrimSuffix(base, ".rs"))
	if base == "mod.rs" || base == "lib.rs" || base == "main.rs" {
		children = dir
	}
	if root {
		for children = dir; ; children = path.Dir(children) {
			lib, main := modules.exists(path.Join(children, "lib.rs")), modules.exists(path.Join(children, "main.rs"))
			if lib && main {
				return nil // Two crates in one folder: which one this file is part of is not clear.
			}
			if lib || main {
				break
			}
			if children == "." || children == "/" || strings.Count(dir, "/")-strings.Count(children, "/") > 8 {
				return nil
			}
		}
	}
	for range up {
		if children == "." || children == "/" {
			return nil
		}
		children = path.Dir(children)
	}
	// The file of that module, and the file of a child module of that name.
	if modules.exists(path.Join(children, "lib.rs")) && modules.exists(path.Join(children, "main.rs")) {
		return nil
	}
	var crates []string
	for _, owner := range moduleFiles(children) {
		crates = append(crates, modules.facts(owner)[name]...)
	}
	for _, child := range []string{path.Join(children, name+".rs"), path.Join(children, name, "mod.rs")} {
		crates = append(crates, modules.facts(child)["*"]...)
	}
	known := crates[:0]
	for _, crate := range crates {
		if rustCrates[crate] && !slices.Contains(known, crate) {
			known = append(known, crate)
		}
	}
	if len(known) > sameName {
		return nil
	}
	return known
}

// moduleFiles are the files that can define the module whose children are in
// this folder.
func moduleFiles(children string) []string {
	files := []string{path.Join(children, "mod.rs"), path.Join(children, "lib.rs"), path.Join(children, "main.rs")}
	if parent := path.Dir(children); children != "." && children != "/" {
		files = append(files, path.Join(parent, path.Base(children)+".rs"))
	}
	return files
}

func (m *crateModules) exists(name string) bool {
	m.facts(name)
	return m.found[name]
}

// facts reads a module file once: the names it gives crates, and under * the
// crates it offers as a whole.
func (m *crateModules) facts(name string) map[string][]string {
	if known, read := m.names[name]; read {
		return known
	}
	found := map[string][]string{}
	m.names[name] = found
	content, ok := m.read(name)
	if m.found[name] = ok; !ok {
		return found
	}
	for _, match := range crateAlias.FindAllSubmatch(content, -1) {
		found[string(match[2])] = append(found[string(match[2])], string(match[1]))
	}
	for _, match := range crateGlob.FindAllSubmatch(content, -1) {
		found["*"] = append(found["*"], string(match[1]))
	}
	return found
}
