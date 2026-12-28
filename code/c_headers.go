// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"path"
	"strings"
)

// A C file often gets a library from a header of its own project, as in
// #include "common.h", where common.h includes <openssl/evp.h>. cIncludes
// looks for that header in the folder of the scan and reads what it includes,
// once per scan.

type cIncludesKey struct{}

// cFileKey holds the path of the C file that is read.
type cFileKey struct{}

// cIncludes is shared by the C files of one scan.
type cIncludes struct {
	read  func(name string) ([]byte, bool) // A file of the scan, by its path in the folder.
	files map[string]*cHeader              // By path. It is nil for one that is not there.
	where map[cInclude]string              // The path of a header that a file in this folder includes, or nothing.
}

type cInclude struct{ folder, header string }

type cHeader struct {
	libraries []string
	own       []string // What else it includes.
}

const (
	cHeadersRead = 400 // Headers that are followed for one file. Most need a few.
	cFoldersUp   = 12  // Folders above a file in which its headers are looked for.
)

func newCIncludes(read func(string) ([]byte, bool)) *cIncludes {
	return &cIncludes{read: read, files: map[string]*cHeader{}, where: map[cInclude]string{}}
}

func withCFile(ctx context.Context, includes *cIncludes, name string) context.Context {
	return context.WithValue(context.WithValue(ctx, cIncludesKey{}, includes), cFileKey{}, name)
}

func cHeaderFile(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".h", ".hh", ".hpp", ".hxx":
		return true
	}
	return false
}

// header reads a file once. It gives nothing when there is none.
func (c *cIncludes) header(name string) *cHeader {
	if known, read := c.files[name]; read {
		return known
	}
	c.files[name] = nil
	content, ok := c.read(name)
	if !ok {
		return nil
	}
	found := &cHeader{}
	for at := 0; at < len(content); {
		end := len(content)
		if next := bytes.IndexByte(content[at:], '\n'); next >= 0 {
			end = at + next + 1
		}
		line := content[at:end]
		at = end
		line = bytes.TrimLeft(line, " \t")
		if len(line) == 0 || line[0] != '#' {
			continue
		}
		from, to := cWord(line, 1)
		if word := string(line[from:to]); word != "include" && word != "import" && word != "include_next" {
			continue
		}
		included, _ := cIncluded(line, to)
		if library := cLibrary(included); library != "" {
			found.libraries = append(found.libraries, library)
		} else if included != "" && len(found.own) < cHeadersRead {
			found.own = append(found.own, included)
		}
	}
	c.files[name] = found
	return found
}

// find looks for a header beside the file that includes it, and in the folders
// above, also in one named include or src there. The settings of the compiler,
// which say where it looks, are not read.
func (c *cIncludes) find(folder, header string) string {
	key := cInclude{folder, header}
	if known, looked := c.where[key]; looked {
		return known
	}
	c.where[key] = ""
	header = strings.ReplaceAll(header, "\\", "/")
	if !cHeaderFile(header) || path.IsAbs(header) {
		return ""
	}
	above := folder
	for range cFoldersUp {
		for _, inside := range []string{"", "include", "src"} {
			name := path.Join(above, inside, header)
			if name == ".." || strings.HasPrefix(name, "../") {
				continue // It is outside of the folder of the scan.
			}
			if c.header(name) != nil {
				c.where[key] = name
				return name
			}
		}
		if above == "." || above == "" || above == "/" {
			break
		}
		above = path.Dir(above)
	}
	return ""
}

// libraries are those that a file gets from the headers it includes itself.
func (c *cIncludes) libraries(file string, headers []string) map[string]bool {
	found, seen := map[string]bool{}, map[string]bool{}
	type step struct {
		folder  string
		headers []string
	}
	for steps := []step{{path.Dir(file), headers}}; len(steps) != 0 && len(seen) < cHeadersRead; steps = steps[1:] {
		for _, header := range steps[0].headers {
			name := c.find(steps[0].folder, header)
			if name == "" {
				// A helper such as "base/openssl_help.h" can be in a part of the
				// project that is not here. Its name says what it brings.
				if strings.Contains(strings.ToLower(path.Base(header)), "openssl") {
					found["openssl"] = true
				}
				continue
			}
			if seen[name] || len(seen) >= cHeadersRead {
				continue
			}
			seen[name] = true
			known := c.header(name)
			for _, library := range known.libraries {
				found[library] = true
			}
			steps = append(steps, step{path.Dir(name), known.own})
		}
	}
	return found
}

// fromHeaders says if a header of the project brings a library.
func (s *boundSource) fromHeaders(library string) bool {
	if s.brought == nil {
		s.brought = map[string]bool{}
		includes, _ := s.work.ctx.Value(cIncludesKey{}).(*cIncludes)
		file, _ := s.work.ctx.Value(cFileKey{}).(string)
		if includes != nil && file != "" && len(s.ownHeaders) != 0 {
			s.brought = includes.libraries(file, s.ownHeaders)
		}
	}
	return s.brought[library]
}
