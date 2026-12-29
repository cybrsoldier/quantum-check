// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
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
	ctx     context.Context
	read    func(name string) ([]byte, bool)            // A file of the scan, by its path in the folder.
	list    func(folder string) (map[string]bool, bool) // The headers in a folder, in small letters. False when that is not known.
	files   map[string]*cHeader                         // By path. It is nil for one that is not there.
	where   map[cInclude]string                         // The path of a header that a file in this folder includes, or nothing.
	folders map[string]cFolder
	all     func() map[string][]string // Where the headers of the project are, by their name without the folder.
	named   map[string][]string        // The same, once it was asked for.
	visited int                        // How many headers were followed.
	open    []*cHeader                 // Those whose own headers are followed now.
}

type cInclude struct{ folder, header string }

type cFolder struct {
	headers map[string]bool
	known   bool
}

type cHeader struct {
	folder    string
	libraries map[string]bool // Those it includes, and once it was followed those of its own headers too.
	own       []string        // What else it includes.

	// Headers can include each other in a circle, and then they all bring the
	// same. order is when a header was visited, and first the lowest order that
	// it leads back to.
	order, first int
	inOpen       bool
}

func newCIncludes(ctx context.Context, read func(string) ([]byte, bool), list func(string) (map[string]bool, bool), all func() map[string][]string) *cIncludes {
	return &cIncludes{ctx: ctx, read: read, list: list, all: all, files: map[string]*cHeader{}, where: map[cInclude]string{}, folders: map[string]cFolder{}}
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
	c.files[name] = c.included(name, content)
	return c.files[name]
}

// included reads what a file includes itself.
func (c *cIncludes) included(name string, content []byte) *cHeader {
	found := &cHeader{folder: path.Dir(name), libraries: map[string]bool{}}
	// What is in a comment or after #if 0 is not in the mask.
	masked, starts := sourceMaskComments(c.ctx, content, "c", func(int, int) {})
	for at := 0; at < len(masked); {
		end := len(masked)
		if next := bytes.IndexByte(masked[at:], '\n'); next >= 0 {
			end = at + next + 1
		}
		line := bytes.TrimLeft(masked[at:end], " \t")
		sign := end - len(line)
		at = end
		if len(line) == 0 || line[0] != '#' || !starts[sign] {
			continue
		}
		from, to := cWord(line, 1)
		if word := string(line[from:to]); word != "include" && word != "import" && word != "include_next" {
			continue
		}
		included, end := cIncluded(line, to)
		if library := cLibrary(included); library != "" {
			found.libraries[library], found.libraries[nettleHeader(included)] = true, true
		} else if included != "" {
			if library := moreLibrary(included, line[end-1] == '"', masked); library != "" {
				found.libraries[library] = true
			}
			found.own = append(found.own, included)
		}
	}
	return found
}

// find looks for a header beside the file that includes it, and in the folders
// above, also in one named include or src there. The settings of the compiler,
// which say where it looks, are not read.
func (c *cIncludes) find(folder, header string) string {
	header = strings.ReplaceAll(header, "\\", "/")
	if !cHeaderFile(header) || path.IsAbs(header) {
		return ""
	}
	key := cInclude{folder, header}
	if known, looked := c.where[key]; looked {
		return known
	}
	found := ""
	for _, inside := range []string{"", "include", "src"} {
		name := path.Join(folder, inside, header)
		if name == ".." || strings.HasPrefix(name, "../") {
			continue // It is outside of the folder of the scan.
		}
		if c.mayHave(name) && c.header(name) != nil {
			found = name
			break
		}
	}
	if above := path.Dir(folder); found == "" && above != folder {
		found = c.find(above, header)
	}
	c.where[key] = found
	return found
}

// anywhere looks for a header in the whole project, when it is not near the
// file that includes it. Such a project tells the compiler in which folders the
// headers are. When there are more with this name, the one that shares the most
// folders with the file counts, and none if that is not clear.
func (c *cIncludes) anywhere(folder, header string) string {
	header = strings.ReplaceAll(header, "\\", "/")
	if !cHeaderFile(header) || path.IsAbs(header) || strings.HasPrefix(header, "../") {
		return ""
	}
	if c.named == nil {
		c.named = c.all()
	}
	found, best, sure := "", -1, false
	for _, name := range c.named[path.Base(header)] {
		if name != header && !strings.HasSuffix(name, "/"+header) {
			continue
		}
		shared := sharedFolders(folder, path.Dir(name))
		if shared == best {
			sure = false
		}
		if shared > best {
			found, best, sure = name, shared, true
		}
	}
	if !sure || c.header(found) == nil {
		return ""
	}
	return found
}

// sharedFolders counts the folders that two places have in common from the top.
func sharedFolders(a, b string) (count int) {
	one, other := strings.Split(a, "/"), strings.Split(b, "/")
	for count < len(one) && count < len(other) && one[count] == other[count] {
		count++
	}
	return count
}

// mayHave says if a header with this name can be there. Each folder is listed
// once, which is much quicker than trying to open what is not there.
func (c *cIncludes) mayHave(name string) bool {
	if _, read := c.files[name]; read {
		return true
	}
	at, base := path.Split(name)
	at = path.Clean(at) // "." for a name without a folder.
	folder, listed := c.folders[at]
	if !listed {
		folder.headers, folder.known = c.list(at)
		c.folders[at] = folder
	}
	// Some systems take a name in capitals or small letters, or with an accent
	// that is written in two ways.
	return !folder.known || folder.headers[strings.ToLower(base)] || strings.ContainsFunc(base, func(r rune) bool { return r > 127 })
}

// headerNames lists the headers in a folder of the scan, in small letters.
func (s *scanner) headerNames(folder string) (map[string]bool, bool) {
	return s.namesIn(folder, func(name string) (string, bool) {
		name = strings.ToLower(name)
		return name, cHeaderFile(name)
	})
}

// headerPlaces lists the headers in all folders that the check reads. The scan
// asks for it once, and only when a header is not near the file that needs it.
func (s *scanner) headerPlaces() map[string][]string { return s.places(cHeaderFile) }

// places lists the files with such a name in all folders that the check reads.
func (s *scanner) places(wanted func(base string) bool) map[string][]string {
	places := map[string][]string{}
	left := s.options.MaxEntries
	var look func(folder string, depth int)
	look = func(folder string, depth int) {
		opened, err := s.open(folder)
		if err != nil || depth > s.options.MaxDepth {
			return
		}
		defer opened.Close()
		dir, listed := opened.(fs.ReadDirFile)
		if !listed {
			return
		}
		for s.ctx.Err() == nil && left > 0 {
			batch, err := dir.ReadDir(min(256, left))
			left -= len(batch)
			for _, entry := range batch {
				base := entry.Name()
				name := path.Join(folder, base)
				switch {
				case entry.IsDir() && base != ".git" && base != "node_modules" && (!s.sensitive(name, entry) || engine.MayHoldCode(name)):
					look(name, depth+1)
				case entry.Type().IsRegular() && wanted(base):
					places[base] = append(places[base], name)
				}
			}
			if err != nil {
				return
			}
		}
	}
	look(".", 0)
	return places
}

// rustNames lists the Rust files in a folder of the scan.
func (s *scanner) rustNames(folder string) []string {
	names, _ := s.namesIn(folder, func(name string) (string, bool) { return name, strings.HasSuffix(name, ".rs") })
	return slices.Sorted(maps.Keys(names))
}

// namesIn lists those names in a folder of the scan that are wanted.
func (s *scanner) namesIn(folder string, wanted func(string) (string, bool)) (map[string]bool, bool) {
	opened, err := s.open(folder)
	if err != nil {
		return nil, errors.Is(err, fs.ErrNotExist)
	}
	defer opened.Close()
	dir, listed := opened.(fs.ReadDirFile)
	if info, err := opened.Stat(); err != nil || !listed || !info.IsDir() {
		return nil, err == nil && !info.IsDir()
	}
	names := map[string]bool{}
	for s.ctx.Err() == nil {
		batch, err := dir.ReadDir(256)
		for _, entry := range batch {
			if name, want := wanted(entry.Name()); want {
				names[name] = true
			}
		}
		if err == io.EOF {
			return names, true
		}
		if err != nil {
			break
		}
	}
	return nil, false
}

// place gives the header that a file in this folder includes, or nothing.
func (c *cIncludes) place(folder, name string) string {
	if place := c.find(folder, name); place != "" {
		return place
	}
	key := cInclude{"/" + folder, name} // No folder of the scan starts like this.
	known, looked := c.where[key]
	if !looked {
		known = c.anywhere(folder, name)
		c.where[key] = known
	}
	return known
}

// libraries are those that a file gets from the headers it includes itself.
func (c *cIncludes) libraries(file string, headers []string) map[string]bool {
	found := map[string]bool{}
	for _, header := range headers {
		c.follow(path.Dir(file), header, found)
	}
	return found
}

// follow adds what a header brings, itself or through other headers, and gives
// the header if it is there.
func (c *cIncludes) follow(folder, name string, found map[string]bool) *cHeader {
	place := c.place(folder, name)
	if place == "" {
		// A helper such as "base/openssl_help.h" can be in a part of the
		// project that is not here. Its name says what it brings.
		if strings.Contains(strings.ToLower(path.Base(name)), "openssl") {
			found["openssl"] = true
		}
		return nil
	}
	header := c.header(place)
	if header.order == 0 {
		c.visit(header)
	}
	maps.Copy(found, header.libraries)
	return header
}

// visit follows the own headers of a header, each of them once in a scan.
func (c *cIncludes) visit(header *cHeader) {
	c.visited++
	header.order, header.first, header.inOpen = c.visited, c.visited, true
	place := len(c.open)
	c.open = append(c.open, header)
	for _, name := range header.own {
		if other := c.follow(header.folder, name, header.libraries); other != nil && other.inOpen {
			header.first = min(header.first, other.first)
		}
	}
	if header.first != header.order {
		return // It is in a circle that began at another header.
	}
	circle := c.open[place:]
	c.open = c.open[:place]
	for _, one := range circle {
		maps.Copy(header.libraries, one.libraries)
	}
	for _, one := range circle {
		one.libraries, one.inOpen = header.libraries, false
	}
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
