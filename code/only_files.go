// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// FileList reads a list of paths: one for each line, or with a NUL after each
// one, as git diff -z writes it.
func FileList(text string) []string {
	split := func(r rune) bool { return r == '\n' || r == '\r' }
	if strings.ContainsRune(text, 0) {
		split = func(r rune) bool { return r == 0 }
	}
	return append([]string{}, strings.FieldsFunc(text, split)...)
}

// listedFiles are the files that a check is limited to, by their folder.
type listedFiles struct {
	folders map[string]map[string]bool
	missing int
}

// listFiles keeps the paths of a list that are in the folder of the check. A
// path can be relative to that folder or absolute.
func (s *scanner) listFiles(folder string) {
	whole, _ := filepath.Abs(folder)
	names, outside := map[string]bool{}, 0
	for _, name := range s.options.OnlyFiles {
		if filepath.IsAbs(name) {
			inside, err := filepath.Rel(whole, name)
			if err != nil {
				outside++
				continue
			}
			name = inside
		}
		if name = filepath.Clean(name); !filepath.IsLocal(name) || name == "." {
			outside++
			continue
		}
		names[filepath.ToSlash(name)] = true
	}
	s.listed = &listedFiles{folders: map[string]map[string]bool{}}
	s.run.ListedOnly, s.run.Listed = true, make([]string, 0, len(names))
	for name := range names {
		s.run.Listed = append(s.run.Listed, s.locator(name))
		for name != "." {
			parent := path.Dir(name)
			if s.listed.folders[parent] == nil {
				s.listed.folders[parent] = map[string]bool{}
			}
			s.listed.folders[parent][path.Base(name)] = true
			name = parent
		}
	}
	slices.Sort(s.run.Listed)
	s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("Only listed files were looked at: %d. The rest of the folder was not checked.", len(names)))
	if outside != 0 {
		s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("Listed paths that are not inside the checked folder and were left out: %d.", outside))
	}
}

// listedEntries gives what the list has in one folder. A name that is not
// there, such as a deleted file, is counted. A folder that is itself on the
// list, such as a submodule, adds no files.
func (s *scanner) listedEntries(relative string) []os.DirEntry {
	var entries []os.DirEntry
	for _, name := range slices.Sorted(maps.Keys(s.listed.folders[relative])) {
		if s.ctx.Err() != nil {
			break
		}
		info, err := s.root.Lstat(path.Join(relative, name))
		if err != nil {
			s.listed.missing += s.listed.below(path.Join(relative, name))
			continue
		}
		entries = append(entries, fs.FileInfoToDirEntry(info))
	}
	return entries
}

// below counts the listed files at or under a path.
func (l *listedFiles) below(name string) int {
	children := l.folders[name]
	if len(children) == 0 {
		return 1
	}
	total := 0
	for child := range children {
		total += l.below(path.Join(name, child))
	}
	return total
}

// finishList replaces the gap of an empty check. With a list, nothing to check
// is the normal case of a change that touches only other files.
func (s *scanner) finishList() {
	if s.listed.missing != 0 {
		s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("Listed files that are not there, such as deleted ones: %d.", s.listed.missing))
	}
	if s.run.Coverage.Selected == 0 && len(s.run.Coverage.Skipped) == 0 {
		s.run.Limitations = append(s.run.Limitations, "None of the listed files is of a kind that this tool reads.")
	} else if s.run.Coverage.Checked == 0 && len(s.run.Coverage.Skipped) == 0 {
		s.run.Skip(engine.WholeTree, engine.NothingToCheck)
	}
}
