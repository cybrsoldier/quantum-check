// SPDX-License-Identifier: Apache-2.0

package code

import (
	"io/fs"
	"os"
	"path"
	"strings"
)

// openFolders are the folders around the file that was opened last, each one in
// the one before. The next file is mostly beside it. From the top, the system
// has to open every folder on the way again for each file, which can take longer
// than to read it.
type openFolders []openFolder

type openFolder struct {
	name string
	root *os.Root
}

// open gives a file of a root. As from the root itself, no link can lead out of
// it: a folder is a root of its own, and a link that leads from there to another
// place in the root is followed from the top.
func (f *openFolders) open(root *os.Root, name string) (*os.File, error) {
	if folder, file := path.Split(name); folder != "" && fs.ValidPath(name) {
		if near := f.folder(root, strings.TrimSuffix(folder, "/")); near != nil {
			if opened, err := openInput(near, file); err == nil {
				return opened, nil
			}
		}
	}
	return openInput(root, name)
}

// folder opens what is not open yet of the way to a folder, and closes what is
// not on it. It gives nil if that is not possible.
func (f *openFolders) folder(root *os.Root, name string) *os.Root {
	for last := len(*f) - 1; last >= 0 && !strings.HasPrefix(name+"/", (*f)[last].name+"/"); last-- {
		(*f)[last].root.Close()
		*f = (*f)[:last]
	}
	from, done := root, 0 // Up to here, the way is open.
	if last := len(*f) - 1; last >= 0 {
		from, done = (*f)[last].root, len((*f)[last].name)+1
	}
	for done < len(name) {
		part, _, _ := strings.Cut(name[done:], "/")
		next, err := from.OpenRoot(part + "/.") // Not what only has the name of a folder, such as a pipe.
		if err != nil {
			return nil
		}
		*f = append(*f, openFolder{name[:done+len(part)], next})
		from, done = next, done+len(part)+1
	}
	return from
}

func (f *openFolders) close() {
	for _, one := range *f {
		one.root.Close()
	}
	*f = nil
}
