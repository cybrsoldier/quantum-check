// SPDX-License-Identifier: Apache-2.0

package container

import (
	"bytes"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"time"
)

// files shows the joined tree as the files of a folder. Links, devices and
// files whose content is missing are not in it, because the report has said so.
type files struct{ tree *tree }

func (f files) Open(name string) (fs.File, error) {
	here := f.tree.root
	if name != "." {
		for _, part := range parts(name) {
			if here = here.children[part]; here == nil {
				return nil, fs.ErrNotExist
			}
		}
	}
	if !here.folder {
		if !here.shown() {
			return nil, fs.ErrNotExist
		}
		return &openFile{bytes.NewReader(here.content), info{path.Base(name), here}}, nil
	}
	list := slices.DeleteFunc(slices.Sorted(maps.Keys(here.children)), func(name string) bool { return !here.children[name].shown() })
	return &openFolder{info{path.Base(name), here}, list}, nil
}

func (n *node) shown() bool { return n.folder || n.link == "" && !n.other && n.loaded }

// info is what is known about a file. Its time is that of no layer, since
// nothing needs it.
type info struct {
	name string
	node *node
}

func (i info) Name() string               { return i.name }
func (i info) Size() int64                { return i.node.size }
func (i info) IsDir() bool                { return i.node.folder }
func (i info) ModTime() time.Time         { return time.Time{} }
func (i info) Sys() any                   { return nil }
func (i info) Type() fs.FileMode          { return i.Mode().Type() }
func (i info) Info() (fs.FileInfo, error) { return i, nil }
func (i info) Mode() fs.FileMode {
	if i.node.folder {
		return fs.ModeDir | 0o555
	}
	return 0o444
}

type openFile struct {
	*bytes.Reader
	info info
}

func (f *openFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openFile) Close() error               { return nil }

type openFolder struct {
	info info
	list []string
}

func (f *openFolder) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openFolder) Read([]byte) (int, error)   { return 0, fs.ErrInvalid }
func (f *openFolder) Close() error               { return nil }

func (f *openFolder) ReadDir(count int) ([]fs.DirEntry, error) {
	if count <= 0 || count > len(f.list) {
		if count > 0 && len(f.list) == 0 {
			return nil, io.EOF
		}
		count = len(f.list)
	}
	out := make([]fs.DirEntry, 0, count)
	for _, name := range f.list[:count] {
		out = append(out, info{name, f.info.node.children[name]})
	}
	f.list = f.list[count:]
	return out, nil
}
