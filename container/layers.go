// SPDX-License-Identifier: Apache-2.0

package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"path"
	"strings"
)

// A node is a file, a folder or a link in the joined tree.
type node struct {
	children map[string]*node // Of a folder.
	folder   bool
	link     string // Of a symbolic link.
	other    bool   // A device and the like.
	layer    int    // The layer that put it here, or that names this folder.
	cleared  int    // The layer that hid everything below, plus one.
	from     int    // The layer and the entry with the content of a file.
	entry    int
	size     int64
	content  []byte
	loaded   bool
}

// The rules for joining layers are those of the OCI image specification,
// layer.md, "Applying Changesets" and "Whiteouts".
const (
	whiteout = ".wh."
	opaque   = ".wh..wh..opq"
)

// Longer names are none that Linux can have (PATH_MAX).
const longestPath = 4096

// Linux follows this many links in one name (MAXSYMLINKS).
const mostLinks = 40

// Deeper folders than this have no name of allowed length. Links could build
// them.
const deepestFolder = longestPath / 2

var (
	errUnpack = errors.New("the layer is packed with zstd, which this program cannot unpack; save the image with gzip layers")
	errBytes  = errors.New("the size limit for unpacked layers was reached")
	errCount  = errors.New("the limit for files in layers was reached")
)

type tree struct {
	root    *node
	entries int // Read in all layers, and folders made on the way.
	names   int // Bytes of all names.
	links   int // Symbolic links in the result.
	unsafe  int // Entries whose name leads out of the image or in circles.
	lost    int // Hard links to a file that is not there.
}

func newTree() *tree { return &tree{root: &node{folder: true}} }

func parts(name string) []string {
	name = path.Clean("/" + name)[1:]
	if name == "" {
		return nil
	}
	return strings.Split(name, "/")
}

// folder walks to a folder and follows links on the way, which never lead
// above the top of the image. With make it puts missing folders there.
func (t *tree) folder(way []string, layer int, make bool) *node {
	var above []*node
	here, links := t.root, 0
	for len(way) != 0 {
		name := way[0]
		way = way[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if n := len(above); n != 0 {
				here, above = above[n-1], above[:n-1]
			}
			continue
		}
		next := here.children[name]
		if next != nil && next.link != "" {
			if links++; links > mostLinks || len(next.link) > longestPath {
				return nil
			}
			if strings.HasPrefix(next.link, "/") {
				here, above = t.root, nil
			}
			way = append(strings.Split(next.link, "/"), way...)
			continue
		}
		if next == nil || !next.folder {
			if !make {
				return nil
			}
			if len(above) == deepestFolder {
				return nil
			}
			next = &node{folder: true, layer: layer}
			here.put(name, next)
			t.entries++ // One name can ask for many folders.
			t.names += len(name)
		}
		above, here = append(above, here), next
	}
	return here
}

func (n *node) put(name string, child *node) {
	if n.children == nil {
		n.children = map[string]*node{}
	}
	n.children[name] = child
}

// hide takes away what lower layers put into a folder.
func (n *node) hide(layer int) {
	if n.cleared == layer+1 {
		return // What is here now is from this layer.
	}
	n.cleared = layer + 1
	for name, child := range n.children {
		if child.hidden(layer) {
			delete(n.children, name)
		}
	}
}

func (n *node) hidden(layer int) bool {
	if n.folder {
		n.hide(layer)
		return n.layer < layer && len(n.children) == 0
	}
	return n.layer < layer
}

// apply adds one entry of a layer.
func (t *tree) apply(header *tar.Header, layer, entry int) {
	t.entries++
	if len(header.Name) > longestPath || len(header.Linkname) > longestPath {
		t.unsafe++
		return
	}
	for part := range strings.SplitSeq(header.Name, "/") {
		if part == ".." {
			t.unsafe++
			return
		}
	}
	way := parts(header.Name)
	if len(way) == 0 {
		return // The top folder itself.
	}
	base := way[len(way)-1]
	if hides := strings.HasPrefix(base, whiteout); hides {
		parent := t.folder(way[:len(way)-1], layer, false)
		switch name := base[len(whiteout):]; {
		case parent == nil || name == "":
		case base == opaque:
			parent.hide(layer)
		default:
			if child := parent.children[name]; child != nil && child.hidden(layer) {
				delete(parent.children, name)
			}
		}
		return
	}
	made := &node{layer: layer, from: layer, entry: entry, size: header.Size}
	switch header.Typeflag {
	case tar.TypeReg, tar.TypeGNUSparse:
	case tar.TypeDir:
		made.folder = true
	case tar.TypeSymlink:
		made.link = header.Linkname
		if made.link == "" {
			made.link = "."
		}
	case tar.TypeLink:
		target := parts(header.Linkname)
		var file *node
		if len(target) != 0 {
			if folder := t.folder(target[:len(target)-1], layer, false); folder != nil {
				file = folder.children[target[len(target)-1]]
			}
		}
		if file == nil || file.folder {
			t.lost++
			return
		}
		same := *file
		same.layer = layer
		made = &same
	default:
		made.other = true
	}
	parent := t.folder(way[:len(way)-1], layer, true)
	if parent == nil {
		t.unsafe++
		return
	}
	if known := parent.children[base]; known != nil && known.folder && made.folder {
		known.layer = layer
		return
	}
	t.names += len(base) + len(made.link)
	parent.put(base, made)
}

// walk calls see for every file, with its name from the top.
func (n *node) walk(name string, see func(name string, file *node)) {
	for base, child := range n.children {
		child.walk(path.Join(name, base), see)
	}
	if !n.folder {
		see(name, n)
	}
}

// layerReader unpacks one layer and counts what it gives against the limit.
type layerReader struct {
	input io.Reader
	left  *int64
	hit   bool
}

func (r *layerReader) Read(data []byte) (int, error) {
	if *r.left <= 0 {
		r.hit = true
		return 0, errBytes
	}
	n, err := r.input.Read(data[:min(int64(len(data)), *r.left)])
	*r.left -= int64(n)
	return n, err
}

// errDigest says that a layer is not the one that the image names.
var errDigest = errors.New("the content of the layer does not match its digest")

// readLayer gives every entry of a layer to see, in order. With check, it
// also compares the digest in the name of the blob, for which the rest of the
// blob is read too.
func readLayer(ctx context.Context, from box, name string, left *int64, check bool, see func(header *tar.Header, content io.Reader) error) error {
	file, err := from.open(ctx, name)
	if err != nil {
		return errors.New("the layer is not in the file")
	}
	defer file.Close()
	var digest hash.Hash
	want, named := strings.CutPrefix(name, "blobs/sha256/")
	raw := io.Reader(stopReader{ctx, file})
	if check && named {
		digest = sha256.New()
		raw = io.TeeReader(raw, digest)
	}
	packed := bufio.NewReaderSize(raw, 64<<10)
	start, _ := packed.Peek(4)
	plain := io.Reader(packed)
	switch {
	case bytes.HasPrefix(start, gzipMark):
		unpacked, err := gzip.NewReader(packed)
		if err != nil {
			return errors.New("the layer could not be unpacked")
		}
		plain = unpacked
	case bytes.Equal(start, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return errUnpack
	}
	limited := &layerReader{input: plain, left: left}
	archive := tar.NewReader(limited)
	for {
		header, err := archive.Next()
		switch {
		case err == io.EOF:
			if digest == nil {
				return nil
			}
			if _, err := io.Copy(io.Discard, packed); err != nil {
				return cause(ctx, limited, err)
			}
			if hex.EncodeToString(digest.Sum(nil)) != want {
				return errDigest
			}
			return nil
		case err != nil:
			return cause(ctx, limited, err)
		}
		if err := see(header, archive); err != nil {
			return cause(ctx, limited, err)
		}
	}
}

func cause(ctx context.Context, reader *layerReader, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case reader.hit:
		return errBytes
	case errors.Is(err, errCount), errors.Is(err, errEnough):
		return err
	}
	return errors.New("the layer is damaged or cut off")
}

// errEnough ends a pass when everything that is needed was read.
var errEnough = errors.New("nothing more to read")
