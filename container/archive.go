// SPDX-License-Identifier: Apache-2.0

// Package container reads a container image that is saved as a file or a folder.
// It joins the layers as the image says, in memory. It runs nothing from the
// image and writes nothing of it to the disk.
package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Limits bound the work. Reaching one leaves a gap in the report.
type Limits struct {
	MaxBytes   int64 // Read in one pass over the layers, after unpacking.
	MaxEntries int   // Files, folders and links in all layers.
}

func DefaultLimits() Limits {
	return Limits{MaxBytes: 64 << 30, MaxEntries: 1_000_000}
}

// The limit for entries is about the files in the layers. The saved file around
// them may always have this many.
const leastBlobs = 10_000

// Errors about the file itself, before anything in it was read.
var (
	ErrUnreadable = errors.New("could not open the image")
	ErrTooLarge   = errors.New("a limit was reached before the list of the image; a larger --max-image-bytes or --max-image-entries reads more")
	ErrNoImage    = errors.New("this is no saved container image; make one with docker save --output image.tar <name>")
)

// The lists of an image are short. A longer one is not read into memory.
const longestList = 16 << 20

// A saved image is a box of named blobs: a folder, or a tar file.
type box interface {
	open(ctx context.Context, name string) (io.ReadCloser, error)
	has(name string) bool
	close()
}

type folderBox struct{ root *os.Root }

func (b folderBox) open(_ context.Context, name string) (io.ReadCloser, error) {
	if !b.has(name) {
		return nil, fs.ErrNotExist
	}
	return b.root.Open(name)
}

func (b folderBox) has(name string) bool {
	info, err := b.root.Stat(name)
	return err == nil && info.Mode().IsRegular()
}

func (b folderBox) close() { b.root.Close() }

// A tarBox knows where each blob starts. A compressed archive has no such
// places, so there the start is counted from the beginning after unpacking.
type tarBox struct {
	file       *os.File
	compressed bool
	cut        bool // A limit ended the list of blobs early.
	blobs      map[string]span
}

type span struct{ start, size int64 }

type counter struct {
	input io.Reader
	read  int64
}

func (c *counter) Read(data []byte) (int, error) {
	n, err := c.input.Read(data)
	c.read += int64(n)
	return n, err
}

// stopReader ends with the time of the check.
type stopReader struct {
	ctx   context.Context
	input io.Reader
}

func (r stopReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(data)
}

var gzipMark = []byte{0x1f, 0x8b}

func openTar(ctx context.Context, file *os.File, limits Limits) (*tarBox, error) {
	start := make([]byte, 2)
	if _, err := io.ReadFull(file, start); err != nil {
		return nil, ErrNoImage
	}
	out := &tarBox{file: file, compressed: bytes.Equal(start, gzipMark), blobs: map[string]span{}}
	count := &counter{}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, ErrUnreadable
	}
	input := io.Reader(file) // The reader of tar skips a blob in a file without reading it.
	if out.compressed {
		unpacked, err := gzip.NewReader(stopReader{ctx, file})
		if err != nil {
			return nil, ErrNoImage
		}
		count.input = io.LimitReader(unpacked, limits.MaxBytes)
		input = count
	}
	links := map[string]string{}
	archive := tar.NewReader(input)
	for entries := 0; ; entries++ {
		if entries >= max(limits.MaxEntries, leastBlobs) {
			out.cut = true
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if count.read >= limits.MaxBytes {
				out.cut = true
				break
			}
			if len(out.blobs) == 0 {
				return nil, ErrNoImage
			}
			break // A cut archive. The layers that are missing become gaps.
		}
		name := path.Clean("/" + header.Name)[1:]
		switch header.Typeflag {
		case tar.TypeReg:
			at := count.read
			if !out.compressed {
				if at, err = file.Seek(0, io.SeekCurrent); err != nil {
					return nil, ErrUnreadable
				}
			}
			out.blobs[name] = span{at, header.Size}
		case tar.TypeSymlink: // Older versions of Docker save a layer once and link to it.
			links[name] = path.Join("/", path.Dir(name), header.Linkname)[1:]
		case tar.TypeLink:
			links[name] = path.Clean("/" + header.Linkname)[1:]
		}
	}
	for name, target := range links {
		if blob, found := out.blobs[target]; found {
			out.blobs[name] = blob
		}
	}
	return out, nil
}

func (b *tarBox) has(name string) bool { _, found := b.blobs[name]; return found }

func (b *tarBox) close() { b.file.Close() }

func (b *tarBox) open(ctx context.Context, name string) (io.ReadCloser, error) {
	blob, found := b.blobs[name]
	if !found {
		return nil, fs.ErrNotExist
	}
	if !b.compressed {
		return io.NopCloser(io.NewSectionReader(b.file, blob.start, blob.size)), nil
	}
	unpacked, err := gzip.NewReader(bufio.NewReader(io.NewSectionReader(b.file, 0, 1<<62)))
	if err != nil {
		return nil, err
	}
	return &later{ctx: ctx, input: unpacked, skip: blob.start, left: blob.size}, nil
}

// later skips to its blob with the first read, and sees a stop on the way.
type later struct {
	ctx        context.Context
	input      io.Reader
	skip, left int64
}

func (l *later) Read(data []byte) (int, error) {
	for l.skip > 0 {
		if err := l.ctx.Err(); err != nil {
			return 0, err
		}
		skipped, err := io.CopyN(io.Discard, l.input, min(l.skip, 1<<20))
		if l.skip -= skipped; err != nil {
			return 0, err
		}
	}
	if l.left == 0 {
		return 0, io.EOF
	}
	n, err := l.input.Read(data[:min(int64(len(data)), l.left)])
	l.left -= int64(n)
	return n, err
}

func (*later) Close() error { return nil }

// readList reads a list of the image. changed says that its digest is another
// one than the name of the blob says.
func readList(ctx context.Context, from box, name string, into any) (changed bool, err error) {
	file, err := from.open(ctx, name)
	if err != nil {
		return false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(stopReader{ctx, file}, longestList+1))
	if err != nil {
		return false, err
	}
	if len(data) > longestList {
		return false, errors.New("the list is too long")
	}
	if want, named := strings.CutPrefix(name, "blobs/sha256/"); named {
		digest := sha256.Sum256(data)
		changed = hex.EncodeToString(digest[:]) != want
	}
	return changed, json.Unmarshal(data, into)
}

// A picture is one image of the file: its names and its layers, lowest first.
type picture struct {
	names    []string
	platform string
	layers   []string // Names in the box.
}

func (p picture) String() string {
	parts := slices.Clone(p.names)
	if p.platform != "" {
		parts = append(parts, p.platform)
	}
	if len(parts) == 0 {
		return "an image without a name"
	}
	return strings.Join(parts, " ")
}

func (p picture) is(choice string) bool {
	return choice == p.platform || slices.ContainsFunc(p.names, func(name string) bool {
		_, tag, _ := strings.Cut(name[strings.LastIndexByte(name, '/')+1:], ":")
		if tag == choice {
			return true
		}
		// Docker leaves out the place where its own images are.
		for _, short := range []string{name, strings.TrimPrefix(name, "docker.io/"), strings.TrimPrefix(name, "docker.io/library/")} {
			if short == choice || short == choice+":latest" {
				return true
			}
		}
		return false
	})
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform"`
}

var digestName = regexp.MustCompile(`^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[A-Za-z0-9=_-]+$`)

// blob is where a layout keeps the content with a digest.
func blob(digest string) string {
	if !digestName.MatchString(digest) {
		return ""
	}
	kind, value, _ := strings.Cut(digest, ":")
	return "blobs/" + kind + "/" + value
}

// More lists inside lists than this are no image that a tool makes.
const deepestIndex = 4

// pictures lists the images. missing counts those whose list is not in the
// file, as when only one platform was saved, and changed those whose list does
// not match its digest.
func pictures(ctx context.Context, from box) (found []picture, missing, changed int, err error) {
	var saved []struct {
		RepoTags []string
		Layers   []string
	}
	if from.has("manifest.json") {
		if _, err := readList(ctx, from, "manifest.json", &saved); err != nil {
			saved = nil
		}
	}
	if len(saved) != 0 {
		for _, one := range saved {
			image := picture{names: plain(one.RepoTags)}
			for _, layer := range one.Layers {
				image.layers = append(image.layers, path.Clean("/" + layer)[1:])
			}
			found = append(found, image)
		}
		return found, 0, 0, nil
	}
	if !from.has("index.json") {
		return nil, 0, 0, ErrNoImage
	}
	seen := map[string]bool{}
	var walk func(list string, names []string, depth int) error
	walk = func(list string, names []string, depth int) error {
		var index struct {
			Manifests []descriptor `json:"manifests"`
			Layers    []descriptor `json:"layers"`
		}
		other, err := readList(ctx, from, list, &index)
		if other {
			changed++
		}
		if err != nil {
			return err
		}
		if len(index.Layers) != 0 {
			image := picture{names: names}
			for _, layer := range index.Layers {
				image.layers = append(image.layers, blob(layer.Digest))
			}
			found = append(found, image)
			return nil
		}
		for _, next := range index.Manifests {
			name := blob(next.Digest)
			if next.Annotations["vnd.docker.reference.type"] != "" || name != "" && seen[name] {
				continue // A record about another image, or the same one again.
			}
			seen[name] = true
			if name == "" || depth == deepestIndex || !from.has(name) {
				missing++
				continue
			}
			names := names
			for _, key := range []string{"io.containerd.image.name", "org.opencontainers.image.ref.name"} {
				if len(names) == 0 {
					names = plain([]string{next.Annotations[key]})
				}
			}
			before, intact := len(found), changed
			if walk(name, names, depth+1) != nil && changed == intact {
				missing++
			}
			if next.Platform != nil && len(found) == before+1 && found[before].platform == "" {
				platform := strings.Trim(next.Platform.OS+"/"+next.Platform.Architecture+"/"+next.Platform.Variant, "/")
				found[before].platform = strings.Join(plain([]string{platform}), "")
			}
		}
		return nil
	}
	if err := walk("index.json", nil, 0); err != nil {
		return nil, 0, 0, ErrNoImage
	}
	if len(found) == 0 {
		return nil, missing, changed, fmt.Errorf("the image has no list of layers: %w", ErrNoImage)
	}
	return found, missing, changed, nil
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,254}$`)

// plain keeps the names that can be shown in a report as they are.
func plain(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !plainName.MatchString(name) })
}
