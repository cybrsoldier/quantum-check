// SPDX-License-Identifier: Apache-2.0

package container

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

// DefaultTimeout is for the whole check. Layers are read twice.
const DefaultTimeout = 10 * time.Minute

// ProgramBytes is the total that is read when programs are read too. They are
// held in memory, and only as much of it as there is.
const ProgramBytes = 4 << 30

// Defaults are the options of a folder check with room for a whole system.
func Defaults() code.Options {
	options := code.Defaults()
	options.MaxEntries = DefaultLimits().MaxEntries
	options.MaxDepth = 100
	options.MaxFindings = 100_000
	options.System = true
	return options
}

// A ChoiceError says that no image in the file has the wanted name.
type ChoiceError struct{ Images []string }

func (e ChoiceError) Error() string {
	return "no image in the file has this name, tag or platform; it has: " + strings.Join(e.Images, "; ")
}

// The names of all files in an image together. More is an attack on the memory.
const mostNames = 512 << 20

// Scan checks a saved image: a file from docker save, or a folder or a tar
// file in the OCI layout. choice picks an image by its name, tag or platform
// when there are several, and the first one is checked without it. The notes
// can hold names of images, so they are for the person and not for the report.
func Scan(ctx context.Context, place, choice string, limits Limits, options code.Options, run *engine.Run) (notes []string, err error) {
	if limits.MaxBytes <= 0 || limits.MaxEntries <= 0 || !options.Valid() {
		return nil, errors.New("invalid image limits")
	}
	run.Budgets["image_bytes"], run.Budgets["image_entries"] = limits.MaxBytes, int64(limits.MaxEntries)
	from, err := openBox(ctx, place, limits)
	if ctx.Err() != nil {
		run.Skip(wholeImage, engine.InterruptionReason(ctx, deadline))
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer from.close()
	found, missing, changed, err := pictures(ctx, from)
	if ctx.Err() != nil {
		run.Skip(wholeImage, engine.InterruptionReason(ctx, deadline))
		return nil, nil
	}
	if archive, saved := from.(*tarBox); err != nil && saved && archive.cut {
		return nil, ErrTooLarge
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, one := range found {
		names = append(names, one.String())
	}
	at := 0
	if choice != "" {
		if at = slices.IndexFunc(found, func(one picture) bool { return one.is(choice) }); at < 0 {
			return nil, ChoiceError{names}
		}
	} else if len(found) > 1 {
		run.Skip("other images in the file", fmt.Sprintf("the file holds %d images and only the first was checked; choose another with --select", len(found)))
		notes = append(notes, "The file holds these images, and the first was checked: "+strings.Join(names, "; "))
	}
	if missing != 0 {
		run.Limitations = append(run.Limitations, fmt.Sprintf("The file names %d more images, such as those for other platforms, whose content is not in it.", missing))
	}

	if changed != 0 {
		run.Skip(fmt.Sprintf("%d lists of the image", changed), "the content does not match its digest, so somebody or something changed it")
	}
	options.NoIgnoreFile = true

	scan := reader{ctx: ctx, from: from, limits: limits, options: options, run: run, tree: newTree(), layers: found[at].layers}
	scan.join()
	scan.load()
	run.Limitations = append(run.Limitations,
		fmt.Sprintf("The image was read from its %d layers and was not started.", len(scan.layers))+unopened(options),
		"Findings in folders of the system and of installed packages are listed and do not count, as with any copied library. --include-vendored counts them.")
	scan.notes()
	scan.packages()
	return notes, code.ScanFS(ctx, files{scan.tree}, options, run)
}

func unopened(options code.Options) string {
	if options.Programs {
		return ""
	}
	return " Compiled programs, Java archives (.jar) and other packed files in it are not opened. --programs opens them."
}

const (
	wholeImage = "container image"
	deadline   = "scan deadline reached while reading the layers"
)

func openBox(ctx context.Context, place string, limits Limits) (box, error) {
	info, err := os.Stat(place)
	if err != nil {
		return nil, ErrUnreadable
	}
	if info.IsDir() {
		root, err := os.OpenRoot(place)
		if err != nil {
			return nil, ErrUnreadable
		}
		return folderBox{root}, nil
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNoImage
	}
	file, err := os.Open(place)
	if err != nil {
		return nil, ErrUnreadable
	}
	out, err := openTar(ctx, file, limits)
	if err != nil {
		file.Close()
		return nil, err
	}
	return out, nil
}

type reader struct {
	ctx     context.Context
	from    box
	limits  Limits
	options code.Options
	run     *engine.Run
	tree    *tree
	layers  []string
	unread  int // Files that were wanted and not read.
}

func (r *reader) layer(i int) string { return fmt.Sprintf("layer %d of %d", i+1, len(r.layers)) }

// join reads the names in all layers and puts them into one tree.
func (r *reader) join() {
	left, absent := r.limits.MaxBytes, 0
	defer func() {
		if absent != 0 {
			r.run.Skip(fmt.Sprintf("%d of %d layers", absent, len(r.layers)), "they are not in the file")
		}
	}()
	for i, name := range r.layers {
		if !r.from.has(name) {
			absent++
			continue
		}
		entry := -1
		err := readLayer(r.ctx, r.from, name, &left, true, func(header *tar.Header, _ io.Reader) error {
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			if r.tree.entries >= r.limits.MaxEntries || r.tree.names >= mostNames {
				return errCount
			}
			entry++
			r.tree.apply(header, i, entry)
			return nil
		})
		switch {
		case err == nil:
		case r.ctx.Err() != nil:
			r.run.Skip(wholeImage, engine.InterruptionReason(r.ctx, deadline))
			return
		case errors.Is(err, errBytes), errors.Is(err, errCount):
			r.run.Skip(r.layer(i), err.Error()+", so the rest of this layer and later layers were not read")
			return
		default:
			r.run.Skip(r.layer(i), err.Error())
		}
	}
}

// load reads the content of the files that the check looks at.
func (r *reader) load() {
	wanted := make([]map[int][]*node, len(r.layers))
	maybe := map[*node]bool{} // Only their first bytes say if they are programs.
	r.tree.root.walk("", func(name string, file *node) {
		switch {
		case file.link != "":
			r.tree.links++
		case file.other || file.size > r.options.SizeLimit(name) || !packageList(name) && !code.Reads(name, r.options) && !code.MaybeProgram(name, r.options):
			file.loaded = true // Nobody reads it, or the check says that it is too large.
		default:
			if wanted[file.from] == nil {
				wanted[file.from] = map[int][]*node{}
			}
			maybe[file] = !packageList(name) && !code.Reads(name, r.options)
			wanted[file.from][file.entry] = append(wanted[file.from][file.entry], file)
		}
	})
	left, room := r.limits.MaxBytes, r.options.MaxTotalBytes
	spare := room // What programs can use, so that they take no room from other files.
	for _, files := range wanted {
		for _, list := range files {
			if !maybe[list[0]] {
				spare -= list[0].size
			}
		}
	}
	full, skipped := false, false
	for i, files := range wanted {
		if len(files) == 0 || full {
			continue
		}
		entry, open := -1, len(files)
		readLayer(r.ctx, r.from, r.layers[i], &left, false, func(_ *tar.Header, content io.Reader) error {
			entry++
			list := files[entry]
			if list == nil {
				return nil
			}
			size := list[0].size
			if maybe[list[0]] {
				head := make([]byte, min(size, 4))
				if _, err := io.ReadFull(content, head); err != nil {
					return err
				}
				if !code.Program(head) {
					for _, file := range list {
						file.loaded = true
					}
					if open--; open == 0 {
						return errEnough
					}
					return nil
				}
				content = io.MultiReader(bytes.NewReader(head), content)
			}
			if maybe[list[0]] {
				if size > spare {
					skipped = true
					if open--; open == 0 {
						return errEnough
					}
					return nil
				}
				spare -= size
			}
			if size > room {
				full = true
				return errEnough
			}
			data := make([]byte, size)
			if _, err := io.ReadFull(content, data); err != nil {
				return err
			}
			room -= size
			for _, file := range list {
				file.content, file.loaded = data, true
			}
			if open--; open == 0 {
				return errEnough
			}
			return nil
		})
	}
	for _, files := range wanted {
		for _, list := range files {
			for _, file := range list {
				if !file.loaded {
					r.unread++
				}
			}
		}
	}
	if r.unread != 0 {
		why := "could not be read from their layer"
		switch {
		case r.ctx.Err() != nil:
			why = engine.InterruptionReason(r.ctx, deadline)
		case full, skipped:
			why = "total read budget reached; a larger --max-total-bytes reads more"
		case left <= 0:
			why = errBytes.Error()
		}
		r.run.Skip(fmt.Sprintf("%d files", r.unread), why)
	}
}

func (r *reader) notes() {
	if r.tree.links != 0 {
		r.run.Limitations = append(r.run.Limitations, fmt.Sprintf("%d links were not followed. A file that one points to is checked in its own place.", r.tree.links))
	}
	if r.tree.unsafe != 0 {
		r.run.Skip(fmt.Sprintf("%d names in the layers", r.tree.unsafe), "the name leads out of the image, in circles or is too long, so it was left out")
	}
	if r.tree.lost != 0 {
		r.run.Skip(fmt.Sprintf("%d hard links in the layers", r.tree.lost), "the file that the link stands for is not in the image")
	}
}
