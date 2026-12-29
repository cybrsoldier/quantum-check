// SPDX-License-Identifier: Apache-2.0

package code

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The folders around a file stay open for the next one. What can be read is the
// same as from the top.
func TestFoldersStayOpen(t *testing.T) {
	top := t.TempDir()
	inside := filepath.Join(top, "inside")
	for name, text := range map[string]string{
		"inside/a/one.txt": "one", "inside/a/b/c/two.txt": "two", "inside/ab/three.txt": "three", "inside/four.txt": "four", "outside/five.txt": "five",
	} {
		if err := os.MkdirAll(filepath.Join(top, filepath.Dir(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(top, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	links := true
	for name, target := range map[string]string{"a/beside": "../ab", "a/away": "../../outside", "a/file.txt": "../four.txt"} {
		links = os.Symlink(filepath.FromSlash(target), filepath.Join(inside, name)) == nil && links // Windows can forbid it.
	}
	root, err := os.OpenRoot(inside)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var folders openFolders
	defer folders.close()
	for _, one := range []struct {
		name, want string
		open       int // Folders that are open afterwards.
		link       bool
	}{
		{"a/one.txt", "one", 1, false},
		{"a/b/c/two.txt", "two", 3, false},
		{"a/one.txt", "one", 1, false},
		{"ab/three.txt", "three", 1, false}, // The name of a begins it, but it is another folder.
		{"four.txt", "four", 1, false},
		{"a/b/c/two.txt", "two", 3, false},
		{"a/b/none/two.txt", "", 2, false},
		{"a/one.txt/two.txt", "", 1, false},
		{"../outside/five.txt", "", 1, false},
		{"a/../four.txt", "four", 1, false},
		{"a/file.txt", "four", 1, true},
		{"a/beside/three.txt", "three", 1, true},
		{"a/away/five.txt", "", 1, true},
	} {
		if one.link && !links {
			continue
		}
		text := ""
		if file, err := folders.open(root, one.name); err == nil {
			content, err := io.ReadAll(file)
			if text = string(content); err != nil {
				t.Error(one.name, err)
			}
			file.Close()
		}
		if text != one.want || len(folders) != one.open {
			t.Errorf("%s: %q with %d open folders, want %q with %d", one.name, text, len(folders), one.want, one.open)
		}
	}
	if folders.close(); len(folders) != 0 {
		t.Error("folders stay open")
	}
}
