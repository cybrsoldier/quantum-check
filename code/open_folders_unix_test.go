// SPDX-License-Identifier: Apache-2.0

//go:build unix

package code

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe in the place of a folder must not stop the check.
func TestPipeInsteadOfAFolder(t *testing.T) {
	folder := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(folder, "pipe"), 0o600); err != nil {
		t.Skip(err)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() {
		var folders openFolders
		defer folders.close()
		_, err := folders.open(root, "pipe/keys.py")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a file in a pipe")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the check waits for the pipe")
	}
}
