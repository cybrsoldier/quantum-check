//go:build unix

// SPDX-License-Identifier: Apache-2.0

package code

import (
	"os"
	"syscall"
)

func openInput(root *os.Root, name string) (*os.File, error) {
	// A raced-in FIFO cannot block before the regular-file check.
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
