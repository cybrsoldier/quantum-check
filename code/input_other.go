//go:build !unix

// SPDX-License-Identifier: Apache-2.0

package code

import "os"

func openInput(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
