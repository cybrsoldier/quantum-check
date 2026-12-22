// SPDX-License-Identifier: Apache-2.0

//go:build race

package login

// The race detector makes a program many times slower, so the largest pages
// are smaller there. The tests without it keep the full size.
const pageShare = 10
