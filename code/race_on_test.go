// SPDX-License-Identifier: Apache-2.0

//go:build race

package code

// The race detector makes a program many times slower, and a computer of
// GitHub can be slow by itself, so a check gets more time there. The tests
// without the race detector keep the short limit.
const timeFactor = 6
