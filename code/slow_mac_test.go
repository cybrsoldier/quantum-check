// SPDX-License-Identifier: Apache-2.0

//go:build !race && darwin && amd64

package code

// The Macs of GitHub with an Intel processor can be twenty times slower than a
// usual computer. All others keep the short limit.
const timeFactor = 4
