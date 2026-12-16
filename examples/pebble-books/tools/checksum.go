// Package tools belongs to the made up shop in this example.
package tools

import "crypto/sha256"

// Checksum names a backup file.
func Checksum(backup []byte) [32]byte { return sha256.Sum256(backup) }
