// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Folders that a system or a package manager fills, and nobody writes their
// own product in. Findings there are listed and do not count unless asked for,
// as in any copied library.
var systemFolders = []string{
	"bin/", "sbin/", "lib/", "lib64/", "usr/bin/", "usr/sbin/", "usr/lib/", "usr/lib64/", "usr/libexec/", "usr/share/", "usr/include/",
	"usr/local/go/", "usr/local/include/", "var/lib/dpkg/", "var/lib/apt/", "var/cache/",
}

// The folders that installed packages of a language have at any depth.
var packageFolders = []string{"/site-packages/", "/dist-packages/", "/gems/", "/.cargo/registry/", "/pkg/mod/", "/.m2/repository/"}

func inSystemFolder(name string) bool {
	if slices.ContainsFunc(systemFolders, func(folder string) bool { return strings.HasPrefix(name, folder) }) {
		return true
	}
	if rest, found := strings.CutPrefix(name, "usr/local/lib/"); found && strings.HasPrefix(rest, "python") {
		return true // The standard library of Python in its official images.
	}
	name = "/" + name
	return slices.ContainsFunc(packageFolders, func(folder string) bool { return strings.Contains(name, folder) })
}

// The places where systems keep the authorities that they trust.
var trustFolders = []string{
	"etc/ssl/", "etc/pki/", "etc/ca-certificates/", "usr/share/ca-certificates/", "usr/local/share/ca-certificates/", "usr/share/pki/", "usr/share/ca-certs/", "usr/lib/ssl/",
}

func trustStore(name string) bool {
	return slices.ContainsFunc(trustFolders, func(folder string) bool { return strings.HasPrefix(name, folder) }) ||
		path.Base(name) == "cacert.pem" && inSystemFolder(name) // Such as the one of certifi.
}

// systemNotes counts what a report on a whole system says in one line.
type systemNotes struct {
	secrets int
	print   map[string]string // The method of each trusted authority, by its fingerprint.
	small   map[string]bool
}

// authority counts the certificate of an authority that the system trusts.
// Any other certificate in the same place is a finding like everywhere.
func (n *systemNotes) authority(name string, item engine.Observation) bool {
	if !item.Authority || !item.SelfSigned || !trustStore(name) {
		return false
	}
	if n.print == nil {
		n.print, n.small = map[string]string{}, map[string]bool{}
	}
	n.print[item.Fingerprint] = item.Algorithm
	if engine.SmallKey(item) {
		n.small[item.Fingerprint] = true
	}
	return true
}

func (s *scanner) systemReport() {
	if s.system.secrets != 0 {
		s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("%d files or folders in system folders have a name that suggests a secret, so they were not opened.", s.system.secrets))
	}
	if len(s.system.print) == 0 {
		return
	}
	methods := map[string]int{}
	for _, method := range s.system.print {
		methods[method]++
	}
	var parts []string
	for _, method := range slices.Sorted(maps.Keys(methods)) {
		parts = append(parts, fmt.Sprintf("%d %s", methods[method], method))
	}
	note := fmt.Sprintf("The system trusts %d certificate authorities (%s). They come with the system and are counted here, not listed as findings.", len(s.system.print), strings.Join(parts, ", "))
	if len(s.system.small) != 0 {
		note += fmt.Sprintf(" %d of them have an RSA key below %d bits.", len(s.system.small), engine.SmallRSABits)
	}
	s.run.Limitations = append(s.run.Limitations, note+" --list-authorities lists each one.")
}
