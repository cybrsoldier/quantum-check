// SPDX-License-Identifier: Apache-2.0

package container

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Where Debian and Alpine keep the list of what is installed. Distroless
// images have one file for each package in status.d.
const (
	dpkgStatus = "var/lib/dpkg/status"
	dpkgFolder = "var/lib/dpkg/status.d"
)

var apkLists = []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"}

var rpmFolders = []string{"var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"}

func packageList(name string) bool {
	return name == dpkgStatus || path.Dir(name) == dpkgFolder && !strings.HasSuffix(name, ".md5sums") || slices.Contains(apkLists, name)
}

// The packages of cryptographic libraries and of OpenSSH. Others that hold
// cryptography are not named by this list.
var cryptoPackage = regexp.MustCompile(`^(?:openssl|libssl[0-9][0-9.]*(?:t64)?|libcrypto[0-9][0-9.]*|libgcrypt(?:20)?|(?:lib)?gnutls(?:[0-9]+(?:t64)?)?|nss|libnss3|` +
	`libsodium(?:[0-9]+)?|(?:lib)?mbed(?:tls|crypto|x509)[0-9.]*(?:t64)?|(?:lib)?wolfssl[0-9.]*(?:t64)?|liboqs[0-9.]*(?:t64)?|` +
	`openssh(?:-(?:client|server)(?:-(?:common|default|krb5|pam|common-openrc))?|-keygen)?)$`)

// Versions of packages have letters that other lists do not, as in
// 1:9.2p1-2+deb12u3 and 1.1.1w-r1.
var packageVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:_-]{0,69}$`)

const packageReason = "installed system package; whether and how programs use it is unobserved"

// packages lists the cryptographic libraries that the system has installed.
func (r *reader) packages() {
	r.packagesOf(dpkgStatus, func(data []byte) map[string]string { return installed(data, "Package: ", "Version: ", "Status: ") })
	if folder := r.tree.folder(parts(dpkgFolder), 0, false); folder != nil {
		for _, name := range slices.Sorted(maps.Keys(folder.children)) {
			if name = dpkgFolder + "/" + name; packageList(name) {
				r.packagesOf(name, func(data []byte) map[string]string { return installed(data, "Package: ", "Version: ", "") })
			}
		}
	}
	for _, name := range apkLists {
		r.packagesOf(name, func(data []byte) map[string]string { return installed(data, "P:", "V:", "") })
	}
	for _, name := range rpmFolders {
		if folder := r.tree.folder(parts(name), 0, false); folder != nil && len(folder.children) != 0 {
			r.run.Skip("list of installed packages", "the package database of RPM is not read, so the libraries of this system are unknown")
			return
		}
	}
}

func (r *reader) packagesOf(name string, read func([]byte) map[string]string) {
	way := parts(name)
	folder := r.tree.folder(way[:len(way)-1], 0, false)
	if folder == nil {
		return
	}
	file := folder.children[way[len(way)-1]]
	if file == nil || file.folder || file.link != "" || file.other {
		return
	}
	r.run.Coverage.Selected++
	locator := engine.Locator(name, r.options.ShowPaths)
	if file.content == nil && file.size != 0 {
		r.run.Skip(locator, "the list of installed packages could not be read within the limits")
		return
	}
	r.run.Coverage.Checked++
	found := read(file.content)
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if len(r.run.Observations) >= r.options.MaxFindings {
			r.run.Skip(locator, "observation budget reached")
			return
		}
		item := engine.Observation{
			Source: "system_packages", Kind: "CONFIGURED", Confidence: "CONFIRMED", Purpose: "dependency_inventory",
			Package: name, Version: found[name], Relation: "installed", Result: engine.Unknown, Reason: packageReason, Locator: locator,
		}
		item.MatchKey = engine.MatchKey(item, strings.Join(way, "/"), "")
		r.run.Add(item)
	}
}

// installed reads a list of paragraphs with one field on each line, which is
// the form that both systems use.
func installed(data []byte, nameField, versionField, stateField string) map[string]string {
	out := map[string]string{}
	name, version, here := "", "", true
	end := func() {
		if here && cryptoPackage.MatchString(name) {
			if !packageVersion.MatchString(version) {
				version = ""
			}
			out[name] = version
		}
		name, version, here = "", "", true
	}
	for line := range bytes.Lines(data) {
		text := strings.TrimRight(string(line[:min(len(line), 300)]), "\r\n")
		if text == "" {
			end()
			continue
		}
		if value, found := strings.CutPrefix(text, nameField); found {
			name = value
		} else if value, found := strings.CutPrefix(text, versionField); found {
			version = value
		} else if value, found := strings.CutPrefix(text, stateField); found && stateField != "" {
			here = strings.HasSuffix(value, " installed")
		}
	}
	end()
	return out
}
