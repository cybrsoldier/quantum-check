// SPDX-License-Identifier: Apache-2.0

package computer

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	settingsSSL = "openssl.cnf"
	settingsSSH = "sshd_config"

	reasonGroups = "this list leaves out the new key exchange, so a program that follows it cannot offer it"
	reasonNewest = "this line turns TLS 1.3 off, and the new key exchange needs it"
	newerGroups  = "no list, or one that begins with X25519MLKEM768; both need OpenSSL 3.5 or newer"
	newerVersion = "TLSv1.3, or no such line"
)

// settingsOfOpenSSL asks each openssl for its folder.
func (m *machine) settingsOfOpenSSL(ctx context.Context) []string {
	var folders []string
	for _, one := range m.find(known{name: "openssl", files: []string{"openssl"}}) {
		text, _ := m.output(ctx, one.path, "version", "-d")
		if _, folder, found := strings.Cut(string(text), `"`); found {
			folder, _, _ = strings.Cut(folder, `"`)
			folders = append(folders, filepath.Clean(folder))
		}
	}
	return folders
}

// A setting is a file with settings, and the kind of its lines.
type setting struct{ path, kind string }

// settings reads the settings of OpenSSL and of an SSH server, with the files
// that they include.
func (m *machine) settings(ctx context.Context, folders []string, run *engine.Run) {
	var next []setting
	if own := m.variable("OPENSSL_CONF"); filepath.IsAbs(own) {
		next = append(next, setting{own, settingsSSL})
	}
	server := filepath.Join(m.root, "/etc/ssh")
	if m.system == "windows" {
		server = filepath.Join(m.variable("ProgramData"), "ssh")
	} else {
		folders = append(folders, filepath.Join(m.root, "/etc/ssl"), filepath.Join(m.root, "/etc/pki/tls"))
	}
	for _, folder := range folders {
		next = append(next, setting{filepath.Join(folder, "openssl.cnf"), settingsSSL})
	}
	if filepath.IsAbs(server) {
		next = append(next, setting{filepath.Join(server, "sshd_config"), settingsSSH})
	}
	seen, closed := map[string]bool{}, []string{}
	for ; len(next) != 0; next = next[1:] {
		one := next[0]
		real, err := filepath.EvalSymlinks(one.path)
		if info, wrong := os.Stat(one.path); err != nil || seen[real] || wrong != nil || !info.Mode().IsRegular() {
			continue // It is not there, or it was read under another name.
		}
		seen[real] = true
		data, err := os.ReadFile(one.path)
		if errors.Is(err, fs.ErrPermission) {
			closed = append(closed, m.shown(one.path))
			continue
		}
		run.Coverage.Visited++
		run.Coverage.Selected++
		if err != nil {
			run.Skip(m.shown(one.path), "these settings could not be read")
			continue
		}
		run.Coverage.Checked++
		run.Computer.Settings = append(run.Computer.Settings, m.shown(one.path))
		m.oneSetting(ctx, one, data, run)
		next = append(next, m.included(one, server, data)...)
	}
	if len(closed) != 0 { // Many systems show these only to an administrator, so this is no gap.
		run.Limitations = append(run.Limitations, "Only an administrator can read these settings, so they were not checked: "+strings.Join(closed, ", ")+".")
	}
}

// directive splits a line of settings in its name, in small letters, and what
// follows. A comment has no name.
func directive(line string) (name, value string) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return "", ""
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), ""
	}
	return strings.ToLower(line[:end]), strings.TrimLeft(line[end:], " \t=")
}

// included are the files that a file with settings names (Include in
// sshd_config(5), and .include in config(5)).
func (m *machine) included(from setting, server string, data []byte) []setting {
	var list []setting
	add := func(pattern string) {
		found, _ := filepath.Glob(pattern)
		for _, path := range found {
			list = append(list, setting{path, from.kind})
		}
	}
	for line := range strings.Lines(string(data)) {
		name, value := directive(line)
		switch {
		case from.kind == settingsSSL && name == ".include":
			path, _, _ := strings.Cut(strings.TrimSpace(value), " #")
			if path = strings.Trim(path, `"'`); !filepath.IsAbs(path) {
				continue // It depends on where a program was started.
			}
			path = filepath.Join(m.root, path)
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				add(filepath.Join(path, "*.cnf"))
				add(filepath.Join(path, "*.conf"))
				continue
			}
			add(path)
		case from.kind == settingsSSH && name == "include":
			for _, path := range strings.Fields(value) {
				if strings.HasPrefix(path, "#") {
					break
				}
				path = strings.ReplaceAll(strings.Trim(path, `"`), "__PROGRAMDATA__", m.variable("ProgramData")) // In Windows.
				if filepath.IsAbs(path) {
					add(filepath.Join(m.root, path))
				} else {
					add(filepath.Join(server, path))
				}
			}
		}
	}
	return list
}

// aboutTLS are the names in openssl.cnf that the reader of the other checks
// knows (SSL_CONF_cmd(3)).
var aboutTLS = []string{"minprotocol", "maxprotocol", "cipherstring", "ciphersuites", "groups", "curves"}

// oneSetting lists what a file says about encryption.
func (m *machine) oneSetting(ctx context.Context, one setting, data []byte, run *engine.Run) {
	place := m.shown(one.path)
	if one.kind == settingsSSL {
		// Only the lines about TLS. The file also has examples with a password,
		// which nobody has to read here.
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			name, value := directive(line)
			if !slices.Contains(aboutTLS, name) {
				lines[i] = ""
			} else if item := leavesOut(name, value); item.Reason != "" {
				item.Source, item.Kind, item.Confidence, item.Locator, item.Line = "server_settings", "CONFIGURED", "CONFIRMED", place, i+1
				run.Add(item)
			}
		}
		data = []byte(strings.Join(lines, "\n"))
	}
	apart := engine.NewRun(Mode, Target, run.Build)
	if code.ScanFS(ctx, fstest.MapFS{one.kind: {Data: data}}, code.Defaults(), apart) != nil {
		run.Skip(place, engine.InterruptionReason(ctx, "these settings could not be read"))
		return
	}
	for _, gap := range apart.Coverage.Skipped {
		if gap.Reason != engine.NothingToCheck { // A file can say nothing about encryption.
			run.Skip(place, gap.Reason)
		}
	}
	for _, item := range apart.Observations {
		// That TLS 1.2 is allowed is no question for anybody here.
		if item.Source == "server_settings" && (item.Algorithm != "TLS" || item.Result != engine.Unknown) {
			item.Locator = place
			run.Add(item)
		}
	}
}

// leavesOut finds a line that keeps programs from offering the new key
// exchange, whatever their version is.
func leavesOut(name, value string) engine.Observation {
	value, _, _ = strings.Cut(strings.ToLower(value), "#")
	value = strings.TrimSpace(value)
	switch name {
	case "groups", "curves":
		if value == "" || strings.Contains(value, "mlkem") || strings.Contains(value, "default") || strings.Contains(value, "$") {
			return engine.Observation{}
		}
		item := engine.Observation{Algorithm: "ECC", Purpose: "key_establishment", Result: engine.AtRisk, Reason: reasonGroups, ReplaceWith: newerGroups}
		if strings.Contains(value, "x25519") {
			item.Algorithm = "X25519"
		}
		return item
	case "maxprotocol":
		if value == "tlsv1.2" { // The reader names the older ones.
			return engine.Observation{Algorithm: "TLS", ProtocolVersion: "1.2", Purpose: "protocol_configuration",
				Result: engine.AtRisk, Reason: reasonNewest, ReplaceWith: newerVersion}
		}
	}
	return engine.Observation{}
}
