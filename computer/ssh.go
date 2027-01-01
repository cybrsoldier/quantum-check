// SPDX-License-Identifier: Apache-2.0

package computer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/watch"
	"github.com/cybrsoldier/quantum-check/web"
)

const (
	reasonOwnKey     = "a key of your own that proves who you are; it cannot be recorded today and broken later, so key exchange comes first"
	reasonAllowedKey = "a key that may sign in to this computer; it cannot be recorded today and broken later, so key exchange comes first"
	reasonWeakKey    = "a key of this kind is weak today; make a new one with ssh-keygen -t ecdsa -b 384, and take the old one away from the servers"
	newerKey         = "ssh-mldsa44-ed25519, which OpenSSH has from version 10.6 on, where the other side knows it too"
	reasonOtherKey   = "a key of a kind that this version does not know"
)

// secureShell asks each SSH program for its settings. It connects to nobody.
func (m *machine) secureShell(ctx context.Context, run *engine.Run) {
	for i, one := range m.find(sshProgram) {
		out := m.describe(&one, "ssh")
		out.LaterPath = i != 0
		text, err := m.output(ctx, one.path, "-G", "127.0.0.1")
		var names []string
		for line := range strings.Lines(string(text)) {
			if list, found := strings.CutPrefix(strings.ToLower(line), "kexalgorithms "); found {
				names = strings.Split(strings.TrimSpace(list), ",")
			}
		}
		offer, unnamed := watch.SSHOffer(names)
		if err != nil || unnamed != nil {
			switch out.Result, out.Reason = engine.Unknown, silentSSH; {
			case ctx.Err() != nil:
				out.Reason = engine.InterruptionReason(ctx, silentEnd)
			case errors.Is(err, watch.ErrLate):
				out.Reason = silentLateSSH
			}
			m.add(run, *out, engine.Observation{})
			continue
		}
		m.add(run, *out, fill(out, offer))
	}
}

// A sshKey is the public half of a key.
type sshKey struct {
	place string
	name  string // Its file or its server.
	item  engine.Observation
}

// keys lists the keys for SSH of the person who asks. Only files whose name
// says that they hold public halves are opened.
func (m *machine) keys(options Options, run *engine.Run) {
	folder := filepath.Join(m.home, ".ssh")
	entries, err := os.ReadDir(folder)
	if m.home == "" || errors.Is(err, fs.ErrNotExist) {
		entries, err = nil, nil
	}
	if err != nil {
		run.Skip(m.shown(folder), "this folder could not be read")
	}
	var all []sshKey
	read := func(place, path string) {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		run.Coverage.Visited++
		run.Coverage.Selected++
		if err != nil {
			run.Skip(place, "a file with public keys could not be read")
			return
		}
		run.Coverage.Checked++
		all = append(all, publicKeys(place, filepath.Base(path), data)...)
	}
	closed := 0
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(folder, name)
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		switch {
		case strings.HasSuffix(name, ".pub"):
			read(engine.KeysOwn, path)
		case name == "authorized_keys", name == "authorized_keys2":
			read(engine.KeysAllowed, path)
		case name == "known_hosts", name == "known_hosts2":
			read(engine.KeysServers, path)
		case mayBePrivate(name) && !slices.ContainsFunc(entries, func(other fs.DirEntry) bool { return other.Name() == name+".pub" }):
			closed++
		}
	}
	if m.system != "windows" {
		read(engine.KeysServers, filepath.Join(m.root, "/etc/ssh/ssh_known_hosts"))
	}
	if closed != 0 {
		run.Limitations = append(run.Limitations, fmt.Sprintf("Files in the folder .ssh that can be a private key without its public half beside it: %d. They were not opened, so this report does not say which kind they are.", closed))
	}
	numbers := map[string]int{}
	for _, key := range all {
		at := slices.IndexFunc(run.Computer.Keys, func(one engine.ComputerKeys) bool {
			return one.Place == key.place && one.Algorithm == key.item.Algorithm && one.Parameter == key.item.Parameter && one.Bits == key.item.Bits
		})
		if at < 0 {
			at = len(run.Computer.Keys)
			run.Computer.Keys = append(run.Computer.Keys, engine.ComputerKeys{Place: key.place, Algorithm: key.item.Algorithm, Parameter: key.item.Parameter, Bits: key.item.Bits})
		}
		same := &run.Computer.Keys[at]
		same.Count++
		if options.ShowNames && !slices.Contains(same.Names, key.name) {
			same.Names = append(same.Names, key.name)
		}
		if key.place != engine.KeysServers { // Only the people there can change those.
			numbers[key.place]++
			m.addKey(run, key, numbers[key.place], options.ShowNames)
		}
	}
	order := []string{engine.KeysOwn, engine.KeysAllowed, engine.KeysServers}
	slices.SortStableFunc(run.Computer.Keys, func(a, b engine.ComputerKeys) int {
		return cmp.Or(slices.Index(order, a.Place)-slices.Index(order, b.Place), b.Count-a.Count)
	})
}

func (m *machine) addKey(run *engine.Run, key sshKey, number int, show bool) {
	item := key.item
	item.Source, item.Kind, item.Confidence, item.Purpose = "ssh_key", "OBSERVED", "CONFIRMED", "signature"
	item.Locator = fmt.Sprintf("own key %d", number)
	if key.place == engine.KeysAllowed {
		item.Locator = fmt.Sprintf("key %d that may sign in here", number)
	}
	if show {
		item.Locator += " · " + key.name
	}
	switch {
	case item.Algorithm == "":
		item.Result, item.Reason = engine.Unknown, reasonOtherKey
	case engine.NewMethod(item.Algorithm):
		item.Result, item.Reason = engine.Ready, "a post quantum key that proves who you are"
	default:
		item.Result, item.Reason, item.ReplaceWith = engine.AtRisk, reasonOwnKey, newerKey
		if key.place == engine.KeysAllowed {
			item.Reason = reasonAllowedKey
		}
		if engine.WeakKey(item) {
			item.Reason, item.ReplaceWith, item.Fix = reasonWeakKey, "a new key on P-384, which ssh-keygen -t ecdsa -b 384 makes", "small-keys"
		}
	}
	run.Add(item)
}

// mayBePrivate says if a file in the folder of SSH can be a private key. Files
// that SSH keeps for something else are none.
func mayBePrivate(name string) bool {
	lower := strings.ToLower(name)
	for _, other := range []string{"known_hosts", "authorized_keys", "config", ".old", ".bak", "allowed_signers", "ssh-copy-id"} {
		if strings.Contains(lower, other) {
			return false
		}
	}
	return !strings.HasPrefix(name, ".") && lower != "environment" && lower != "rc"
}

// publicKeys reads the lines of a file with public keys. Options, or the names
// of servers, can come before the kind of a key (sshd(8), in the parts about
// authorized_keys and ssh_known_hosts).
func publicKeys(place, file string, data []byte) []sshKey {
	var list []sshKey
	for line := range bytes.Lines(data) {
		words := strings.Fields(string(line))
		if len(words) == 0 || strings.HasPrefix(words[0], "#") || words[0] == "@revoked" {
			continue
		}
		for i := 0; i+1 < len(words); i++ {
			blob, err := base64.StdEncoding.DecodeString(words[i+1])
			if err != nil {
				continue
			}
			kind, rest, _ := sshText(blob)
			if string(kind) != words[i] {
				continue // Not here yet.
			}
			key := sshKey{place: place, name: plain(file), item: web.SSHKey(words[i])}
			key.item.Bits = sshBits(words[i], rest)
			if place == engine.KeysServers {
				if key.name = "a server with a hidden name"; i > 0 && !strings.HasPrefix(words[i-1], "|") {
					key.name = plain(words[i-1])
				}
			}
			list = append(list, key)
			break
		}
	}
	return list
}

func sshText(data []byte) (text, rest []byte, whole bool) {
	if len(data) < 4 {
		return nil, nil, false
	}
	length := int64(binary.BigEndian.Uint32(data))
	if length > int64(len(data)-4) {
		return nil, nil, false
	}
	return data[4 : 4+length], data[4+length:], true
}

// sshBits is the size of a key (RFC 4253, section 6.6, and RFC 5656). A
// certificate has a random part before the key.
func sshBits(kind string, rest []byte) int {
	if strings.Contains(kind, "-cert-") {
		_, rest, _ = sshText(rest)
	}
	switch {
	case strings.Contains(kind, "mldsa"): // Its name says its size.
		return 0
	case strings.Contains(kind, "ed25519"):
		return 256
	case strings.Contains(kind, "nistp256"):
		return 256
	case strings.Contains(kind, "nistp384"):
		return 384
	case strings.Contains(kind, "nistp521"):
		return 521
	case strings.Contains(kind, "ssh-rsa"):
		_, rest, _ = sshText(rest) // The exponent.
	case !strings.Contains(kind, "ssh-dss"):
		return 0
	}
	number, _, _ := sshText(rest)
	return new(big.Int).SetBytes(number).BitLen()
}
