// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"path"
	"regexp"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The dependency files of Ruby and of apps for Apple's systems.

// gemPackages are the cryptography gems of Ruby.
var gemPackages = wordSet("openssl digest jwt jwt-eddsa json-jwt jwe jose rbnacl rbnacl-libsodium libsodium bcrypt bcrypt-ruby scrypt argon2 " +
	"ed25519 x25519 ecdsa rbsecp256k1 bip-schnorr digest-sha3 sha3 blake2b lockbox attr_encrypted encryptor symmetric-encryption strongbox fernet " +
	"miscreant openssl-cmac openssl-signature_algorithm openssl-ccm net-ssh net-sftp net-scp sshkey ed25519-dalek acme-client gpgme xmldsig xmlenc ruby-saml webauthn cose noise-ruby hpke")

// swiftPackages are the cryptography packages of Swift, by the last part of
// their address or by their name in CocoaPods. Neither minds capitals.
var swiftPackages = func() map[string]string {
	names := map[string]string{}
	for _, name := range strings.Fields("swift-crypto swift-certificates swift-nio-ssl swift-nio-ssh CryptoSwift jwt-kit jwt Swift-JWT SwiftJWT " +
		"swift-sodium Sodium libsodium swift-secp256k1 secp256k1.swift secp256k1.c BlueRSA BlueECC BlueCryptor BlueSSLService SwiftyRSA OpenSSL OpenSSL-Universal " +
		"OpenSSL-Package OpenSSL-Swift BoringSSL-GRPC JOSESwift IDZSwiftCommonCrypto RNCryptor ObjectivePGP themis TrustKit web3swift Web3.swift " +
		"libsignal-client LibSignalClient liboqs SwiftKyber SwiftDilithium SwiftECC MIHCrypto GMEllipticCurveCrypto CryptorRSA CryptorECC mbedTLS wolfSSL") {
		names[strings.ToLower(name)] = name
	}
	return names
}()

// swiftPackage finds a package by its address or name, such as
// https://github.com/apple/swift-crypto.git, or apple.swift-crypto.
func swiftPackage(address string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(address), "/"), ".git"))
	if known, found := swiftPackages[path.Base(name)]; found {
		return known, true
	}
	_, name, _ = strings.Cut(name, ".") // In a registry the owner comes first.
	known, found := swiftPackages[name]
	return known, found && !strings.Contains(address, "/")
}

// podPackage finds a pod. CryptoSwift/Core is a part of CryptoSwift.
func podPackage(name string) (string, bool) {
	name, _, _ = strings.Cut(name, "/")
	known, found := swiftPackages[strings.ToLower(name)]
	return known, found
}

func gemPackage(name string) (string, bool) { return name, gemPackages[name] }

// A rubyList is a file in Ruby that names dependencies.
type rubyList struct {
	source   string
	calls    map[string]string // What asks for one, and how.
	packages func(string) (string, bool)
}

var (
	gemFile = rubyList{"gem_manifest", map[string]string{"gem": "declared"}, gemPackage}
	gemSpec = rubyList{"gem_manifest", map[string]string{"add_dependency": "declared", "add_runtime_dependency": "declared",
		"add_development_dependency": "declared_development"}, gemPackage}
	podFile = rubyList{"pod_manifest", map[string]string{"pod": "declared"}, podPackage}
	podSpec = rubyList{"pod_manifest", map[string]string{"dependency": "declared"}, podPackage}
)

// scan reads calls such as gem "jwt", "~> 2.7", with each version that is asked.
func (list rubyList) scan(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	tokens, _ := rubyTokens(&parseWork{ctx: ctx}, string(raw))
	var items []engine.Observation
	development := 0 // The end of a group that is only for development.
	for i := 0; i < len(tokens) && len(items) <= limit; i++ {
		word := tokens[i]
		if word.kind != wordChain {
			continue
		}
		if word.text == "group" {
			if end, only := developmentGroup(tokens, i+1); only {
				development = max(development, end)
			}
			continue
		}
		relation := list.calls[word.text]
		at := i + 1
		if at < len(tokens) && tokens[at].sign("(") {
			at++
		}
		if relation == "" || at >= len(tokens) || tokens[at].kind != textChain || !tokens[at].plain {
			continue
		}
		name, known := list.packages(tokens[at].text)
		if !known {
			continue
		}
		var versions []string
		for at++; at < len(tokens) && !tokens[at].breaks; at++ {
			switch token := tokens[at]; {
			case token.kind == wordChain && (token.text == "if" || token.text == "unless"):
				at = len(tokens)
			case token.kind == textChain && token.plain && tokens[at-1].kind != labelChain && !tokens[at-1].sign("=>"):
				versions = append(versions, strings.TrimSpace(strings.TrimPrefix(token.text, "= ")))
			case token.kind == symbolChain && tokens[at-1].sign(",") && at+1 < len(tokens) && tokens[at+1].sign("=>") && (token.text == "group" || token.text == "groups"):
				at++ // The older :group => :development.
				fallthrough
			case token.kind == labelChain && (token.text == "group" || token.text == "groups"):
				if _, only := developmentGroup(tokens, at+1); only {
					relation = "declared_development"
				}
			}
		}
		if i < development {
			relation = "declared_development"
		}
		items = append(items, declaredDependency(list.source, name, strings.Join(versions, ", "), relation))
	}
	if ctx.Err() != nil {
		return items, false, sourceDeadlineGap
	}
	return capped(items, limit)
}

// developmentGroup reads the names after group, such as :development, :test do.
// It gives the end of the block.
func developmentGroup(tokens []chainToken, at int) (end int, only bool) {
	for ; at < len(tokens) && !tokens[at].breaks; at++ {
		switch token := tokens[at]; {
		case token.kind == symbolChain || token.kind == textChain:
			if token.text != "development" && token.text != "test" {
				return 0, false
			}
			only = true
		case token.kind == wordChain && token.text == "do", token.kind == labelChain, token.sign("{"):
			return token.pair, only
		}
	}
	return 0, only
}

// lockedLine is a line such as "    jwt (2.7.1)" in Gemfile.lock, or
// "  - CryptoSwift (1.8.0):" in Podfile.lock.
var (
	lockedGem = regexp.MustCompile(`^    ([A-Za-z0-9_.-]{1,100}) \(([0-9][0-9A-Za-z.]{0,40})(?:-[a-z0-9_-]{1,40})?\)$`)
	lockedPod = regexp.MustCompile(`^  - "?([A-Za-z0-9_.+/-]{1,100}) \(([0-9][0-9A-Za-z.-]{0,40})\)"?:?$`)
)

func lockedLines(ctx context.Context, raw []byte, limit int, source, section string, form *regexp.Regexp, packages func(string) (string, bool)) ([]engine.Observation, bool, string) {
	var items []engine.Observation
	seen := map[string]bool{}
	inside, found := section == "", section == ""
	for line := range strings.SplitSeq(string(raw), "\n") {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		line = strings.TrimRight(line, "\r ")
		if section != "" && line != "" && line[0] != ' ' {
			inside = line == section
			found = found || inside
		}
		m := form.FindStringSubmatch(line)
		if !inside || m == nil {
			continue
		}
		if name, known := packages(m[1]); known && !seen[name+" "+m[2]] {
			seen[name+" "+m[2]] = true
			if items = append(items, declaredDependency(source, name, m[2], "lockfile_recorded")); len(items) > limit {
				break
			}
		}
	}
	return capped(items, limit)
}

func scanGemLock(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	return lockedLines(ctx, raw, limit, "gem_lockfile", "", lockedGem, gemPackage)
}

func scanPodLock(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	return lockedLines(ctx, raw, limit, "pod_lockfile", "PODS:", lockedPod, podPackage)
}

// scanSwiftManifest reads Package.swift, with calls such as
// .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0").
func scanSwiftManifest(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	tokens, _ := swiftTokens(&parseWork{ctx: ctx}, string(raw))
	var items []engine.Observation
	for i := 0; i+1 < len(tokens) && len(items) <= limit; i++ {
		if tokens[i].kind != wordChain || tokens[i].text != "package" || !tokens[i+1].sign("(") {
			continue
		}
		name, known, version, label := "", false, "", ""
		for at := i + 2; at < min(tokens[i+1].pair, len(tokens)); at++ {
			token := tokens[at]
			if text := swiftVersion(tokens[at:]); text != "" { // exact: Version(1, 8, 0)
				token = chainToken{kind: textChain, text: text, plain: true}
			}
			switch {
			case token.kind == wordChain && at+1 < len(tokens) && tokens[at+1].sign(":"):
				label = token.text
			case token.kind == wordChain && tokens[at-1].sign(".") && (token.text == "exact" || token.text == "upToNextMinor"):
				label = token.text
			case token.kind == wordChain && (token.text == "branch" || token.text == "revision"):
				label = token.text
			case token.kind == textChain && (token.plain || label == "url" && !strings.Contains(path.Base(token.text), `\`)): // "\(base)/swift-crypto.git"
				switch label {
				case "url", "id":
					name, known = swiftPackage(token.text)
					label = ""
				case "from":
					// Below the next version with a new first number, or a new
					// second one.
					if version = "^" + token.text; tokens[max(at-4, 0)].text == "upToNextMinor" {
						version = "~" + token.text
					}
				case "exact":
					version = token.text
				case "", "upToNextMinor":
					switch before := tokens[at-1]; {
					case before.sign("..<"):
						version = ">=" + version + " <" + token.text
					case before.sign("..."):
						version = ">=" + version + " <=" + token.text
					default:
						version = token.text
					}
				}
			}
		}
		if known {
			items = append(items, declaredDependency("swift_manifest", name, version, "declared"))
		}
	}
	if ctx.Err() != nil {
		return items, false, sourceDeadlineGap
	}
	return capped(items, limit)
}

// swiftVersion reads Version(1, 8, 0).
func swiftVersion(tokens []chainToken) string {
	if len(tokens) < 7 || tokens[0].kind != wordChain || tokens[0].text != "Version" || !tokens[1].sign("(") ||
		tokens[2].kind != numberChain || tokens[4].kind != numberChain || tokens[6].kind != numberChain {
		return ""
	}
	return tokens[2].text + "." + tokens[4].text + "." + tokens[6].text
}

// scanSwiftResolved reads Package.resolved. Its first form had other names.
func scanSwiftResolved(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	type pin struct {
		Identity string `json:"identity"`
		Location string `json:"location"`
		Address  string `json:"repositoryURL"`
		State    struct {
			Version string `json:"version"`
		} `json:"state"`
	}
	var file struct {
		Pins   []pin `json:"pins"`
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(raw, &file) != nil {
		return nil, false, "Package.resolved is invalid"
	}
	var items []engine.Observation
	for _, one := range append(file.Pins, file.Object.Pins...) {
		for _, address := range []string{one.Location, one.Address, one.Identity} {
			if name, known := swiftPackage(address); known {
				items = append(items, declaredDependency("swift_lockfile", name, one.State.Version, "lockfile_recorded"))
				break
			}
		}
		if len(items) > limit {
			break
		}
	}
	return capped(items, limit)
}

// cartLine is a line of Carthage, such as github "krzyzanowskim/CryptoSwift" ~> 1.8.
var cartLine = regexp.MustCompile(`^\s*(?:github|git|binary)\s+"([^"\s]{1,300})"\s*(?:(~>|>=|==)\s*([0-9][0-9A-Za-z.-]{0,40})|"([^"\s]{1,60})")?\s*(?:#.*)?$`)

func scanCartfile(source, relation string) func(context.Context, []byte, int) ([]engine.Observation, bool, string) {
	return func(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
		var items []engine.Observation
		for line := range strings.SplitSeq(string(raw), "\n") {
			if ctx.Err() != nil {
				return items, false, sourceDeadlineGap
			}
			m := cartLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
			if m == nil {
				continue
			}
			if name, known := swiftPackage(m[1]); known {
				if items = append(items, declaredDependency(source, name, strings.TrimSpace(m[2]+" "+m[3])+m[4], relation)); len(items) > limit {
					break
				}
			}
		}
		return capped(items, limit)
	}
}

// lowestAppTLS are the keys in Info.plist for the oldest TLS version that an
// app takes from a server.
var lowestAppTLS = wordSet("NSExceptionMinimumTLSVersion NSThirdPartyExceptionMinimumTLSVersion NSTemporaryExceptionMinimumTLSVersion")

// scanAppSettings reads the Info.plist of an app for Apple's systems. Most of
// them say nothing about TLS. One in the binary form, or one that is broken,
// is made by a build and is no gap.
func scanAppSettings(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	if !bytes.Contains(raw, []byte("ExceptionMinimumTLSVersion")) {
		return nil, false, ""
	}
	var items []engine.Observation
	reader := xml.NewDecoder(bytes.NewReader(raw))
	text, asked := "", false // What the element says, and if the key before it is one of these.
	for i := 0; len(items) <= limit; i++ {
		if i%1024 == 0 && ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		token, err := reader.Token()
		if err != nil {
			break
		}
		switch token := token.(type) {
		case xml.StartElement:
			text = ""
		case xml.CharData:
			if len(text) < 100 {
				text += string(token)
			}
		case xml.EndElement:
			text = strings.TrimSpace(text)
			if token.Name.Local == "string" && asked {
				line, _ := reader.InputPos()
				found := minimumTLS(text)
				if strings.Contains(text, "$(") { // Such as $(LOWEST_TLS), from the settings of the build.
					found = unknownTLS(configuredElsewhere)
				}
				for _, one := range found {
					items = append(items, one.observation("app_settings", line))
				}
			}
			asked, text = token.Name.Local == "key" && lowestAppTLS[text], ""
		}
	}
	return capped(items, limit)
}

// appManifest gives the reader of a dependency file of Ruby, or of a file of an
// app for Apple's systems.
func appManifest(name string) func(context.Context, []byte, int) ([]engine.Observation, bool, string) {
	switch name {
	case "Gemfile", "gems.rb":
		return gemFile.scan
	case "Gemfile.lock", "gems.locked":
		return scanGemLock
	case "Podfile":
		return podFile.scan
	case "Podfile.lock":
		return scanPodLock
	case "Package.swift":
		return scanSwiftManifest
	case "Package.resolved":
		return scanSwiftResolved
	case "Cartfile", "Cartfile.private":
		return scanCartfile("cartfile_manifest", "declared")
	case "Cartfile.resolved":
		return scanCartfile("cartfile_lockfile", "lockfile_recorded")
	}
	if name == "Info.plist" || strings.HasSuffix(name, "-Info.plist") {
		return scanAppSettings
	}
	switch path.Ext(name) {
	case ".gemspec":
		return gemSpec.scan
	case ".podspec":
		return podSpec.scan
	}
	return nil
}
