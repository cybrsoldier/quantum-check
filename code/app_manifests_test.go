// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// manifestOf reads a dependency file by its name, as a check of a folder does.
func manifestOf(t *testing.T, name, content string) []string {
	t.Helper()
	items, _, gap := appManifest(name)(context.Background(), []byte(content), 100)
	if gap != "" {
		t.Fatalf("%s: %s", name, gap)
	}
	var list []string
	for _, item := range items {
		list = append(list, strings.Join([]string{item.Source, item.Package, item.Version, item.Relation}, "|"))
	}
	return list
}

func TestAppManifests(t *testing.T) {
	for _, one := range []struct{ name, content, want string }{
		{"Gemfile", `source "https://rubygems.org"
gem "rails", "~> 7.1"
gem "jwt", "~> 2.7"
gem 'bcrypt', '~> 3.1', '>= 3.1.7', require: false
gem("rbnacl") # gem "ed25519"
gem "openssl", git: "https://example.com/openssl"
gem "ed25519", "= 1.3.0", group: :test
gem "sshkey", "3.0.0", :group => :development
gem "scrypt", :require => false, :group => [:production, :test]
group :development, :test do
  gem "net-ssh", platforms: :ruby
  gem "x25519" if RUBY_VERSION > "3"
end
group :production do
  gem "lockbox", "1.3.0"
end
gem name, "1.0"
`, "gem_manifest|jwt|~> 2.7|declared gem_manifest|bcrypt|~> 3.1, >= 3.1.7|declared gem_manifest|rbnacl||declared gem_manifest|openssl||declared " +
			"gem_manifest|ed25519|1.3.0|declared_development gem_manifest|sshkey|3.0.0|declared_development gem_manifest|scrypt||declared gem_manifest|net-ssh||declared_development gem_manifest|x25519||declared_development gem_manifest|lockbox|1.3.0|declared"},
		{"acme.gemspec", `Gem::Specification.new do |spec|
  spec.name = "acme"
  spec.add_dependency "jwt", ">= 2.2", "< 4"
  spec.add_runtime_dependency(%q<bcrypt>.freeze, ["~> 3.1"])
  spec.add_development_dependency "rbnacl", "~> 7"
  spec.add_dependency "json"
end
`, "gem_manifest|jwt|>= 2.2, < 4|declared gem_manifest|bcrypt|~> 3.1|declared gem_manifest|rbnacl|~> 7|declared_development"},
		{"Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    bcrypt (3.1.20)
    bcrypt (3.1.20-java)
    json-jwt (1.16.6)
      bindata
    jwt (2.8.1)
      base64
    net-ssh (7.2.3)
    openssl (3.2.0)
    rails (7.1.3)
      jwt (>= 2)

PLATFORMS
  ruby

DEPENDENCIES
  jwt (~> 2.7)
`, "gem_lockfile|bcrypt|3.1.20|lockfile_recorded gem_lockfile|json-jwt|1.16.6|lockfile_recorded gem_lockfile|jwt|2.8.1|lockfile_recorded " +
			"gem_lockfile|net-ssh|7.2.3|lockfile_recorded gem_lockfile|openssl|3.2.0|lockfile_recorded"},
		{"Podfile", `platform :ios, '15.0'
target 'Shop' do
  use_frameworks!
  pod 'CryptoSwift', '~> 1.8'
  pod 'Alamofire'
  pod 'OpenSSL-Universal', '1.1.2200'
  pod 'JOSESwift/Core', :git => 'https://example.com/a.git'
end
`, "pod_manifest|CryptoSwift|~> 1.8|declared pod_manifest|OpenSSL-Universal|1.1.2200|declared pod_manifest|JOSESwift||declared"},
		{"Shop.podspec", "Pod::Spec.new do |s|\n  s.dependency 'RNCryptor', '~> 5.1'\n  s.version = '1.0'\nend\n", "pod_manifest|RNCryptor|~> 5.1|declared"},
		{"Podfile.lock", `PODS:
  - Alamofire (5.8.1)
  - CryptoSwift (1.8.1)
  - "OpenSSL-Universal (1.1.2200)":
    - CryptoSwift (= 1.0.0)
  - SwiftyRSA/ObjC (1.7.0):
    - SwiftyRSA

DEPENDENCIES:
  - CryptoSwift (~> 1.8)
`, "pod_lockfile|CryptoSwift|1.8.1|lockfile_recorded pod_lockfile|OpenSSL-Universal|1.1.2200|lockfile_recorded pod_lockfile|SwiftyRSA|1.7.0|lockfile_recorded"},
		{"Package.swift", `// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "shop",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.2.0"),
        .package(url: "https://github.com/krzyzanowskim/CryptoSwift", .upToNextMinor(from: "1.8.0")),
        // .package(url: "https://github.com/vapor/jwt.git", from: "4.0.0"),
        .package(name: "JWTKit", url: "https://github.com/vapor/jwt-kit.git", exact: "5.1.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", "2.0.0"..<"3.0.0"),
        .package(url: "https://github.com/jedisct1/swift-sodium.git", branch: "main"),
        .package(id: "apple.swift-certificates", .exact("1.0.0")),
        .package(url: "https://github.com/Kitura/BlueRSA.git", .upToNextMajor(from: "1.0.0")),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.0.0"),
        .package(path: "../CryptoSwift"),
        .package(url: "\(base)/swift-nio-ssh.git", exact: Version(0, 8, 0)),
        .package(url: "https://github.com/\(name)", exact: "1.0.0"),
    ],
    targets: [.target(name: "Shop", dependencies: [.product(name: "Crypto", package: "swift-crypto")])]
)
`, "swift_manifest|swift-crypto|^3.2.0|declared swift_manifest|CryptoSwift|~1.8.0|declared swift_manifest|jwt-kit|5.1.0|declared swift_manifest|swift-nio-ssl|>=2.0.0 <3.0.0|declared " +
			"swift_manifest|swift-sodium||declared swift_manifest|swift-certificates|1.0.0|declared swift_manifest|BlueRSA|^1.0.0|declared swift_manifest|swift-nio-ssh|0.8.0|declared"},
		{"Package.resolved", `{"originHash": "0a", "pins": [{"identity": "swift-crypto", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-crypto.git",
"state": {"revision": "f0525da2", "version": "3.2.0"}}, {"identity": "swift-log", "location": "https://github.com/apple/swift-log.git", "state": {"version": "1.5.4"}}], "version": 3}`,
			"swift_lockfile|swift-crypto|3.2.0|lockfile_recorded"},
		{"Package.resolved", `{"object": {"pins": [{"package": "CryptoSwift", "repositoryURL": "https://github.com/krzyzanowskim/CryptoSwift.git",
"state": {"branch": null, "revision": "4b0565384d3c4c588af09e660535b2c7c9bf5b39", "version": "1.4.2"}}]}, "version": 1}`, "swift_lockfile|CryptoSwift|1.4.2|lockfile_recorded"},
		{"Cartfile", "# github \"a/secp256k1.swift\"\ngithub \"krzyzanowskim/CryptoSwift\" ~> 1.8 # why\ngithub \"apple/swift-log\"\ngit \"https://example.com/swift-sodium.git\" \"main\"\n",
			"cartfile_manifest|CryptoSwift|~> 1.8|declared cartfile_manifest|swift-sodium||declared"},
		{"Cartfile.resolved", "github \"krzyzanowskim/CryptoSwift\" \"1.8.1\"\r\n", "cartfile_lockfile|CryptoSwift|1.8.1|lockfile_recorded"},
	} {
		if got := strings.Join(manifestOf(t, one.name, one.content), " "); got != one.want {
			t.Errorf("%s:\ngot  %s\nwant %s", one.name, got, one.want)
		}
	}
	for _, name := range []string{"Package.resolved", "Gemfile", "Gemfile.lock", "Podfile", "Podfile.lock", "Package.swift", "Cartfile", "a.gemspec"} {
		for _, content := range []string{"", "gem", "gem (", "group :test", "group", "pod '", ".package(", ".package(url:", "{", "PODS:\n  - "} {
			items, _, gap := appManifest(name)(context.Background(), []byte(content), 10)
			if len(items) != 0 || (gap != "") != (name == "Package.resolved") {
				t.Errorf("%s with %q: %v, %q", name, content, items, gap)
			}
		}
	}
	if items, overflow, _ := appManifest("Gemfile")(context.Background(), []byte(strings.Repeat("gem 'jwt'\n", 9)), 3); len(items) != 3 || !overflow {
		t.Errorf("%d findings, more: %v", len(items), overflow)
	}
	if appManifest("Gemfile.txt") != nil || appManifest("swift") != nil {
		t.Error("another file is no list of dependencies")
	}
}

// A folder with these files gives them in one check, and has no gap.
func TestAppManifestsInAFolder(t *testing.T) {
	run := scanFiles(t, map[string]string{"Gemfile": "gem 'jwt'\n", "Gemfile.lock": "GEM\n  specs:\n    jwt (2.8.1)\n", "acme.gemspec": "s.add_dependency 'bcrypt'\n",
		"ios/Podfile": "pod 'CryptoSwift'\n", "ios/Podfile.lock": "PODS:\n  - CryptoSwift (1.8.1)\n", "Package.swift": "let a = [.package(url: \"https://a/swift-crypto\", from: \"1.0.0\")]\n",
		"Package.resolved": `{"pins": []}`, "Cartfile": "github \"a/CryptoSwift\"\n"}, Defaults())
	if len(run.Observations) != 7 || len(run.Coverage.Skipped) != 0 || run.Coverage.Checked != 8 {
		t.Errorf("%d findings: %+v", len(run.Observations), run.Coverage)
	}
}

// Info.plist can allow old TLS versions for a server.
func TestAppSettings(t *testing.T) {
	plist := func(inner string) string {
		return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n" + inner + "\n</dict>\n</plist>\n"
	}
	exception := func(key, value string) string {
		return plist("<key>NSAppTransportSecurity</key>\n<dict><key>NSExceptionDomains</key><dict><key>old.example.com</key><dict>\n<key>" + key + "</key>\n<string>" + value + "</string>\n</dict></dict></dict>")
	}
	for _, one := range []struct{ name, content, want string }{
		{"Info.plist", exception("NSExceptionMinimumTLSVersion", "TLSv1.0"), "8 legacy TLS 1.0 at_risk"},
		{"Shop-Info.plist", exception("NSTemporaryExceptionMinimumTLSVersion", " TLSv1.1 "), "8 legacy TLS 1.1 at_risk"},
		{"Info.plist", exception("NSThirdPartyExceptionMinimumTLSVersion", "TLSv1.2"), "8 TLS 1.2 unknown"},
		{"Info.plist", exception("NSExceptionMinimumTLSVersion", "$(LOWEST_TLS)"), "8 TLS  unknown"},
		{"Info.plist", exception("NSExceptionMinimumTLSVersion", "new"), "8 TLS  unknown"},
		{"Info.plist", exception("CFBundleName", "TLSv1.0"), ""},
		{"Info.plist", plist("<!-- <key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string> --><key>NSExceptionMinimumTLSVersion</key><true/><key>a</key><string>TLSv1.0</string>"), ""},
		{"Info.plist", "bplist00NSExceptionMinimumTLSVersion", ""},
		{"Info.plist", "<plist><key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0", ""},
		{"Info.plist", "", ""},
	} {
		items, _, gap := appManifest(one.name)(context.Background(), []byte(one.content), 10)
		var got []string
		for _, item := range items {
			got = append(got, fmt.Sprint(item.Line, " ", item.Algorithm, " ", item.ProtocolVersion, " ", item.Result))
		}
		if strings.Join(got, ", ") != one.want || gap != "" {
			t.Errorf("%s: got %q and %q, want %q\n%s", one.name, got, gap, one.want, one.content)
		}
	}
	if fileContext("Pods/Old/Info.plist") != "vendored" || fileContext("Shop/Info.plist") != "" {
		t.Error("the settings of a copied library are not those of the app")
	}
	if appManifest("Settings.plist") != nil {
		t.Error("another list has no settings for TLS")
	}
}
