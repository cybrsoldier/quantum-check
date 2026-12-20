// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// composerPackages are the cryptography packages of PHP, with the two
// extensions that a project can ask for in the same place.
var composerPackages = strings.Fields("defuse/php-encryption ext-openssl ext-sodium firebase/php-jwt lcobucci/jwt namshi/jose " +
	"paragonie/halite paragonie/sodium_compat phpseclib/mcrypt_compat phpseclib/phpseclib web-token/jwt-framework")

// composerVersion writes v3.0.42 as 3.0.42.
func composerVersion(text string) string {
	if rest, found := strings.CutPrefix(strings.TrimSpace(text), "v"); found && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
		return rest
	}
	return text
}

// scanComposerContext reads what composer.json asks for. PHP writes an empty
// list as [], so a part that is no object has no packages.
func scanComposerContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	var project struct {
		Require     json.RawMessage `json:"require"`
		Development json.RawMessage `json:"require-dev"`
	}
	if json.Unmarshal(raw, &project) != nil {
		return nil, false, "composer.json is invalid"
	}
	var items []engine.Observation
	for _, part := range []struct {
		packages json.RawMessage
		relation string
	}{{project.Require, "declared_production"}, {project.Development, "declared_development"}} {
		var versions map[string]json.RawMessage
		if json.Unmarshal(part.packages, &versions) != nil {
			continue
		}
		asked := map[string]string{}
		for name, value := range versions {
			var version string
			_ = json.Unmarshal(value, &version)
			asked[strings.ToLower(name)] = version
		}
		for _, name := range composerPackages {
			if version, found := asked[name]; found {
				items = append(items, declaredDependency("composer_manifest", name, composerVersion(version), part.relation))
			}
		}
	}
	return capped(items, limit)
}

// scanComposerLockContext reads the packages that composer.lock records.
func scanComposerLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	type locked struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var lock struct {
		Packages    []locked `json:"packages"`
		Development []locked `json:"packages-dev"`
	}
	if json.Unmarshal(raw, &lock) != nil || lock.Packages == nil && lock.Development == nil {
		return nil, false, "composer.lock is invalid"
	}
	var items []engine.Observation
	for i, list := range [][]locked{lock.Packages, lock.Development} {
		relation := []string{"lockfile_recorded", "lockfile_development"}[i]
		for _, item := range list {
			if name := strings.ToLower(item.Name); slices.Contains(composerPackages, name) {
				items = append(items, declaredDependency("composer_lockfile", name, composerVersion(item.Version), relation))
			}
			if len(items) > limit {
				return capped(items, limit)
			}
		}
	}
	return capped(items, limit)
}

// vcpkgPackages are the cryptography libraries of C and C++ in vcpkg.
var vcpkgPackages = strings.Fields("boringssl botan cryptopp liboqs libressl libsodium mbedtls openssl wolfssl")

// scanVcpkgContext reads the libraries that vcpkg.json asks for: a name, or an
// object with a name and the lowest version.
func scanVcpkgContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	var project struct {
		Dependencies []json.RawMessage `json:"dependencies"`
		Features     map[string]struct {
			Dependencies []json.RawMessage `json:"dependencies"`
		} `json:"features"`
	}
	if json.Unmarshal(raw, &project) != nil {
		return nil, false, "vcpkg.json is invalid"
	}
	var items []engine.Observation
	asks, once := project.Dependencies, map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(project.Features)) {
		asks = append(asks, project.Features[name].Dependencies...)
	}
	for _, value := range asks {
		var asked struct {
			Name    string `json:"name"`
			Version string `json:"version>="`
		}
		if json.Unmarshal(value, &asked.Name) != nil && json.Unmarshal(value, &asked) != nil {
			continue
		}
		if slices.Contains(vcpkgPackages, asked.Name) && !once[asked.Name+asked.Version] {
			once[asked.Name+asked.Version] = true
			items = append(items, declaredDependency("vcpkg_manifest", asked.Name, asked.Version, "declared"))
		}
		if len(items) > limit {
			break
		}
	}
	return capped(items, limit)
}
