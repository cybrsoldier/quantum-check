// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"path"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// nugetPackages are the cryptography packages of .NET. NuGet ignores the
// case of a name and keeps it in small letters in its package folders, and so
// does this list: BouncyCastle.Cryptography is bouncycastle.cryptography.
var nugetPackages = wordSet("bouncycastle.cryptography portable.bouncycastle bouncycastle bouncycastle.netcore " +
	"microsoft.bcl.cryptography nsec.cryptography sodium.core system.identitymodel.tokens.jwt jose-jwt bcrypt.net-next " +
	"microsoft.aspnetcore.dataprotection system.security.cryptography.protecteddata microsoft.aspnetcore.authentication.jwtbearer " +
	"microsoft.identitymodel.tokens microsoft.identitymodel.jsonwebtokens duende.identityserver identityserver4")

// nugetProject says if a file names the packages of a .NET project.
func nugetProject(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	}
	return name == "Directory.Packages.props" || name == "Directory.Build.props"
}

func nugetPackage(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	return name, nugetPackages[name]
}

// nugetVersion writes a NuGet range in the usual way: [2.4.0, ) is >=2.4.0
// and [1.0] is 1.0. A plain version stays as it is.
func nugetVersion(text string) string {
	text = strings.TrimSpace(text)
	if len(text) < 2 || strings.IndexByte("[(", text[0]) < 0 || strings.IndexByte("])", text[len(text)-1]) < 0 {
		return text
	}
	low, high, pair := strings.Cut(text[1:len(text)-1], ",")
	low, high = strings.TrimSpace(low), strings.TrimSpace(high)
	if !pair {
		if text[0] == '[' && text[len(text)-1] == ']' {
			return low
		}
		return ""
	}
	var parts []string
	if low != "" {
		parts = append(parts, map[byte]string{'[': ">=", '(': ">"}[text[0]]+low)
	}
	if high != "" {
		parts = append(parts, map[byte]string{']': "<=", ')': "<"}[text[len(text)-1]]+high)
	}
	return strings.Join(parts, ", ")
}

// scanNuGetProjectContext reads the packages of a .csproj file, or of
// Directory.Packages.props when one place holds the versions of all projects.
func scanNuGetProjectContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	type reference struct {
		Include  string `xml:"Include,attr"`
		Update   string `xml:"Update,attr"`
		Version  string `xml:"Version,attr"`
		Override string `xml:"VersionOverride,attr"`
		Element  string `xml:"Version"`
	}
	var doc struct {
		XMLName xml.Name `xml:"Project"`
		Groups  []struct {
			References []reference `xml:"PackageReference"`
			Versions   []reference `xml:"PackageVersion"`
		} `xml:"ItemGroup"`
	}
	if xml.NewDecoder(bytes.NewReader(raw)).Decode(&doc) != nil {
		return nil, false, "invalid MSBuild project XML"
	}
	var items []engine.Observation
	for _, group := range doc.Groups {
		for _, item := range append(group.References, group.Versions...) {
			if ctx.Err() != nil {
				return items, false, sourceDeadlineGap
			}
			name := item.Include
			if name == "" {
				name = item.Update // A version for a package that another file adds.
			}
			name, known := nugetPackage(name)
			if !known {
				continue
			}
			version := item.Version
			for _, other := range []string{item.Override, item.Element} {
				if strings.TrimSpace(other) != "" {
					version = other
				}
			}
			items = append(items, declaredDependency("nuget_project", name, nugetVersion(version), "declared"))
			if len(items) > limit {
				return capped(items, limit)
			}
		}
	}
	return capped(items, limit)
}

// scanPackagesConfigContext reads packages.config of older .NET projects.
func scanPackagesConfigContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	var doc struct {
		XMLName  xml.Name `xml:"packages"`
		Packages []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		} `xml:"package"`
	}
	if xml.NewDecoder(bytes.NewReader(raw)).Decode(&doc) != nil {
		return nil, false, "invalid packages.config XML"
	}
	var items []engine.Observation
	for _, item := range doc.Packages {
		if ctx.Err() != nil {
			return items, false, sourceDeadlineGap
		}
		if name, known := nugetPackage(item.ID); known {
			items = append(items, declaredDependency("nuget_packages_config", name, nugetVersion(item.Version), "declared"))
		}
		if len(items) > limit {
			return capped(items, limit)
		}
	}
	return capped(items, limit)
}

// scanNuGetLockContext reads packages.lock.json. A package that is there for
// several frameworks with the same version counts once.
func scanNuGetLockContext(ctx context.Context, raw []byte, limit int) ([]engine.Observation, bool, string) {
	var lock struct {
		Version      int `json:"version"`
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(raw, &lock) != nil || lock.Version == 0 {
		return nil, false, "invalid NuGet lockfile JSON"
	}
	frameworks := make([]string, 0, len(lock.Dependencies))
	for framework := range lock.Dependencies {
		frameworks = append(frameworks, framework)
	}
	sort.Strings(frameworks)
	seen := map[string]bool{}
	var items []engine.Observation
	for _, framework := range frameworks {
		packages := lock.Dependencies[framework]
		names := make([]string, 0, len(packages))
		for name := range packages {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, raw := range names {
			if ctx.Err() != nil {
				return items, false, sourceDeadlineGap
			}
			name, known := nugetPackage(raw)
			version := strings.TrimSpace(packages[raw].Resolved)
			if !known || seen[name+" "+version] {
				continue
			}
			seen[name+" "+version] = true
			items = append(items, declaredDependency("nuget_lockfile", name, version, "lockfile_recorded"))
			if len(items) > limit {
				return capped(items, limit)
			}
		}
	}
	return capped(items, limit)
}
