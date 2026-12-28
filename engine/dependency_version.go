// SPDX-License-Identifier: Apache-2.0

package engine

import "regexp"

const (
	declarationLimit = 70
	releaseVersion   = `[vV]?[0-9]{1,8}(?:\.[0-9]{1,8}){0,3}`
	prerelease       = `(?:[-.]?(?i:alpha|beta|rc|dev|preview|release|snapshot|next|canary|pre|a|b|c)(?:[.-]?[0-9]{1,8}){0,3}|-[0-9]{1,8}(?:[.-][0-9]{1,8}){0,3})?`
	wildcardVersion  = `[vV]?(?:[0-9]{1,8}\.){0,2}[xX*](?:\.[xX*]){0,2}`
	comparison       = `(?:(?:<=?|>=?|={1,3}|!=|~[=>]?|\^) *)?(?:` + releaseVersion + prerelease + `|` + wildcardVersion + `)`
	rangeSeparator   = `(?: +| *, *| *\|\| *| +- +)`
)

var declaredVersion = regexp.MustCompile(`^ *` + comparison + `(?:` + rangeSeparator + comparison + `)* *$`)

// ValidDeclaredVersion reports whether value can be carried as dependency
// declaration evidence. It does not evaluate dependencies. The grammar is
// deliberately limited to numeric versions, common prerelease markers and
// version ranges. It excludes registry tags, dependency references and build
// metadata, which can contain arbitrary project information.
func ValidDeclaredVersion(value string) bool {
	return len(value) <= declarationLimit && declaredVersion.MatchString(value)
}
