// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// unreadLanguages are languages that no reader here knows, by the end of a
// file name. An end that something else uses as well is left out, such as .fs,
// which is F# and also a shader.
var unreadLanguages = map[string]string{
	".swift": "Swift", ".kt": "Kotlin", ".scala": "Scala", ".groovy": "Groovy", ".clj": "Clojure", ".cljs": "Clojure",
	".rb": "Ruby", ".pl": "Perl", ".pm": "Perl", ".lua": "Lua", ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang",
	".vb": "Visual Basic", ".cshtml": "Razor", ".razor": "Razor", ".jsp": "JSP", ".hs": "Haskell", ".ml": "OCaml", ".jl": "Julia", ".r": "R",
	".zig": "Zig", ".nim": "Nim", ".cbl": "COBOL", ".cob": "COBOL",
	".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".psm1": "PowerShell",
	".vy": "Vyper", ".cairo": "Cairo", ".move": "Move",
}

// noteUnread counts a file with source code in a language that is not read, so
// that the report can say so. It is no gap, since nothing failed. In a system
// or a container image, such files belong to the system.
func (s *scanner) noteUnread(name string) {
	language := unreadLanguages[strings.ToLower(path.Ext(name))]
	if language == "" || s.options.Programs || s.options.System {
		return
	}
	if s.unread == nil {
		s.unread = map[string]int{}
	}
	s.unread[language]++
}

// unreadList gives the languages with the most files first.
func (s *scanner) unreadList() []engine.Language {
	var list []engine.Language
	for name, files := range s.unread {
		list = append(list, engine.Language{Name: name, Files: files})
	}
	slices.SortFunc(list, func(a, b engine.Language) int {
		return cmp.Or(cmp.Compare(b.Files, a.Files), cmp.Compare(a.Name, b.Name))
	})
	return list
}
