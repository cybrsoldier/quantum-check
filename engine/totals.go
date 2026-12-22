// SPDX-License-Identifier: Apache-2.0

package engine

import "strings"

// Totals says how many findings there are of each kind, so that a method that
// is used is not mixed up with one that is only named. Each finding is in one
// of them.
type Totals struct {
	Calls      int `json:"used_in_code"`          // Calls in source code that count.
	Files      int `json:"in_files_and_settings"` // Certificates, keys, server and cloud settings.
	Libraries  int `json:"libraries"`             // Entries of dependency files, and packages in an image.
	Named      int `json:"only_named"`            // With --count-names they count too.
	Inventory  int `json:"for_the_inventory"`
	Open       int `json:"method_not_in_code"` // Calls whose key or whose value says the method.
	NotCounted int `json:"not_counted"`        // In tests, examples and copied libraries, or ignored.
}

// Totals counts the findings of a check of files.
func (r *Run) Totals() Totals {
	var out Totals
	for _, item := range r.Observations {
		plain := !item.Ignored && item.Context == ""
		switch {
		case item.Kind == Named && plain:
			out.Named++
		case MethodNotNamed(item) && plain:
			out.Open++
		case item.Kind == Inventory && plain:
			out.Inventory++
		case !r.Counts(item):
			out.NotCounted++
		case item.Package != "":
			out.Libraries++
		case strings.HasSuffix(item.Source, "_source"), item.Source == "javascript":
			out.Calls++
		default:
			out.Files++
		}
	}
	return out
}
