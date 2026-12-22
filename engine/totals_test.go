// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

func TestTotals(t *testing.T) {
	run := NewRun("code", "synthetic", "test")
	for _, item := range []Observation{
		{Source: "python_source"}, {Source: "javascript"}, {Source: "server_settings"}, {Source: "pem_certificate"},
		{Source: "npm_lockfile", Package: "a"}, {Source: "java_source", Kind: Named}, {Source: "csharp_source", Kind: Inventory, Algorithm: "AES"}, {Source: "java_source", Kind: Inventory},
		{Source: "go_source", Context: "test"}, {Source: "java_source", Kind: Named, Context: "vendored"},
		{Source: "csharp_source", Kind: Inventory, Ignored: true},
	} {
		run.Add(item)
	}
	want := Totals{Calls: 2, Files: 2, Libraries: 1, Named: 1, Inventory: 1, Open: 1, NotCounted: 3}
	if got := run.Totals(); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	run.CountNames = true
	if got := run.Totals(); got != want {
		t.Errorf("with names: got %+v, want %+v", got, want)
	}
}
