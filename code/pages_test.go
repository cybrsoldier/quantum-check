// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestCodeInPages(t *testing.T) {
	for _, one := range []struct {
		name, file, text string
		want             []string
	}{
		{"Vue", "Login.vue", "<template>\n  <p title=\"it's md5('x')\">{{ name }}</p>\n</template>\n\n<script setup lang=\"ts\">\nimport { createHash } from 'crypto'\nconst a: string = createHash('md5').update(props.name).digest('hex')\n</script>\n\n<style scoped>\n.a { color: red }\n</style>\n",
			[]string{"Login.vue:7 MD5 unknown unknown"}},
		{"two scripts", "Two.svelte", "<script context=\"module\">\n  import crypto from 'node:crypto'\n</script>\r\n<SCRIPT lang='ts'>\n  export let size = 1\n  crypto.createHash('sha1')\n</SCRIPT >\n<b>{size}</b>",
			[]string{"Two.svelte:6 SHA-1 unknown unknown"}},
		{"a comment", "Old.vue", "<!-- <script>\nimport { createHash } from 'crypto'; createHash('md5')\n</script> -->\n<script>\nexport default {}\n</script>\n", []string{}},
		{"no script", "Plain.vue", "<template>\ncreateHash('md5')\n</template>\n", []string{}},
		{"a script without an end", "Cut.vue", "<script>\nimport { createHash } from 'crypto'\ncreateHash('md5')", []string{"Cut.vue:3 MD5 unknown unknown"}},

		{"Blade", "a.blade.php", "<h1>It's {{ md5($name) }}</h1>\n{!! sha1(\n  $html) !!}\n<div wire:key=\"row-{{ $id }}-{{ md5(json_encode($x)) }}\">\n@php\n  $key = hash('sha256', $row['url'] . '|' . ($row['service'] ?? ''));\n@endphp\n@if (md5($a) === $b) yes @endif\n@php($c = md5($d))\n<?php $e = sha1($f); ?>\n",
			[]string{"a.blade.php:1 MD5 unknown unknown", "a.blade.php:10 SHA-1 unknown unknown", "a.blade.php:2 SHA-1 unknown unknown", "a.blade.php:4 MD5 unknown unknown", "a.blade.php:6 SHA-256 hash unknown", "a.blade.php:8 MD5 unknown unknown", "a.blade.php:9 MD5 unknown unknown"}},
		{"only text", "b.blade.php", "<p>md5($name)</p>\n{{-- {{ md5($name) }}\n --}}\n@{{ md5(name) }}\n@verbatim\n {{ md5(name) }}\n@endverbatim\nmail me@example.com (md5)\n@@if (md5($x))\n@media (min-width: 5px) { }\n", []string{}},
		{"pages that end early", "c.blade.php", "{{ md5($a) }}\n@if (md5($b)\n{{ $c", []string{"c.blade.php:1 MD5 unknown unknown"}},
		{"a sign in a text", "d.blade.php", "{{ '?>' . md5($a) }}\n@js(')' . md5($b))\n", []string{"d.blade.php:1 MD5 unknown unknown", "d.blade.php:2 MD5 unknown unknown"}},
		{"other PHP pages stay as they are", "e.php", "{{ md5($a) }}\n<?php sha1($b);\n", []string{"e.php:2 SHA-1 unknown unknown"}},
	} {
		if got := shownIn(t, map[string]string{one.file: one.text}); !slices.Equal(got, one.want) {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
	}
}

// Code in a page can be marked, and what it calls in the project is followed.
func TestPagesAreLikeOtherFiles(t *testing.T) {
	run := scanFiles(t, map[string]string{"a.vue": "<script>\nimport { createHash } from 'crypto'\ncreateHash('md5') // quantum-check: ignore a checksum\n</script>\n"}, Defaults())
	if len(run.Observations) != 1 || !run.Observations[0].Ignored {
		t.Errorf("the mark is not read: %+v", run.Observations)
	}
}

func TestPagesKeepTheirLines(t *testing.T) {
	page := "a\r\n{{-- b\n\n --}}\n@verbatim\n\n@endverbatim\n@php\n $a;\n@endphp\n{!! $b\n !!} {{{ $c\n }}} @if (\n$d)\n<?php\n\n?>\n@php\n"
	if got := bladeAsPHP([]byte(page)); bytes.Count(got, []byte("\n")) != strings.Count(page, "\n") || bytes.Count(got, []byte("\r")) != 1 {
		t.Errorf("%q", got)
	}
	page = "<template>\r\n</template>\n<script>\nlet a\n</script>\n\n<style>\n</style>"
	if got := scriptsOf([]byte(page)); len(got) != len(page) || strings.TrimSpace(string(got)) != "let a\n;" {
		t.Errorf("%q", got)
	}
}

func FuzzPages(f *testing.F) {
	for _, page := range []string{"{{ a }}", "@if ((", "{{--", "@php", "<script a='>'>b</script>", "@{{", "@", "{!!", "@verbatim @endverbatim"} {
		f.Add(page)
	}
	f.Fuzz(func(t *testing.T, page string) {
		if got := bladeAsPHP([]byte(page)); bytes.Count(got, []byte("\n")) != strings.Count(page, "\n") {
			t.Errorf("%q becomes %q", page, got)
		}
		if got := scriptsOf([]byte(page)); len(got) != len(page) {
			t.Errorf("%q becomes %q", page, got)
		}
	})
}
