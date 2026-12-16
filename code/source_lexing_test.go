// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"testing"
)

func TestJavaScriptLocationsIgnoreIdenticalLiteralInOtherSyntax(t *testing.T) {
	input := []byte("const crypto = require('node:crypto');\r\n" +
		"const note = 'md5'; // \"md5\"\r\n" +
		"crypto.createHash(\r\n 'md5');\r\n" +
		"crypto.createHash('md5');\r\n")
	observations, overflow, gap := scanJavaScript(input, 16)
	if overflow || gap != "" || len(observations) != 2 ||
		observations[0].Line != 3 || observations[1].Line != 5 {
		t.Fatalf("locations lost after repeated literal: %+v, gap %s", observations, gap)
	}
}

func TestLexicalMasksRegularExpressionsAndJSXWithoutMaskingFollowingCalls(t *testing.T) {
	input := []byte("const re = /crypto.createHash(\"md5\")/;\r\n" +
		"const title = <main>It's text <em>crypto.createHash('md5')</em></main>;\r\n" +
		"const typed = <T>value;\r\n" +
		"crypto.createHash('sha1');\r\n")
	cues, overflow, gap := lexicalSource(context.Background(), "typescript")(input, 10)
	if overflow || gap != "" || len(cues) != 1 || cues[0].Line != 4 || cues[0].Algorithm != "SHA-1" {
		t.Fatalf("lexical masking did not preserve the real call: %+v", cues)
	}
}

func TestGoLineIsPhysicalDespiteLineDirective(t *testing.T) {
	cues, _, gap := scanGoSource(context.Background(), []byte("package test\nimport \"crypto/md5\"\n//line generated.go:900\nfunc f(){md5.New()}\n"), 10)
	if gap != "" || len(cues) != 1 || cues[0].Line != 4 {
		t.Fatalf("source directive rewrote the physical line: %+v %s", cues, gap)
	}
}

func TestJavaScriptUniqueAliasWithComputedArgumentHasLine(t *testing.T) {
	input := []byte("import {createHash as digest} from 'node:crypto';\nconst note = 'digest(value)';\ndigest(value);")
	found, overflow, gap := scanJavaScript(input, 16)
	if overflow || gap != "" || len(found) != 1 || found[0].Line != 3 || found[0].Algorithm != "" {
		t.Fatalf("computed alias location not preserved: %+v, %s", found, gap)
	}
}

func TestJavaScriptUniqueMultilineAliasUsesCallLine(t *testing.T) {
	input := []byte("import {createHash as digest} from 'node:crypto';\ndigest(\n  'md5');")
	found, overflow, gap := scanJavaScript(input, 16)
	if overflow || gap != "" || len(found) != 1 || found[0].Line != 2 {
		t.Fatalf("multiline alias reported the wrong line: %+v, %s", found, gap)
	}
}
