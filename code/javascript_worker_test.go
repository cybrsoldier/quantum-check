// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"testing"
)

func TestJavaScriptWorkerRoundTripAndBounds(t *testing.T) {
	const source = "const crypto = require('node:crypto');\ncrypto.createHmac('sha1', 'fixture');\n"
	var stream, reply bytes.Buffer
	if err := writeJavaScriptRequest(&stream, []byte(source), 1); err != nil {
		t.Fatal(err)
	}
	if err := writeJavaScriptRequest(&stream, []byte("const ordinary = true;"), 0); err != nil {
		t.Fatal(err)
	}
	if err := ServeJavaScriptWorker([]string{strconv.Itoa(len(source)), "1"}, &stream, &reply); err != nil {
		t.Fatal(err)
	}
	budget, _ := jsReplyBudget(len(source), 1)
	frame, err := readJavaScriptReply(&reply, budget)
	if err != nil {
		t.Fatal(err)
	}
	found, overflow, gap := decodeJavaScriptWorker(frame, 1, len(source))
	if len(found) != 1 || found[0].Source != "javascript" || found[0].Algorithm != "SHA-1" ||
		found[0].Line != 2 || overflow || gap != "" {
		t.Fatalf("unexpected worker result: %+v %v %q", found, overflow, gap)
	}
	budget, _ = jsReplyBudget(len("const ordinary = true;"), 0)
	frame, err = readJavaScriptReply(&reply, budget)
	if err != nil || reply.Len() != 0 {
		t.Fatalf("the worker did not return exactly one reply per frame: %v", err)
	}
	if found, overflow, gap := decodeJavaScriptWorker(frame, 0, len("const ordinary = true;")); len(found) != 0 || overflow || gap != "" {
		t.Fatalf("the next file inherited parser evidence: %+v %v %q", found, overflow, gap)
	}
	reply.Reset()
	if err := writeJavaScriptRequest(&stream, []byte(source), 1); err != nil {
		t.Fatal(err)
	}
	if err := ServeJavaScriptWorker([]string{"3", "1"}, bytes.NewReader(stream.Bytes()), &reply); err == nil || reply.Len() != 0 {
		t.Fatal("the worker accepted a frame above the scan byte limit")
	}
	if err := ServeJavaScriptWorker([]string{strconv.Itoa(len(source)), "0"}, bytes.NewReader(stream.Bytes()), &reply); err == nil || reply.Len() != 0 {
		t.Fatal("the worker accepted a frame above the scan finding limit")
	}
	if err := ServeJavaScriptWorker([]string{strconv.Itoa(len(source)), "1"}, bytes.NewReader(stream.Bytes()[:stream.Len()-1]), &reply); err == nil || reply.Len() != 0 {
		t.Fatal("the worker accepted a truncated frame")
	}
	var largeReply [8]byte
	binary.BigEndian.PutUint64(largeReply[:], 9)
	if _, err := readJavaScriptReply(bytes.NewReader(largeReply[:]), 8); err == nil {
		t.Fatal("the parent accepted an oversized reply frame")
	}
	wire := jsWorkerBuffer{maximum: 8}
	if _, err := io.Copy(&wire, strings.NewReader("oversized synthetic reply")); err == nil || wire.data.Len() != 0 {
		t.Fatal("the worker protocol exceeded its output budget")
	}
}

func TestJavaScriptWorkerRejectsUnrecognizedReplyEvidence(t *testing.T) {
	for _, wire := range []string{
		`{"findings":[],"overflow":false}{}`,
		`{"findings":[],"gap":"raw synthetic source","overflow":false}`,
		`{"findings":[{"purpose":"unknown","result":"unknown","reason":"raw synthetic source","line":1}],"overflow":false}`,
		`{"findings":[{"locator":"/source-file"}],"overflow":false}`,
		`{"findings":[],"overflow":true}`,
	} {
		if result, overflow, gap := decodeJavaScriptWorker([]byte(wire), 1, 99); len(result) != 0 || overflow || gap != jsWorkerGap {
			t.Fatal("the parent accepted an invalid or unbounded parser reply")
		}
	}
}

func TestJavaScriptWorkerPreservesPartialLexicalEvidence(t *testing.T) {
	const input = "const invalid = ;\ncrypto.createHash('sha1');\n"
	var stream, wire bytes.Buffer
	if err := writeJavaScriptRequest(&stream, []byte(input), 2); err != nil {
		t.Fatal(err)
	}
	if err := ServeJavaScriptWorker([]string{strconv.Itoa(len(input)), "2"}, &stream, &wire); err != nil {
		t.Fatal(err)
	}
	budget, _ := jsReplyBudget(len(input), 2)
	frame, err := readJavaScriptReply(&wire, budget)
	if err != nil {
		t.Fatal(err)
	}
	found, overflow, gap := decodeJavaScriptWorker(frame, 2, len(input))
	if len(found) != 1 || found[0].Source != "javascript_source" || found[0].Confidence != "POSSIBLE" ||
		found[0].Line != 2 || found[0].Algorithm != "SHA-1" || overflow || gap != jsSyntaxGap {
		t.Fatalf("the worker lost safe lexical findings or partial coverage: %+v %v %q", found, overflow, gap)
	}
}
