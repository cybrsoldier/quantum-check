// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"strings"
)

// loadsKeyNext matches what follows default_provider() when the code uses the
// provider only to load a key.
var loadsKeyNext = regexp.MustCompile(`^\s*\)\s*\.\s*key_provider\s*\.\s*load_private_key\b`)

// readsPEM matches the functions of rustls_pemfile that give the keys of a file.
var readsPEM = regexp.MustCompile(`\b(pkcs8_private_keys|rsa_private_keys|ec_private_keys|private_key)\s*\(`)

// rustKeyRead says what a call with a private key for TLS does, when the text
// around it shows more than the call. The second result is false when it does not.
func (s *boundSource) rustKeyRead(path string, call sourceCall) (rules []sourceRule, known bool) {
	if strings.HasSuffix(path, ".default_provider") {
		rest := s.text[min(call.arguments, len(s.text)):min(len(s.text), call.arguments+200)]
		return []sourceRule{loadsForTLS}, loadsKeyNext.Match(rest)
	}
	_, member, found := strings.Cut(path, ".PrivateKeyDer.")
	if !found || !bytes.Contains(s.text, []byte("rustls_pemfile")) {
		return nil, false
	}
	reader := map[string]string{"Pkcs1": "rsa_private_keys", "Sec1": "ec_private_keys"}[member]
	switch member {
	case "Pkcs1", "Sec1", "Pkcs8", "from", "try_from":
		return nil, s.wrapsRead(call, reader)
	}
	return nil, false
}

// wrapsRead says if a call only wraps a key that the same function has read
// from a file, as in
//
//	let mut keys = rustls_pemfile::pkcs8_private_keys(&mut file);
//	PrivateKeyDer::Pkcs8(keys.pop()?)
//
// The line that reads the key is in the report already. A reader is asked for
// when the call says more than that line, such as which method the key has.
func (s *boundSource) wrapsRead(call sourceCall, reader string) bool {
	reads := func(statement []byte) bool {
		found := readsPEM.FindSubmatch(statement)
		return found != nil && (reader == "" || string(found[1]) == reader)
	}
	text := s.functionBefore(call)
	statement := text[bytes.LastIndexAny(text, ";{}")+1:]
	if reads(statement) {
		return true // ...pkcs8_private_keys(&mut file).next().map(|key| PrivateKeyDer::Pkcs8(key))
	}
	name, look := "", s.lookahead(call.arguments)
	if first := look.next(); first.kind == wordToken {
		name = look.word(first) // keys in keys.pop()?
	}
	for range 3 { // let key = keys.remove(0);
		if name == "" {
			return false
		}
		from := ""
		done := false
		eachUse(text, name, func(start, end int) bool {
			before := bytes.TrimSpace(text[bytes.LastIndexAny(text[:start], ";{}")+1 : start])
			value := text[end:]
			if !bytes.HasPrefix(before, []byte("let")) || !letValue.Match(value) {
				return true
			}
			if stop := bytes.IndexByte(value, ';'); stop >= 0 {
				value = value[:stop]
			}
			if done = reads(value); !done {
				if first := madeFrom.FindSubmatch(value); first != nil {
					from = string(first[1])
				}
			}
			return false
		})
		if done {
			return true
		}
		name = from
	}
	return false
}

// letValue matches what follows the name in let name: Type = value;
var letValue = regexp.MustCompile(`^\s*(?::[^=;]{0,100})?=`)

// madeFrom matches the variable that a value starts with, as in = keys.remove(0).
var madeFrom = regexp.MustCompile(`^[^=]{0,100}=\s*(?:&\s*)?(?:mut\s+)?([a-z_]\w{0,60})\s*[.\[]`)
