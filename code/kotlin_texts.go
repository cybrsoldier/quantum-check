// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"strconv"
	"strings"
)

// kotlinTexts puts a text together that is in pieces, when all of them are in
// the file. Apps for Android often have
//
//	const val TRANSFORMATION = "$ALGORITHM/$BLOCK_MODE/$PADDING"
//
// with a constant for each part. A piece that is not known stays as it is.
func kotlinTexts(work *parseWork, content []byte, list []kotlinToken) []kotlinToken {
	const longest = 256 // Of a text that is put together.
	android := bytes.Contains(content, []byte("android.security.keystore"))
	text := func(i int) bool {
		return i >= 0 && i < len(list) && list[i].kind == stringToken && len(list[i].text) > 2 && list[i].text[0] == '"'
	}
	is := func(i int, sign string) bool { return i >= 0 && i < len(list) && list[i].text == sign }
	word := func(i int) bool { return i >= 0 && i < len(list) && list[i].kind == wordToken }
	// alone says if nothing else belongs to the value between these places.
	alone := func(before, after int) bool {
		if before >= 0 && list[before].kind == 0 {
			switch list[before].text {
			case ".", "?.", "::", "*", "/", "%", "-", "!", "@", ")", "]":
				return false
			}
		}
		if after < len(list) && (!list[after].breaks || is(after, ".") || is(after, "?.")) && list[after].kind == 0 {
			switch list[after].text {
			case ".", "?.", "::", "(", "[", "{", "!!", "=", "*", "/", "%", "-", "<":
				return false
			}
		}
		return true
	}
	// One declaration of a name, and where it is seen.
	type place struct {
		from, to int
		value    string // Nothing when it is not a plain text.
	}
	changed, room := false, 4*len(content)+1<<16
	provider := map[string]bool{"KeyProperties": true}
	for i := range list {
		if is(i, "KeyProperties") && is(i+1, "as") && word(i+2) { // import android.security.keystore.KeyProperties as Names
			provider[list[i+2].text] = true
		}
	}
	for range 8 { // One for each constant that is made of others.
		known := map[string][]place{}
		value := func(i int) string { // Of the name at this place.
			if !is(i-1, "val") || !is(i-2, "const") && !fixedName(list[i].text) {
				return ""
			}
			at := i + 1
			if is(at, ":") && is(at+1, "String") {
				at += 2
			}
			if after := at + 2; is(at, "=") && text(at+1) && len(list[at+1].text) < longest && (after >= len(list) || list[after].breaks || is(after, ";") || is(after, "}")) {
				return list[at+1].text
			}
			return ""
		}
		for i := range list {
			if word(i) && value(i) != "" {
				known[list[i].text] = nil
			}
		}
		var open []int // The { around.
		declare := func(i int, value string, all bool) {
			if places, some := known[list[i].text]; !some || !word(i) || len(places) > 64 {
				return
			}
			one := place{-1, len(list), value}
			if last := len(open) - 1; last >= 0 && !all {
				if at := open[last]; is(at-1, "object") && is(at-2, "companion") || is(at-2, "object") && is(at-3, "companion") {
					last--
				}
				if last >= 0 {
					one.from, one.to = open[last], list[open[last]].pair
				}
			}
			known[list[i].text] = append(known[list[i].text], one)
		}
		names := func(from, to int, end string) { // The names in a list such as (one, two).
			for i := from; i < to && !is(i, end); i++ {
				if word(i) && !is(i-1, ":") && !is(i-1, ".") {
					declare(i, "", false)
				}
			}
		}
		for i := 0; i < len(list) && len(known) != 0 && work.more(); i++ {
			switch token := list[i]; {
			case token.kind == 0 && token.text == "{":
				open = append(open, i)
				for j := i + 1; j < len(list) && j-i < 64; j++ { // { one, two -> ... }
					if is(j, "->") {
						names(i+1, j, "->")
						break
					}
					if list[j].kind == 0 && !is(j, ",") && !is(j, ":") && !is(j, ".") && !is(j, "(") && !is(j, ")") && !is(j, "?") && !is(j, "<") && !is(j, ">") {
						break
					}
				}
			case token.kind == 0 && token.text == "}":
				open = open[:max(0, len(open)-1)]
			case token.kind != wordToken:
			case is(i-1, "val") || is(i-1, "var"):
				declare(i, value(i), false)
			case (token.text == "val" || token.text == "var") && is(i+1, "("), token.text == "for" && is(i+1, "("):
				names(i+2, min(len(list), list[i+1].pair), "in")
			case is(i+1, ":") || is(i+1, "->"):
				declare(i, "", false)
			case is(i-1, ".") && len(open) == 0 && (i+1 >= len(list) || list[i+1].breaks || is(i+1, ";")) || is(i-1, "as"): // import a.b.NAME
				first := i - 1
				for first > 0 && !list[first].breaks && i-first < 64 {
					first--
				}
				if is(first, "import") {
					declare(i, "", true)
				}
			}
		}
		constant := func(i int) string {
			found := ""
			for _, one := range known[list[i].text] {
				if one.from < i && i < one.to {
					if found != "" || one.value == "" {
						return ""
					}
					found = one.value
				}
			}
			return found
		}
		next := make([]kotlinToken, 0, len(list))
		again := false
		put := func(i int, value string) {
			next = append(next, kotlinToken{text: value, line: list[i].line, kind: stringToken, breaks: list[i].breaks})
			again = true
			room -= len(value)
		}
		for i := 0; i < len(list) && work.more(); i++ {
			switch token := list[i]; {
			case token.kind == wordToken && android && provider[token.text] && is(i+1, ".") && word(i+2) && !is(i-1, ".") && androidNames[list[i+2].text] != "":
				put(i, strconv.Quote(androidNames[list[i+2].text]))
				i += 2
			case token.kind == wordToken && room > 0 && len(known[token.text]) != 0 && alone(i-1, i+1) &&
				(is(i-1, "+") || is(i+1, "+") && !list[i+1].breaks || is(i-1, "(") && is(i+1, ")") && is(i+2, "+") && (i == 1 || list[i-2].kind == 0)) && constant(i) != "":
				put(i, constant(i))
			case token.kind == 0 && token.text == "(" && text(i+1) && is(i+2, ")") && (i == 0 || list[i-1].kind == 0 && !is(i-1, ">") && !is(i-1, ")") && !is(i-1, "]")) && alone(i-1, i+3):
				put(i, list[i+1].text)
				i += 2
			case text(i) && alone(i-1, i+1):
				value, last := token.text, i
				for is(last+1, "+") && !list[last+1].breaks && text(last+2) && alone(last+1, last+3) && len(value)+len(list[last+2].text) < longest {
					value = value[:len(value)-1] + strings.TrimPrefix(list[last+2].text, `"`)
					last += 2
				}
				if last == i {
					next = append(next, token)
					continue
				}
				put(i, value)
				i = last
			default:
				next = append(next, token)
			}
		}
		if !again || len(next) == 0 {
			break
		}
		list, changed = next, true
	}
	if changed {
		kotlinPairs(list)
	}
	return list
}
