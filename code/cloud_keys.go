// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This reader finds keys that a program keeps in the key service of a cloud:
// AWS KMS, Google Cloud KMS and Azure Key Vault. Such a key is used without a
// library for cryptography, as in
//
//	kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
//	kms.sign(KeyId=key, Message=data, SigningAlgorithm="RSASSA_PSS_SHA_256")
//
// It reads a file from start to end and keeps a list of the brackets that are
// open. A name of a key or a method counts when it is in its place: a setting,
// an argument or a call on a builder. Elsewhere, as in a list or a comparison,
// it is only named. A call without such a name is listed for the inventory.

// A cloudGroup is what belongs together: the settings of one call.
type cloudGroup struct {
	call   *cloudUse
	use    string // What the key is for.
	used   bool   // Such a usage was given.
	bits   int    // For Azure, which has them next to the name of the family.
	curve  string
	open   bool // A setting has its value from elsewhere.
	filled bool // A setting says the method.
}

// A cloudUse is a call of the service.
type cloudUse struct {
	cloudCall
	service cloud
	start   int
	typed   bool // It is a type such as CreateKeyRequest, and no method of a client.
	inline  bool // Its settings are made right in it, as in createKey(b -> b.keySpec(x)).
	settled bool // It has an object with its settings, as in createKey(new CreateKeyRequest()).
	group   *cloudGroup
}

// A cloudItem is a name that was found.
type cloudItem struct {
	cloudName
	group *cloudGroup
	start int // Of the call, if the name is in one.
	at    int // Of the name.
	text  string
	used  bool     // It is in its place.
	given bool     // It is a value that something gets, as in spec = "RSA_2048".
	to    []string // What gets it, from the inside out. A value that a function gives has none.
}

// A cloudBracket is an open bracket.
type cloudBracket struct {
	kind     byte
	group    *cloudGroup // What the settings in it belong to.
	chain    *cloudGroup // The same for the calls of a builder in this statement.
	later    bool        // The call of this group is in an earlier statement.
	call     *cloudUse   // The call that it opens, or whose settings are right in it.
	name     string      // The name of the call that it opens.
	place    cloudKind   // What a value in it is for.
	apart    bool        // Its settings belong to a call in another statement.
	key      string      // The name before = or a colon.
	keyPlace cloudKind
	keyed    bool
	pair     string      // The name before a comma, as in spec, ok := specs[kind].
	also     string      // The same one, once there is a value for both.
	own      bool        // The setting is one of an object, as in request.KeySpec = x.
	given    bool        // Its values are given to something, as in getenv("SPEC", "RSA_2048").
	types    bool        // It declares a type or compares, so its names are no values.
	class    bool        // It is the body of a class in TypeScript.
	body     bool        // It is a block of code.
	loose    bool        // It is an object in the settings, such as tags, with names of its own.
	arrow    bool        // The argument is a function, as in b -> b.keySpec(x).
	answer   bool        // This statement builds an answer of the service, as in a test.
	typing   bool        // What comes after the colon is a type.
	declared bool        // What comes after = is a type, as in type Options = Base & {.
	gives    bool        // It is a part of the type that a function gives.
	made     bool        // It has the arguments of a new object.
	equals   bool        // The sign after the name was =, and no colon.
	first    int         // How many names there were before it.
	hit      bool        // The value has a name that is known.
	some     bool        // The value has something.
	choices  int         // The question marks that wait for their colon.
	builder  string      // The b of createKey(b -> b.keySpec(x)).
	fills    string      // The same in the block of createKey(b -> { b.keySpec(x); }).
	hidden   *cloudGroup // What this name was outside of the block.
	block    *cloudGroup // What a name alone sets in it, as in createKey { keySpec = x }.
	argument int
	service  cloud // The client that this statement began with.
}

type cloudReader struct {
	sourceCursor
	content  []byte
	services cloud
	open     []cloudBracket
	items    []cloudItem
	uses     []*cloudUse
	names    map[string]*cloudGroup // Objects with settings, by their name.
	types    map[string]cloudKind   // Other names for the types with the constants.
	clients  map[string]cloud
	waiting  map[cloudKind]map[string]bool // The names that such a setting gets its value from.
	sources  map[string][]string           // The names that a variable gets its value from: spec = SPECS[kind].
	linked   int                           // How many there are.
	passed   map[string]bool               // The names that a call gets as an argument.
	has      map[string]bool               // What was looked for in the whole file.
	declares string                        // In TypeScript, the name after the word type or interface.
	classes  bool                          // The word class came before.
	returns  bool                          // The type that a function gives comes next.
	closed   cloudBracket                  // The bracket that was closed last.
	counted  int
	limit    int
}

// Every file that uses one of the services has one of these parts. The secrets
// in Azure Key Vault have a library of their own, without keys.
const azureParts = "keyvault-keys KeyVault.Keys KeyVault::Keys azkeys keyvault_keys keyvault.keys keyvault/keys KeyVaultClient"

var cloudParts = func() (parts [][]byte) {
	for _, part := range strings.Fields("kms Kms KMS KeyManagement " + azureParts) {
		parts = append(parts, []byte(part))
	}
	return parts
}()

// cloudsIn says which services a file uses.
func cloudsIn(content []byte) (services cloud) {
	here := func(names string) bool {
		return slices.ContainsFunc(strings.Fields(names), func(name string) bool { return bytes.Contains(content, []byte(name)) })
	}
	if here(azureParts) {
		services |= azure
	}
	if !here("kms Kms KMS KeyManagement") {
		return services
	}
	if here("google Google gcp CryptoKeyVersion kmspb KeyRing") {
		services |= google
	}
	if here("aws Aws AWS amazon Amazon boto KeySpec keySpec key_spec SigningAlgorithm signingAlgorithm EncryptionAlgorithm KeyPairSpec") {
		services |= aws
	}
	return services
}

// cloudKeys reads the keys of cloud services in a source file. The findings of
// the other rules are given, so that no method is there twice. The names that
// belong to a call on another line are in read, for the same reason.
func cloudKeys(ctx context.Context, content []byte, language string, known []engine.Observation, limit int) (found, read []engine.Observation) {
	if !slices.ContainsFunc(cloudParts, func(part []byte) bool { return bytes.Contains(content, part) }) {
		return nil, nil // Most files, and quicker than reading them again.
	}
	services := cloudsIn(content)
	if services == 0 {
		return nil, nil
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return nil, nil
	}
	syntax := language
	if syntax == "javascript" {
		syntax = "typescript"
	}
	r := cloudReader{
		sourceCursor: sourceCursor{text: masked, code: starts, language: syntax, optional: syntax == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}},
		content:      content, services: services, open: []cloudBracket{{}}, limit: limit,
		names: map[string]*cloudGroup{}, types: map[string]cloudKind{}, clients: map[string]cloud{},
		waiting: map[cloudKind]map[string]bool{}, sources: map[string][]string{}, passed: map[string]bool{}, has: map[string]bool{},
	}
	r.read()
	r.follow()
	if measured := sourceWork(ctx); measured != nil {
		measured.searches += uint(len(masked))
	}
	if ctx.Err() != nil {
		return nil, nil
	}
	return r.finish(language, known)
}

// kotlinBlocks are words before a bracket that are no functions.
var kotlinBlocks = wordSet("if while for switch when catch return throw assert")

// contains says if the file has a text. Each is looked for once.
func (r *cloudReader) contains(text string) bool {
	found, known := r.has[text]
	if !known {
		found = bytes.Contains(r.content, []byte(text))
		r.has[text] = found
	}
	return found
}

// read goes through the file.
func (r *cloudReader) read() {
	previous := sourceToken{kind: lineToken}
	var before sourceToken // The one before that.
	last, lastOwner := "", ""
	chained := false // The last word was called on what came before it.
	more := 0        // Brackets that are too deep.
	for r.counted <= r.limit {
		token := r.next()
		here := &r.open[len(r.open)-1]
		if here.keyed && (here.kind == 0 || here.kind == '{') && r.newLine(previous, token) {
			r.endValue(here, true)
			r.declares = ""
		}
		switch token.kind {
		case 0:
			return
		case wordToken:
			whole, name, _ := r.dotted(token)
			if end := cloudEnds[name]; end != 0 && name != whole { // KeyType.RSA.equals(x) and KeySpec.RSA_2048.toString()
				if one := strings.TrimSuffix(whole, "."+name); r.typeOf(plainOwner(one)) != noCloudKind {
					whole, name = one, one[strings.LastIndexByte(one, '.')+1:]
					r.value(here, token, name, plainOwner(one), previous, last, end)
					before, previous, last, lastOwner, chained = previous, token, "", "", false
					continue
				}
			}
			owner := plainOwner(whole)
			chained = false
			if owner == "" && r.calledOn(before, previous) { // A sign that dotted does not read: a->b, and a.b in Rust.
				chained = true
				if owner = last; !r.afterWord(before, previous) {
					owner = ""
				}
			} else if owner == "" && previous.kind == '.' {
				chained = true
			}
			r.client(here, whole, name, previous, last)
			if r.language == "typescript" && previous.kind == wordToken {
				if last == "interface" || last == "type" {
					r.declares = name
				}
				r.classes = r.classes || last == "class"
			}
			if next := r.peek(); r.language == "c" && next.kind == wordToken && len(name) <= longestCloudName && !(previous.kind == wordToken && last == "class") && r.declared() {
				if call, service := r.settingsType(name, owner); service != 0 { // SignRequest request;
					r.names[cloudWord(r.word(next))] = r.newUse(call, service, token.start, true).group
				}
			}
			switch {
			case previous.kind == wordToken && last == "as" && r.language == "python" && here.service != 0:
				r.clients[cloudWord(name)] = here.service // with KeyManagementServiceClient() as client:
			case r.peek().kind == '(' || r.peek().kind == '{' && previous.kind != '.':
			default:
				r.value(here, token, name, owner, previous, last, plainConstant)
			}
			before, previous, last, lastOwner = previous, token, name, owner
			continue
		case stringToken:
			text, plain := r.literal(token)
			if !plain && r.language == "go" && r.text[token.start] == '`' && token.end-token.start > 2 {
				text, plain = string(r.text[token.start+1:token.end-1]), true
			}
			if plain {
				r.value(here, token, text, "", previous, last, quotedText)
				if (strings.EqualFold(here.name, "client") || here.name == "resource") && here.argument == 0 && !here.keyed && len(r.open) > 1 {
					if outer := &r.open[len(r.open)-2]; text == "kms" {
						r.found(outer, aws, "")
					} else if outer.keyed { // client = boto3.client("s3")
						delete(r.clients, cloudWord(outer.key))
					}
				}
			} else {
				here.some, text = true, ""
			}
			before, previous, last, lastOwner, chained = previous, token, text, "", false
			continue
		case '(', '[', '{':
			if len(r.open) == nameBrackets {
				more++
				break
			}
			r.enter(token, before, previous, last, lastOwner, chained)
		case ')', ']', '}':
			if more != 0 {
				more--
				break
			}
			if len(r.open) == 1 {
				break
			}
			r.endValue(here, false)
			inner := *here
			r.closed = inner
			r.returns = r.returns || inner.gives
			if next := r.peek(); r.language == "rust" && token.kind == '}' && next.kind == '=' && r.follows(next, '>') {
				for i := inner.first; i < len(r.items); i++ {
					r.items[i].used, r.items[i].given = false, false // An arm of a match.
				}
			}
			if inner.fills != "" {
				if r.names[inner.fills] = inner.hidden; inner.hidden == nil {
					delete(r.names, inner.fills)
				}
			}
			r.open = r.open[:len(r.open)-1]
			outer := &r.open[len(r.open)-1]
			if token.kind == ')' && inner.place != noCloudKind && inner.place == r.placeNow(outer) {
				outer.hit = outer.hit || inner.hit // aws.String("RSA_2048")
			}
			if outer.some = true; token.kind == ']' && previous.kind == stringToken && before.kind == '[' {
				lastOwner = inner.name // params["KeySpec"] = x, where last is KeySpec.
			} else {
				last, lastOwner = inner.name, ""
			}
			chained = false
		case ',', ';', lineToken:
			if token.kind == ',' && here.typing && here.kind != '(' {
				break // const settings: Record<string, unknown> = {
			}
			several := token.kind == ',' && !here.keyed && here.kind != '(' && previous.kind == wordToken && (r.language == "go" || r.language == "python")
			r.endValue(here, token.kind != ',')
			if here.pair = ""; several {
				here.pair = last
			}
			if here.arrow, here.builder = false, ""; token.kind == ',' {
				here.argument++
			} else {
				r.declares, r.returns = "", false
			}
		case '?':
			if next := r.peek().kind; previous.kind != '?' && strings.IndexByte("?.:),=;", next) < 0 {
				here.choices++
			}
		case '>':
			if token.start > 0 && r.text[token.start-1] == '=' {
				r.returns = false // (): Options => ({ ... })
			}
			if r.language == "java" && previous.kind == '-' {
				delete(r.names, cloudWord(last)) // createKey(r -> r.keySpec(x)) has an r of its own.
				here.builder = r.builder(here, token)
			}
			here.arrow = here.arrow || token.start > 0 && (r.text[token.start-1] == '-' || r.text[token.start-1] == '=')
		case ':', '=':
			r.assign(here, token, before, previous, last, lastOwner)
		}
		before, previous = previous, token
	}
}

// declared says if a name with a type before it is an object of its own, and no
// parameter. The name comes next.
func (r *cloudReader) declared() bool {
	look := r.sourceCursor
	look.next()
	switch look.next().kind {
	case ';', '=', '{':
		return true
	case '(': // SignRequest request(name), and no SignRequest make(int a).
		last := look.next()
		for count := 0; count < 12 && last.kind != ')' && last.kind != ','; count++ {
			token := look.next()
			if last.kind == wordToken && token.kind == wordToken || token.kind == 0 {
				return false
			}
			last = token
		}
		return look.text[last.start-1] != '('
	}
	return false
}

// calledOn says if a word is called on a value with a sign that is no dot, or
// with the single dot of Rust. The last two tokens are given.
func (r *cloudReader) calledOn(before, previous sourceToken) bool {
	return r.language == "rust" && previous.kind == '.' || previous.kind == '>' && before.kind == '-' && before.end == previous.start
}

// afterWord says if there is a name right before that sign.
func (r *cloudReader) afterWord(before, previous sourceToken) bool {
	at := previous.start - 1
	if previous.kind == '>' {
		at = before.start - 1
	}
	for at >= 0 && (r.text[at] == ' ' || r.text[at] == '\n' || r.text[at] == '\t' || r.text[at] == '\r') {
		at--
	}
	return at >= 0 && sourceWord(r.text[at])
}

// newLine says if a statement is over because the next one is on another line,
// in a language that needs no sign for that.
func (r *cloudReader) newLine(previous, token sourceToken) bool {
	if r.language != "go" && r.language != "typescript" || token.kind != wordToken {
		return false
	}
	switch previous.kind {
	case wordToken, stringToken, ')', ']', '}':
		return bytes.IndexByte(r.text[previous.end:token.start], '\n') >= 0
	}
	return false
}

// placeNow is what a value at this place is for.
func (r *cloudReader) placeNow(here *cloudBracket) cloudKind {
	switch {
	case here.keyed:
		return here.keyPlace
	case here.call != nil && here.call.takes != noCloudKind && here.call.argument == here.argument && here.kind == '(':
		return here.call.takes
	}
	return here.place
}

// placeOf reads the name of a setting. Of a call, it is one that sets it, as in
// keySpec(x) and SetKeySpec(x), and no type, as in KeySpec(x).
func (r *cloudReader) placeOf(name string, call bool) cloudKind {
	if len(name) > longestCloudName {
		return noCloudKind
	}
	for _, start := range [...]string{"set", "Set", "with", "With"} {
		if rest, found := strings.CutPrefix(name, start); found && rest != "" && (rest[0] == '_' || rest[0] >= 'A' && rest[0] <= 'Z') {
			return r.enabled(cloudPlaces[cloudWord(rest)])
		}
	}
	if call && name != "" && name[0] >= 'A' && name[0] <= 'Z' {
		return noCloudKind
	}
	return r.enabled(cloudPlaces[cloudWord(name)])
}

// enabled leaves out what belongs to a service that the file does not use.
func (r *cloudReader) enabled(kind cloudKind) cloudKind {
	if kind.cloud()&r.services == 0 && !(kind == googleAlgorithm && r.services&azure != 0) {
		return noCloudKind
	}
	return kind
}

// assign reads the name before = or a colon.
func (r *cloudReader) assign(here *cloudBracket, token, before, previous sourceToken, last, owner string) {
	switch {
	case token.kind == '=' && r.language == "php" && r.follows(token, '>'):
		r.next()
	case token.kind == '=' && !r.assigns(token):
		if token.start == 0 || r.text[token.start-1] != ':' || r.follows(token, '=') { // Not := of Go.
			return
		}
	case token.kind == ':' && here.choices > 0:
		here.choices-- // The other value of a choice.
		return
	}
	if token.kind == '=' && here.typing {
		// const settings: CreateKeyCommandInput = {, or KeySpec: string = "RSA_2048"
		here.typing, here.hit, here.some, here.equals = false, false, false, true
		return
	}
	if r.returns = r.language == "typescript" && token.kind == ':' && previous.kind == ')'; r.returns {
		return
	}
	if previous.kind != wordToken && previous.kind != stringToken && previous.kind != ']' && !(previous.kind == '?' && token.kind == ':') && !(previous.kind == ':' && token.kind == '=') {
		here.keyed = here.keyed && previous.kind == ')' && token.kind == '='
		return
	}
	if token.kind == '=' && here.keyed && here.keyPlace != noCloudKind && here.own && r.placeOf(last, false) == noCloudKind {
		return // KeySpec: str = "RSA_2048"
	}
	place := noCloudKind
	// In a list of settings, or as a part of an object. A name alone is a variable.
	listed := before.kind == '{' || before.kind == ',' || before.kind == '(' || before.kind == '[' || previous.kind == ']' || previous.kind == '?'
	if listed || owner != "" || token.kind == ':' && here.kind == '{' {
		place = r.placeOf(last, false)
	}
	if here.loose && place > awsMAC || token.kind == ':' && here.kind == '{' && r.language == "csharp" { // x is { KeySpec: y }
		place = noCloudKind
	}
	if token.kind == '=' && place == noCloudKind && owner == "" && here.kind != '(' && previous.kind == wordToken {
		delete(r.names, cloudWord(last)) // It is another object from here on.
	}
	var block *cloudGroup
	if token.kind == '=' && here.body && (owner == "" && before.kind != wordToken || owner == "this") {
		if block = r.block(); block != nil {
			place = r.placeOf(last, false)
		}
	}
	here.key, here.keyPlace, here.keyed, here.own = last, place, true, place != noCloudKind
	here.hit, here.some, here.typing = false, false, token.kind == ':' && r.typed(here, before, last)
	if previous.kind != ':' { // The sign := is read as two.
		here.also, here.pair = here.pair, ""
	}
	here.declared = token.kind == '=' && r.declares != "" && last == r.declares
	here.equals = token.kind == '=' && !(r.language == "php" && r.text[token.start+1] == '>')
	if place != noCloudKind && block != nil {
		here.chain, here.later = block, true
	} else if place != noCloudKind && owner != "" {
		here.chain, here.later = r.groupOf(owner), true
	}
}

// kotlinSDK says if the file uses the library that AWS has for Kotlin alone.
func (r *cloudReader) kotlinSDK() bool {
	return r.language == "java" && r.contains("aws.sdk.kotlin")
}

// block is the group of the call whose block this is. The library of AWS for
// Kotlin has the settings there without a name before them:
// createKey { keySpec = x }.
func (r *cloudReader) block() *cloudGroup {
	for at := len(r.open) - 1; at >= 0 && r.kotlinSDK(); at-- {
		if of := &r.open[at]; of.block != nil {
			return of.block
		}
	}
	return nil
}

// typed says if a type comes after a name and its colon.
func (r *cloudReader) typed(here *cloudBracket, before sourceToken, name string) bool {
	switch r.language {
	case "typescript":
		if here.kind == '(' || here.class {
			return true
		}
		return before.kind == wordToken && typescriptNames[r.word(before)]
	case "python":
		// settings: dict = {}, and no if small: spec = x.
		return (before.kind == 0 || before.kind == lineToken || before.kind == '(' || before.kind == ',') && here.kind != '{' && name != "else" && name != "try" && name != "finally"
	}
	return false
}

var typescriptNames = wordSet("const let var public private protected readonly static declare")

// groupOf is the group of an object with this name.
func (r *cloudReader) groupOf(name string) *cloudGroup {
	name = cloudWord(name)
	group := r.names[name]
	if group == nil {
		group = &cloudGroup{}
		r.names[name] = group
	}
	return group
}

// settings is the group that a setting right in this bracket belongs to.
func (r *cloudReader) settings(here *cloudBracket) *cloudGroup {
	if here.keyed && here.chain != nil {
		return here.chain
	}
	if here.group == nil {
		here.group = &cloudGroup{}
		r.keep(len(r.open)-2, here.group)
	}
	return here.group
}

// keep remembers a group by the name that gets it: params = {KeySpec: x}.
func (r *cloudReader) keep(outer int, group *cloudGroup) {
	for ; outer >= 0; outer-- {
		if of := &r.open[outer]; of.keyed && of.keyPlace == noCloudKind {
			r.names[cloudWord(of.key)] = group
			return
		} else if of.kind != '(' || of.name != "" && of.name != "dict" {
			return
		}
	}
}

// enter opens a bracket and says what is in it.
func (r *cloudReader) enter(token, before, previous sourceToken, last, owner string, chained bool) {
	here := &r.open[len(r.open)-1]
	next := cloudBracket{kind: token.kind, group: here.group, types: here.types, apart: here.apart, loose: here.loose, first: len(r.items)}
	made := r.language == "csharp" && token.kind == '{' && previous.kind == ')' && r.closed.made // new CryptoKey() { Purpose = x }
	if of := r.closed; made && of.call != nil && of.call.typed {
		next.group, next.call = of.group, of.call
		r.open = append(r.open, next)
		return
	}
	if made {
		last = r.closed.name
	}
	if token.kind == '{' && !made && r.starts(here, before, previous) {
		// A block of code has nothing to do with the call that it stands in.
		next = cloudBracket{kind: token.kind, body: true, class: r.classes, first: len(r.items)}
		if here.builder != "" { // Only what it does with the b of createKey(b -> { b.keySpec(x); }).
			here.call.inline = true
			next.fills, next.hidden = here.builder, r.names[here.builder]
			r.names[here.builder] = here.call.group
			if here.builder == "it" && r.kotlinSDK() {
				next.block = here.call.group
			}
		}
		r.classes, r.declares, r.returns = false, "", false
		r.open = append(r.open, next)
		return
	}
	if token.kind == '{' {
		if r.classes {
			next.class, next.body, r.classes = true, true, false
		}
		// f(x: { KeySpec: "RSA_2048" }), (): { KeySpec: "RSA_2048" }, x as { ... } and x is { ... }
		// Also Base & { ... }, <T extends { ... }> and meta == { ... }.
		if here.typing || here.declared || r.returns || previous.kind == '<' || r.compared(previous) ||
			previous.kind == wordToken && ((last == "as" || last == "extends") && r.language == "typescript" || last == "is" && r.language == "csharp") {
			next.types, next.gives = true, r.returns
		}
		r.returns = false
	}
	if here.keyed && here.keyPlace == noCloudKind {
		word := cloudWord(here.key)
		// { KeyMetadata: { KeySpec: "RSA_2048" } } and extra={"KeySpec": "RSA_2048"}
		next.types = next.types || token.kind != '(' && (strings.HasSuffix(word, "metadata") || cloudAside[word])
		next.loose = next.loose || here.group != nil && here.group.call != nil && token.kind != '(' && !cloudContainers[word]
	}
	if token.kind == '{' && r.declares != "" { // interface Options { KeySpec: "RSA_2048" }
		next.types = next.types || !here.keyed
		r.declares = ""
	}
	direct := here.call != nil && here.group == here.call.group && (previous.kind == '(' || previous.kind == ',' || previous.kind == '&') && token.kind != '('
	if direct {
		next.call = here.call
	}
	if previous.kind == wordToken || made {
		next.name, next.made = last, before.kind == wordToken && r.word(before) == "new"
		next.types = next.types || cloudChecks(last) || cloudAnswer(last) || owner == "objects" // Key.objects.get(key_spec="RSA_2048")
	} else if token.kind == '(' && previous.kind != ')' && previous.kind != ']' && previous.kind != '>' {
		next.place, next.given = r.placeNow(here), here.given // Only for the order.
	}
	if token.kind == '(' && previous.kind == '>' && r.language == "go" || token.kind == '(' && previous.kind == ']' {
		next.place = r.placeNow(here) // to.Ptr[azkeys.KeyType](x)
	}
	if next.name == "" {
		r.open = append(r.open, next)
		return
	}
	name := previous.start // Of the last part of the name.
	if at := bytes.LastIndex(r.text[previous.start:token.start], []byte(last)); at > 0 {
		name += at
	}
	call, service, typed := r.callOf(here, last, owner, token.kind, chained, before, name)
	switch {
	case call.about != "":
		next.types, next.loose = false, false
		use := here.call
		if typed && use != nil && !use.typed && sameCall(use.about, call.about) {
			// createRsaKey(new CreateRsaKeyOptions(name)): both are one call, and
			// what comes before the settings, as in Sign(ctx, ...), says nothing.
			use.typed, use.settled, use.group.open = true, true, false
		} else {
			start := previous.start
			if !typed { // The line with the name of the method.
				start = name
			}
			use = r.newUse(call, service, start, typed)
		}
		if here.call != nil && !typed {
			here.call.inline = true
		}
		next.group, next.call, next.apart = use.group, use, false
		here.later = false
		if typed || r.language == "rust" { // Its settings can come in a chain, or later.
			here.chain = use.group
			if here.keyed && here.keyPlace == noCloudKind {
				r.names[cloudWord(here.key)] = use.group
			}
		}
	case token.kind == '(':
		if here.call != nil && owner != "" {
			if group := r.names[cloudWord(owner)]; group != nil && group.call != nil && group.call.typed {
				here.call.group.filled = true // createKey(request.build())
			} else {
				here.call.inline = true
			}
		}
		here.answer = here.answer || cloudAnswer(owner) && (last == "builder" || last == "newBuilder")
		if next.types = next.types || here.answer; next.types {
			break
		}
		if of, known := parametersOf(last, owner); known && r.services&azure != 0 {
			r.use(here, of, name, name, last) // EncryptParameters.RsaOaepParameters(data)
			here.hit = true
			break
		}
		if group := r.names[cloudWord(owner)]; owner != "" && group != nil {
			here.chain, here.later = group, true // request.WithKeyId(id).WithKeySpec(x)
		}
		if place := r.placeOf(last, true); place != noCloudKind && (chained || owner != "") {
			next.place = place
			switch {
			case here.chain != nil:
				next.group = here.chain
			case here.group != nil && here.kind == '(':
				next.group = here.group
			default:
				next.group = &cloudGroup{}
				if owner != "" {
					r.names[cloudWord(owner)] = next.group
				} else if here.keyed && here.keyPlace == noCloudKind {
					r.names[cloudWord(here.key)] = next.group
				}
			}
			here.chain, next.apart = next.group, here.apart || here.later
			break
		}
		if group := r.block(); group != nil && here.body && owner == "" && !chained && !here.keyed && !kotlinBlocks[last] {
			group.open = true // createKey { configure() }, where the function can set anything.
		}
		r.comes(last, owner)
		r.comes(returned, "")
		if next.place = r.placeNow(here); next.place != noCloudKind {
			r.awaits(next.place, returned, "")
			r.awaits(next.place, last, owner)
			r.awaits(next.place, owner, "")
		} else if here.call != nil && !here.call.settled && !here.arrow && here.kind == '(' && !here.keyed && here.argument >= here.call.from {
			here.call.group.open = true // createKey(settings(spec))
		}
		lower := strings.ToLower(last)
		next.given = here.given || here.keyed && here.keyPlace == noCloudKind && (strings.Contains(lower, "get") || strings.Contains(lower, "env") || strings.HasPrefix(lower, "unwrap_or"))
		if here.chain != nil && chained {
			next.group = here.chain
		} else if here.chain != nil && here.keyed && here.later && next.place != noCloudKind {
			next.group, next.apart = here.chain, true // settings.kty = Some(KeyType::Rsa)
		} else if here.kind != '(' && here.group != nil && here.group.call == nil {
			next.group = nil // A call of its own in a block of code.
		}
	}
	if len(next.name) > longestCloudName {
		next.name = ""
	}
	r.open = append(r.open, next)
}

// builder gives the b of createKey(b -> b.keySpec(x)). Only the Java library of
// AWS has this form, which Kotlin uses as well.
func (r *cloudReader) builder(here *cloudBracket, arrow sourceToken) string {
	if here.call == nil || here.kind != '(' || here.group != here.call.group || here.call.service != aws {
		return ""
	}
	text := bytes.TrimRight(r.text[:arrow.start-1], " \t\r\n")
	typed := len(text) != 0 && text[len(text)-1] == ')' // (CreateKeyRequest.Builder b) ->
	if typed {
		text = text[:len(text)-1]
	}
	start, name := nameBefore(text, len(text))
	text = bytes.TrimRight(text[:start], " \t\r\n")
	if typed && len(name) == 0 {
		return "it" // Kotlin has no name in createKey { it.keySpec(x) }.
	}
	if len(name) == 0 || len(name) > longestCloudName || typed && bytes.HasSuffix(text, []byte(",")) {
		return ""
	}
	return cloudWord(string(name))
}

// handsOn notes that the builder is given to a function, which can set
// anything: createKey(b -> configure(b)).
func (r *cloudReader) handsOn(text string) {
	for at := len(r.open) - 1; at >= 0; at-- {
		if of := &r.open[at]; of.builder != "" {
			of.call.group.open = of.call.group.open || of.builder == cloudWord(text) || text == "this" && of.call.group == r.block()
			return
		}
	}
}

// starts says if a brace opens a block of code, as in (error, data) => { and
// function (error, data) {.
func (r *cloudReader) starts(here *cloudBracket, before, previous sourceToken) bool {
	switch {
	case previous.kind == ')',
		previous.kind == '>' && previous.start > 0 && (r.text[previous.start-1] == '=' || r.text[previous.start-1] == '-'), // Java has b -> {.
		previous.kind == '|' && r.language == "rust",
		previous.kind == wordToken && r.language == "go" && before.kind == ')': // func() error {
		return true
	}
	// make(): Promise<void> {, and no make(): { KeySpec: string }.
	return r.returns && previous.kind != ':' && previous.kind != '<' && previous.kind != '|' && previous.kind != '&' && previous.kind != ','
}

// compared says if a value after this sign is only compared.
func (r *cloudReader) compared(previous sourceToken) bool {
	at := previous.start - 1
	return at >= 0 && previous.kind == '=' && (r.text[at] == '=' || r.text[at] == '!')
}

// cloudContainers are the objects in the settings of Google Cloud that say more
// about the key.
var cloudContainers = wordSet("cryptokey versiontemplate template cryptokeyversiontemplate keytemplate cryptokeyversion request input params options")

// cloudChecks says if a call only compares or looks something up, as in
// z.literal("RSA_2048"), find({ keySpec: "RSA_2048" }) and assertEquals(x, y).
func cloudChecks(name string) bool {
	word := cloudWord(name)
	if cloudCheckNames[word] {
		return true
	}
	for _, start := range [...]string{"assert", "expect", "toequal", "tobe", "tomatch", "tohavebeen", "tocontain", "tostrict"} {
		if strings.HasPrefix(word, start) {
			return true
		}
	}
	return strings.HasSuffix(word, "calledwith") || strings.HasSuffix(word, "calledoncewith") || strings.HasSuffix(word, "equal") || strings.HasSuffix(word, "equals")
}

var cloudCheckNames = wordSet("valid literal oneof anyof enum nativeenum union allow isin in includes include contains has matches picklist eq ne eqls " +
	"filter filterby find findone findall findmany findfirst findunique where exclude query lookup")

// cloudAside are settings with what is looked for or written to a log.
var cloudAside = wordSet("extra where filter filters exclude")

// cloudAnswer says if a type is what the service answers, which a program only
// makes for its tests.
func cloudAnswer(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, end := range [...]string{"Metadata", "Response", "Result", "Output", "Reply"} {
		if strings.HasSuffix(name, end) {
			return true
		}
	}
	return false
}

// parametersOf reads the method in EncryptParameters.RsaOaepParameters(data) of
// C# and createRsaOaepParameters(data) of Java.
func parametersOf(name, owner string) (cloudName, bool) {
	if owner != "EncryptParameters" && owner != "DecryptParameters" {
		return cloudName{}, false
	}
	word, _ := strings.CutSuffix(strings.TrimPrefix(cloudWord(name), "create"), "parameters")
	of, known := cloudNames[azureEncryption][word]
	return of, known
}

// awaits notes the name that a setting has its value from.
func (r *cloudReader) awaits(place cloudKind, name, owner string) {
	word := cloudWord(name)
	if plainCloudNames[word] && owner != "" {
		word = cloudWord(owner) // Spec.SIGN.value
	} else if plainCloudNames[word] {
		word = "=" + word // function make(type = "RSA_2048"), and no { type: "RSA_2048" }.
	}
	if word == "" || plainCloudNames[word] {
		return
	}
	if r.waiting[place] == nil {
		r.waiting[place] = map[string]bool{}
	}
	r.waiting[place][word] = true
}

// returned stands for the names that functions give: return SPECS[kind].
const returned = "return"

// link notes that a variable has its value from this name.
func (r *cloudReader) link(variable, name, owner string) {
	if name = cloudWord(name); plainCloudNames[name] || name == "" {
		name = cloudWord(owner) // SPECS.get(kind)
	}
	if name != "" && !plainCloudNames[name] && name != variable && r.linked <= 16*(r.limit+1) {
		r.linked++
		r.sources[variable] = append(r.sources[variable], name)
	}
}

// comes notes where the variable at this place has its value from.
func (r *cloudReader) comes(name, owner string) {
	for at := len(r.open) - 1; at >= 0; at-- {
		of := &r.open[at]
		if of.keyed {
			if of.keyPlace == noCloudKind {
				r.link(cloudWord(of.key), name, owner)
				if of.also != "" {
					r.link(cloudWord(of.also), name, owner)
				}
			}
			return
		}
		if of.kind != '(' || of.body {
			return
		}
	}
}

// follow adds the names that the waiting ones have their values from.
func (r *cloudReader) follow() {
	for _, names := range r.waiting {
		next := make([]string, 0, len(names))
		for name := range names {
			next = append(next, name)
		}
		for len(next) != 0 {
			name := next[len(next)-1]
			next = next[:len(next)-1]
			for _, source := range r.sources[name] {
				if !names[source] {
					names[source] = true
					next = append(next, source)
				}
			}
		}
	}
}

// plainCloudNames are too common to say which value is meant.
var plainCloudNames = wordSet("value name id type key label text default data get item option self this")

// awaited says if a call gets this name from a variable or a function.
func (r *cloudReader) awaited(item cloudItem) bool {
	if !item.given {
		return false
	}
	places := []cloudKind{item.kind}
	if item.kind == azureSigning || item.kind == azureEncryption {
		places = append(places, googleAlgorithm) // { algorithm: x }
	}
	for _, place := range places {
		if len(item.to) == 0 && len(r.waiting[place]) != 0 || slices.ContainsFunc(item.to, func(name string) bool { return r.waits(place, name) }) {
			return true
		}
	}
	return false
}

// waits says if a setting has its value from this name. A name that is passed
// to a function is taken for the parameter with its last word: DEFAULT_KEY_SPEC
// for spec.
func (r *cloudReader) waits(place cloudKind, name string) bool {
	names := r.waiting[place]
	if names[name] {
		return true
	}
	for start := 1; r.passed[name] && start+3 < len(name); start++ {
		if names[name[start:]] {
			return true
		}
	}
	return false
}

// givenTo lists the names that get a value at this place, from the inside out.
func (r *cloudReader) givenTo() (names []string) {
	for at := len(r.open) - 1; at >= 0 && at > len(r.open)-9; at-- {
		of := &r.open[at]
		if of.keyed {
			word := cloudWord(of.key)
			if plainCloudNames[word] && of.equals {
				word = "=" + word
			}
			names = append(names, word)
			if of.also != "" {
				names = append(names, cloudWord(of.also))
			}
		}
		if of.kind == '{' && of.name != "" { // enum Specs { SIGN = "RSA_2048" }
			names = append(names, cloudWord(of.name))
		}
		if of.body {
			break
		}
	}
	return names
}

// settingsType says which call a type holds the settings of.
func (r *cloudReader) settingsType(name, owner string) (cloudCall, cloud) {
	if cloudWord(owner) == "kms" {
		// new kms.Key(this, "Signing", {keySpec: x}) of the CDK and of Pulumi.
		if name == "Key" && r.services&aws != 0 {
			call := cloudCalls[aws]["createkey"]
			call.from = 1
			return call, aws
		}
		if name == "CryptoKey" && r.services&google != 0 && r.contains("pulumi") {
			call := cloudCalls[google]["createcryptokey"]
			call.from = 1
			return call, google
		}
	}
	if name == "Key" && owner == "" && r.services&aws != 0 && (r.contains("aws-cdk-lib/aws-kms") || r.contains("@aws-cdk/aws-kms")) {
		call := cloudCalls[aws]["createkey"]
		call.from = 1
		return call, aws
	}
	for _, end := range cloudRequests {
		base, found := strings.CutSuffix(name, end)
		if !found || base == "" || r.language == "go" && end == "Input" && !strings.Contains(cloudWord(owner), "kms") {
			continue
		}
		base = cloudWord(base)
		for _, service := range [...]cloud{aws, google, azure} {
			if service&r.services == 0 || (service == azure) != (end == "Options" || end == "Parameters") {
				continue
			}
			if call, known := cloudCalls[service][base]; known && r.imported(name) {
				return call, service
			}
		}
	}
	return cloudCall{}, 0
}

// imported says if a type can come from the library of a service. Many programs
// have a SignRequest of their own.
func (r *cloudReader) imported(name string) bool {
	if r.language != "java" {
		return true
	}
	return r.contains("."+name) || r.contains("kms.model.*") || r.contains("kms.v1.*") || r.contains("keyvault.keys")
}

func (r *cloudReader) newUse(call cloudCall, service cloud, start int, typed bool) *cloudUse {
	use := &cloudUse{cloudCall: call, service: service, start: start, typed: typed, group: &cloudGroup{}}
	use.group.call = use
	if len(r.uses) <= r.limit {
		r.uses = append(r.uses, use)
	}
	return use
}

// sameCall says if a call of a client can have settings of this type. In Go,
// KeyOperationParameters is for four of them.
func sameCall(call, settings string) bool {
	return call == settings || settings == "keyoperation" && (call == "encrypt" || call == "decrypt" || call == "wrapkey" || call == "unwrapkey")
}

// makes says if a type and a brace after this token make an object, and do not
// declare the type or say what a function gives.
func (r *cloudReader) makes(before sourceToken) bool {
	switch before.kind {
	case wordToken:
		word := r.word(before)
		return word == "new" || word == "return" || word == "co_return" || word == "else" || word == "in"
	case ')', '*':
		return false
	case '>':
		return before.start > 0 && r.text[before.start-1] == '='
	case ':':
		return r.language != "c" // class Mine : public SignRequest {
	}
	return true
}

// callOf says which call of a service a name is, if it is one. The name starts
// at this place.
func (r *cloudReader) callOf(here *cloudBracket, name, owner string, open byte, chained bool, before sourceToken, at int) (call cloudCall, service cloud, typed bool) {
	if len(name) > longestCloudName || len(owner) > longestCloudName {
		return call, 0, false
	}
	one := func(service cloud, name string) bool {
		if r.services&service != 0 && call.about == "" {
			call = cloudCalls[service][name]
		}
		return call.about != ""
	}
	// A type: new CreateKeyCommand({...}), kms.CreateKeyInput{...} and CreateKeyRequest.builder().
	word, made := name, before.kind == wordToken && r.word(before) == "new"
	if open == '{' {
		made = made || (r.language == "go" && owner != "" || r.language == "c" || r.language == "rust") && r.makes(before)
	} else if r.language == "python" || r.language == "c" {
		made = made || owner != "" || before.kind == '='
	}
	if open == '(' && r.language == "java" && strings.HasSuffix(name, "Request") && bytes.HasPrefix(r.text[at+len(name):], []byte("(() -> {")) && r.kotlinSDK() {
		made = true // CreateKeyRequest { keySpec = x } in Kotlin
	}
	if name == "builder" || name == "newBuilder" || r.language == "rust" && (name == "new" || name == "default") {
		word, made = owner, true
	}
	if made {
		if call, service = r.settingsType(word, owner); service != 0 {
			return call, service, true
		}
	}
	if open != '(' || r.language == "c" && at > 0 && r.text[at-1] == ':' { // Store::Sign(x) { ... }
		return call, 0, false
	}
	// A method of a client: kms.create_key(...).
	word = cloudWord(name)
	for _, end := range [...]string{"async", "withresponse"} {
		word = strings.TrimSuffix(word, end)
	}
	client := cloudWord(owner)
	from := r.clients[client]
	if from == 0 && client == "" && chained {
		from = here.service
	}
	if from == 0 {
		from = cloudClients[client] & r.services
	}
	if from == 0 { // By its name it can be one or two of them.
		switch {
		case strings.Contains(client, "kms") && (strings.Contains(client, "google") || strings.Contains(client, "gcp") || strings.Contains(client, "gcloud")):
			from = google & r.services
		case strings.Contains(client, "kms"):
			from = (aws | google) & r.services
		case strings.Contains(client, "crypto") && strings.Contains(client, "client"):
			from = azure & r.services
		}
	}
	for _, service := range [...]cloud{aws, google, azure} {
		if from != 0 && service&from == 0 {
			continue
		}
		if one(service, word) && (from != 0 || (call.unique || service == azure) && (owner != "" || chained)) {
			call.unsure = from == 0 && !call.unique
			return call, service, false
		}
		call = cloudCall{}
	}
	return call, 0, false
}

// client notes the name of a client, as in kms = boto3.client("kms"), or in a
// declaration: private final KmsClient kms;
func (r *cloudReader) client(here *cloudBracket, whole, name string, previous sourceToken, last string) {
	if len(name) > longestCloudName {
		return
	}
	word := cloudWord(name)
	service := cloudClients[word]
	if service == 0 && len(whole) <= 2*longestCloudName {
		package_ := cloudWord(whole)
		switch {
		case word == "kms" && previous.kind == wordToken && last == "new", word == "client" && strings.Contains(package_, "kms."), word == "new" && package_ == "kms.new", word == "newfromconfig" && package_ == "kms.newfromconfig":
			service = aws
		case word == "newkeymanagementclient":
			service = google
		case word == "client" && r.language == "rust" && r.contains("aws_sdk_kms"):
			service = aws
		case word == "client" && strings.Contains(package_, "azkeys."), word == "newclient" && package_ == "azkeys.newclient":
			service = azure
		case word == "new" || word == "builder" || word == "create" || word == "defaultclient" || word == "factory":
			service = cloudClients[cloudWord(plainOwner(whole))]
			if r.language == "rust" && strings.Contains(package_, "kms.client") {
				service = aws
			}
		}
	}
	if service &= r.services; service == 0 {
		return
	}
	declared := ""
	if next := r.peek(); next.kind == wordToken && r.language != "typescript" && r.language != "python" && r.language != "go" {
		declared = r.word(next) // KmsClient kms
	} else if previous.kind == '*' {
		declared = last // kms *kms.Client
	}
	r.found(here, service, declared)
}

// found gives a client its name: the one that is declared, or the one that
// gets it.
func (r *cloudReader) found(here *cloudBracket, service cloud, declared string) {
	here.service = service
	if declared == "" && here.keyed {
		declared = here.key
	}
	if declared != "" && len(declared) <= longestCloudName {
		r.clients[cloudWord(declared)] = service
	}
}

// constant reads the name of a constant: KeySpec.RSA_2048, or
// types.KeySpecRsa2048 in Go.
func (r *cloudReader) constant(name, owner string) (cloudName, bool) {
	if len(name) > longestCloudName || len(owner) > longestCloudName {
		return cloudName{}, false
	}
	if kind := r.typeOf(owner); kind != noCloudKind {
		of, known := cloudNames[kind][cloudWord(name)]
		return of, known
	}
	if owner != "" && r.language != "go" { // The type can have another name here.
		if of, known := cloudTexts[name]; known && of.kind.cloud()&r.services != 0 {
			return of, true
		}
	}
	if r.language == "go" {
		for _, of := range cloudGoTypes {
			if rest, found := strings.CutPrefix(name, of.name); found && of.kind.cloud()&r.services != 0 {
				if one, known := cloudNames[of.kind][cloudWord(rest)]; known {
					return one, true
				}
			}
		}
	}
	return cloudName{}, false
}

func (r *cloudReader) typeOf(name string) cloudKind {
	word := cloudWord(name)
	kind := cloudTypes[word]
	if kind == noCloudKind {
		kind = r.types[word]
	}
	if kind.cloud()&r.services == 0 {
		return noCloudKind
	}
	return kind
}

// fits says if a name of this kind can be the value of this place.
func fits(kind, place cloudKind) bool {
	switch place {
	case googleAlgorithm:
		return kind == googleAlgorithm || kind == azureSigning || kind == azureEncryption
	case awsSigning:
		return kind == awsSigning || kind == azureSigning
	case awsEncryption:
		return kind == awsEncryption || kind == azureEncryption
	}
	return kind == place
}

// A cloudForm is how a name is written.
type cloudForm byte

const (
	plainConstant    cloudForm = iota + 1
	comparedConstant           // KeyType.RSA.equals(x)
	quotedText
)

// cloudEnds are the methods on a constant that say nothing new about it.
var cloudEnds = map[string]cloudForm{
	"equals": comparedConstant, "Equals": comparedConstant,
	"toString": plainConstant, "ToString": plainConstant, "name": plainConstant, "value": plainConstant, "Value": plainConstant,
}

// value reads one word or text of a value.
func (r *cloudReader) value(here *cloudBracket, token sourceToken, text, owner string, previous sourceToken, last string, form cloudForm) {
	next, quoted, types := r.peek(), form == quotedText, here.types || here.typing || here.declared
	if next.kind == '=' && r.assigns(next) || next.kind == ':' && here.choices == 0 && r.language != "python" {
		if !quoted && here.kind != 0 && !here.keyed && r.language != "go" || next.kind == '=' {
			return // The name of a setting or of a variable.
		}
	}
	place := r.placeNow(here)
	defer func() { here.some = true }()
	if place == azureSize && !quoted {
		if bits := keySize(text); bits != 0 {
			group := r.settings(here)
			group.bits, here.hit = bits, true
		}
		return
	}
	of, known := cloudName{}, false
	if !quoted {
		of, known = r.constant(text, owner)
	}
	if !known && place != noCloudKind && len(text) <= longestCloudName && (quoted || owner == "" || strings.Contains(text, "_") && strings.ToUpper(text) == text) {
		// The text or the constant alone, in its place.
		if of, known = cloudNames[place][cloudWord(text)]; !known && place == googleAlgorithm && here.group != nil && here.group.call != nil && here.group.call.service == azure {
			if of, known = cloudNames[azureSigning][cloudWord(text)]; !known {
				of, known = cloudNames[azureEncryption][cloudWord(text)]
			}
		}
		known = known && (quoted || of.kind.cloud() != azure)
	}
	if !known && quoted {
		if of, known = cloudTexts[text]; known && of.kind.cloud()&r.services == 0 {
			known = false
		}
	}
	if quoted && known && here.group != nil && here.group.call != nil && here.group.call.unsure {
		return // jwt.sign(payload, key, { algorithm: "ES256" }) is no call of a client.
	}
	if !known {
		if place != noCloudKind && !quoted && !types {
			r.awaits(place, text, owner)
		}
		if !types && !quoted {
			if previous.kind == wordToken && last == "return" || previous.kind == '>' && previous.start > 0 && r.text[previous.start-1] == '=' {
				r.link(returned, text, owner)
			}
			if r.comes(text, owner); here.kind == '(' && len(r.passed) <= 16*(r.limit+1) && len(text) <= longestCloudName && !r.compares(previous, last) {
				r.passed[cloudWord(text)] = true
			}
		}
		if !types {
			r.variable(here, token, text, owner, previous, next)
		}
		return
	}
	compared := form == comparedConstant || r.compares(previous, last)
	either := r.language == "typescript" && (previous.kind == '|' && !r.pairBefore(previous) || next.kind == '|' && !r.follows(next, '|'))
	inPlace := !compared && !either && !types && next.kind != '[' && (fits(of.kind, place) || place == noCloudKind && here.call != nil && here.kind == '(' && !here.keyed && !quoted && of.kind == here.call.takes)
	if inPlace {
		here.hit = true
		start := token.start
		if of.kind == azureKeyType && (quoted || r.contains("com.nimbusds")) && !r.keyMade(here) {
			return // { kty: "RSA" } is a key in many other formats too.
		}
		r.use(here, of, start, start, text)
		return
	}
	given := !compared && !either && !types && (here.group == nil || here.group.call == nil) && (here.given || previous.kind == '=' || previous.kind == ':' || previous.kind == '?' || previous.kind == '>' ||
		previous.kind == '|' && r.pairBefore(previous) || r.language == "rust" && next.kind == '}' && (previous.kind == '{' || previous.kind == ';' || previous.kind == '}') ||
		previous.kind == wordToken && (last == "return" || last == "else" || last == "yield" || last == "or" && r.language == "python"))
	if of.rule.purpose == "" || of.rule.listed() && !given {
		return
	}
	if len(r.items) <= 4*r.limit+4 {
		item := cloudItem{cloudName: of, start: token.start, at: token.start, text: text, given: given}
		if given && !(previous.kind == wordToken && (last == "return" || last == "yield")) {
			item.to = r.givenTo()
		}
		r.items = append(r.items, item)
	}
}

// keyMade says if this place belongs to a call of Azure that makes or reads a
// key.
func (r *cloudReader) keyMade(here *cloudBracket) bool {
	group := here.group
	if here.keyed && here.chain != nil {
		group = here.chain
	}
	return group != nil && group.call != nil && group.call.service == azure
}

// pairBefore says if a sign is the second one of ||.
func (r *cloudReader) pairBefore(token sourceToken) bool {
	return token.start > 0 && r.text[token.start-1] == token.kind
}

// use adds a name that is in its place.
func (r *cloudReader) use(here *cloudBracket, of cloudName, start, at int, text string) {
	group := r.settings(here)
	switch of.kind {
	case awsUsage, googlePurpose:
		group.use, group.used = of.use, true
		return
	case azureCurve:
		group.curve = of.curve
		return
	}
	group.filled = true
	if of.kind == azureKeyType && group.call != nil && group.call.about == "importkey" && !of.rule.listed() {
		of.rule = of.rule.loaded()
	}
	if !of.rule.listed() {
		r.counted++
	} else if len(r.items) > 4*r.limit+4 {
		return
	}
	if group.call != nil && !here.apart && !(here.keyed && here.later) {
		start = group.call.start // The line of the call, as for other calls over several lines.
	}
	r.items = append(r.items, cloudItem{cloudName: of, group: group, start: start, at: at, text: text, used: true})
}

// variable reads a word that is no name of a service. All settings of a call
// can come from it.
func (r *cloudReader) variable(here *cloudBracket, token sourceToken, text, owner string, previous, next sourceToken) {
	if token.kind != wordToken || text == "" || text[0] >= '0' && text[0] <= '9' || len(text) > longestCloudName {
		return
	}
	if kind := r.typeOf(text); kind != noCloudKind && here.keyed && previous.kind == '=' {
		r.types[cloudWord(here.key)] = kind // Algorithm = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm
		return
	}
	if next.kind != ',' && next.kind != ')' && next.kind != '}' && next.kind != ']' && next.kind != ';' && next.kind != '.' {
		return
	}
	of := here.group
	if here.keyed && here.later {
		of = here.chain
	}
	if of == nil && here.keyed && here.keyPlace == noCloudKind && here.kind != 0 && r.names[cloudWord(text)] != nil {
		of = r.settings(here) // {purpose: x, version_template: template}
	}
	if here.call == nil && here.kind == '(' && next.kind != '.' {
		r.handsOn(text)
	}
	if of == nil {
		return
	}
	if group := r.names[cloudWord(text)]; group != nil && group != of && (group.filled || group.open || group.used || group.call != nil || group.bits != 0 || group.curve != "") {
		of.filled, of.open = of.filled || group.filled || group.call != nil, of.open || group.open
		if !of.used {
			of.use, of.used = group.use, group.used
		}
		if of.bits == 0 {
			of.bits = group.bits
		}
		if of.curve == "" {
			of.curve = group.curve
		}
		return
	}
	if here.call == nil || here.keyed || next.kind == ';' || next.kind == '.' || here.kind == '(' && here.argument < here.call.from {
		return
	}
	if place := r.placeOf(text, false); place != noCloudKind && here.kind == '{' {
		of.open = true // { KeyId, KeySpec }
		r.awaits(place, text, "")
		return
	}
	if here.kind != '(' && previous.kind != '.' && previous.kind != '*' {
		return
	}
	if here.call.service == aws || here.call.takes != noCloudKind && here.call.argument < 0 {
		of.open = true
	}
}

// endValue ends the value of a setting, or of an argument, and with statement
// the whole statement.
func (r *cloudReader) endValue(here *cloudBracket, statement bool) {
	if place := r.placeNow(here); place != noCloudKind && here.some && !here.hit && !here.types && !here.typing && (here.keyed || here.kind == '(') {
		if group := here.group; here.keyed && here.chain != nil {
			here.chain.open = true
		} else if group != nil {
			group.open = true
		} else if here.keyed {
			r.settings(here).open = true
		}
	}
	here.key, here.keyPlace, here.keyed, here.own, here.typing, here.declared, here.equals = "", noCloudKind, false, false, false, false, false
	here.hit, here.some, here.choices = false, false, 0
	if statement || here.kind != '{' && here.kind != 0 {
		here.chain, here.later, here.service, here.answer = nil, false, 0, false
	}
}

// finish gives the findings: the names in their place, those that a variable
// can have, the calls that say no method, and what is only named.
func (r *cloudReader) finish(language string, known []engine.Observation) (found, read []engine.Observation) {
	breaks := append(sourceLineBreaks(r.work.ctx, r.content), len(r.content))
	seen := map[tlsFinding]bool{}
	type method struct {
		line      int
		algorithm string
	}
	there := map[method]bool{} // What a line has already.
	counted := map[method]bool{}
	for _, item := range known {
		seen[findingKey(item)] = true
		there[method{item.Line, item.Algorithm}] = true
		counted[method{item.Line, item.Algorithm}] = counted[method{item.Line, item.Algorithm}] || item.Kind != engine.Inventory && item.Kind != engine.Named
	}
	listed := 0
	add := func(start int, rule sourceRule) {
		item := rule.observation(language, 1+sort.SearchInts(breaks, start))
		if key := findingKey(item); !seen[key] {
			if rule.listed() {
				if listed++; listed > r.limit+1 {
					return // The report says that the list is not complete.
				}
			}
			seen[key] = true
			there[method{item.Line, item.Algorithm}] = true
			found = append(found, item)
		}
	}
	for _, item := range r.items {
		if !item.used && !r.awaited(item) {
			continue
		}
		rule := item.rule
		if item.group != nil {
			if rule = rule.usedFor(item.group.use); item.kind == azureKeyType {
				rule = rule.completed(item.group)
			}
		}
		if item.at != item.start {
			line := 1 + sort.SearchInts(breaks, item.at)
			if counted[method{line, rule.algorithm}] {
				continue // Another reader has it, on the line with its name.
			}
			read = append(read, engine.Observation{Line: line, Algorithm: rule.algorithm, Parameter: rule.parameter})
		}
		add(item.start, rule)
	}
	typed := map[cloud]map[string]bool{aws: {}, google: {}, azure: {}}
	for _, use := range r.uses {
		if use.typed {
			typed[use.service][use.about] = true
		}
	}
	for _, use := range r.uses {
		if use.group.filled || use.unsure || !use.typed && !use.inline && typed[use.service][use.about] {
			continue // The settings say it, at their own place.
		}
		rule := use.rule
		switch {
		case use.group.open && !use.needs && use.takes != noCloudKind, use.about == "createcryptokey" && !(use.group.used && use.group.use == "encryption" && !use.group.open):
			rule = chosen(use.rule.purpose)
		case use.about == "createcryptokey":
			rule = cloudAES("key_generation")
		}
		add(use.start, rule.completed(use.group))
	}
	once := map[string]bool{}
	for _, item := range r.items {
		line := 1 + sort.SearchInts(breaks, item.start)
		if item.used || item.rule.listed() || r.awaited(item) || once[item.text] || there[method{line, item.rule.algorithm}] {
			continue
		}
		once[item.text] = true
		named := item.rule.observation(language, line)
		named.Kind, named.Confidence, named.Result, named.Reason = engine.Named, "POSSIBLE", engine.Unknown, engine.NamedReason
		found = append(found, named)
	}
	return found, read
}

// completed adds the size and the curve that are next to the family of a key.
func (r sourceRule) completed(group *cloudGroup) sourceRule {
	if r.purpose != "key_generation" {
		return r
	}
	switch r.algorithm {
	case "RSA", "AES":
		if r.bits == 0 {
			r.bits = group.bits
		}
	case "ECC":
		if group.curve != "" && r.parameter == "" {
			found := keyOfCurve(group.curve, "")[0]
			r.parameter, r.bits = found.parameter, found.bits
		}
	}
	return r
}
