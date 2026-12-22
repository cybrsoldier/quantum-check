// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A smart contract checks signatures with a function of the language, with a
// fixed address of the chain that does the same (a precompile), or with a
// library that many projects import or copy. This reader knows all three.

// solidityState is what a Solidity file says about names.
type solidityState struct {
	imports   map[string]solidityOrigin // What an imported name stands for.
	files     map[string]string         // import "file.sol" as name;
	own       map[string][]int          // The contracts and libraries we know that the file has itself, with the calls in them.
	proved    map[string]bool           // Of these, the ones that a call in them proves. A key says that it was looked at.
	constants map[string]uint64         // Constants that are a small number, and 0 for any other.
	using     []string                  // The libraries of using x for y.
}

// solidityOrigin is a contract or library by its first name. sure says that
// the file it comes from has that name too.
type solidityOrigin struct {
	name string
	sure bool
}

const (
	solidityAssembly = "assembly" // The owner of a call in an assembly block.
	solidityBase     = "is"       // The owner of a contract that another one builds on.
	solidityAddress  = "address"  // The owner of a call on address(1).
	solidityPermit   = "ERC20 with permit"
)

// The functions of Solidity itself. sha3 is the old name of keccak256.
var solidityFunctions = map[string]sourceRule{
	"ecrecover": cCurveSigns.curved("secp256k1"),
	"keccak256": listed("Keccak-256", "hash"),
	"sha3":      listed("Keccak-256", "hash"),
	"sha256":    listed("SHA-256", "hash"),
	"ripemd160": listed("RIPEMD-160", "hash"),
}

// solidityPrecompiles are the fixed addresses of Ethereum that do the work of
// a method. Address 5 is left out: it calculates with large numbers, for RSA
// and for much else. The sources are the Yellow Paper (1 to 4), EIP-196 and
// EIP-197 (6 to 8), EIP-152 (9), EIP-4844 (10), EIP-2537 (11 to 17) and
// EIP-7951 (256).
var solidityPrecompiles = func() map[uint64]sourceRule {
	pairing := func(curve string) sourceRule { return atRisk("ECC", curve, "unknown", engine.PairingReason) }
	calls := map[uint64]sourceRule{
		1: solidityFunctions["ecrecover"], 2: solidityFunctions["sha256"], 3: solidityFunctions["ripemd160"],
		6: pairing("BN254"), 7: pairing("BN254"), 8: pairing("BN254"),
		9: listed("BLAKE2b", "hash"), 0x100: cCurveSigns.curved("p-256"),
	}
	for address := uint64(10); address <= 17; address++ {
		calls[address] = pairing("BLS12-381")
	}
	return calls
}()

// solidityCalls are the calls of well known libraries: OpenZeppelin, Solady
// and those that copy their names.
var solidityCalls = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	add := func(library, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[library+"."+name] = rule
		}
	}
	wallet, passkey := cCurveSigns.curved("secp256k1"), cCurveSigns.curved("p-256")
	add("ECDSA", "recover tryRecover recoverCalldata tryRecoverCalldata", wallet)
	add("SignatureChecker", "isValidSignatureNow isValidSignatureNowCalldata areValidSignaturesNow", wallet)
	add("SignatureCheckerLib", "isValidSignatureNow isValidSignatureNowCalldata isValidERC6492SignatureNow isValidERC6492SignatureNowAllowSideEffects", wallet)
	add("P256", "verify verifyNative verifySolidity recovery verifySignature verifySignatureAllowMalleability", passkey)
	add("WebAuthn", "verify", passkey)
	add("RSA", "pkcs1Sha256", atRisk("RSA", "", "signature", classicalSignature).padded(paddingPKCS1))
	return calls
}()

// solidityBases are contracts that check signatures for the ones built on
// them. part is what the path of the file must have, for a name that a project
// can also give to a contract without signatures.
var solidityBases = map[string]struct {
	rule sourceRule
	part string
}{
	"ERC20Permit": {rule: cCurveSigns.curved("secp256k1")}, "SignerECDSA": {rule: cCurveSigns.curved("secp256k1")}, "SignerEIP7702": {rule: cCurveSigns.curved("secp256k1")},
	"SignerP256": {rule: cCurveSigns.curved("p-256")}, "SignerWebAuthn": {rule: cCurveSigns.curved("p-256")}, "ERC7913P256Verifier": {rule: cCurveSigns.curved("p-256")},
	"SignerRSA": {rule: solidityCalls["RSA.pkcs1Sha256"]}, "ERC7913RSAVerifier": {rule: solidityCalls["RSA.pkcs1Sha256"]},
	"ERC20Votes": {cCurveSigns.curved("secp256k1"), "extensions/"}, "ERC721Votes": {cCurveSigns.curved("secp256k1"), "extensions/"},
	"Votes":        {cCurveSigns.curved("secp256k1"), "governance/utils/"},
	solidityPermit: {rule: cCurveSigns.curved("secp256k1")},
}

// solidityLibraries are the owners of the calls above.
var solidityLibraries, solidityMethods = func() (libraries, methods map[string]bool) {
	libraries, methods = map[string]bool{}, wordSet("staticcall call delegatecall")
	for name := range solidityCalls {
		library, method, _ := strings.Cut(name, ".")
		libraries[library], methods[method] = true, true
	}
	return libraries, methods
}()

var assemblyCalls = wordSet("staticcall call delegatecall callcode")

// firstName leaves out what the copies for upgradeable contracts add.
func firstName(name string) string { return strings.TrimSuffix(name, "Upgradeable") }

func solidityKnown(name string) bool {
	_, base := solidityBases[name]
	return base || solidityLibraries[name]
}

// solidityFrom gives the contract or library that a file has under a name.
func solidityFrom(file, name string) solidityOrigin {
	folder, base := "", file
	if at := strings.LastIndexByte(file, '/'); at >= 0 {
		folder, base = file[:at+1], file[at+1:]
	}
	base = firstName(strings.TrimPrefix(strings.TrimSuffix(base, ".sol"), "draft-"))
	name = firstName(name)
	if name == "ERC20" && (strings.Contains(folder, "solmate") || strings.Contains(folder, "solady")) {
		return solidityOrigin{solidityPermit, base == name} // Their ERC20 has permit in it.
	}
	if part := solidityBases[name].part; part != "" && !strings.HasSuffix(folder, part) {
		return solidityOrigin{}
	}
	return solidityOrigin{name, base == name}
}

// collectSolidity reads the source once, and keeps what the file imports and
// has itself, and the calls to judge.
func (s *boundSource) collectSolidity() {
	s.calls, s.hidden, s.closes = nil, map[string]bool{}, map[int]int{}
	s.sol = solidityState{imports: map[string]solidityOrigin{}, files: map[string]string{}, own: map[string][]int{},
		proved: map[string]bool{}, constants: map[string]uint64{}}
	previous, last := sourceToken{kind: ';'}, ""
	block, assembly := -1, 0                  // Where an assembly block opens, and how many brackets are open in it.
	head, kind, holder, held := "", "", "", 0 // The contract whose name was read, and the one that this place is in.
	add := func(name string, start, arguments int) {
		if _, own := s.sol.own[holder]; own {
			s.sol.own[holder] = append(s.sol.own[holder], len(s.calls))
		}
		s.calls = append(s.calls, sourceCall{start: start, arguments: arguments, name: name})
	}
	for {
		token := s.next()
		s.bracket(token)
		switch token.kind {
		case 0:
			clear(s.sol.proved) // Some were looked at before all calls were known.
			return
		case '{':
			if token.start == block {
				assembly = len(s.open)
			}
			if head != "" {
				holder, head, held = head, "", len(s.open)
			}
		case '}':
			if len(s.open) < assembly {
				assembly = 0
			}
			if len(s.open) < held {
				holder, kind, held = "", "", 0
			}
		}
		if token.kind != wordToken {
			previous, last = token, ""
			continue
		}
		word, member := s.word(token), previous.kind == '.'
		if !member && assembly == 0 {
			switch word {
			case "import":
				s.solidityImport()
			case "using":
				s.solidityUsing()
			case "constant":
				s.solidityConstant()
			case "assembly":
				block = s.assemblyBlock()
			case "contract", "library", "interface":
				if next := s.peek(); next.kind == wordToken && holder == "" {
					head, kind = shortened(s.word(next)), word
					if solidityKnown(firstName(head)) && s.sol.own[head] == nil {
						s.sol.own[head] = []int{}
					}
				}
			}
		}
		name, end, _ := s.dotted(token)
		called := s.peek().kind == '('
		arguments := s.peek().end
		switch {
		case last == "function":
			if _, known := solidityFunctions[name]; known && kind != "interface" && assembly == 0 {
				s.hidden[name] = true
			}
		case assembly != 0:
			if called && !member && assemblyCalls[name] {
				add(solidityAssembly+"."+name, token.start, arguments)
			} else if called && !member && (name == "keccak256" || name == "sha3") {
				add(name, token.start, arguments)
			}
		case head != "" && len(s.open) == 0 && (last == "is" || previous.kind == ','):
			add(solidityBase+"."+shortened(name), token.start, -1)
		case !called:
		case !member && name == solidityAddress:
			if value := s.addressCalled(); value != "" {
				add(solidityAddress+"."+value, token.start, -1)
			}
		case !member && name == end:
			if _, known := solidityFunctions[name]; known {
				add(name, token.start, arguments)
			}
		case solidityMethods[end]:
			if member {
				name = notBound + name
			}
			add(shortened(name), token.start, arguments)
		}
		previous, last = token, end
	}
}

// solidityImport reads import "a.sol", import "a.sol" as b, import * as b from
// "a.sol" and import {a, b as c} from "a.sol".
func (s *boundSource) solidityImport() {
	look := s.sourceCursor
	var names []scriptImportName
	all := ""
	switch token := look.peek(); token.kind {
	case stringToken:
		file, plain := look.literal(look.next())
		if !plain {
			return
		}
		s.sourceCursor = look
		if look.acceptWord("as") && look.peek().kind == wordToken {
			s.sol.files[shortened(look.word(look.next()))] = shortened(file)
			s.sourceCursor = look
			return
		}
		name := strings.TrimSuffix(file[1+strings.LastIndexByte(file, '/'):], ".sol")
		s.solidityBind(strings.TrimPrefix(name, "draft-"), solidityFrom(file, strings.TrimPrefix(name, "draft-")))
		return
	case '*':
		look.next()
		if !look.acceptWord("as") || look.peek().kind != wordToken {
			return
		}
		all = shortened(look.word(look.next()))
	case '{':
		look.next()
		var whole bool
		if names, whole = look.importNames(nil, false); !whole {
			return
		}
	default:
		return
	}
	if !look.acceptWord("from") {
		return
	}
	file, plain := look.literal(look.next())
	if !plain {
		return
	}
	if all != "" {
		s.sol.files[all] = shortened(file)
	}
	for _, name := range names {
		s.solidityBind(name.local, solidityFrom(file, name.name))
	}
	s.sourceCursor = look
}

func (s *boundSource) solidityBind(local string, found solidityOrigin) {
	local = shortened(local)
	if old, again := s.sol.imports[local]; again && old != found {
		found.sure = false
	}
	s.sol.imports[local] = found
}

// solidityUsing reads using ECDSA for bytes32.
func (s *boundSource) solidityUsing() {
	look := s.sourceCursor
	if look.peek().kind != wordToken {
		return
	}
	name, _, _ := look.dotted(look.next())
	if name = shortened(name); look.acceptWord("for") && solidityLibraries[s.solidityName(name).name] && !slices.Contains(s.sol.using, name) && len(s.sol.using) < 16 {
		s.sol.using = append(s.sol.using, name)
	}
}

// solidityConstant reads constant NAME = 0x100; and
// constant NAME = address(0x100);, with other words before the name.
func (s *boundSource) solidityConstant() {
	look, name := s.sourceCursor, ""
	for range 4 {
		if look.peek().kind != wordToken {
			break
		}
		name = shortened(look.word(look.next()))
	}
	if !look.accept('=') {
		return
	}
	value := solidityNumber(look.innerValue())
	if old, again := s.sol.constants[name]; again && old != value {
		value = 0
	}
	s.sol.constants[name] = value
}

// innerValue is the one word in brackets such as address(uint160(1)), or the
// word alone. The cursor is then after the last bracket.
func (c *sourceCursor) innerValue() string {
	open := 0
	for range 4 {
		token := c.next()
		if token.kind != wordToken {
			return ""
		}
		if c.accept('(') {
			open++
			continue
		}
		for ; open > 0; open-- {
			if !c.accept(')') {
				return ""
			}
		}
		return shortened(c.word(token))
	}
	return ""
}

// solidityNumber reads 1, 0x01 and an address with zeros in front. Anything
// that is no such number gives 0.
func solidityNumber(text string) uint64 {
	base := 10
	if digits, found := strings.CutPrefix(text, "0x"); found {
		text, base = digits, 16
	}
	number, err := strconv.ParseUint(strings.ReplaceAll(text, "_", ""), base, 64)
	if err != nil {
		return 0
	}
	return number
}

// assemblyBlock gives where the block of assembly { or
// assembly ("memory-safe") { opens.
func (s *boundSource) assemblyBlock() int {
	look := s.sourceCursor
	look.accept(stringToken)
	if look.accept('(') && !(look.accept(stringToken) && look.accept(')')) || look.peek().kind != '{' {
		return -1
	}
	return look.peek().start
}

// addressCalled gives the value in address(1).staticcall(data).
func (s *boundSource) addressCalled() string {
	look := s.sourceCursor
	look.next()
	value := look.innerValue()
	if value == "" || !look.accept(')') || !look.accept('.') || look.peek().kind != wordToken || !assemblyCalls[look.word(look.next())] || look.peek().kind != '(' {
		return ""
	}
	return value
}

// solidityName gives what a name in this file stands for. A name that is not
// imported by itself can come with a whole file, so it is not sure.
func (s *boundSource) solidityName(name string) solidityOrigin {
	if first, rest, found := strings.Cut(name, "."); found {
		if file, known := s.sol.files[first]; known {
			return solidityFrom(file, rest)
		}
		return solidityOrigin{}
	}
	if calls, own := s.sol.own[name]; own {
		return solidityOrigin{firstName(name), s.solidityProved(name, calls)}
	}
	if found, imported := s.sol.imports[name]; imported {
		return found
	}
	if name = firstName(name); solidityBases[name].part != "" {
		return solidityOrigin{}
	}
	return solidityOrigin{name, false}
}

// solidityProved says if a library or a contract that the file has itself,
// as when all files of a project were joined into one, does what its name
// says: a call in it uses the same method.
func (s *boundSource) solidityProved(name string, calls []int) bool {
	proved, looked := s.sol.proved[name]
	if looked {
		return proved
	}
	s.sol.proved[name] = false // Also while this looks, so that a library that calls itself ends.
	want := solidityBases[firstName(name)].rule
	for call, rule := range solidityCalls {
		if strings.HasPrefix(call, firstName(name)+".") {
			want = rule
		}
	}
	for _, at := range calls {
		if rule, sure := s.solidityUse(s.calls[at]); sure && rule.algorithm == want.algorithm && rule.parameter == want.parameter {
			s.sol.proved[name] = true
			break
		}
	}
	return s.sol.proved[name]
}

// solidityUse gives what a call shows, if anything. It is not sure when the
// file does not say where a library with a known name comes from.
func (s *boundSource) solidityUse(call sourceCall) (rule sourceRule, sure bool) {
	if rule, known := solidityFunctions[call.name]; known {
		return rule, true
	}
	at := strings.LastIndexByte(call.name, '.')
	owner, method := call.name[:max(0, at)], call.name[at+1:]
	precompile := func(text string) (sourceRule, bool) {
		number, named := s.sol.constants[text]
		if !named {
			number = solidityNumber(text)
		}
		return solidityPrecompiles[number], true
	}
	switch {
	case owner == solidityAssembly:
		if arguments := s.values(call.arguments, 1); len(arguments) == 2 && arguments[1].plain {
			return precompile(arguments[1].text)
		}
		return sourceRule{}, false
	case owner == solidityAddress:
		return precompile(method)
	case strings.HasPrefix(call.name, solidityBase+"."):
		found := s.solidityName(call.name[len(solidityBase)+1:])
		return solidityBases[found.name].rule, found.sure
	case assemblyCalls[method]:
		if text := owner[1+strings.LastIndexByte(owner, '.'):]; s.sol.constants[text] != 0 {
			return precompile(text)
		}
		return sourceRule{}, false
	}
	found := s.solidityName(owner)
	if rule, known := solidityCalls[found.name+"."+method]; known {
		return rule, found.sure
	}
	for _, name := range s.sol.using { // hash.recover(signature)
		found := s.solidityName(name)
		if rule, known := solidityCalls[found.name+"."+method]; known {
			return rule, found.sure
		}
	}
	return sourceRule{}, false
}

func (s *boundSource) solidityRules(call sourceCall) []sourceRule {
	rule, sure := s.solidityUse(call)
	if !sure || rule.algorithm == "" {
		return nil
	}
	if s.hidden[call.name] {
		if rule.listed() {
			rule.unsure = true
		} else {
			rule.result, rule.reason = engine.Unknown, twoMeanings
		}
	}
	return []sourceRule{rule}
}

// solidityCue names the method of a call whose library has a known name, when
// the file does not say where it comes from.
func (s *boundSource) solidityCue(call sourceCall) string {
	if rule, sure := s.solidityUse(call); !sure {
		return rule.algorithm
	}
	return ""
}
