// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestSolidity(t *testing.T) {
	const (
		head   = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\n"
		oz     = "@openzeppelin/contracts/utils/cryptography/"
		wallet = "ECC secp256k1 signature at_risk"
		pass   = "ECC P-256 signature at_risk"
		open   = "ECC unknown unknown"
	)
	inside := func(lines string) string { return "contract A {\nfunction f() external {\n" + lines + "\n}\n}\n" }
	assembly := func(lines string) string { return inside("assembly {\n" + lines + "\n}") }
	checkBound(t, "input.sol", []boundCase{
		{"the function of the language", head + "contract A {\n    function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {\n        return ecrecover(h, v, r, s);\n    }\n}\n", []string{"5 " + wallet}},
		{"in a condition over lines", inside("require(\n  ecrecover(\n h, v, r, s) == owner, \"it's not\");"), []string{"4 " + wallet}},
		{"hashes", inside("keccak256(a);\nsha256(abi.encode(b));\nripemd160(c);\nsha3(d);"),
			[]string{"3 Keccak-256 hash unknown", "4 SHA-256 hash unknown", "5 RIPEMD-160 hash unknown", "6 Keccak-256 hash unknown"}},
		{"a hash in the arguments", inside("ecrecover(keccak256(a), v, r, s);"), []string{"3 " + wallet, "3 Keccak-256 hash unknown"}},
		{"comments and texts", inside("// ecrecover(h, v, r, s);\n/* ECDSA.recover(h, s); */\nstring memory a = \"ecrecover(h, v, r, s)\";\nstring memory b = unicode\"ecrecover(😀)\";\nbytes memory c = hex\"00ff\";"), nil},
		{"other calls", inside("this.ecrecover(h);\nvault.sha256(a);\necrecovery(h);\naddress x = address(1);\nverify(a);\nhash.recover(s);"), nil},
		{"a name alone", inside("bytes4 a = this.f.selector;\nuint sha256x = ecrecoverGas;"), nil},
		{"own function", "contract A {\nfunction ecrecover(bytes32 h) internal {}\nfunction sha256(bytes32 h) internal {}\nfunction g() external { ecrecover(h); sha256(h); }\n}\n",
			[]string{"4 ECC secp256k1 signature unknown", "4 SHA-256 hash unknown"}},
		{"the same name in an interface", "interface I {\nfunction ecrecover(bytes32 h) external;\n}\n" + inside("ecrecover(h, v, r, s);"), []string{"6 " + wallet}},
		{"a free function after an interface", "interface I {\nfunction g(bytes32 h) external;\n}\nfunction ecrecover(bytes32 h) {}\n" + inside("ecrecover(h);"), []string{"7 ECC secp256k1 signature unknown"}},

		{"OpenZeppelin", "import {ECDSA} from \"" + oz + "ECDSA.sol\";\n" + inside("ECDSA.recover(h, s);\n(address a, , ) = ECDSA.tryRecover(h, s);"), []string{"4 " + wallet, "5 " + wallet}},
		{"the whole file", "import \"" + oz + "ECDSA.sol\";\n" + inside("ECDSA.recover(h, s);"), []string{"4 " + wallet}},
		{"for upgradeable contracts", "import \"@openzeppelin/contracts-upgradeable/utils/cryptography/ECDSAUpgradeable.sol\";\n" + inside("ECDSAUpgradeable.recover(h, s);"), []string{"4 " + wallet}},
		{"another name", "import {Math, ECDSA as Signatures} from '../lib/ECDSA.sol';\n" + inside("Signatures.recover(h, s);"), []string{"4 " + wallet}},
		{"a file under a name", "import * as Files from \"solady/utils/ECDSA.sol\";\nimport \"solady/utils/P256.sol\" as Other;\n" + inside("Files.ECDSA.recover(h, s);\nOther.P256.verifySignature(h, r, s, x, y);\nOther.ECDSA.recover(h, s);"),
			[]string{"5 " + wallet, "6 " + pass, "7 " + open}},
		{"using for", "import {ECDSA} from \"" + oz + "ECDSA.sol\";\ncontract A {\nusing ECDSA for bytes32;\nusing Strings for uint;\nfunction f() external {\nhash.recover(s);\nh.toEthSignedMessageHash().recover(s);\nkeccak256(a).tryRecover(s);\nlist[0].recover(s);\nhash.toString();\n}\n}\n",
			[]string{"6 " + wallet, "7 " + wallet, "8 " + wallet, "9 " + wallet, "8 Keccak-256 hash unknown"}},
		{"accounts that are contracts", "import {SignatureChecker} from \"" + oz + "SignatureChecker.sol\";\nimport {SignatureCheckerLib} from \"solady/utils/SignatureCheckerLib.sol\";\nusing SignatureCheckerLib for address;\n" + inside("SignatureChecker.isValidSignatureNow(a, h, s);\na.isValidSignatureNowCalldata(h, s);\nSignatureChecker.isValidERC1271SignatureNow(a, h, s);"),
			[]string{"6 " + wallet, "7 " + wallet}},
		{"passkeys and RSA", "import {P256} from \"" + oz + "P256.sol\";\nimport {WebAuthn} from \"" + oz + "WebAuthn.sol\";\nimport {RSA} from \"" + oz + "RSA.sol\";\n" + inside("P256.verify(h, r, s, x, y);\nWebAuthn.verify(c, a, x, y);\nRSA.pkcs1Sha256(h, s, e, n);\nP256.isValidPublicKey(x, y);"),
			[]string{"6 " + pass, "7 " + pass, "8 RSA signature at_risk"}},
		{"from a file with another name", "import {ECDSA} from \"./Everything.sol\";\n" + inside("ECDSA.recover(h, s);"), []string{"4 " + open}},
		{"another library under this name", "import {Vault as ECDSA} from \"./Vault.sol\";\n" + inside("ECDSA.recover(h, s);"), nil},
		{"imported twice", "import {ECDSA} from \"./a/ECDSA.sol\";\nimport {ECDSA} from \"./Other.sol\";\n" + inside("ECDSA.recover(h, s);"), []string{"5 " + open}},
		{"brought in with another file", "import \"./Base.sol\";\n" + inside("ECDSA.recover(h, s);\nECDSA.toEthSignedMessageHash(h);"), []string{"4 " + open}},

		{"all in one file", "library ECDSA {\nfunction recover(bytes32 h) internal { ecrecover(h, v, r, s); }\n}\nabstract contract ERC20Permit is ERC20 {\nfunction permit() public { ECDSA.recover(h); }\n}\ncontract Token is ERC20Permit(\"T, U\"), Ownable {}\n",
			[]string{"2 " + wallet, "5 " + wallet, "7 " + wallet}},
		{"all in one file, without a proof", "library P256 {\nfunction verify(bytes32 h) internal { check(h); }\n}\n" + inside("P256.verify(h);"), []string{"6 " + open}},
		{"all in one file, used before its proof", "library ECDSA {\nusing ECDSA for bytes32;\nfunction recover(bytes32 h) internal { ecrecover(h, v, r, s); }\n}\n" + inside("ECDSA.recover(h, s);"), []string{"3 " + wallet, "7 " + wallet}},
		{"a library that calls itself", "library ECDSA {\nfunction recover(bytes32 h) internal { ECDSA.recover(h); }\n}\n", []string{"2 " + open}},

		{"built on a contract that checks", "import {ERC20Permit} from \"@openzeppelin/contracts/token/ERC20/extensions/draft-ERC20Permit.sol\";\nimport \"@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol\";\nimport {SignerP256} from \"" + oz + "signers/SignerP256.sol\";\nimport {SignerRSA} from \"" + oz + "signers/SignerRSA.sol\";\ncontract A is\n  ERC20,\n  ERC20Permit(\"A\"),\n  ERC20Votes\n{}\ncontract B is SignerP256 {}\ncontract C is SignerRSA {}\n",
			[]string{"7 " + wallet, "8 " + wallet, "10 " + pass, "11 RSA signature at_risk"}},
		{"ERC20 with permit in it", "import {ERC20} from \"solmate/tokens/ERC20.sol\";\ncontract A is ERC20 {}\n", []string{"2 " + wallet}},
		{"ERC20 without permit", "import {ERC20} from \"@openzeppelin/contracts/token/ERC20/ERC20.sol\";\ncontract A is ERC20 {}\n", nil},
		{"votes of the project", "import {Votes} from \"./Votes.sol\";\nimport {ERC20Votes} from \"./ERC20Votes.sol\";\ncontract A is Votes, ERC20Votes {}\n", nil},
		{"a base of the project", "import \"./Base.sol\";\ncontract A is ERC20Permit, Votes {}\n", []string{"2 " + open}},

		{"fixed addresses in assembly", assembly("let ok := staticcall(gas(), 1, 0, 0x80, 0, 0x20)\nif iszero(staticcall(not(0), 0x02, a, b, c, 0x20)) { revert(0, 0) }\npop(call(gas(), 0x3, 0, a, b, c, 0x20))\npop(staticcall(sub(gas(), 2000), 0x06, a, 0x80, r, 0x60))\npop(staticcall(gas(), 8, a, 384, r, 0x20))\npop(staticcall(gas(), 0x0F, a, b, r, 0x20))\npop(staticcall(gas(), 0x100, a, 0xa0, 0, 0x20))\npop(staticcall(gas(), 9, a, 213, r, 0x40))\nmstore(0, keccak256(0, 0x40))"),
			[]string{"4 " + wallet, "7 ECC BN254 unknown at_risk", "8 ECC BN254 unknown at_risk", "9 ECC BLS12-381 unknown at_risk", "10 " + pass,
				"5 SHA-256 hash unknown", "6 RIPEMD-160 hash unknown", "11 BLAKE2b hash unknown", "12 Keccak-256 hash unknown"}},
		{"other addresses in assembly", assembly("pop(staticcall(gas(), 4, a, b, c, d))\npop(staticcall(gas(), 5, a, b, c, d))\npop(staticcall(gas(), signer, 1, b, c, d))\npop(staticcall(1, add(1, 0), a, b, c, d))\npop(staticcall(gas(), 0x101, a, b, c, d))\npop(staticcall(gas(), 100, a, b, c, d))\nlet sha256 := ecrecover(1)"), nil},
		{"the word outside of assembly", inside("staticcall(gas(), 1, 0, 0x80, 0, 0x20);\nassembly (\"memory-safe\") { pop(staticcall(gas(), 1, 0, 0x80, 0, 0x20)) }\nstaticcall(gas(), 1, 0, 0x80, 0, 0x20);\nassembly \"evmasm\" { pop(staticcall(gas(), 1, 0, 0x80, 0, 0x20)) }"), []string{"4 " + wallet, "6 " + wallet}},
		{"fixed addresses with a name", "contract A {\naddress internal constant VERIFIER = 0x0000000000000000000000000000000000000100;\nuint256 constant ADD = 0x06;\naddress private constant PAIRING = address(uint160(0x08));\naddress constant OTHER = 0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a;\nfunction f() external {\nVERIFIER.staticcall(a);\nPAIRING.staticcall(b);\nOTHER.staticcall(c);\nassembly { pop(staticcall(gas(), ADD, a, 0x80, r, 0x60)) }\n}\n}\n",
			[]string{"7 " + pass, "8 ECC BN254 unknown at_risk", "10 ECC BN254 unknown at_risk"}},
		{"one name, two addresses", "contract A { address constant X = address(1); }\ncontract B { address constant X = address(2);\nfunction f() external { X.staticcall(a); } }\n", nil},
		{"calls on an address", inside("(bool ok, bytes memory out) = address(1).staticcall(a);\naddress(0x0a).staticcall(b);\naddress(uint160(6)).call(c);\naddress(token).call(d);\naddress(1).call{value: 1}(\"\");\npayable(address(1)).transfer(1);"),
			[]string{"3 " + wallet, "4 ECC BLS12-381 unknown at_risk", "5 ECC BN254 unknown at_risk"}},
		{"not closed", "import {ECDSA from \"x\";\ncontract A is\nusing\nconstant\nassembly {\nstaticcall(gas(), 1", nil},
	})
}

func TestSolidityMarksAndFolders(t *testing.T) {
	const check = "contract A { function f() external { ecrecover(h, v, r, s); } }\n"
	options := Defaults()
	options.ShowPaths = true
	run := scanFiles(t, map[string]string{
		"src/A.sol":                              check,
		"src/B.sol":                              "// quantum-check: ignore: only for old accounts\n" + check,
		"src/lib/C.sol":                          check,
		"test/D.sol":                             check,
		"src/E.t.sol":                            check,
		"lib/solady/src/utils/F.sol":             check,
		"lib/openzeppelin/contracts/utils/G.sol": check,
	}, options)
	var counts []string
	for _, item := range run.Observations {
		if item.Source != "solidity_source" || item.ReplaceWith == "" || strings.Contains(item.ReplaceWith, "ML-DSA") || item.Fix != "signatures" {
			t.Errorf("%+v", item)
		}
		if run.Counts(item) {
			counts = append(counts, item.Locator)
		}
	}
	if len(run.Observations) != 7 || !slices.Equal(counts, []string{"src/A.sol", "src/lib/C.sol"}) {
		t.Fatalf("%d findings, and these count: %q", len(run.Observations), counts)
	}
}

func TestPairingsHaveNoReplacement(t *testing.T) {
	run := scanFiles(t, map[string]string{"A.sol": "contract A { function f() external { address(8).staticcall(a); } }\n"}, Defaults())
	if len(run.Observations) != 1 || run.Observations[0].Reason != engine.PairingReason || run.Observations[0].ReplaceWith != "" || run.Observations[0].Fix != "" {
		t.Fatalf("%+v", run.Observations)
	}
}

func TestLanguagesThatAreNotRead(t *testing.T) {
	files := map[string]string{"a.swift": "import CryptoKit", "b/c.SWIFT": "", "d.scala": "", "e.rb": "", "notes.txt": "", "f.py": "a = 1\n", "g.sol": "", "h.fs": ""}
	run := scanFiles(t, files, Defaults())
	if got := run.Coverage.NotReadWords(); got != "2 Swift files, 1 Ruby file and 1 Scala file" {
		t.Errorf("got %q", got)
	}
	if len(run.Coverage.Skipped) != 0 || run.Coverage.Checked != 2 || run.Coverage.Excluded != 6 {
		t.Errorf("such a file is no gap: %+v", run.Coverage)
	}
	listed := Defaults()
	listed.OnlyFiles = []string{"d.scala", "f.py"}
	if got := scanFiles(t, files, listed).Coverage.NotReadWords(); got != "1 Scala file" {
		t.Errorf("with a list of files: %q", got)
	}
	whole := Defaults()
	whole.Programs = true
	if got := scanFiles(t, files, whole).Coverage.NotRead; got != nil {
		t.Errorf("files of a system: %+v", got)
	}
	if got := scanFiles(t, map[string]string{"f.py": "a = 1\n"}, Defaults()).Coverage; got.NotRead != nil || got.NotReadWords() != "" {
		t.Errorf("%+v", got)
	}
}
