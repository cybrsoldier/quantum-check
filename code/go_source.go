// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Packages whose calls are reported, with the name of the method.
var goCrypto = map[string]string{
	"crypto/md5": "MD5", "crypto/sha1": "SHA-1", "crypto/sha256": "SHA-256", "crypto/sha512": "SHA-512",
	"crypto/rsa": "RSA", "crypto/ecdsa": "ECC", "crypto/ed25519": "Ed25519", "crypto/aes": "AES", "crypto/des": "DES",
	"crypto/tls": "TLS",
}

// These functions only give names or lists. They use no method.
var goNames = wordSet("VersionName CipherSuiteName CipherSuites")

// These functions give another hash than the name of their package says.
var goVariants = map[string]string{
	"crypto/sha256.New224": "SHA-224", "crypto/sha256.Sum224": "SHA-224",
	"crypto/sha512.New384": "SHA-384", "crypto/sha512.Sum384": "SHA-384",
	"crypto/sha512.New512_224": "SHA-512/224", "crypto/sha512.Sum512_224": "SHA-512/224",
	"crypto/sha512.New512_256": "SHA-512/256", "crypto/sha512.Sum512_256": "SHA-512/256",
}

// Settings in crypto/tls that name a key exchange with ML-KEM.
var goGroups = map[string]sourceRule{
	"X25519MLKEM768":     newMethod("X25519MLKEM768", "", "key_establishment"),
	"SecP256r1MLKEM768":  newMethod("SecP256r1MLKEM768", "", "key_establishment"),
	"SecP384r1MLKEM1024": newMethod("SecP384r1MLKEM1024", "", "key_establishment"),
	"MLKEM1024":          newMethod("ML-KEM", "1024", "key_establishment"),
	"MLDSA44":            newMethod("ML-DSA", "44", "signature"),
	"MLDSA65":            newMethod("ML-DSA", "65", "signature"),
	"MLDSA87":            newMethod("ML-DSA", "87", "signature"),
}

// Calls that name a classical method. They may be in a package that is not
// reported as a whole.
var goCalls = func() map[string]sourceRule {
	calls := map[string]sourceRule{
		"crypto/ecdh.X25519": atRisk("X25519", "", "key_establishment", classicalAgreement),

		"golang.org/x/crypto/curve25519.X25519":         atRisk("X25519", "", "key_establishment", classicalAgreement),
		"golang.org/x/crypto/curve25519.ScalarMult":     atRisk("X25519", "", "key_establishment", classicalAgreement),
		"golang.org/x/crypto/curve25519.ScalarBaseMult": atRisk("X25519", "", "key_establishment", classicalAgreement),
	}
	add := func(path, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[path+"."+name] = rule
		}
	}
	for _, curve := range []string{"256", "384", "521"} {
		rule := atRisk("ECC", "P-"+curve, "key_establishment", classicalAgreement)
		rule.bits, _ = strconv.Atoi(curve)
		add("crypto/ecdh", "P"+curve, rule)
	}
	add("crypto/rsa", "GenerateKey GenerateMultiPrimeKey", atRisk("RSA", "", "key_generation", jsKeyGeneration))
	add("crypto/rsa", "SignPKCS1v15 VerifyPKCS1v15", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1))
	add("crypto/rsa", "SignPSS VerifyPSS", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS))
	add("crypto/rsa", "EncryptOAEP EncryptOAEPWithOptions DecryptOAEP", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP))
	add("crypto/rsa", "EncryptPKCS1v15 DecryptPKCS1v15 DecryptPKCS1v15SessionKey", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingPKCS1))
	add("crypto/ecdsa", "GenerateKey", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("crypto/ecdsa", "Sign SignASN1 Verify VerifyASN1", atRisk("ECC", "", "signature", classicalSignature))
	add("crypto/elliptic", "GenerateKey", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("crypto/ed25519", "GenerateKey", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add("crypto/ed25519", "NewKeyFromSeed", atRisk("Ed25519", "", "signature", classicalSignature).loading())
	add("crypto/ed25519", "Sign Verify VerifyWithOptions", atRisk("Ed25519", "", "signature", classicalSignature))
	add("crypto/dsa", "GenerateKey", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	add("crypto/dsa", "Sign Verify", atRisk("DSA", "", "signature", classicalSignature))
	named := func(path, names, method string) {
		method, hybrid := strings.CutPrefix(method, "hybrid ")
		rule, _ := postQuantumMethod(method)
		if hybrid {
			rule = rule.together()
		}
		for _, name := range strings.Fields(names) {
			switch {
			case strings.HasPrefix(name, "GenerateKey"):
				add(path, name, rule.making())
			case strings.HasPrefix(name, "New"):
				add(path, name, rule.loading())
			default:
				add(path, name, rule)
			}
		}
	}
	for _, size := range []string{"512", "768", "1024"} {
		named("crypto/mlkem", "GenerateKey"+size+" NewDecapsulationKey"+size+" NewEncapsulationKey"+size, "ML-KEM-"+size)
		for _, path := range []string{"crypto/hpke", "filippo.io/hpke"} {
			named(path, "MLKEM"+size, "ML-KEM-"+size)
			named(path, "MLKEM"+size+"X25519 MLKEM"+size+"P256 MLKEM"+size+"P384", "hybrid ML-KEM-"+size)
		}
		named("github.com/cloudflare/circl/kem/mlkem/mlkem"+size, "GenerateKeyPair NewKeyFromSeed Scheme", "ML-KEM-"+size)
		named("github.com/cloudflare/circl/kem/kyber/kyber"+size, "GenerateKeyPair NewKeyFromSeed Scheme", "Kyber-"+size)
	}
	for _, size := range []string{"44", "65", "87"} {
		named("crypto/mldsa", "MLDSA"+size, "ML-DSA-"+size)
		named("github.com/cloudflare/circl/sign/mldsa/mldsa"+size, "GenerateKey NewKeyFromSeed Scheme SignTo Verify", "ML-DSA-"+size)
	}
	for _, size := range []string{"512", "768", "1024"} {
		named(goCircl+"pke/kyber/kyber"+size, "GenerateKey NewKeyFromSeed", "Kyber-"+size)
	}
	for _, size := range []string{"2", "3"} { // Together with Ed25519 or Ed448.
		named(goCircl+"sign/eddilithium"+size, "GenerateKey NewKeyFromSeed SignTo Verify", "Dilithium-"+size)
	}
	for _, size := range []string{"2", "3", "5"} {
		named("github.com/cloudflare/circl/sign/dilithium/mode"+size, "GenerateKey NewKeyFromSeed Scheme SignTo Verify", "Dilithium-"+size)
	}
	named("crypto/mldsa", "Verify GenerateKey NewPrivateKey NewPublicKey", "ML-DSA")
	named("github.com/cloudflare/circl/kem/xwing", "GenerateKeyPair GenerateKeyPairPacked Scheme", "hybrid ML-KEM-768")
	named("github.com/cloudflare/circl/kem/hybrid", "X25519MLKEM768", "hybrid ML-KEM-768")
	named("github.com/cloudflare/circl/kem/hybrid", "Kyber512X25519", "Kyber-512")
	named("github.com/cloudflare/circl/kem/hybrid", "Kyber768X25519 Kyber768X448 P256Kyber768Draft00", "Kyber-768")
	named("github.com/cloudflare/circl/kem/hybrid", "Kyber1024X448", "Kyber-1024")
	add("github.com/cloudflare/circl/kem/schemes", "ByName", sourceRule{reason: namedByArgument})
	add("github.com/cloudflare/circl/sign/schemes", "ByName", sourceRule{reason: namedByArgument})
	named("github.com/cloudflare/circl/sign/slhdsa", "GenerateKey SignDeterministic SignRandomized Verify", "SLH-DSA")
	lms, xmss := newMethod("LMS", "", "signature"), newMethod("XMSS", "", "signature")
	add("github.com/trailofbits/lms-go/lms/lms", "NewPrivateKey", lms.making())
	add("github.com/trailofbits/lms-go/lms/lms", "NewPrivateKeyFromSeed NewPublicKey LmsPrivateKeyFromBytes LmsPublicKeyFromBytes", lms.loading())
	add("github.com/bwesterb/go-xmssmt", "GenerateKeyPair", xmss.making())
	add("github.com/bwesterb/go-xmssmt", "LoadPrivateKey LoadPrivateKeyFrom", xmss.loading())
	add("github.com/bwesterb/go-xmssmt", "Sign Verify", xmss)
	return calls
}()

var goCallPackages = func() map[string]bool {
	packages := map[string]bool{}
	for path := range goCrypto {
		packages[path] = true
	}
	packages["crypto/hmac"] = true
	for _, calls := range []map[string]sourceRule{goCalls, goInventory, goTypes, goChoices} {
		for call := range calls {
			packages[call[:strings.LastIndexByte(call, '.')]] = true
		}
	}
	return packages
}()

// goMajor is the last part of the path of a later version, as in /v2.
var goMajor = regexp.MustCompile(`^v[0-9]+$`)

func scanGoSource(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil {
		return nil, false, sourceDeadlineGap
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "input.go", content, parser.SkipObjectResolution)
	gap := ""
	if err != nil {
		gap = "Go syntax could not be fully parsed"
		if file == nil {
			return nil, false, gap
		}
	}
	more := rulesFor(ctx, "go")
	imports := map[string]string{}
	hybrid := false
	for _, item := range file.Imports {
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		path, err := strconv.Unquote(item.Path.Value)
		hybrid = hybrid || err == nil && (strings.Contains(path, "mlkem") || goDraft(path))
		if err != nil || !goCallPackages[path] && !more.modules[path] {
			continue
		}
		name := goPackageName(path)
		if item.Name != nil {
			name = item.Name.Name
		}
		imports[name] = path
	}
	if len(imports) == 0 {
		return nil, false, gap
	}
	hidden := goDeclared(ctx, file, imports)
	var found, inventory []engine.Observation
	overflow := false
	curved := map[ast.Node]bool{}   // A curve that is part of a call with a finding of its own.
	outer := map[ast.Expr]string{}  // What the call around a size such as mldsa.MLDSA65() is for.
	compared := map[ast.Expr]bool{} // A size after case or beside == is only a name.
	labels := map[ast.Expr]bool{}   // And so is the key of a table: map[uint]string{pkcs11.CKM_ECDSA: "ECDSA"}.
	blocks := map[string]bool{}     // Names that got their last value from aes.NewCipher.
	made := map[ast.Expr]sourceRule{}
	var lists map[string]bool // See goLists.
	certificates := slices.Contains(slices.Collect(maps.Values(imports)), "crypto/x509")
	ast.Inspect(file, func(node ast.Node) bool {
		if overflow || ctx.Err() != nil {
			return false
		}
		if name, ok := node.(*ast.SelectorExpr); ok {
			rule, known := goGroups[name.Sel.Name]
			pkg, plain := name.X.(*ast.Ident)
			known = known && plain && imports[pkg.Name] == "crypto/tls"
			if !known && !compared[name] && !curved[name] {
				rule, known = goChoice(name, imports)
			}
			if known {
				line := fset.PositionFor(name.Pos(), false).Line
				if labels[name] {
					if len(inventory) <= limit {
						rule.result, rule.reason = engine.Unknown, engine.NamedReason
						inventory = append(inventory, rule.observation("go", line))
					}
					return true
				}
				if hidden[pkg.Name] {
					rule.result, rule.reason = engine.Unknown, twoMeanings
				}
				if len(found) == limit {
					overflow = true
					return false
				}
				found = append(found, rule.observation("go", line))
			}
			return true
		}
		switch outside := node.(type) {
		case *ast.FuncDecl:
			clear(blocks) // The same name is another value in the next function.
		case *ast.AssignStmt:
			for i, left := range outside.Lhs {
				if name, is := left.(*ast.Ident); is {
					value := outside.Rhs[min(i, len(outside.Rhs)-1)]
					blocks[name.Name] = goPackage(value, imports) == "crypto/aes"
				}
			}
		case *ast.CaseClause:
			for _, value := range outside.List {
				compared[value] = true
			}
		case *ast.KeyValueExpr:
			labels[outside.Key] = true
		case *ast.IndexExpr: // names[pkcs11.CKM_ECDSA] = "ECDSA"
			labels[outside.Index] = true
		case *ast.BinaryExpr:
			if outside.Op == token.EQL || outside.Op == token.NEQ {
				compared[outside.X], compared[outside.Y] = true, true
			}
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := goCalled(call).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "AppendCertsFromPEM" && len(call.Args) == 1 && certificates { // pool.AppendCertsFromPEM(pem)
			if len(inventory) <= limit {
				inventory = append(inventory, byKey(engine.KeyLoading).observation("go", fset.PositionFor(call.Pos(), false).Line))
			}
			return true
		}
		if name, is := sel.X.(*ast.SelectorExpr); is { // digest.Canonical.Digester()
			if rule, known := goDigest(name, sel.Sel.Name, imports); known && !rule.listed() { // crypto.MD5.New()
				if len(found) == limit {
					overflow = true
					return false
				}
				if made[call] = rule; hidden[name.X.(*ast.Ident).Name] {
					rule.reason = twoMeanings
				}
				found = append(found, rule.observation("go", fset.PositionFor(call.Pos(), false).Line))
			} else if known && len(inventory) <= limit {
				rule.unsure = hidden[name.X.(*ast.Ident).Name]
				inventory = append(inventory, rule.observation("go", fset.PositionFor(call.Pos(), false).Line))
			}
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || imports[pkg.Name] == "" {
			return true
		}
		for _, value := range call.Args {
			if path := imports[pkg.Name]; path+"."+sel.Sel.Name == "crypto/elliptic.GenerateKey" || path == "crypto/ecdsa" || curved[call] || goGiven[path] {
				curved[value] = true
			}
		}
		path, line := imports[pkg.Name], fset.PositionFor(call.Pos(), false).Line
		rule, known := goCalls[path+"."+sel.Sel.Name]
		var item engine.Observation
		switch {
		case known:
			if rule.reason == namedByArgument {
				if rule, known = goNamed(call); !known {
					return true
				}
			} else if path == "crypto/mldsa" && rule.parameter == "" && goSized(call) {
				outer[call.Args[0]] = rule.purpose
				return true // mldsa.GenerateKey(mldsa.MLDSA65()) is one finding, with its size.
			} else if path == "crypto/mldsa" && rule.parameter != "" && compared[call] {
				return true
			}
			if purpose := outer[call]; purpose != "" {
				rule.purpose = purpose
			}
			if hidden[pkg.Name] {
				rule.result, rule.reason = engine.Unknown, twoMeanings
			}
			hybrid = hybrid || rule.algorithm == "ML-KEM" && namesNew(rule.reason)
			made[call] = goKeySize(rule, call, imports)
			item = made[call].observation("go", line)
		case path == "crypto/hmac":
			hash := goMACHash(call, imports, hidden)
			if sel.Sel.Name != "New" {
				return true
			}
			if hash == "" {
				if more.calls[path+".New"].source != "" {
					item = more.calls[path+".New"].observation("go", line)
					break
				}
				rule = goHMAC(call, imports, hidden)
				rule.unsure = hidden[pkg.Name]
				made[call] = rule
				if len(inventory) <= limit {
					inventory = append(inventory, rule.observation("go", line))
				}
				return true
			}
			rule = atRisk(hash, "", "mac", jsLegacyHash)
			if hidden[pkg.Name] {
				rule.result, rule.reason = engine.Unknown, twoMeanings
			}
			made[call] = rule
			item = rule.observation("go", line)
		case path == "crypto/tls" && goNames[sel.Sel.Name]:
			return true
		case more.calls[path+"."+sel.Sel.Name].source != "":
			rule = more.calls[path+"."+sel.Sel.Name]
			if hidden[pkg.Name] {
				rule.result, rule.reason = engine.Unknown, twoMeanings
			}
			hybrid = hybrid || rule.algorithm == "ML-KEM"
			item = rule.observation("go", line)
		case goInventory[path+"."+sel.Sel.Name].result != "":
			rule = goInventory[path+"."+sel.Sel.Name]
			if path == "crypto/cipher" && len(call.Args) != 0 {
				if block, is := call.Args[0].(*ast.Ident); is && blocks[block.Name] {
					rule = listed("AES", "encryption").in(rule.mode)
				}
			}
			if path == "golang.org/x/crypto/xts" {
				rule = goBlockCipher(rule, call, imports)
			}
			if sel.Sel.Name == "DHKEM" && len(call.Args) == 1 && goPackage(call.Args[0], imports) == "crypto/ecdh" {
				return true // DHKEM(ecdh.X25519()) is one finding, with its curve.
			}
			if goMayBePlain[path+"."+sel.Sel.Name] && goLastIsNil(call) || rule.wraps && goInside(call, imports) {
				return true
			}
			if strings.Contains(path, "/go-jose/v4") && strings.HasPrefix(sel.Sel.Name, "Parse") {
				if lists == nil {
					lists = goLists(file)
				}
				if goListed(call, sel.Sel.Name, lists) {
					return true // The methods in the list have findings of their own.
				}
			}
			if strings.HasSuffix(sel.Sel.Name, "Custom") && slices.Contains(goOneTimePaths, path) {
				rule = goOneTime(call)
			}
			if rule.listed() || rule.reason == engine.NamedReason {
				rule.unsure = hidden[pkg.Name]
				if made[call] = rule; !(rule.reason == engine.NamedReason && curved[call]) && len(inventory) <= limit {
					inventory = append(inventory, rule.observation("go", line)) // It takes no room from the findings.
				}
				return true
			}
			if hidden[pkg.Name] {
				rule.result, rule.reason = engine.Unknown, twoMeanings
			}
			hybrid = hybrid || rule.algorithm == "ML-KEM"
			made[call] = goKeySize(rule, call, imports)
			item = made[call].observation("go", line)
		case goCrypto[path] != "":
			item = sourceName("go", goCrypto[path], "", line)
			if path+"."+sel.Sel.Name == "crypto/des.NewTripleDESCipher" {
				item.Algorithm = "3DES"
			}
			item.Variant = goVariants[path+"."+sel.Sel.Name]
			if item.Kind == engine.Inventory {
				made[call] = listed(item.Algorithm, item.Purpose)
				if hidden[pkg.Name] {
					item.Reason = twoMeanings
					delete(made, call)
				}
				if len(inventory) <= limit {
					inventory = append(inventory, item)
				}
				return true
			}
		default:
			return true
		}
		if len(found) == limit {
			overflow = true
			return false
		}
		found = append(found, item)
		for _, rule := range goAlso[path+"."+sel.Sel.Name] {
			switch rule.unsure = hidden[pkg.Name]; {
			case !rule.listed() && len(found) == limit:
				overflow = true
				return false
			case !rule.listed():
				found = append(found, rule.observation("go", line))
			case len(inventory) <= limit:
				inventory = append(inventory, rule.observation("go", line))
			}
		}
		return true
	})
	if ctx.Err() == nil && !overflow {
		steps := goSteps{ctx: ctx, imports: imports, hidden: hidden, made: made}
		same := map[lineEntry]bool{}
		for _, item := range append(slices.Clip(found), inventory...) {
			same[sameEntry(item)] = true
		}
		steps.add = func(rule sourceRule, _ *ast.CallExpr, verb *ast.Ident) {
			item := rule.observation("go", fset.PositionFor(verb.Pos(), false).Line)
			switch entry := sameEntry(item); {
			case same[entry]:
			case item.Kind == engine.Inventory:
				if same[entry] = true; len(inventory) <= limit {
					inventory = append(inventory, item)
				}
			case len(found) == limit:
				overflow = true
			default:
				same[entry] = true
				found = append(found, item)
			}
		}
		steps.read(file)
	}
	if ctx.Err() != nil {
		return append(found, inventory...), false, sourceDeadlineGap
	}
	if hybrid {
		besideNewMethod(found)
	}
	return append(found, inventory...), overflow, gap
}

// goDraft says if a package holds the early draft of ML-KEM. Other libraries
// with this name, such as go.dedis.ch/kyber, work with elliptic curves.
func goDraft(path string) bool {
	return strings.HasPrefix(path, "github.com/cloudflare/circl/kem/kyber") || path == "github.com/cloudflare/circl/kem/hybrid"
}

// goNamed is the method that the first argument names.
func goNamed(call *ast.CallExpr) (sourceRule, bool) {
	if len(call.Args) == 0 {
		return sourceRule{}, false
	}
	text, plain := call.Args[0].(*ast.BasicLit)
	if !plain || text.Kind != token.STRING {
		return sourceRule{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}, true
	}
	name, _ := strconv.Unquote(text.Value)
	if rule, known := goGroups[name]; known {
		return rule, true
	}
	return postQuantumMethod(name)
}

// goMACHash is the old hash in hmac.New(sha1.New, key).
func goMACHash(call *ast.CallExpr, imports map[string]string, hidden map[string]bool) string {
	if len(call.Args) == 0 {
		return ""
	}
	hash, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok || hash.Sel.Name != "New" {
		return ""
	}
	if rule, known := goHashName(hash.X, imports); known && !rule.listed() && rule.algorithm != "MD4" { // crypto.SHA1.New
		return rule.algorithm
	}
	pkg, ok := hash.X.(*ast.Ident)
	if !ok || hidden[pkg.Name] {
		return ""
	}
	return map[string]string{"crypto/md5": "MD5", "crypto/sha1": "SHA-1"}[imports[pkg.Name]]
}

// goSized says if the first argument is a call such as mldsa.MLDSA65().
func goSized(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	size, ok := call.Args[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	name, ok := size.Fun.(*ast.SelectorExpr)
	return ok && goCalls["crypto/mldsa."+name.Sel.Name].parameter != ""
}

// goPackage is the package of the function that a value is a call of.
func goPackage(value ast.Expr, imports map[string]string) string {
	if call, is := value.(*ast.CallExpr); is {
		if sel, is := call.Fun.(*ast.SelectorExpr); is {
			if pkg, is := sel.X.(*ast.Ident); is {
				return imports[pkg.Name]
			}
		}
	}
	return ""
}

// goKeySize adds the size or the curve when the call says it.
func goKeySize(rule sourceRule, call *ast.CallExpr, imports map[string]string) sourceRule {
	if rule.purpose != "key_generation" && rule.algorithm != "ECC" || len(call.Args) == 0 {
		return rule
	}
	if given, known := goChoice(call.Args[0], imports); known {
		if given.algorithm != "ECC" { // frost.Ed25519
			rule.algorithm, rule.parameter = given.algorithm, given.parameter
			return rule
		}
		return onCurve(given.parameter, rule.purpose, rule.reason)
	}
	switch rule.algorithm {
	case "RSA":
		if size, ok := call.Args[goSizeAt(call)].(*ast.BasicLit); ok && size.Kind == token.INT {
			rule.bits = keySize(size.Value)
		}
	case "ECC":
		value := call.Args[0]
		if curve, called := value.(*ast.CallExpr); called {
			value = curve.Fun
		}
		name, ok := value.(*ast.SelectorExpr) // Without brackets it comes from withValues.
		if !ok {
			break
		}
		if pkg, ok := name.X.(*ast.Ident); ok && imports[pkg.Name] == "crypto/elliptic" {
			rule.parameter, rule.bits = namedCurve(strings.Replace(strings.ToLower(name.Sel.Name), "p", "p-", 1))
		}
	}
	return rule
}

// goSizeAt is the argument of a function for RSA keys that is the size: the last
// one in most libraries, as in rsa.GenerateKey(random, 2048).
func goSizeAt(call *ast.CallExpr) int {
	at := len(call.Args) - 1
	if name, is := goCalled(call).(*ast.SelectorExpr); is {
		switch name.Sel.Name {
		case "GenerateRSAKeyWithExponent", "GenerateRSAKeyPair": // (2048, 65537), (2048, random)
			at = 0
		case "GenerateRSAKeyWithPrimes": // (name, email, 2048, ...)
			at = min(at, 2)
		}
	}
	return at
}

// goDeclared finds imported names that the file also gives to a value.
func goDeclared(ctx context.Context, file *ast.File, imports map[string]string) map[string]bool {
	hidden := map[string]bool{}
	names := func(list ...ast.Expr) {
		for _, one := range list {
			if name, ok := one.(*ast.Ident); ok && imports[name.Name] != "" {
				hidden[name.Name] = true
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				names(n.Lhs...)
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				names(n.Key, n.Value)
			}
		case *ast.ValueSpec:
			for _, name := range n.Names {
				names(name)
			}
		case *ast.FuncType:
			for _, fields := range []*ast.FieldList{n.Params, n.Results} {
				if fields != nil {
					for _, field := range fields.List {
						for _, name := range field.Names {
							names(name)
						}
					}
				}
			}
		case *ast.FuncDecl:
			if n.Recv != nil {
				for _, field := range n.Recv.List {
					for _, name := range field.Names {
						names(name)
					}
				}
			}
		}
		return ctx.Err() == nil
	})
	return hidden
}
