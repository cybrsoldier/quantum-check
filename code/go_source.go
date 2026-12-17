// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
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
	add("crypto/rsa", "SignPKCS1v15 SignPSS VerifyPKCS1v15 VerifyPSS", atRisk("RSA", "", "signature", jsRSASignature))
	add("crypto/rsa", "EncryptOAEP EncryptPKCS1v15 EncryptOAEPWithOptions DecryptOAEP DecryptPKCS1v15 DecryptPKCS1v15SessionKey",
		atRisk("RSA", "", "unknown", classicalEncryption))
	add("crypto/ecdsa", "GenerateKey", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("crypto/ecdsa", "Sign SignASN1 Verify VerifyASN1", atRisk("ECC", "", "signature", classicalSignature))
	add("crypto/elliptic", "GenerateKey", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("crypto/ed25519", "GenerateKey NewKeyFromSeed", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add("crypto/ed25519", "Sign Verify VerifyWithOptions", atRisk("Ed25519", "", "signature", classicalSignature))
	add("crypto/dsa", "GenerateKey", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	add("crypto/dsa", "Sign Verify", atRisk("DSA", "", "signature", classicalSignature))
	return calls
}()

var goCallPackages = func() map[string]bool {
	packages := map[string]bool{}
	for path := range goCrypto {
		packages[path] = true
	}
	for call := range goCalls {
		packages[call[:strings.LastIndexByte(call, '.')]] = true
	}
	return packages
}()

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
	imports := map[string]string{}
	hybrid := false
	for _, item := range file.Imports {
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		path, err := strconv.Unquote(item.Path.Value)
		if err != nil || !goCallPackages[path] {
			hybrid = hybrid || strings.Contains(path, "mlkem")
			continue
		}
		name := path[strings.LastIndexByte(path, '/')+1:]
		if item.Name != nil {
			name = item.Name.Name
		}
		imports[name] = path
	}
	if len(imports) == 0 {
		return nil, false, gap
	}
	hidden := goDeclared(ctx, file, imports)
	var found []engine.Observation
	overflow := false
	ast.Inspect(file, func(node ast.Node) bool {
		if overflow || ctx.Err() != nil {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || imports[pkg.Name] == "" {
			return true
		}
		path, line := imports[pkg.Name], fset.PositionFor(call.Pos(), false).Line
		rule, known := goCalls[path+"."+sel.Sel.Name]
		var item engine.Observation
		switch {
		case known:
			if hidden[pkg.Name] {
				rule.result, rule.reason = engine.Unknown, twoMeanings
			} else if hybrid && rule.purpose == "key_establishment" {
				rule.result, rule.reason = engine.Unknown, classicalWithNew
			}
			item = goKeySize(rule, call, imports).observation("go", line)
		case goCrypto[path] != "":
			item = sourceCue("go", goCrypto[path], line)
		default:
			return true
		}
		if len(found) == limit {
			overflow = true
			return false
		}
		found = append(found, item)
		return true
	})
	if ctx.Err() != nil {
		return found, false, sourceDeadlineGap
	}
	return found, overflow, gap
}

// goKeySize adds the size or the curve when the call says it.
func goKeySize(rule sourceRule, call *ast.CallExpr, imports map[string]string) sourceRule {
	if rule.purpose != "key_generation" || len(call.Args) == 0 {
		return rule
	}
	switch rule.algorithm {
	case "RSA":
		if size, ok := call.Args[len(call.Args)-1].(*ast.BasicLit); ok && size.Kind == token.INT {
			rule.bits = keySize(size.Value)
		}
	case "ECC":
		curve, ok := call.Args[0].(*ast.CallExpr)
		if !ok {
			break
		}
		name, ok := curve.Fun.(*ast.SelectorExpr)
		if !ok {
			break
		}
		if pkg, ok := name.X.(*ast.Ident); ok && imports[pkg.Name] == "crypto/elliptic" {
			rule.parameter, rule.bits = namedCurve(strings.Replace(strings.ToLower(name.Sel.Name), "p", "p-", 1))
		}
	}
	return rule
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
