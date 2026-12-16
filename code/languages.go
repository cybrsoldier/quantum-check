// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

type lexicalRule struct {
	pattern   *regexp.Regexp
	algorithm string
}

var sourceRules = map[string][]lexicalRule{
	"typescript": {
		{regexp.MustCompile(`\b(?:crypto|nodeCrypto)\s*\.\s*createHash\s*\(\s*["']([a-zA-Z0-9_-]+)["']`), ""},
		{regexp.MustCompile(`\b(?:crypto|nodeCrypto)\s*\.\s*generateKeyPair(?:Sync)?\s*\(\s*["']([a-zA-Z0-9_-]+)["']`), ""},
	},
	"python": {
		{regexp.MustCompile(`\bhashlib\s*\.\s*(md5|sha1|sha256|sha512)\s*\(`), ""},
		{regexp.MustCompile(`\bhashlib\s*\.\s*new\s*\(\s*["']([a-zA-Z0-9_-]+)["']`), ""},
		{regexp.MustCompile(`\b(?:rsa|ec)\s*\.\s*generate_private_key\s*\(`), "asymmetric key"},
	},
	"java": {
		{regexp.MustCompile(`\b(?:MessageDigest|KeyPairGenerator|Signature|Cipher|Mac|SSLContext)\s*\.\s*getInstance\s*\(\s*"([a-zA-Z0-9_/-]+)"`), ""},
	},
}

func algorithmName(raw string) string {
	key := strings.ToUpper(strings.ReplaceAll(raw, "-", ""))
	switch key {
	case "MD5":
		return "MD5"
	case "SHA1", "SHA1WITHRSA":
		return "SHA-1"
	case "SHA256", "SHA256WITHRSA":
		return "SHA-256"
	case "SHA512", "SHA512WITHRSA":
		return "SHA-512"
	case "RSA", "RSA/ECB/PKCS1PADDING":
		return "RSA"
	case "EC", "ECC", "ECDSA":
		return "ECC"
	case "ED25519":
		return "Ed25519"
	case "X25519":
		return "X25519"
	case "DES", "DESEDE":
		return key
	case "AES", "AES/GCM/NOPADDING", "AES/CBC/PKCS5PADDING":
		return "AES"
	case "TLS", "TLSV1", "TLSV12", "TLSV13":
		return "TLS"
	case "HMACSHA1":
		return "HMAC-SHA-1"
	case "HMACSHA256":
		return "HMAC-SHA-256"
	default:
		return ""
	}
}

func sourceCue(language, algorithm string, line int) engine.Observation {
	return engine.Observation{
		Source: language + "_source", Kind: "INFERRED", Confidence: "POSSIBLE",
		Purpose: "unknown", Algorithm: algorithm, Line: line, Result: engine.Unknown,
		Reason: "static source cue; confirm symbol binding, purpose and runtime use",
	}
}

const sourceDeadlineGap = "scan deadline reached during source parsing"

func lexicalSource(ctx context.Context, language string) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		measured := sourceWork(ctx)
		masked, starts := sourceMask(ctx, content, language)
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		rules := sourceRules[language]
		if language == "javascript" {
			rules = sourceRules["typescript"]
		}
		breaks := sourceLineBreaks(ctx, content)
		var found []engine.Observation
		for _, rule := range rules {
			if ctx.Err() != nil {
				return found, false, sourceDeadlineGap
			}
			for offset := 0; offset < len(masked); {
				if ctx.Err() != nil {
					return found, false, sourceDeadlineGap
				}
				span := rule.pattern.FindSubmatchIndex(masked[offset:])
				measured.search(len(masked)-offset, span)
				if span == nil {
					break
				}
				start := offset + span[0]
				arguments := masked[offset:]
				// Rule endings preserve the next search's leading word boundary.
				offset += span[1]
				if !starts[start] {
					continue
				}
				algorithm := rule.algorithm
				if len(span) == 4 {
					algorithm = algorithmName(string(arguments[span[2]:span[3]]))
				}
				if algorithm == "" {
					continue
				}
				if len(found) == limit {
					return found, true, ""
				}
				found = append(found, sourceCue(language, algorithm, 1+sort.SearchInts(breaks, start)))
			}
		}
		return found, false, ""
	}
}

func sourceLineBreaks(ctx context.Context, content []byte) []int {
	var breaks []int
	measured := sourceWork(ctx)
	visited := len(content)
	for i, c := range content {
		if i%1024 == 0 && ctx.Err() != nil {
			visited = i
			break
		}
		if c == '\n' || c == '\r' && (i+1 >= len(content) || content[i+1] != '\n') {
			breaks = append(breaks, i)
		}
	}
	if measured != nil {
		measured.lines += uint(visited)
	}
	return breaks
}

var goCrypto = map[string]string{
	"crypto/md5": "MD5", "crypto/sha1": "SHA-1", "crypto/sha256": "SHA-256", "crypto/sha512": "SHA-512",
	"crypto/rsa": "RSA", "crypto/ecdsa": "ECC", "crypto/ed25519": "Ed25519", "crypto/aes": "AES", "crypto/des": "DES",
	"crypto/tls": "TLS",
}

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
	for _, item := range file.Imports {
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		path, err := strconv.Unquote(item.Path.Value)
		alg := goCrypto[path]
		if err != nil || alg == "" {
			continue
		}
		name := path[strings.LastIndexByte(path, '/')+1:]
		if item.Name != nil {
			name = item.Name.Name
		}
		imports[name] = alg
	}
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
		if len(found) == limit {
			overflow = true
			return false
		}
		found = append(found, sourceCue("go", imports[pkg.Name], fset.PositionFor(call.Pos(), false).Line))
		return true
	})
	if ctx.Err() != nil {
		return found, false, sourceDeadlineGap
	}
	return found, overflow, gap
}
