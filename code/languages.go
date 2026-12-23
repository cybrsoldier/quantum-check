// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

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
	case "TLS", "TLSV1", "TLSV12", "TLSV13", "SSL": // SSLContext.getInstance("SSL") takes TLS today.
		return "TLS"
	case "HMACSHA1":
		return "HMAC-SHA-1"
	case "HMACSHA256":
		return "HMAC-SHA-256"
	case "DSA":
		return "DSA"
	case "DH", "DIFFIEHELLMAN":
		return "DH"
	default:
		method, _ := postQuantumMethod(raw)
		return method.algorithm
	}
}

func sourceCue(language, algorithm string, line int) engine.Observation {
	return engine.Observation{
		Source: language + "_source", Kind: "INFERRED", Confidence: "POSSIBLE",
		Purpose: "unknown", Algorithm: algorithm, Line: line, Result: engine.Unknown,
		Reason: "static source cue; confirm symbol binding, purpose and runtime use",
	}
}

// ofToday has the methods that are only listed, with what they do. A quantum
// computer is no reason to replace them.
var ofToday = map[string]string{"AES": "encryption", "SHA-256": "hash", "SHA-512": "hash", "HMAC-SHA-256": "mac"}

// sourceName is a cue for a method that a call names. One of today is there for
// the inventory and never counts. The text is what the code says. A signature
// such as SHA256withRSA is more than its hash, so it stays a cue.
func sourceName(language, algorithm, text string, line int) engine.Observation {
	item := sourceCue(language, algorithm, line)
	if purpose := ofToday[algorithm]; purpose != "" && !strings.Contains(strings.ToUpper(text), "WITH") {
		item.Kind, item.Purpose, item.Reason = engine.Inventory, purpose, engine.InventoryReason
	}
	return item
}

const sourceDeadlineGap = "scan deadline reached during source parsing"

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
