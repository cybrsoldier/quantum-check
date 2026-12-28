// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Qt names a hash as a value, as in
// QCryptographicHash::hash(data, QCryptographicHash::Sha256), so the reader
// looks for these values in the arguments of a call. The method is shown at
// the call.

// qtCall starts the name of such a call in the list of calls.
const qtCall = "qt "

// qtHeaders are the classes of Qt with cryptography. Each has a header of its
// name, and the last ones bring them all.
var qtHeaders = wordSet("qcryptographichash qmessageauthenticationcode qpassworddigestor qsslsocket qsslkey qsslcertificate qsslconfiguration qsslserver qtcore qtnetwork")

func qtHeader(header string) bool {
	header = strings.TrimSuffix(header, ".h")
	if folder, name, found := strings.Cut(header, "/"); found && (folder == "qtcore" || folder == "qtnetwork") {
		header = name
	}
	return qtHeaders[header]
}

// qtTLS are the functions of QSslSocket that begin TLS.
var qtTLS = wordSet("connectToHostEncrypted startClientEncryption startServerEncryption")

// A cCaller is the name before an open bracket.
type cCaller struct {
	start int
	name  string // As in QCryptographicHash.hash.
	typed string // The word before it: the type in QCryptographicHash hash(...).
	first bool   // It can be a member that a constructor sets, as in A() : hash_(...).
}

// qtValue gives the call that a value of Qt is an argument of.
func (s *boundSource) qtValue(name string, previous byte, around cCaller) (sourceCall, bool) {
	owner, value, _ := strings.Cut(name, ".")
	value = strings.TrimPrefix(value, "Algorithm.") // QCryptographicHash::Algorithm::Md5
	if owner != "QCryptographicHash" && owner != "QSsl" || strings.IndexByte("(,{", previous) < 0 || around.name == "" {
		return sourceCall{}, false
	}
	next := s.peek().kind
	if next != ',' && next != ')' && next != '}' {
		return sourceCall{}, false // QCryptographicHash::Sha1 : QCryptographicHash::Sha256
	}
	class, function, _ := strings.Cut(around.name, ".")
	switch {
	case cWaits[around.name] || controlWords[around.name] || function == "hashLength" || function == "supportsAlgorithm":
		return sourceCall{}, false
	case owner == "QSsl":
		if class != "QSslKey" && around.typed != "QSslKey" {
			return sourceCall{}, false
		}
		return sourceCall{start: around.start, name: qtCall + "key " + value}, true
	case class == "QMessageAuthenticationCode" || around.typed == "QMessageAuthenticationCode":
		return sourceCall{start: around.start, name: qtCall + "mac " + value}, true
	case class == "QPasswordDigestor":
		return sourceCall{start: around.start, name: qtCall + "derives " + value}, true
	case class == "QCryptographicHash" || around.typed == "QCryptographicHash" || around.first && previous != ',' && next != ',':
		return sourceCall{start: around.start, name: qtCall + "hash " + value}, true
	}
	return sourceCall{start: around.start, name: qtCall + "named " + value}, true // box->addItem("MD5", QCryptographicHash::Md5)
}

func qtRules(call string) []sourceRule {
	purpose, value, _ := strings.Cut(call, " ")
	switch purpose {
	case "tls":
		return []sourceRule{connectsTLS}
	case "key":
		return cKey(value, engine.KeyLoading)
	case "derives":
		return []sourceRule{listed("PBKDF2", "key_derivation")}
	}
	value = strings.TrimPrefix(value, "Real") // RealSha3_256
	if strings.HasPrefix(value, "Blake2") {
		value, _, _ = strings.Cut(value, "_") // Blake2b_512
	}
	hash := oldHash(value)
	if value == "Md4" {
		hash = "MD4"
	}
	newer := newerHash(value)
	switch {
	case purpose == "named":
		if hash == "" {
			return nil // The name of a method of today says nothing by itself.
		}
		return []sourceRule{{algorithm: hash, purpose: "hash", result: engine.Unknown, reason: engine.NamedReason}}
	case hash != "" && purpose == "mac":
		return []sourceRule{atRisk(hash, "", "mac", jsLegacyHash)}
	case hash != "":
		return []sourceRule{hashRule(hash)}
	case purpose == "mac" && newer != "":
		return []sourceRule{listed("HMAC-"+newer, "mac")}
	case purpose == "mac":
		return []sourceRule{listed("HMAC", "mac")}
	case newer != "":
		return []sourceRule{listed(newer, "hash")}
	}
	return []sourceRule{otherName("hash")}
}
