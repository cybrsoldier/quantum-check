// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	dotnet       = "System.Security.Cryptography"
	bouncyCastle = "Org.BouncyCastle"

	identityTokens = "Microsoft.IdentityModel.Tokens"
)

// A csharpClass is a class of .NET or Bouncy Castle whose calls name a method.
// An empty member stands for new Class(...). A rule with no algorithm is read
// from the arguments.
type csharpClass struct {
	space, name, members string
	rule                 sourceRule
}

var byArgument = sourceRule{reason: namedByArgument}

func hashRule(algorithm string) sourceRule {
	return sourceRule{algorithm: algorithm, purpose: "unknown", result: engine.Unknown, reason: jsHashUncertain}
}

func weakCipher(algorithm string) sourceRule {
	return sourceRule{algorithm: algorithm, purpose: "unknown", result: engine.Unknown, reason: "static cipher call does not establish what it protects"}
}

// The import and export calls of the new methods that take no parameter set.
const csharpFormats = " ImportSubjectPublicKeyInfo ImportPkcs8PrivateKey ImportEncryptedPkcs8PrivateKey ImportFromPem ImportFromEncryptedPem"

var csharpClasses = []csharpClass{
	// Create() and new RSACng() make a key, unless they are given one. A class
	// such as RSACng has Create() from the one that it is made from.
	{dotnet, "RSA", "Create", atRisk("RSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "RSACng", " Create", atRisk("RSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "RSACryptoServiceProvider", " Create", atRisk("RSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "RSAOpenSsl", " Create", atRisk("RSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "ECDsa", "Create", atRisk("ECC", "", "key_generation", jsKeyGeneration)},
	{dotnet, "ECDsaCng", " Create", atRisk("ECC", "", "key_generation", jsKeyGeneration)},
	{dotnet, "ECDsaOpenSsl", " Create", atRisk("ECC", "", "key_generation", jsKeyGeneration)},
	{dotnet, "ECDiffieHellman", "Create", atRisk("ECC", "", "key_establishment", classicalAgreement)},
	{dotnet, "ECDiffieHellmanCng", " Create", atRisk("ECC", "", "key_establishment", classicalAgreement)},
	{dotnet, "ECDiffieHellmanOpenSsl", " Create", atRisk("ECC", "", "key_establishment", classicalAgreement)},
	{dotnet, "DSA", "Create", atRisk("DSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "DSACng", " Create", atRisk("DSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "DSACryptoServiceProvider", " Create", atRisk("DSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "DSAOpenSsl", " Create", atRisk("DSA", "", "key_generation", jsKeyGeneration)},
	{dotnet, "TripleDES", "Create", weakCipher("3DES")},
	{dotnet, "TripleDESCng", " Create", weakCipher("3DES")},
	{dotnet, "TripleDESCryptoServiceProvider", " Create", weakCipher("3DES")},
	{dotnet, "DES", "Create", weakCipher("DES")},
	{dotnet, "DESCryptoServiceProvider", " Create", weakCipher("DES")},
	{dotnet, "MD5", "Create HashData HashDataAsync", hashRule("MD5")},
	{dotnet, "MD5CryptoServiceProvider", " Create", hashRule("MD5")},
	{dotnet, "SHA1", "Create HashData HashDataAsync", hashRule("SHA-1")},
	{dotnet, "SHA1CryptoServiceProvider", " Create", hashRule("SHA-1")},
	{dotnet, "SHA1Managed", " Create", hashRule("SHA-1")},
	{dotnet, "SHA1Cng", " Create", hashRule("SHA-1")},
	{dotnet, "HMACMD5", " HashData HashDataAsync", atRisk("MD5", "", "mac", jsLegacyHash)},
	{dotnet, "HMACSHA1", " HashData HashDataAsync", atRisk("SHA-1", "", "mac", jsLegacyHash)},
	{dotnet, "IncrementalHash", "CreateHash CreateHMAC", byArgument},
	{dotnet, "MLKem", "GenerateKey ImportEncapsulationKey ImportDecapsulationKey ImportPrivateSeed" + csharpFormats, byArgument},
	{dotnet, "MLDsa", "GenerateKey ImportMLDsaPublicKey ImportMLDsaPrivateKey ImportMLDsaPrivateSeed" + csharpFormats, byArgument},
	{dotnet, "SlhDsa", "GenerateKey ImportSlhDsaPublicKey ImportSlhDsaPrivateKey" + csharpFormats, byArgument},
	{dotnet, "CompositeMLDsa", "GenerateKey ImportCompositeMLDsaPublicKey ImportCompositeMLDsaPrivateKey" + csharpFormats, byArgument},

	// Bouncy Castle takes the same names as in Java.
	{bouncyCastle + ".Security", "GeneratorUtilities", "GetKeyPairGenerator", byArgument},
	{bouncyCastle + ".Security", "SignerUtilities", "GetSigner", byArgument},
	{bouncyCastle + ".Security", "AgreementUtilities", "GetBasicAgreement", byArgument},
	{bouncyCastle + ".Security", "CipherUtilities", "GetCipher", byArgument},
	{bouncyCastle + ".Crypto.Generators", "RsaKeyPairGenerator", "", atRisk("RSA", "", "key_generation", jsKeyGeneration)},
	{bouncyCastle + ".Crypto.Generators", "ECKeyPairGenerator", "", atRisk("ECC", "", "key_generation", jsKeyGeneration)},
	{bouncyCastle + ".Crypto.Generators", "DsaKeyPairGenerator", "", atRisk("DSA", "", "key_generation", jsKeyGeneration)},
	{bouncyCastle + ".Crypto.Generators", "Ed25519KeyPairGenerator", "", atRisk("Ed25519", "", "key_generation", jsKeyGeneration)},
	{bouncyCastle + ".Crypto.Generators", "X25519KeyPairGenerator", "", atRisk("X25519", "", "key_generation", jsKeyGeneration)},
	{bouncyCastle + ".Crypto.Engines", "RsaEngine", "", atRisk("RSA", "", "unknown", classicalRSA)},
	{bouncyCastle + ".Crypto.Engines", "RsaBlindedEngine", "", atRisk("RSA", "", "unknown", classicalRSA)},
	{bouncyCastle + ".Crypto.Signers", "RsaDigestSigner", "", atRisk("RSA", "", "signature", jsRSASignature)},
	{bouncyCastle + ".Crypto.Signers", "PssSigner", "", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS)},
	{bouncyCastle + ".Crypto.Signers", "ECDsaSigner", "", atRisk("ECC", "", "signature", classicalSignature)},
	{bouncyCastle + ".Crypto.Signers", "DsaSigner", "", atRisk("DSA", "", "signature", classicalSignature)},
	{bouncyCastle + ".Crypto.Signers", "Ed25519Signer", "", atRisk("Ed25519", "", "signature", classicalSignature)},
	{bouncyCastle + ".Pqc.Crypto.Lms", "LmsKeyPairGenerator", "", newMethod("LMS", "", "signature").making()},
	{bouncyCastle + ".Pqc.Crypto.Lms", "HssKeyPairGenerator", "", newMethod("LMS", "", "signature").making()},
	{bouncyCastle + ".Pqc.Crypto.Lms", "LmsSigner", "", newMethod("LMS", "", "signature")},
	{bouncyCastle + ".Pqc.Crypto.Lms", "HssSigner", "", newMethod("LMS", "", "signature")},
	{bouncyCastle + ".Crypto.Agreement", "ECDHBasicAgreement", "", atRisk("ECC", "", "key_establishment", classicalAgreement)},
	{bouncyCastle + ".Crypto.Agreement", "ECDHCBasicAgreement", "", atRisk("ECC", "", "key_establishment", classicalAgreement)},
	{bouncyCastle + ".Crypto.Agreement", "X25519Agreement", "", atRisk("X25519", "", "key_establishment", classicalAgreement)},
	{bouncyCastle + ".Crypto.Agreement", "DHBasicAgreement", "", diffieHellman(0)},
}

// csharpCalls is every call above by its whole name, such as
// System.Security.Cryptography.RSA.Create or System.Security.Cryptography.RSACng.
// csharpJudged has those that do not come from the inventory lists.
var csharpCalls, csharpJudged, csharpTypes, csharpSpaces = func() (calls map[string]sourceRule, judged, types, spaces map[string]bool) {
	calls, judged, types, spaces = map[string]sourceRule{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	wanted := map[string]bool{}
	classes := slices.Concat(csharpClasses, bouncyInventory, csharpLibraries, csharpPackages, csharpWhole)
	for _, group := range csharpInventory {
		for _, name := range strings.Fields(group.names) {
			classes = append(classes, csharpClass{dotnet, name, group.members, group.rule})
		}
	}
	for i, class := range classes {
		owner, _, _ := strings.Cut(class.name, ".") // SignatureAlgorithm.Ed25519 is a property of a class.
		types[owner], spaces[class.space] = true, true
		for _, member := range strings.Split(class.members, " ") {
			call := class.space + "." + class.name
			if member == "" {
				wanted[class.name] = true
			} else {
				call += "." + member
				wanted[member] = true
			}
			calls[call] = class.rule
			if i < len(csharpClasses) {
				judged[call] = true
			}
		}
	}
	wantedCalls["csharp"] = wanted
	return calls, judged, types, spaces
}()

// csharpLibrary says if a using directive names a namespace or a class above.
func csharpLibrary(path string) bool {
	end := strings.LastIndexByte(path, '.')
	return csharpSpaces[path] || end > 0 && csharpSpaces[path[:end]] && csharpTypes[path[end+1:]]
}

// csharpUsing reads a using directive: using System.Security.Cryptography; or
// using Keys = System.Security.Cryptography.RSA;. A using statement, as in
// using (var rsa = RSA.Create()) or using var rsa = RSA.Create();, is code.
func (s *boundSource) csharpUsing() bool {
	look := s.sourceCursor
	if look.acceptWord("static") || look.peek().kind != wordToken {
		return false
	}
	name, _, _ := look.dotted(look.next())
	if look.accept(';') {
		s.sourceCursor = look
		s.certificates = s.certificates || name == csharpCertificates
		s.bindAll(name)
		return true
	}
	if strings.Contains(name, ".") || !look.assigns(look.peek()) {
		return false
	}
	look.next()
	if look.peek().kind != wordToken {
		return false
	}
	path, _, _ := look.dotted(look.next())
	if !look.accept(';') {
		return false
	}
	s.sourceCursor = look
	if !csharpLibrary(path) && csharpTypes[name] {
		s.hidden[name] = true // using RSA = Acme.Keys.RSA;
	}
	s.bind(name, path)
	return true
}

// csharpNames follows the classes that a file declares.
type csharpNames struct{}

func (csharpNames) see(s *boundSource, token sourceToken, at place) {
	switch at.last {
	case "class", "struct", "interface", "enum", "record", "delegate":
		if token.kind == wordToken && csharpTypes[at.word] {
			s.hidden[at.word] = true
		}
	}
}

// The curves of ECCurve.NamedCurves that have a size in their name.
var csharpCurves = map[string]sourceRule{
	"nistP256": {parameter: "P-256", bits: 256},
	"nistP384": {parameter: "P-384", bits: 384},
	"nistP521": {parameter: "P-521", bits: 521},
}

func (s *boundSource) csharpRules(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	rule, known := csharpCalls[path]
	if !known {
		return nil
	}
	first := sourceArgument{}
	if len(arguments) != 0 {
		first = arguments[0]
	}
	if rule.reason == namedByArgument {
		if rules, read := s.csharpWholeCall(path, call); read {
			return rules
		}
		if !strings.HasPrefix(path, dotnet+".") && !strings.HasPrefix(path, bouncyCastle+".") {
			return s.csharpPackage(path, call)
		}
		if strings.HasSuffix(path, ".X509SubjectKeyIdentifierExtension") {
			return keyIdentifier(s.callArguments(call.arguments, true))
		}
		return s.csharpNamed(path, first, arguments)
	}
	if strings.HasPrefix(path, bouncyParameters+".") {
		rule = s.heldKey(rule, call)
	}
	if !strings.HasPrefix(path, dotnet+".") || len(arguments) == 0 {
		return []sourceRule{rule}
	}
	curve, named := csharpCurves[first.text]
	named = named && first.plain && first.dotted
	switch {
	case named && rule.algorithm == "ECC":
		rule.parameter, rule.bits = curve.parameter, curve.bits // ECDsa.Create(ECCurve.NamedCurves.nistP256)
	case rule.purpose != "key_generation":
	case rule.algorithm != "ECC" && first.plain && !first.quoted && keySize(first.text) != 0:
		rule.bits = keySize(first.text) // RSA.Create(2048)
	case rule.algorithm != "ECC" && csharpSize.MatchString(first.text) && first.plain && !first.quoted,
		rule.algorithm == "ECC" && csharpCurve.MatchString(first.text) && first.plain && !first.quoted:
		// RSA.Create(keySize) and ECDsa.Create(curve) make a key.
	default:
		// Given a key, its parameters or a size we cannot read: it may be used and not made.
		rule = rule.loaded()
	}
	return []sourceRule{rule}
}

// csharpFilled matches what comes after RSA.Create( when the next statement
// gives the new object a key, as in rsa.ImportFromPem(text). csharpAssigned
// matches what comes before it: rsa = RSA.Create( or rsa = new RSACng(.
var (
	csharpFilled   = regexp.MustCompile(`^\s*\)\s*[;)]\s*\{?\s*([\w.]{1,200})\??\.(?:Import(?:Parameters|FromPem|FromEncryptedPem|CspBlob|\w{1,60}Key|\w{1,60}KeyInfo)|FromXmlString)\s*\(`)
	csharpAssigned = regexp.MustCompile(`(?:^|[^\w.])([\w.]{1,200})\s*(?:\?\?)?=\s*(?:new\s+)?(?:[\w.]{1,100}\.)?$`)
)

// csharpVersions matches the options of a connection that name their versions of
// TLS. The report has those where they stand.
var csharpVersions = regexp.MustCompile(`^\s*\)?\s*\{?[^;]{0,1000}?\bEnabledSslProtocols\s*=\s*(?:\w{1,60}\.){0,6}SslProtocols\.(?:Tls|Ssl)`)

// The names that a size and a curve have in practice.
var (
	csharpSize  = regexp.MustCompile(`(?i)(?:size|bits|length)$`)
	csharpCurve = regexp.MustCompile(`(?i)curve$`)
)

// filled says if the object that a call without arguments makes is given a key
// right away, so that the call does not make one.
func (s *boundSource) filled(call sourceCall) bool {
	after := csharpFilled.FindSubmatch(s.text[call.arguments:])
	if after == nil {
		return false
	}
	before := csharpAssigned.FindSubmatch(s.text[max(0, call.start-400):call.start])
	return before != nil && bytes.Equal(before[1], after[1])
}

// loaded is the rule for a key that is used and not made.
func (r sourceRule) loaded() sourceRule {
	if r.algorithm == "RSA" {
		r.purpose, r.reason = "unknown", classicalRSA
	} else {
		r.purpose, r.reason = "signature", classicalSignature
	}
	return r.loading()
}

// csharpNamed reads the method from the first argument, such as
// MLKemAlgorithm.MLKem768, HashAlgorithmName.SHA1 or "SHA256withRSA".
func (s *boundSource) csharpNamed(path string, first sourceArgument, arguments []sourceArgument) []sourceRule {
	parts := strings.Split(path, ".")
	class, method := parts[len(parts)-2], parts[len(parts)-1]
	switch class {
	case "HashAlgorithm", "DigestUtilities", "CryptographicOperations", "IncrementalHash":
		return csharpHash(first, strings.HasPrefix(method, "Hmac") || method == "CreateHMAC")
	case "MacUtilities":
		return csharpMAC(first)
	case "SymmetricAlgorithm":
		return csharpCipher(first)
	}
	if method == "PbeParameters" {
		return protectedKey(first.text)
	}
	if strings.HasPrefix(path, bouncyCastle+".") {
		java := map[string]string{
			"GetKeyPairGenerator": "java.security.KeyPairGenerator", "GetSigner": "java.security.Signature",
			"GetBasicAgreement": "javax.crypto.KeyAgreement", "GetCipher": "javax.crypto.Cipher",
		}[method]
		return s.javaRules(java+".getInstance", arguments)
	}
	named := first.plain && first.dotted
	general := map[string]string{"MLKem": "ML-KEM", "MLDsa": "ML-DSA", "SlhDsa": "SLH-DSA", "CompositeMLDsa": "ML-DSA"}[class]
	if named && !strings.Contains(csharpFormats, " "+method) {
		if rule, known := postQuantumMethod(csharpMethodName(class, first.text)); known {
			return []sourceRule{made(method, rule)}
		}
	}
	rule, _ := postQuantumMethod(general)
	return []sourceRule{made(method, rule)}
}

// made says if a call of a new method makes a key or reads one.
func made(call string, rule sourceRule) sourceRule {
	if call == "GenerateKey" {
		return rule.making()
	}
	return rule.loading()
}

// csharpMethodName gives the usual name of a parameter set: MLKem768 is
// ML-KEM-768, SlhDsaSha2_128s is SLH-DSA-SHA2-128s, and MLDsa65WithECDsaP256
// is ML-DSA-65 with a classical key beside it.
func csharpMethodName(class, name string) string {
	switch class {
	case "SlhDsa":
		rest, found := strings.CutPrefix(name, "SlhDsa")
		family := "SHA2"
		if size, sha2 := strings.CutPrefix(rest, "Sha2_"); sha2 {
			rest = size
		} else if rest, found = strings.CutPrefix(rest, "Shake"); found {
			family = "SHAKE"
		}
		if !found || len(rest) != 4 {
			return ""
		}
		return "SLH-DSA-" + family + "-" + rest
	case "CompositeMLDsa":
		name, _, _ = strings.Cut(name, "With")
	}
	return name
}
