// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This part has calls of C# that are found by their own name: functions of
// Windows, files with a certificate and its key, and ASP.NET Core Identity.

// windowsAlone are functions of Windows that a program declares itself, in a
// class with any name: [DllImport("crypt32.dll")] static extern bool
// CryptProtectData(...). Windows or the key chooses the method.
var windowsAlone = func() map[string]sourceRule {
	list := map[string]sourceRule{}
	add := func(names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			list[name] = rule
		}
	}
	add(windowsProtects, chosen("encryption"))
	add(windowsSigns, byKey("signature"))
	add("PFXImportCertStore", byKey(engine.KeyLoading))
	add("PFXExportCertStoreEx", chosen("encryption"))
	return list
}()

const (
	windowsProtects = "CryptProtectData CryptUnprotectData CryptProtectMemory CryptUnprotectMemory NCryptProtectSecret NCryptUnprotectSecret"
	windowsSigns    = "WinVerifyTrust WinVerifyTrustEx CryptUIWizDigitalSign SignerSign SignerSignEx SignerSignEx2 SignerSignEx3 CryptSignMessage CryptVerifyMessageSignature " +
		"CryptMsgVerifyCountersignatureEncoded CryptSignHash CryptVerifySignature CertVerifyCertificateChainPolicy"
)

// startsCall says if a function without a name before it is called here, and
// not declared, as in static extern bool CryptProtectData(...).
func startsCall(last string) bool { return last == "" || usedAfter[last] }

// typeBefore says if a type stands before the name at this place, which then
// starts a method, as in byte[] CryptProtectData(byte[] data); of an interface.
func (s *boundSource) typeBefore(at int) bool {
	text := bytes.TrimRight(s.text[max(0, at-100):at], " \t\r\n")
	return bytes.HasSuffix(text, []byte("]")) || bytes.HasSuffix(text, []byte("*")) ||
		bytes.HasSuffix(text, []byte(">")) && !bytes.HasSuffix(text, []byte("=>"))
}

// exportedWith reads certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password).
func (s *boundSource) exportedWith(call sourceCall) []sourceRule {
	arguments := s.callArguments(call.arguments, true)
	switch {
	case len(arguments) < 2:
		return nil
	case arguments[0].plain && arguments[0].dotted && strings.Contains(s.argumentText(call), "Pkcs12ExportPbeParameters."):
		return protectedKey(arguments[0].text)
	case strings.Contains(s.argumentText(call), "PbeParameters("):
		return nil // new PbeParameters(...) is found by itself.
	}
	return []sourceRule{chosen("encryption")}
}

// exported reads Export(X509ContentType.Pkcs12, password) of a certificate.
// .NET chooses how it protects the key.
func (s *boundSource) exported(call sourceCall) []sourceRule {
	arguments := s.callArguments(call.arguments, true)
	if len(arguments) < 2 || !arguments[0].plain || !arguments[0].dotted {
		return nil
	}
	if kind := arguments[0].text; kind != "Pkcs12" && kind != "Pfx" || !strings.HasPrefix(strings.TrimSpace(s.argumentText(call)), "X509ContentType.") &&
		!strings.Contains(s.argumentText(call), ".X509ContentType.") {
		return nil
	}
	return []sourceRule{chosen("encryption")}
}

// argumentText is what stands in the file up to the first comma of a call.
func (s *boundSource) argumentText(call sourceCall) string {
	text := s.text[call.arguments:min(len(s.text), call.arguments+200)]
	first, _, _ := strings.Cut(string(text), ",")
	return first
}

// protectedKey reads how a key gets a password, as in
// new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600000)
// or ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password).
func protectedKey(name string) []sourceRule {
	derived := listed("PBKDF2", "key_derivation")
	switch name {
	case "Aes128Cbc", "Aes192Cbc", "Aes256Cbc":
		return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(keySize(name[3:6])), derived}
	case "Pbes2Aes256Sha256":
		return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(256), derived}
	case "TripleDes3KeyPkcs12", "Pkcs12TripleDesSha1":
		return []sourceRule{weakCipher("3DES")}
	}
	return []sourceRule{chosen("encryption")}
}

// keyIdentifier is the hash that names a key in a certificate. It protects
// nothing. new X509SubjectKeyIdentifierExtension(key, critical) takes SHA-1.
func keyIdentifier(arguments []sourceArgument) []sourceRule {
	if len(arguments) == 0 {
		return nil
	}
	if len(arguments) > 1 && arguments[1].plain && arguments[1].dotted { // X509SubjectKeyIdentifierHashAlgorithm.Sha256
		name := strings.ToUpper(strings.TrimPrefix(arguments[1].text, "Short"))
		switch {
		case strings.HasSuffix(name, "SHA1"): // CapiSha1 too
			return []sourceRule{listed("SHA-1", "hash")}
		case slices.Contains([]string{"SHA256", "SHA384", "SHA512"}, name):
			return []sourceRule{listed("SHA-"+name[3:], "hash")}
		}
	}
	if first := strings.ToLower(arguments[0].text); arguments[0].plain && strings.HasSuffix(first, "publickey") {
		return []sourceRule{listed("SHA-1", "hash")}
	}
	return nil // It gets the identifier itself.
}

// tokenProvider reads AddTokenProvider<DataProtectorTokenProvider<User>>(name).
// Its tokens are protected by data protection.
func (s *boundSource) tokenProvider(call sourceCall) []sourceRule {
	between := s.text[call.start:min(call.arguments, len(s.text))]
	if _, types, found := strings.Cut(string(between), "<"); found && strings.HasPrefix(types[strings.LastIndexByte(before(types, "<"), '.')+1:], "DataProtectorTokenProvider") {
		return []sourceRule{chosen("encryption")}
	}
	return nil
}

func before(text, sign string) string {
	text, _, _ = strings.Cut(text, sign)
	return text
}
