// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// PKCS #11 is the interface of smart cards and hardware modules, and NSS is the
// library of Firefox, which has the same names for its methods. The functions
// take a mechanism: a number with a name such as CKM_RSA_PKCS, alone or in a
// CK_MECHANISM that the lines before the call fill. The names were compared
// with the standard (PKCS #11 3.2) on 29 December 2026.

// pkcs11 is the library of such calls.
const pkcs11 = "pkcs11"

func addDevices(add func(library, names string, rule sourceRule, read string, place int)) {
	signs, encrypts, reads := byKey("signature"), byKey("encryption"), byKey(engine.KeyLoading)
	makes, agrees := byKey("key_generation"), byKey("key_establishment")
	// More than the methods of PKCS #11 itself can be behind a session, so a
	// function without a mechanism is only a step after one that has it.
	add(pkcs11, "C_GenerateKeyPair C_GenerateKey", makes, "mechanism", 1)
	add(pkcs11, "C_SignInit C_VerifyInit C_SignRecoverInit C_VerifyRecoverInit C_MessageSignInit C_MessageVerifyInit C_VerifySignatureInit", signs, "mechanism", 1)
	add(pkcs11, "C_EncryptInit C_DecryptInit C_MessageEncryptInit C_MessageDecryptInit", encrypts, "mechanism", 1)
	add(pkcs11, "C_DigestInit", chosen("hash"), "mechanism", 1)
	add(pkcs11, "C_WrapKey C_UnwrapKey C_WrapKeyAuthenticated C_UnwrapKeyAuthenticated", byKey("key_wrap"), "mechanism", 1)
	add(pkcs11, "C_DeriveKey C_EncapsulateKey C_DecapsulateKey", agrees, "mechanism", 1)

	nss := func(names string, rule sourceRule, read string, place int) { add("nss", names, rule, read, place) }
	nss("PK11_GenerateKeyPair PK11_GenerateKeyPairWithFlags PK11_GenerateKeyPairWithOpFlags PK11_KeyGen PK11_KeyGenWithTemplate PK11_TokenKeyGen PK11_TokenKeyGenWithFlags", makes, "mechanism", 1)
	nss("PK11_Encrypt PK11_Decrypt PK11_AEADOp", encrypts, "mechanism", 1)
	nss("PK11_CreateContextBySymKey", encrypts, "mechanism", 0)
	nss("PK11_PubEncrypt PK11_PrivDecrypt", encrypts, "mechanism", 1)
	nss("PK11_PubEncryptPKCS1 PK11_PrivDecryptPKCS1", cRSAEncrypts.padded(paddingPKCS1), "", 0)
	nss("PK11_SignWithMechanism PK11_VerifyWithMechanism", signs, "mechanism", 1)
	nss("PK11_Sign PK11_Verify PK11_VerifyRecover", signs, "", 0)
	nss("PK11_SignWithSymKey", chosen("mac"), "mechanism", 1)
	nss("PK11_PubWrapSymKey PK11_WrapSymKey", byKey("key_wrap"), "mechanism", 0)
	nss("PK11_WrapPrivKey", byKey("key_wrap"), "mechanism", 3)
	nss("PK11_UnwrapSymKey PK11_UnwrapSymKeyWithFlags", byKey("key_wrap"), "mechanism", 1)
	nss("PK11_PubUnwrapSymKey", byKey("key_wrap"), "", 0)
	nss("PK11_Derive PK11_DeriveWithFlags PK11_DeriveWithTemplate", chosen("key_derivation"), "mechanism", 1)
	nss("PK11_PubDerive PK11_PubDeriveWithKDF", agrees, "mechanism", 5)
	nss("PK11_Encapsulate PK11_Decapsulate", agrees, "", 0)
	nss("PK11_ImportSymKey PK11_ImportSymKeyWithFlags", reads, "mechanism", 1)
	nss("PK11_ImportDERPrivateKeyInfoAndReturnKey PK11_ImportPrivateKeyInfoAndReturnKey PK11_ImportEncryptedPrivateKeyInfoAndReturnKey PK11_FindKeyByAnyCert "+
		"PK11_FindPrivateKeyFromCert PK11_ImportCert PK11_ImportDERCert CERT_DecodeCertFromPackage CERT_ImportCerts SECKEY_DecodeDERSubjectPublicKeyInfo", reads, "", 0)
	nss("PK11_CreateDigestContext PK11_HashBuf", cFromArguments, "hash", 0)
	nss("HASH_Create HASH_HashBuf", cFromArguments, "hash", 0)
	nss("PK11_CreatePBEV2AlgorithmID PK11_PBEKeyGen", chosen("key_derivation"), "", 0)
	nss("SEC_SignDataWithAlgorithmID VFY_VerifyDataWithAlgorithmID SGN_NewContextWithAlgorithmID SGN_Digest VFY_CreateContextWithAlgorithmID CERT_VerifySignedData CERT_VerifyCertificate "+
		"CERT_VerifyCertificateNow CERT_VerifyCert CERT_VerifyCertNow CERT_PKIXVerifyCert", signs, "", 0)
	nss("SGN_NewContext", signs, "signs", 0)
	nss("VFY_VerifyData VFY_VerifyDataDirect SEC_SignData", signs, "signs", 4)
	nss("SEC_DerSignData", signs, "signs", 5)
	nss("VFY_VerifyDigest VFY_VerifyDigestDirect", signs, "signs", 3)
	nss("VFY_CreateContext VFY_CreateContextDirect", signs, "signs", 2)
	nss("SECKEY_CreateRSAPrivateKey", cRSAKey, "size", 0)
	nss("SECKEY_CreateECPrivateKey", cCurveKey, "", 0)
	nss("SECKEY_CreateDHPrivateKey", diffieHellman(0), "", 0)
	nss("SSL_ImportFD DTLS_ImportFD", connectsTLS, "", 0)
}

var pkcs11Words = [][]byte{[]byte("CK_SESSION_HANDLE"), []byte("CK_MECHANISM"), []byte("CKM_"), []byte("CK_FUNCTION_LIST")}

// saysPKCS11 says if the file has a type or a name of PKCS #11. Every program
// can call its own header for it as it likes.
func (s *boundSource) saysPKCS11() bool {
	if s.device == 0 {
		s.device = 1
		for _, word := range pkcs11Words {
			if bytes.Contains(s.text, word) {
				s.device = 2
				break
			}
		}
	}
	return s.device == 2
}

// mechanismSet is what follows a variable that gets a mechanism, as in
// CK_MECHANISM m = { CKM_RSA_PKCS, NULL, 0 } or m->mechanism = CKM_RSA_PKCS.
var mechanismSet = regexp.MustCompile(`^\s{0,8}(?:\[\s{0,4}\w{0,16}\s{0,4}\]\s{0,4}){0,2}` +
	`(?:(?:\.|->)\s{0,4}mechanism\s{0,8}=|=\s{0,8}\{\s{0,40}(?:\{\s{0,8})?(?:\.\s{0,4}mechanism\s{0,8}=)?)\s{0,8}(?:\(\s{0,4}\w{1,32}\s{0,4}\)\s{0,4})?(CKM_\w{1,64})`)

// mechanisms gives the names that an argument of a call can stand for: the name
// itself, or what the lines before in the same function put into it.
func (s *boundSource) mechanisms(call sourceCall, argument sourceArgument) []string {
	if argument.plain && strings.HasPrefix(argument.text, "CKM_") {
		return []string{argument.text}
	}
	variable := s.variableOf(argument.start)
	if variable == "" {
		return nil
	}
	text := s.functionBefore(call)
	var names []string
	next := -1 // Where the assignment after this one starts.
	eachUse(text, variable, func(start, end int) bool {
		set := mechanismSet.FindSubmatchIndex(text[end:])
		if set == nil {
			return true
		}
		if next >= 0 && !eitherCounts(text[end+set[1]:max(next, end+set[1])], text[next:]) {
			return false // The later one took its place.
		}
		if name := string(text[end+set[2] : end+set[3]]); !slices.Contains(names, name) && (!strings.HasSuffix(name, "_GEN") || strings.Contains(call.name, "Gen")) {
			names = append(names, name)
		}
		next = start
		return true
	})
	return names
}

// eachUse goes back through the places where a text has a name, until found says
// that it is enough.
func eachUse(text []byte, name string, found func(start, end int) bool) {
	word := []byte(name)
	for before := len(text); ; {
		start := bytes.LastIndex(text[:before], word)
		if start < 0 {
			return
		}
		before = start
		end := start + len(word)
		if start > 0 && wordByte(text[start-1]) || end < len(text) && wordByte(text[end]) {
			continue
		}
		if !found(start, end) {
			return
		}
	}
}

var branchWord = regexp.MustCompile(`\b(?:else|case|default)\b`)

// eitherCounts says if two lines are in two branches, so that either one can
// count for a call after both. between is the text from the first line to the
// second, and after goes on to the call.
func eitherCounts(between, after []byte) bool {
	for _, word := range branchWord.FindAllIndex(between, -1) {
		rest := between[word[1]:]
		if string(between[word[0]:word[1]]) != "else" { // The second line is in this case, and the call after the switch.
			if depth, stays := blockDepth(rest, 0); stays {
				if _, open := blockDepth(after, depth); !open {
					return true
				}
			}
			continue
		}
		rest = bytes.TrimSpace(rest)
		if other, found := bytes.CutPrefix(rest, []byte("if")); found && len(other) != 0 && !wordByte(other[0]) {
			rest = other // else if (kind == EC) { ... }
			for depth, i := 0, 0; i < len(other); i++ {
				if other[i] == '(' {
					depth++
				} else if other[i] == ')' {
					if depth--; depth == 0 {
						rest = bytes.TrimSpace(other[i+1:])
						break
					}
				}
			}
		}
		if len(rest) == 0 || rest[0] != '{' {
			if bytes.IndexByte(rest, ';') < 0 {
				return true // else mechanism = CKM_ECDSA;
			}
			continue
		}
		if depth, stays := blockDepth(rest[1:], 0); stays {
			if _, open := blockDepth(after, depth); !open {
				return true
			}
		}
	}
	return false
}

// blockDepth counts the blocks that open and close in a text, from one that is
// open already with some more in it. stays says that this one is still open.
func blockDepth(text []byte, depth int) (int, bool) {
	for _, c := range text {
		switch c {
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				return depth, false
			}
		}
	}
	return depth, true
}

// variableOf is the variable that an argument is or points to, as in &mech.
func (s *boundSource) variableOf(start int) string {
	look := s.lookahead(start)
	look.accept('&')
	token := look.next()
	if token.kind != wordToken {
		return ""
	}
	name := look.word(token)
	if look.accept('[') {
		look.next()
		if !look.accept(']') {
			return ""
		}
	}
	if kind := look.peek().kind; kind != ',' && kind != ')' {
		return ""
	}
	return name
}

// deviceRules is what a call says that takes a mechanism.
func (s *boundSource) deviceRules(call sourceCall, known cCall, arguments []sourceArgument) []sourceRule {
	if known.place >= len(arguments) {
		return []sourceRule{known.rule}
	}
	var rules []sourceRule
	for _, name := range s.mechanisms(call, arguments[known.place]) {
		for _, rule := range mechanismRules(name, known.rule.purpose) {
			if !hasRule(rules, rule) {
				rules = append(rules, rule)
			}
		}
	}
	if len(rules) == 0 {
		return []sourceRule{known.rule}
	}
	return rules
}

func hasRule(rules []sourceRule, one sourceRule) bool {
	for _, rule := range rules {
		if rule == one {
			return true
		}
	}
	return false
}

// mechanismHash takes the hash off the start of a name, as in SHA256_RSA_PKCS.
var mechanismHash = regexp.MustCompile(`^(MD2|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_224|SHA3_256|SHA3_384|SHA3_512|RIPEMD128|RIPEMD160)_(RSA_.+|HMAC(?:_GENERAL)?|KEY_DERIVATION|KEY_GEN)$`)

// mechanismRules reads the name of a mechanism. purpose is what the function
// does with it.
func mechanismRules(text, purpose string) []sourceRule {
	name, found := strings.CutPrefix(text, "CKM_")
	if !found {
		return nil
	}
	with := func(rule sourceRule, hash string) []sourceRule {
		if old := oldHash(hash); old != "" {
			return []sourceRule{rule, atRisk(old, "", "signature", jsLegacyHash)}
		}
		return []sourceRule{rule}
	}
	mac := func(hash string) []sourceRule {
		if rules := hashNamed(strings.ReplaceAll(hash, "_", "-")); len(rules) == 1 && !rules[0].listed() {
			return []sourceRule{atRisk(rules[0].algorithm, "", "mac", jsLegacyHash)}
		}
		return otherNamed("HMAC_" + hash)
	}
	switch name {
	case "SHA_1":
		name = "SHA1"
	case "SHA_1_HMAC", "SHA_1_HMAC_GENERAL":
		name = strings.Replace(name, "SHA_1", "SHA1", 1)
	}
	if parts := mechanismHash.FindStringSubmatch(name); parts != nil {
		switch hash, rest := parts[1], parts[2]; {
		case strings.HasPrefix(rest, "HMAC"):
			return mac(hash)
		case rest == "KEY_DERIVATION":
			return []sourceRule{chosen("key_derivation")}
		case rest == "KEY_GEN":
			return []sourceRule{chosen("key_generation")}
		case strings.HasSuffix(rest, "PSS"):
			return with(cRSASigns.padded(paddingPSS), hash)
		case strings.HasSuffix(rest, "PKCS"):
			return with(cRSASigns.padded(paddingPKCS1), hash)
		default: // SHA1_RSA_X9_31
			return with(cRSASigns, hash)
		}
	}
	last := func() string { return name[strings.LastIndexByte(name, '_')+1:] }
	switch {
	case strings.HasPrefix(name, "RSA_"):
		switch name {
		case "RSA_PKCS_KEY_PAIR_GEN", "RSA_X9_31_KEY_PAIR_GEN":
			return []sourceRule{cRSAKey}
		case "RSA_PKCS_OAEP", "RSA_PKCS_OAEP_TPM_1_1", "RSA_AES_KEY_WRAP":
			return []sourceRule{cRSAEncrypts.padded(paddingOAEP)}
		case "RSA_PKCS_PSS":
			return []sourceRule{cRSASigns.padded(paddingPSS)}
		case "RSA_9796", "RSA_X9_31":
			return []sourceRule{cRSASigns}
		}
		rule := cRSA
		switch purpose {
		case "signature":
			rule = cRSASigns
		case "encryption", "key_wrap":
			rule = cRSAEncrypts
		}
		if name == "RSA_PKCS" || name == "RSA_PKCS_TPM_1_1" {
			rule = rule.padded(paddingPKCS1)
		}
		return []sourceRule{rule}
	case name == "DSA_KEY_PAIR_GEN", strings.HasPrefix(name, "DSA_") && strings.HasSuffix(name, "PARAMETER_GEN"):
		return []sourceRule{cDSAKey}
	case name == "DSA", strings.HasPrefix(name, "DSA_"):
		return with(cDSASigns, last())
	case name == "EC_KEY_PAIR_GEN", name == "ECDSA_KEY_PAIR_GEN", name == "EC_KEY_PAIR_GEN_W_EXTRA_BITS",
		name == "EC_EDWARDS_KEY_PAIR_GEN", name == "EC_MONTGOMERY_KEY_PAIR_GEN", name == "GOSTR3410_KEY_PAIR_GEN", name == "GOSTR3410_512_KEY_PAIR_GEN":
		return []sourceRule{cCurveKey}
	case name == "ECDSA", strings.HasPrefix(name, "ECDSA_"):
		return with(cCurveSigns, last())
	case name == "EDDSA", name == "XEDDSA", strings.HasPrefix(name, "GOSTR3410"):
		return []sourceRule{cCurveSigns}
	case strings.HasPrefix(name, "ECDH"), strings.HasPrefix(name, "ECMQV"), strings.HasPrefix(name, "X3DH"), strings.HasPrefix(name, "X2RATCHET"):
		return []sourceRule{cCurveAgrees}
	case strings.HasPrefix(name, "DH_PKCS_"), strings.HasPrefix(name, "X9_42_"):
		return []sourceRule{diffieHellman(0)}
	case strings.HasPrefix(name, "ML_KEM"):
		return deviceMethod("ML-KEM", "key_establishment", name, purpose)
	case strings.HasPrefix(name, "ML_DSA"), strings.HasPrefix(name, "HASH_ML_DSA"):
		return deviceMethod("ML-DSA", "signature", name, purpose)
	case strings.HasPrefix(name, "SLH_DSA"), strings.HasPrefix(name, "HASH_SLH_DSA"):
		return deviceMethod("SLH-DSA", "signature", name, purpose)
	case strings.HasPrefix(name, "HSS"):
		return deviceMethod("LMS", "signature", name, purpose)
	case strings.HasPrefix(name, "XMSS"):
		return deviceMethod("XMSS", "signature", name, purpose)
	case strings.HasPrefix(name, "PKCS5_PBKD2"):
		return []sourceRule{listed("PBKDF2", "key_derivation")}
	case strings.HasPrefix(name, "HKDF"):
		return []sourceRule{listed("HKDF", "key_derivation")}
	case strings.HasPrefix(name, "SP800_108"):
		return []sourceRule{listed("KBKDF", "key_derivation")}
	case strings.HasPrefix(name, "TLS"), strings.HasPrefix(name, "SSL3"), strings.HasPrefix(name, "NSS_TLS"):
		if strings.HasSuffix(name, "MAC") {
			return []sourceRule{chosen("mac")}
		}
		return []sourceRule{listed("TLS PRF", "key_derivation")}
	case name == "GENERIC_SECRET_KEY_GEN":
		return []sourceRule{chosen("key_generation")}
	case strings.HasPrefix(name, "PBE_"):
		return []sourceRule{chosen("key_derivation")}
	}
	return deviceCipher(name, purpose)
}

// deviceMethod is a method that a quantum computer does not break.
func deviceMethod(algorithm, use, name, purpose string) []sourceRule {
	rule := newMethod(algorithm, "", use)
	if purpose == "key_generation" || strings.HasSuffix(name, "KEY_PAIR_GEN") {
		rule = rule.making()
	}
	return []sourceRule{rule}
}

var deviceCiphers = regexp.MustCompile(`^(AES|DES3|DES2|DES|RC2|RC4|RC5|CAST5|CAST128|IDEA|BLOWFISH|TWOFISH|CAMELLIA|ARIA|SEED|SALSA20|CHACHA20_POLY1305|CHACHA20|POLY1305|GOST28147)(?:_(.+))?$`)

// deviceCipher reads AES_CBC_PAD, DES3_KEY_GEN, SHA256 and the like.
func deviceCipher(name, purpose string) []sourceRule {
	parts := deviceCiphers.FindStringSubmatch(name)
	if parts == nil {
		return hashNamed(strings.ReplaceAll(name, "_", "-"))
	}
	kind, mode := parts[1], parts[2]
	var rules []sourceRule
	switch kind {
	case "DES3", "DES2":
		rules = []sourceRule{weakCipher("3DES")}
	case "CAST128":
		rules = []sourceRule{weakCipher("CAST5")}
	case "SALSA20":
		rules = []sourceRule{listed("Salsa20", "encryption")}
	case "POLY1305":
		return []sourceRule{listed("Poly1305", "mac")}
	case "RC5", "GOST28147":
		return []sourceRule{otherName("encryption")}
	default:
		rules = cipherShown(kind)
	}
	if len(rules) != 1 {
		return rules
	}
	rule := &rules[0]
	switch {
	case mode == "KEY_GEN":
		rule.purpose = "key_generation"
	case mode == "CMAC", mode == "CMAC_GENERAL", mode == "GMAC", mode == "XCBC_MAC", mode == "XCBC_MAC_96", mode == "MAC", mode == "MAC_GENERAL":
		if rule.listed() {
			switch {
			case strings.HasPrefix(mode, "CMAC"), mode == "GMAC":
				return []sourceRule{listed(mode[:4], "mac")}
			case strings.HasPrefix(mode, "XCBC"):
				return []sourceRule{listed("XCBC-MAC", "mac")}
			}
			return []sourceRule{listed("CBC-MAC", "mac")}
		}
		rule.purpose = "mac"
	case strings.HasPrefix(mode, "KEY_WRAP"), purpose == "key_wrap" && rule.listed():
		if rule.purpose = "key_wrap"; !strings.HasPrefix(mode, "KEY_WRAP") {
			*rule = rule.modeOf(strings.TrimSuffix(mode, "_PAD"))
		}
	case strings.HasSuffix(mode, "ENCRYPT_DATA"): // A key made with a cipher.
		rule.purpose = "key_derivation"
	default:
		*rule = rule.modeOf(strings.TrimSuffix(mode, "_PAD"))
	}
	return rules
}
