// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// These are the names that the key services of AWS, Google Cloud and Azure have
// for keys and methods. Each library writes them in its own way: RSA_2048,
// KeySpecRsa2048, KeySpec::Rsa2048 or RsaSignPkcs12048Sha256. Without signs and
// in small letters they are the same, so one list serves all languages.
//
// AWS (23 December 2026):
//
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_Encrypt.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKeyPair.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_DeriveSharedSecret.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateMac.html
//	https://docs.aws.amazon.com/kms/latest/APIReference/API_GetParametersForImport.html
//
// Google Cloud (23 December 2026):
//
//	https://docs.cloud.google.com/kms/docs/algorithms
//	https://github.com/googleapis/googleapis/blob/master/google/cloud/kms/v1/resources.proto
//	https://github.com/googleapis/googleapis/blob/master/google/cloud/kms/v1/service.proto
//
// Azure (23 December 2026):
//
//	https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details
//	https://github.com/Azure/azure-sdk-for-go/blob/main/sdk/security/keyvault/azkeys/constants.go
//	https://github.com/Azure/azure-sdk-for-python/blob/main/sdk/keyvault/azure-keyvault-keys/azure/keyvault/keys/_enums.py
//	https://github.com/Azure/azure-sdk-for-python/blob/main/sdk/keyvault/azure-keyvault-keys/azure/keyvault/keys/crypto/_enums.py

const (
	signingKeyMade   = "classical signing key made in supported source syntax"
	agreementKeyMade = "classical key agreement key made in supported source syntax"
	keyMadeToEncrypt = engine.EncryptionKey + " made in supported source syntax"
)

// A cloud is one of the services. A file can use more than one.
type cloud byte

const (
	aws cloud = 1 << iota
	google
	azure
)

// A cloudKind is what a name stands for.
type cloudKind byte

const (
	noCloudKind     cloudKind = iota
	awsSpec                   // The type of a key.
	awsUsage                  // What the key is for.
	awsSigning                // How to sign.
	awsEncryption             // How to encrypt, or to wrap a key.
	awsAgreement              // How to agree on a key.
	awsMAC                    // How to make a MAC.
	googleAlgorithm           // The type of a key and how it is used.
	googlePurpose             // What the key is for.
	azureKeyType              // The family of a key.
	azureCurve                // Its curve.
	azureSigning              // How to sign.
	azureEncryption           // How to encrypt, or to wrap a key.
	azureSize                 // The size of a key, as a number.
)

func (k cloudKind) cloud() cloud {
	switch {
	case k == noCloudKind:
		return 0
	case k <= awsMAC:
		return aws
	case k <= googlePurpose:
		return google
	}
	return azure
}

// A cloudName is what one name says. A usage and a curve have no rule.
type cloudName struct {
	kind  cloudKind
	rule  sourceRule
	use   string // The purpose of a key with this usage.
	curve string
}

// cloudWord takes the signs and capital letters out of a name.
func cloudWord(text string) string {
	if len(text) > longestCloudName {
		return ""
	}
	return strings.ToLower(cloudSigns.Replace(text))
}

var cloudSigns = strings.NewReplacer("_", "", "-", "", "$", "")

// No name of these services is longer.
const longestCloudName = 72

// madeInCode gives a key of the configuration readers the words for code.
func madeInCode(found configuredFinding) sourceRule {
	rule := found.sourceRule
	switch rule.reason {
	case configuredKey:
		rule.reason = jsKeyGeneration
	case configuredSigning:
		rule.reason = signingKeyMade
	case configuredAgreement:
		rule.reason = agreementKeyMade
	case configuredToEncrypt:
		rule.reason = keyMadeToEncrypt
	}
	return rule
}

// usedFor gives a classical key the purpose that its usage says, as the readers
// for configuration do.
func (r sourceRule) usedFor(use string) sourceRule {
	if use == "" || r.purpose != "key_generation" || r.result != engine.AtRisk {
		return r
	}
	switch use {
	case "key_establishment":
		r.purpose, r.reason = use, agreementKeyMade
	case "encryption":
		r.reason = keyMadeToEncrypt
	default:
		r.purpose, r.reason = use, signingKeyMade
	}
	return r
}

func (r sourceRule) sized(bits int) sourceRule {
	r.bits = bits
	return r
}

// cloudAES is what a symmetric key of AWS and Google Cloud is by default: AES
// with 256 bits in GCM.
func cloudAES(purpose string) sourceRule { return listed("AES", purpose).in("gcm").sized(256) }

// googleSymmetric reads the names that googleKey leaves out, because they are
// for keys that are no risk.
func googleSymmetric(name string) (sourceRule, bool) {
	if name == "GOOGLE_SYMMETRIC_ENCRYPTION" {
		return cloudAES("key_generation"), true
	}
	if size, found := strings.CutPrefix(name, "HMAC_SHA"); found {
		return listed("HMAC-SHA-"+size, "key_generation"), true
	}
	parts := strings.Split(name, "_")
	if len(parts) != 3 || parts[0] != "AES" {
		return sourceRule{}, false // EXTERNAL_SYMMETRIC_ENCRYPTION
	}
	bits, _ := strconv.Atoi(parts[1])
	return listed("AES", "key_generation").in(strings.ToLower(parts[2])).sized(bits), true
}

var rsaEncryption = atRisk("RSA", "", "encryption", classicalEncryption)

// cloudNames has all names by what they stand for.
var cloudNames = func() map[cloudKind]map[string]cloudName {
	names := map[cloudKind]map[string]cloudName{}
	add := func(kind cloudKind, name string, of cloudName) {
		if names[kind] == nil {
			names[kind] = map[string]cloudName{}
		}
		of.kind = kind
		names[kind][cloudWord(name)] = of
	}
	rules := func(kind cloudKind, list string, rule sourceRule) {
		for _, name := range strings.Fields(list) {
			add(kind, name, cloudName{rule: rule})
		}
	}

	for _, name := range strings.Fields(awsKeySpecs) {
		if found := awsKey(name, ""); found != nil {
			add(awsSpec, name, cloudName{rule: madeInCode(found[0])})
		}
	}
	rules(awsSpec, "SYMMETRIC_DEFAULT", cloudAES("key_generation"))
	for _, size := range []int{224, 256, 384, 512} {
		text := strconv.Itoa(size)
		rules(awsSpec, "HMAC_"+text, listed("HMAC-SHA-"+text, "key_generation"))
		rules(awsMAC, "HMAC_SHA_"+text, listed("HMAC-SHA-"+text, "mac"))
	}
	rules(awsSpec, "AES_128", listed("AES", "key_generation").sized(128))
	rules(awsSpec, "AES_256", listed("AES", "key_generation").sized(256))
	for name, use := range map[string]string{"SIGN_VERIFY": "signature", "KEY_AGREEMENT": "key_establishment", "ENCRYPT_DECRYPT": "encryption", "GENERATE_VERIFY_MAC": "", "ENCAPSULATE_DECAPSULATE": ""} {
		add(awsUsage, name, cloudName{use: use})
	}
	rsaSignature := atRisk("RSA", "", "signature", jsRSASignature)
	sm2 := atRisk("ECC", "SM2", "signature", classicalSignature).sized(256)
	rules(awsSigning, "RSASSA_PSS_SHA_256 RSASSA_PSS_SHA_384 RSASSA_PSS_SHA_512", rsaSignature.padded(paddingPSS))
	rules(awsSigning, "RSASSA_PKCS1_V1_5_SHA_256 RSASSA_PKCS1_V1_5_SHA_384 RSASSA_PKCS1_V1_5_SHA_512", rsaSignature.padded(paddingPKCS1))
	rules(awsSigning, "ECDSA_SHA_256 ECDSA_SHA_384 ECDSA_SHA_512", atRisk("ECC", "", "signature", classicalSignature))
	rules(awsSigning, "ED25519_SHA_512 ED25519_PH_SHA_512", atRisk("Ed25519", "", "signature", classicalSignature))
	rules(awsSigning, "SM2DSA", sm2)
	rules(awsSigning, "ML_DSA_SHAKE_256", newMethod("ML-DSA", "", "signature"))
	rules(awsEncryption, "SYMMETRIC_DEFAULT", cloudAES("encryption"))
	rules(awsEncryption, "RSAES_OAEP_SHA_1 RSAES_OAEP_SHA_256 RSA_AES_KEY_WRAP_SHA_1 RSA_AES_KEY_WRAP_SHA_256", rsaEncryption.padded(paddingOAEP))
	rules(awsEncryption, "RSAES_PKCS1_V1_5", rsaEncryption.padded(paddingPKCS1))
	rules(awsEncryption, "SM2PKE", atRisk("ECC", "SM2", "encryption", classicalEncryption).sized(256))
	rules(awsAgreement, "ECDH", atRisk("ECC", "", "key_establishment", classicalAgreement))

	for _, name := range strings.Fields(googleAlgorithms) {
		if found := googleKey(name); found != nil {
			add(googleAlgorithm, name, cloudName{rule: madeInCode(found[0])})
		} else if rule, known := googleSymmetric(name); known {
			rules(googleAlgorithm, name, rule)
		}
	}
	rules(googleAlgorithm, "HMAC_SHA1", atRisk("SHA-1", "", "mac", jsLegacyHash))
	for name, use := range map[string]string{"ENCRYPT_DECRYPT": "encryption", "ASYMMETRIC_SIGN": "signature", "ASYMMETRIC_DECRYPT": "encryption", "RAW_ENCRYPT_DECRYPT": "", "MAC": "", "KEY_ENCAPSULATION": "", "AES_WRAPPING": ""} {
		add(googlePurpose, name, cloudName{use: use})
	}

	rules(azureKeyType, "RSA RSA-HSM", atRisk("RSA", "", "key_generation", jsKeyGeneration))
	rules(azureKeyType, "EC EC-HSM", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	rules(azureKeyType, "oct oct-HSM", listed("AES", "key_generation"))
	for _, name := range strings.Fields("P-256 P-256K P-384 P-521") {
		add(azureCurve, name, cloudName{curve: name})
	}
	for _, name := range strings.Fields("RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 ES256K") {
		if rule, known := jwtMethod(name); known {
			rules(azureSigning, name, rule)
		}
	}
	for _, size := range []int{256, 384, 512} {
		text := strconv.Itoa(size)
		rules(azureSigning, "HS"+text, listed("HMAC-SHA-"+text, "mac"))
	}
	rules(azureEncryption, "RSA1_5", rsaEncryption.padded(paddingPKCS1))
	rules(azureEncryption, "RSA-OAEP RSA-OAEP-256", rsaEncryption.padded(paddingOAEP))
	for _, bits := range []int{128, 192, 256} {
		size, cipher := "A"+strconv.Itoa(bits), listed("AES", "encryption").sized(bits)
		rules(azureEncryption, size+"GCM", cipher.in("gcm"))
		rules(azureEncryption, size+"CBC "+size+"CBCPAD", cipher.in("cbc"))
		rules(azureEncryption, size+"KW AES_"+strconv.Itoa(bits), listed("AES", "key_wrap").sized(bits)) // KeyWrapAlgorithm.aes_256 in Python.
	}
	rules(azureEncryption, "CKM_AES_KEY_WRAP CKM_AES_KEY_WRAP_PAD", listed("AES", "key_wrap"))
	return names
}()

const awsKeySpecs = "RSA_2048 RSA_3072 RSA_4096 ECC_NIST_P256 ECC_NIST_P384 ECC_NIST_P521 ECC_SECG_P256K1 ECC_NIST_EDWARDS25519 SM2 " +
	"ML_DSA_44 ML_DSA_65 ML_DSA_87 ML_KEM_512 ML_KEM_768 ML_KEM_1024"

const googleAlgorithms = "GOOGLE_SYMMETRIC_ENCRYPTION AES_128_GCM AES_256_GCM AES_128_CBC AES_256_CBC AES_128_CTR AES_256_CTR AES_256_KWP " +
	"RSA_SIGN_PSS_2048_SHA256 RSA_SIGN_PSS_3072_SHA256 RSA_SIGN_PSS_4096_SHA256 RSA_SIGN_PSS_4096_SHA512 " +
	"RSA_SIGN_PKCS1_2048_SHA256 RSA_SIGN_PKCS1_3072_SHA256 RSA_SIGN_PKCS1_4096_SHA256 RSA_SIGN_PKCS1_4096_SHA512 " +
	"RSA_SIGN_RAW_PKCS1_2048 RSA_SIGN_RAW_PKCS1_3072 RSA_SIGN_RAW_PKCS1_4096 " +
	"RSA_DECRYPT_OAEP_2048_SHA256 RSA_DECRYPT_OAEP_3072_SHA256 RSA_DECRYPT_OAEP_4096_SHA256 RSA_DECRYPT_OAEP_4096_SHA512 " +
	"RSA_DECRYPT_OAEP_2048_SHA1 RSA_DECRYPT_OAEP_3072_SHA1 RSA_DECRYPT_OAEP_4096_SHA1 " +
	"EC_SIGN_P256_SHA256 EC_SIGN_P384_SHA384 EC_SIGN_SECP256K1_SHA256 EC_SIGN_ED25519 " +
	"HMAC_SHA224 HMAC_SHA256 HMAC_SHA384 HMAC_SHA512 ML_KEM_768 ML_KEM_1024 KEM_XWING " +
	"PQ_SIGN_ML_DSA_44 PQ_SIGN_ML_DSA_65 PQ_SIGN_ML_DSA_87 PQ_SIGN_ML_DSA_44_EXTERNAL_MU PQ_SIGN_ML_DSA_65_EXTERNAL_MU PQ_SIGN_ML_DSA_87_EXTERNAL_MU " +
	"PQ_SIGN_SLH_DSA_SHA2_128S PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256"

// cloudTexts are the names of AWS and Google Cloud that nothing else has, so
// that they count as named wherever a text has nothing but one of them.
var cloudTexts = func() map[string]cloudName {
	texts := map[string]cloudName{}
	for kind, list := range map[cloudKind]string{
		awsSpec: awsKeySpecs, googleAlgorithm: googleAlgorithms,
		awsSigning: "RSASSA_PSS_SHA_256 RSASSA_PSS_SHA_384 RSASSA_PSS_SHA_512 RSASSA_PKCS1_V1_5_SHA_256 RSASSA_PKCS1_V1_5_SHA_384 RSASSA_PKCS1_V1_5_SHA_512 " +
			"ECDSA_SHA_256 ECDSA_SHA_384 ECDSA_SHA_512 ED25519_SHA_512 ED25519_PH_SHA_512 ML_DSA_SHAKE_256",
		awsEncryption: "RSAES_OAEP_SHA_1 RSAES_OAEP_SHA_256",
	} {
		for _, name := range strings.Fields(list) {
			if of := cloudNames[kind][cloudWord(name)]; strings.Contains(name, "_") && !of.rule.listed() {
				texts[name] = of
			}
		}
	}
	return texts
}()

func cloudKinds(lists map[cloudKind]string) map[string]cloudKind {
	kinds := map[string]cloudKind{}
	for kind, names := range lists {
		for _, name := range strings.Fields(names) {
			kinds[name] = kind
		}
	}
	return kinds
}

// cloudPlaces are the settings that take such a name, as in KeySpec: x,
// key_spec=x, .keySpec(x), withKeySpec(x) and setAlgorithm(x).
var cloudPlaces = cloudKinds(map[cloudKind]string{
	awsSpec: "keyspec customermasterkeyspec keypairspec wrappingkeyspec", awsUsage: "keyusage",
	awsSigning: "signingalgorithm", awsEncryption: "encryptionalgorithm sourceencryptionalgorithm destinationencryptionalgorithm wrappingalgorithm",
	awsAgreement: "keyagreementalgorithm", awsMAC: "macalgorithm",
	googleAlgorithm: "algorithm", googlePurpose: "purpose",
	azureKeyType: "kty keytype", azureCurve: "crv curve curvename", azureSize: "size keysize keysizeinbits",
})

// cloudTypes are the types that have such names as their constants.
var cloudTypes = cloudKinds(map[cloudKind]string{
	awsSpec: "keyspec customermasterkeyspec datakeypairspec datakeyspec wrappingkeyspec", awsUsage: "keyusagetype keyusage",
	awsSigning: "signingalgorithmspec", awsEncryption: "encryptionalgorithmspec algorithmspec",
	awsAgreement: "keyagreementalgorithmspec", awsMAC: "macalgorithmspec",
	googleAlgorithm: "cryptokeyversionalgorithm", googlePurpose: "cryptokeypurpose",
	azureKeyType: "keytype keyvaultkeytype knownkeytypes jsonwebkeytype", azureCurve: "keycurvename curvename knownkeycurvenames jsonwebkeycurvename",
	azureSigning:    "signaturealgorithm knownsignaturealgorithms jsonwebkeysignaturealgorithm",
	azureEncryption: "encryptionalgorithm keywrapalgorithm knownencryptionalgorithms jsonwebkeyencryptionalgorithm",
})

// cloudGoTypes are the types whose name comes first in the constants of Go, as
// in types.KeySpecRsa2048 and kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256.
var cloudGoTypes = []struct {
	name string
	kind cloudKind
}{
	{"CustomerMasterKeySpec", awsSpec}, {"DataKeyPairSpec", awsSpec}, {"DataKeySpec", awsSpec}, {"WrappingKeySpec", awsSpec}, {"KeySpec", awsSpec},
	{"KeyUsageType", awsUsage}, {"SigningAlgorithmSpec", awsSigning}, {"EncryptionAlgorithmSpec", awsEncryption},
	{"KeyAgreementAlgorithmSpec", awsAgreement}, {"MacAlgorithmSpec", awsMAC}, {"AlgorithmSpec", awsEncryption},
	{"CryptoKeyVersion_", googleAlgorithm}, {"CryptoKey_", googlePurpose},
	{"KeyType", azureKeyType}, {"CurveName", azureCurve}, {"SignatureAlgorithm", azureSigning}, {"EncryptionAlgorithm", azureEncryption},
}

// A cloudCall is a call of such a service.
type cloudCall struct {
	about    string
	takes    cloudKind // What says its method, and where: in the argument with this number, or -1.
	argument int
	from     int        // The first argument that can hold settings.
	rule     sourceRule // When nothing in the call says the method.
	needs    bool       // The call has to say the method, so without it, it comes from a variable.
	unique   bool       // Nothing else has a call of this name.
	unsure   bool       // It can be a method of something else, unless its argument says it.
}

// cloudCalls are the calls by their name.
var cloudCalls = func() map[cloud]map[string]cloudCall {
	const making, loading = "key_generation", engine.KeyLoading
	calls := map[cloud]map[string]cloudCall{
		aws: {
			"createkey":           {takes: awsSpec, argument: -1, rule: cloudAES(making)},
			"generatedatakey":     {takes: awsSpec, argument: -1, rule: listed("AES", making), unique: true},
			"generatedatakeypair": {takes: awsSpec, argument: -1, rule: chosen(making), needs: true, unique: true},
			"sign":                {takes: awsSigning, argument: -1, rule: chosen("signature"), needs: true},
			"verify":              {takes: awsSigning, argument: -1, rule: chosen("signature"), needs: true},
			"encrypt":             {takes: awsEncryption, argument: -1, rule: cloudAES("encryption")},
			"decrypt":             {takes: awsEncryption, argument: -1, rule: cloudAES("encryption")},
			"reencrypt":           {takes: awsEncryption, argument: -1, rule: cloudAES("encryption"), unique: true},
			"getpublickey":        {argument: -1, rule: byKey(loading)},
			"derivesharedsecret":  {takes: awsAgreement, argument: -1, rule: atRisk("ECC", "", "key_establishment", classicalAgreement), needs: true},
			"generatemac":         {takes: awsMAC, argument: -1, rule: chosen("mac"), needs: true},
			"verifymac":           {takes: awsMAC, argument: -1, rule: chosen("mac"), needs: true},
		},
		google: {
			"createcryptokey":        {takes: googleAlgorithm, argument: -1, rule: chosen(making), needs: true, unique: true},
			"createcryptokeyversion": {takes: googleAlgorithm, argument: -1, rule: byKey(making), unique: true},
			"asymmetricsign":         {argument: -1, rule: byKey("signature"), unique: true},
			"asymmetricdecrypt":      {argument: -1, rule: rsaEncryption.padded(paddingOAEP), unique: true}, // Google Cloud has no other keys for it.
			"encrypt":                {argument: -1, rule: cloudAES("encryption")},
			"decrypt":                {argument: -1, rule: cloudAES("encryption")},
			"rawencrypt":             {argument: -1, rule: listed("AES", "encryption")},
			"rawdecrypt":             {argument: -1, rule: listed("AES", "encryption")},
			"macsign":                {argument: -1, rule: listed("HMAC", "mac"), unique: true},
			"macverify":              {argument: -1, rule: listed("HMAC", "mac"), unique: true},
			"getpublickey":           {argument: -1, rule: byKey(loading)},
			"decapsulate":            {argument: -1, rule: newMethod("ML-KEM", "", "key_establishment")},
		},
		azure: {
			"creatersakey": {argument: -1, rule: atRisk("RSA", "", making, jsKeyGeneration), unique: true},
			"createeckey":  {argument: -1, rule: atRisk("ECC", "", making, jsKeyGeneration), unique: true},
			"createoctkey": {argument: -1, rule: listed("AES", making), unique: true},
			"createkey":    {takes: azureKeyType, argument: 1, rule: chosen(making), needs: true},
			"getkey":       {argument: -1, rule: byKey(loading)},
			"importkey":    {argument: -1, rule: byKey(loading)},
			"rotatekey":    {argument: -1, rule: byKey(making)},
			"sign":         {takes: azureSigning, rule: chosen("signature"), needs: true},
			"verify":       {takes: azureSigning, rule: chosen("signature"), needs: true},
			"encrypt":      {takes: azureEncryption, rule: chosen("encryption"), needs: true},
			"decrypt":      {takes: azureEncryption, rule: chosen("encryption"), needs: true},
			"wrapkey":      {takes: azureEncryption, rule: chosen("encryption"), needs: true},
			"unwrapkey":    {takes: azureEncryption, rule: chosen("encryption"), needs: true},
			"keyoperation": {takes: azureEncryption, argument: -1, rule: chosen("encryption"), needs: true}, // KeyOperationParameters in Go.
		},
	}
	for service, others := range map[cloud]map[string]string{
		aws:   {"generatedatakeywithoutplaintext": "generatedatakey", "generatedatakeypairwithoutplaintext": "generatedatakeypair"},
		azure: {"signdata": "sign", "verifydata": "verify", "keyoperations": "keyoperation"},
	} {
		for name, same := range others {
			calls[service][name] = calls[service][same]
		}
	}
	for _, list := range calls {
		for name, call := range list {
			call.about = name
			list[name] = call
		}
	}
	return calls
}()

// cloudRequests are the ends of the names of types that hold the settings of a
// call, as in CreateKeyCommand, CreateKeyInput and CreateRsaKeyOptions.
var cloudRequests = []string{"Command", "Input", "Request", "Options", "Parameters"}

// cloudClients are the types of the clients that make the calls.
var cloudClients = func() map[string]cloud {
	clients := map[string]cloud{}
	for service, names := range map[cloud]string{
		aws:    "kmsclient kmsasyncclient awskms awskmsasync awskmsclient awskmsclientbuilder amazonkeymanagementserviceclient iamazonkeymanagementservice kmsapi",
		google: "keymanagementserviceclient keymanagementserviceasyncclient keymanagementclient keymanagementservice",
		azure: "keyclient keyasyncclient keyclientbuilder cryptographyclient cryptographyasyncclient cryptographyclientbuilder " +
			"keyvaultclient getcryptographyclient getcryptographyasyncclient",
	} {
		for _, name := range strings.Fields(names) {
			clients[name] = service
		}
	}
	return clients
}()
