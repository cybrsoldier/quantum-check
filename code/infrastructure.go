// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// What Terraform and Kubernetes files say about keys and TLS. The names of the
// cloud providers were read in their own documents on 20 December 2026. A name
// that is not in a table gives unknown, and never a guess.

const (
	configuredKey       = "classical key created by this configuration"
	configuredSigning   = "classical signing key created by this configuration"
	configuredAgreement = "classical key agreement key created by this configuration"
	configuredToEncrypt = engine.EncryptionKey + " created by this configuration"

	configuredElsewhere = "the value comes from a variable, a template or an expression, so the method is not known here"
	configuredNewName   = "the configured name is not in the list that this version knows"
	configuredUnseen    = "; what is deployed remains unobserved"
	noHybridPolicy      = "no post quantum key exchange in this policy"
)

// A configuredFinding is what one setting shows.
type configuredFinding struct {
	sourceRule
	version string
	listed  bool // It is only for the inventory.
}

func (f configuredFinding) observation(source string, line int) engine.Observation {
	item := f.sourceRule.observation("", line)
	item.Source, item.Kind, item.Confidence, item.ProtocolVersion = source, configuredKind(f.listed), "CONFIRMED", f.version
	return item
}

// unknownKey and unknownTLS are for a value that cannot be told.
func unknownKey(algorithm, reason string) []configuredFinding {
	return []configuredFinding{{sourceRule: sourceRule{algorithm: algorithm, purpose: "key_generation", result: engine.Unknown, reason: reason}}}
}

func unknownTLS(reason string) []configuredFinding {
	return []configuredFinding{{sourceRule: sourceRule{algorithm: "TLS", purpose: "protocol_configuration", result: engine.Unknown, reason: reason}}}
}

// configuredClassical is a key for which the configuration may say the use.
func configuredClassical(algorithm, parameter string, bits int, use string) []configuredFinding {
	rule := atRisk(algorithm, parameter, "key_generation", configuredKey)
	switch use {
	case "signature":
		rule.purpose, rule.reason = use, configuredSigning
	case "key_establishment":
		rule.purpose, rule.reason = use, configuredAgreement
	case "encryption":
		rule.reason = configuredToEncrypt
	}
	rule.bits = bits
	return []configuredFinding{{sourceRule: rule}}
}

func configuredNewMethod(name string) []configuredFinding {
	rule, known := postQuantumMethod(name)
	if !known {
		return unknownKey("", configuredNewName)
	}
	return []configuredFinding{{sourceRule: rule}}
}

// keyOfCurve reads P-256, P256 or prime256v1. P-224 has no name in namedCurve.
func keyOfCurve(name, use string) []configuredFinding {
	name = strings.ToLower(name)
	switch name {
	case "p224", "p-224":
		return configuredClassical("ECC", "P-224", 224, use)
	case "p256", "p384", "p521":
		name = "p-" + name[1:]
	case "p-256k":
		name = "secp256k1"
	}
	curve, bits := namedCurve(name)
	if curve == "" {
		return unknownKey("ECC", configuredNewName)
	}
	return configuredClassical("ECC", curve, bits, use)
}

// awsKey reads the key specs of AWS KMS, AWS Certificate Manager and AWS
// Private CA. A symmetric key and an HMAC key give nothing.
//
//	https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html
//	https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
//	https://docs.aws.amazon.com/privateca/latest/APIReference/API_CertificateAuthorityConfiguration.html
//	(20 December 2026)
func awsKey(name, use string) []configuredFinding {
	if strings.HasPrefix(name, "ML_") {
		return configuredNewMethod(name)
	}
	if size, found := strings.CutPrefix(name, "RSA_"); found {
		switch size {
		case "1024", "2048", "3072", "4096":
			bits, _ := strconv.Atoi(size)
			return configuredClassical("RSA", "", bits, use)
		}
		return unknownKey("RSA", configuredNewName)
	}
	switch name {
	case "SYMMETRIC_DEFAULT", "HMAC_224", "HMAC_256", "HMAC_384", "HMAC_512":
		return nil
	case "ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521":
		return keyOfCurve(name[len("ECC_NIST_"):], use)
	case "EC_prime256v1", "EC_secp384r1", "EC_secp521r1":
		return keyOfCurve(name[len("EC_"):], use)
	case "ECC_SECG_P256K1":
		return keyOfCurve("secp256k1", use)
	case "ECC_NIST_EDWARDS25519":
		return configuredClassical("Ed25519", "", 0, "signature") // It only signs.
	case "SM2":
		return configuredClassical("ECC", "SM2", 256, use)
	}
	return unknownKey("", configuredNewName)
}

// googleKeys match the algorithms of Google Cloud KMS and of its Certificate
// Authority Service.
//
//	https://docs.cloud.google.com/kms/docs/algorithms
//	https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/privateca_certificate_authority
//	(20 December 2026)
var (
	googleRSA     = regexp.MustCompile(`^RSA_(?:(SIGN|DECRYPT)_)?(?:RAW_)?(PKCS1|PSS|OAEP)_(2048|3072|4096)(?:_SHA(?:1|256|512))?$`)
	googleCurve   = regexp.MustCompile(`^EC_(?:SIGN_)?(P256|P384|SECP256K1)_SHA(?:256|384)$`)
	googleNewSign = regexp.MustCompile(`^PQ_SIGN_(?:(ML_DSA_(?:44|65|87))(?:_EXTERNAL_MU)?|(HASH_)?(SLH_DSA_SHA2_128S)(?:_SHA256)?)$`)
	googleNoKey   = regexp.MustCompile(`^(?:GOOGLE_SYMMETRIC_ENCRYPTION|EXTERNAL_SYMMETRIC_ENCRYPTION|AES_[0-9]{3}_[A-Z0-9_]{1,20}|HMAC_SHA(?:224|256|384|512))$`)
)

func googleKey(name string) []configuredFinding {
	if parts := googleRSA.FindStringSubmatch(name); parts != nil {
		bits, _ := strconv.Atoi(parts[3])
		use, padding := "signature", map[string]string{"PKCS1": paddingPKCS1, "PSS": paddingPSS, "OAEP": paddingOAEP}[parts[2]]
		if parts[1] == "DECRYPT" {
			use = ""
		}
		found := configuredClassical("RSA", "", bits, use)
		found[0].padding = padding
		return found
	}
	if parts := googleCurve.FindStringSubmatch(name); parts != nil {
		return keyOfCurve(parts[1], "signature")
	}
	if parts := googleNewSign.FindStringSubmatch(name); parts != nil {
		found := configuredNewMethod(parts[1] + parts[3])
		if parts[2] != "" {
			found[0].variant = "pre-hash"
		}
		return found
	}
	switch name {
	case "EC_SIGN_ED25519":
		return configuredClassical("Ed25519", "", 0, "signature")
	case "KEM_XWING": // ML-KEM-768 together with X25519.
		return []configuredFinding{{sourceRule: newMethod("ML-KEM", "768", "key_establishment").together()}}
	case "ML_KEM_768", "ML_KEM_1024":
		return configuredNewMethod(name)
	case "HMAC_SHA1":
		return []configuredFinding{{sourceRule: atRisk("HMAC-SHA-1", "", "mac", "legacy HMAC-SHA-1 option configured")}}
	}
	if googleNoKey.MatchString(name) {
		return nil
	}
	return unknownKey("", configuredNewName)
}

// A tlsPolicy is what a named set of rules of a load balancer allows.
type tlsPolicy struct {
	lowest string // The oldest version, as "1.0".
	hybrid string // A post quantum group that it offers.
	weak   string // Old ciphers that it allows, with a space between them.
}

// The security policies of Elastic Load Balancing.
//
//	https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//	https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html
//	(20 December 2026)
var elbPolicies = func() map[string]tlsPolicy {
	policies := map[string]tlsPolicy{
		"2015-02":             {lowest: "1.0"},
		"2015-03":             {lowest: "1.0", weak: "3DES"},
		"2015-05":             {lowest: "1.0", weak: "3DES"},
		"2016-08":             {lowest: "1.0"},
		"TLS-1-1-2017-01":     {lowest: "1.1"},
		"TLS-1-2-2017-01":     {lowest: "1.2"},
		"TLS-1-2-Ext-2018-06": {lowest: "1.2"},
		"FS-2018-06":          {lowest: "1.0"},
		"FS-1-1-2019-08":      {lowest: "1.1"},
		"FS-1-2-2019-08":      {lowest: "1.2"},
		"FS-1-2-Res-2019-08":  {lowest: "1.2"},
		"FS-1-2-Res-2020-10":  {lowest: "1.2"},

		"TLS13-1-3-RFC9151-FIPS-2023-07":           {lowest: "1.3"},
		"TLS13-1-2-RFC9151-FIPS-2023-07":           {lowest: "1.2"},
		"TLS13-1-2-Ext0-RFC9151-FIPS-2023-07":      {lowest: "1.2"},
		"TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07":  {lowest: "1.2"},
		"TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07":  {lowest: "1.2"},
		"TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07":  {lowest: "1.2"},
		"TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07":  {lowest: "1.2"},
		"TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07": {lowest: "1.3", hybrid: "ML-KEM"},
		"TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07": {lowest: "1.2", hybrid: "ML-KEM"},
	}
	for name, lowest := range map[string]string{"1-3": "1.3", "1-2": "1.2", "1-2-Res": "1.2", "1-2-Ext1": "1.2", "1-2-Ext2": "1.2", "1-0": "1.0"} {
		policies["TLS13-"+name+"-2021-06"] = tlsPolicy{lowest: lowest}
		policies["TLS13-"+name+"-PQ-2025-09"] = tlsPolicy{lowest: lowest, hybrid: "X25519MLKEM768"}
		policies["TLS13-"+name+"-FIPS-2023-04"] = tlsPolicy{lowest: lowest}
		policies["TLS13-"+name+"-FIPS-PQ-2025-09"] = tlsPolicy{lowest: lowest, hybrid: "X25519MLKEM768"}
	}
	policies["TLS13-1-1-2021-06"] = tlsPolicy{lowest: "1.1"}
	policies["TLS13-1-1-FIPS-2023-04"] = tlsPolicy{lowest: "1.1"}
	policies["TLS13-1-2-Ext0-FIPS-2023-04"] = tlsPolicy{lowest: "1.2"}
	policies["TLS13-1-2-Ext0-FIPS-PQ-2025-09"] = tlsPolicy{lowest: "1.2", hybrid: "X25519MLKEM768"}
	named := map[string]tlsPolicy{}
	for name, policy := range policies {
		named["ELBSecurityPolicy-"+name] = policy
	}
	return named
}()

// The security policies of other services. None of the pages says which of the
// ones without a hybrid offer a post quantum key exchange by default.
var tlsPolicies = map[string]map[string]tlsPolicy{
	// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
	// (20 December 2026). TLS 1.3 connections can use X25519MLKEM768 with every one.
	"cloudfront": {
		"SSLv3": {lowest: "SSL 3.0", weak: "RC4 3DES"}, "TLSv1": {lowest: "1.0", weak: "3DES"}, "TLSv1_2016": {lowest: "1.0"},
		"TLSv1.1_2016": {lowest: "1.1"}, "TLSv1.2_2018": {lowest: "1.2"}, "TLSv1.2_2019": {lowest: "1.2"},
		"TLSv1.2_2021": {lowest: "1.2"}, "TLSv1.2_2025": {lowest: "1.2"}, "TLSv1.3_2025": {lowest: "1.3"},
	},
	// https://docs.aws.amazon.com/apigateway/latest/api/API_DomainName.html (20 December 2026)
	"apigateway": {
		"TLS_1_0": {lowest: "1.0"}, "TLS_1_2": {lowest: "1.2"},
		"SecurityPolicy_TLS13_1_3_2025_09":              {lowest: "1.3"},
		"SecurityPolicy_TLS13_1_3_FIPS_2025_09":         {lowest: "1.3"},
		"SecurityPolicy_TLS13_2025_EDGE":                {lowest: "1.3"},
		"SecurityPolicy_TLS12_PFS_2025_EDGE":            {lowest: "1.2"},
		"SecurityPolicy_TLS12_2018_EDGE":                {lowest: "1.2"},
		"SecurityPolicy_TLS13_1_2_2021_06":              {lowest: "1.2"},
		"SecurityPolicy_TLS13_1_2_PQ_2025_09":           {lowest: "1.2", hybrid: "X25519MLKEM768"},
		"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09":       {lowest: "1.2", hybrid: "X25519MLKEM768"},
		"SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09":      {lowest: "1.2", hybrid: "X25519MLKEM768"},
		"SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09":  {lowest: "1.2", hybrid: "X25519MLKEM768"},
		"SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09":      {lowest: "1.2", hybrid: "X25519MLKEM768"},
		"SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09": {lowest: "1.2", hybrid: "X25519MLKEM768"},
	},
	// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DomainEndpointOptions.html (20 December 2026)
	"opensearch": {
		"Policy-Min-TLS-1-0-2019-07": {lowest: "1.0"}, "Policy-Min-TLS-1-2-2019-07": {lowest: "1.2"},
		"Policy-Min-TLS-1-2-PFS-2023-10":          {lowest: "1.2"},
		"Policy-Min-TLS-1-2-RFC9151-FIPS-2024-08": {lowest: "1.3"},
		"Policy-Min-TLS-1-2-FIPS-PQ-2026-10":      {lowest: "1.2", hybrid: "ML-KEM"},
	},
	// https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview (20 December 2026)
	"appgateway": {
		"AppGwSslPolicy20150501": {lowest: "1.0", weak: "3DES"}, "AppGwSslPolicy20170401": {lowest: "1.1"},
		"AppGwSslPolicy20170401S": {lowest: "1.2"}, "AppGwSslPolicy20220101": {lowest: "1.2"}, "AppGwSslPolicy20220101S": {lowest: "1.2"},
	},
}

func init() { tlsPolicies["elb"] = elbPolicies }

// policyFindings gives what a policy of a service allows.
func policyFindings(service, name string) []configuredFinding {
	policy, known := tlsPolicies[service][name]
	if !known {
		return unknownTLS("the security policy is not in the list that this version knows")
	}
	found := lowestTLS(policy.lowest)
	found[0].listed = false // The policy decides more than this, and it can leave out TLS 1.3.
	switch {
	case policy.hybrid != "":
		if found[0].algorithm == "TLS" {
			found = nil // The version is new enough, so the group says it all.
		}
		found = append(found, hybridFinding(policy.hybrid))
	case service == "elb" && found[0].algorithm == "TLS":
		found[0].reason += "; " + noHybridPolicy
	}
	for _, cipher := range strings.Fields(policy.weak) {
		found = append(found, configuredFinding{sourceRule: atRisk(cipher, "", "protocol_configuration", "the policy allows ciphers with "+cipher+configuredUnseen)})
	}
	return found
}

func hybridFinding(group string) configuredFinding {
	return configuredFinding{sourceRule: sourceRule{algorithm: group, purpose: "key_establishment", result: engine.Unknown, reason: engine.HybridSettingReason}}
}

// lowestTLS says what the oldest version that is allowed means.
func lowestTLS(version string) []configuredFinding {
	name := "TLS " + version
	if strings.HasPrefix(version, "SSL") {
		name = version
	}
	switch version {
	case "1.2", "1.3":
		return []configuredFinding{{unknownTLS(name + " is the oldest version allowed" + configuredUnseen)[0].sourceRule, version, true}}
	}
	return []configuredFinding{{atRisk("legacy TLS", "", "protocol_configuration", name+" is allowed"+configuredUnseen), version, false}}
}

// tlsVersions are the ways to write a version, without signs and in capitals.
var tlsVersions = map[string]string{"SSLV3": "SSL 3.0", "SSLV30": "SSL 3.0", "TLSV1": "1.0", "1": "1.0",
	"10": "1.0", "11": "1.1", "12": "1.2", "13": "1.3"}

var tlsVersionSigns = strings.NewReplacer(".", "", "_", "", "-", "", " ", "")

// tlsVersion reads TLSv1_0, TLS1_2, Tls12, TLSV1_1, VersionTLS13 and 1.2.
func tlsVersion(text string) string {
	if len(text) > 20 {
		return ""
	}
	name := tlsVersionSigns.Replace(strings.ToUpper(text))
	if version := tlsVersions[name]; version != "" {
		return version
	}
	name = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(name, "VERSION"), "TLS"), "V")
	return tlsVersions[name]
}

// minimumTLS reads a setting for the oldest version.
func minimumTLS(text string) []configuredFinding {
	if version := tlsVersion(text); version != "" {
		return lowestTLS(version)
	}
	return unknownTLS(configuredNewName)
}

// newestTLS reads a setting for the newest version. One that lets TLS 1.3 in
// says nothing, and the program decides when there is none.
func newestTLS(text string) []configuredFinding {
	version := tlsVersion(text)
	if version == "" || version == "1.3" {
		return nil
	}
	return withoutNewTLS(lowestTLS(version))
}

func withoutNewTLS(found []configuredFinding) []configuredFinding {
	if found[0].algorithm == "TLS" {
		found[0].reason, found[0].listed = engine.NoTLS13+configuredUnseen, false
	}
	return found
}

// oldestTLS reads a list of versions, of which the oldest one matters.
func oldestTLS(texts []string) []configuredFinding {
	oldest, order := "", []string{"SSL 3.0", "1.0", "1.1", "1.2", "1.3"}
	for _, text := range texts {
		version := tlsVersion(text)
		if version == "" {
			return unknownTLS(configuredNewName)
		}
		for _, known := range order {
			if known == version || known == oldest {
				oldest = known
				break
			}
		}
	}
	if oldest == "" {
		return nil
	}
	return lowestTLS(oldest)
}

// fromDirective gives what the same setting shows in a file of NGINX.
func fromDirective(work *parseWork, directive, value string) []configuredFinding {
	settings, _ := serverDirective(work, directive+" "+value)
	return asConfigured(settings)
}

func asConfigured(settings []serverFinding) []configuredFinding {
	var found []configuredFinding
	for _, item := range settings {
		rule := sourceRule{algorithm: item.algorithm, parameter: item.parameter, bits: item.bits, purpose: item.purpose, result: item.result, reason: item.reason}
		if rule.purpose == "" {
			rule.purpose = "protocol_configuration"
		}
		if rule.reason != engine.HybridSettingReason {
			rule.reason += configuredUnseen
		}
		found = append(found, configuredFinding{rule, item.version, item.listed})
	}
	return found
}

// openSSHKey reads a public key such as ssh-rsa AAAA.... Its comment, which
// can name a person, is not kept.
func openSSHKey(text string) []configuredFinding {
	item, gap := scanSSH(strings.NewReader(text), int64(len(text)))
	if gap != "" || item.Algorithm == "" {
		return nil
	}
	return []configuredFinding{{sourceRule: sourceRule{algorithm: item.Algorithm, parameter: item.Parameter, bits: item.Bits,
		purpose: item.Purpose, result: item.Result, reason: item.Reason}}}
}

// infrastructure says if a file holds settings and no code. The readers of
// source code are not for it.
func infrastructure(language string) bool { return language == "terraform" || language == "kubernetes" }
