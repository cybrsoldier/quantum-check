// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// pairsOn is a calculation on a curve that is made for pairings.
func pairsOn(curve string) sourceRule { return atRisk("ECC", curve, "unknown", engine.PairingReason) }

const curveBN = "BN254" // Also called bn128 and alt_bn128.

// connectsTLS is a connection whose version and methods the library chooses.
// It is listed and never counts, like SSH.
var connectsTLS = listed("TLS", "key_establishment")

// loadsForTLS is the rule for a call that takes the keys or the trusted
// certificates of such a connection.
var loadsForTLS = listed("TLS", engine.KeyLoading)

// accountKey is a key of a Google service account. The library google-auth signs with
// it by RSASSA-PKCS1-v1_5 and SHA-256.
var accountKey = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1).loading()

// addPythonNewer adds libraries for BLS signatures, OPRF, SPAKE2 and
// ristretto255, and calls that use TLS, SSH or a login without naming a method.
// The names are those of their own sources, 24 December 2026.
func addPythonNewer(add func(module, names string, rule sourceRule)) {
	bls, makesBLS, readsBLS := signsOn(curveBLS), makesOn(curveBLS), loadsOn(curveBLS)
	for _, module := range []string{"py_ecc.bls.", "py_ecc.bls.ciphersuites."} {
		for _, suite := range []string{"G2Basic.", "G2MessageAugmentation.", "G2ProofOfPossession."} {
			add(module+suite, "KeyGen", makesBLS)
			add(module+suite, "SkToPk KeyValidate", readsBLS)
			add(module+suite, "Sign Verify Aggregate AggregateVerify", bls)
		}
		add(module+"G2ProofOfPossession.", "PopProve PopVerify FastAggregateVerify", bls)
	}
	for module, curve := range map[string]string{
		"py_ecc.bls12_381.": curveBLS, "py_ecc.optimized_bls12_381.": curveBLS, "py_ecc.bn128.": curveBN, "py_ecc.optimized_bn128.": curveBN,
	} {
		add(module, "pairing multiply", pairsOn(curve))
	}
	for _, module := range []string{"py_ecc.secp256k1.", "py_ecc.secp256k1.secp256k1."} {
		add(module, "ecdsa_raw_sign ecdsa_raw_recover", walletSigns)
		add(module, "privtopub", walletLoaded)
	}
	for module, schemes := range map[string]string{"blspy.": "AugSchemeMPL BasicSchemeMPL PopSchemeMPL", "chia_rs.": "AugSchemeMPL"} {
		for _, scheme := range strings.Fields(schemes) {
			add(module+scheme+".", "key_gen", makesBLS)
			add(module+scheme+".", "sign verify aggregate aggregate_verify", bls)
		}
		add(module, "PrivateKey.from_bytes G1Element.from_bytes", readsBLS)
	}
	add("blspy.", "BasicSchemeMPL.sk_to_g1 AugSchemeMPL.sk_to_g1 PopSchemeMPL.sk_to_g1", readsBLS)
	add("blspy.PopSchemeMPL.", "pop_prove pop_verify fast_aggregate_verify", bls)
	add("chia_rs.", "PrivateKey.from_seed", makesBLS)
	add("milagro_bls_binding.", "SkToPk", readsBLS)
	add("milagro_bls_binding.", "Sign Verify Aggregate AggregateVerify FastAggregateVerify VerifyMultipleAggregateSignatures", bls)
	// A point can be a key or a signature here.
	add("blst.", "SecretKey P1 P2 P1_Affine P2_Affine", usedOn(curveBLS))
	add("blst.", "Pairing", bls)

	add("spake2.", "SPAKE2_A SPAKE2_B SPAKE2_Symmetric", agreesOn(curveEdwards))
	add("spake2.", "SPAKE2_A.from_serialized SPAKE2_B.from_serialized SPAKE2_Symmetric.from_serialized", agreesOn(curveEdwards))

	for name, rule := range sodiumCalls {
		add("pysodium.", "crypto_"+name, rule)
	}
	ristretto := usedOn(curveRistretto)
	add("pysodium.crypto_", ristrettoCalls, ristretto)
	add("oprf.", "data data.hash data.from_base64 mask mask.random mask.hash mask.from_base64", ristretto)
	add("oblivious.ristretto.", "point point.random point.hash point.base point.bytes point.from_bytes point.from_base64 "+
		"scalar scalar.random scalar.hash scalar.from_int scalar.bytes scalar.from_bytes scalar.from_base64", ristretto)
	add("pyoprf.", "keygen", makesOn(curveRistretto))
	add("pyoprf.", "blind evaluate unblind finalize unblind_finalize create_shares thresholdmult threshold_evaluate threshold_combine", ristretto)
	add("voprf.ristretto.", "Evaluator Client.blind", ristretto)
	add("voprf.p384.", "Evaluator Client.blind", usedOn("p-384"))
	add("opaque.", "Register CreateCredentialRequest CreateCredentialResponse RecoverCredentials CreateRegistrationRequest CreateRegistrationResponse FinalizeRequest",
		agreesOn(curveRistretto))

	// Calls that take a version, such as ssl.SSLContext, are read with the settings for TLS.
	add("ssl.", "create_default_context _create_unverified_context _create_stdlib_context _create_default_https_context wrap_socket SSLContext", connectsTLS)
	add("OpenSSL.SSL.", "Context Connection", connectsTLS)
	add("", "urllib3.HTTPSConnectionPool urllib3.connectionpool.HTTPSConnectionPool", connectsTLS)
	add("OpenSSL.crypto.", "load_pkcs12", byKey(engine.KeyLoading))
	add("", "smtplib.SMTP_SSL imaplib.IMAP4_SSL poplib.POP3_SSL ftplib.FTP_TLS http.client.HTTPSConnection", connectsTLS.wrapping())
	add("", "smtplib.SMTP imaplib.IMAP4", sourceRule{}) // They have starttls, see startsTLS.

	// Codes for a second login step, messages for browsers and OpenPGP.
	add("pyotp.", "TOTP HOTP totp.TOTP hotp.HOTP", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("pywebpush.", "webpush", sourceRule{})
	add("pywebpush.", "WebPusher", cCurveAgrees.curved("p-256"))
	add("gnupg.", "GPG", byKey("unknown"))
	add("pgpy.", "PGPKey.from_file PGPKey.from_blob", byKey(engine.KeyLoading))
	add("pgpy.", "PGPKey.new", chosen("key_generation"))

	add("sshtunnel.", "open_tunnel SSHTunnelForwarder", listed("SSH", "key_establishment"))
	// The server names the hash of a login of this kind.
	add("", "httpx.DigestAuth httpx2.DigestAuth requests.auth.HTTPDigestAuth aiohttp.DigestAuthMiddleware", chosen("hash"))

	const fromAccount = "from_service_account_info from_service_account_file"
	for _, class := range []string{"google.oauth2.service_account.Credentials.", "google.oauth2.service_account.IDTokenCredentials.",
		"google.auth.jwt.Credentials.", "google.auth.jwt.OnDemandCredentials.", "google.auth.crypt.RSASigner."} {
		add(class, fromAccount, accountKey)
	}
	add("google.auth.crypt.", "RSASigner.from_string RSAVerifier.from_string", accountKey)
	add("google.auth.crypt.", "ES256Signer.from_string ES256Verifier.from_string", loadsOn("p-256"))
	add("google.auth.crypt.ES256Signer.", fromAccount, loadsOn("p-256"))

	add("botocore.auth.", "SigV4Auth S3SigV4Auth SigV4QueryAuth S3SigV4QueryAuth S3SigV4PostAuth", listed("HMAC-SHA-256", "mac"))
	add("requests_aws4auth.", "AWS4Auth StrictAWS4Auth PassiveAWS4Auth", listed("HMAC-SHA-256", "mac"))

	add("jwt.", "PyJWK PyJWK.from_dict PyJWK.from_json PyJWKSet.from_dict PyJWKSet.from_json PyJWKClient", byKey(engine.KeyLoading))
	add("jwt.", "decode_complete", byKey("signature"))
	add("jwt.api_jwt.", "encode decode decode_complete", byKey("signature"))
	add("jwt.algorithms.", "RSAAlgorithm.from_jwk", atRisk("RSA", "", "", "").loaded())
	add("jwt.algorithms.", "ECAlgorithm.from_jwk", atRisk("ECC", "", "", "").loaded())
	addPythonWhole(add)
}

// ristrettoCalls are the functions of libsodium for the group ristretto255,
// without crypto_.
const ristrettoCalls = "core_ristretto255_is_valid_point core_ristretto255_from_hash core_ristretto255_random core_ristretto255_add core_ristretto255_sub " +
	"core_ristretto255_scalar_random core_ristretto255_scalar_invert core_ristretto255_scalar_negate core_ristretto255_scalar_complement " +
	"core_ristretto255_scalar_add core_ristretto255_scalar_sub core_ristretto255_scalar_mul core_ristretto255_scalar_reduce " +
	"scalarmult_ristretto255 scalarmult_ristretto255_base"

// pythonNewer reads the calls above that say their method in an argument.
func pythonNewer(path string, arguments []sourceArgument) ([]sourceRule, bool) {
	switch path {
	case "smtplib.SMTP", "imaplib.IMAP4":
		return nil, true
	case "ssl.SSLContext", "ssl.wrap_socket", "OpenSSL.SSL.Context":
		return nil, slices.ContainsFunc(arguments, namesVersion) // The settings for TLS show the version.
	case "cryptography.fernet.Fernet":
		return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(128), listed("HMAC-SHA-256", "mac")}, true
	case "spake2.SPAKE2_A", "spake2.SPAKE2_B":
		return spakeGroup(arguments, 3), true
	case "spake2.SPAKE2_Symmetric":
		return spakeGroup(arguments, 2), true
	case "spake2.SPAKE2_A.from_serialized", "spake2.SPAKE2_B.from_serialized", "spake2.SPAKE2_Symmetric.from_serialized":
		return spakeGroup(arguments, 1), true
	case "pyotp.TOTP", "pyotp.HOTP", "pyotp.totp.TOTP", "pyotp.hotp.HOTP": // TOTP(secret, digits=6, digest=hashlib.sha256)
		for i, one := range arguments {
			switch {
			case one.name == "" && one.text == "" && !one.plain: // *arguments and **options
				return []sourceRule{listed("HMAC", "mac")}, true
			case (one.name == "digest" || one.name == "" && i == 2) && one.text != "None":
				return macWith(one.text), true
			}
		}
	case "pywebpush.webpush": // webpush(browser, data, key)
		var rules []sourceRule
		if pythonGiven(arguments, "data", 1) { // Without a message there is nothing to encrypt.
			rules = append(rules, cCurveAgrees.curved("p-256"), listed("AES", "encryption").in("gcm").sizedAs(128))
		}
		if pythonGiven(arguments, "vapid_private_key", 2) {
			rules = append(rules, cCurveSigns.curved("p-256"))
		}
		return rules, true
	case "pgpy.PGPKey.new": // PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 4096)
		kind, plain := argument(arguments, "key_algorithm", 0)
		size, _ := argument(arguments, "key_size", 1)
		switch {
		case !plain:
		case strings.HasPrefix(kind, "RSA"):
			return []sourceRule{cRSAKey.sizedAs(keySize(size))}, true
		case kind == "DSA":
			return []sourceRule{cDSAKey.sizedAs(keySize(size))}, true
		case kind == "EdDSA":
			return []sourceRule{cEdKey}, true
		case kind == "ECDH" && size == "Curve25519":
			return []sourceRule{cX25519Key}, true
		case kind == "ECDSA" || kind == "ECDH": // EllipticCurveOID.NIST_P256
			return []sourceRule{cCurveKey.curved(pgpyCurves.Replace(size))}, true
		}
	}
	return nil, false
}

var pgpyCurves = strings.NewReplacer("NIST_P", "p-", "Brainpool_P256", "brainpoolP256r1", "Brainpool_P384", "brainpoolP384r1", "Brainpool_P512", "brainpoolP512r1", "SECP256K1", "secp256k1")

// pythonGiven says if a call gets an argument that is not None.
func pythonGiven(arguments []sourceArgument, name string, place int) bool {
	for i, one := range arguments {
		if one.name == name || one.name == "" && i == place {
			return one.text != "None"
		}
	}
	return false
}

// spakeGroup is the group in SPAKE2_A(password, params=Params3072). Without
// one the library takes Ed25519.
func spakeGroup(arguments []sourceArgument, place int) []sourceRule {
	text := "ParamsEd25519"
	for i, one := range arguments {
		if one.name == "params" || one.name == "" && i == place {
			text = one.text
		}
	}
	switch text {
	case "ParamsEd25519", "DefaultParams":
		return []sourceRule{agreesOn(curveEdwards)}
	case "Params1024", "Params2048", "Params3072":
		return []sourceRule{diffieHellman(keySize(strings.TrimPrefix(text, "Params")))}
	}
	return []sourceRule{chosen("key_establishment")}
}

// namesVersion says if an argument is one version of TLS, as in
// ssl.PROTOCOL_TLSv1_2 and SSL.TLSv1_METHOD, and not every one that both sides have.
func namesVersion(argument sourceArgument) bool {
	return strings.Contains(argument.text, "TLSv1") || strings.Contains(argument.text, "SSLv2") && !strings.Contains(argument.text, "SSLv23") ||
		strings.Contains(argument.text, "SSLv3")
}

// contextLoads are the methods of an SSLContext, and of the one of pyOpenSSL,
// that read a key or certificates from a file.
var contextLoads = wordSet("load_cert_chain load_verify_locations load_default_certs use_privatekey_file use_certificate_file use_certificate_chain_file")

// loadsForTLS says if a call is context.load_cert_chain(...) in a file that
// imports the library for TLS.
func (s *boundSource) loadsForTLS(name, end string) bool {
	return s.secures && contextLoads[end] && len(name) != len(end) && !strings.HasPrefix(name, "self."+end) && !strings.HasPrefix(name, "super.")
}

// startsTLS says if a call is server.starttls() in a file that imports a
// library for mail which has it.
func (s *boundSource) startsTLS(name, end string) bool {
	return s.mails && end == "starttls" && len(name) != len(end)
}
