// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"strings"
)

// addScriptHashes adds packages for hashes, and calls that use one hash or one
// MAC. The names are those of their own sources, 24 December 2026.
func addScriptHashes(add func(place, names string, rule sourceRule)) {
	// Each of these packages has the same calls for every hash.
	const verbs = " .create .update .hex .digest .array .arrayBuffer"
	family := func(module, names, more string, hash, mac sourceRule) {
		for _, name := range strings.Split(names, " ") {
			for _, verb := range strings.Split(verbs+more, " ") {
				add("", module+name+verb, hash)
				if mac.algorithm != "" {
					add("", module+name+".hmac"+verb, mac)
				}
			}
		}
	}
	size := func(module, names, size string) {
		family(module, names, "", listed("SHA-"+size, "hash"), listed("HMAC-SHA-"+size, "mac"))
	}
	family("module:js-md5", " .md5", " .base64", hashRule("MD5"), atRisk("MD5", "", "mac", jsLegacyHash))
	family("module:js-sha1", " .sha1", "", hashRule("SHA-1"), atRisk("SHA-1", "", "mac", jsLegacyHash))
	size("module:js-sha256", " .sha256", "256")
	size("module:js-sha256", ".sha224", "224")
	size("module:js-sha512", " .sha512", "512")
	size("module:js-sha512", ".sha384", "384")
	size("module:js-sha512", ".sha512_256", "512/256")
	size("module:js-sha512", ".sha512_224", "512/224")
	for _, bits := range []string{"224", "256", "384", "512"} {
		family("module:js-sha3", ".sha3_"+bits, "", listed("SHA3-"+bits, "hash"), sourceRule{})
		family("module:js-sha3", ".keccak"+bits+" .keccak_"+bits, "", listed("Keccak-"+bits, "hash"), sourceRule{})
	}
	for _, bits := range []string{"128", "256"} {
		family("module:js-sha3", ".shake"+bits+" .shake_"+bits, "", listed("SHAKE"+bits, "hash"), sourceRule{})
		family("module:js-sha3", ".cshake"+bits+" .cshake_"+bits, "", listed("cSHAKE"+bits, "hash"), sourceRule{})
		family("module:js-sha3", ".kmac"+bits+" .kmac_"+bits, "", listed("KMAC"+bits, "mac"), sourceRule{})
	}

	const wasm = "module:hash-wasm."
	for names, rule := range map[string]sourceRule{
		"md4 createMD4": hashRule("MD4"), "md5 createMD5": hashRule("MD5"), "sha1 createSHA1": hashRule("SHA-1"),
		"sha224 createSHA224": listed("SHA-224", "hash"), "sha256 createSHA256": listed("SHA-256", "hash"),
		"sha384 createSHA384": listed("SHA-384", "hash"), "sha512 createSHA512": listed("SHA-512", "hash"),
		"ripemd160 createRIPEMD160": listed("RIPEMD-160", "hash"), "whirlpool createWhirlpool": listed("Whirlpool", "hash"), "sm3 createSM3": listed("SM3", "hash"),
		"blake2b createBLAKE2b": listed("BLAKE2b", "hash"), "blake2s createBLAKE2s": listed("BLAKE2s", "hash"), "blake3 createBLAKE3": listed("BLAKE3", "hash"),
		"argon2id": listed("Argon2id", "key_derivation"), "argon2i": listed("Argon2i", "key_derivation"), "argon2d": listed("Argon2d", "key_derivation"),
		"argon2Verify": listed("Argon2", "key_derivation"), "bcrypt bcryptVerify": listed("bcrypt", "key_derivation"),
		"scrypt": listed("scrypt", "key_derivation"), "pbkdf2": listed("PBKDF2", "key_derivation"),
		"sha3 createSHA3 keccak createKeccak createHMAC": {},
	} {
		add(wasm, names, rule)
	}

	add("module:", "blueimp-md5 md5 md5-file md5-file.sync spark-md5 spark-md5.hash spark-md5.hashBinary spark-md5.ArrayBuffer spark-md5.ArrayBuffer.hash ts-md5.Md5 ts-md5.Md5.hashStr ts-md5.Md5.hashAsciiStr", hashRule("MD5"))
	add("module:", "sha1 object-hash.sha1 object-hash.keys", hashRule("SHA-1"))
	add("module:", "object-hash.MD5 object-hash.keysMD5", hashRule("MD5"))
	for _, module := range []string{"module:hash.js.", "module:sha.js."} {
		add(module, "sha1", hashRule("SHA-1"))
		for _, bits := range []string{"224", "256", "384", "512"} {
			add(module, "sha"+bits, listed("SHA-"+bits, "hash"))
		}
	}
	add("module:hash.js.", "ripemd160", listed("RIPEMD-160", "hash"))
	add("module:", "object-hash sha.js create-hash create-hmac hash.js.hmac", sourceRule{})

	// Version 4 of the signatures of Amazon is HMAC with SHA-256.
	add("module:", "aws4fetch.AwsClient aws4fetch.AwsV4Signer @smithy/signature-v4.SignatureV4 @aws-sdk/signature-v4.SignatureV4 aws4.sign", listed("HMAC-SHA-256", "mac"))
	add("module:", "openid-client.calculatePKCECodeChallenge openid-client.generators.codeChallenge oauth4webapi.calculatePKCECodeChallenge", listed("SHA-256", "hash"))
	add("module:", "pkce-challenge pkce-challenge.generateChallenge pkce-challenge.verifyChallenge", sourceRule{})
}

// addScriptCurves adds packages for BLS signatures, FROST, OPRF, blind RSA and
// the groups ristretto255 and decaf448.
func addScriptCurves(add func(place, names string, rule sourceRule)) {
	bls, makesBLS, readsBLS := signsOn(curveBLS), makesOn(curveBLS), loadsOn(curveBLS)

	const noble = nobleCurves + "bls12_381."
	add(noble, "utils.randomPrivateKey utils.randomSecretKey", makesBLS)
	add(noble, "getPublicKey getPublicKeyForShortSignatures aggregatePublicKeys", readsBLS)
	add(noble, "sign signShortSignature verify verifyShortSignature verifyBatch aggregateSignatures aggregateShortSignatures", bls)
	for _, kind := range []string{"longSignatures.", "shortSignatures."} {
		add(noble+kind, "keygen", makesBLS)
		add(noble+kind, "getPublicKey aggregatePublicKeys", readsBLS)
		add(noble+kind, "sign verify verifyBatch aggregateSignatures", bls)
	}
	add(noble, "pairing pairingBatch", pairsOn(curveBLS))
	add(nobleCurves+"bn254.", "pairing pairingBatch", pairsOn(curveBN))

	const older = "module:@noble/bls12-381."
	add(older, "utils.randomPrivateKey utils.hashToPrivateKey", makesBLS)
	add(older, "getPublicKey aggregatePublicKeys", readsBLS)
	add(older, "sign verify verifyBatch aggregateSignatures", bls)
	add(older, "pairing", pairsOn(curveBLS))

	for _, module := range []string{"module:@chainsafe/bls.", "module:@chainsafe/bls/herumi.", "module:@chainsafe/bls/blst-native.", "module:@chainsafe/bls/switchable."} {
		add(module, "SecretKey.fromKeygen", makesBLS)
		add(module, "SecretKey.fromBytes SecretKey.fromHex PublicKey.fromBytes PublicKey.fromHex PublicKey.aggregate secretKeyToPublicKey aggregatePublicKeys", readsBLS)
		add(module, "sign verify verifyAggregate verifyMultiple verifyMultipleSignatures asyncVerify asyncVerifyAggregate asyncVerifyMultiple asyncVerifyMultipleSignatures "+
			"aggregateSignatures Signature.aggregate Signature.verifyMultipleSignatures Signature.asyncVerifyMultipleSignatures", bls)
	}
	const blst = "module:@chainsafe/blst."
	add(blst, "SecretKey.fromKeygen SecretKey.deriveMasterEip2333", makesBLS)
	add(blst, "SecretKey.fromBytes SecretKey.fromHex PublicKey.fromBytes PublicKey.fromHex aggregatePublicKeys aggregatePubkeys aggregateSerializedPublicKeys", readsBLS)
	add(blst, "verify aggregateVerify fastAggregateVerify verifyMultipleAggregateSignatures aggregateSignatures aggregateSerializedSignatures "+
		"aggregateWithRandomness asyncAggregateWithRandomness", bls)

	for names, group := range map[string]string{
		"ristretto255.Point RistrettoPoint ed25519.RistrettoPoint": curveRistretto, "decaf448.Point DecafPoint": curveDecaf,
	} {
		for _, name := range strings.Fields(names) {
			add(nobleCurves+name+".", "BASE.multiply fromHex fromBytes hashToCurve", usedOn(group))
		}
	}
	add(nobleCurves, "ristretto255_hasher.hashToCurve ristretto255_hasher.hashToScalar hashToRistretto255 hash_to_ristretto255", usedOn(curveRistretto))
	add(nobleCurves, "decaf448_hasher.hashToCurve decaf448_hasher.hashToScalar hashToDecaf448 hash_to_decaf448", usedOn(curveDecaf))
	for name, curve := range map[string]string{
		"ristretto255": curveRistretto, "decaf448": curveDecaf, "p256": "p-256", "p384": "p-384", "p521": "p-521",
	} {
		for _, mode := range []string{"_oprf.oprf.", "_oprf.voprf."} {
			add(nobleCurves+name+mode, "generateKeyPair deriveKeyPair", makesOn(curve))
			add(nobleCurves+name+mode, "blind blindEvaluate blindEvaluateBatch finalize finalizeBatch", usedOn(curve))
		}
		add(nobleCurves+name, "_oprf.poprf", usedOn(curve))
	}
	// The signatures of FROST are those of the method below it.
	for name, signs := range map[string]sourceRule{
		"ed25519": atRisk("Ed25519", "", "signature", classicalSignature), "ed448": atRisk("ECC", "ed448", "signature", classicalSignature),
		"ristretto255": signsOn(curveRistretto), "p256": signsOn("p-256"), "secp256k1": signsOn("secp256k1"), "schnorr": signsOn("secp256k1"),
	} {
		making := signs.making()
		making.reason = jsKeyGeneration
		add(nobleCurves+name+"_FROST.", "trustedDealer DKG.round1", making)
		add(nobleCurves+name+"_FROST.", "commit signShare verifyShare aggregate sign verify", signs)
		add(nobleCurves+name+"_FROST.", "validateSecret combineSecret", signs.loading())
	}

	const oprf = "module:@cloudflare/voprf-ts."
	add(oprf, "OPRFClient VOPRFClient POPRFClient OPRFServer VOPRFServer POPRFServer "+
		"generateKeyPair randomPrivateKey deriveKeyPair derivePrivateKey generatePublicKey", sourceRule{})

	const blind = "module:@cloudflare/blindrsa-ts."
	add(blind, "BlindRSA PartiallyBlindRSA", blindRSA())
	add(blind, "BlindRSA.generateKey PartiallyBlindRSA.generateKey RSABSSA.SHA384.generateKey RSAPBSSA.SHA384.generateKey", sourceRule{})
	for _, kind := range []string{"RSABSSA.", "RSAPBSSA."} {
		add(blind+kind, "SHA384.PSS.Randomized SHA384.PSS.Deterministic SHA384.PSSZero.Randomized SHA384.PSSZero.Deterministic", blindRSA())
	}

	for _, module := range []string{"libsodium-wrappers", "libsodium-wrappers-sumo"} {
		add("module:"+module+".crypto_", ristrettoCalls, usedOn(curveRistretto))
	}
}

// oneTimeCode is the MAC of a code for a second login step, from an option as
// in new TOTP({ algorithm: 'SHA256' }).
func (s *boundSource) oneTimeCode(call sourceCall) []sourceRule {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	if c.peek().kind == ')' {
		return macWith("sha1")
	}
	if !c.accept('{') {
		return []sourceRule{listed("HMAC", "mac")}
	}
	for depth, first := 1, true; depth > 0; {
		token := c.next()
		starts := first && depth == 1
		first = token.kind == ',' && depth == 1
		switch token.kind {
		case 0:
			return []sourceRule{listed("HMAC", "mac")}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '.':
			if starts {
				return []sourceRule{listed("HMAC", "mac")} // { ...options }
			}
		case wordToken, stringToken:
			name, plain := c.literal(token)
			if token.kind == wordToken {
				name, plain = c.word(token), true
			}
			if !starts || !plain || name != "algorithm" {
				continue
			}
			if c.accept(':') {
				if name, plain = c.literal(c.next()); plain && (c.peek().kind == ',' || c.peek().kind == '}') {
					return macWith(name)
				}
			}
			return []sourceRule{listed("HMAC", "mac")}
		}
	}
	return macWith("sha1")
}

// ownOptions are the ways to give an object of otplib its settings.
var ownOptions = regexp.MustCompile(`\.\s*(?:options\s*=|(?:clone|create)\s*\()`)

// callSays says if a name is in the arguments of a call, as the name of an
// option is in { vapidDetails }.
func (s *boundSource) callSays(call sourceCall, name string) bool {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; depth > 0; {
		switch token := c.next(); token.kind {
		case 0:
			return false
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case wordToken:
			if c.word(token) == name {
				return true
			}
		}
	}
	return false
}

// oprfSuites are the names in Oprf.Suite and their values.
var oprfSuites = map[string]string{
	"P256_SHA256": "p-256", "P384_SHA384": "p-384", "P521_SHA512": "p-521", "RISTRETTO255_SHA512": curveRistretto, "DECAF448_SHAKE256": curveDecaf,
	"P256-SHA256": "p-256", "P384-SHA384": "p-384", "P521-SHA512": "p-521", "ristretto255-SHA512": curveRistretto, "decaf448-SHAKE256": curveDecaf,
}

// newerArguments reads the calls above that say their method in an argument.
func (s *boundSource) newerArguments(path string, call sourceCall) []sourceRule {
	arguments := s.callArguments(call.arguments, true)
	at := func(place int) (one sourceArgument) {
		if place < len(arguments) {
			one = arguments[place]
		}
		return one
	}
	first, second := at(0), at(1)
	switch library, name, _ := strings.Cut(path, "."); library {
	case "module:otplib", "module:@otplib/preset-default":
		if own := name == "TOTP" || name == "HOTP" || name == "Authenticator"; own && bytes.Contains(s.text, []byte("algorithm")) && ownOptions.Match(s.text) {
			return []sourceRule{listed("HMAC", "mac")}
		} else if strings.Contains(name, ".") { // authenticator.options = { algorithm: 'sha256' } can be anywhere in the file.
			if bytes.Contains(s.text, []byte("algorithm")) && ownOptions.Match(s.text) {
				return []sourceRule{listed("HMAC", "mac")}
			}
			return macWith("sha1")
		}
		return s.oneTimeCode(call)
	case "module:otpauth", "module:speakeasy":
		return s.oneTimeCode(call)
	}
	switch path {
	case "module:object-hash":
		return s.objectHash(call, arguments)
	case "module:sha.js", "module:create-hash":
		switch {
		case !first.quoted || !first.plain:
			return []sourceRule{chosen("hash")}
		case path == "module:sha.js" && strings.EqualFold(first.text, "sha"):
			return []sourceRule{otherName("hash")} // The first SHA, from before SHA-1.
		}
		return orOtherName(hashNamed(strings.ToUpper(first.text)), "hash")
	case "module:create-hmac":
		if !first.quoted {
			return []sourceRule{listed("HMAC", "mac")}
		}
		return macWith(first.text)
	case "module:hash.js.hmac":
		return macWith(first.text) // hash.hmac(hash.sha256, key)
	case "module:hash-wasm.createHMAC":
		return macWith(strings.TrimPrefix(first.text, "create")) // createHMAC(createSHA256(), key)
	case "module:hash-wasm.sha3", "module:hash-wasm.keccak", "module:hash-wasm.createSHA3", "module:hash-wasm.createKeccak":
		family, bits := "SHA3", second
		if strings.HasSuffix(strings.ToLower(path), "keccak") {
			family = "Keccak"
		}
		if strings.Contains(path, ".create") {
			bits = first
		}
		switch {
		case bits.text == "" && len(arguments) < 2:
			bits.text = "512" // What it takes without a size.
		case !bits.plain || keySize(bits.text) == 0:
			return []sourceRule{listed(map[string]string{"SHA3": "SHA-3", "Keccak": "Keccak"}[family], "hash")}
		}
		return []sourceRule{listed(family+"-"+bits.text, "hash")}
	case "module:pkce-challenge", "module:pkce-challenge.generateChallenge", "module:pkce-challenge.verifyChallenge":
		method := second
		if strings.HasSuffix(path, ".verifyChallenge") {
			method = at(2)
		}
		switch {
		case method.quoted && method.text == "plain":
			return nil // No hash at all.
		case method.text == "" && !method.quoted || method.text == "S256":
			return []sourceRule{listed("SHA-256", "hash")}
		}
		return []sourceRule{chosen("hash")}
	case "module:@cloudflare/blindrsa-ts.BlindRSA.generateKey", "module:@cloudflare/blindrsa-ts.PartiallyBlindRSA.generateKey",
		"module:@cloudflare/blindrsa-ts.RSABSSA.SHA384.generateKey", "module:@cloudflare/blindrsa-ts.RSAPBSSA.SHA384.generateKey":
		return []sourceRule{atRisk("RSA", "", "key_generation", jsKeyGeneration).sizedAs(keySize(s.optionAt(call, 0, "modulusLength", false)))}
	}
	if verb, found := strings.CutPrefix(path, "module:@cloudflare/voprf-ts."); found {
		suite := first
		if strings.HasPrefix(verb, "derive") {
			suite = second // After the mode.
		}
		curve := oprfSuites[suite.text] // Without a known one it is still an elliptic curve.
		switch {
		case verb == "generatePublicKey":
			return []sourceRule{usedOn(curve).loading()}
		case strings.HasSuffix(verb, "KeyPair") || strings.HasSuffix(verb, "PrivateKey"):
			return []sourceRule{makesOn(curve)}
		}
		return []sourceRule{usedOn(curve)}
	}
	return s.wholeArguments(path, call, arguments)
}

// macWith is an HMAC with the hash of this name.
func macWith(hash string) []sourceRule {
	rules := hashNamed(strings.ToUpper(hash))
	switch {
	case len(rules) == 0:
		return []sourceRule{listed("HMAC", "mac")}
	case rules[0].algorithm == "MD5" || rules[0].algorithm == "SHA-1":
		return []sourceRule{atRisk(rules[0].algorithm, "", "mac", jsLegacyHash)}
	}
	return []sourceRule{listed("HMAC-"+rules[0].algorithm, "mac")}
}

// objectHash reads hash(value, { algorithm: 'sha256' }). It takes SHA-1 when
// the options leave the name out.
func (s *boundSource) objectHash(call sourceCall, arguments []sourceArgument) []sourceRule {
	if len(arguments) < 2 {
		return []sourceRule{hashRule("SHA-1")}
	}
	if arguments[1].text != "" {
		return []sourceRule{chosen("hash")} // hash(value, options)
	}
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	place := 0
	for depth := 1; depth > 0; {
		switch token := c.next(); token.kind {
		case 0:
			return []sourceRule{chosen("hash")}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 1 {
				place++
			}
		case '.':
			if place == 1 && depth == 2 && c.accept('.') {
				return []sourceRule{chosen("hash")} // { ...options }
			}
		case wordToken, stringToken:
			if place != 1 || depth != 2 || strings.Trim(c.word(token), `'"`) != "algorithm" {
				break
			}
			if c.accept(':') {
				if name, plain := c.literal(c.next()); plain && name == "passthrough" {
					return nil // It gives the text that others hash.
				} else if plain && (c.peek().kind == ',' || c.peek().kind == '}') {
					return orOtherName(hashNamed(strings.ToUpper(name)), "hash")
				}
			}
			return []sourceRule{chosen("hash")}
		}
	}
	return []sourceRule{hashRule("SHA-1")}
}
