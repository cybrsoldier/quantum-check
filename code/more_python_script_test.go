// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestMorePythonLibraries(t *testing.T) {
	checkBound(t, "a.py", []boundCase{
		{"py_ecc", "from py_ecc.bls import G2ProofOfPossession as bls\nkey = bls.KeyGen(seed)\npublic = bls.SkToPk(key)\nsigned = bls.Sign(key, message)\nbls.FastAggregateVerify(keys, message, signed)\n",
			[]string{"2 ECC BLS12-381 key_generation at_risk", "3 ECC BLS12-381 key_loading at_risk", "4 ECC BLS12-381 signature at_risk", "5 ECC BLS12-381 signature at_risk"}},
		{"py_ecc, a curve", "from py_ecc import optimized_bn128 as curve\nfrom py_ecc.bls12_381 import pairing\ncurve.multiply(point, 5)\npairing(a, b)\n",
			[]string{"3 ECC BN254 unknown at_risk", "4 ECC BLS12-381 unknown at_risk"}},
		{"py_ecc, not the library", "from billing import G2Basic, pairing\nG2Basic.Sign(key, message)\npairing(a, b)\n", nil},
		{"py_ecc, no key of its own", "from py_ecc.bls import G2Basic\nG2Basic.PopProve(key)\nprint(G2Basic)\n", nil},
		{"blspy", "from blspy import AugSchemeMPL, PopSchemeMPL, PrivateKey\nkey = AugSchemeMPL.key_gen(seed)\nPrivateKey.from_bytes(data)\nPopSchemeMPL.pop_verify(public, proof)\n",
			[]string{"2 ECC BLS12-381 key_generation at_risk", "3 ECC BLS12-381 key_loading at_risk", "4 ECC BLS12-381 signature at_risk"}},
		{"chia_rs", "from chia_rs import AugSchemeMPL, PrivateKey\nPrivateKey.from_seed(seed)\nAugSchemeMPL.aggregate_verify(keys, messages, signed)\n",
			[]string{"2 ECC BLS12-381 key_generation at_risk", "3 ECC BLS12-381 signature at_risk"}},
		{"another PrivateKey", "from warehouse import PrivateKey, AugSchemeMPL\nPrivateKey.from_bytes(data)\nAugSchemeMPL.sign(key, message)\n", nil},
		{"milagro", "import milagro_bls_binding as bls\nbls.Verify(public, message, signed)\n", []string{"2 ECC BLS12-381 signature at_risk"}},
		{"blst", "import blst\nkey = blst.SecretKey()\nblst.Pairing(True, name)\n", []string{"2 ECC BLS12-381 unknown at_risk", "3 ECC BLS12-381 signature at_risk"}},
		{"names without a library", "class blst:\n    pass\nblst.SecretKey()\nbls.Sign(key, message)\n", nil},

		{"spake2", "from spake2 import SPAKE2_A, SPAKE2_Symmetric\nfrom spake2.parameters.all import Params3072, ParamsEd25519\nSPAKE2_A(password)\nSPAKE2_A(password, b'a', b'b', Params3072)\nSPAKE2_Symmetric(password, params=ParamsEd25519)\n",
			[]string{"3 ECC edwards25519 key_establishment at_risk", "4 DH 3072 key_establishment at_risk", "5 ECC edwards25519 key_establishment at_risk"}},
		{"spake2, a group that is not known", "import spake2\nspake2.SPAKE2_B(password, params=group)\n", []string{"2 key_establishment unknown"}},
		{"spake2, not the library", "from cooking import SPAKE2_A\nSPAKE2_A(password)\n", nil},
		{"pysodium", "import pysodium\npysodium.crypto_scalarmult_ristretto255(a, b)\npysodium.crypto_sign_keypair()\n",
			[]string{"2 ECC ristretto255 unknown at_risk", "3 Ed25519 key_generation at_risk"}},
		{"pysodium, not the library", "import sodium_tools as pysodium\npysodium.crypto_scalarmult_ristretto255(a, b)\n", nil},
		{"OPRF", "import oprf\nimport pyoprf\nfrom voprf.p384 import Evaluator\noprf.mask.random()\npyoprf.keygen()\nEvaluator(key)\n",
			[]string{"4 ECC ristretto255 unknown at_risk", "5 ECC ristretto255 key_generation at_risk", "6 ECC P-384 unknown at_risk"}},
		{"OPRF, not the library", "from pictures import mask, blind\nmask.random()\nblind(window)\n", nil},
		{"opaque", "import opaque\nopaque.CreateCredentialRequest(password)\nopaque.window()\n", []string{"2 ECC ristretto255 key_establishment at_risk"}},
	})
}

func TestMorePythonForms(t *testing.T) {
	checkBound(t, "a.py", []boundCase{
		{"TLS that the library chooses", "import ssl, smtplib\ncontext = ssl.create_default_context()\nserver = smtplib.SMTP_SSL(host, 465)\n", []string{"2 TLS key_establishment unknown", "3 TLS key_establishment unknown"}},
		{"one line is one use", "import ssl, smtplib\nserver = smtplib.SMTP_SSL(host, 465, context=ssl.create_default_context())\n", []string{"2 TLS key_establishment unknown"}},
		{"starttls", "import smtplib\nserver = smtplib.SMTP(host, 587)\nserver.starttls()\n", []string{"3 TLS key_establishment unknown"}},
		{"starttls of something else", "import engines\nserver = engines.Motor()\nserver.starttls()\n", nil},
		{"mail without TLS", "import smtplib\nsmtplib.SMTP(host)\n", nil},
		{"Google", "from google.oauth2 import service_account\nservice_account.Credentials.from_service_account_info(info)\nservice_account.Credentials.from_service_account_file(path, scopes=scopes)\n",
			[]string{"2 RSA key_loading at_risk", "3 RSA key_loading at_risk"}},
		{"Google, not the library", "from staff import service_account\nservice_account.Credentials.from_service_account_info(info)\n", nil},
		{"a tunnel", "import sshtunnel\nfrom sshtunnel import SSHTunnelForwarder\nsshtunnel.open_tunnel(host)\nSSHTunnelForwarder(host)\n",
			[]string{"3 SSH key_establishment unknown", "4 SSH key_establishment unknown"}},
		{"a tunnel of something else", "from railway import open_tunnel\nopen_tunnel(host)\n", nil},
		{"a login by digest", "import httpx\nfrom requests.auth import HTTPDigestAuth\nhttpx.DigestAuth(user, password)\nHTTPDigestAuth(user, password)\nhttpx.BasicAuth(user, password)\n",
			[]string{"3 hash unknown", "4 hash unknown"}},
		{"a request to Amazon", "from botocore.auth import SigV4Auth\nSigV4Auth(keys, 's3', region).add_auth(request)\n", []string{"2 HMAC-SHA-256 mac unknown"}},
		{"a token with a method from a field", "import jwt\nclass Tokens:\n    def make(self, body):\n        return jwt.encode(body, self._key, algorithm=self._algorithm)\n    def read(self, token):\n        return jwt.decode_complete(token, self._key, algorithms=self._list)\n",
			[]string{"4 signature unknown", "6 signature unknown"}},
		{"a key from a list of keys", "import jwt\njwt.PyJWKClient(url)\njwt.algorithms.RSAAlgorithm.from_jwk(text)\n", []string{"3 RSA key_loading at_risk", "2 key_loading unknown"}},
	})
}

func TestCallsInText(t *testing.T) {
	checkBound(t, "a.py", []boundCase{
		{"a hash", "import hashlib\nname = f\"{hashlib.sha256(key).hexdigest()}\"\n", []string{"2 SHA-256 hash unknown"}},
		{"in the middle", "import hashlib\nname = rf'a{b}-{hashlib.md5(key).hexdigest():>40}-{c}'\nhashlib.sha512(key)\n", []string{"2 MD5 unknown unknown", "3 SHA-512 hash unknown"}},
		{"several lines", "from hashlib import sha256\nname = f\"\"\"\nkey:\n{sha256(key).hexdigest()}\n\"\"\"\n", []string{"4 SHA-256 hash unknown"}},
		{"the name is an argument", "import hashlib\nname = f\"{hashlib.new('sha384', key).hexdigest()}\"\n", []string{"2 SHA-384 hash unknown"}},
		{"in an argument", "import hashlib\nhashlib.sha512(f\"{hashlib.sha256(key).hexdigest()}\".encode())\n", []string{"2 SHA-512 hash unknown", "2 SHA-256 hash unknown"}},
		{"not a format", "import hashlib\nname = \"{hashlib.sha256(key).hexdigest()}\"\nname = b\"{hashlib.md5(key)}\"\n", nil},
		{"two brackets are text", "import hashlib\nname = f\"{{hashlib.sha256(key)}} hashlib.md5(key)\"\n", nil},
		{"a bracket that does not close", "import hashlib\nname = f\"{hashlib.sha256(key)\"\n", nil},
		{"text in the place", "import hashlib\nname = f\"{show('hashlib.sha256(key)')}\"\n", nil},
		{"an attribute", "import hashlib\nname = f\"{tool().hashlib.sha256(key)}\"\n", nil},
	})
	inText := []boundCase{
		{"a hash", "import { sha256 } from 'js-sha256';\nconst name = `a-${sha256(key)}`;\n", []string{"2 SHA-256 hash unknown"}},
		{"several lines", "import { createHash } from 'crypto';\nconst name = `a\n  ${b} ${createHash('sha256').update(key).digest('hex')}\n`;\n", []string{"3 SHA-256 hash unknown"}},
		{"not a place", "import { sha256 } from 'js-sha256';\nconst name = `{sha256(key)} \\${sha256(key)}`;\nconst other = '${sha256(key)}';\n", nil},
	}
	checkBound(t, "a.ts", append(inText, boundCase{"MD5", "import md5 from 'md5';\nconst name = `${md5(key)}`;\n", []string{"2 MD5 unknown unknown"}}))
	checkBound(t, "a.js", inText)
}

func TestMoreScriptLibraries(t *testing.T) {
	cases := []boundCase{
		{"js-md5 and js-sha1", "import md5 from 'js-md5';\nimport { sha1 } from 'js-sha1';\nmd5(text);\nmd5.create();\nsha1.hex(text);\nmd5.hmac(key, text);\n",
			[]string{"3 MD5 unknown unknown", "4 MD5 unknown unknown", "5 SHA-1 unknown unknown", "6 MD5 mac at_risk"}},
		{"js-sha256", "const { sha256, sha224 } = require('js-sha256');\nsha256(text);\nsha256.hmac.create(key);\nsha224.array(text);\n",
			[]string{"2 SHA-256 hash unknown", "3 HMAC-SHA-256 mac unknown", "4 SHA-224 hash unknown"}},
		{"js-sha512 and js-sha3", "import sha512 from 'js-sha512';\nimport { keccak256, sha3_512, kmac128 } from 'js-sha3';\nsha512(text);\nsha512.sha384(text);\nkeccak256(text);\nsha3_512.create();\nkmac128(text, key, 256, '');\n",
			[]string{"3 SHA-512 hash unknown", "4 SHA-384 hash unknown", "5 Keccak-256 hash unknown", "6 SHA3-512 hash unknown", "7 KMAC128 mac unknown"}},
		{"names of its own", "import { md5, sha256 } from './tools';\nconst sha1 = (text) => text;\nmd5(text);\nsha256(text);\nsha1(text);\n", nil},
		{"hash-wasm", "import { md5, createSHA256, sha3, createKeccak, argon2id, createHMAC, createSHA1 } from 'hash-wasm';\nmd5(data);\ncreateSHA256();\nsha3(data);\ncreateKeccak(256);\nsha3(data, bits);\nargon2id(options);\n",
			[]string{"2 MD5 unknown unknown", "3 SHA-256 hash unknown", "4 SHA3-512 hash unknown", "5 Keccak-256 hash unknown", "6 SHA-3 hash unknown", "7 Argon2id key_derivation unknown"}},
		{"hash-wasm, not a hash", "import { crc32, xxhash64 } from 'hash-wasm';\ncrc32(data);\nxxhash64(data);\n", nil},
		{"files and parts", "import SparkMD5 from 'spark-md5';\nimport md5File from 'md5-file';\nnew SparkMD5.ArrayBuffer();\nSparkMD5.hash(text);\nmd5File.sync(path);\n",
			[]string{"3 MD5 unknown unknown", "4 MD5 unknown unknown", "5 MD5 unknown unknown"}},
		{"blueimp-md5 import", "import md5 from \"blueimp-md5\";\nconst sum = md5(\"hello\");\n",
			[]string{"2 MD5 unknown unknown"}},
		{"blueimp-md5 require", "const md5 = require(\"blueimp-md5\");\nconst sum = md5(\"hello\");\n",
			[]string{"2 MD5 unknown unknown"}},
		{"md5 from local file", "import md5 from \"./md5.js\";\nconst sum = md5(\"hello\");\n", nil},
		{"ts-md5", "import { Md5 } from \"ts-md5\";\nconst sum = Md5.hashStr(\"hello\");\nconst ascii = Md5.hashAsciiStr(\"hello\");\nconst h = new Md5();\n",
			[]string{"2 MD5 unknown unknown", "3 MD5 unknown unknown", "4 MD5 unknown unknown"}},
		{"ts-md5 from local file", "import { Md5 } from \"./md5\";\nconst sum = Md5.hashStr(\"hello\");\nconst h = new Md5();\n", nil},
		{"object-hash", "import hash from 'object-hash';\nhash(value);\nhash(value, { algorithm: 'sha256', encoding: 'base64' });\nhash(value, { encoding: 'base64' });\nhash(value, options);\nhash(value, { algorithm: 'passthrough' });\nhash.MD5(value);\nhash(value, { ...options });\n",
			[]string{"2 SHA-1 unknown unknown", "4 SHA-1 unknown unknown", "7 MD5 unknown unknown", "3 SHA-256 hash unknown", "5 hash unknown", "8 hash unknown"}},
		{"a hash of something else", "import hash from './table';\nhash(value);\nhash.MD5(value);\n", nil},
		{"sha.js and hash.js", "const shajs = require('sha.js');\nconst hash = require('hash.js');\nshajs('sha256');\nnew shajs.sha512();\nhash.sha384();\nhash.hmac(hash.sha256, key);\n",
			[]string{"3 SHA-256 hash unknown", "4 SHA-512 hash unknown", "5 SHA-384 hash unknown", "6 HMAC-SHA-256 mac unknown"}},
		{"create-hash and create-hmac", "const createHash = require('create-hash');\nconst createHmac = require('create-hmac');\ncreateHash('sha256');\ncreateHmac('sha512', key);\ncreateHash(name);\n",
			[]string{"3 SHA-256 hash unknown", "4 HMAC-SHA-512 mac unknown", "5 hash unknown"}},
		{"a group of libsodium", "import sodium from 'libsodium-wrappers';\nsodium.crypto_core_ristretto255_from_hash(data);\n", []string{"2 ECC ristretto255 unknown at_risk"}},

		{"BLS of noble", "import { bls12_381 as bls } from '@noble/curves/bls12-381';\nconst key = bls.utils.randomPrivateKey();\nbls.getPublicKey(key);\nbls.sign(message, key);\nbls.shortSignatures.verify(signed, message, key);\nbls.pairing(p, q);\n",
			[]string{"2 ECC BLS12-381 key_generation at_risk", "3 ECC BLS12-381 key_loading at_risk", "4 ECC BLS12-381 signature at_risk", "5 ECC BLS12-381 signature at_risk", "6 ECC BLS12-381 unknown at_risk"}},
		{"BLS of noble, older", "import * as bls from '@noble/bls12-381';\nbls.aggregateSignatures(list);\n", []string{"2 ECC BLS12-381 signature at_risk"}},
		{"BLS of chainsafe", "import bls from '@chainsafe/bls';\nimport { SecretKey, fastAggregateVerify } from '@chainsafe/blst';\nbls.verifyAggregate(keys, message, signed);\nSecretKey.fromKeygen(seed);\nfastAggregateVerify(message, keys, signed);\n",
			[]string{"3 ECC BLS12-381 signature at_risk", "4 ECC BLS12-381 key_generation at_risk", "5 ECC BLS12-381 signature at_risk"}},
		{"BLS of something else", "import bls, { SecretKey } from './ballots';\nbls.sign(message, key);\nSecretKey.fromBytes(data);\n", nil},
		{"groups", "import { RistrettoPoint, ristretto255_hasher } from '@noble/curves/ed25519';\nimport { DecafPoint } from '@noble/curves/ed448.js';\nRistrettoPoint.fromHex(text);\nristretto255_hasher.hashToCurve(data);\nDecafPoint.fromHex(text);\n",
			[]string{"3 ECC ristretto255 unknown at_risk", "4 ECC ristretto255 unknown at_risk", "5 ECC decaf448 unknown at_risk"}},
		{"FROST and OPRF of noble", "import { ed25519_FROST } from '@noble/curves/ed25519.js';\nimport { p256_oprf, p256_FROST } from '@noble/curves/nist.js';\ned25519_FROST.trustedDealer(signers);\ned25519_FROST.signShare(a, b, c, d, message);\np256_FROST.aggregate(a, b, message, c);\np256_oprf.voprf.blind(input);\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk", "5 ECC P-256 signature at_risk", "6 ECC P-256 unknown at_risk"}},
		{"OPRF of cloudflare", "import { Oprf, VOPRFClient, generateKeyPair, deriveKeyPair, OPRFServer } from '@cloudflare/voprf-ts';\nnew VOPRFClient(Oprf.Suite.P384_SHA384, key);\ngenerateKeyPair('ristretto255-SHA512');\nderiveKeyPair(Oprf.Mode.OPRF, Oprf.Suite.P256_SHA256, seed, info);\nnew OPRFServer(suite, key);\n",
			[]string{"2 ECC P-384 unknown at_risk", "3 ECC ristretto255 key_generation at_risk", "4 ECC P-256 key_generation at_risk", "5 ECC unknown at_risk"}},
		{"blind RSA", "import { RSABSSA } from '@cloudflare/blindrsa-ts';\nconst suite = RSABSSA.SHA384.PSS.Randomized();\nRSABSSA.SHA384.generateKey({ publicExponent: e, modulusLength: 2048 });\n",
			[]string{"2 RSA signature at_risk", "3 RSA 2048 key_generation at_risk"}},
		{"blind, not the library", "import { RSABSSA, OPRFServer } from './curtains';\nRSABSSA.SHA384.PSS.Randomized();\nnew OPRFServer(suite, key);\n", nil},

		{"requests to Amazon", "import { AwsClient } from 'aws4fetch';\nimport { SignatureV4 } from '@smithy/signature-v4';\nnew AwsClient(keys);\nnew SignatureV4({ service: 's3' });\n",
			[]string{"3 HMAC-SHA-256 mac unknown", "4 HMAC-SHA-256 mac unknown"}},
		{"PKCE", "import * as client from 'openid-client';\nimport pkceChallenge from 'pkce-challenge';\nawait client.calculatePKCECodeChallenge(code);\npkceChallenge();\npkceChallenge(43, 'plain');\n",
			[]string{"3 SHA-256 hash unknown", "4 SHA-256 hash unknown"}},
		{"names of its own for requests", "import { AwsClient, calculatePKCECodeChallenge } from './client';\nnew AwsClient(keys);\ncalculatePKCECodeChallenge(code);\n", nil},
	}
	checkBound(t, "a.ts", cases)
	checkBound(t, "a.js", cases)
	checkBound(t, "a.ts", []boundCase{{"a MAC with a hash of hash-wasm", "import { createHMAC, createSHA1, createSHA256 } from 'hash-wasm';\ncreateHMAC(createSHA256(), key);\ncreateHMAC(createSHA1(), key);\n",
		[]string{"3 SHA-1 mac at_risk", "3 SHA-1 unknown unknown", "2 HMAC-SHA-256 mac unknown", "2 SHA-256 hash unknown"}}})
}

func TestBlueimpMD5InPackageJSON(t *testing.T) {
	got, truncated, issue := scanManifest([]byte(`{"dependencies":{"blueimp-md5":"2.19.0"}}`), 10)
	if truncated || issue != "" {
		t.Fatalf("unexpected truncated=%v issue=%q", truncated, issue)
	}
	if len(got) != 1 || got[0].Package != "blueimp-md5" {
		t.Fatalf("got %+v, want one blueimp-md5 observation", got)
	}
}

func TestTsMD5InPackageJSON(t *testing.T) {
	got, truncated, issue := scanManifest([]byte(`{"dependencies":{"ts-md5":"1.3.1"}}`), 10)
	if truncated || issue != "" {
		t.Fatalf("unexpected truncated=%v issue=%q", truncated, issue)
	}
	if len(got) != 1 || got[0].Package != "ts-md5" {
		t.Fatalf("got %+v, want one ts-md5 observation", got)
	}
}
