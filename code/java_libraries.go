// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	javaDigestUtils = "org.apache.commons.codec.digest.DigestUtils"
	javaHmacUtils   = "org.apache.commons.codec.digest.HmacUtils"
	nimbus          = "com.nimbusds.jose."
	springCrypto    = "org.springframework.security.crypto."
	jjwt            = "io.jsonwebtoken."
	bouncyKeys      = "org.bouncycastle.crypto.params."
	springDigest    = springCrypto + "password.MessageDigestPasswordEncoder"
	javaOneTime     = "com.eatthepath.otp."
)

// javaSocketFactories are the packages of Apache HttpClient with the class
// SSLConnectionSocketFactory.
var javaSocketFactories = []string{"org.apache.http.conn.ssl.", "org.apache.hc.client5.http.ssl."}

// addJavaLibraries adds the classes of well known libraries that are made with
// new. The names are those of their own documentation, 23 December 2026.
func addJavaLibraries(made map[string]sourceRule) {
	add := func(place, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			made[place+name] = rule
		}
	}
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	signs := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "signature", classicalSignature)
	}
	ssh := listed("SSH", "key_establishment")

	add(springCrypto, "bcrypt.BCryptPasswordEncoder", derives("bcrypt"))
	add(springCrypto, "argon2.Argon2PasswordEncoder", derives("Argon2"))
	add(springCrypto, "password.Pbkdf2PasswordEncoder", derives("PBKDF2"))
	add(springCrypto, "scrypt.SCryptPasswordEncoder", derives("scrypt"))
	add(springCrypto, "password.Md4PasswordEncoder", hashRule("MD4"))
	add(springCrypto, "password.LdapShaPasswordEncoder", hashRule("SHA-1"))
	add(springCrypto, "password.StandardPasswordEncoder", listed("SHA-256", "hash"))
	add("", springDigest+" "+javaDigestUtils+" "+javaHmacUtils, sourceRule{})

	add(nimbus+"crypto.", "RSASSASigner RSASSAVerifier", atRisk("RSA", "", "signature", jsRSASignature))
	add(nimbus+"crypto.", "ECDSASigner ECDSAVerifier", signs("ECC"))
	add(nimbus+"crypto.", "Ed25519Signer Ed25519Verifier", signs("Ed25519"))
	add(nimbus+"crypto.", "MACSigner MACVerifier", listed("HMAC", "mac"))
	add(nimbus+"crypto.", "RSAEncrypter RSADecrypter", atRisk("RSA", "", "unknown", classicalEncryption))
	add(nimbus+"crypto.", "ECDHEncrypter ECDHDecrypter", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add(nimbus+"crypto.", "X25519Encrypter X25519Decrypter", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add(nimbus+"crypto.", "AESEncrypter AESDecrypter", listed("AES", "key_wrap"))
	add(nimbus+"crypto.", "PasswordBasedEncrypter PasswordBasedDecrypter", derives("PBKDF2"))
	add(nimbus+"jwk.gen.", "RSAKeyGenerator ECKeyGenerator OctetKeyPairGenerator", sourceRule{})

	// A key that Bouncy Castle holds. See heldKey for one that is new.
	add(bouncyKeys, "RSAKeyParameters RSAPrivateCrtKeyParameters", atRisk("RSA", "", "unknown", classicalRSA).loading())
	add(bouncyKeys, "ECPrivateKeyParameters ECPublicKeyParameters", atRisk("ECC", "", "unknown", classicalCurve).loading())
	add(bouncyKeys, "Ed25519PrivateKeyParameters Ed25519PublicKeyParameters", signs("Ed25519").loading())
	add(bouncyKeys, "X25519PrivateKeyParameters X25519PublicKeyParameters", atRisk("X25519", "", "key_establishment", classicalAgreement).loading())
	add(bouncyKeys, "Ed448PrivateKeyParameters Ed448PublicKeyParameters", cEd448Signs.loading())
	add(bouncyKeys, "X448PrivateKeyParameters X448PublicKeyParameters", cX448Agrees.loading())
	add(bouncyKeys, "DSAPrivateKeyParameters DSAPublicKeyParameters", signs("DSA").loading())
	add(bouncyKeys, "DHPrivateKeyParameters DHPublicKeyParameters", diffieHellman(0).loading())
	add("org.bouncycastle.openssl.", "PEMParser", byKey(engine.KeyLoading))

	add(jsch, "JSch", ssh)
	add("net.schmizz.sshj.", "SSHClient", ssh)
	add("org.apache.http.conn.ssl.", "SSLContextBuilder", connectsTLS)
	add("org.apache.http.ssl.", "SSLContextBuilder", connectsTLS)
	add("org.apache.hc.core5.ssl.", "SSLContextBuilder", connectsTLS)
	for _, place := range javaSocketFactories {
		add(place, "SSLConnectionSocketFactory", connectsTLS)
	}
	add("io.netty.handler.ssl.util.", "SelfSignedCertificate", sourceRule{})
	add("org.eclipse.jetty.util.ssl.", "SslContextFactory SslContextFactory.Client SslContextFactory.Server", connectsTLS)
	// An address with rights to files of Azure, signed with the key of the account.
	add("com.azure.storage.", "blob.sas.BlobServiceSasSignatureValues common.sas.AccountSasSignatureValues "+
		"file.share.sas.ShareServiceSasSignatureValues queue.sas.QueueServiceSasSignatureValues", listed("HMAC-SHA-256", "mac"))
	add(javaOneTime, "TimeBasedOneTimePasswordGenerator HmacOneTimePasswordGenerator", sourceRule{})
	addJavaPackages(add)
	addWholeJavaLibraries(add)
}

// javaStatic are the calls on a class, by the whole name of the call.
var javaStatic = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	add := func(class, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[class+"."+name] = rule
		}
	}
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }

	const codec = javaDigestUtils
	add(codec, "getDigest", sourceRule{})
	add(javaHmacUtils, "getInitializedMac", sourceRule{})
	add(codec, "md5 md5Hex getMd5Digest", hashRule("MD5"))
	add(codec, "sha shaHex sha1 sha1Hex getSha1Digest", hashRule("SHA-1"))
	for _, size := range []string{"256", "384", "512"} {
		add(codec, "sha"+size+" sha"+size+"Hex getSha"+size+"Digest", listed("SHA-"+size, "hash"))
		add(javaHmacUtils, "hmacSha"+size+" hmacSha"+size+"Hex", listed("HMAC-SHA-"+size, "mac"))
	}
	for _, size := range []string{"224", "256", "384", "512"} {
		add(codec, "sha3_"+size+" sha3_"+size+"Hex", listed("SHA3-"+size, "hash"))
	}
	add(codec, "sha512_224 sha512_224Hex", listed("SHA-512/224", "hash"))
	add(codec, "sha512_256 sha512_256Hex", listed("SHA-512/256", "hash"))
	add(javaHmacUtils, "hmacMd5 hmacMd5Hex", atRisk("MD5", "", "mac", jsLegacyHash))
	add(javaHmacUtils, "hmacSha1 hmacSha1Hex", atRisk("SHA-1", "", "mac", jsLegacyHash))

	const guava = "com.google.common.hash.Hashing"
	add(guava, "md5", hashRule("MD5"))
	add(guava, "sha1", hashRule("SHA-1"))
	add(guava, "hmacMd5", atRisk("MD5", "", "mac", jsLegacyHash))
	add(guava, "hmacSha1", atRisk("SHA-1", "", "mac", jsLegacyHash))
	for _, size := range []string{"256", "384", "512"} {
		add(guava, "sha"+size, listed("SHA-"+size, "hash"))
	}
	add(guava, "hmacSha256", listed("HMAC-SHA-256", "mac"))
	add(guava, "hmacSha512", listed("HMAC-SHA-512", "mac"))

	add("org.springframework.util.DigestUtils", "md5Digest md5DigestAsHex appendMd5DigestAsHex", hashRule("MD5"))
	add(springCrypto+"argon2.Argon2PasswordEncoder", "defaultsForSpringSecurity_v5_2 defaultsForSpringSecurity_v5_8", derives("Argon2"))
	add(springCrypto+"password.Pbkdf2PasswordEncoder", "defaultsForSpringSecurity_v5_5 defaultsForSpringSecurity_v5_8", derives("PBKDF2"))
	add(springCrypto+"scrypt.SCryptPasswordEncoder", "defaultsForSpringSecurity_v4_1 defaultsForSpringSecurity_v5_8", derives("scrypt"))
	add(springCrypto+"bcrypt.BCrypt", "hashpw checkpw", derives("bcrypt"))
	add(springCrypto+"factory.PasswordEncoderFactories", "createDelegatingPasswordEncoder", derives("bcrypt"))
	add(springCrypto+"encrypt.Encryptors", "stronger delux", listed("AES", "encryption").in("gcm").sizedAs(256))
	add(springCrypto+"encrypt.Encryptors", "standard text", listed("AES", "encryption").in("cbc").sizedAs(256))
	add("org.mindrot.jbcrypt.BCrypt", "hashpw checkpw", derives("bcrypt"))
	const bouncyPasswords = "org.bouncycastle.crypto.generators."
	add(bouncyPasswords+"OpenBSDBCrypt", "generate checkPassword", derives("bcrypt"))
	add(bouncyPasswords+"BCrypt", "generate", derives("bcrypt"))
	add(bouncyPasswords+"SCrypt", "generate", derives("scrypt"))
	for _, place := range []string{"org.apache.http.ssl.", "org.apache.http.conn.ssl.", "org.apache.hc.core5.ssl."} {
		add(place+"SSLContexts", "custom createDefault createSystemDefault", connectsTLS)
	}
	for _, place := range javaSocketFactories {
		add(place+"SSLConnectionSocketFactory", "getSocketFactory getSystemSocketFactory", connectsTLS)
	}
	add("org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder", "create", connectsTLS)
	add("org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder", "create", connectsTLS)
	add("org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy", "createDefault createSystemDefault getDefault getSystemDefault", connectsTLS)
	add("javax.net.ssl.SSLContext", "getDefault", connectsTLS)
	add("javax.net.ssl.SSLSocketFactory", "getDefault", connectsTLS)
	add("javax.net.ssl.SSLServerSocketFactory", "getDefault", connectsTLS)
	for _, netty := range []string{"io.netty.", "io.grpc.netty.shaded.io.netty."} { // gRPC has a copy of it inside.
		add(netty+"handler.ssl.SslContextBuilder", "forClient forServer", connectsTLS)
		add(netty+"handler.ssl.SslContext", "newClientContext newServerContext", connectsTLS)
	}
	for _, place := range []string{"io.grpc.netty.", "io.grpc.netty.shaded.io.grpc.netty."} {
		add(place+"GrpcSslContexts", "forClient forServer", connectsTLS)
	}
	add("io.grpc.TlsChannelCredentials", "create newBuilder", connectsTLS)
	add("io.grpc.TlsServerCredentials", "create newBuilder", connectsTLS)
	add("org.apache.http.ssl.SSLContextBuilder", "create", connectsTLS)
	add("org.apache.hc.core5.ssl.SSLContextBuilder", "create", connectsTLS)
	add("at.favre.lib.crypto.bcrypt.BCrypt", "withDefaults with verifyer", derives("bcrypt"))
	add("de.mkammerer.argon2.Argon2Factory", "create createAdvanced", derives("Argon2"))

	for _, size := range []string{"256", "384", "512"} {
		curve := map[string]string{"256": "p-256", "384": "p-384", "512": "p-521"}[size]
		for _, name := range []string{"RS", "PS"} {
			add(jjwt+"Jwts.SIG."+name+size, "keyPair", atRisk("RSA", "", "key_generation", jsKeyGeneration))
		}
		add(jjwt+"Jwts.SIG.ES"+size, "keyPair", atRisk("ECC", "", "key_generation", jsKeyGeneration).curved(curve))
		add(jjwt+"Jwts.SIG.HS"+size, "key", listed("HMAC-SHA-"+size, "key_generation"))

		const auth0 = "com.auth0.jwt.algorithms.Algorithm"
		add(auth0, "HMAC"+size, listed("HMAC-SHA-"+size, "mac")) // The others are found by their name.
	}
	add(jjwt+"Jwts.SIG.EdDSA", "keyPair", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	for _, name := range strings.Fields("RSA1_5 RSA_OAEP RSA_OAEP_256") {
		add(jjwt+"Jwts.KEY."+name, "keyPair", atRisk("RSA", "", "key_generation", jsKeyGeneration))
	}
	add(jjwt+"security.Keys", "secretKeyFor", sourceRule{})
	add(jjwt+"Jwts", "parser parserBuilder", byKey("signature"))
	add(jjwt+"security.Keys", "hmacShaKeyFor", listed("HMAC", engine.KeyLoading))

	add(nimbus+"jwk.RSAKey", "parse", atRisk("RSA", "", "", "").loaded())
	add(nimbus+"jwk.ECKey", "parse", atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
	add(nimbus+"jwk.OctetKeyPair", "parse", atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
	add(nimbus+"jwk.JWK", "parse parseFromPEMEncodedObjects", byKey(engine.KeyLoading))
	add(nimbus+"jwk.JWKSet", "parse load", byKey(engine.KeyLoading))

	ssh := listed("SSH", "key_establishment")
	add("org.apache.sshd.client.SshClient", "setUpDefaultClient", ssh)
	add("org.apache.sshd.server.SshServer", "setUpDefaultServer", ssh)
	addJavaPackageCalls(add)
	addWholeJavaCalls(add)
	return calls
}()

// javaLibraryObject reads the classes above that say their method in an argument.
func (s *boundSource) javaLibraryObject(class string, call sourceCall) []sourceRule {
	arguments := s.callArguments(call.arguments, true)
	first := sourceArgument{}
	if len(arguments) != 0 {
		first = arguments[0]
	}
	switch class {
	case javaOneTime + "TimeBasedOneTimePasswordGenerator", javaOneTime + "HmacOneTimePasswordGenerator":
		place := 2 // After the time that a code is good for, and its length.
		if strings.HasPrefix(class, javaOneTime+"Hmac") {
			place = 1
		}
		if len(arguments) <= place {
			return macWith("sha1")
		}
		if name, plain := s.javaText(arguments[place]); plain {
			return macWith(strings.TrimPrefix(strings.ToUpper(name), "HMAC"))
		}
		if _, hash, found := strings.Cut(arguments[place].text, "_ALGORITHM_HMAC_"); found && arguments[place].plain {
			return macWith(hash)
		}
		return []sourceRule{listed("HMAC", "mac")}
	case "io.netty.handler.ssl.util.SelfSignedCertificate": // It makes a key: new SelfSignedCertificate("name", "EC", 256)
		rule := atRisk("RSA", "", "key_generation", jsKeyGeneration)
		for _, one := range arguments {
			if one.text == "EC" {
				return []sourceRule{atRisk("ECC", "", "key_generation", jsKeyGeneration)}
			}
		}
		if len(arguments) < 2 {
			rule = rule.sizedAs(2048)
		}
		return []sourceRule{rule}
	case springDigest, javaDigestUtils, javaDigestUtils + ".getDigest": // new DigestUtils("SHA-256")
		name, plain := s.javaText(first)
		if first.plain && first.dotted {
			name, plain = first.text, true // MessageDigestAlgorithms.SHA_256
		}
		if !plain {
			return []sourceRule{chosen("hash")}
		}
		return orOtherName(hashNamed(strings.ToUpper(strings.ReplaceAll(name, "_", "-"))), "hash")
	case jjwt + "security.Keys.secretKeyFor": // Keys.secretKeyFor(SignatureAlgorithm.HS256)
		if size, found := strings.CutPrefix(first.text, "HS"); found && keySize(size) != 0 {
			return []sourceRule{listed("HMAC-SHA-"+size, "key_generation")}
		}
		return []sourceRule{listed("HMAC", "key_generation")}
	case javaHmacUtils, javaHmacUtils + ".getInitializedMac": // new HmacUtils(HmacAlgorithms.HMAC_SHA_256, key)
		name := strings.TrimPrefix(strings.ToUpper(strings.ReplaceAll(first.text, "_", "-")), "HMAC")
		if first.plain && (first.quoted || first.dotted) {
			if rules := followedRules("javax.crypto.Mac", "Hmac"+strings.TrimPrefix(name, "-")); len(rules) != 0 {
				if !rules[0].listed() { // A weak hash in a MAC, as in the calls above.
					return []sourceRule{atRisk(strings.TrimPrefix(rules[0].algorithm, "HMAC-"), "", "mac", jsLegacyHash)}
				}
				return rules
			}
		}
		return []sourceRule{listed("HMAC", "mac")}
	case nimbus + "jwk.gen.RSAKeyGenerator":
		rule := atRisk("RSA", "", "key_generation", jsKeyGeneration)
		if first.plain {
			rule.bits = keySize(first.text)
		}
		return []sourceRule{rule}
	case nimbus + "jwk.gen.ECKeyGenerator":
		return []sourceRule{atRisk("ECC", "", "key_generation", jsKeyGeneration).curved(strings.ToLower(strings.ReplaceAll(first.text, "_", "-")))}
	case nimbus + "jwk.gen.OctetKeyPairGenerator":
		if first.plain && (first.text == "Ed25519" || first.text == "X25519") {
			return []sourceRule{atRisk(first.text, "", "key_generation", jsKeyGeneration)}
		}
		return []sourceRule{atRisk("ECC", "", "key_generation", jsKeyGeneration)}
	}
	if rules := s.javaPackageObject(class, arguments); len(rules) != 0 {
		return rules
	}
	return s.javaWholeObject(class, call, arguments)
}

// javaRoots are the first words of the packages of these libraries, for a class
// by its whole name.
var javaRoots = wordSet("org com io at de net dev tech supranational korlibs okhttp3 android jdk sun ch")
