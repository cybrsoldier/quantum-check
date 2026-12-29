// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The libraries of wallets for Ethereum, Bitcoin and other blockchains. They
// all work with one curve, so a call shows it without naming it.

var (
	walletSigns  = cCurveSigns.curved("secp256k1")
	walletMade   = atRisk("ECC", "", "key_generation", jsKeyGeneration).curved("secp256k1")
	walletLoaded = walletSigns.loading()
	// A key of these libraries can also agree on a key.
	curveKeyLoaded = atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded).curved("secp256k1")
	curveAgrees    = atRisk("ECC", "", "key_establishment", classicalAgreement).curved("secp256k1")
)

// addScriptWallets adds ethers, viem, secp256k1 and the accounts of web3. The
// package @noble/secp256k1 is with the other curves of @noble.
func addScriptWallets(add func(place, names string, rule sourceRule)) {
	places := []string{"module:ethers.", "module:ethers.ethers.", "module:ethers.utils.", "module:ethers.ethers.utils.", "module:ethers/lib/utils."}
	for _, part := range strings.Fields("wallet signing-key hdnode transactions keccak256 sha2 hash") {
		places = append(places, "module:@ethersproject/"+part+".")
	}
	for _, place := range places {
		add(place, "Wallet.createRandom HDNodeWallet.createRandom", walletMade)
		add(place, "Wallet Wallet.fromPhrase Wallet.fromMnemonic Wallet.fromEncryptedJson Wallet.fromEncryptedJsonSync "+
			"HDNodeWallet.fromPhrase HDNodeWallet.fromMnemonic HDNodeWallet.fromSeed HDNodeWallet.fromExtendedKey "+
			"HDNode.fromMnemonic HDNode.fromSeed HDNode.fromExtendedKey SigningKey SigningKey.computePublicKey computePublicKey", walletLoaded)
		add(place, "verifyMessage verifyTypedData verifyAuthorization recoverAddress recoverPublicKey SigningKey.recoverPublicKey", walletSigns)
		add(place, "keccak256 id hashMessage solidityPackedKeccak256 solidityKeccak256", listed("Keccak-256", "hash"))
		add(place, "sha256", listed("SHA-256", "hash"))
		add(place, "sha512", listed("SHA-512", "hash"))
		add(place, "ripemd160", listed("RIPEMD-160", "hash"))
		add(place, "computeHmac", listed("HMAC", "mac"))
		add(place, "pbkdf2", listed("PBKDF2", "key_derivation"))
		add(place, "scrypt scryptSync", listed("scrypt", "key_derivation"))
	}

	add("module:viem/accounts.", "generatePrivateKey", walletMade)
	add("module:viem/accounts.", "privateKeyToAccount mnemonicToAccount hdKeyToAccount privateKeyToAddress", walletLoaded)
	add("module:viem/accounts.", "sign signMessage signTransaction signTypedData signAuthorization", walletSigns)
	for _, place := range []string{"module:viem.", "module:viem/utils."} {
		add(place, "verifyMessage verifyHash verifyTypedData verifyAuthorization recoverAddress recoverMessageAddress recoverPublicKey "+
			"recoverTransactionAddress recoverTypedDataAddress recoverAuthorizationAddress", walletSigns)
		add(place, "keccak256", listed("Keccak-256", "hash"))
		add(place, "sha256", listed("SHA-256", "hash"))
		add(place, "ripemd160", listed("RIPEMD-160", "hash"))
	}

	for method, rule := range accountCalls["typescript"] {
		add("module:web3-eth-accounts.", method, rule)
	}

	// The names without ecdsa are the ones before version 4.
	add("module:secp256k1.", "ecdsaSign ecdsaVerify ecdsaRecover sign verify recover", walletSigns)
	add("module:secp256k1.", "publicKeyCreate", curveKeyLoaded)
	add("module:secp256k1.", "ecdh", curveAgrees)
}

// addPythonWallets adds eth-account, eth-keys and coincurve, and what the
// package ecdsa has beside its keys.
func addPythonWallets(add func(module, names string, rule sourceRule)) {
	for _, module := range []string{"eth_account.Account.", "eth_account.account.Account.", "web3.Account."} {
		for method, rule := range accountCalls["python"] {
			add(module, method, rule)
		}
	}
	add("web3.Web3.", "keccak", listed("Keccak-256", "hash"))
	for _, module := range []string{"eth_keys.keys.", "eth_keys.datatypes."} {
		add(module, "PrivateKey PublicKey PublicKey.from_private PublicKey.from_compressed_bytes", walletLoaded)
		add(module, "Signature NonRecoverableSignature PublicKey.recover_from_msg PublicKey.recover_from_msg_hash "+
			"ecdsa_sign ecdsa_sign_non_recoverable ecdsa_verify ecdsa_recover", walletSigns)
	}
	for _, module := range []string{"coincurve.", "coincurve.keys."} {
		add(module, "PrivateKey PrivateKey.from_hex PrivateKey.from_int PrivateKey.from_pem PrivateKey.from_der "+
			"PublicKey PublicKey.from_secret PublicKey.from_valid_secret PublicKey.from_point PublicKey.combine_keys "+
			"PublicKeyXOnly PublicKeyXOnly.from_secret PublicKeyXOnly.from_valid_secret", curveKeyLoaded)
		add(module, "PublicKey.from_signature_and_message", walletSigns)
	}
	add("coincurve.", "verify_signature utils.verify_signature", walletSigns)
	for _, module := range []string{"ellipticcurve.", "ellipticcurve.privateKey."} {
		add(module, "PrivateKey", curveKeyLoaded)
	}
	add("ecdsa.", "VerifyingKey.from_public_key_recovery VerifyingKey.from_public_key_recovery_with_digest", cCurveSigns)
	add("ecdsa.", "ECDH", atRisk("ECC", "", "key_establishment", classicalAgreement))
}

// accountCalls are the methods of web3.eth.accounts in web3.js and of
// w3.eth.account in web3.py, which is the Account of eth-account. The names in
// the style of the other language are those of old versions.
var accountCalls = func() map[string]map[string]sourceRule {
	calls := map[string]map[string]sourceRule{"typescript": {}, "python": {}}
	add := func(language, methods string, rule sourceRule) {
		for _, method := range strings.Fields(methods) {
			calls[language][method] = rule
		}
	}
	add("typescript", "create", walletMade)
	add("typescript", "privateKeyToAccount privateKeyToAddress privateKeyToPublicKey decrypt", walletLoaded)
	add("typescript", "sign signRaw signMessageWithPrivateKey signTransaction recover recoverTransaction", walletSigns)
	add("typescript", "hashMessage", listed("Keccak-256", "hash"))
	add("python", "create create_with_mnemonic", walletMade)
	add("python", "from_key from_mnemonic decrypt privateKeyToAccount", walletLoaded)
	add("python", "sign_message sign_transaction sign_typed_data sign_authorization unsafe_sign_hash recover_message recover_transaction "+
		"signHash signTransaction recoverHash recoverTransaction", walletSigns)
	return calls
}()

// accountCall gives the rule for w3.eth.account.sign_message(...), where w3 is
// an object that the code makes or gets. end is the last word of the name.
func (s *boundSource) accountCall(name, end string) (sourceRule, bool) {
	if s.startsTLS(name, end) {
		return connectsTLS, true
	}
	if s.loadsForTLS(name, end) {
		return byKey(engine.KeyLoading), true
	}
	if rule, known := s.heldCall(name, end); known {
		return rule, true
	}
	rule, known := accountCalls[s.language][end]
	if !known || len(name) == len(end) {
		return sourceRule{}, false
	}
	owner := "eth.account"
	if s.language == "typescript" {
		owner = "eth.accounts"
	}
	before, found := strings.CutSuffix(name[:len(name)-len(end)-1], owner)
	if !found || before != "" && before[len(before)-1] != '.' {
		return sourceRule{}, false
	}
	if !s.web3 && !rule.listed() {
		// The library is not in this file, so somebody has to look.
		rule.result, rule.reason = engine.Unknown, notImported
	}
	return rule, true
}

// notImported is the reason for a call that looks like one of a library, in a
// file that does not import it.
const notImported = "looks like a call of a library that this file does not import; confirm where the object comes from"
