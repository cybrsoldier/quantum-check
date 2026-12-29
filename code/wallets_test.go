// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	walletSign = " ECC secp256k1 signature at_risk"
	walletMake = " ECC secp256k1 key_generation at_risk"
	walletLoad = " ECC secp256k1 key_loading at_risk"
)

func TestScriptWallets(t *testing.T) {
	cases := []boundCase{
		{"ethers 6", "import { ethers } from 'ethers';\nconst a = new ethers.Wallet(key, provider);\nawait a.signMessage('x');\nethers.Wallet.createRandom();\nethers.verifyMessage(m, s);\nethers.keccak256(d);\n",
			[]string{"2" + walletLoad, "3" + walletSign, "4" + walletMake, "5" + walletSign, "6 Keccak-256 hash unknown"}},
		{"ethers 6 by name", "import { Wallet, HDNodeWallet, SigningKey, verifyTypedData, id } from 'ethers';\nWallet.fromPhrase(p);\nHDNodeWallet.fromSeed(s);\nnew SigningKey(k);\nverifyTypedData(d, t, v, s);\nid('Transfer(address)');\n",
			[]string{"2" + walletLoad, "3" + walletLoad, "4" + walletLoad, "5" + walletSign, "6 Keccak-256 hash unknown"}},
		{"ethers 5", "const { ethers, utils } = require('ethers');\nconst { recoverAddress } = require('ethers/lib/utils');\nethers.utils.verifyMessage(m, s);\nutils.HDNode.fromMnemonic(p);\nrecoverAddress(d, s);\nethers.Wallet.fromMnemonic(p);\n",
			[]string{"3" + walletSign, "4" + walletLoad, "5" + walletSign, "6" + walletLoad}},
		{"parts of ethers 5", "import { Wallet } from '@ethersproject/wallet';\nimport { SigningKey } from '@ethersproject/signing-key';\nnew Wallet(k);\nnew SigningKey(k);\n", []string{"3" + walletLoad, "4" + walletLoad}},
		{"viem", "import { verifyMessage, sha256 } from 'viem';\nimport { generatePrivateKey, privateKeyToAccount, signTransaction } from 'viem/accounts';\nconst k = generatePrivateKey();\nconst a = privateKeyToAccount(k);\nawait a.signTypedData(d);\nsignTransaction({ privateKey: k });\nverifyMessage({ address, message, signature });\nsha256(d);\n",
			[]string{"3" + walletMake, "4" + walletLoad, "5" + walletSign, "6" + walletSign, "7" + walletSign, "8 SHA-256 hash unknown"}},
		{"web3", "const { Web3 } = require('web3');\nconst web3 = new Web3(url);\nweb3.eth.accounts.create();\nthis.web3.eth.accounts.sign(m, k);\nweb3.eth.accounts.recover(m, s);\nweb3.eth.accounts.hashMessage(m);\nweb3.eth.getAccounts();\n",
			[]string{"3" + walletMake, "4" + walletSign, "5" + walletSign, "6 Keccak-256 hash unknown"}},
		{"accounts of web3", "import { privateKeyToAccount, sign } from 'web3-eth-accounts';\nprivateKeyToAccount(k);\nsign(m, k);\n", []string{"2" + walletLoad, "3" + walletSign}},
		{"web3 from somewhere else", "export const make = (web3) => web3.eth.accounts.create();\n", []string{"1 ECC secp256k1 key_generation unknown"}},
		{"secp256k1", "const secp256k1 = require('secp256k1');\nsecp256k1.ecdsaSign(m, k);\nsecp256k1.verify(m, s, p);\nsecp256k1.publicKeyCreate(k);\nsecp256k1.ecdh(p, k);\nsecp256k1.privateKeyVerify(k);\n",
			[]string{"2" + walletSign, "3" + walletSign, "4" + walletLoad, "5 ECC secp256k1 key_establishment at_risk"}},
		{"noble", "import * as secp from '@noble/secp256k1';\nsecp.keygen();\nawait secp.signAsync(m, k);\nsecp.recoverPublicKey(s, m);\nsecp.schnorr.sign(m, k);\nsecp.getSharedSecret(a, b);\nsecp.hashes.sha256 = sha256;\n",
			[]string{"2" + walletMake, "3" + walletSign, "4" + walletSign, "5" + walletSign, "6 ECC secp256k1 key_establishment at_risk"}},
		{"own names", "import { Wallet, verifyMessage } from './wallet.js';\nimport { ethers } from './ethers.js';\nnew Wallet(k);\nverifyMessage(m, s);\nnew ethers.Wallet(k);\neth.accounts.list();\naccounts.create();\nweb3.beth.accounts.create();\n", nil},
		{"only imported", "import { Wallet } from 'ethers';\nimport { formatEther } from 'viem';\nformatEther(x);\n", nil},
	}
	for _, file := range []string{"input.ts", "input.js"} {
		checkBound(t, file, cases)
	}
}

func TestPythonWallets(t *testing.T) {
	checkBound(t, "input.py", []boundCase{
		{"eth-account", "from eth_account import Account\nfrom eth_account.messages import encode_defunct\nacct = Account.from_key(k)\nacct.sign_message(encode_defunct(text='x'))\nAccount.create()\nAccount.recover_message(m, signature=s)\nAccount.signHash(h, k)\n",
			[]string{"3" + walletLoad, "4" + walletSign, "5" + walletMake, "6" + walletSign, "7" + walletSign}},
		{"web3", "from web3 import Web3\nw3 = Web3(p)\na = w3.eth.account.from_key(k)\na.sign_transaction(tx)\nself.w3.eth.account.sign_transaction(tx, k)\nWeb3(p).eth.account.create()\nWeb3.keccak(text='x')\nw3.eth.accounts.index(1)\n",
			[]string{"3" + walletLoad, "4" + walletSign, "5" + walletSign, "6" + walletMake, "7 Keccak-256 hash unknown"}},
		{"web3 from somewhere else", "def f(w3):\n    return w3.eth.account.sign_message(m, k)\n", []string{"2 ECC secp256k1 signature unknown"}},
		{"eth-keys", "from eth_keys import keys\npk = keys.PrivateKey(b)\ns = pk.sign_msg(m)\nkeys.PublicKey.recover_from_msg(m, s)\nkeys.ecdsa_verify(h, s, p)\n", []string{"2" + walletLoad, "3" + walletSign, "4" + walletSign, "5" + walletSign}},
		{"coincurve", "from coincurve import PrivateKey, PublicKey, verify_signature\na = PrivateKey()\nb = PrivateKey(secret)\nb.sign_recoverable(m)\nb.ecdh(p)\nPublicKey.from_signature_and_message(s, m)\nverify_signature(s, m, p)\nPublicKey(data).format()\n",
			[]string{"2" + walletMake, "3" + walletLoad, "4" + walletSign, "5 ECC secp256k1 key_establishment at_risk", "6" + walletSign, "7" + walletSign, "8" + walletLoad}},
		{"starkbank-ecdsa privateKey module", "from ellipticcurve.privateKey import PrivateKey\nprivate_key = PrivateKey()\n",
			[]string{"2" + walletMake}},
		{"starkbank-ecdsa package import", "from ellipticcurve import PrivateKey\nprivate_key = PrivateKey()\n",
			[]string{"2" + walletMake}},
		{"starkbank-ecdsa with a curve", "from ellipticcurve.curve import prime256v1, secp256k1\nfrom ellipticcurve.privateKey import PrivateKey\nPrivateKey(prime256v1)\nPrivateKey(curve=prime256v1)\nPrivateKey(secp256k1, None)\nPrivateKey(chosen)\n",
			[]string{"3 ECC P-256 key_generation at_risk", "4 ECC P-256 key_generation at_risk", "5" + walletMake, "6 ECC key_generation at_risk"}},
		{"starkbank-ecdsa with a secret", "from ellipticcurve.curve import prime256v1\nfrom ellipticcurve.privateKey import PrivateKey\nPrivateKey(secret=5)\nPrivateKey(prime256v1, load())\n",
			[]string{"3" + walletLoad, "4 ECC P-256 key_loading at_risk"}},
		{"PrivateKey from another module", "from mykeys import PrivateKey\nprivate_key = PrivateKey()\n", nil},
		{"ecdsa", "import ecdsa\nfrom ecdsa import SigningKey, VerifyingKey, SECP256k1, ECDH, NIST256p\nsk = SigningKey.generate(curve=SECP256k1)\nsk.sign_deterministic(m)\nvk = sk.get_verifying_key()\nvk.verify_digest(s, d)\nVerifyingKey.from_public_key_recovery(s, m, SECP256k1)\ne = ECDH(curve=NIST256p)\ne.generate_sharedsecret_bytes()\n",
			[]string{"3" + walletMake, "4" + walletSign, "6" + walletSign, "7" + walletSign, "8 ECC P-256 key_establishment at_risk", "9 ECC P-256 key_establishment at_risk"}},
		{"own names", "from wallet import Account, PrivateKey, keys\nAccount.create()\nPrivateKey()\nkeys.PrivateKey(b)\naccount.sign_message(m)\neth.account.list()\n", nil},
	})
}

func TestWalletPackages(t *testing.T) {
	names := func(items []engine.Observation) []string {
		var list []string
		for _, item := range items {
			list = append(list, item.Package)
		}
		slices.Sort(list)
		return list
	}
	script, _, _ := scanManifest([]byte(`{"dependencies": {"ethers": "^6.13.0", "viem": "2.21.0", "web3": "4.16.0", "secp256k1": "5.0.1", "ether": "1.0.0", "web3-utils": "4.0.0"}, "devDependencies": {"@noble/secp256k1": "2.1.0"}}`), 20)
	if got, want := names(script), []string{"@noble/secp256k1", "ethers", "secp256k1", "viem", "web3"}; !slices.Equal(got, want) {
		t.Errorf("package.json: got %q, want %q", got, want)
	}
	want := []string{"coincurve", "ecdsa", "eth-account", "eth-keys", "web3"}
	python, _, _ := scanPythonRequirements([]byte("eth-account==0.13.4\neth_keys>=0.6\necdsa==0.19.0\ncoincurve==20.0.0\nweb3==7.6.0\neth-utils==5.1.0\n"), 20)
	if got := names(python); !slices.Equal(got, want) {
		t.Errorf("requirements.txt: got %q, want %q", got, want)
	}
	run := scanFiles(t, map[string]string{"Pipfile.lock": `{"default": {"eth-account": {"version": "==0.13.4"}, "eth-keys": {"version": "==0.6.0"}, "ecdsa": {"version": "==0.19.0"}, "coincurve": {"version": "==20.0.0"}, "web3": {"version": "==7.6.0"}, "eth-utils": {"version": "==5.1.0"}}}`}, Defaults())
	if got := names(run.Observations); !slices.Equal(got, want) {
		t.Errorf("Pipfile.lock: got %q, want %q", got, want)
	}
}
