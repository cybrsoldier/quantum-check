// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// keysIn gives what the reader finds.
func keysIn(source, language string, limit int) []engine.Observation {
	found, _ := cloudKeys(context.Background(), []byte(source), language, nil, limit)
	return found
}

// keysOfSource gives what the reader finds, one short text for each.
func keysOfSource(t *testing.T, language, source string) []string {
	t.Helper()
	found := []string{}
	for _, item := range keysIn(source, language, 100) {
		text := fmt.Sprintf("%d %s", item.Line, item.Algorithm)
		if item.Algorithm == "" {
			text = fmt.Sprintf("%d open", item.Line)
		}
		for _, more := range []string{item.Parameter, item.Mode, item.Padding} {
			if more != "" {
				text += " " + more
			}
		}
		if item.Bits != 0 && !strings.Contains(item.Parameter, fmt.Sprint(item.Bits)) {
			text += fmt.Sprint(" ", item.Bits)
		}
		text += " " + item.Purpose
		switch {
		case item.Kind == engine.Inventory:
			text += " listed"
		case item.Kind == engine.Named:
			text += " named"
		case engine.NamesNewMethod(item):
			text += " new"
		case item.Result != engine.AtRisk:
			text += " " + item.Result
		}
		if want := language + "_source"; item.Source != want {
			t.Errorf("the source is %s and not %s", item.Source, want)
		}
		found = append(found, text)
	}
	return found
}

func TestCloudKeys(t *testing.T) {
	const (
		boto   = "kms = boto3.client('kms')\n"
		node   = "import { KMSClient } from '@aws-sdk/client-kms'\n"
		vault  = "from azure.keyvault.keys import KeyClient, KeyType\n"
		ring   = "from google.cloud import kms\nclient = kms.KeyManagementServiceClient()\n"
		sdk    = "import software.amazon.awssdk.services.kms.model.*;\n"
		goAWS  = "import \"github.com/aws/aws-sdk-go-v2/service/kms\"\n"
		goKeys = "import \"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys\"\n"
		rust   = "use aws_sdk_kms::Client;\n"
	)
	for _, test := range []struct {
		name, language, source string
		want                   []string
	}{
		{"AWS in Python, a signing key", "python", boto + "kms.create_key(\n    Description='x',\n    KeySpec='RSA_2048',\n    KeyUsage='SIGN_VERIFY',\n)\n", []string{"2 RSA 2048 signature"}},
		{"AWS in Python, a key for agreement", "python", boto + "kms.create_key(KeyUsage='KEY_AGREEMENT', KeySpec='ECC_NIST_P384')\n", []string{"2 ECC P-384 key_establishment"}},
		{"AWS in Python, a new key", "python", boto + "kms.create_key(KeySpec='ML_DSA_65', KeyUsage='SIGN_VERIFY')\n", []string{"2 ML-DSA 65 signature new"}},
		{"AWS in Python, the default", "python", boto + "kms.create_key(Description='x')\n", []string{"2 AES gcm 256 key_generation listed"}},
		{"AWS in Python, from outside", "python", boto + "kms.create_key(KeySpec=spec)\nkms.create_key(**settings)\n", []string{"2 open key_generation listed", "3 open key_generation listed"}},
		{"AWS in Python, signatures", "python", boto + "kms.sign(KeyId=k, Message=m, SigningAlgorithm='RSASSA_PSS_SHA_256')\nkms.verify(KeyId=k, SigningAlgorithm='ECDSA_SHA_384')\nkms.sign(KeyId=k, SigningAlgorithm='ED25519_SHA_512')\nkms.sign(KeyId=k, SigningAlgorithm='ML_DSA_SHAKE_256')\n",
			[]string{"2 RSA other signature", "3 ECC signature", "4 Ed25519 signature", "5 ML-DSA signature new"}},
		{"AWS in Python, encryption", "python", boto + "kms.encrypt(KeyId=k, Plaintext=p)\nkms.decrypt(KeyId=k, EncryptionAlgorithm='RSAES_OAEP_SHA_256', CiphertextBlob=c)\n", []string{"3 RSA oaep encryption", "2 AES gcm 256 encryption listed"}},
		{"AWS in Python, data keys", "python", boto + "kms.generate_data_key(KeyId=k, KeySpec='AES_256')\nkms.generate_data_key(KeyId=k, NumberOfBytes=32)\nkms.generate_data_key_pair(KeyId=k, KeyPairSpec='ECC_SECG_P256K1')\n",
			[]string{"2 AES 256 key_generation listed", "4 ECC secp256k1 key_generation", "3 AES key_generation listed"}},
		{"AWS in Python, the other calls", "python", boto + "kms.get_public_key(KeyId=k)\nkms.derive_shared_secret(KeyId=k, KeyAgreementAlgorithm='ECDH', PublicKey=p)\nkms.generate_mac(KeyId=k, MacAlgorithm='HMAC_SHA_256', Message=m)\n",
			[]string{"3 ECC key_establishment", "4 HMAC-SHA-256 mac listed", "2 open key_loading listed"}},
		{"AWS in Python, a client in a class", "python", "class A:\n    def __init__(self):\n        self.client = boto3.client('kms')\n    def f(self, data):\n        return self.client.encrypt(KeyId='x', Plaintext=data)\n", []string{"5 AES gcm 256 encryption listed"}},
		{"AWS in Python, a value that a function gives", "python", boto + "def spec(kind):\n    if kind == 'rsa':\n        return 'RSA_2048'\n    return 'ECC_NIST_P256'\nkms.create_key(KeySpec=spec(kind))\n",
			[]string{"4 RSA 2048 key_generation", "5 ECC P-256 key_generation", "6 open key_generation listed"}},
		{"AWS in Python, the default of a setting", "python", boto + "spec = os.environ.get('KEY_SPEC', 'RSA_3072')\nkms.create_key(KeySpec=spec)\n", []string{"2 RSA 3072 key_generation", "3 open key_generation listed"}},

		{"AWS in JavaScript, a command", "javascript", node + "client.send(new CreateKeyCommand({\n  Tags: [{ TagKey: 'a', TagValue: 'b' }],\n  KeySpec: 'ECC_NIST_P256',\n  KeyUsage: 'SIGN_VERIFY',\n}))", []string{"2 ECC P-256 signature"}},
		{"AWS in TypeScript, a choice", "typescript", node + "new CreateKeyCommand({ KeySpec: kind === 'ec' ? KeySpec.ECC_NIST_P521 : 'RSA_4096' as const })", []string{"2 ECC P-521 key_generation", "2 RSA 4096 key_generation"}},
		{"AWS in JavaScript, version 2", "javascript", "const kms = new AWS.KMS()\nconst params = {\n  KeySpec: 'RSA_2048',\n  KeyUsage: 'SIGN_VERIFY'\n}\nkms.createKey(params, (err, data) => {\n  kms.sign({ KeyId: id, SigningAlgorithm: 'RSASSA_PKCS1_V1_5_SHA_256' })\n})",
			[]string{"3 RSA 2048 signature", "7 RSA pkcs1v15 signature"}},
		{"AWS in TypeScript, the CDK", "typescript", "import * as kms from 'aws-cdk-lib/aws-kms'\nnew kms.Key(this, 'A', { keySpec: kms.KeySpec.RSA_2048, keyUsage: kms.KeyUsage.SIGN_VERIFY })\nnew kms.Key(this, 'B', { enableKeyRotation: true })", []string{"2 RSA 2048 signature", "3 AES gcm 256 key_generation listed"}},
		{"AWS in TypeScript, Pulumi", "typescript", "import * as aws from '@pulumi/aws'\nnew aws.kms.Key('a', { customerMasterKeySpec: 'ECC_NIST_P256', keyUsage: 'SIGN_VERIFY' })", []string{"2 ECC P-256 signature"}},

		{"AWS in Java, a builder", "java", sdk + "class A { void f() {\n  var r = CreateKeyRequest.builder()\n    .description(x)\n    .keySpec(KeySpec.ECC_NIST_P256)\n    .keyUsage(KeyUsageType.SIGN_VERIFY)\n    .build();\n  kms.createKey(r);\n} }", []string{"3 ECC P-256 signature"}},
		{"AWS in Java, a function", "java", sdk + "class A { void f() {\n  kms.createKey(b -> b.keySpec(\"RSA_4096\").keyUsage(KeyUsageType.KEY_AGREEMENT));\n  kms.sign(b -> b.signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256));\n} }", []string{"3 RSA 4096 key_establishment", "4 ECC signature"}},
		{"AWS in Java, a function with a block", "java", sdk + "class A { void f() {\n  kms.createKey(b -> { b.keySpec(KeySpec.RSA_2048); });\n  kms.createKey(b -> { b.keySpec(settings.spec()); });\n  kms.createKey(b -> { b.description(x); });\n" +
			"  kms.createKey(b -> {\n    b.tags(t -> { t.tagKey(x); });\n    if (x) { b.keySpec(KeySpec.ECC_NIST_P256).keyUsage(KeyUsageType.SIGN_VERIFY); }\n  });\n  kms.createKey((CreateKeyRequest.Builder b) -> { b.keySpec(KeySpec.RSA_4096); });\n  kms.sign(b -> { b.signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256); });\n} }",
			[]string{"3 RSA 2048 key_generation", "8 ECC P-256 signature", "10 RSA 4096 key_generation", "11 ECC signature", "4 open key_generation listed", "5 AES gcm 256 key_generation listed"}},
		{"AWS in Java, a function that hands on what it fills in", "java", sdk + "class A { void f() {\n  kms.createKey(b -> configure(b));\n  kms.createKey(b -> { configure(b); });\n  kms.createKey(b -> { log(x); });\n} }",
			[]string{"3 open key_generation listed", "4 open key_generation listed", "5 AES gcm 256 key_generation listed"}},
		{"AWS in Java, a block with a name of its own", "java", sdk + "class A { void f(CreateKeyRequest.Builder b) {\n  kms.createKey(b -> { b.description(x); });\n  Runnable r = () -> { kms.createKey(c -> { c.keySpec(KeySpec.RSA_2048); }); };\n} }",
			[]string{"4 RSA 2048 key_generation", "3 AES gcm 256 key_generation listed"}},
		{"AWS in Java, version 1", "java", "import com.amazonaws.services.kms.model.CreateKeyRequest;\nclass A { void f() {\n  CreateKeyRequest a = new CreateKeyRequest().withKeySpec(\"RSA_2048\").withKeyUsage(\"SIGN_VERIFY\");\n  CreateKeyRequest b = new CreateKeyRequest();\n  b.setDescription(x);\n  b.setKeySpec(KeySpec.ECC_NIST_P384.toString());\n} }", []string{"3 RSA 2048 signature", "6 ECC P-384 key_generation"}},
		{"AWS in C#", "csharp", "using Amazon.KeyManagementService;\nclass A { async Task F() {\n  await _kms.CreateKeyAsync(new CreateKeyRequest { KeySpec = KeySpec.RSA_2048, KeyUsage = KeyUsageType.SIGN_VERIFY });\n  var r = new SignRequest { KeyId = id, SigningAlgorithm = SigningAlgorithmSpec.ECDSA_SHA_384 };\n  await _kms.SignAsync(r);\n} }", []string{"3 RSA 2048 signature", "4 ECC signature"}},
		{"AWS in Go", "go", goAWS + "func f(c *kms.Client) {\n\tc.CreateKey(ctx, &kms.CreateKeyInput{\n\t\tKeySpec: types.KeySpecRsa2048,\n\t\tKeyUsage: types.KeyUsageTypeSignVerify,\n\t})\n\tin := &kms.CreateKeyInput{}\n\tin.KeySpec = types.KeySpecMlDsa87\n\tc.CreateKey(ctx, in)\n\tc.Encrypt(ctx, &kms.EncryptInput{KeyId: id, Plaintext: p})\n}",
			[]string{"3 RSA 2048 signature", "8 ML-DSA 87 signature new", "10 AES gcm 256 encryption listed"}},
		{"AWS in Go, version 1", "go", "import \"github.com/aws/aws-sdk-go/service/kms\"\nvar _ = kms.CreateKeyInput{CustomerMasterKeySpec: aws.String(\"RSA_3072\"), KeyUsage: aws.String(kms.KeyUsageTypeSignVerify)}", []string{"2 RSA 3072 signature"}},
		{"AWS in Go, a variable", "go", goAWS + "func f(c *kms.Client) {\n\tspec := types.KeySpecRsa3072\n\tif small {\n\t\tspec = types.KeySpecEccNistP256\n\t}\n\tc.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: spec})\n}", []string{"3 RSA 3072 key_generation", "5 ECC P-256 key_generation", "7 open key_generation listed"}},
		{"AWS in Rust", "rust", rust + "async fn f(client: &Client) {\n    client\n        .create_key()\n        .key_spec(KeySpec::EccNistP256)\n        .key_usage(KeyUsageType::SignVerify)\n        .send().await?;\n    client.create_key().description(\"x\").send().await?;\n    client.sign().signing_algorithm(SigningAlgorithmSpec::RsassaPkcs1V15Sha256).send().await?;\n}",
			[]string{"4 ECC P-256 signature", "9 RSA pkcs1v15 signature", "8 AES gcm 256 key_generation listed"}},
		{"AWS in PHP", "php", "<?php\nuse Aws\\Kms\\KmsClient;\n$this->kms->createKey(['KeySpec' => 'RSA_2048', 'KeyUsage' => 'SIGN_VERIFY']);\n$kms->decrypt(['CiphertextBlob' => $x]);\n", []string{"3 RSA 2048 signature", "4 AES gcm 256 encryption listed"}},
		{"AWS in C++", "c", "#include <aws/kms/KMSClient.h>\nvoid f() {\n  Aws::KMS::Model::CreateKeyRequest r;\n  r.SetKeySpec(Aws::KMS::Model::KeySpec::RSA_2048);\n  r.SetKeyUsage(Aws::KMS::Model::KeyUsageType::SIGN_VERIFY);\n  Aws::KMS::Model::SignRequest s;\n  s.WithKeyId(id).WithSigningAlgorithm(Aws::KMS::Model::SigningAlgorithmSpec::ECDSA_SHA_256);\n}", []string{"4 RSA 2048 signature", "7 ECC signature"}},

		{"Google in Python", "python", ring + "client.create_crypto_key(\n    request={\n        'parent': p,\n        'crypto_key': {'purpose': kms.CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN, 'version_template': {'algorithm': kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256}},\n    }\n)\n", []string{"3 ECC P-256 signature"}},
		{"Google in Python, an object", "python", ring + "key = {'purpose': kms.CryptoKey.CryptoKeyPurpose.ENCRYPT_DECRYPT}\nclient.create_crypto_key(request={'crypto_key': key})\nclient.asymmetric_sign(request={'name': n})\nclient.asymmetric_decrypt(request={'name': n})\nclient.encrypt(request={'name': n})\n",
			[]string{"4 AES gcm 256 key_generation listed", "5 open signature listed", "6 RSA oaep encryption", "7 AES gcm 256 encryption listed"}},
		{"Google in Python, another name", "python", ring + "Algorithm = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm\ntemplate = {'algorithm': Algorithm.RSA_SIGN_PSS_3072_SHA256}\n", []string{"4 RSA other 3072 signature"}},
		{"Google in JavaScript", "javascript", "const { KeyManagementServiceClient } = require('@google-cloud/kms')\nclient.createCryptoKey({ parent, cryptoKey: { purpose: 'ASYMMETRIC_DECRYPT', versionTemplate: { algorithm: 'RSA_DECRYPT_OAEP_2048_SHA256' } } })", []string{"2 RSA oaep 2048 key_generation"}},
		{"Google in Java", "java", "import com.google.cloud.kms.v1.*;\nclass A { void f() {\n  CryptoKey key = CryptoKey.newBuilder()\n    .setPurpose(CryptoKeyPurpose.ASYMMETRIC_SIGN)\n    .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder()\n      .setAlgorithm(CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65))\n    .build();\n  client.createCryptoKey(ring, id, key);\n} }", []string{"6 ML-DSA 65 signature new"}},
		{"Google in Go", "go", "import \"cloud.google.com/go/kms/apiv1/kmspb\"\nvar r = &kmspb.CreateCryptoKeyRequest{\n\tCryptoKey: &kmspb.CryptoKey{\n\t\tVersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},\n\t},\n}", []string{"2 RSA pkcs1v15 2048 signature"}},
		{"Google in C#", "csharp", "using Google.Cloud.Kms.V1;\nclass A { void F() {\n  var t = new CryptoKeyVersionTemplate { Algorithm = CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.RsaSignPkcs12048Sha256 };\n} }", []string{"3 RSA pkcs1v15 2048 signature"}},
		{"Google in PHP", "php", "<?php\nuse Google\\Cloud\\Kms\\V1\\CryptoKeyVersion\\CryptoKeyVersionAlgorithm;\n$t = (new CryptoKeyVersionTemplate())->setAlgorithm(CryptoKeyVersionAlgorithm::EC_SIGN_P384_SHA384);\n", []string{"3 ECC P-384 signature"}},

		{"Azure in Python", "python", vault + "client = KeyClient(u, c)\nclient.create_rsa_key('n', size=3072)\nclient.create_ec_key('n', curve='P-256K')\nclient.create_ec_key('n', curve=KeyCurveName.p_384)\nclient.create_key('n', 'RSA')\nclient.create_key('n', KeyType.ec, curve='P-256')\nclient.get_key('n')\n",
			[]string{"6 RSA key_generation", "7 ECC P-256 key_generation", "3 RSA 3072 key_generation", "4 ECC secp256k1 key_generation", "5 ECC P-384 key_generation", "8 open key_loading listed"}},
		{"Azure in Python, with a key", "python", vault + "crypto = CryptographyClient(key, c)\ncrypto.sign(SignatureAlgorithm.rs256, d)\ncrypto.encrypt(EncryptionAlgorithm.rsa1_5, d)\ncrypto.wrap_key(KeyWrapAlgorithm.aes_256, d)\ncrypto.verify(method, d, s)\n",
			[]string{"3 RSA pkcs1v15 signature", "4 RSA pkcs1v15 encryption", "5 AES 256 key_wrap listed", "6 open signature listed"}},
		{"Azure in TypeScript", "typescript", "import { KeyClient, CryptographyClient } from '@azure/keyvault-keys'\nasync function f(client: KeyClient, crypto: CryptographyClient) {\n  await client.createRsaKey('n', { keySize: 2048 })\n  await client.createEcKey('n', { curve: 'P-384' })\n  await crypto.sign('ES256', d)\n  await crypto.encrypt({ algorithm: 'RSA-OAEP', plaintext })\n}",
			[]string{"5 ECC P-256 signature", "6 RSA oaep encryption", "3 RSA 2048 key_generation", "4 ECC P-384 key_generation"}},
		{"Azure in Java", "java", "import com.azure.security.keyvault.keys.*;\nclass A { void f() {\n  keys.createRsaKey(new CreateRsaKeyOptions(\"n\").setKeySize(4096));\n  keys.createKey(\"n\", KeyType.EC);\n  crypto.sign(SignatureAlgorithm.PS256, d);\n  if (KeyType.RSA.equals(key.getKeyType())) { }\n} }",
			[]string{"4 ECC key_generation", "5 RSA other signature", "3 RSA 4096 key_generation", "6 RSA key_generation named"}},
		{"Azure in C#", "csharp", "using Azure.Security.KeyVault.Keys;\nclass A { void F(KeyClient client) {\n  client.CreateRsaKey(new CreateRsaKeyOptions(\"n\") { KeySize = 2048 });\n  client.CreateEcKey(new CreateEcKeyOptions(\"n\") { CurveName = KeyCurveName.P521 });\n  client.CreateKey(\"n\", KeyType.Rsa);\n} }",
			[]string{"5 RSA key_generation", "3 RSA 2048 key_generation", "4 ECC P-521 key_generation"}},
		{"Azure in Go", "go", goKeys + "func f(c *azkeys.Client) {\n\tc.CreateKey(ctx, \"n\", azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyTypeRSA), KeySize: to.Ptr(int32(2048))}, nil)\n\tc.Sign(ctx, \"n\", \"\", azkeys.SignParameters{Algorithm: to.Ptr(azkeys.SignatureAlgorithmES384)}, nil)\n\tc.WrapKey(ctx, \"n\", \"\", azkeys.KeyOperationParameters{Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256)}, nil)\n}",
			[]string{"3 RSA 2048 key_generation", "4 ECC P-384 signature", "5 RSA oaep encryption"}},
		{"Azure in Rust", "rust", "use azure_security_keyvault_keys::KeyClient;\nfn f() {\n    let a = CreateKeyParameters { kty: Some(KeyType::Ec), curve: Some(CurveName::P256), ..Default::default() };\n}", []string{"3 ECC P-256 key_generation"}},
	} {
		if got := keysOfSource(t, test.language, test.source); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

// What is only named, compared or declared is no key.
func TestNoCloudKeys(t *testing.T) {
	const node = "import { KMSClient } from '@aws-sdk/client-kms'\n"
	for _, test := range []struct {
		name, language, source string
		want                   []string
	}{
		{"a list and a comparison", "typescript", node + "const allowed = ['RSA_2048', 'ECC_NIST_P256']\nif (key.KeySpec === 'RSA_4096') { }\nexpect(key.KeySpec).toBe('RSA_3072')", []string{"2 RSA 2048 key_generation named", "2 ECC P-256 key_generation named", "3 RSA 4096 key_generation named", "4 RSA 3072 key_generation named"}},
		{"a type", "typescript", node + "interface Options { KeySpec: 'RSA_2048' }\ntype Spec = 'ECC_NIST_P384' | 'RSA_4096'\ntype More = { SigningAlgorithm: 'ECDSA_SHA_256' }", []string{"2 RSA 2048 key_generation named", "3 ECC P-384 key_generation named", "3 RSA 4096 key_generation named", "4 ECC signature named"}},
		{"a tag", "python", "kms = boto3.client('kms')\nkms.tag_resource(Tags=[{'TagKey': 'type', 'TagValue': 'RSA_2048'}])\n", []string{"2 RSA 2048 key_generation named"}},
		{"a text with more in it", "javascript", node + "log.info('made an RSA_2048 key')\nthrow new Error('KeySpec: RSA_2048')", nil},
		{"a case of a switch", "go", "import \"github.com/aws/aws-sdk-go-v2/service/kms/types\"\nfunc f() {\n\tswitch k.KeySpec {\n\tcase types.KeySpecRsa2048:\n\t}\n}", []string{"4 RSA 2048 key_generation named"}},
		{"calls that use no key", "python", "kms = boto3.client('kms')\nkms.describe_key(KeyId=k)\nkms.create_alias(AliasName='alias/rsa', TargetKeyId=k)\nkms.schedule_key_deletion(KeyId=k)\ns3.put_object(ServerSideEncryption='aws:kms')\n", nil},
		{"the KeySpec of Java", "java", "import software.amazon.awssdk.services.kms.KmsClient;\nimport java.security.spec.KeySpec;\nclass A { void f() {\n  KeySpec keySpec = new PBEKeySpec(password, salt, 1000, 256);\n  factory.generateSecret(keySpec);\n} }", nil},
		{"a class of the program itself", "java", "import software.amazon.awssdk.services.kms.KmsClient;\nclass A { SignRequest f(HttpRequest r) { return new SignRequest(r); } }", nil},
		{"other clients", "python", "kms = boto3.client('kms')\nbox.encrypt(data)\nclient.sign(document)\nself.sign(x)\n", nil},
		{"settings with the same names", "typescript", node + "const page = { size: 256, purpose: 'MAC', algorithm: 'fast', curve: 'P-256', keyType: 'RSA' }", nil},
		{"a file without these services", "typescript", "const spec = { KeySpec: 'RSA_2048', SigningAlgorithm: 'ECDSA_SHA_256' }", nil},
		{"a comment", "python", "# kms.create_key(KeySpec='RSA_2048')\nkms = 1\n", nil},
	} {
		if got := keysOfSource(t, test.language, test.source); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

// Code and Terraform say the same about the same key.
func TestCloudKeysAsInTerraform(t *testing.T) {
	compare := func(name string, found []configuredFinding, items []engine.Observation) {
		t.Helper()
		if len(items) != 1 {
			t.Errorf("%s: got %d findings", name, len(items))
			return
		}
		got := items[0]
		if found == nil {
			if got.Kind != engine.Inventory {
				t.Errorf("%s counts in code and not in Terraform", name)
			}
			return
		}
		want := found[0].observation("", got.Line)
		if got.Algorithm != want.Algorithm || got.Parameter != want.Parameter || got.Bits != want.Bits || got.Purpose != want.Purpose || got.Result != want.Result || got.Variant != want.Variant || got.Padding != want.Padding {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
	for _, name := range strings.Fields(awsKeySpecs + " SYMMETRIC_DEFAULT HMAC_224 HMAC_256 HMAC_384 HMAC_512") {
		for usage, use := range map[string]string{"": "", "SIGN_VERIFY": "signature", "KEY_AGREEMENT": "key_establishment"} {
			source := "boto3.client('kms').create_key(KeySpec='" + name + "', KeyUsage='" + usage + "')\n"
			compare(name+" "+usage, awsKey(name, use), keysIn(source, "python", 100))
		}
	}
	for _, name := range strings.Fields(googleAlgorithms) {
		source := "from google.cloud import kms\nt = kms.CryptoKeyVersionTemplate(algorithm='" + name + "')\n"
		compare(name, googleKey(name), keysIn(source, "python", 100))
	}
}

// All names are read in the forms of the libraries, and none is an empty rule.
func TestCloudNames(t *testing.T) {
	for kind, names := range cloudNames {
		for name, of := range names {
			if of.kind != kind || name != cloudWord(name) {
				t.Errorf("%s is not in its place", name)
			}
			if kind != awsUsage && kind != googlePurpose && kind != azureCurve && (of.rule.algorithm == "" || of.rule.reason == "" || of.rule.purpose == "") {
				t.Errorf("%s has an incomplete rule: %+v", name, of.rule)
			}
		}
	}
	for service, calls := range cloudCalls {
		for name, call := range calls {
			if name != cloudWord(name) || call.rule.reason == "" || call.takes != noCloudKind && call.takes.cloud() != service {
				t.Errorf("the call %s is not complete: %+v", name, call)
			}
		}
	}
	for kind, forms := range map[cloudKind][2]string{
		awsSpec: {"ECC_SECG_P256K1", "EccSecgP256K1"}, awsSigning: {"RSASSA_PKCS1_V1_5_SHA_256", "RsassaPkcs1V15Sha256"},
		googleAlgorithm: {"RSA_SIGN_PKCS1_2048_SHA256", "RsaSignPkcs12048Sha256"}, azureEncryption: {"RSA-OAEP-256", "rsa_oaep_256"},
	} {
		if one, other := cloudNames[kind][cloudWord(forms[0])], cloudNames[kind][cloudWord(forms[1])]; one.rule.algorithm == "" || one != other {
			t.Errorf("%s and %s are not the same", forms[0], forms[1])
		}
	}
}

// A key is one finding in a whole scan, with its risk and what to use in its
// place. What is listed changes no exit code.
func TestCloudKeysCount(t *testing.T) {
	run := scanned(t, "keys.py", "import boto3\n\nSPEC = 'RSA_2048'\nkms = boto3.client('kms')\nkms.create_key(KeySpec=SPEC, KeyUsage='SIGN_VERIFY')\nkms.encrypt(KeyId='a', Plaintext=b'x')\n", Defaults())
	if run.Status(true) != 1 || run.Status(false) != 0 {
		t.Errorf("the exit codes are %d and %d", run.Status(true), run.Status(false))
	}
	counted := 0
	for _, item := range run.Observations {
		if item.Result != engine.AtRisk {
			continue
		}
		counted++
		if item.Line != 5 || item.Bits != 2048 || !engine.Signs(item) || !slices.Equal(item.Risks, []string{engine.Quantum}) || !strings.Contains(engine.Replacement(item), "ML-DSA") {
			t.Errorf("got %+v with the advice %q", item, engine.Replacement(item))
		}
	}
	if counted != 1 {
		t.Errorf("the key is there %d times", counted)
	}
	run = scanned(t, "crypto.ts", "import { CryptographyClient } from '@azure/keyvault-keys'\nconst crypto = new CryptographyClient(key, credential)\nawait crypto.encrypt({ algorithm: 'RSA-OAEP', plaintext })\nawait crypto.sign('ES256', digest)\n", Defaults())
	if len(run.Observations) != 2 {
		t.Errorf("got %+v", run.Observations)
	}
	run = scanned(t, "quiet.py", "import boto3\nkms = boto3.client('kms')\nkms.create_key(Description='x')\nkms.get_public_key(KeyId='a')\nif spec == 'RSA_2048':\n    pass\n", Defaults())
	if run.Status(true) != 0 {
		t.Errorf("the exit code is %d: %+v", run.Status(true), run.Observations)
	}
}

// More keys than the limit end the reading, and the scan says so.
func TestCloudKeysLimit(t *testing.T) {
	source := "kms = boto3.client('kms')\n" + strings.Repeat("kms.create_key(KeySpec='RSA_2048')\nkms.encrypt(KeyId=k)\nx = ['RSA_4096']\n", 1000)
	if got := len(keysIn(source, "python", 10)); got < 11 || got > 40 {
		t.Errorf("with a limit of 10 there are %d", got)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if got, _ := cloudKeys(ctx, []byte(source), "python", nil, 10); got != nil {
		t.Errorf("after the end there are %d", len(got))
	}
}

// Very long and broken input ends soon.
func TestCloudKeysHostileInput(t *testing.T) {
	// Work that grows with the square of the size takes 16 times longer for a
	// file of 1 MB: 20 seconds. All of these take a few hundredths of a second.
	const size, limit = 1 << 18, timeFactor * 1250 * time.Millisecond
	for name, part := range map[string]string{
		"keys": "KeySpec:", "keys in brackets": "{KeySpec:(", "calls": "kms.createKey(", "requests": "new CreateKeyCommand({", "values": "'RSA_2048',", "settings": "{KeySpec:'RSA_2048'},",
		"open brackets": "[", "chains": ".keySpec(KeySpec.RSA_2048)", "names": "a.KeySpec=KeySpec.RSA_2048;", "objects": "x={KeySpec:y};kms.createKey(x);", "long names": "KeySpecKeySpecKeySpec", "words": "kms ",
		"types": "new ARequest();", "clients": "Client;", "keys of Pulumi": "new kms.CryptoKey(1);", "usages": "KeyUsage:'SIGN_VERIFY',", "arms": "{KeySpec::Rsa2048}=>", "blocks": "){", "given": "a={b:'RSA_2048'};", "links": "a", "passed": "f(some_key_spec,", "pairs": "a, b := c[d]\n", "return types": "(): A<{", "declarations": "SignRequest a(b,",
	} {
		source := "aws kms azkeys google {" + strings.Repeat(part, size/len(part))
		if name == "links" {
			var chain strings.Builder
			for i := 0; chain.Len() < size; i++ {
				fmt.Fprintf(&chain, "a%d = a%d; ", i, i+1)
			}
			source = "aws kms KeySpec: a0; " + chain.String()
		}
		if name == "usages" {
			source = "aws kms {" + strings.Repeat("KeySpec:'HMAC_224',", size/40) + strings.Repeat(part, size/50)
		}
		for _, language := range []string{"javascript", "java", "python", "c", "go", "rust", "php", "csharp"} {
			took := limit + 1
			for try := 0; took > limit && try < 3; try++ { // The computer can be busy.
				start := time.Now()
				cloudKeys(context.Background(), []byte(source), language, nil, 10000)
				took = time.Since(start)
			}
			if took > limit {
				t.Errorf("%s in %s took %v", name, language, took)
			}
		}
	}
}

// In Kotlin the settings of a call stand in a block, and it is their name.
func TestCloudKeysInKotlinBlocks(t *testing.T) {
	const source = `import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.KeySpec

fun make(kms: KmsClient) {
    kms.createKey { it.keySpec(KeySpec.RSA_2048) }
    kms.createKey { b -> b.keySpec(KeySpec.RSA_4096).keyUsage("SIGN_VERIFY") }
    kms.createKey {
        it.description("orders")
        it.keySpec(KeySpec.ECC_NIST_P384)
    }
    kms.createKey { configure(it) }
}
`
	want := []string{"11 INVENTORY key_generation unknown", "5 INFERRED RSA 2048 key_generation at_risk", "6 INFERRED RSA 4096 signature at_risk", "9 INFERRED ECC P-384 384 key_generation at_risk"}
	if got := everything(t, "Keys.kt", source); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The library of AWS for Kotlin has the settings in the block without a name
// before them.
func TestCloudKeysInTheKotlinLibrary(t *testing.T) {
	const head = `import aws.sdk.kotlin.services.kms.KmsClient
import aws.sdk.kotlin.services.kms.createKey
import aws.sdk.kotlin.services.kms.model.*
suspend fun make(kms: KmsClient, spec: KeySpec, big: Boolean) {
`
	const rsa, unknown, aes = "INFERRED RSA 2048 key_generation at_risk", "INVENTORY key_generation unknown", "INVENTORY AES 256 gcm key_generation unknown"
	for _, test := range []struct {
		name, body string
		want       []string
	}{
		{"one setting", "kms.createKey {\nkeySpec = KeySpec.Rsa2048\n}", []string{"6 " + rsa}},
		{"on one line", "kms.createKey { keySpec = KeySpec.Rsa2048 }", []string{"5 " + rsa}},
		{"with this", "kms.createKey { this.keySpec = KeySpec.Rsa2048 }", []string{"5 " + rsa}},
		{"several settings", "kms.createKey {\ndescription = \"orders\"\nkeyUsage = KeyUsageType.SignVerify\nkeySpec = KeySpec.EccNistP256\n}", []string{"8 INFERRED ECC P-256 256 signature at_risk"}},
		{"one of two", "kms.createKey {\nif (big) { keySpec = KeySpec.Rsa4096 } else { keySpec = KeySpec.EccNistP384 }\n}", []string{"6 INFERRED ECC P-384 384 key_generation at_risk", "6 INFERRED RSA 4096 key_generation at_risk"}},
		{"from elsewhere", "kms.createKey { keySpec = spec }", []string{"5 " + unknown}},
		{"in another function", "kms.createKey { configure(this) }\nkms.createKey { configure() }", []string{"5 " + unknown, "6 " + unknown}},
		{"no setting", "kms.createKey { }\nkms.createKey { description = \"orders\" }", []string{"5 " + aes, "6 " + aes}},
		{"a variable after it", "kms.createKey { description = \"orders\" }\nvar keySpec = KeySpec.Rsa2048", []string{"5 " + aes, "6 NAMED RSA 2048 key_generation unknown"}},
		{"a request", "kms.createKey(CreateKeyRequest { keySpec = KeySpec.Rsa2048 })", []string{"5 " + rsa}},
		{"a request before it", "val request = CreateKeyRequest {\nkeySpec = KeySpec.Rsa2048\n}\nkms.createKey(request)", []string{"6 " + rsa}},
		{"a signature", "kms.sign {\nkeyId = \"orders\"\nsigningAlgorithm = SigningAlgorithmSpec.EcdsaSha256\n}", []string{"7 INFERRED ECC signature at_risk"}},
	} {
		if got := everything(t, "Keys.kt", head+test.body+"\n}\n"); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}
