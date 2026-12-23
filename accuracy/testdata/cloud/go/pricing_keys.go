// Package pricing keeps the keys of the pricing service in AWS KMS.
package pricing

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Keys talks to the key service of one region.
type Keys struct {
	client *kms.Client
	prefix string
}

func specFor(use string) (types.KeySpec, types.KeyUsageType, error) {
	switch use {
	case "quotes":
		return types.KeySpecEccNistP384, types.KeyUsageTypeSignVerify, nil
	case "webhooks":
		return types.KeySpecHmac256, types.KeyUsageTypeGenerateVerifyMac, nil
	case "tariffs":
		return types.KeySpecSymmetricDefault, types.KeyUsageTypeEncryptDecrypt, nil
	}
	return "", "", fmt.Errorf("no key type for %q", use)
}

// Create makes the key for one use and gives it a name.
func (k *Keys) Create(ctx context.Context, use string) (string, error) {
	spec, usage, err := specFor(use)
	if err != nil {
		return "", err
	}
	out, err := k.client.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: spec, KeyUsage: usage})
	if err != nil {
		return "", fmt.Errorf("create key for %s: %w", use, err)
	}
	alias := &kms.CreateAliasInput{AliasName: aws.String(k.prefix + use), TargetKeyId: out.KeyMetadata.KeyId}
	_, err = k.client.CreateAlias(ctx, alias)
	return aws.ToString(out.KeyMetadata.Arn), err
}

// SignQuote signs the digest of a quote.
func (k *Keys) SignQuote(ctx context.Context, digest []byte) ([]byte, error) {
	input := &kms.SignInput{
		KeyId: aws.String(k.prefix + "quotes"), Message: digest, MessageType: types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384,
	}
	out, err := k.client.Sign(ctx, input)
	return out.Signature, err
}

// WebhookMac makes the code in the header of a webhook.
func (k *Keys) WebhookMac(ctx context.Context, body []byte) ([]byte, error) {
	out, err := k.client.GenerateMac(ctx, &kms.GenerateMacInput{
		KeyId: aws.String(k.prefix + "webhooks"), Message: body, MacAlgorithm: types.MacAlgorithmSpecHmacSha256,
	})
	if err != nil {
		return nil, err
	}
	return out.Mac, nil
}

// SealTariff encrypts a tariff file with a fresh data key.
func (k *Keys) SealTariff(ctx context.Context, file []byte) (wrapped, sealed []byte, err error) {
	dataKey, err := k.client.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId:   aws.String(k.prefix + "tariffs"),
		KeySpec: types.DataKeySpecAes256,
	})
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(dataKey.Plaintext)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return dataKey.CiphertextBlob, aead.Seal(nonce, nonce, file, nil), nil
}
