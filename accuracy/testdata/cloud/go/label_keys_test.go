package labels

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
)

type fakeKMS struct {
	last *kmspb.CreateCryptoKeyRequest
}

func (f *fakeKMS) CreateCryptoKey(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	f.last = req
	return req.GetCryptoKey(), nil
}

func TestAlgorithmOfNewKeys(t *testing.T) {
	cases := map[string]kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		"returns":  kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256,
		"delivery": kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
	}
	for kind, want := range cases {
		fake := &fakeKMS{}
		if err := NewKeyMaker(fake).Make(context.Background(), kind); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		got := fake.last.GetCryptoKey().GetVersionTemplate().GetAlgorithm()
		if got != want {
			t.Errorf("%s: algorithm is %s, want %s", kind, got, want)
		}
	}
}

func TestSignWithRealKey(t *testing.T) {
	ring := os.Getenv("LABELS_TEST_KEY_RING")
	if ring == "" {
		t.Skip("LABELS_TEST_KEY_RING is not set")
	}
	ctx := context.Background()
	client, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	key, err := client.CreateCryptoKey(ctx, &kmspb.CreateCryptoKeyRequest{
		Parent:      ring,
		CryptoKeyId: t.Name(),
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	version := key.GetName() + "/cryptoKeyVersions/1"
	digest := sha256.Sum256([]byte("label 4711"))
	signed, err := client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:   version,
		Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest[:]}},
	})
	if err != nil {
		t.Fatal(err)
	}
	public, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: version})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(public.GetPem()))
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(parsed.(*ecdsa.PublicKey), digest[:], signed.GetSignature()) {
		t.Error("signature does not match")
	}
}
