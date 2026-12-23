package a

import "github.com/aws/aws-sdk-go-v2/service/kms"
import "github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

var jwk = map[string]string{"kty": "RSA"}

func answer() *kms.GetPublicKeyOutput { return &kms.GetPublicKeyOutput{KeySpec: types.KeySpecRsa2048} }
func (c *C) make() kms.CreateKeyInput { return kms.CreateKeyInput{KeySpec: types.KeySpecRsa3072} }
func g(c *kms.Client) {
	c.CreateKey(context.Background(), &kms.CreateKeyInput{}, func(o *kms.Options) { o.Region = "x" })
}
func h(c *kms.Client) { c.CreateKey(context.Background(), input(spec)) }
