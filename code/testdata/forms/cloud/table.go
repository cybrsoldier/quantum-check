package x

import "github.com/aws/aws-sdk-go-v2/service/kms"
import "github.com/aws/aws-sdk-go-v2/service/kms/types"

var specs = map[string]types.KeySpec{"rsa": types.KeySpecRsa2048, "ec": types.KeySpecEccNistP256}

func f(kind string) error {
	spec, ok := specs[kind]
	if !ok {
		return err
	}
	_, err := c.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: spec})
	return err
}

type options struct{ alg types.SigningAlgorithmSpec }

func g() {
	o := options{alg: types.SigningAlgorithmSpecRsassaPssSha256}
	a := o.alg
	c.Sign(ctx, &kms.SignInput{SigningAlgorithm: a})
}
