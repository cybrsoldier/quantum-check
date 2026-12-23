package a

import (
	"filippo.io/age"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"golang.org/x/crypto/openpgp"
)

func f() {
	openpgp.NewEntity("a", "b", "c", nil)
	age.GenerateHybridIdentity()
	schnorr.Sign(k, h)
}
