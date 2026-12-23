package secure

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// testMaster returns a master key that is the same in every run.
func testMaster(name string) []byte {
	sum := sha256.Sum256([]byte("kitefall " + name))
	return sum[:]
}

func TestBoxOpensWhatItSealed(t *testing.T) {
	for _, size := range []int{0, 16, 24, 32} {
		box, err := NewBox(testMaster("box"), Options{Purpose: "test", KeySize: size})
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		sealed, err := box.Seal([]byte("wind from the west"))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := box.Open(sealed)
		if err != nil || !bytes.Equal(plain, []byte("wind from the west")) {
			t.Errorf("size %d: got %q, %v", size, plain, err)
		}
	}
}

func TestSessionNeedsOurMethod(t *testing.T) {
	master := testMaster("session")
	key, err := SessionKey(master)
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewToken(jwt.SigningMethodHS512, key, "ada", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SessionPlayer(token, master); err == nil {
		t.Error("a token with another method was accepted")
	}
}
