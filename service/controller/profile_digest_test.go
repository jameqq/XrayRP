package controller

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestVlessPublicDigest(t *testing.T) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	const prefix = "mlkem768x25519plus.native."
	sum := sha256.Sum256([]byte(prefix + enc(x.PublicKey().Bytes()) + "." + enc(m.EncapsulationKey().Bytes())))
	if profilePublicDigest(prefix+"600s."+enc(x.Bytes())+"."+enc(m.Bytes())) != hex.EncodeToString(sum[:]) || profilePublicDigest(prefix+"600s.bad") != "" {
		t.Fatal("profile mismatch")
	}
}
