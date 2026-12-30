package controller

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// Compare only the public key sequence and mode, never the local decryption text.
func profilePublicDigest(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return ""
	}
	public := []string{parts[0], parts[1]}
	for _, s := range parts[3:] {
		if len(public) == 2 && len(s) < 20 {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return ""
		}
		var key []byte
		switch len(b) {
		case 32:
			priv, err := ecdh.X25519().NewPrivateKey(b)
			if err != nil {
				return ""
			}
			key = priv.PublicKey().Bytes()
		case mlkem.SeedSize:
			priv, err := mlkem.NewDecapsulationKey768(b)
			if err != nil {
				return ""
			}
			key = priv.EncapsulationKey().Bytes()
		default:
			return ""
		}
		public = append(public, base64.RawURLEncoding.EncodeToString(key))
	}
	if len(public) == 2 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(public, ".")))
	return hex.EncodeToString(sum[:])
}
