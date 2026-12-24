package qorpq

import (
	"bytes"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// slhSchemeID maps a QorHub algorithm name to the circl parameter-set ID.
func slhSchemeID(name string) (slhdsa.ID, bool) {
	switch name {
	case "slh-dsa-sha2-128s":
		return slhdsa.SHA2_128s, true
	case "slh-dsa-sha2-192s":
		return slhdsa.SHA2_192s, true
	case "slh-dsa-sha2-256s":
		return slhdsa.SHA2_256s, true
	}
	return 0, false
}

func slhPublicKey(id slhdsa.ID, pk []byte) *slhdsa.PublicKey {
	pub := &slhdsa.PublicKey{ID: id}
	if err := pub.UnmarshalBinary(pk); err != nil {
		return nil
	}
	return pub
}

func slhVerify(pub *slhdsa.PublicKey, msg, ctx, sig []byte) bool {
	return slhdsa.Verify(pub, slhdsa.NewMessage(msg), sig, ctx)
}

// deriveSLHPublicKey reproduces FIPS 205 keygen from a fixture seed of
// sk_seed || sk_prf || pk_seed (3n bytes; a trailing opt_rand block is
// ignored). circl's GenerateKey reads the three n-byte blocks in order.
func deriveSLHPublicKey(name string, seed []byte) ([]byte, error) {
	id, ok := slhSchemeID(name)
	if !ok {
		return nil, fmt.Errorf("qorpq: unknown algorithm %q", name)
	}
	pub, _, err := slhdsa.GenerateKey(bytes.NewReader(seed), id)
	if err != nil {
		return nil, fmt.Errorf("qorpq: slh keygen: %w", err)
	}
	return pub.MarshalBinary()
}
