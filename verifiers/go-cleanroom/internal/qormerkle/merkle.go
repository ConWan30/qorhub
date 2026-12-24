// Package qormerkle implements the qor.session.v2 append-only Merkle
// transcript: RFC 6962 SHA-256 leaf/interior hashing with the 0x00/0x01
// domain tags over PAE digests — never over raw signature bytes —
// and the 64-hop seal cadence (docs/specs/v2 reference semantics).
package qormerkle

import (
	"crypto/sha256"
	"fmt"
)

// SealInterval is the mandatory session seal cadence (64 hops).
const SealInterval = 64

// LeafHash returns SHA-256(0x00 || paeSHA256) for one hop leaf whose
// input is the 32-byte digest of the hop's DSSE PAE.
func LeafHash(paeSHA256 []byte) ([32]byte, error) {
	if len(paeSHA256) != 32 {
		return [32]byte{}, fmt.Errorf("qormerkle: pae_sha256 must be 32 bytes")
	}
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(paeSHA256)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// NodeHash returns SHA-256(0x01 || left || right) for an interior node.
func NodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func mth(leaves [][32]byte) [32]byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	split := 1
	for split*2 < len(leaves) {
		split *= 2
	}
	return NodeHash(mth(leaves[:split]), mth(leaves[split:]))
}

// Root computes the RFC 6962 Merkle Tree Hash over a transcript of PAE
// digests. Each digest is first wrapped as a leaf (0x00 domain), then
// combined pairwise (0x01 domain). The empty tree hashes to
// SHA-256("") (e3b0c4...).
func Root(paeDigests [][32]byte) ([32]byte, error) {
	leaves := make([][32]byte, 0, len(paeDigests))
	for _, d := range paeDigests {
		leaf, err := LeafHash(d[:])
		if err != nil {
			return [32]byte{}, err
		}
		leaves = append(leaves, leaf)
	}
	if len(leaves) == 0 {
		return sha256.Sum256(nil), nil
	}
	return mth(leaves), nil
}

// SealDue reports whether a session seal is due: every SealInterval
// hops or on session close.
func SealDue(hopCount int64, closing bool) (bool, error) {
	if hopCount < 0 {
		return false, fmt.Errorf("qormerkle: hop_count must be non-negative")
	}
	return closing || (hopCount > 0 && hopCount%SealInterval == 0), nil
}
