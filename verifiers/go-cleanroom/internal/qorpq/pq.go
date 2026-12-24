// Package qorpq implements the QorHub v2 signature layer:
// docs/architecture/QORHUB_V2_STANDARD.md section 2.1 / Table 3.
//
//   - AlgorithmId registry and stable key thumbprints
//   - strict Ed25519 (canonical encodings, torsion-safe key admission)
//   - ML-DSA-44/65/87 via the Go 1.27 standard library crypto/mldsa
//   - SLH-DSA-SHA2-128s/192s/256s via cloudflare/circl sign/slhdsa
//   - RFC 10073 composite mldsa65-ed25519-sha512 (M' domain separation)
package qorpq

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"filippo.io/edwards25519"
)

// Verdict strings produced here match qor.verdict.v2 tokens.
const (
	Pass                = "PASS"
	FailSigInvalid      = "FAIL_SIG_INVALID"
	FailTorsionKey      = "FAIL_TORSION_KEY"
	FailNonCanonicalJCS = "FAIL_NON_CANONICAL_JCS"
	FailDowngradeForbid = "FAIL_DOWNGRADE_FORBIDDEN"
	FailKelDuplicity    = "FAIL_KEL_DUPLICITY"
)

// Algorithm describes one registered signature algorithm.
type Algorithm struct {
	ID     uint16
	PKLen  int
	SigLen int
}

// Algorithms is the closed registry from Standard section 2.1 Table 3:
// name -> (alg_id, pk_len, sig_len). Unknown names or ids fail closed.
var Algorithms = map[string]Algorithm{
	"ed25519-strict":         {ID: 0x0001, PKLen: 32, SigLen: 64},
	"ml-dsa-44":              {ID: 0x0101, PKLen: 1312, SigLen: 2420},
	"ml-dsa-65":              {ID: 0x0102, PKLen: 1952, SigLen: 3309},
	"ml-dsa-87":              {ID: 0x0103, PKLen: 2592, SigLen: 4627},
	"mldsa65-ed25519-sha512": {ID: 0x0201, PKLen: 1984, SigLen: 3373},
	"slh-dsa-sha2-128s":      {ID: 0x0301, PKLen: 32, SigLen: 7856},
	"slh-dsa-sha2-192s":      {ID: 0x0302, PKLen: 48, SigLen: 16224},
	"slh-dsa-sha2-256s":      {ID: 0x0303, PKLen: 64, SigLen: 29792},
}

// AlgID returns the registered uint16 id for an algorithm name.
func AlgID(name string) (uint16, bool) {
	a, ok := Algorithms[name]
	return a.ID, ok
}

// AlgName resolves a registered uint16 id back to its name.
func AlgName(id uint16) (string, bool) {
	for name, a := range Algorithms {
		if a.ID == id {
			return name, true
		}
	}
	return "", false
}

// Composite wire layout for mldsa65-ed25519-sha512:
// pk = ML-DSA-65 pk (1952B) || Ed25519 pk (32B)
// sig = ML-DSA-65 sig (3309B) || Ed25519 sig (64B) = 3373B
// seed = ML-DSA-65 seed (32B) || Ed25519 seed (32B) = 64B
const (
	MLDSA65PKLen    = 1952
	MLDSA65SigLen   = 3309
	Ed25519PKLen    = 32
	Ed25519SigLen   = 64
	CompositePKLen  = MLDSA65PKLen + Ed25519PKLen
	CompositeSigLen = MLDSA65SigLen + Ed25519SigLen
	CompositeSeedLn = 64
)

// CompositePrefix is the fixed 32-byte RFC 10073 domain prefix.
var CompositePrefix = []byte("CompositeAlgorithmSignatures2025")

// CompositeLabel is the fixed 30-byte label; it is also the FIPS 204
// context string for the ML-DSA leg of a composite signature.
var CompositeLabel = []byte("COMPSIG-MLDSA65-Ed25519-SHA512")

// MPrime builds the RFC 10073 composite message:
// Prefix(32B) || Label(30B) || len(ctx)(1B) || ctx || SHA-512(msg).
func MPrime(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("qorpq: composite context over 255 bytes")
	}
	h := sha512.Sum512(msg)
	out := make([]byte, 0, 32+30+1+len(ctx)+64)
	out = append(out, CompositePrefix...)
	out = append(out, CompositeLabel...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, h[:]...)
	return out, nil
}

// WireMPrime checks a raw M' octet string against the QorHub wire
// requirement: the context length byte MUST be zero (empty ctx on the
// wire). Returns the recovered SHA-512 message digest on success.
func WireMPrime(mp []byte) ([]byte, error) {
	if len(mp) != 32+30+1+64 {
		return nil, fmt.Errorf("qorpq: M' length %d != 127", len(mp))
	}
	if string(mp[:32]) != string(CompositePrefix) {
		return nil, fmt.Errorf("qorpq: M' prefix mismatch")
	}
	if string(mp[32:62]) != string(CompositeLabel) {
		return nil, fmt.Errorf("qorpq: M' label mismatch")
	}
	if mp[62] != 0 {
		return nil, fmt.Errorf("qorpq: M' ctx length %d != 0 (non-empty ctx forbidden on the wire)", mp[62])
	}
	return mp[63:], nil
}

// KeyThumbprint returns "qorkey:sha256:<hex>" where the digest covers
// u16_be(AlgorithmId) || public-key bytes (Table 3 keyid rule).
func KeyThumbprint(alg string, pk []byte) (string, error) {
	a, ok := Algorithms[alg]
	if !ok {
		return "", fmt.Errorf("qorpq: unknown algorithm %q", alg)
	}
	h := sha256.New()
	var idb [2]byte
	binary.BigEndian.PutUint16(idb[:], a.ID)
	h.Write(idb[:])
	h.Write(pk)
	return fmt.Sprintf("qorkey:sha256:%x", h.Sum(nil)), nil
}

// Verify checks sig over msg with optional context under the named
// algorithm, returning a qor.verdict.v2 token: Pass, FailSigInvalid, or
// FailTorsionKey. Unknown algorithms fail closed.
func Verify(alg string, pk, msg, ctx, sig []byte) string {
	switch alg {
	case "ed25519-strict":
		return VerifyEd25519Strict(pk, msg, sig)
	case "ml-dsa-44":
		return verifyMLDSA(mldsa.MLDSA44(), pk, msg, ctx, sig)
	case "ml-dsa-65":
		return verifyMLDSA(mldsa.MLDSA65(), pk, msg, ctx, sig)
	case "ml-dsa-87":
		return verifyMLDSA(mldsa.MLDSA87(), pk, msg, ctx, sig)
	case "slh-dsa-sha2-128s", "slh-dsa-sha2-192s", "slh-dsa-sha2-256s":
		return verifySLHDSA(alg, pk, msg, ctx, sig)
	case "mldsa65-ed25519-sha512":
		return VerifyComposite(pk, msg, ctx, sig)
	}
	return FailSigInvalid
}

func verifyMLDSA(params mldsa.Parameters, pk, msg, ctx, sig []byte) string {
	pub, err := mldsa.NewPublicKey(params, pk)
	if err != nil {
		return FailSigInvalid
	}
	opts := &mldsa.Options{Context: string(ctx)}
	if err := mldsa.Verify(pub, msg, sig, opts); err != nil {
		return FailSigInvalid
	}
	return Pass
}

func verifySLHDSA(name string, pk, msg, ctx, sig []byte) string {
	id, ok := slhSchemeID(name)
	if !ok {
		return FailSigInvalid
	}
	pub := slhPublicKey(id, pk)
	if pub == nil {
		return FailSigInvalid
	}
	if !slhVerify(pub, msg, ctx, sig) {
		return FailSigInvalid
	}
	return Pass
}

// VerifyEd25519Strict implements the strict Ed25519 signature check with
// torsion-safe key admission (spec section 5.4). Admission checks run on
// filippo.io/edwards25519; the equation itself is checked by the standard
// library crypto/ed25519 verifier:
//   - A (public key) must be a canonical, on-curve, non-small-order point:
//     decode failure OR non-canonical compressed encoding (re-encode
//     mismatch) OR [8]A == identity -> FAIL_TORSION_KEY.
//   - R must be a canonical on-curve compressed encoding -> FAIL_SIG_INVALID.
//   - S must be < L (canonical scalar) -> FAIL_SIG_INVALID.
//   - Equation [S]B = R + [k]A via crypto/ed25519.Verify -> FAIL_SIG_INVALID.
func VerifyEd25519Strict(pk, msg, sig []byte) string {
	if len(sig) != Ed25519SigLen {
		return FailSigInvalid
	}
	A, verdict := decodeTorsionPoint(pk, FailTorsionKey)
	if verdict != Pass {
		return verdict
	}
	// Small-order key admission: [8]A must not be the identity.
	if cofactorIdentity(A) {
		return FailTorsionKey
	}
	if _, verdict := decodeTorsionPoint(sig[:32], FailSigInvalid); verdict != Pass {
		return verdict
	}
	if _, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:]); err != nil {
		return FailSigInvalid
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
		return FailSigInvalid
	}
	return Pass
}

// CheckTorsionKeyAdmission applies the strict Ed25519 public-key
// admission gate: canonical on-curve encoding AND non-small-order.
// Returns FailTorsionKey on any violation, else Pass.
func CheckTorsionKeyAdmission(pk []byte) string {
	A, verdict := decodeTorsionPoint(pk, FailTorsionKey)
	if verdict != Pass {
		return verdict
	}
	if cofactorIdentity(A) {
		return FailTorsionKey
	}
	return Pass
}

// decodeTorsionPoint decodes a 32-byte Ed25519 point and rejects
// non-canonical encodings (y >= p or x=0 with the sign bit set) by
// re-encoding and comparing bytes.
func decodeTorsionPoint(b []byte, onFail string) (*edwards25519.Point, string) {
	if len(b) != 32 {
		return nil, onFail
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return nil, onFail
	}
	if string(p.Bytes()) != string(b) {
		return nil, onFail
	}
	return p, Pass
}

// cofactorIdentity reports whether [8]P == identity (P has order <= 8).
func cofactorIdentity(p *edwards25519.Point) bool {
	var eight [32]byte
	eight[0] = 8
	s8, _ := new(edwards25519.Scalar).SetCanonicalBytes(eight[:])
	q := new(edwards25519.Point).ScalarMult(s8, p)
	return q.Equal(edwards25519.NewIdentityPoint()) == 1
}

func concat(parts ...[]byte) []byte {
	var n int
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// VerifyComposite checks a mldsa65-ed25519-sha512 composite signature:
// M' = Prefix||Label||len(ctx)||ctx||SHA-512(msg); the ML-DSA-65 leg
// uses ctx = Label per spec section 2.1, the Ed25519 leg signs raw M'.
func VerifyComposite(pk, msg, ctx, sig []byte) string {
	if len(pk) != CompositePKLen || len(sig) != CompositeSigLen {
		return FailSigInvalid
	}
	mp, err := MPrime(msg, ctx)
	if err != nil {
		return FailSigInvalid
	}
	mlPK, edPK := pk[:MLDSA65PKLen], pk[MLDSA65PKLen:]
	mlSig, edSig := sig[:MLDSA65SigLen], sig[MLDSA65SigLen:]
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlPK)
	if err != nil {
		return FailSigInvalid
	}
	if err := mldsa.Verify(pub, mp, mlSig, &mldsa.Options{Context: string(CompositeLabel)}); err != nil {
		return FailSigInvalid
	}
	return VerifyEd25519Strict(edPK, mp, edSig)
}

// DerivePublicKey deterministically expands a private seed into the
// algorithm's public key bytes (fixture-signer contract, used only to
// re-derive expected keys from vector seeds — never for real keygen).
func DerivePublicKey(alg string, seed []byte) ([]byte, error) {
	switch alg {
	case "ed25519-strict":
		if len(seed) != 32 {
			return nil, fmt.Errorf("qorpq: ed25519 seed must be 32 bytes")
		}
		sk := ed25519.NewKeyFromSeed(seed)
		return append([]byte(nil), sk[32:]...), nil
	case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
		var params mldsa.Parameters
		switch alg {
		case "ml-dsa-44":
			params = mldsa.MLDSA44()
		case "ml-dsa-65":
			params = mldsa.MLDSA65()
		default:
			params = mldsa.MLDSA87()
		}
		sk, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), sk.PublicKey().Bytes()...), nil
	case "slh-dsa-sha2-128s", "slh-dsa-sha2-192s", "slh-dsa-sha2-256s":
		return deriveSLHPublicKey(alg, seed)
	case "mldsa65-ed25519-sha512":
		if len(seed) != CompositeSeedLn {
			return nil, fmt.Errorf("qorpq: composite seed must be %d bytes", CompositeSeedLn)
		}
		mlSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:32])
		if err != nil {
			return nil, err
		}
		edSK := ed25519.NewKeyFromSeed(seed[32:])
		pk := append([]byte(nil), mlSK.PublicKey().Bytes()...)
		pk = append(pk, edSK[32:]...)
		return pk, nil
	}
	return nil, fmt.Errorf("qorpq: unknown algorithm %q", alg)
}
