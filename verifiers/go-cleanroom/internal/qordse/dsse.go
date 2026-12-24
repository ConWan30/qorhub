// Package qordse implements the QorHub v2 DSSE profile:
// docs/architecture/QORHUB_V2_STANDARD.md section 2.2.
//
//   - DSSEv1 PAE construction over the registered payload-type list
//   - strict base64url decode (RFC 4648 sec. 5, no padding, pad-bit zero)
//   - qor.dsse.v2 envelope checks in the spec's fail-closed order
package qordse

import (
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"strconv"
)

// RegisteredPayloadTypes is the closed set from the qor.dsse.v2 schema
// enum (spec section 2.2). Any other payload type fails the PAE/type
// check as non-canonical.
var RegisteredPayloadTypes = map[string]bool{
	"application/vnd.qorhub.witness.v1+json": true,
	"application/vnd.qorhub.session.v2+json": true,
	"application/vnd.qorhub.mandate.v1+json": true,
	"application/vnd.qorhub.kel.v2+json":     true,
}

// PAE builds the DSSEv1 pre-auth encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload, with LEN
// encoded as decimal ASCII byte counts.
func PAE(payloadType string, payload []byte) ([]byte, error) {
	if !RegisteredPayloadTypes[payloadType] {
		return nil, fmt.Errorf("qordse: unregistered payload type %q", payloadType)
	}
	out := make([]byte, 0, len(payloadType)+len(payload)+32)
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out, nil
}

// CompositePrefix is the fixed 32-byte RFC 10073 / LAMPS composite
// domain-separation prefix.
var CompositePrefix = []byte("CompositeAlgorithmSignatures2025")

// CompositeLabel is the fixed 30-byte algorithm label for
// mldsa65-ed25519-sha512, and the FIPS 204 context passed to the ML-DSA
// leg on the wire.
var CompositeLabel = []byte("COMPSIG-MLDSA65-Ed25519-SHA512")

// MPrime builds the RFC 10073 composite message:
// Prefix(32B) || Label(30B) || len(ctx)(1B) || ctx || SHA-512(msg).
func MPrime(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("qordse: composite context over 255 bytes")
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

// DecodeB64URLStrict decodes an unpadded base64url string and fails on
// any alphabet violation, on '=' characters, on a length that is 1 mod 4,
// and on non-zero pad bits in the final character (strict canonical form).
func DecodeB64URLStrict(s string) ([]byte, error) {
	if len(s)%4 == 1 {
		return nil, fmt.Errorf("qordse: base64url length %d is 1 mod 4", len(s))
	}
	out := make([]byte, 0, len(s)*6/8)
	var acc uint32
	var nbits uint
	for i := 0; i < len(s); i++ {
		v, ok := b64val(s[i])
		if !ok {
			return nil, fmt.Errorf("qordse: invalid base64url character %q at offset %d", s[i], i)
		}
		acc = (acc << 6) | uint32(v)
		nbits += 6
		if nbits >= 8 {
			nbits -= 8
			out = append(out, byte(acc>>nbits))
			acc &= (1 << nbits) - 1
		}
	}
	if nbits > 0 && acc != 0 {
		return nil, fmt.Errorf("qordse: non-zero pad bits in final base64url character")
	}
	return out, nil
}

// EncodeB64URL encodes bytes as canonical unpadded base64url.
func EncodeB64URL(b []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	out := make([]byte, 0, (len(b)*8+5)/6)
	var acc uint32
	var nbits uint
	for _, c := range b {
		acc = (acc << 8) | uint32(c)
		nbits += 8
		for nbits >= 6 {
			nbits -= 6
			out = append(out, alpha[(acc>>nbits)&63])
		}
	}
	if nbits > 0 {
		out = append(out, alpha[(acc<<(6-nbits))&63])
	}
	return string(out)
}

func b64val(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '-':
		return 62, true
	case c == '_':
		return 63, true
	}
	return 0, false
}

// Envelope is the qor.dsse.v2 wire shape.
type Envelope struct {
	EnvelopeVersion string `json:"envelopeVersion"`
	PayloadType     string `json:"payloadType"`
	PayloadEncoding string `json:"payloadEncoding"`
	Payload         string `json:"payload"`
	Signatures      []struct {
		Alg   string `json:"alg"`
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// Verdict strings produced here match qor.verdict.v2 tokens.
const (
	Pass                 = "PASS"
	FailSigInvalid       = "FAIL_SIG_INVALID"
	FailTorsionKey       = "FAIL_TORSION_KEY"
	FailNonCanonicalJCS  = "FAIL_NON_CANONICAL_JCS"
	FailDowngradeForbid  = "FAIL_DOWNGRADE_FORBIDDEN"
	ChainValidUnanchored = "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"
)

// KeyResolver resolves a keyid to its algorithm and public key bytes for
// signature checks. It returns ok=false for an unpinned keyid.
type KeyResolver func(keyid string) (alg string, pk []byte, ok bool)

// SigVerifier checks one signature over the DSSE PAE. It returns one of
// the verdict constants above.
type SigVerifier func(alg string, pk, pae, sig []byte) string

// VerifyEnvelope applies the section 2.2 envelope checks in order:
// version, payload type registration, payload encoding, strict payload
// decode, signature verification over the PAE, then strict Qor-JCS-v2
// parsing of the payload. Every failure is fail-closed.
func VerifyEnvelope(envBytes []byte, keys KeyResolver, verify SigVerifier, strictJCS func([]byte) error) string {
	var env Envelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return FailSigInvalid
	}
	if env.EnvelopeVersion != "qor.dsse.v2" {
		return FailSigInvalid
	}
	if !RegisteredPayloadTypes[env.PayloadType] {
		return FailNonCanonicalJCS
	}
	if env.PayloadEncoding != "base64url" {
		return FailSigInvalid
	}
	payload, err := DecodeB64URLStrict(env.Payload)
	if err != nil {
		return FailSigInvalid
	}
	pae, err := PAE(env.PayloadType, payload)
	if err != nil {
		return FailNonCanonicalJCS
	}
	if len(env.Signatures) == 0 {
		return FailSigInvalid
	}
	for _, s := range env.Signatures {
		sig, err := DecodeB64URLStrict(s.Sig)
		if err != nil {
			return FailSigInvalid
		}
		alg, pk, ok := keys(s.KeyID)
		if !ok || alg != s.Alg {
			return FailSigInvalid
		}
		if v := verify(s.Alg, pk, pae, sig); v != Pass {
			return v
		}
	}
	if err := strictJCS(payload); err != nil {
		return FailNonCanonicalJCS
	}
	return Pass
}
