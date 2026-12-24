// Package qorkel implements the qorhub.kel.v2 structural checks, the
// canonical event digest, (scid, seq) duplicity detection, and the
// contiguous-chain linkage gate (docs/specs/v2 reference semantics).
package qorkel

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorpq"
)

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	base10    = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	digestRef = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// EventTypes is the closed event_type enum.
var EventTypes = map[string]bool{
	"inception":   true,
	"rotation":    true,
	"interaction": true,
	"recovery":    true,
}

// EnvelopeAlgorithms is the alg set accepted inside current_keys (the
// qor.dsse.v2 signature enum).
var EnvelopeAlgorithms = map[string]bool{
	"mldsa65-ed25519-sha512": true,
	"ml-dsa-65":              true,
	"ml-dsa-87":              true,
	"slh-dsa-sha2-192s":      true,
	"ed25519-strict":         true,
}

// seqInt extracts a non-negative integer seq, rejecting bools, floats,
// and negatives.
func seqInt(v any) (int64, error) {
	switch s := v.(type) {
	case int64:
		if s < 0 {
			return 0, fmt.Errorf("negative seq")
		}
		return s, nil
	case int:
		if s < 0 {
			return 0, fmt.Errorf("negative seq")
		}
		return int64(s), nil
	case float64:
		if s != float64(int64(s)) || s < 0 {
			return 0, fmt.Errorf("non-integer or negative seq")
		}
		return int64(s), nil
	case json.Number:
		n, err := s.Int64()
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid seq literal")
		}
		return n, nil
	default:
		return 0, fmt.Errorf("unsupported seq type %T", v)
	}
}

// ValidateEvent enforces the structural preconditions of one
// qorhub.kel.v2 event (no signature math). Any violation is a KelError.
type KelError struct{ Msg string }

func (e *KelError) Error() string { return "qorkel: " + e.Msg }

func kelErr(format string, args ...any) *KelError {
	return &KelError{Msg: fmt.Sprintf(format, args...)}
}

func ValidateEvent(ev map[string]any) error {
	if ev == nil {
		return kelErr("kel event must be an object")
	}
	if ev["schema"] != "qorhub.kel.v2" {
		return kelErr("schema must be qorhub.kel.v2")
	}
	eventType, _ := ev["event_type"].(string)
	if !EventTypes[eventType] {
		return kelErr("unknown event_type: %v", ev["event_type"])
	}
	seq, err := seqInt(ev["seq"])
	if err != nil {
		return kelErr("seq must be a non-negative integer")
	}
	prev, _ := ev["prev_event_sha256"].(string)
	if !sha256Hex.MatchString(prev) {
		return kelErr("prev_event_sha256 must be lowercase sha256 hex")
	}
	if eventType == "inception" {
		if seq != 0 {
			return kelErr("inception must have seq 0")
		}
		for _, c := range prev {
			if c != '0' {
				return kelErr("inception prev_event_sha256 must be zero")
			}
		}
	} else if seq == 0 {
		return kelErr("only inception may have seq 0")
	}
	scid, _ := ev["scid"].(string)
	if scid == "" {
		return kelErr("scid must be a non-empty string")
	}
	for _, field := range []string{"current_threshold", "next_threshold"} {
		value, _ := ev[field].(string)
		if !base10.MatchString(value) || value == "0" {
			return kelErr("%s must be a positive base-10 string", field)
		}
	}
	keys, ok := ev["current_keys"].([]any)
	if !ok || len(keys) == 0 {
		return kelErr("current_keys must be a non-empty array")
	}
	for _, item := range keys {
		entry, ok := item.(map[string]any)
		if !ok {
			return kelErr("current_keys entries must be objects")
		}
		alg, _ := entry["alg"].(string)
		if !EnvelopeAlgorithms[alg] {
			return kelErr("current_keys entries need a registered alg")
		}
		pub, _ := entry["pub_b64u"].(string)
		if pub == "" {
			return kelErr("current_keys entries need pub_b64u")
		}
	}
	digests, ok := ev["next_key_digests"].([]any)
	if !ok || len(digests) == 0 {
		return kelErr("next_key_digests must be a non-empty array (pre-rotation)")
	}
	for _, item := range digests {
		d, _ := item.(string)
		if !digestRef.MatchString(d) {
			return kelErr("next_key_digests entries must be sha256:<hex64>")
		}
	}
	if anchor, present := ev["anchor_policy_sha256"]; present {
		s, _ := anchor.(string)
		if !sha256Hex.MatchString(s) {
			return kelErr("anchor_policy_sha256 must be lowercase sha256 hex")
		}
	}
	return nil
}

// EventDigest returns SHA-256 over the Qor-JCS-v2 canonical form of the
// event after structural validation.
func EventDigest(ev map[string]any) ([32]byte, error) {
	if err := ValidateEvent(ev); err != nil {
		return [32]byte{}, err
	}
	canon, err := qorjcs.Canonicalize(ev)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canon), nil
}

// EventDigestHex is the lowercase-hex form of EventDigest.
func EventDigestHex(ev map[string]any) (string, error) {
	d, err := EventDigest(ev)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", d), nil
}

// DetectDuplicity reports whether any two events share (scid, seq) with
// distinct canonical digests.
func DetectDuplicity(events []map[string]any) (bool, error) {
	type scidSeq struct {
		scid string
		seq  int64
	}
	seen := map[scidSeq]string{}
	for _, ev := range events {
		digest, err := EventDigestHex(ev)
		if err != nil {
			return false, err
		}
		seq, _ := seqInt(ev["seq"])
		key := scidSeq{scid: ev["scid"].(string), seq: seq}
		if prev, ok := seen[key]; ok && prev != digest {
			return true, nil
		}
		seen[key] = digest
	}
	return false, nil
}

// CheckChain validates an ordered KEL chain: every event structurally
// valid, seq values exactly 0,1,2,... and each prev_event_sha256 equal
// to the canonical digest of its predecessor. Returns the last event's
// digest on success.
func CheckChain(events []map[string]any) ([32]byte, error) {
	var prevDigest [32]byte
	for i, ev := range events {
		if err := ValidateEvent(ev); err != nil {
			return [32]byte{}, err
		}
		seq, _ := seqInt(ev["seq"])
		if seq != int64(i) {
			return [32]byte{}, kelErr("chain seq gap at index %d (seq=%d)", i, seq)
		}
		if i > 0 {
			if ev["prev_event_sha256"] != fmt.Sprintf("%x", prevDigest) {
				return [32]byte{}, kelErr("prev_event_sha256 linkage mismatch at seq %d", seq)
			}
		}
		digest, err := EventDigest(ev)
		if err != nil {
			return [32]byte{}, err
		}
		prevDigest = digest
	}
	return prevDigest, nil
}

// SignerKeyID computes the keyid for the composite signer record helper.
func SignerKeyID(alg string, pk []byte) (string, error) {
	return qorpq.KeyThumbprint(alg, pk)
}
