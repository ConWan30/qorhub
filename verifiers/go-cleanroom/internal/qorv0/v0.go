// Package qorv0 implements the v0.6 agent-hub contract checks from
// ideas/agent-hub-contract/SPEC-v0.6.md: strict JCS canonicalization
// with named refusal codes, canonical-bytes acceptance, the
// "ed25519:<hex64>" key-id gate, the exit-code verdict map, the
// pin-expiry clock gate, and the hop-role allowlist.
package qorv0

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
)

// Refusal codes from the v0.6 contract.
const (
	OK                       = "OK"
	BOMForbidden             = "BOM_FORBIDDEN"
	CRForbidden              = "CR_FORBIDDEN"
	DuplicateKey             = "DUPLICATE_KEY"
	FloatForbidden           = "FLOAT_FORBIDDEN"
	NegativeZeroForbidden    = "NEGATIVE_ZERO_FORBIDDEN"
	NanOrInfinityForbidden   = "NAN_OR_INFINITY_FORBIDDEN"
	IntOutOfRange            = "INT_OUT_OF_RANGE"
	JSONParseError           = "JSON_PARSE_ERROR"
	NonCanonicalBytes        = "NON_CANONICAL_BYTES"
	BadKeyID                 = "BAD_KEY_ID"
	VerdictUnmappedExit      = "VERDICT_UNMAPPED_EXIT"
	InterfacePinInvalid      = "INTERFACE_CONTRACT_PIN_INVALID"
	InterfacePinExpired      = "INTERFACE_CONTRACT_PIN_EXPIRED"
	InterfaceRoleKeyMismatch = "INTERFACE_ROLE_KEY_MISMATCH"
	ContractSchemaInvalid    = "CONTRACT_SCHEMA_INVALID"
)

// MaxDepth is the v0.6 strict-JSON nesting limit.
const MaxDepth = 32

// Result is the outcome of one v0 check: status ACCEPT or REFUSE, a
// code, an optional output digest, and an optional mapped verdict.
type Result struct {
	Status       string // "ACCEPT" or "REFUSE"
	Code         string
	OutputSHA256 string
	Verdict      string
}

func accept(out []byte) Result {
	return Result{Status: "ACCEPT", Code: OK, OutputSHA256: fmt.Sprintf("%x", sha256.Sum256(out))}
}

func refuse(code string) Result {
	return Result{Status: "REFUSE", Code: code}
}

func classCode(err error) string {
	if e, ok := err.(*qorjcs.Error); ok {
		switch e.Class {
		case qorjcs.ErrBOM:
			return BOMForbidden
		case qorjcs.ErrCR:
			return CRForbidden
		case qorjcs.ErrDuplicate:
			return DuplicateKey
		case qorjcs.ErrFloat:
			return FloatForbidden
		case qorjcs.ErrNegZero:
			return NegativeZeroForbidden
		case qorjcs.ErrConstant:
			return NanOrInfinityForbidden
		case qorjcs.ErrIntRange:
			return IntOutOfRange
		}
	}
	return JSONParseError
}

// JCSCanon strictly parses raw bytes and emits canonical form; on ACCEPT
// the output digest covers the canonical bytes.
func JCSCanon(raw []byte) Result {
	canon, err := qorjcs.ParseBytes(raw, MaxDepth)
	if err != nil {
		return refuse(classCode(err))
	}
	return accept(canon)
}

// JCSStrictBytes accepts iff the input already equals its canonical
// re-encoding; on ACCEPT the output digest covers the input bytes.
func JCSStrictBytes(raw []byte) Result {
	canon, err := qorjcs.ParseBytes(raw, MaxDepth)
	if err != nil {
		return refuse(classCode(err))
	}
	if string(canon) != string(raw) {
		return refuse(NonCanonicalBytes)
	}
	return accept(raw)
}

var keyIDPattern = regexp.MustCompile(`^ed25519:[0-9a-f]{64}$`)

// KeyIDCheck enforces the "ed25519:<64 lowercase hex>" key-id form; on
// ACCEPT the output digest covers the key-id string bytes.
func KeyIDCheck(keyID string) Result {
	if !keyIDPattern.MatchString(keyID) {
		return refuse(BadKeyID)
	}
	return accept([]byte(keyID))
}

// VerdictMapCheck maps a canonical integer exit-code string through the
// contract verdict map. Unmapped exits fail closed.
func VerdictMapCheck(verdictMap map[string]string, exitCode int) Result {
	verdict, ok := verdictMap[fmt.Sprintf("%d", exitCode)]
	if !ok {
		return refuse(VerdictUnmappedExit)
	}
	return Result{Status: "ACCEPT", Code: OK, Verdict: verdict}
}

// PinExpiryCheck enforces the pinned-clock gate: now_ms must be a
// non-negative integer within the safe range; a pin strictly past
// valid_until_ms is expired (equality is not expiry).
func PinExpiryCheck(nowMS any, validUntilMS int64) Result {
	var now int64
	switch n := nowMS.(type) {
	case json.Number:
		v, err := n.Int64()
		if err != nil {
			return refuse(InterfacePinInvalid)
		}
		now = v
	case float64:
		if n != float64(int64(n)) {
			return refuse(InterfacePinInvalid)
		}
		now = int64(n)
	case int64:
		now = n
	case int:
		now = int64(n)
	default:
		return refuse(InterfacePinInvalid)
	}
	if now < 0 || now > qorjcs.MaxInt.Int64() {
		return refuse(InterfacePinInvalid)
	}
	if now > validUntilMS {
		return refuse(InterfacePinExpired)
	}
	return Result{Status: "ACCEPT", Code: OK}
}

// RoleClasses is the v0.6 hop-role allowlist.
var RoleClasses = map[string]bool{
	"BROKER": true, "GATE": true, "RUNNER": true, "MANAGER": true,
	"TEST_AUTHOR": true, "BUILDER": true, "REVIEWER": true, "ARBITER": true,
}

// HopRoleCheck enforces the hop-role allowlist.
func HopRoleCheck(role string) Result {
	if !RoleClasses[role] {
		return refuse(InterfaceRoleKeyMismatch)
	}
	return Result{Status: "ACCEPT", Code: OK}
}
