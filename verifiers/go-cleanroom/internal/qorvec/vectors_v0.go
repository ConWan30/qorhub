// conformance.v0.json row evaluation (34 vectors, six kinds).
package qorvec

import (
	"encoding/hex"
	"fmt"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorv0"
)

// EvalV0 evaluates one conformance.v0.json row. The produced Result is
// compared against the row's expected {status, code, output_sha256,
// verdict} tuple.
func EvalV0(row map[string]any) (qorv0.Result, error) {
	kind := strField(row, "kind")
	switch kind {
	case "jcs_canon", "jcs_strict_bytes":
		raw, err := hex.DecodeString(strField(row, "input_hex"))
		if err != nil {
			return qorv0.Result{}, fmt.Errorf("input_hex: %w", err)
		}
		if kind == "jcs_canon" {
			return qorv0.JCSCanon(raw), nil
		}
		return qorv0.JCSStrictBytes(raw), nil
	case "key_id_check":
		return qorv0.KeyIDCheck(strField(row, "key_id")), nil
	case "verdict_map_check":
		vm := map[string]string{}
		for k, v := range asMap(row["verdict_map"]) {
			s, _ := v.(string)
			vm[k] = s
		}
		return qorv0.VerdictMapCheck(vm, int(toInt64(row["exit_code"]))), nil
	case "pin_expiry_check":
		return qorv0.PinExpiryCheck(row["now_ms"], toInt64(row["valid_until_ms"])), nil
	case "hop_role_check":
		return qorv0.HopRoleCheck(strField(row, "role")), nil
	}
	return qorv0.Result{}, fmt.Errorf("unknown kind %q", kind)
}

// ExpectV0 compares a produced Result against the row's expect block.
func ExpectV0(row map[string]any, got qorv0.Result) Outcome {
	expect := asMap(row["expected"])
	if got.Status != expectStr(expect, "status") {
		return Mismatch("status got %s want %s", got.Status, expectStr(expect, "status"))
	}
	if got.Code != expectStr(expect, "code") {
		return Mismatch("code got %s want %s", got.Code, expectStr(expect, "code"))
	}
	wantOut, hasOut := expect["output_sha256"].(string)
	if !hasOut {
		wantOut = ""
	}
	if got.OutputSHA256 != wantOut {
		return Mismatch("output_sha256 got %s want %s", got.OutputSHA256, wantOut)
	}
	wantVerdict, _ := expect["verdict"].(string)
	if got.Verdict != wantVerdict {
		return Mismatch("verdict got %q want %q", got.Verdict, wantVerdict)
	}
	return okPass()
}
