// lounge_a2a_v1_vectors.json row evaluation (67 vectors, eight kinds).
package qorvec

import (
	"fmt"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorlounge"
)

// EvalLounge evaluates one lounge governance vector row. The produced
// verdict is a PASS/state token or a REJECT_* / error code compared
// against the row's expect field (a string or a field subset object).
func EvalLounge(row map[string]any) Outcome {
	kind := strField(row, "kind")
	expect := row["expect"]

	code := func(err error) Outcome {
		if le, ok := err.(*qorlounge.LoungeError); ok {
			return Outcome{Got: le.Code, Detail: le.Msg}
		}
		return Outcome{Got: "ERROR", Detail: fmt.Sprint(err)}
	}

	switch kind {
	case "negotiation":
		var header []string
		if h, present := row["header"]; present {
			header = asStringList(h)
		}
		got, err := qorlounge.NegotiateExtension(
			asList(row["extensions"]), asStringList(row["caller_supported"]), header)
		if err != nil {
			return code(err)
		}
		_ = got
		return okPass()

	case "policy":
		if err := qorlounge.ValidateSodPolicy(asMap(row["policy"])); err != nil {
			return code(err)
		}
		return okPass()

	case "schema":
		obj := asMap(row["object"])
		var err error
		if strField(row, "target") == "swarm_taint" {
			err = qorlounge.ValidateSwarmTaint(obj)
		} else {
			err = qorlounge.ValidateLounge(obj)
		}
		if err != nil {
			return code(err)
		}
		return okPass()

	case "sod_commit":
		_, err := qorlounge.CheckSodCommit(
			asList(row["records"]), asMap(row["policy"]), strField(row, "artifact_sha256"))
		if err != nil {
			return code(err)
		}
		return okPass()

	case "high_risk":
		res, err := qorlounge.CheckHighRiskGate(
			asMap(row["action"]), asMap(row["policy"]), asMap(row["approval"]))
		if err != nil {
			return code(err)
		}
		return Outcome{Got: res.State}

	case "taint_join":
		res, err := qorlounge.JoinSwarmTaint(asMap(row["local"]), asMap(row["incoming"]))
		if err != nil {
			return code(err)
		}
		return expectTaint(expect, "", res)

	case "taint_ingest":
		var incoming map[string]any
		if row["incoming"] != nil {
			incoming = asMap(row["incoming"])
		}
		res, err := qorlounge.IngestSwarmTaint(
			asMap(row["local"]), incoming, asStringList(row["pinned_witness_key_ids"]))
		if err != nil {
			return code(err)
		}
		disp := ""
		if e, ok := expect.(map[string]any); ok {
			disp, _ = e["disposition"].(string)
		}
		if res.Disposition != disp {
			return Mismatch("disposition got %s want %s", res.Disposition, disp)
		}
		return expectTaint(expect, "", res.Taint)

	case "hop_depth":
		err := qorlounge.CheckHopDepth(toInt64(row["previous_hop_depth"]), asMap(row["incoming"]))
		if err != nil {
			return code(err)
		}
		return okPass()
	}
	return Mismatch("unknown lounge kind %q", kind)
}

// expectTaint compares produced taint state fields (max_tier,
// allowed_readers, hop_depth) against the expect object.
func expectTaint(expect any, _ string, taint map[string]any) Outcome {
	e, ok := expect.(map[string]any)
	if !ok {
		return Mismatch("expect not an object")
	}
	if v, present := e["max_tier"]; present {
		if taint["max_tier"] != v {
			return Mismatch("max_tier got %v want %v", taint["max_tier"], v)
		}
	}
	if v, present := e["allowed_readers"]; present {
		got := asStringList(taint["allowed_readers"])
		if !equalStringSet(got, v) {
			return Mismatch("allowed_readers got %v want %v", got, v)
		}
	}
	if v, present := e["hop_depth"]; present {
		if toInt64(taint["hop_depth"]) != toInt64(v) {
			return Mismatch("hop_depth got %v want %v", taint["hop_depth"], v)
		}
	}
	return okPass()
}
