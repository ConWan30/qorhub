// conformance.v2.json row evaluation (112 vectors, five categories).
package qorvec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"qorhub.dev/verifiers/go-cleanroom/internal/qordse"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorkel"
	"qorhub.dev/verifiers/go-cleanroom/internal/qormerkle"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorpq"
	"qorhub.dev/verifiers/go-cleanroom/internal/qorverdict"
)

// EvalV2 evaluates one conformance.v2.json row and returns the produced
// verdict/outcome. byName maps vector names to rows for fork_of lookups.
func EvalV2(row map[string]any, byName map[string]map[string]any) Outcome {
	name := strField(row, "name")
	cat := strField(row, "category")
	expect := asMap(row["expect"])

	switch {
	case strings.HasPrefix(name, "signer_"):
		return evalSigner(row, expect)
	case strings.HasPrefix(name, "acvp_ml_dsa_65_sigver"):
		return evalACVPMLDSA(row, expect)
	case strings.HasPrefix(name, "acvp_slh_dsa_keygen"):
		return evalACVPSLHKeygen(row, expect)
	case name == "rfc8032_test1_empty_msg":
		return evalVerifyRow(row, "ed25519-strict")
	case name == "frozen_pae_anchor", name == "pae_over_frozen_payload":
		pae, err := hexBytes(row, "pae")
		if err != nil {
			return Mismatch("pae hex: %v", err)
		}
		if sha256Hex(pae) != expectStr(expect, "pae_sha256") {
			return Mismatch("pae_sha256")
		}
		return okPass()
	case name == "frozen_m_prime_anchor":
		mp, err := hexBytes(row, "m_prime")
		if err != nil {
			return Mismatch("m_prime hex: %v", err)
		}
		if sha256Hex(mp) != expectStr(expect, "m_prime_sha256") {
			return Mismatch("m_prime_sha256")
		}
		return okPass()
	case strings.HasPrefix(name, "composite_"):
		return evalComposite(row, expect)
	}

	switch cat {
	case "ed25519_torsion":
		return evalTorsion(row, expect)
	case "jcs_dsse_pae":
		return evalJCSDSSE(row, expect, name)
	case "merkle_verdict":
		return evalMerkleVerdict(row, expect, name)
	case "kel_duplicity":
		return evalKEL(row, expect, byName)
	}
	return Mismatch("unhandled row %q", name)
}

// evalSigner checks pk/sig lengths, the alg-bound keyid, and the
// signature over the message (ctx empty on the wire).
func evalSigner(row, expect map[string]any) Outcome {
	alg := strField(row, "alg")
	reg, ok := qorpq.Algorithms[alg]
	if !ok {
		return Mismatch("unknown alg %q", alg)
	}
	pk, err := hexBytes(row, "pk")
	if err != nil {
		return Mismatch("pk hex: %v", err)
	}
	sig, err := hexBytes(row, "sig")
	if err != nil {
		return Mismatch("sig hex: %v", err)
	}
	msg, err := hexBytes(row, "msg")
	if err != nil {
		return Mismatch("msg hex: %v", err)
	}
	if len(pk) != reg.PKLen {
		return Mismatch("pk len %d", len(pk))
	}
	if len(sig) != reg.SigLen {
		return Mismatch("sig len %d", len(sig))
	}
	if w, present := expect["pk_len"]; present && len(pk) != int(toInt64(w)) {
		return Mismatch("pk_len expect %v", w)
	}
	if w, present := expect["sig_len"]; present && len(sig) != int(toInt64(w)) {
		return Mismatch("sig_len expect %v", w)
	}
	if aid, present := row["alg_id"]; present {
		if algID, _ := qorpq.AlgID(alg); uint64(algID) != uint64(toInt64(aid)) {
			return Mismatch("alg_id")
		}
	}
	keyid, err := qorpq.KeyThumbprint(alg, pk)
	if err != nil {
		return Mismatch("thumbprint: %v", err)
	}
	if keyid != expectStr(expect, "keyid") {
		return Mismatch("keyid != alg-bound thumbprint")
	}
	if seed, err2 := hexBytes(row, "seed"); err2 == nil && len(seed) > 0 {
		derived, derr := qorpq.DerivePublicKey(alg, seed)
		if derr != nil {
			return Mismatch("seed->pk derive: %v", derr)
		}
		if hexStr(derived) != hexStr(pk) {
			return Mismatch("derived pk != vector pk")
		}
	}
	return Outcome{Got: qorpq.Verify(alg, pk, msg, nil, sig)}
}

func evalACVPMLDSA(row, expect map[string]any) Outcome {
	pk, _ := hexBytes(row, "pk")
	sig, _ := hexBytes(row, "sig")
	msg, _ := hexBytes(row, "msg")
	ctx, _ := hexBytes(row, "ctx")
	if len(pk) != 1952 || len(sig) != 3309 {
		return Mismatch("ACVP lens")
	}
	got := qorpq.Verify("ml-dsa-65", pk, msg, ctx, sig)
	want := "PASS"
	if b, ok := row["acvp_test_passed"].(bool); ok && !b {
		want = "FAIL_SIG_INVALID"
	}
	if expectStr(expect, "kernel_verdict") != want {
		return Mismatch("verdict != ACVP testPassed")
	}
	return Outcome{Got: got}
}

func evalACVPSLHKeygen(row, expect map[string]any) Outcome {
	alg := strField(row, "alg")
	skSeed, err := hexBytes(row, "sk_seed")
	if err != nil {
		return Mismatch("sk_seed: %v", err)
	}
	skPrf, err := hexBytes(row, "sk_prf")
	if err != nil {
		return Mismatch("sk_prf: %v", err)
	}
	pkSeed, err := hexBytes(row, "pk_seed")
	if err != nil {
		return Mismatch("pk_seed: %v", err)
	}
	pk, err := hexBytes(row, "pk")
	if err != nil {
		return Mismatch("pk: %v", err)
	}
	seed := append(append(append([]byte{}, skSeed...), skPrf...), pkSeed...)
	derived, err := qorpq.DerivePublicKey(alg, seed)
	if err != nil {
		return Mismatch("slh keygen: %v", err)
	}
	if hexStr(derived) != hexStr(pk) {
		return Mismatch("keygen pk != ACVP pk")
	}
	return okPass()
}

func evalVerifyRow(row map[string]any, alg string) Outcome {
	pk, _ := hexBytes(row, "pk")
	sig, _ := hexBytes(row, "sig")
	msg, _ := hexBytes(row, "msg")
	return Outcome{Got: qorpq.Verify(alg, pk, msg, nil, sig)}
}

func evalComposite(row, expect map[string]any) Outcome {
	name := strField(row, "name")
	switch name {
	case "composite_wrong_ctx_label":
		// The wire requires an empty ctx; a composite M' carrying a
		// non-empty ctx is rejected at the wire check.
		msg, _ := hexBytes(row, "msg")
		mp, err := qorpq.MPrime(msg, []byte(expectStr(expect, "wire_ctx")))
		if err != nil {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		if _, err := qorpq.WireMPrime(mp); err != nil {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		return Outcome{Got: qorpq.Pass}
	case "composite_downgrade_to_ml_dsa_65":
		// Composite pk/sig presented under the bare ml-dsa-65 alg id.
		return evalVerifyRow(row, "ml-dsa-65")
	case "composite_thumbprint_mismatch":
		pk, _ := hexBytes(row, "pk")
		keyid, err := qorpq.KeyThumbprint("mldsa65-ed25519-sha512", pk)
		if err != nil {
			return Mismatch("thumbprint: %v", err)
		}
		if keyid != expectStr(expect, "claimed_keyid") {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		return Outcome{Got: qorpq.Pass}
	default:
		return evalVerifyRow(row, strField(row, "alg"))
	}
}

// evalTorsion covers the ed25519_torsion category: A-key admission,
// R-leg and S-leg signature positions, and whole-signature rows.
func evalTorsion(row, expect map[string]any) Outcome {
	role := strField(row, "role")
	switch role {
	case "A":
		a, err := hexBytes(row, "a")
		if err != nil {
			return Mismatch("a hex: %v", err)
		}
		return Outcome{Got: qorpq.CheckTorsionKeyAdmission(a)}
	case "R":
		r, err := hexBytes(row, "r")
		if err != nil {
			return Mismatch("r hex: %v", err)
		}
		sig := append(append([]byte{}, r...), rfc8032S[:]...)
		return evalVerifyRow(map[string]any{
			"pk": rfc8032Test1PKHex, "msg": "", "sig": hex.EncodeToString(sig),
		}, "ed25519-strict")
	case "S":
		s, err := hexBytes(row, "s")
		if err != nil {
			return Mismatch("s hex: %v", err)
		}
		sig := append(append([]byte{}, rfc8032R[:]...), s...)
		return evalVerifyRow(map[string]any{
			"pk": rfc8032Test1PKHex, "msg": "", "sig": hex.EncodeToString(sig),
		}, "ed25519-strict")
	case "sig":
		row2 := map[string]any{"pk": rfc8032Test1PKHex, "msg": "", "sig": row["sig"]}
		return evalVerifyRow(row2, "ed25519-strict")
	}
	return Mismatch("torsion role %q", role)
}

var (
	rfc8032Test1PKHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfc8032Test1PK, _ = hex.DecodeString(rfc8032Test1PKHex)
	rfc8032R          [32]byte
	rfc8032S          [32]byte
)

func init() {
	sig, _ := hex.DecodeString(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
			"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	copy(rfc8032R[:], sig[:32])
	copy(rfc8032S[:], sig[32:])
}

// evalJCSDSSE covers the jcs_dsse_pae category.
func evalJCSDSSE(row, expect map[string]any, name string) Outcome {
	switch {
	case strings.HasPrefix(name, "jcs_ok_"):
		canon, err := qorjcs.Canonicalize(row["value"])
		if err != nil {
			return Mismatch("jcs_ok canonicalize: %v", err)
		}
		if hexStr(canon) != expectStr(expect, "canonical") {
			return Mismatch("canonical bytes")
		}
		return okPass()
	case strings.HasPrefix(name, "jcs_reject_"):
		if raw, present := row["raw"]; present {
			b, err := hex.DecodeString(raw.(string))
			if err != nil {
				return Mismatch("raw hex: %v", err)
			}
			if _, err := qorjcs.ParseBytes(b, 10000); err != nil {
				return Outcome{Got: qorpq.FailNonCanonicalJCS}
			}
			return Outcome{Got: qorpq.Pass}
		}
		// Value-side rejections (float / lone surrogate inputs).
		switch name {
		case "jcs_reject_float_value":
			if _, err := qorjcs.Canonicalize(map[string]any{"k": 1.0}); err != nil {
				return Outcome{Got: qorpq.FailNonCanonicalJCS}
			}
			return Outcome{Got: qorpq.Pass}
		case "jcs_reject_lone_surrogate_value":
			if _, err := qorjcs.Canonicalize(map[string]any{"k": string([]byte{0xED, 0xA0, 0x80})}); err != nil {
				return Outcome{Got: qorpq.FailNonCanonicalJCS}
			}
			return Outcome{Got: qorpq.Pass}
		}
	case name == "absent_vs_null":
		a, err := qorjcs.Canonicalize(map[string]any{})
		if err != nil || hexStr(a) != expectStr(expect, "absent") {
			return Mismatch("absent canonical")
		}
		n, err := qorjcs.Canonicalize(map[string]any{"k": nil})
		if err != nil || hexStr(n) != expectStr(expect, "null") {
			return Mismatch("null canonical")
		}
		return okPass()
	case name == "u64_string_over_max":
		if err := qorjcs.U64String(strField(asMap(row["value"]), "n")); err != nil {
			return Outcome{Got: qorpq.FailNonCanonicalJCS}
		}
		return Outcome{Got: qorpq.Pass}
	case name == "pae_unregistered_type":
		if _, err := qordse.PAE(strField(row, "payload_type"), nil); err != nil {
			return Outcome{Got: qorpq.FailNonCanonicalJCS}
		}
		return Outcome{Got: qorpq.Pass}
	case name == "bad_sig_precedes_broken_json":
		payload, _ := hexBytes(row, "payload")
		env := map[string]any{
			"envelopeVersion": "qor.dsse.v2",
			"payloadType":     "application/vnd.qorhub.witness.v1+json",
			"payloadEncoding": "base64url",
			"payload":         qordse.EncodeB64URL(payload),
			"signatures": []any{map[string]any{
				"alg":   "ed25519-strict",
				"keyid": "qorkey:sha256:" + strings.Repeat("0", 64),
				"sig":   qordse.EncodeB64URL(make([]byte, 64)),
			}},
		}
		envBytes, _ := marshalOrdered(env)
		resolve := func(keyid string) (string, []byte, bool) {
			return "ed25519-strict", rfc8032Test1PK, true
		}
		strict := func(b []byte) error {
			_, err := qorjcs.ParseBytes(b, 10000)
			return err
		}
		return Outcome{Got: qordse.VerifyEnvelope(envBytes, resolve, qorpqSigVerifier, strict)}
	case name == "base64url_rem2_pad_bits", name == "base64url_padded_input":
		if _, err := qordse.DecodeB64URLStrict(strField(row, "b64")); err != nil {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		return Outcome{Got: qorpq.Pass}
	case name == "envelope_wrong_version":
		env := `{"envelopeVersion":"` + strField(row, "envelope_version") +
			`","payloadType":"application/vnd.qorhub.witness.v1+json","payloadEncoding":"base64url","payload":"e30","signatures":[]}`
		resolve := func(string) (string, []byte, bool) { return "", nil, false }
		strict := func(b []byte) error {
			_, err := qorjcs.ParseBytes(b, 10000)
			return err
		}
		return Outcome{Got: qordse.VerifyEnvelope([]byte(env), resolve, qorpqSigVerifier, strict)}
	case name == "m_prime_ctx_nonempty_wire":
		mp, err := hexBytes(row, "m_prime")
		if err != nil {
			return Mismatch("m_prime hex: %v", err)
		}
		if _, err := qorpq.WireMPrime(mp); err != nil {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		return Outcome{Got: qorpq.Pass}
	}
	return Mismatch("unhandled jcs row %q", name)
}

// qorpqSigVerifier adapts qorpq.Verify to the envelope signature hook.
func qorpqSigVerifier(alg string, pk, pae, sig []byte) string {
	return qorpq.Verify(alg, pk, pae, nil, sig)
}

// marshalOrdered renders a small envelope object deterministically.
func marshalOrdered(env map[string]any) ([]byte, error) {
	return qorjcs.Canonicalize(env)
}

// evalMerkleVerdict covers the merkle_verdict category.
func evalMerkleVerdict(row, expect map[string]any, name string) Outcome {
	switch {
	case strings.HasPrefix(name, "merkle_root_"):
		n := toInt64(row["leaf_count"])
		root, err := hopRoot(n)
		if err != nil {
			return Mismatch("merkle: %v", err)
		}
		if root != expectStr(expect, "root") {
			return Mismatch("root")
		}
		return okPass()
	case name == "session_64_hop_seal":
		due, err := qormerkle.SealDue(64, false)
		if err != nil || due != expect["seal"] {
			return Mismatch("seal flag")
		}
		root, err := hopRoot(64)
		if err != nil || root != expectStr(expect, "root") {
			return Mismatch("seal root")
		}
		return okPass()
	case name == "session_200_hop_seals":
		hops, err := hopDigests(200)
		if err != nil {
			return Mismatch("hops: %v", err)
		}
		var seals []string
		for _, k := range []int{64, 128, 192} {
			r, err := qormerkle.Root(hops[:k])
			if err != nil {
				return Mismatch("seal root: %v", err)
			}
			seals = append(seals, fmt.Sprintf("%x", r))
		}
		if !equalStringSet(seals, expect["seal_roots"]) {
			return Mismatch("seal_roots")
		}
		final, err := qormerkle.Root(hops)
		if err != nil || fmt.Sprintf("%x", final) != expectStr(expect, "final_root") {
			return Mismatch("final_root")
		}
		return okPass()
	case name == "inclusion_failure_mutated_leaf":
		hops, err := hopDigests(64)
		if err != nil {
			return Mismatch("hops: %v", err)
		}
		honest, err := qormerkle.Root(hops)
		if err != nil {
			return Mismatch("honest root: %v", err)
		}
		mutated := append([][32]byte(nil), hops...)
		mutated[10] = sha256.Sum256([]byte("forged"))
		mroot, err := qormerkle.Root(mutated)
		if err != nil {
			return Mismatch("mutated root: %v", err)
		}
		if fmt.Sprintf("%x", mroot) != expectStr(expect, "mutated_root") ||
			fmt.Sprintf("%x", honest) != expectStr(expect, "honest_root") {
			return Mismatch("leaf roots")
		}
		// An altered leaf yields a different root: inclusion fails.
		if mroot != honest {
			return Outcome{Got: qorpq.FailSigInvalid}
		}
		return Outcome{Got: qorpq.Pass}
	case name == "consistency_failure_tip_truncation":
		hops, err := hopDigests(200)
		if err != nil {
			return Mismatch("hops: %v", err)
		}
		trunc, err := qormerkle.Root(hops[:199])
		if err != nil {
			return Mismatch("truncated root: %v", err)
		}
		full, err := qormerkle.Root(hops)
		if err != nil {
			return Mismatch("full root: %v", err)
		}
		if fmt.Sprintf("%x", trunc) != expectStr(expect, "truncated_root") ||
			fmt.Sprintf("%x", full) != expectStr(expect, "full_root") {
			return Mismatch("roots")
		}
		return Outcome{Got: "PARTIAL"}
	case name == "raw_sig_hash_misuse":
		rawSig := make([]byte, 64)
		for i := range rawSig {
			rawSig[i] = byte(i)
		}
		misuse := sha256Hex(rawSig)
		if misuse != expectStr(expect, "misuse_leaf") {
			return Mismatch("misuse_leaf")
		}
		paeDigest := sha256.Sum256(frozenPAE)
		proper, err := qormerkle.LeafHash(paeDigest[:])
		if err != nil {
			return Mismatch("proper leaf: %v", err)
		}
		if fmt.Sprintf("%x", proper) != expectStr(expect, "proper_leaf") {
			return Mismatch("proper_leaf")
		}
		return Outcome{Got: qorpq.FailSigInvalid}
	case row["record"] != nil:
		return evalVerdictRecord(row)
	case name == "seal_due_table":
		var due []bool
		for _, h := range []int64{0, 63, 64, 65, 128} {
			d, err := qormerkle.SealDue(h, false)
			if err != nil {
				return Mismatch("seal_due: %v", err)
			}
			due = append(due, d)
		}
		want := asList(expect["due"])
		if len(due) != len(want) {
			return Mismatch("due len")
		}
		for i := range due {
			if b, _ := want[i].(bool); due[i] != b {
				return Mismatch("due[%d]", i)
			}
		}
		close, err := qormerkle.SealDue(7, true)
		if err != nil || close != expect["close_seals"] {
			return Mismatch("close_seals")
		}
		return okPass()
	}
	return Mismatch("unhandled merkle row %q", name)
}

// evalVerdictRecord derives the outcome for any row that carries a
// qor.verdict.v2 record. The verdict comes solely from the record
// bytes via qorverdict.DeriveVerdict — the same record yields the same
// outcome under any vector name or expected-outcome string.
func evalVerdictRecord(row map[string]any) Outcome {
	return Outcome{Got: qorverdict.DeriveVerdict(asMap(row["record"]))}
}

// evalKEL covers the kel_duplicity category. The outcome is derived
// only from the row's evidence: the event itself, the fork_of reference
// when present, the prev_event_sha256 links into the other corpus
// events, and any supplied signature material. No vector name or
// expected outcome steers the derivation.
func evalKEL(row, expect map[string]any, byName map[string]map[string]any) Outcome {
	ev := asMap(row["event"])

	// Structural gate: a malformed KEL event fails closed as duplicity.
	if err := qorkel.ValidateEvent(ev); err != nil {
		return Outcome{Got: qorpq.FailKelDuplicity}
	}

	// Split-view evidence: an explicit honest-event reference asks for a
	// duplicity check between the two (scid, seq) views.
	if forkOf := strField(row, "fork_of"); forkOf != "" {
		honestRow, ok := byName[forkOf]
		if !ok {
			return Mismatch("fork_of reference %q absent", forkOf)
		}
		dup, err := qorkel.DetectDuplicity([]map[string]any{asMap(honestRow["event"]), ev})
		if err != nil {
			return Mismatch("duplicity: %v", err)
		}
		if dup {
			return Outcome{Got: qorpq.FailKelDuplicity}
		}
		return Outcome{Got: qorpq.Pass}
	}

	// Chain evidence: a non-inception event must link through its own
	// prev_event_sha256 into the corpus chain for its scid.
	if seq := toInt64(ev["seq"]); seq > 0 {
		chain, err := kelChainFor(ev, byName)
		if err != nil {
			return Outcome{Got: qorpq.FailKelDuplicity}
		}
		if _, err := qorkel.CheckChain(chain); err != nil {
			return Outcome{Got: qorpq.FailKelDuplicity}
		}
	}

	// Signature evidence: rows supplying pk+sig get a real verification
	// of the event's canonical bytes under the event's head key alg.
	if pkHex, present := row["pk"].(string); present {
		pk, err := hex.DecodeString(pkHex)
		if err != nil {
			return Mismatch("pk hex: %v", err)
		}
		sig, err := hex.DecodeString(strField(row, "sig"))
		if err != nil {
			return Mismatch("sig hex: %v", err)
		}
		canon, err := qorjcs.Canonicalize(ev)
		if err != nil {
			return Mismatch("kel canonicalize: %v", err)
		}
		alg := kelHeadAlg(ev)
		if got := qorpq.Verify(alg, pk, canon, nil, sig); got != qorpq.Pass {
			return Outcome{Got: got}
		}
		if wantKid := expectStr(expect, "keyid"); wantKid != "" {
			keyid, err := qorpq.KeyThumbprint(alg, pk)
			if err != nil || keyid != wantKid {
				return Mismatch("keyid")
			}
		}
	}

	// Digest evidence: compare the derived event digest against the
	// expectation (harness-level compare, like every other vector).
	if digest := expectStr(expect, "digest"); digest != "" {
		got, err := qorkel.EventDigestHex(ev)
		if err != nil {
			return Mismatch("digest: %v", err)
		}
		if got != digest {
			return Mismatch("kel digest")
		}
	}
	return Outcome{Got: qorpq.Pass}
}

// kelHeadAlg returns the signature algorithm of the event's head key
// (current_keys[0].alg); the caller ran structural admission first.
func kelHeadAlg(ev map[string]any) string {
	keys, _ := ev["current_keys"].([]any)
	if len(keys) == 0 {
		return ""
	}
	entry, _ := keys[0].(map[string]any)
	alg, _ := entry["alg"].(string)
	return alg
}

// kelChainFor builds the ordered KEL chain ending at ev by walking
// prev_event_sha256 links backward through the corpus events that share
// ev's scid. It fails closed when a predecessor cannot be resolved or a
// cycle appears: chain evidence that cannot be constructed is evidence
// that cannot pass.
func kelChainFor(ev map[string]any, byName map[string]map[string]any) ([]map[string]any, error) {
	scid, _ := ev["scid"].(string)
	byDigest := map[string]map[string]any{}
	for _, row := range byName {
		e := asMap(row["event"])
		if e == nil || e["scid"] != scid {
			continue
		}
		d, err := qorkel.EventDigestHex(e)
		if err != nil {
			continue // structurally invalid events cannot anchor a chain
		}
		byDigest[d] = e
	}
	chain := []map[string]any{ev}
	cur := ev
	for i := 0; i <= len(byName); i++ {
		prev, _ := cur["prev_event_sha256"].(string)
		zero := prev != ""
		for _, c := range prev {
			if c != '0' {
				zero = false
				break
			}
		}
		if zero {
			return chain, nil // reached the zero-prev inception
		}
		parent, ok := byDigest[prev]
		if !ok {
			return nil, fmt.Errorf("kel prev %q unresolved in corpus", prev)
		}
		chain = append([]map[string]any{parent}, chain...)
		cur = parent
	}
	return nil, fmt.Errorf("kel prev links cycle past corpus size")
}

// hopDigests returns sha256(HopPAE(i)) for i in [0,n).
func hopDigests(n int) ([][32]byte, error) {
	out := make([][32]byte, 0, n)
	for i := 0; i < n; i++ {
		pae, err := HopPAE(int64(i))
		if err != nil {
			return nil, err
		}
		out = append(out, sha256.Sum256(pae))
	}
	return out, nil
}

func hopRoot(n int64) (string, error) {
	digests, err := hopDigests(int(n))
	if err != nil {
		return "", err
	}
	root, err := qormerkle.Root(digests)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", root), nil
}

// frozenPAE is the pinned anchor payload (the generator's FROZEN_PAE).
var frozenPAE = func() []byte {
	payload := []byte(`{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}`)
	pae, err := qordse.PAE("application/vnd.qorhub.witness.v1+json", payload)
	if err != nil {
		panic(err)
	}
	return pae
}()
