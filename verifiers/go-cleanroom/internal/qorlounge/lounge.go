// Package qorlounge implements the QorLounge A2A v1.0 governance gates
// (QorHub v2 Standard section 5.1-5.2): extension negotiation,
// qor.lounge.v1 and qor.sod_policy.v1 validation, the
// separation-of-duties commit gate, the high-risk pause gate with
// domain-separated human post-quantum approvals, and the
// qor.swarm_taint.v1 taint lattice (join / ingest / hop-depth).
package qorlounge

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"

	"qorhub.dev/verifiers/go-cleanroom/internal/qorjcs"
)

// ExtensionURI is the governed agent's advertised A2A extension.
const ExtensionURI = "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1"

// Governance seats and the mandatory three-role commit floor.
var (
	Roles             = map[string]bool{"BUILDER": true, "WITNESS": true, "REVIEWER": true, "MERGE_AUTHORITY": true}
	RequiredCommitSet = []string{"BUILDER", "WITNESS", "REVIEWER"}
	RootKinds         = map[string]bool{"ioID": true, "TPM_EK": true, "TEE_PLATFORM": true, "SPIFFE_SVID": true, "KERI_KEL": true}
	AnchorRails       = map[string]bool{"c2sp-rekor-v2": true, "iotex-pqai": true, "rfc3161": true, "scitt": true}
)

// CaMeL five-level taint lattice (ascending severity).
var Tiers = []string{
	"TRUSTED_OPERATOR",
	"USER_DIRECT",
	"ZKTLS_AUTHENTICATED_WEB",
	"UNTRUSTED_EXTERNAL",
	"QUARANTINED_CONFLICT",
}

var tierRank = func() map[string]int {
	m := map[string]int{}
	for i, t := range Tiers {
		m[t] = i
	}
	return m
}()

// QuarantineTier is where unverifiable taint vectors land (tier 3).
const QuarantineTier = "UNTRUSTED_EXTERNAL"

const (
	TaskStateCompleted    = "TASK_STATE_COMPLETED"
	TaskStateAuthRequired = "TASK_STATE_AUTH_REQUIRED"
)

// ApprovalSuites maps each accepted human-approval signature suite to
// its byte length (FIPS 204 signature sizes).
var ApprovalSuites = map[string]int{
	"ml-dsa-44":         2420,
	"ml-dsa-65":         3309,
	"ml-dsa-87":         4627,
	"ml-dsa-65-ed25519": 3309 + 64,
}

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64u      = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	base10    = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// ActionDigestDomain separates the high-risk approval digest.
var ActionDigestDomain = []byte("qor.lounge.action.v1\x00")

// ReaderACLDigestDomain separates the reader-set binding digest.
var ReaderACLDigestDomain = []byte("qor.swarm_taint.reader_acl.v1\x00")

// LoungeError carries the fail-closed rejection code (REJECT_* or
// ExtensionSupportRequiredError) that vector expectations assert.
type LoungeError struct {
	Code string
	Msg  string
}

func (e *LoungeError) Error() string { return "qorlounge: " + e.Code + ": " + e.Msg }

func fail(code, format string, args ...any) *LoungeError {
	return &LoungeError{Code: code, Msg: fmt.Sprintf(format, args...)}
}
func invalid(format string, args ...any) *LoungeError {
	return fail("REJECT_LOUNGE_INVALID", format, args...)
}
func sod(format string, args ...any) *LoungeError { return fail("REJECT_SOD", format, args...) }
func taint(format string, args ...any) *LoungeError {
	return fail("REJECT_SWARM_TAINT", format, args...)
}

func isHex64(v any) bool {
	s, ok := v.(string)
	return ok && sha256Hex.MatchString(s)
}

func isB64U(v any) bool {
	s, ok := v.(string)
	return ok && b64u.MatchString(s)
}

func isStringList(v any, nonempty bool) ([]string, bool) {
	items, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || (nonempty && s == "") {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func isNonNegInt(v any) bool {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return err == nil && i >= 0
	case float64:
		return n == float64(int64(n)) && n >= 0
	case int:
		return n >= 0
	case int64:
		return n >= 0
	}
	return false
}

func toInt(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return i
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	}
	return -1
}

func checkRootController(root any) (kind, id string, err error) {
	m, ok := root.(map[string]any)
	if !ok || len(m) != 2 {
		return "", "", invalid("root controller must be exactly {kind, id}")
	}
	k, _ := m["kind"].(string)
	i, _ := m["id"].(string)
	if !RootKinds[k] {
		return "", "", invalid("root controller kind outside the registered set")
	}
	if i == "" {
		return "", "", invalid("root controller id must be a non-empty string")
	}
	return k, i, nil
}

func rootKey(root map[string]any) string {
	k, _ := root["kind"].(string)
	i, _ := root["id"].(string)
	return k + "\x00" + i
}

// ---------------------------------------------------------------------------
// qor.swarm_taint.v1
// ---------------------------------------------------------------------------

var swarmFields = map[string]bool{
	"schema": true, "max_tier": true, "taint_merkle_root": true,
	"reader_acl_digest": true, "allowed_readers": true, "hop_depth": true,
	"upstream_witness_receipt_sha256": true, "witness_did": true,
	"witness_key_id": true, "witness_sig_dsse": true,
}

// ValidateSwarmTaint enforces the exact qor.swarm_taint.v1 field set and
// value shapes.
func ValidateSwarmTaint(t map[string]any) error {
	if t == nil || len(t) != len(swarmFields) {
		return taint("swarm taint fields must match qor.swarm_taint.v1 exactly")
	}
	for k := range t {
		if !swarmFields[k] {
			return taint("swarm taint fields must match qor.swarm_taint.v1 exactly")
		}
	}
	if t["schema"] != "qor.swarm_taint.v1" {
		return taint("schema must be qor.swarm_taint.v1")
	}
	tier, _ := t["max_tier"].(string)
	if _, ok := tierRank[tier]; !ok {
		return taint("max_tier outside the CaMeL five-level lattice")
	}
	for _, f := range []string{"taint_merkle_root", "reader_acl_digest"} {
		if !isHex64(t[f]) {
			return taint("%s must be lowercase sha256 hex", f)
		}
	}
	readers, ok := isStringList(t["allowed_readers"], true)
	if !ok {
		return taint("allowed_readers must be an array of strings")
	}
	if len(readers) != len(setOf(readers)) {
		return taint("allowed_readers must be unique")
	}
	if !isNonNegInt(t["hop_depth"]) {
		return taint("hop_depth must be a non-negative integer")
	}
	if up := t["upstream_witness_receipt_sha256"]; up != nil && !isHex64(up) {
		return taint("upstream_witness_receipt_sha256 must be null or sha256 hex")
	}
	for _, f := range []string{"witness_did", "witness_key_id"} {
		s, _ := t[f].(string)
		if s == "" {
			return taint("%s must be a non-empty string", f)
		}
	}
	if !isB64U(t["witness_sig_dsse"]) {
		return taint("witness_sig_dsse must be unpadded base64url")
	}
	return nil
}

func setOf(items []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range items {
		m[s] = true
	}
	return m
}

// ReaderACLDigest binds a reader set; order-independent, domain
// separated.
func ReaderACLDigest(readers []string) (string, error) {
	sorted := append([]string(nil), readers...)
	sort.Strings(sorted)
	vals := make([]any, len(sorted))
	for i, s := range sorted {
		vals[i] = s
	}
	payload, err := qorjcs.Canonicalize(vals)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(ReaderACLDigestDomain)
	h.Write(payload)
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func getStringList(t map[string]any, key string) []string {
	items, _ := t[key].([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// JoinSwarmTaint performs the monotonic lattice join of two independent
// branches: max tier, reader intersection, hop_depth = max + 1.
func JoinSwarmTaint(local, incoming map[string]any) (map[string]any, error) {
	if err := ValidateSwarmTaint(local); err != nil {
		return nil, err
	}
	if err := ValidateSwarmTaint(incoming); err != nil {
		return nil, err
	}
	lTier, _ := local["max_tier"].(string)
	iTier, _ := incoming["max_tier"].(string)
	tier := Tiers[max(tierRank[lTier], tierRank[iTier])]
	lReaders := setOf(getStringList(local, "allowed_readers"))
	var readers []string
	for _, r := range getStringList(incoming, "allowed_readers") {
		if lReaders[r] {
			readers = append(readers, r)
		}
	}
	readers = dedupSorted(readers)
	digest, err := ReaderACLDigest(readers)
	if err != nil {
		return nil, err
	}
	if readers == nil {
		readers = []string{}
	}
	hop := max(toInt(local["hop_depth"]), toInt(incoming["hop_depth"])) + 1
	return map[string]any{
		"schema":                          "qor.swarm_taint.v1",
		"max_tier":                        tier,
		"taint_merkle_root":               incoming["taint_merkle_root"],
		"reader_acl_digest":               digest,
		"allowed_readers":                 readers,
		"hop_depth":                       hop,
		"upstream_witness_receipt_sha256": incoming["upstream_witness_receipt_sha256"],
		"witness_did":                     local["witness_did"],
		"witness_key_id":                  local["witness_key_id"],
		"witness_sig_dsse":                local["witness_sig_dsse"],
	}, nil
}

func dedupSorted(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// CheckHopDepth enforces strict hop_depth advancement along a
// delegation chain.
func CheckHopDepth(previous int64, incoming map[string]any) error {
	if err := ValidateSwarmTaint(incoming); err != nil {
		return err
	}
	if previous < 0 {
		return taint("previous hop_depth must be a non-negative integer")
	}
	if toInt(incoming["hop_depth"]) <= previous {
		return fail("REJECT_HOP_DEPTH_REGRESSION", "hop_depth must strictly increase across hops")
	}
	return nil
}

// IngestResult is the ingest disposition and resulting taint state.
type IngestResult struct {
	Disposition string
	Taint       map[string]any
}

// IngestSwarmTaint ingests an incoming vector under A2A
// untrusted-metadata rules. A missing, unsigned/malformed, unpinned, or
// non-advancing vector quarantines to >= UNTRUSTED_EXTERNAL with an
// empty reader set and the LOCAL hop depth retained.
func IngestSwarmTaint(local, incoming map[string]any, pinnedWitnessKeyIDs []string) (*IngestResult, error) {
	if err := ValidateSwarmTaint(local); err != nil {
		return nil, err
	}
	lTier, _ := local["max_tier"].(string)
	qTier := Tiers[max(tierRank[lTier], tierRank[QuarantineTier])]
	emptyDigest, err := ReaderACLDigest(nil)
	if err != nil {
		return nil, err
	}
	quarantined := func() map[string]any {
		q := map[string]any{}
		for k, v := range local {
			q[k] = v
		}
		q["max_tier"] = qTier
		q["allowed_readers"] = []string{}
		q["reader_acl_digest"] = emptyDigest
		return q
	}
	quar := &IngestResult{Disposition: "QUARANTINED", Taint: quarantined()}
	if incoming == nil {
		return quar, nil
	}
	if err := ValidateSwarmTaint(incoming); err != nil {
		return quar, nil
	}
	wk, _ := incoming["witness_key_id"].(string)
	if !setOf(pinnedWitnessKeyIDs)[wk] {
		return quar, nil
	}
	if err := CheckHopDepth(toInt(local["hop_depth"]), incoming); err != nil {
		return quar, nil
	}
	joined, err := JoinSwarmTaint(local, incoming)
	if err != nil {
		return quar, nil
	}
	return &IngestResult{Disposition: "JOINED", Taint: joined}, nil
}

// ---------------------------------------------------------------------------
// qor.lounge.v1
// ---------------------------------------------------------------------------

var loungeRequired = map[string]bool{
	"version": true, "role": true, "controller_did": true,
	"artifact_sha256": true, "governance_sig_dsse": true,
}

var loungeOptional = map[string]bool{
	"key_id": true, "root_controller": true, "builder_session_root": true,
	"witness_receipt_digest": true, "mandate_sha256": true,
	"swarm_taint": true, "anchor_refs": true,
}

func validateEmbeddedTaint(t any) error {
	m, ok := t.(map[string]any)
	if !ok {
		return invalid("swarm_taint must be an object")
	}
	required := map[string]bool{"max_tier": true, "hop_depth": true, "taint_merkle_root": true, "reader_acl_digest": true}
	optional := map[string]bool{"allowed_readers": true, "upstream_witness_receipt_sha256": true}
	for k := range required {
		if _, ok := m[k]; !ok {
			return invalid("embedded swarm_taint fields outside qor.lounge.v1")
		}
	}
	for k := range m {
		if !required[k] && !optional[k] {
			return invalid("embedded swarm_taint fields outside qor.lounge.v1")
		}
	}
	tier, _ := m["max_tier"].(string)
	if _, ok := tierRank[tier]; !ok {
		return invalid("embedded max_tier outside the CaMeL lattice")
	}
	if !isNonNegInt(m["hop_depth"]) {
		return invalid("embedded hop_depth must be a non-negative integer")
	}
	for _, f := range []string{"taint_merkle_root", "reader_acl_digest"} {
		if !isHex64(m[f]) {
			return invalid("embedded %s must be lowercase sha256 hex", f)
		}
	}
	if v, present := m["allowed_readers"]; present {
		readers, ok := isStringList(v, true)
		if !ok {
			return invalid("embedded allowed_readers must be an array of strings")
		}
		if len(readers) != len(setOf(readers)) {
			return invalid("embedded allowed_readers must be unique")
		}
	}
	if up := m["upstream_witness_receipt_sha256"]; up != nil && !isHex64(up) {
		return invalid("embedded upstream digest must be null or sha256 hex")
	}
	return nil
}

func validateAnchorRef(r any) error {
	m, ok := r.(map[string]any)
	if !ok {
		return invalid("anchor_refs entries require a rail")
	}
	if _, hasRail := m["rail"]; !hasRail {
		return invalid("anchor_refs entries require a rail")
	}
	allowed := map[string]bool{"rail": true, "origin": true, "leaf_index": true,
		"chain_id": true, "block": true, "epoch": true}
	for k := range m {
		if !allowed[k] {
			return invalid("anchor_ref fields outside qor.lounge.v1")
		}
	}
	rail, _ := m["rail"].(string)
	if !AnchorRails[rail] {
		return invalid("anchor rail outside the registered set")
	}
	for _, f := range []string{"leaf_index", "block", "epoch"} {
		if v, present := m[f]; present {
			s, _ := v.(string)
			if !base10.MatchString(s) {
				return invalid("anchor %s must be a base-10 string", f)
			}
		}
	}
	if cid, present := m["chain_id"]; present {
		n := toInt(cid)
		if n != 4689 && n != 4690 && n != 4691 {
			return invalid("anchor chain_id outside the IoTeX set")
		}
	}
	return nil
}

// ValidateLounge enforces the qor.lounge.v1 seat-record shape.
func ValidateLounge(obj map[string]any) error {
	if obj == nil {
		return invalid("qor.lounge.v1 object required")
	}
	for k := range loungeRequired {
		if _, ok := obj[k]; !ok {
			return invalid("qor.lounge.v1 fields outside the schema")
		}
	}
	for k := range obj {
		if !loungeRequired[k] && !loungeOptional[k] {
			return invalid("qor.lounge.v1 fields outside the schema")
		}
	}
	if obj["version"] != "1.0" {
		return invalid("version must be 1.0")
	}
	role, _ := obj["role"].(string)
	if !Roles[role] {
		return invalid("role outside the four governance seats")
	}
	if s, _ := obj["controller_did"].(string); s == "" {
		return invalid("controller_did must be a non-empty string")
	}
	if v, present := obj["key_id"]; present {
		if s, _ := v.(string); s == "" {
			return invalid("key_id must be a non-empty string")
		}
	}
	if rc, present := obj["root_controller"]; present {
		if _, _, err := checkRootController(rc); err != nil {
			return err
		}
	}
	if !isHex64(obj["artifact_sha256"]) {
		return invalid("artifact_sha256 must be lowercase sha256 hex")
	}
	for _, f := range []string{"builder_session_root", "witness_receipt_digest", "mandate_sha256"} {
		if v, present := obj[f]; present && !isHex64(v) {
			return invalid("%s must be lowercase sha256 hex", f)
		}
	}
	if t, present := obj["swarm_taint"]; present {
		if err := validateEmbeddedTaint(t); err != nil {
			return err
		}
	}
	if v, present := obj["anchor_refs"]; present {
		refs, ok := v.([]any)
		if !ok {
			return invalid("anchor_refs must be an array")
		}
		for _, r := range refs {
			if err := validateAnchorRef(r); err != nil {
				return err
			}
		}
	}
	if !isB64U(obj["governance_sig_dsse"]) {
		return invalid("governance_sig_dsse must be unpadded base64url")
	}
	return nil
}

// ---------------------------------------------------------------------------
// qor.sod_policy.v1
// ---------------------------------------------------------------------------

var policyFields = map[string]bool{
	"schema": true, "version": true, "extension_uri": true, "seats": true,
	"required_roles": true, "high_risk_path_globs": true,
}

// ValidateSodPolicy enforces the qor.sod_policy.v1 policy shape,
// including the three-role floor and non-overlapping root controller
// identities across seats.
func ValidateSodPolicy(policy map[string]any) error {
	if policy == nil {
		return invalid("qor.sod_policy.v1 object required")
	}
	for k := range policyFields {
		if _, ok := policy[k]; !ok {
			return invalid("qor.sod_policy.v1 fields outside the schema")
		}
	}
	for k := range policy {
		if !policyFields[k] && k != "x402_autonomous_spend_limit" {
			return invalid("qor.sod_policy.v1 fields outside the schema")
		}
	}
	if policy["schema"] != "qor.sod_policy.v1" || policy["version"] != "1.0" {
		return invalid("schema/version must be qor.sod_policy.v1 / 1.0")
	}
	if policy["extension_uri"] != ExtensionURI {
		return invalid("extension_uri must be the QorLounge governance URI")
	}
	seats, ok := policy["seats"].([]any)
	if !ok || len(seats) == 0 {
		return invalid("seats must be a non-empty array")
	}
	seenRoles := map[string]bool{}
	for _, item := range seats {
		seat, ok := item.(map[string]any)
		if !ok {
			return invalid("seat fields outside qor.sod_policy.v1")
		}
		for _, req := range []string{"role", "controller_did", "root_controllers"} {
			if _, ok := seat[req]; !ok {
				return invalid("seat fields outside qor.sod_policy.v1")
			}
		}
		for k := range seat {
			switch k {
			case "role", "controller_did", "key_ids", "root_controllers":
			default:
				return invalid("seat fields outside qor.sod_policy.v1")
			}
		}
		role, _ := seat["role"].(string)
		if !Roles[role] {
			return invalid("seat role outside the four governance seats")
		}
		if seenRoles[role] {
			return fail("REJECT_POLICY_DUPLICATE_SEAT", "each governance seat registers exactly once")
		}
		seenRoles[role] = true
		if s, _ := seat["controller_did"].(string); s == "" {
			return invalid("seat controller_did must be a non-empty string")
		}
		roots, ok := seat["root_controllers"].([]any)
		if !ok || len(roots) == 0 {
			return invalid("seat root_controllers must be a non-empty array")
		}
		rootKeys := map[string]bool{}
		for _, r := range roots {
			rm, ok := r.(map[string]any)
			if !ok {
				return invalid("root controller must be exactly {kind, id}")
			}
			if _, _, err := checkRootController(r); err != nil {
				return err
			}
			rootKeys[rootKey(rm)] = true
		}
		if len(rootKeys) != len(roots) {
			return invalid("seat root_controllers must be unique")
		}
		if kids, present := seat["key_ids"]; present {
			if _, ok := isStringList(kids, true); !ok {
				return invalid("seat key_ids must be an array of strings")
			}
		}
	}
	required, ok := isStringList(policy["required_roles"], true)
	if !ok || len(required) == 0 || len(required) != len(setOf(required)) {
		return invalid("required_roles must be unique governance seats")
	}
	for _, r := range required {
		if !Roles[r] {
			return invalid("required_roles must be unique governance seats")
		}
	}
	var missingFloor []string
	for _, r := range RequiredCommitSet {
		if !contains(required, r) {
			missingFloor = append(missingFloor, r)
		}
	}
	if len(missingFloor) > 0 {
		return fail("REJECT_POLICY_MISSING_REQUIRED_ROLE",
			"required_roles must include BUILDER, WITNESS and REVIEWER; missing %v", missingFloor)
	}
	var missingSeats []string
	for _, r := range required {
		if !seenRoles[r] {
			missingSeats = append(missingSeats, r)
		}
	}
	if len(missingSeats) > 0 {
		return fail("REJECT_POLICY_MISSING_REQUIRED_SEAT",
			"no registered seat for required role(s): %v", missingSeats)
	}
	if _, ok := isStringList(policy["high_risk_path_globs"], true); !ok {
		return invalid("high_risk_path_globs must be an array of glob strings")
	}
	if v, present := policy["x402_autonomous_spend_limit"]; present {
		limit, ok := v.(map[string]any)
		if !ok || len(limit) != 4 {
			return invalid("x402_autonomous_spend_limit fields outside the schema")
		}
		for k := range limit {
			switch k {
			case "network", "asset", "max_per_call_atomic", "max_session_atomic":
			default:
				return invalid("x402_autonomous_spend_limit fields outside the schema")
			}
		}
		for _, f := range []string{"max_per_call_atomic", "max_session_atomic"} {
			s, _ := limit[f].(string)
			if !base10.MatchString(s) {
				return invalid("x402 limits must be base-10 atomic strings")
			}
		}
	}
	return CheckPolicyRootOverlap(policy)
}

func contains(items []string, s string) bool {
	for _, x := range items {
		if x == s {
			return true
		}
	}
	return false
}

// CheckPolicyRootOverlap rejects a policy whose root controller
// identities are registered to two different seats.
func CheckPolicyRootOverlap(policy map[string]any) error {
	seats, _ := policy["seats"].([]any)
	owner := map[string]string{}
	for _, item := range seats {
		seat, _ := item.(map[string]any)
		role, _ := seat["role"].(string)
		roots, _ := seat["root_controllers"].([]any)
		for _, r := range roots {
			rm, _ := r.(map[string]any)
			key := rootKey(rm)
			if prev, ok := owner[key]; ok && prev != role {
				return fail("REJECT_POLICY_ROOT_OVERLAP",
					"root controller identity registered to two seats: %s and %s", prev, role)
			}
			owner[key] = role
		}
	}
	return nil
}

func seatFor(policy map[string]any, role string) map[string]any {
	seats, _ := policy["seats"].([]any)
	for _, item := range seats {
		seat, _ := item.(map[string]any)
		if r, _ := seat["role"].(string); r == role {
			return seat
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// A2A extension negotiation (section 5.1)
// ---------------------------------------------------------------------------

// NegotiateExtension negotiates AgentCard.capabilities.extensions
// against the caller's supported URIs (and, when non-nil, the
// A2A-Extensions header URIs). A required-but-unsupported extension
// returns a LoungeError with Code "ExtensionSupportRequiredError".
func NegotiateExtension(agentCardExtensions []any, callerSupported []string, headerURIs []string) ([]string, error) {
	if agentCardExtensions == nil {
		return nil, invalid("capabilities.extensions must be an array")
	}
	supported := setOf(callerSupported)
	var negotiated []string
	for _, item := range agentCardExtensions {
		ext, ok := item.(map[string]any)
		if !ok {
			return nil, invalid("extension entries require a uri")
		}
		uri, ok := ext["uri"].(string)
		if !ok {
			return nil, invalid("extension entries require a uri")
		}
		required := false
		if v, present := ext["required"]; present {
			b, ok := v.(bool)
			if !ok {
				return nil, invalid("extension required flag must be boolean")
			}
			required = b
		}
		if required && !supported[uri] {
			return nil, fail("ExtensionSupportRequiredError",
				"caller does not support required extension %s", uri)
		}
		if supported[uri] {
			negotiated = append(negotiated, uri)
		}
	}
	if headerURIs != nil {
		header := setOf(headerURIs)
		for _, item := range agentCardExtensions {
			ext, _ := item.(map[string]any)
			uri, _ := ext["uri"].(string)
			required, _ := ext["required"].(bool)
			if required && !header[uri] {
				return nil, fail("ExtensionSupportRequiredError",
					"required extension %s absent from A2A-Extensions header", uri)
			}
		}
		var filtered []string
		for _, u := range negotiated {
			if header[u] {
				filtered = append(filtered, u)
			}
		}
		negotiated = filtered
	}
	sort.Strings(negotiated)
	return negotiated, nil
}

// ---------------------------------------------------------------------------
// Separation-of-duties commit gate (section 5.2)
// ---------------------------------------------------------------------------

// CommitResult is the successful gate outcome.
type CommitResult struct {
	State          string
	ArtifactSHA256 string
	Roles          []string
}

// CheckSodCommit gates a governed transition into TASK_STATE_COMPLETED:
// one seat record per required role, all bound to the identical
// artifact_sha256, identities matching the registered seats, and
// pairwise non-overlapping root controller identities.
func CheckSodCommit(records []any, policy map[string]any, artifactSHA256 string) (*CommitResult, error) {
	if err := ValidateSodPolicy(policy); err != nil {
		return nil, err
	}
	if !isHex64(artifactSHA256) {
		return nil, sod("artifact_sha256 must be lowercase sha256 hex")
	}
	if len(records) == 0 {
		return nil, fail("REJECT_MISSING_ROLE", "no seat records presented")
	}
	byRole := map[string]map[string]any{}
	var order []string
	for _, item := range records {
		record, ok := item.(map[string]any)
		if !ok {
			return nil, invalid("qor.lounge.v1 object required")
		}
		if err := ValidateLounge(record); err != nil {
			return nil, err
		}
		role, _ := record["role"].(string)
		if _, dup := byRole[role]; dup {
			return nil, fail("REJECT_DUPLICATE_ROLE", "two seat records for %s", role)
		}
		byRole[role] = record
		order = append(order, role)
	}
	required, _ := isStringList(policy["required_roles"], true)
	for _, role := range required {
		if _, ok := byRole[role]; !ok {
			return nil, fail("REJECT_MISSING_ROLE", "required seat %s has no record", role)
		}
	}
	rootsSeen := map[string]string{}
	for role, record := range byRole {
		if record["artifact_sha256"] != artifactSHA256 {
			return nil, fail("REJECT_ARTIFACT_MISMATCH",
				"%s record bound to a different artifact_sha256", role)
		}
		seat := seatFor(policy, role)
		if seat == nil {
			return nil, fail("REJECT_UNREGISTERED_SEAT", "%s is not registered in the SoD policy", role)
		}
		if record["controller_did"] != seat["controller_did"] {
			return nil, fail("REJECT_SEAT_IDENTITY_MISMATCH",
				"%s controller_did does not match the registered seat", role)
		}
		registered := map[string]bool{}
		seatRoots, _ := seat["root_controllers"].([]any)
		for _, r := range seatRoots {
			rm, _ := r.(map[string]any)
			registered[rootKey(rm)] = true
		}
		presented, _ := record["root_controller"].(map[string]any)
		if presented == nil || !registered[rootKey(presented)] {
			return nil, fail("REJECT_UNREGISTERED_ROOT",
				"%s root controller is not registered for the seat", role)
		}
		key := rootKey(presented)
		if prev, dup := rootsSeen[key]; dup {
			return nil, fail("REJECT_SYBIL_ROOT_OVERLAP",
				"%s and %s share one root controller identity (Sybil key-splitting)", prev, role)
		}
		rootsSeen[key] = role
	}
	roles := append([]string(nil), order...)
	sort.Strings(roles)
	return &CommitResult{State: TaskStateCompleted, ArtifactSHA256: artifactSHA256, Roles: roles}, nil
}

// ---------------------------------------------------------------------------
// High-risk gate (section 5.2)
// ---------------------------------------------------------------------------

// ActionDigest is the domain-separated digest of the exact action bytes
// under review.
func ActionDigest(action map[string]any) (string, error) {
	if action == nil {
		return "", invalid("action must be an object")
	}
	canon, err := qorjcs.Canonicalize(action)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(ActionDigestDomain)
	h.Write(canon)
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// PathGlobMatch matches a repo-relative POSIX path against a high-risk
// glob. "*" stays within one segment, "?" matches one character within
// a segment, and a whole-segment "**" matches zero or more segments.
// Segments may contain LF/CR and every wildcard still matches them, so
// a newline in a file name cannot evade a protected glob. Matching is
// case-sensitive and anchored to the whole path.
func PathGlobMatch(path, pattern string) bool {
	if len(path) >= 2 && path[:2] == "./" {
		path = path[2:]
	}
	if len(pattern) >= 2 && pattern[:2] == "./" {
		pattern = pattern[2:]
	}
	parts := splitPath(pattern)
	var out string
	for i, part := range parts {
		if part == "**" {
			if i == len(parts)-1 {
				if i != 0 {
					out += "(?:/[\\s\\S]*)?"
				} else {
					out += "[\\s\\S]*"
				}
			} else {
				if i == 0 {
					out += "(?:[^/]+/)*"
				} else {
					out += "/(?:[^/]+/)*"
				}
			}
			continue
		}
		var seg string
		for _, ch := range part {
			switch ch {
			case '*':
				seg += "[^/]*"
			case '?':
				seg += "[^/]"
			default:
				seg += regexp.QuoteMeta(string(ch))
			}
		}
		if i != 0 && parts[i-1] != "**" {
			out += "/"
		}
		out += seg
	}
	matched, err := regexp.MatchString("^(?:"+out+")$", path)
	return err == nil && matched
}

func splitPath(p string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			parts = append(parts, p[start:i])
			start = i + 1
		}
	}
	return parts
}

// IsHighRisk reports whether an action hits a protected glob or exceeds
// the x402 autonomous spend limit.
func IsHighRisk(action map[string]any, policy map[string]any) (bool, error) {
	if err := ValidateSodPolicy(policy); err != nil {
		return false, err
	}
	for _, p := range getStringList(action, "paths") {
		for _, g := range getStringList(policy, "high_risk_path_globs") {
			if PathGlobMatch(p, g) {
				return true, nil
			}
		}
	}
	spend, hasSpend := action["x402_spend_atomic"]
	limit, hasLimit := policy["x402_autonomous_spend_limit"]
	if hasSpend && hasLimit {
		s, _ := spend.(string)
		if !base10.MatchString(s) {
			return false, invalid("x402_spend_atomic must be a base-10 atomic string")
		}
		lm, _ := limit.(map[string]any)
		limitStr, _ := lm["max_per_call_atomic"].(string)
		spendN, _ := strconv.ParseUint(s, 10, 64)
		limitN, _ := strconv.ParseUint(limitStr, 10, 64)
		if spendN > limitN {
			return true, nil
		}
	}
	return false, nil
}

// HighRiskResult is the gate outcome: state + digest + high-risk flag.
type HighRiskResult struct {
	State        string
	ActionDigest string
	HighRisk     bool
}

// CheckHighRiskGate pauses high-risk actions in
// TASK_STATE_AUTH_REQUIRED until an out-of-band human PQ approval covers
// the exact domain-separated action digest.
func CheckHighRiskGate(action, policy map[string]any, approval map[string]any) (*HighRiskResult, error) {
	if err := ValidateSodPolicy(policy); err != nil {
		return nil, err
	}
	digest, err := ActionDigest(action)
	if err != nil {
		return nil, err
	}
	high, err := IsHighRisk(action, policy)
	if err != nil {
		return nil, err
	}
	if !high {
		return &HighRiskResult{State: TaskStateCompleted, ActionDigest: digest, HighRisk: false}, nil
	}
	if approval == nil {
		return &HighRiskResult{State: TaskStateAuthRequired, ActionDigest: digest, HighRisk: true}, nil
	}
	want := map[string]bool{"action_digest": true, "approver_did": true, "suite": true, "signature_b64u": true}
	if len(approval) != len(want) {
		return nil, fail("REJECT_APPROVAL_INVALID", "approval fields outside the high-risk gate profile")
	}
	for k := range approval {
		if !want[k] {
			return nil, fail("REJECT_APPROVAL_INVALID", "approval fields outside the high-risk gate profile")
		}
	}
	if approval["action_digest"] != digest {
		return nil, fail("REJECT_ACTION_DIGEST_MISMATCH",
			"human approval covers different bytes than the action")
	}
	suite, _ := approval["suite"].(string)
	sigLen, ok := ApprovalSuites[suite]
	if !ok {
		return nil, fail("REJECT_APPROVAL_SUITE", "approval suite outside the post-quantum set")
	}
	if s, _ := approval["approver_did"].(string); s == "" {
		return nil, fail("REJECT_APPROVAL_INVALID", "approver_did must be a non-empty string")
	}
	sig, _ := approval["signature_b64u"].(string)
	if !b64u.MatchString(sig) {
		return nil, fail("REJECT_APPROVAL_INVALID", "signature_b64u must be unpadded base64url")
	}
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, fail("REJECT_APPROVAL_INVALID", "signature_b64u must be unpadded base64url")
	}
	if len(raw) != sigLen {
		return nil, fail("REJECT_APPROVAL_SIGNATURE_LENGTH",
			"approval signature length does not match its suite")
	}
	return &HighRiskResult{State: TaskStateCompleted, ActionDigest: digest, HighRisk: true}, nil
}
