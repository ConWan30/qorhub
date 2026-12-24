// Package cleanroom is the test root of the independent Go clean-room
// second verifier for QorHub v2 (Phase 4, Standard section 8.2 gate 5).
//
// It reads the committed conformance vector JSON files in place (never
// copying or editing them) and evaluates every row through the single
// gate source in internal/qorvec. Nothing here performs network I/O.
package cleanroom
