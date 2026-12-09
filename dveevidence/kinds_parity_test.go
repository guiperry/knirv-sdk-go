package dveevidence

import (
	"encoding/json"
	"os"
	"testing"
)

// canonicalEventKinds mirrors the Rust core's KINDS set (core/src/evidence/kinds.rs),
// the single source of truth for evidence event kinds (O-DVE-15). The Go binding
// calls the Rust ops only, but the declared vocabulary must stay in parity.
var canonicalEventKinds = []string{
	"decision",
	"error",
	"validation_result",
	"error_staged",
	"reproducer_trace",
	"failing_test_delta",
	"lease_issued",
	"lease_extended",
	"lease_expired",
	"lease_released",
}

func TestEventKindsMatchRustSet(t *testing.T) {
	got := []string{
		string(EventKindDecision),
		string(EventKindError),
		string(EventKindValidationResult),
		string(EventKindErrorStaged),
		string(EventKindReproducerTrace),
		string(EventKindFailingTestDelta),
		string(EventKindLeaseIssued),
		string(EventKindLeaseExtended),
		string(EventKindLeaseExpired),
		string(EventKindLeaseReleased),
	}
	if len(got) != len(canonicalEventKinds) {
		t.Fatalf("event kind count = %d, want %d", len(got), len(canonicalEventKinds))
	}
	for i, k := range canonicalEventKinds {
		if got[i] != k {
			t.Fatalf("event kind[%d] = %q, want %q", i, got[i], k)
		}
	}
}

func TestSharedEventKindsVectorUsesCanonicalSet(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/evidence/event_kinds_v1.json")
	if err != nil {
		t.Skipf("shared vector unavailable: %v", err)
	}
	var doc struct {
		Events []struct {
			Type string `json:"type"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse shared vector: %v", err)
	}
	want := make(map[string]bool)
	for _, k := range canonicalEventKinds {
		want[k] = true
	}
	seen := make(map[string]bool)
	for _, e := range doc.Events {
		if !want[e.Type] {
			t.Fatalf("shared vector references unknown event kind %q", e.Type)
		}
		seen[e.Type] = true
	}
	for _, k := range []string{"reproducer_trace", "failing_test_delta"} {
		if !seen[k] {
			t.Fatalf("shared vector does not exercise new kind %q", k)
		}
	}
}
