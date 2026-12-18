package dveevidence

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// T-580 (t2f test sub-piece): a validation_result event is covered by the hash chain, the
// Merkle root and therefore VerifyBundle. Any change to its payload must break verification.
// The payload follows the core schema (core/src/evidence/kinds.rs ValidationResult): exactly
// 8 nrv_ids and 8 matching per_nrv entries, and a required verdict.

const vrSuiteHash = "sha256:5b2c"

// vrPayload is a schema-valid validation_result payload. Keys are not alphabetical and the
// bytes are passed through as json.RawMessage, so the hash covers exactly what the test writes.
func vrPayload() json.RawMessage {
	var nrv, per []string
	for i := 0; i < 8; i++ {
		nrv = append(nrv, fmt.Sprintf(`"nrv-%d"`, i))
		per = append(per, fmt.Sprintf(`{"nrv_id":"nrv-%d","passed":true,"exec_hash":"sha256:x%d"}`, i, i))
	}
	return json.RawMessage(`{"error_node_id":"en-1","suite_hash":"` + vrSuiteHash + `",` +
		`"nrv_ids":[` + strings.Join(nrv, ",") + `],` +
		`"candidate_hash":"sha256:cand0","per_nrv":[` + strings.Join(per, ",") + `],` +
		`"sandbox":{"runtime":"docker","security_level":"standard","attested":false},` +
		`"verdict":"validated"}`)
}

func vrEvents(t *testing.T, payload json.RawMessage) ([]Event, string) {
	t.Helper()
	events, root, err := BuildEventLog([]Event{
		{Timestamp: "2026-01-01T00:00:00Z", Type: "decision", Payload: json.RawMessage(`{"z":1,"a":2}`)},
		{Timestamp: "2026-01-01T00:00:01Z", Type: "validation_result", Payload: payload},
		{Timestamp: "2026-01-01T00:00:02Z", Type: "error_staged", Payload: json.RawMessage(`{"dve_id":"dve-1","error_signature":"sig-1","stage":"staged"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return events, root
}

func vrBundle(events []Event, root string) *Bundle {
	return &Bundle{
		SchemaVersion: SchemaVersion, SessionID: "s", DVEID: "dve", UserID: "u", ProjectID: "p",
		WorkspaceBaseHash: "sha256:base", WorkspaceFinalHash: "sha256:final", EventLogRoot: root,
	}
}

func hashChainCheck(r *ValidationReport) (CheckResult, bool) {
	for _, c := range r.Checks {
		if c.Name == "hash_chain" {
			return c, true
		}
	}
	return CheckResult{}, false
}

func TestValidationResultUntamperedEventLogVerifies(t *testing.T) {
	events, root := vrEvents(t, vrPayload())
	if err := VerifyEventLog(events, root); err != nil {
		t.Fatalf("untampered validation_result log rejected: %v", err)
	}
}

// Each mutation keeps the original prev_hash/hash fields, so only the recomputed payload
// hash can catch it. Every target must occur exactly once in the payload.
func TestTamperedValidationResultBreaksEventLog(t *testing.T) {
	orig := string(vrPayload())
	mutations := map[string][2]string{
		"suite_hash changed":     {`"suite_hash":"sha256:5b2c"`, `"suite_hash":"sha256:ffff"`},
		"nrv_ids swapped":        {`"nrv-0","nrv-1"`, `"nrv-1","nrv-0"`},
		"per_nrv passed flipped": {`{"nrv_id":"nrv-0","passed":true`, `{"nrv_id":"nrv-0","passed":false`},
		"exec_hash changed":      {`"sha256:x0"`, `"sha256:y0"`},
		"candidate_hash changed": {`"sha256:cand0"`, `"sha256:cand1"`},
		"attested flipped":       {`"attested":false`, `"attested":true`},
		"runtime changed":        {`"runtime":"docker"`, `"runtime":"process"`},
		"verdict flipped":        {`"verdict":"validated"`, `"verdict":"rejected"`},
		"error_node_id changed":  {`"error_node_id":"en-1"`, `"error_node_id":"en-2"`},
	}
	for name, m := range mutations {
		t.Run(name, func(t *testing.T) {
			if strings.Count(orig, m[0]) != 1 {
				t.Fatalf("mutation target %q must occur exactly once", m[0])
			}
			events, root := vrEvents(t, vrPayload())
			events[1].Payload = json.RawMessage(strings.Replace(orig, m[0], m[1], 1))
			if err := VerifyEventLog(events, root); err == nil {
				t.Fatalf("tampered validation_result (%s) passed VerifyEventLog", name)
			}
		})
	}
}

// A tamperer who rebuilds the chain with BuildEventLog gets a different root, so the original
// EventLogRoot in the signed bundle no longer matches.
func TestRebuiltChainWithTamperedResultChangesRoot(t *testing.T) {
	_, root := vrEvents(t, vrPayload())
	tampered := strings.Replace(string(vrPayload()), `"verdict":"validated"`, `"verdict":"rejected"`, 1)
	_, newRoot := vrEvents(t, json.RawMessage(tampered))
	if newRoot == root {
		t.Fatal("tampered validation_result produced the same event-log root")
	}
}

func TestTamperedValidationResultFailsVerifyBundle(t *testing.T) {
	events, root := vrEvents(t, vrPayload())

	ok, err := VerifyBundle(vrBundle(events, root), VerifyOptions{Evidence: &Evidence{Events: events}})
	if err != nil {
		t.Fatal(err)
	}
	if c, found := hashChainCheck(ok); !found || !c.Passed {
		t.Fatalf("untampered bundle hash_chain check = %+v (found %v)", c, found)
	}

	events[1].Payload = json.RawMessage(strings.Replace(string(vrPayload()), `"attested":false`, `"attested":true`, 1))
	report, err := VerifyBundle(vrBundle(events, root), VerifyOptions{Evidence: &Evidence{Events: events}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusRejected {
		t.Fatalf("tampered validation_result: status = %q, want %q", report.Status, StatusRejected)
	}
	if c, found := hashChainCheck(report); !found || c.Passed {
		t.Fatalf("tampered validation_result: hash_chain check = %+v (found %v), want failed", c, found)
	}
}
