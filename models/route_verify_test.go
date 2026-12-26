package models

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// T-821: the shared route_verify vector drives the Rust core through the Go binding.
type routeVerifyVector struct {
	EventCases map[string]struct {
		Event json.RawMessage `json:"event"`
		Want  json.RawMessage `json:"want"`
		Error bool            `json:"error"`
	} `json:"event_cases"`
	RoutingCases map[string]struct {
		Routing []RoutingEvent  `json:"routing"`
		Want    json.RawMessage `json:"want"`
	} `json:"routing_cases"`
}

func loadRouteVerifyVector(t *testing.T) routeVerifyVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectors, "route_verify.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v routeVerifyVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRouteVerifyOfEventCases(t *testing.T) {
	for name, c := range loadRouteVerifyVector(t).EventCases {
		if c.Error {
			// Error cases go to the core as the raw event. A typed RoutingEvent decode
			// re-marshals a missing mode as "" and would hide the omission, so the
			// check must see the event bytes exactly as the vector states them.
			var out struct {
				Verify *RouteVerify `json:"verify"`
			}
			if err := core("models.route_verify", map[string]any{"event": json.RawMessage(c.Event)}, &out); err == nil {
				t.Errorf("%s: malformed verify must be an error", name)
			}
			continue
		}
		var ev RoutingEvent
		if err := json.Unmarshal(c.Event, &ev); err != nil {
			t.Fatalf("%s: event: %v", name, err)
		}
		got, err := RouteVerifyOf(ev)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(c.Want) == "null" {
			if got != nil {
				t.Errorf("%s: want no verify, got %+v", name, got)
			}
			continue
		}
		if got == nil {
			t.Fatalf("%s: want verify, got nil", name)
		}
		if got.Gate == "" || got.Mode == "" {
			t.Errorf("%s: verify fields not decoded: %+v", name, got)
		}
	}
}

func TestLastRouteVerifyLastWins(t *testing.T) {
	c := loadRouteVerifyVector(t).RoutingCases["last_wins"]
	got, err := LastRouteVerify(c.Routing)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Claims != 5 || got.Gate != "b" {
		t.Fatalf("last verify must win: %+v", got)
	}
	none, err := LastRouteVerify(loadRouteVerifyVector(t).RoutingCases["none"].Routing)
	if err != nil || none != nil {
		t.Fatalf("no verify events: want nil, nil; got %+v, %v", none, err)
	}
}
