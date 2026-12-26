package models

// T-821 (owner OQ-1032): the verify decode is the Rust core's. These functions only
// marshal routing events into the core op and return its answer. RouteVerify and
// RoutingEvent stay as the wire types in status.go.

// LastRouteVerify returns the verify trace of the last routing event that carries one
// (last wins), or nil when none does. Malformed input is an error, never a zero value.
func LastRouteVerify(routing []RoutingEvent) (*RouteVerify, error) {
	var out struct {
		Verify *RouteVerify `json:"verify"`
	}
	if err := core("models.last_route_verify", map[string]any{"routing": routing}, &out); err != nil {
		return nil, err
	}
	return out.Verify, nil
}

// RouteVerifyOf returns the verify trace of one routing event: nil when the event is
// not a Verify decision, an error when its verify block is malformed.
func RouteVerifyOf(event RoutingEvent) (*RouteVerify, error) {
	var out struct {
		Verify *RouteVerify `json:"verify"`
	}
	if err := core("models.route_verify", map[string]any{"event": event}, &out); err != nil {
		return nil, err
	}
	return out.Verify, nil
}
