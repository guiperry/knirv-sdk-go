package dveevidence

import (
	"context"
	"testing"
)

// T-710: host attestations issued through the SDK envelope verify through
// VerifyHostAttestationSession, and are refused by the legacy ed25519 verifier.

func sessionIssuerRegistry(keyID, address string) SessionResolver {
	return ResolverFromSessionKeys(map[string]SessionKey{keyID: {Address: address, ChainID: sessionTestChain}})
}

func sessionAttestation(t *testing.T) (SignedHostAttestation, string) {
	t.Helper()
	signer := sessionTestSigner(t, "issuer")
	att, err := SignHostAttestation(context.Background(), signer, "issuer-session-1", sessionTestChain, scopeBody(), scopeNow)
	if err != nil {
		t.Fatalf("SignHostAttestation: %v", err)
	}
	return att, signer.Address()
}

func TestVerifyHostAttestationSessionValidIsKnirvHosted(t *testing.T) {
	att, address := sessionAttestation(t)
	res := sessionIssuerRegistry("issuer-session-1", address)
	if got := VerifyHostAttestationSession(att, "stem-1", res, scopeNow); got != HostingKnirvHosted {
		t.Fatalf("VerifyHostAttestationSession = %q, want %q", got, HostingKnirvHosted)
	}
	if got := ScopeForSession(HostingKnirvHosted, "issuer-session-1", res); got != ScopeKnirvBacked {
		t.Fatalf("ScopeForSession = %q, want %q", got, ScopeKnirvBacked)
	}
}

func TestVerifyHostAttestationSessionFailsClosed(t *testing.T) {
	att, address := sessionAttestation(t)
	res := sessionIssuerRegistry("issuer-session-1", address)
	otherAddr := sessionTestSigner(t, "other").Address()
	cases := []struct {
		name string
		att  SignedHostAttestation
		res  SessionResolver
		stem string
	}{
		{"wrong registered address", att, sessionIssuerRegistry("issuer-session-1", otherAddr), "stem-1"},
		{"unknown key id", att, sessionIssuerRegistry("someone-else", address), "stem-1"},
		{"nil registry", att, nil, "stem-1"},
		{"attested stem differs", att, res, "stem-2"},
		{"tampered tier", func() SignedHostAttestation { a := att; a.Body.Tier = HostingEverythingElse; return a }(), res, "stem-1"},
		{"tampered stem", func() SignedHostAttestation { a := att; a.Body.StemID = "stem-9"; return a }(), res, "stem-9"},
		{"legacy algorithm label", func() SignedHostAttestation { a := att; a.Algorithm = AlgorithmEd25519; return a }(), res, "stem-1"},
		{"truncated envelope", func() SignedHostAttestation { a := att; a.Signature = a.Signature[:len(a.Signature)/2]; return a }(), res, "stem-1"},
		{"no signature", SignedHostAttestation{Body: scopeBody(), KeyID: "issuer-session-1", Algorithm: SessionEnvelopeAlgorithm}, res, "stem-1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := VerifyHostAttestationSession(c.att, c.stem, c.res, scopeNow); got != HostingEverythingElse {
				t.Fatalf("VerifyHostAttestationSession = %q, want %q", got, HostingEverythingElse)
			}
		})
	}
}

func TestLegacyVerifierRefusesEnvelopeAttestation(t *testing.T) {
	att, _ := sessionAttestation(t)
	if got := VerifyHostAttestation(att, "stem-1", scopeTrusted(), scopeNow); got != HostingEverythingElse {
		t.Fatalf("legacy verifier accepted an envelope attestation: %q", got)
	}
}

func TestScopeForSessionNeedsRegisteredKey(t *testing.T) {
	if got := ScopeForSession(HostingKnirvHosted, "issuer-session-1", nil); got != ScopeSelfAttested {
		t.Fatalf("nil registry = %q, want %q", got, ScopeSelfAttested)
	}
	if got := ScopeForSession(HostingEverythingElse, "issuer-session-1", sessionIssuerRegistry("issuer-session-1", "knirv1x")); got != ScopeSelfAttested {
		t.Fatalf("everything_else tier = %q, want %q", got, ScopeSelfAttested)
	}
}
