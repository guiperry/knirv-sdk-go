package dveevidence

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"
)

// SYNTHETIC test keys only: derived inside the test from a fixed seed. They are not
// real keys and no real KNIRV issuer key exists in this repository.
func scopeIssuerKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func scopeTestKey(b byte) ed25519.PublicKey {
	k := make(ed25519.PublicKey, ed25519.PublicKeySize)
	k[0] = b
	return k
}

var scopeNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

const scopeIssuerID = "test-issuer-1"

func scopeTrusted() IssuerResolver {
	return IssuerResolverFromPublicKeys(map[string]ed25519.PublicKey{
		scopeIssuerID: scopeIssuerKey(1).Public().(ed25519.PublicKey),
	})
}

func scopeBody() HostAttestationBody {
	return HostAttestationBody{
		Schema: HostAttestationSchema, HostID: "host-1", StemID: "stem-1", Tier: HostingKnirvHosted,
		IssuedAtUnix: scopeNow.Add(-time.Hour).Unix(), ExpiresAtUnix: scopeNow.Add(time.Hour).Unix(), Nonce: "nonce-0001",
	}
}

// scopeSign is test-only issuer tooling: the package itself has no signing helper.
func scopeSign(t *testing.T, priv ed25519.PrivateKey, keyID string, b HostAttestationBody) SignedHostAttestation {
	t.Helper()
	msg, err := HostAttestationSigningBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return SignedHostAttestation{Body: b, KeyID: keyID, Signature: ed25519.Sign(priv, msg)}
}

func scopeValid(t *testing.T) SignedHostAttestation {
	return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, scopeBody())
}

// V N5 control: the isolating window rows above differ from a valid attestation only in
// the field under test, so the same shape with expires after issue IS accepted.
func TestVerifyHostAttestationWindowControlRowIsAccepted(t *testing.T) {
	b := scopeBody()
	b.IssuedAtUnix = scopeNow.Add(10 * time.Second).Unix()
	b.ExpiresAtUnix = scopeNow.Add(30 * time.Second).Unix()
	att := scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
	if got := VerifyHostAttestation(att, "stem-1", scopeTrusted(), scopeNow); got != HostingKnirvHosted {
		t.Fatalf("issued 10s ahead (inside the skew), expiring after: %q, want %q", got, HostingKnirvHosted)
	}
}

func TestVerifyHostAttestationValidIsKnirvHosted(t *testing.T) {
	if got := VerifyHostAttestation(scopeValid(t), "stem-1", scopeTrusted(), scopeNow); got != HostingKnirvHosted {
		t.Fatalf("valid attestation = %q, want %q", got, HostingKnirvHosted)
	}
}

// Every row must fail closed to everything_else, and the valid control above proves
// each mutation is the only difference.
func TestVerifyHostAttestationFailsClosed(t *testing.T) {
	rows := []struct {
		name string
		att  func(t *testing.T) SignedHostAttestation
		stem string
		res  IssuerResolver
		now  time.Time
	}{
		{"wrong signing key", func(t *testing.T) SignedHostAttestation {
			return scopeSign(t, scopeIssuerKey(2), scopeIssuerID, scopeBody())
		}, "stem-1", scopeTrusted(), scopeNow},
		{"key id unknown to the issuer set", func(t *testing.T) SignedHostAttestation {
			return scopeSign(t, scopeIssuerKey(1), "other-id", scopeBody())
		}, "stem-1", scopeTrusted(), scopeNow},
		{"empty key id", func(t *testing.T) SignedHostAttestation { return scopeSign(t, scopeIssuerKey(1), "", scopeBody()) }, "stem-1", scopeTrusted(), scopeNow},
		{"expired", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-1", scopeTrusted(), scopeNow.Add(2 * time.Hour)},
		{"expires exactly now", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-1", scopeTrusted(), scopeNow.Add(time.Hour)},
		{"issued in the future", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-1", scopeTrusted(), scopeNow.Add(-3 * time.Hour)},
		// Isolating rows for the window checks (V N5): in each row ONLY the named
		// condition rejects the attestation.
		// expires < issued, yet now < expires and issued is inside the skew, so only
		// b.ExpiresAtUnix <= b.IssuedAtUnix rejects it.
		{"expiry before issue", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.IssuedAtUnix = scopeNow.Add(30 * time.Second).Unix()
			b.ExpiresAtUnix = scopeNow.Add(10 * time.Second).Unix()
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		// expires == issued, both just ahead of now and inside the skew.
		{"expiry equals issue", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.IssuedAtUnix = scopeNow.Add(10 * time.Second).Unix()
			b.ExpiresAtUnix = b.IssuedAtUnix
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"tampered tier after signing", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.Tier = HostingEverythingElse
			a := scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
			a.Body.Tier = HostingKnirvHosted // a Stem or host edits the tier
			return a
		}, "stem-1", scopeTrusted(), scopeNow},
		{"tampered stem after signing", func(t *testing.T) SignedHostAttestation {
			a := scopeValid(t)
			a.Body.StemID = "stem-2"
			return a
		}, "stem-2", scopeTrusted(), scopeNow},
		{"truncated signature", func(t *testing.T) SignedHostAttestation {
			a := scopeValid(t)
			a.Signature = a.Signature[:10]
			return a
		}, "stem-1", scopeTrusted(), scopeNow},
		{"attestation is for another stem", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-2", scopeTrusted(), scopeNow},
		{"empty stem id asked", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "", scopeTrusted(), scopeNow},
		{"signed tier is everything_else", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.Tier = HostingEverythingElse
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"signed tier is another spelling", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.Tier = "KNIRV_HOSTED"
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"wrong schema", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.Schema = "knirv.host-attestation.v0"
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"no host id", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.HostID = ""
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"no nonce", func(t *testing.T) SignedHostAttestation {
			b := scopeBody()
			b.Nonce = ""
			return scopeSign(t, scopeIssuerKey(1), scopeIssuerID, b)
		}, "stem-1", scopeTrusted(), scopeNow},
		{"empty issuer set", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-1", IssuerResolverFromPublicKeys(nil), scopeNow},
		{"nil resolver (no issuer key configured)", func(t *testing.T) SignedHostAttestation { return scopeValid(t) }, "stem-1", nil, scopeNow},
		{"zero attestation", func(t *testing.T) SignedHostAttestation { return SignedHostAttestation{} }, "stem-1", scopeTrusted(), scopeNow},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := VerifyHostAttestation(row.att(t), row.stem, row.res, row.now); got != HostingEverythingElse {
				t.Fatalf("got %q, want %q", got, HostingEverythingElse)
			}
		})
	}
}

// V N1: a resolver that returns the RIGHT 32-byte key with ok=false must not count.
func TestVerifyHostAttestationResolverOkFalseIsEverythingElse(t *testing.T) {
	right := scopeIssuerKey(1).Public().(ed25519.PublicKey)
	res := IssuerResolver(func(string) (ed25519.PublicKey, bool) { return right, false })
	if got := VerifyHostAttestation(scopeValid(t), "stem-1", res, scopeNow); got != HostingEverythingElse {
		t.Fatalf("ok=false with the right key = %q, want %q", got, HostingEverythingElse)
	}
}

func TestVerifyHostAttestationMalformedResolvedKeyIsEverythingElse(t *testing.T) {
	for name, key := range map[string]ed25519.PublicKey{"nil": nil, "empty": {}, "short": make(ed25519.PublicKey, 5), "long": make(ed25519.PublicKey, 40)} {
		res := IssuerResolver(func(string) (ed25519.PublicKey, bool) { return key, true })
		if got := VerifyHostAttestation(scopeValid(t), "stem-1", res, scopeNow); got != HostingEverythingElse {
			t.Fatalf("%s key: %q, want %q", name, got, HostingEverythingElse)
		}
	}
}

// A Stem's own claim never counts: ParseHostingTier only recognises the exact string,
// and VerifyHostAttestation takes no tier string, so the claim has no way in.
func TestStemClaimedTierNeverCounts(t *testing.T) {
	for _, raw := range []string{"", "bogus", "KNIRV_HOSTED", "Knirv_Hosted", " knirv_hosted", "knirv_hosted ", "knirv-hosted", "self_run", "third_party", "everything_else"} {
		if got := ParseHostingTier(raw); got != HostingEverythingElse {
			t.Fatalf("ParseHostingTier(%q) = %q, want %q", raw, got, HostingEverythingElse)
		}
		if got := ScopeFor(HostingTier(raw), scopeIssuerID, scopeTrusted()); got != ScopeSelfAttested {
			t.Fatalf("ScopeFor(tier %q) = %q, want %q", raw, got, ScopeSelfAttested)
		}
	}
	if ParseHostingTier("knirv_hosted") != HostingKnirvHosted {
		t.Fatal("the exact value must parse to itself")
	}
	// A claim with no attestation (zero value) gets no tier.
	if got := VerifyHostAttestation(SignedHostAttestation{}, "stem-1", scopeTrusted(), scopeNow); got != HostingEverythingElse {
		t.Fatalf("no attestation = %q", got)
	}
}

func TestScopeForHostedWithTrustedKeyIsKnirvBacked(t *testing.T) {
	if got := ScopeFor(HostingKnirvHosted, scopeIssuerID, scopeTrusted()); got != ScopeKnirvBacked {
		t.Fatalf("ScopeFor = %q, want %q", got, ScopeKnirvBacked)
	}
}

func TestScopeForHostedWithUntrustedKeyIsSelfAttested(t *testing.T) {
	if got := ScopeFor(HostingKnirvHosted, "some-other-key", scopeTrusted()); got != ScopeSelfAttested {
		t.Fatalf("ScopeFor = %q, want %q", got, ScopeSelfAttested)
	}
}

func TestScopeForEverythingElseIsSelfAttestedEvenWithTrustedKey(t *testing.T) {
	if got := ScopeFor(HostingEverythingElse, scopeIssuerID, scopeTrusted()); got != ScopeSelfAttested {
		t.Fatalf("everything_else with a trusted key = %q, want %q", got, ScopeSelfAttested)
	}
}

func TestScopeForNilResolverAndEmptyKeyIDFailClosed(t *testing.T) {
	if got := ScopeFor(HostingKnirvHosted, scopeIssuerID, nil); got != ScopeSelfAttested {
		t.Fatalf("nil resolver = %q", got)
	}
	asked := false
	res := IssuerResolver(func(string) (ed25519.PublicKey, bool) { asked = true; return scopeTestKey(1), true })
	if got := ScopeFor(HostingKnirvHosted, "", res); got != ScopeSelfAttested || asked {
		t.Fatalf("empty key id = %q (resolver asked: %v)", got, asked)
	}
}

// V N1 (ScopeFor side): a well-formed 32-byte key with ok=false must not count.
func TestScopeForWellFormedKeyWithOkFalseIsSelfAttested(t *testing.T) {
	res := IssuerResolver(func(string) (ed25519.PublicKey, bool) { return scopeTestKey(1), false })
	if got := ScopeFor(HostingKnirvHosted, scopeIssuerID, res); got != ScopeSelfAttested {
		t.Fatalf("ok=false with a 32-byte key = %q, want %q", got, ScopeSelfAttested)
	}
}

func TestScopeForMalformedResolvedKeyIsSelfAttested(t *testing.T) {
	for name, key := range map[string]ed25519.PublicKey{"nil": nil, "empty": {}, "short": make(ed25519.PublicKey, 5), "long": make(ed25519.PublicKey, 40)} {
		res := IssuerResolver(func(string) (ed25519.PublicKey, bool) { return key, true })
		if got := ScopeFor(HostingKnirvHosted, scopeIssuerID, res); got != ScopeSelfAttested {
			t.Fatalf("%s key: %q, want %q", name, got, ScopeSelfAttested)
		}
	}
}

// End to end: the proof label needs BOTH a valid attestation and a trusted proof signer.
func TestProofScopeNeedsAttestationAndTrustedSigner(t *testing.T) {
	tier := VerifyHostAttestation(scopeValid(t), "stem-1", scopeTrusted(), scopeNow)
	if got := ScopeFor(tier, scopeIssuerID, scopeTrusted()); got != ScopeKnirvBacked {
		t.Fatalf("attested + trusted signer = %q, want %q", got, ScopeKnirvBacked)
	}
	bad := VerifyHostAttestation(scopeSign(t, scopeIssuerKey(2), scopeIssuerID, scopeBody()), "stem-1", scopeTrusted(), scopeNow)
	if got := ScopeFor(bad, scopeIssuerID, scopeTrusted()); got != ScopeSelfAttested {
		t.Fatalf("bad attestation + trusted signer = %q, want %q", got, ScopeSelfAttested)
	}
	if got := ScopeFor(tier, "untrusted-signer", scopeTrusted()); got != ScopeSelfAttested {
		t.Fatalf("attested + untrusted signer = %q, want %q", got, ScopeSelfAttested)
	}
}

// The issuer set is a distinct type from the bundle-verification resolver: a bare
// KeyResolver would not compile as an IssuerResolver; handing the general set over
// takes an explicit conversion, which is the caller's choice.
func TestIssuerResolverIsNotTheGeneralResolverType(t *testing.T) {
	general := ResolverFromPublicKeys(map[string]ed25519.PublicKey{"self-run-key": scopeTestKey(2)})
	if got := ScopeFor(HostingKnirvHosted, "self-run-key", IssuerResolver(general)); got != ScopeKnirvBacked {
		t.Fatalf("explicit conversion = %q (the label then rests on the caller's choice)", got)
	}
	if got := ScopeFor(HostingKnirvHosted, "self-run-key", scopeTrusted()); got != ScopeSelfAttested {
		t.Fatalf("issuer set = %q, want %q", got, ScopeSelfAttested)
	}
}

func TestScopeValuesAreDistinctFromTrustLevels(t *testing.T) {
	trust := map[string]bool{TrustUnsupervised: true, TrustRecorded: true, TrustSigned: true, TrustPolicyVerified: true, TrustSourceVerified: true, TrustCertified: true}
	for _, v := range []string{string(ScopeKnirvBacked), string(ScopeSelfAttested), string(HostingKnirvHosted), string(HostingEverythingElse), HostAttestationSchema} {
		if trust[v] {
			t.Fatalf("%q collides with a TrustLevel value", v)
		}
	}
}
