package dveevidence

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	knirvsigning "github.com/guiperry/knirv-sdk-go/signing"
)

// S2 tests reuse the S1 helpers (testBase, testStemID, testKeyID, seedSigner,
// testSigner, testRecord, testExportRequest, goldenFeed) from
// proofexport_test.go: the gate must copy both S1 files and both S2 files into
// the module copy.

func s2Now() time.Time { return testBase.Add(72 * time.Hour) }

// s2Issuer is a KNIRV hosting-attestation issuer. Attestations are KNIRV-issued
// ed25519 documents (the attestation format is unchanged by T-710), so the test
// issuer keeps an ed25519 key; no ed25519 bundle or manifest is ever signed here.
type s2Issuer struct {
	KeyID string
	priv  ed25519.PrivateKey
}

func s2NewIssuer(keyID string, b byte) s2Issuer {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b
	}
	return s2Issuer{KeyID: keyID, priv: ed25519.NewKeyFromSeed(seed)}
}

// s2KnirvIssuer is the KNIRV issuer for the Stem's key id: its attestations and
// its ProofIssuers entry both use testKeyID.
var s2KnirvIssuer = s2NewIssuer(testKeyID, 42)

func s2IssuerSet(i s2Issuer) IssuerResolver {
	return IssuerResolverFromPublicKeys(map[string]ed25519.PublicKey{i.KeyID: i.priv.Public().(ed25519.PublicKey)})
}

// s2SessionKeys registers the Stem's session key under testKeyID, the SDK
// address and chain the manifest and records must verify against.
func s2SessionKeys(s knirvsigning.RemoteSigner) SessionResolver {
	return ResolverFromSessionKeys(map[string]SessionKey{
		testKeyID: {Address: s.Address(), ChainID: sessionTestChain},
	})
}

func s2Context(s knirvsigning.RemoteSigner) TrustContext {
	return TrustContext{
		SessionKeys:  s2SessionKeys(s),
		ProofIssuers: s2IssuerSet(s2KnirvIssuer),
		Now:          s2Now(),
	}
}

func s2Build(t *testing.T, s knirvsigning.RemoteSigner, records []SessionRecord) *ProofExport {
	t.Helper()
	x, err := ExportRange(testExportRequest(t, s, records))
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	return x
}

func s2Check(t *testing.T, r *ProofVerifyResult, name string) *CheckResult {
	t.Helper()
	for i := range r.Checks {
		if r.Checks[i].Name == name {
			return &r.Checks[i]
		}
	}
	t.Fatalf("check %q missing from %v", name, r.Checks)
	return nil
}

func s2EntryErrors(r *ProofVerifyResult) string {
	var b strings.Builder
	for i := range r.Entries {
		for _, e := range r.Entries[i].Errors {
			b.WriteString(e)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func s2HasWarning(r *ProofVerifyResult, want string) bool {
	for _, w := range r.Warnings {
		if strings.Contains(w, want) {
			return true
		}
	}
	return false
}

func s2HasError(r *ProofVerifyResult, want string) bool {
	for _, e := range r.Errors {
		if strings.Contains(e, want) {
			return true
		}
	}
	return false
}

// s2RecomputeBody recomputes every digest, the count and the root but keeps the
// old manifest signature (mutant m7/m8/m9 territory: the signature must fail).
func s2RecomputeBody(t *testing.T, x *ProofExport) {
	t.Helper()
	digests := make([]string, len(x.Entries))
	for i := range x.Entries {
		d, err := EntryDigest(x.Entries[i].Record, x.Entries[i].Evidence)
		if err != nil {
			t.Fatalf("EntryDigest: %v", err)
		}
		x.Entries[i].Digest = d
		digests[i] = d
	}
	x.EntryCount = len(x.Entries)
	x.EntryRoot = MerkleRoot(digests)
}

// s2Resign recomputes the body and signs the manifest again: after it the only
// remaining errors are the ones the test is looking for.
func s2Resign(t *testing.T, x *ProofExport, s knirvsigning.RemoteSigner) {
	t.Helper()
	s2RecomputeBody(t, x)
	sig, err := SignProofExportClaim(s, testKeyID, sessionTestChain, ClaimFor(x), s2Now())
	if err != nil {
		t.Fatalf("SignProofExportClaim: %v", err)
	}
	x.Signature = sig
}

func s2PolicyRecord(t *testing.T, s knirvsigning.RemoteSigner, sessionID string, completed time.Time, p *Policy) SessionRecord {
	t.Helper()
	rec := testRecord(t, s, sessionID, completed)
	h, err := CanonicalPolicyHash(p)
	if err != nil {
		t.Fatalf("CanonicalPolicyHash: %v", err)
	}
	rec.Bundle.PolicyHash = h
	if err := SignEnvelope(context.Background(), s, testKeyID, sessionTestChain, &rec.Bundle, completed); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	return rec
}

func s2Attestation(t *testing.T, issuer s2Issuer, stemID string, tier HostingTier, issued, expires time.Time) *SignedHostAttestation {
	t.Helper()
	body := HostAttestationBody{
		Schema:        HostAttestationSchema,
		HostID:        "host-s2",
		StemID:        stemID,
		Tier:          tier,
		IssuedAtUnix:  issued.Unix(),
		ExpiresAtUnix: expires.Unix(),
		Nonce:         "nonce-s2",
	}
	msg, err := HostAttestationSigningBytes(body)
	if err != nil {
		t.Fatalf("HostAttestationSigningBytes: %v", err)
	}
	return &SignedHostAttestation{Body: body, KeyID: issuer.KeyID, Signature: ed25519.Sign(issuer.priv, msg)}
}

type s2FeedVerifier struct {
	mode  string
	err   error
	calls int
}

func (f *s2FeedVerifier) VerifyFeed(feed *FeedExport, cortexID string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	return f.mode, nil
}

var s2TrustLevels = []string{TrustUnsupervised, TrustRecorded, TrustSigned, TrustPolicyVerified, TrustSourceVerified, TrustCertified}

// s2AssertNoTrustLevel is the §4.5 redaction check: a structured walk over the
// serialized result (not a substring search). It refuses the report's label
// keys and any of the six levels as an exact value, and the summary may not
// contain one either.
func s2AssertNoTrustLevel(t *testing.T, r *ProofVerifyResult) {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	bannedKeys := map[string]bool{"trust_level": true, "verified_at": true, "hosting": true, "authority": true}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch node := v.(type) {
		case map[string]any:
			for k, child := range node {
				if bannedKeys[k] {
					t.Errorf("forbidden field %q at %s", k, path)
				}
				walk(child, path+k+".")
			}
		case []any:
			for _, child := range node {
				walk(child, path)
			}
		case string:
			for _, level := range s2TrustLevels {
				if node == level {
					t.Errorf("trust level %q leaked as a value at %s", level, path)
				}
			}
		}
	}
	walk(tree, "")
	for _, level := range s2TrustLevels {
		if strings.Contains(r.Summary, level) {
			t.Errorf("summary %q contains trust level %q", r.Summary, level)
		}
	}
}

// TestVerifyKnirvBacked is V1: registry-hosted key in the KNIRV issuer set with a
// policy gets the KNIRV label from the verifier's own inputs.
func TestVerifyKnirvBacked(t *testing.T) {
	s := testSigner(t)
	p := &Policy{AllowedCommands: []string{"go test"}, AllowNetwork: true}
	x := s2Build(t, s, []SessionRecord{s2PolicyRecord(t, s, "s-1", testBase.Add(time.Hour), p)})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	ctx.Policy = p
	r := VerifyProofExport(x, ctx)
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if r.HostingTier != string(HostingKnirvHosted) || r.ProofScope != string(ScopeKnirvBacked) {
		t.Fatalf("tier/scope = %q/%q, want knirv_hosted/knirv_backed", r.HostingTier, r.ProofScope)
	}
	if r.TrustAuthority != ProofTrustAuthorityKnirv || r.TrustLabel != TrustPolicyVerified {
		t.Fatalf("label = %q (%s), want %q (KNIRV)", r.TrustLabel, r.TrustAuthority, TrustPolicyVerified)
	}
	if len(r.Entries) != 1 || r.Entries[0].TrustLabel != TrustPolicyVerified || r.Entries[0].TrustAuthority != ProofTrustAuthorityKnirv {
		t.Fatalf("entry labels = %#v", r.Entries)
	}
	if !s2Check(t, r, "manifest_signature").Passed {
		t.Fatal("manifest_signature did not pass")
	}
}

// TestVerifySelfAttestedRedaction is V2 (and m2/m2b): no registry and no
// attestation means self-attested, and the result carries no KNIRV level and no
// report summary anywhere.
func TestVerifySelfAttestedRedaction(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	r := VerifyProofExport(x, s2Context(s))
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if r.ProofScope != string(ScopeSelfAttested) || r.TrustLabel != ProofTrustLabelSelfAttested || r.TrustAuthority != ProofTrustAuthoritySelf {
		t.Fatalf("label = %q/%q/%q, want self_attested/self-attested/self", r.ProofScope, r.TrustLabel, r.TrustAuthority)
	}
	if r.HostingTier != string(HostingEverythingElse) {
		t.Fatalf("hosting tier = %q, want everything_else", r.HostingTier)
	}
	if len(r.Entries) != 1 || r.Entries[0].TrustLabel != ProofTrustLabelSelfAttested || r.Entries[0].TrustAuthority != ProofTrustAuthoritySelf {
		t.Fatalf("entry labels = %#v", r.Entries)
	}
	s2AssertNoTrustLevel(t, r)
}

// TestVerifyChangedRecord is V3 (m7): a record changed after signing breaks the
// entry digest.
func TestVerifyChangedRecord(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	x.Entries[0].Record.SessionID = "s-changed"
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("changed record was accepted")
	}
	if s2Check(t, r, "entry_digest").Passed {
		t.Fatal("entry_digest passed for a changed record")
	}
	if !strings.Contains(s2EntryErrors(r), "entry digest does not match") {
		t.Fatalf("entry errors = %q", s2EntryErrors(r))
	}
}

// TestVerifyRecomputedBodyKeepsOldSignature is V4 (m9): even with every digest
// and the root recomputed, a changed record fails the manifest signature.
func TestVerifyRecomputedBodyKeepsOldSignature(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	x.Entries[0].Record.SessionID = "s-changed"
	s2RecomputeBody(t, x)
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("recomputed body with the old signature was accepted")
	}
	if s2Check(t, r, "manifest_signature").Passed {
		t.Fatal("manifest_signature passed")
	}
}

// TestVerifyDroppedOrReorderedEntry is V5 (m8): the root binds the entry set and
// its order.
func TestVerifyDroppedOrReorderedEntry(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{
		testRecord(t, s, "s-1", testBase.Add(time.Hour)),
		testRecord(t, s, "s-2", testBase.Add(2*time.Hour)),
	})
	dropped := *x
	dropped.Entries = append([]ProofEntry(nil), x.Entries[1:]...)
	dropped.EntryCount = 1
	if r := VerifyProofExport(&dropped, s2Context(s)); r.Valid || s2Check(t, r, "entry_root").Passed {
		t.Fatalf("dropped entry accepted: valid=%v", r.Valid)
	}
	reordered := *x
	reordered.Entries = []ProofEntry{x.Entries[1], x.Entries[0]}
	if r := VerifyProofExport(&reordered, s2Context(s)); r.Valid || s2Check(t, r, "entry_root").Passed {
		t.Fatalf("reordered entries accepted: valid=%v", r.Valid)
	}
}

// TestVerifyDuplicateEntry is V6 (m13): duplicates are refused by session and by
// digest.
func TestVerifyDuplicateEntry(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	x.Entries = append(x.Entries, x.Entries[0])
	x.EntryCount = 2
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("duplicate entry accepted")
	}
	if !strings.Contains(s2EntryErrors(r), "duplicate session") || !strings.Contains(s2EntryErrors(r), "duplicate entry digest") {
		t.Fatalf("entry errors = %q", s2EntryErrors(r))
	}
}

// TestVerifyForeignDVEID is V7 (m11): every entry's DVEID must be the export Stem.
func TestVerifyForeignDVEID(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	x.Entries[0].Record.DVEID = "stem-other"
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("foreign DVEID accepted")
	}
	if !strings.Contains(s2EntryErrors(r), "bound to another Stem") {
		t.Fatalf("entry errors = %q", s2EntryErrors(r))
	}
}

// TestVerifyManifestSignature is V8/V9/V10: unsigned, signed by another key, and
// an unknown key id are all invalid, and the file cannot supply a key.
func TestVerifyManifestSignature(t *testing.T) {
	s := testSigner(t)

	unsigned := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	unsigned.Signature = nil
	if r := VerifyProofExport(unsigned, s2Context(s)); r.Valid || s2Check(t, r, "manifest_signature").Passed {
		t.Fatal("unsigned manifest accepted")
	}

	wrongKey := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	other := seedSigner(t, testKeyID, 9)
	sig, err := SignProofExportClaim(other, testKeyID, sessionTestChain, ClaimFor(wrongKey), s2Now())
	if err != nil {
		t.Fatalf("SignProofExportClaim: %v", err)
	}
	wrongKey.Signature = sig
	if r := VerifyProofExport(wrongKey, s2Context(s)); r.Valid || s2Check(t, r, "manifest_signature").Passed {
		t.Fatal("manifest signed by another key accepted")
	}

	unknownKey := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	unknownKey.KeyID = "unknown-key"
	r := VerifyProofExport(unknownKey, s2Context(s))
	if r.Valid {
		t.Fatal("unknown key id accepted")
	}
	if s2Check(t, r, "bundle_key").Passed {
		t.Fatal("bundle_key passed for an unknown key")
	}
}

// TestParseProofExport is V11 (m1/m17): unknown fields are refused, so a file
// cannot add a hosting claim, a trust label or a key.
func TestParseProofExport(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := ParseProofExport(raw); err != nil {
		t.Fatalf("round trip refused: %v", err)
	}
	for _, field := range []string{
		`"hosting":"knirv_hosted"`,
		`"trust_label":"certified"`,
		`"public_key":"cHVibGlj"`,
	} {
		var tree map[string]any
		if err := json.Unmarshal(raw, &tree); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		var extra map[string]any
		if err := json.Unmarshal([]byte("{"+field+"}"), &extra); err != nil {
			t.Fatalf("unmarshal extra: %v", err)
		}
		for k, v := range extra {
			tree[k] = v
		}
		tampered, err := json.Marshal(tree)
		if err != nil {
			t.Fatalf("marshal tampered: %v", err)
		}
		if _, err := ParseProofExport(tampered); err == nil {
			t.Fatalf("ParseProofExport accepted %s", field)
		}
	}
}

// TestVerifyAttestationTiers is V12-V15 (m3/m4/m5): the attestation is verified
// (key, signature, stem, window) before its tier is used.
func TestVerifyAttestationTiers(t *testing.T) {
	s := testSigner(t)
	now := s2Now()
	build := func(att *SignedHostAttestation) *ProofExport {
		req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
		req.HostAttestation = att
		x, err := ExportRange(req)
		if err != nil {
			t.Fatalf("ExportRange: %v", err)
		}
		return x
	}
	ctx := s2Context(s)
	ctx.AttestationIssuers = s2IssuerSet(s2KnirvIssuer)
	ctx.Registry = nil

	valid := build(s2Attestation(t, s2KnirvIssuer, testStemID, HostingKnirvHosted, now.Add(-time.Minute), now.Add(time.Hour)))
	r := VerifyProofExport(valid, ctx)
	if !r.Valid || r.ProofScope != string(ScopeKnirvBacked) {
		t.Fatalf("valid attestation: valid=%v scope=%q errors=%v", r.Valid, r.ProofScope, r.Errors)
	}

	otherStem := build(s2Attestation(t, s2KnirvIssuer, "stem-other", HostingKnirvHosted, now.Add(-time.Minute), now.Add(time.Hour)))
	if r := VerifyProofExport(otherStem, ctx); !r.Valid || r.ProofScope != string(ScopeSelfAttested) {
		t.Fatalf("attestation for another stem: valid=%v scope=%q", r.Valid, r.ProofScope)
	}

	expired := build(s2Attestation(t, s2KnirvIssuer, testStemID, HostingKnirvHosted, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	if r := VerifyProofExport(expired, ctx); !r.Valid || r.ProofScope != string(ScopeSelfAttested) {
		t.Fatalf("expired attestation: valid=%v scope=%q", r.Valid, r.ProofScope)
	}

	untrusted := build(s2Attestation(t, s2NewIssuer("other-issuer", 9), testStemID, HostingKnirvHosted, now.Add(-time.Minute), now.Add(time.Hour)))
	if r := VerifyProofExport(untrusted, ctx); !r.Valid || r.ProofScope != string(ScopeSelfAttested) {
		t.Fatalf("untrusted issuer: valid=%v scope=%q", r.Valid, r.ProofScope)
	}
}

// TestVerifyScopeNeedsIssuerSet is V16 (m6/m18): a hosted tier alone is not
// enough; the signing key must be in the KNIRV proof-issuer set, not the general
// bundle-key set.
func TestVerifyScopeNeedsIssuerSet(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	ctx.ProofIssuers = s2IssuerSet(s2NewIssuer("some-issuer", 9))
	r := VerifyProofExport(x, ctx)
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if r.ProofScope != string(ScopeSelfAttested) || r.TrustLabel != ProofTrustLabelSelfAttested {
		t.Fatalf("hosted tier without an issuer key gave scope %q label %q", r.ProofScope, r.TrustLabel)
	}
}

// TestVerifyLowerTierWins is V17 (H13): registry everything_else plus a hosted
// attestation is still self-attested, with a warning.
func TestVerifyLowerTierWins(t *testing.T) {
	s := testSigner(t)
	now := s2Now()
	req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	req.HostAttestation = s2Attestation(t, s2KnirvIssuer, testStemID, HostingKnirvHosted, now.Add(-time.Minute), now.Add(time.Hour))
	x, err := ExportRange(req)
	if err != nil {
		t.Fatalf("ExportRange: %v", err)
	}
	ctx := s2Context(s)
	ctx.AttestationIssuers = s2IssuerSet(s2KnirvIssuer)
	ctx.Registry = map[string]string{testKeyID: string(HostingEverythingElse)}
	r := VerifyProofExport(x, ctx)
	if !r.Valid || r.ProofScope != string(ScopeSelfAttested) {
		t.Fatalf("lower tier did not win: valid=%v scope=%q", r.Valid, r.ProofScope)
	}
	if !s2HasWarning(r, "disagree") {
		t.Fatalf("no disagreement warning: %v", r.Warnings)
	}
}

// TestVerifyRegistryHosted is V18: registry hosted with the issuer key and no
// attestation is knirv-backed.
func TestVerifyRegistryHosted(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	r := VerifyProofExport(x, ctx)
	if !r.Valid || r.ProofScope != string(ScopeKnirvBacked) {
		t.Fatalf("registry hosted: valid=%v scope=%q", r.Valid, r.ProofScope)
	}
}

// TestVerifyRecordOutsideRange is V19 (m12): an entry completed outside the
// declared range is invalid.
func TestVerifyRecordOutsideRange(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	x.Entries[0].Record.CompletedAt = testBase.Add(100 * time.Hour).Format(time.RFC3339)
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("out-of-range record accepted")
	}
	if !strings.Contains(s2EntryErrors(r), "outside the export range") {
		t.Fatalf("entry errors = %q", s2EntryErrors(r))
	}
}

// TestVerifyExportLabelIsLowest is V20 (m14): one policy-verified and one
// policy-violating entry give the export label signed, not the highest.
func TestVerifyExportLabelIsLowest(t *testing.T) {
	s := testSigner(t)
	p := &Policy{DeniedCommands: []string{"git push"}, AllowNetwork: true}
	clean := s2PolicyRecord(t, s, "s-1", testBase.Add(time.Hour), p)
	warned := s2PolicyRecord(t, s, "s-2", testBase.Add(2*time.Hour), p)
	warned.Bundle.PermissionDecisions = []PermissionDecision{{
		ID:         "d-1",
		Timestamp:  testBase.Add(2 * time.Hour).Format(time.RFC3339),
		EventType:  "command",
		Action:     "approved",
		Input:      "git push --force",
		PolicyHash: warned.Bundle.PolicyHash,
		Denied:     false,
	}}
	if err := SignEnvelope(context.Background(), s, testKeyID, sessionTestChain, &warned.Bundle, testBase.Add(2*time.Hour)); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	x := s2Build(t, s, []SessionRecord{clean, warned})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	ctx.Policy = p
	r := VerifyProofExport(x, ctx)
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if r.Entries[0].TrustLabel != TrustPolicyVerified || r.Entries[1].TrustLabel != TrustSigned {
		t.Fatalf("entry labels = %q, %q", r.Entries[0].TrustLabel, r.Entries[1].TrustLabel)
	}
	if r.TrustLabel != TrustSigned {
		t.Fatalf("export label = %q, want the lowest %q", r.TrustLabel, TrustSigned)
	}
}

// TestVerifyPolicyCap is V21 (m19): without a policy the KNIRV level is capped
// at signed with a warning.
func TestVerifyPolicyCap(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	r := VerifyProofExport(x, ctx)
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if r.TrustLabel != TrustSigned || r.Entries[0].TrustLabel != TrustSigned {
		t.Fatalf("label = %q entry = %q, want signed", r.TrustLabel, r.Entries[0].TrustLabel)
	}
	if !s2HasWarning(r, "capped") {
		t.Fatalf("no cap warning: %v", r.Warnings)
	}
}

// TestVerifyPolicyHashMismatch is V22 (XREAD F2 advisory): a policy that does
// not hash to the bundle's policy_hash is a warning and blocks the KNIRV level.
func TestVerifyPolicyHashMismatch(t *testing.T) {
	s := testSigner(t)
	p := &Policy{AllowNetwork: true}
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	ctx.Policy = p
	r := VerifyProofExport(x, ctx)
	if !r.Valid {
		t.Fatalf("want valid, errors: %v", r.Errors)
	}
	if !s2HasWarning(r, "policy hash does not match") {
		t.Fatalf("no mismatch warning: %v", r.Warnings)
	}
	if r.TrustLabel != TrustSigned {
		t.Fatalf("label = %q, want signed", r.TrustLabel)
	}
}

// TestVerifyCertificateHashStable is V23 and V27 (m20/m21): the certificate
// hash is reproducible, changes only with the inputs, and no clock value
// (verified_at) reaches the result.
func TestVerifyCertificateHashStable(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	ctx := s2Context(s)
	first := VerifyProofExport(x, ctx)
	second := VerifyProofExport(x, ctx)
	if !first.Valid || !second.Valid {
		t.Fatalf("want valid: %v / %v", first.Errors, second.Errors)
	}
	if first.CertificateHash == "" || first.CertificateHash != second.CertificateHash {
		t.Fatalf("certificate hash %q != %q", first.CertificateHash, second.CertificateHash)
	}
	otherClock := ctx
	otherClock.Now = ctx.Now.Add(48 * time.Hour)
	third := VerifyProofExport(x, otherClock)
	if third.CertificateHash != first.CertificateHash {
		t.Fatalf("a different wall clock changed the certificate hash: %q != %q", third.CertificateHash, first.CertificateHash)
	}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "verified_at") {
		t.Fatal("the result carries verified_at")
	}
}

// TestVerifyFeed is V24/V25 (m15/m16): the feed is bound by its digest and
// cortex id, verified only by the verifier, and unverified when none is set.
func TestVerifyFeed(t *testing.T) {
	s := testSigner(t)
	build := func() *ProofExport {
		req := testExportRequest(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
		req.Feed = goldenFeed()
		req.CortexID = req.Feed.CortexID
		x, err := ExportRange(req)
		if err != nil {
			t.Fatalf("ExportRange: %v", err)
		}
		return x
	}

	swapped := build()
	swapped.Feed.LastCortexSeq++
	if r := VerifyProofExport(swapped, s2Context(s)); r.Valid {
		t.Fatal("swapped feed accepted")
	}

	otherCortex := build()
	otherCortex.CortexID = "cortex-other"
	if r := VerifyProofExport(otherCortex, s2Context(s)); r.Valid || !s2HasError(r, "feed cortex id does not match") {
		t.Fatalf("cortex mismatch: valid=%v errors=%v", r.Valid, r.Errors)
	}

	ctx := s2Context(s)
	ctx.FeedVerifier = &s2FeedVerifier{err: errors.New("chain broken")}
	if r := VerifyProofExport(build(), ctx); r.Valid || r.Feed.Verified {
		t.Fatal("feed accepted when its verifier failed")
	}

	ctx = s2Context(s)
	fake := &s2FeedVerifier{mode: "whole"}
	ctx.FeedVerifier = fake
	r := VerifyProofExport(build(), ctx)
	if !r.Valid || !r.Feed.Verified || r.Feed.Mode != "whole" || fake.calls != 1 {
		t.Fatalf("verified feed: valid=%v feed=%#v calls=%d", r.Valid, r.Feed, fake.calls)
	}

	ctx = s2Context(s)
	r = VerifyProofExport(build(), ctx)
	if !r.Valid || r.Feed.Verified || !s2HasWarning(r, "no feed verifier") {
		t.Fatalf("unverified feed: valid=%v feed=%#v warnings=%v", r.Valid, r.Feed, r.Warnings)
	}
	ctx.RequireFeedVerified = true
	if r := VerifyProofExport(build(), ctx); r.Valid {
		t.Fatal("strict mode accepted an unverified feed")
	}
}

// TestVerifyMerkleSkipped is V26 (m22/m23): a skipped Merkle root with
// artifacts is an entry failure and no label, while the allowed skip (no
// artifacts) is a warning that caps the KNIRV level.
func TestVerifyMerkleSkipped(t *testing.T) {
	s := testSigner(t)
	p := &Policy{AllowNetwork: true}
	x := s2Build(t, s, []SessionRecord{s2PolicyRecord(t, s, "s-1", testBase.Add(time.Hour), p)})
	x.Entries[0].Evidence.ArtifactHashes = nil
	s2Resign(t, x, s)
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	ctx.Policy = p
	r := VerifyProofExport(x, ctx)
	if r.Valid {
		t.Fatal("entry with artifacts and no artifact evidence accepted")
	}
	if !strings.Contains(s2EntryErrors(r), "artifact Merkle root was not checked") {
		t.Fatalf("entry errors = %q", s2EntryErrors(r))
	}
	if r.Entries[0].TrustLabel != "" {
		t.Fatalf("rejected entry carries label %q", r.Entries[0].TrustLabel)
	}

	rec := s2PolicyRecord(t, s, "s-no-art", testBase.Add(time.Hour), p)
	rec.Bundle.ArtifactMerkleRoot = ""
	rec.Bundle.Artifacts = nil
	rec.Evidence.ArtifactHashes = nil
	if err := SignEnvelope(context.Background(), s, testKeyID, sessionTestChain, &rec.Bundle, testBase.Add(time.Hour)); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	allowed := s2Build(t, s, []SessionRecord{rec})
	r = VerifyProofExport(allowed, ctx)
	if !r.Valid {
		t.Fatalf("allowed Merkle skip rejected: %v", r.Errors)
	}
	if r.Entries[0].TrustLabel != TrustSigned {
		t.Fatalf("entry label = %q, want the capped signed", r.Entries[0].TrustLabel)
	}
	if !s2HasWarning(r, "Merkle root not checked") {
		t.Fatalf("no Merkle skip warning: %v", r.Warnings)
	}
}

// TestVerifyEmptyRootNeverMatches is V28 (m24): an empty entry_root in the file
// can never match the rebuilt root.
func TestVerifyEmptyRootNeverMatches(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	// s2Resign would recompute EntryRoot from the entries and undo the blanking,
	// so recompute the body, blank the root, then sign the manifest over it.
	s2RecomputeBody(t, x)
	x.EntryRoot = ""
	sig, err := SignProofExportClaim(s, testKeyID, sessionTestChain, ClaimFor(x), s2Now())
	if err != nil {
		t.Fatalf("SignProofExportClaim: %v", err)
	}
	x.Signature = sig
	r := VerifyProofExport(x, s2Context(s))
	if r.Valid {
		t.Fatal("empty entry_root accepted")
	}
	if s2Check(t, r, "entry_root").Passed {
		t.Fatal("entry_root passed with an empty declared root")
	}
}

// TestManifestBindsEveryHeaderField is V4/B10 at the verifier (m10): changing
// any header field without re-signing breaks the manifest signature.
func TestManifestBindsEveryHeaderField(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	mutations := map[string]func(*ProofExport){
		"schema":             func(y *ProofExport) { y.Schema = "other" },
		"export_id":          func(y *ProofExport) { y.ExportID = "exp-2" },
		"stem_id":            func(y *ProofExport) { y.StemID = "stem-other" },
		"cortex_id":          func(y *ProofExport) { y.CortexID = "cortex-1" },
		"key_id":             func(y *ProofExport) { y.KeyID = "key-other" },
		"from":               func(y *ProofExport) { y.From = "2026-11-20T00:00:00Z" },
		"to":                 func(y *ProofExport) { y.To = "2026-11-21T00:00:00Z" },
		"created_at":         func(y *ProofExport) { y.CreatedAt = "2026-11-22T00:00:00Z" },
		"entry_count":        func(y *ProofExport) { y.EntryCount++ },
		"entry_root":         func(y *ProofExport) { y.EntryRoot = "sha256:" + strings.Repeat("00", 32) },
		"feed_digest":        func(y *ProofExport) { y.FeedDigest = "sha256:" + strings.Repeat("00", 32) },
		"attestation_digest": func(y *ProofExport) { y.AttestationDigest = "sha256:" + strings.Repeat("00", 32) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			y := *x
			mutate(&y)
			r := VerifyProofExport(&y, s2Context(s))
			if r.Valid {
				t.Fatalf("%s mutation accepted", name)
			}
			if s2Check(t, r, "manifest_signature").Passed {
				t.Fatalf("%s is not bound by the manifest signature", name)
			}
		})
	}
}

// TestVerifyNilExport: a nil export is invalid, never a panic.
func TestVerifyNilExport(t *testing.T) {
	r := VerifyProofExport(nil, TrustContext{})
	if r.Valid || r.Summary == "" || r.CertificateHash == "" {
		t.Fatalf("nil export result = %#v", r)
	}
}

// TestCertificateHashChangesWithLabel: the certificate hash covers the label, so
// a self-attested and a KNIRV-backed verification of the same file differ.
func TestCertificateHashChangesWithLabel(t *testing.T) {
	s := testSigner(t)
	x := s2Build(t, s, []SessionRecord{testRecord(t, s, "s-1", testBase.Add(time.Hour))})
	self := VerifyProofExport(x, s2Context(s))
	ctx := s2Context(s)
	ctx.Registry = map[string]string{testKeyID: string(HostingKnirvHosted)}
	backed := VerifyProofExport(x, ctx)
	if self.CertificateHash == backed.CertificateHash {
		t.Fatal("the label is not covered by the certificate hash")
	}
}
