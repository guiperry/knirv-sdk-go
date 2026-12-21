package cortexbundle

import (
	"strings"
	"testing"
)

// setRecordID renames the single record in both the manifest entry and the
// carried record, so only the id rule can fail.
func setRecordID(b *Bundle, id string) {
	b.Manifest.Records[0].Body.RecordID = id
	b.Records[0].RecordID = id
}

func TestBundleColonIDRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	setRecordID(b, "rec-aa:1")
	fillSender(t, key, b)
	reSign(t, key, b)
	wantVerifyError(t, encodeBundle(t, b), VerifyOptions{}, CodeRecordBody)
}

func TestBundleOverlongIDRejected(t *testing.T) {
	b, key := newTestBundle(t, "alpha")
	setRecordID(b, "rec-"+strings.Repeat("a", MaxRecordIDLen-3))
	fillSender(t, key, b)
	reSign(t, key, b)
	wantVerifyError(t, encodeBundle(t, b), VerifyOptions{}, CodeLimit)
}
