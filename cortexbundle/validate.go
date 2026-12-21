package cortexbundle

// validateBundle checks a bundle's own shape and internal consistency: the
// manifest shape, the carried records, set equality and each record's content
// hash and length. It checks no signature.
func validateBundle(b *Bundle) error {
	if b.Schema != SchemaVersion {
		return errf(CodeSchema, "schema %q is not %q", b.Schema, SchemaVersion)
	}
	if err := validateManifestShape(b.Manifest); err != nil {
		return err
	}
	decoded, err := validateRecordsShape(b.Records)
	if err != nil {
		return err
	}
	if err := checkSetEquality(b.Manifest, b.Records); err != nil {
		return err
	}
	return checkRecordHashes(b.Manifest, b.Records, decoded)
}

// validateManifestShape applies the bundle rules to the manifest: sender
// fields, chain, id, window, limits and every entry.
func validateManifestShape(m Manifest) error {
	if err := validID("sender_cortex_id", m.SenderCortexID); err != nil {
		return err
	}
	if m.SenderStemID != "" {
		if err := validID("sender_stem_id", m.SenderStemID); err != nil {
			return err
		}
	}
	if _, err := lowerHex("sender_public_key", m.SenderPublicKey); err != nil {
		return err
	}
	if err := validID("sender_address", m.SenderAddress); err != nil {
		return err
	}
	if err := validID("chain_id", m.ChainID); err != nil {
		return err
	}
	if err := validateBundleID(m.BundleID); err != nil {
		return err
	}
	if m.CreatedAtUnix <= 0 {
		return errf(CodeManifest, "created_at_unix is required")
	}
	if m.ExpiresAtUnix <= m.CreatedAtUnix {
		return errf(CodeManifest, "expires_at_unix must be after created_at_unix")
	}
	if m.ExpiresAtUnix-m.CreatedAtUnix > BundleValiditySeconds {
		return errf(CodeLimit, "bundle window exceeds %d seconds", BundleValiditySeconds)
	}
	if len(m.Records) == 0 {
		return errf(CodeManifest, "manifest has no records")
	}
	if len(m.Records) > MaxRecordsPerBundle {
		return errf(CodeLimit, "manifest has %d records, limit %d", len(m.Records), MaxRecordsPerBundle)
	}
	total := 0
	for i, e := range m.Records {
		if err := validateRecordBody(e.Body); err != nil {
			return err
		}
		if err := validRecordID("record_id", e.Body.RecordID); err != nil {
			return err
		}
		if err := validID("type", e.Body.Type); err != nil {
			return err
		}
		if err := validID("schema_version", e.Body.SchemaVersion); err != nil {
			return err
		}
		raw, err := lowerHex("content_hash", e.ContentHash)
		if err != nil {
			return err
		}
		// raw holds the decoded sha256 digest: 32 bytes, which is contentHashHexLen hex chars.
		if len(raw) != contentHashHexLen/2 {
			return errf(CodeHex, "content_hash is %d bytes, want %d", len(raw), contentHashHexLen/2)
		}
		if e.ContentLen < 0 || e.ContentLen > MaxContentBytesPerRecord {
			return errf(CodeLimit, "record content is %d bytes, limit %d", e.ContentLen, MaxContentBytesPerRecord)
		}
		total += e.ContentLen
		if total > MaxTotalContentBytes {
			return errf(CodeLimit, "bundle content is %d bytes, limit %d", total, MaxTotalContentBytes)
		}
		if i > 0 && m.Records[i-1].Body.RecordID >= e.Body.RecordID {
			return errf(CodeRecords, "manifest records are not sorted and unique")
		}
	}
	return nil
}

func validateBundleID(id string) error {
	if len(id) <= len(BundleIDPrefix) || id[:len(BundleIDPrefix)] != BundleIDPrefix {
		return errf(CodeManifest, "bundle_id must start with %q", BundleIDPrefix)
	}
	raw, err := lowerHex("bundle_id", id[len(BundleIDPrefix):])
	if err != nil {
		return err
	}
	if len(raw) != 16 {
		return errf(CodeManifest, "bundle_id suffix is %d bytes, want 16", len(raw))
	}
	return nil
}

// validateRecordsShape applies the bundle rules to the carried records and
// returns the decoded content by record id.
func validateRecordsShape(records []Record) (map[string][]byte, error) {
	if len(records) == 0 {
		return nil, errf(CodeManifest, "bundle has no carried records")
	}
	decoded := make(map[string][]byte, len(records))
	for i, r := range records {
		if err := validRecordID("record_id", r.RecordID); err != nil {
			return nil, err
		}
		if i > 0 && records[i-1].RecordID >= r.RecordID {
			return nil, errf(CodeRecords, "carried records are not sorted and unique")
		}
		if r.Content == "" {
			decoded[r.RecordID] = nil
			continue
		}
		raw, err := strictBase64("records[].content", r.Content)
		if err != nil {
			return nil, err
		}
		decoded[r.RecordID] = raw
	}
	return decoded, nil
}

// checkSetEquality requires the carried record ids and the manifest ids to be
// exactly the same set.
func checkSetEquality(m Manifest, records []Record) error {
	entries := make(map[string]struct{}, len(m.Records))
	for _, e := range m.Records {
		entries[e.Body.RecordID] = struct{}{}
	}
	carried := make(map[string]struct{}, len(records))
	for _, r := range records {
		carried[r.RecordID] = struct{}{}
	}
	if err := checkExtra(carried, entries); err != nil {
		return err
	}
	if err := checkMissing(carried, entries); err != nil {
		return err
	}
	return nil
}

// checkExtra rejects a carried record that the manifest does not name.
func checkExtra(carried, entries map[string]struct{}) error {
	for id := range carried {
		if _, ok := entries[id]; !ok {
			return errf(CodeRecords, "carried record %q is not in the manifest", id)
		}
	}
	return nil
}

// checkMissing rejects a manifest entry that is not carried.
func checkMissing(carried, entries map[string]struct{}) error {
	for id := range entries {
		if _, ok := carried[id]; !ok {
			return errf(CodeRecords, "manifest record %q is not carried", id)
		}
	}
	return nil
}

// checkRecordHashes requires each carried record's decoded content to match
// its manifest entry's hash and length.
func checkRecordHashes(m Manifest, records []Record, decoded map[string][]byte) error {
	entries := make(map[string]Entry, len(m.Records))
	for _, e := range m.Records {
		entries[e.Body.RecordID] = e
	}
	for _, r := range records {
		e, ok := entries[r.RecordID]
		if !ok {
			// Unreachable after set equality; hash only paired records.
			continue
		}
		raw := decoded[r.RecordID]
		if len(raw) != e.ContentLen {
			return errf(CodeContent, "record %q content is %d bytes, manifest says %d", r.RecordID, len(raw), e.ContentLen)
		}
		have, err := hashHex(raw)
		if err != nil {
			return err
		}
		if have != e.ContentHash {
			return errf(CodeContent, "record %q content hash is %s, manifest says %s", r.RecordID, have, e.ContentHash)
		}
	}
	return nil
}
