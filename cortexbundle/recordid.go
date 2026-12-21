package cortexbundle

// validRecordID applies the T-287 store rule (idOK): 1..MaxRecordIDLen bytes
// drawn from [A-Za-z0-9._-]. No ':' is allowed, so an imported bundle can never
// carry a record id the store would reject.
func validRecordID(field, value string) error {
	if value == "" {
		return errf(CodeRecordBody, "%s is required", field)
	}
	if len(value) > MaxRecordIDLen {
		return errf(CodeLimit, "%s is %d bytes, limit %d", field, len(value), MaxRecordIDLen)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return errf(CodeRecordBody, "%s has characters outside [A-Za-z0-9._-]", field)
		}
	}
	return nil
}
