// Package schema owns the PostgreSQL adapters' dedicated namespace rules.
package schema

import "strings"

// ValidName reports whether name is an unreserved lowercase PostgreSQL
// namespace of at most 63 bytes. Identity and system namespaces are excluded.
func ValidName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name == "public" || name == "identity" || name == "information_schema" || strings.HasPrefix(name, "pg_") {
		return false
	}
	for i := range len(name) {
		if !(name[i] >= 'a' && name[i] <= 'z' || name[i] == '_' || i > 0 && name[i] >= '0' && name[i] <= '9') {
			return false
		}
	}
	return true
}
