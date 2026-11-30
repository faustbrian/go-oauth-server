// Package deviceaccess limits construction of the native device bridge to
// packages within the PostgreSQL adapter's own import tree.
package deviceaccess

// Key is the explicit package-internal authority to bind native device work.
// Its zero value is invalid.
type Key struct{ selected bool }

// Select supplies the key to the optional adapter at construction time.
func Select() Key { return Key{selected: true} }

// Valid reports whether this is an actual optional selection.
func (k Key) Valid() bool { return k.selected }
