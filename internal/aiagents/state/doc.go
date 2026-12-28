// Package state manages the optional activity recorder's enablement cache.
// The recorder defaults to enabled when its state cannot be read. The
// device policy handler has separate signed state and never reads this file.
package state
