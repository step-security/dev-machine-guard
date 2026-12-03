//go:build !darwin

package tcc

import "os"

// dataless is a macOS file flag; other systems mark placeholders through
// cloudPlaceholder.
func dataless(os.FileInfo) bool { return false }

func buildProtectedPaths(_ string) map[string]struct{} {
	return nil
}

func protectedPrefixes() []string {
	return nil
}
