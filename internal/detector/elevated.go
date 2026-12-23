package detector

import "github.com/step-security/dev-machine-guard/internal/executor"

// ElevatedInventory reports whether Unix inventory must use metadata only
// for Python and IDE probes. A user-aware wrapper can fall back to its caller.
func ElevatedInventory(exec executor.Executor) bool {
	return exec.GOOS() != "windows" && exec.IsRoot()
}
