package telemetry

import (
	"os"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// containerStartID is the container worker's start_id for this scan, or ""
// outside container mode. The worker sets it on every scan child it starts;
// nothing else does, so an empty value means a host scan and every field
// derived from it stays off the wire.
func containerStartID() string {
	return strings.TrimSpace(os.Getenv(model.EnvContainerStartID))
}

// partialUploadsAllowed reports whether this scan may send checkpoint
// uploads and upload on a signal. It needs both a container run and the
// worker's flag, which the worker sets only when the backend returned the
// partial_uploads capability on the run's start.
func partialUploadsAllowed() bool {
	return containerStartID() != "" && os.Getenv(model.EnvContainerPartialUploads) == "1"
}
