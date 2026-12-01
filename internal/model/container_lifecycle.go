package model

// ContainerMetadata is explicitly configured workspace attribution.
type ContainerMetadata struct {
	WorkspaceName string `json:"workspace_name,omitempty"`
	RepositoryURL string `json:"repository_url,omitempty"`
	Environment   string `json:"environment,omitempty"`
}

type ContainerLifecycleEvent struct {
	Metadata   *ContainerMetadata `json:"metadata,omitempty"`
	DeviceID   string             `json:"device_id"`
	Event      string             `json:"event"`
	StartID    string             `json:"start_id,omitempty"`
	Hostname   string             `json:"hostname,omitempty"`
	Generation int64              `json:"generation,omitempty"`
	Sequence   int64              `json:"sequence,omitempty"`
	// Reason says why a stop was sent: "stop_command" or "signal:<NAME>".
	// Empty for every other event and for stops from older agents.
	Reason string `json:"reason,omitempty"`
}
type ContainerLifecycle struct {
	Metadata         *ContainerMetadata `json:"metadata,omitempty"`
	StartedAt        int64              `json:"started_at,omitempty"`
	StoppedAt        int64              `json:"stopped_at,omitempty"`
	Status           string             `json:"status"`
	Generation       int64              `json:"generation"`
	Sequence         int64              `json:"sequence"`
	LastHeartbeatAt  int64              `json:"last_heartbeat_at"`
	LastTransitionAt int64              `json:"last_transition_at"`
}
type ContainerLifecycleResponse struct {
	Lifecycle ContainerLifecycle `json:"container_lifecycle"`
	Accepted  *bool              `json:"accepted,omitempty"`
	// Capabilities is returned on the start response. An older backend omits
	// it, and the agent then behaves as before.
	Capabilities []string `json:"capabilities,omitempty"`
}

// CapabilityPartialUploads in the start response allows checkpoint uploads
// and upload-on-signal for the scans of that run.
const CapabilityPartialUploads = "partial_uploads"

// Environment the container worker sets for its scan child. None is set
// outside container mode.
const (
	// EnvContainerStartID carries the worker's start_id, which links the
	// scan's run-status posts and upload to its lifecycle run.
	EnvContainerStartID = "STEPSEC_CONTAINER_START_ID"
	// EnvContainerPartialUploads is "1" only when the backend returned
	// CapabilityPartialUploads for the run.
	EnvContainerPartialUploads = "STEPSEC_CONTAINER_PARTIAL_UPLOADS"
	// EnvContainerFirstScan is "1" on the first scan child of a worker run
	// and "" on later ones. Checkpoint uploads happen only on the first scan.
	EnvContainerFirstScan = "STEPSEC_CONTAINER_FIRST_SCAN"
	// EnvContainerFlushBudget is how long a signalled scan has to upload
	// what it collected before the worker kills it (Go duration). The worker
	// reads it from its own environment, defaulting to 5s, and passes the
	// value it uses to the scan child.
	EnvContainerFlushBudget = "STEPSEC_CONTAINER_FLUSH_BUDGET"
	// EnvContainerStopReasonFile names a file the worker writes the stop
	// reason ("stop_command" or "signal:<NAME>") to before it sends SIGTERM
	// to the scan child, so the child's partial upload carries the worker's
	// reason rather than only the signal it received itself.
	EnvContainerStopReasonFile = "STEPSEC_CONTAINER_STOP_REASON_FILE"
)

// Stop reasons carried by the lifecycle stop event and by partial_reason.
const (
	StopReasonCommand      = "stop_command"
	StopReasonSignalPrefix = "signal:"
)
