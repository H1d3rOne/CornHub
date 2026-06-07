package hostprobe

import "time"

const (
	DefaultInterval       = 60 * time.Second
	DefaultCommandTimeout = 3 * time.Second
	DefaultMaxEvents      = 64
	DefaultDedupeWindow   = 10 * time.Minute
	DefaultAlertCooldown  = 30 * time.Second
)

// Config controls host-level outbound process monitoring. The probe is a
// monitor-only helper; it does not install firewall rules or kill processes.
type Config struct {
	Enabled            bool
	Interval           time.Duration
	CommandTimeout     time.Duration
	DenyPrivateNetwork bool
	DenyMetadata       bool
	DenyUnregistered   bool
	AllowedHosts       []string
	AllowedProcesses   []string
	HighRiskProcesses  []string
	InspectProcessArgs bool
	AlertSound         bool
	AlertCooldown      time.Duration
	MaxEvents          int
	DedupeWindow       time.Duration
}

// Snapshot is one read-only process/network observation.
type Snapshot struct {
	GeneratedAt time.Time
	Command     string
	Connections []Connection
	Processes   []ProcessActivity
}

// Connection is a sanitized network connection record. Command is only the
// process basename reported by the OS snapshot command.
type Connection struct {
	Command     string
	PID         int
	Protocol    string
	State       string
	LocalAddr   string
	LocalHost   string
	LocalPort   string
	RemoteAddr  string
	RemoteHost  string
	RemotePort  string
	RemoteScope string
}

// ProcessActivity is a process snapshot used only for in-memory classification.
// Args may contain sensitive content and must never be published in audit
// records or logs.
type ProcessActivity struct {
	Command string
	PID     int
	PPID    int
	Args    string
}

// Finding is a host-probe observation suitable for audit publication.
type Finding struct {
	FindingID        string
	RuleID           string
	Severity         string
	Message          string
	ActionHint       string
	Labels           []string
	Key              string
	Connection       Connection
	Process          ProcessActivity
	Operation        string
	Method           string
	TargetHost       string
	TargetPort       string
	TargetScheme     string
	TargetScope      string
	SensitiveClasses []string
}
