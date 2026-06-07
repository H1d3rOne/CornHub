package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppendDiskCreatesPrivateTrafficLog(t *testing.T) {
	mgr := NewManager()
	logDir := filepath.Join(t.TempDir(), "logs")

	mgr.appendDisk(logDir, &Entry{ID: 1, Method: "POST", Path: "/v1/chat/completions", Status: 200})

	info, errStat := os.Stat(filepath.Join(logDir, trafficLogFileName))
	if errStat != nil {
		t.Fatalf("stat traffic log: %v", errStat)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("traffic log permissions = %o, want 600", got)
	}
}
