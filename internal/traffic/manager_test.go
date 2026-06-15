package traffic

import (
	"encoding/json"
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

func TestSetConfigLoadsPersistedTrafficLog(t *testing.T) {
	logDir := t.TempDir()
	writeTrafficLogLines(t, logDir,
		Entry{ID: 2, Method: "POST", Path: "/v1/chat/completions", Status: 200},
		"not-json",
		Entry{ID: 4, Method: "POST", Path: "/v1/responses", Status: 200},
		Entry{ID: 6, Method: "POST", Path: "/v1/messages", Status: 200},
	)

	mgr := NewManager()
	mgr.SetConfig(Config{MaxEntries: 2, PersistToDisk: true}, logDir)

	entries := mgr.Entries(10, 0)
	if len(entries) != 2 {
		t.Fatalf("loaded entries = %d, want 2", len(entries))
	}
	if entries[0].ID != 4 || entries[1].ID != 6 {
		t.Fatalf("loaded entry IDs = [%d %d], want [4 6]", entries[0].ID, entries[1].ID)
	}
	if got := mgr.NextID(); got != 7 {
		t.Fatalf("NextID after load = %d, want 7", got)
	}
}

func TestSetConfigDoesNotDuplicatePersistedTrafficLog(t *testing.T) {
	logDir := t.TempDir()
	writeTrafficLogLines(t, logDir,
		Entry{ID: 1, Method: "POST", Path: "/v1/chat/completions", Status: 200},
		Entry{ID: 2, Method: "POST", Path: "/v1/responses", Status: 200},
	)

	mgr := NewManager()
	cfg := Config{MaxEntries: 10, PersistToDisk: true}
	mgr.SetConfig(cfg, logDir)
	mgr.SetConfig(cfg, logDir)

	entries := mgr.Entries(10, 0)
	if len(entries) != 2 {
		t.Fatalf("loaded entries after repeated SetConfig = %d, want 2", len(entries))
	}
	if entries[0].ID != 1 || entries[1].ID != 2 {
		t.Fatalf("loaded entry IDs = [%d %d], want [1 2]", entries[0].ID, entries[1].ID)
	}
}

func TestPersistedEntriesKeepHistoryAfterClear(t *testing.T) {
	logDir := t.TempDir()
	mgr := NewManager()
	mgr.SetConfig(Config{MaxEntries: 1, PersistToDisk: true}, logDir)
	mgr.Record(&Entry{ID: 1, Method: "POST", Path: "/v1/chat/completions", Status: 200})
	mgr.Record(&Entry{ID: 2, Method: "POST", Path: "/v1/responses", Status: 200})

	if entries := mgr.Entries(10, 0); len(entries) != 1 || entries[0].ID != 2 {
		t.Fatalf("in-memory entries = %#v, want latest entry only", entries)
	}

	mgr.Clear()
	if entries := mgr.Entries(10, 0); len(entries) != 0 {
		t.Fatalf("in-memory entries after clear = %#v, want none", entries)
	}

	history := mgr.PersistedEntries(10, 0)
	if len(history) != 2 || history[0].ID != 1 || history[1].ID != 2 {
		t.Fatalf("persisted history = %#v, want IDs 1 and 2", history)
	}
	if got := mgr.GetPersisted(1); got == nil || got.ID != 1 {
		t.Fatalf("GetPersisted(1) = %#v, want entry 1", got)
	}
}

func writeTrafficLogLines(t *testing.T, logDir string, values ...any) {
	t.Helper()
	if errMkdir := os.MkdirAll(logDir, 0o700); errMkdir != nil {
		t.Fatalf("mkdir log dir: %v", errMkdir)
	}
	path := filepath.Join(logDir, trafficLogFileName)
	f, errOpen := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if errOpen != nil {
		t.Fatalf("open traffic log: %v", errOpen)
	}
	defer func() {
		if errClose := f.Close(); errClose != nil {
			t.Fatalf("close traffic log: %v", errClose)
		}
	}()
	for _, value := range values {
		var line []byte
		switch typed := value.(type) {
		case Entry:
			data, errMarshal := json.Marshal(typed)
			if errMarshal != nil {
				t.Fatalf("marshal traffic entry: %v", errMarshal)
			}
			line = data
		case string:
			line = []byte(typed)
		default:
			t.Fatalf("unsupported traffic log test value %T", value)
		}
		if _, errWrite := f.Write(append(line, '\n')); errWrite != nil {
			t.Fatalf("write traffic log: %v", errWrite)
		}
	}
}
