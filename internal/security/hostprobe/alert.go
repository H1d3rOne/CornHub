package hostprobe

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"time"

	log "github.com/sirupsen/logrus"
)

// Alerter emits a local notification when newly published findings appear.
type Alerter interface {
	AlertHostProbeFindings(ctx context.Context, findings []Finding, observedAt time.Time)
}

type systemAlerter struct{}

func (systemAlerter) AlertHostProbeFindings(ctx context.Context, findings []Finding, observedAt time.Time) {
	_ = ctx
	_ = observedAt
	if len(findings) == 0 {
		return
	}
	if !playSystemAlertSound() {
		writeTerminalBell()
	}
}

func playSystemAlertSound() bool {
	switch runtime.GOOS {
	case "darwin":
		if startAlertCommand("/usr/bin/afplay", "/System/Library/Sounds/Basso.aiff") {
			return true
		}
		return startAlertCommand("/usr/bin/osascript", "-e", "beep 2")
	default:
		return false
	}
}

func startAlertCommand(name string, args ...string) bool {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		log.WithError(err).Debug("host probe alert sound command failed to start")
		return false
	}
	go func() {
		if err := cmd.Wait(); err != nil {
			log.WithError(err).Debug("host probe alert sound command finished with error")
		}
	}()
	return true
}

func writeTerminalBell() {
	if _, err := os.Stderr.Write([]byte("\a")); err != nil {
		log.WithError(err).Debug("host probe terminal bell failed")
	}
}
