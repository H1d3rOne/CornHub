package managementasset

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/util"
)

// managementAssetName is the on-disk filename for the management control panel.
const managementAssetName = "management.html"

// ManagementFileName exposes the control panel asset filename.
const ManagementFileName = managementAssetName

// currentConfigPtr tracks the latest configuration snapshot for management asset decisions.
// CornHub ships its own management panel as a static asset, so the auto-updater is intentionally
// a no-op. The pointer is retained for compatibility with existing call sites.
var currentConfigPtr atomic.Pointer[config.Config]

// SetCurrentConfig stores the latest configuration snapshot for management asset decisions.
func SetCurrentConfig(cfg *config.Config) {
	if cfg == nil {
		currentConfigPtr.Store(nil)
		return
	}
	currentConfigPtr.Store(cfg)
}

// StartAutoUpdater is a no-op in CornHub. The management panel is bundled with the project,
// so there is no remote release to poll. The function is preserved to keep the call sites stable.
func StartAutoUpdater(_ context.Context, _ string) {}

// EnsureLatestManagementHTML reports whether the management control panel asset is present
// on disk. CornHub does not fetch the asset over the network; it simply verifies that the
// bundled or operator-provided file exists in the resolved static directory.
func EnsureLatestManagementHTML(_ context.Context, staticDir string, _ string, _ string) bool {
	staticDir = strings.TrimSpace(staticDir)
	if staticDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(staticDir, managementAssetName))
	return err == nil && !info.IsDir()
}

// StaticDir resolves the directory that stores the management control panel asset.
func StaticDir(configFilePath string) string {
	if override := strings.TrimSpace(os.Getenv("MANAGEMENT_STATIC_PATH")); override != "" {
		cleaned := filepath.Clean(override)
		if strings.EqualFold(filepath.Base(cleaned), managementAssetName) {
			return filepath.Dir(cleaned)
		}
		return cleaned
	}

	configFilePath = strings.TrimSpace(configFilePath)
	if configFilePath != "" {
		base := filepath.Dir(configFilePath)
		fileInfo, err := os.Stat(configFilePath)
		if err == nil && fileInfo.IsDir() {
			base = configFilePath
		}
		staticDir := filepath.Join(base, "static")
		if assetExists(staticDir) {
			return staticDir
		}
	}

	if workingDir, err := os.Getwd(); err == nil {
		staticDir := filepath.Join(workingDir, "static")
		if assetExists(staticDir) {
			return staticDir
		}
	}

	if writable := util.WritablePath(); writable != "" {
		staticDir := filepath.Join(writable, "static")
		if assetExists(staticDir) {
			return staticDir
		}
	}

	if configFilePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(configFilePath), "static")
}

func assetExists(staticDir string) bool {
	info, err := os.Stat(filepath.Join(staticDir, managementAssetName))
	return err == nil && !info.IsDir()
}

// FilePath resolves the absolute path to the management control panel asset.
func FilePath(configFilePath string) string {
	if override := strings.TrimSpace(os.Getenv("MANAGEMENT_STATIC_PATH")); override != "" {
		cleaned := filepath.Clean(override)
		if strings.EqualFold(filepath.Base(cleaned), managementAssetName) {
			return cleaned
		}
		return filepath.Join(cleaned, ManagementFileName)
	}

	dir := StaticDir(configFilePath)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, ManagementFileName)
}
