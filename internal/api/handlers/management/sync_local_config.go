package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/pelletier/go-toml/v2"
)

type syncLocalConfigRequest struct {
	Target  string `json:"target"`
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
	Model   string `json:"model,omitempty"`
	Name    string `json:"name,omitempty"`
}

type localConfigPathStatus struct {
	Path     string `json:"path"`
	Exists   bool   `json:"exists"`
	Required bool   `json:"required"`
}

type localConfigStatus struct {
	Target string                  `json:"target"`
	Exists bool                    `json:"exists"`
	Path   string                  `json:"path"`
	Paths  []localConfigPathStatus `json:"paths"`
}

var (
	errUnsupportedLocalConfigTarget = errors.New("target must be 'claude-code' or 'codex'")
	errLocalConfigMissing           = errors.New("local config file not found")
)

// GetLocalConfigStatus checks whether a supported local client config file exists.
func (h *Handler) GetLocalConfigStatus(c *gin.Context) {
	status, err := getLocalConfigStatus(strings.TrimSpace(c.Query("target")))
	if err != nil {
		if errors.Is(err, errUnsupportedLocalConfigTarget) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, status)
}

// SyncLocalConfig writes provider configuration to Claude Code or Codex local config files.
func (h *Handler) SyncLocalConfig(c *gin.Context) {
	var req syncLocalConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.APIKey = strings.TrimSpace(req.APIKey)
	req.Model = strings.TrimSpace(req.Model)
	req.Name = strings.TrimSpace(req.Name)

	if req.BaseURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "base_url is required"})
		return
	}

	switch req.Target {
	case "claude-code":
		if err := syncToClaudeCode(req); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errLocalConfigMissing) {
				status = http.StatusNotFound
			}
			c.JSON(status, gin.H{"error": err.Error()})
			return
		}
	case "codex":
		if err := syncToCodex(req); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errLocalConfigMissing) {
				status = http.StatusNotFound
			}
			c.JSON(status, gin.H{"error": err.Error()})
			return
		}
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "target must be 'claude-code' or 'codex'"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true, "target": req.Target})
}

func localConfigPath(target string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	switch target {
	case "claude-code":
		return filepath.Join(home, ".claude", "settings.json"), nil
	case "codex":
		return filepath.Join(home, ".codex", "config.toml"), nil
	default:
		return "", errUnsupportedLocalConfigTarget
	}
}

func fileExists(path string) (bool, error) {
	info, err := os.Stat(path)
	if err == nil {
		return !info.IsDir(), nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func getLocalConfigStatus(target string) (localConfigStatus, error) {
	path, err := localConfigPath(target)
	if err != nil {
		return localConfigStatus{}, err
	}

	exists, err := fileExists(path)
	if err != nil {
		return localConfigStatus{}, fmt.Errorf("check local config file: %w", err)
	}

	return localConfigStatus{
		Target: target,
		Exists: exists,
		Path:   path,
		Paths: []localConfigPathStatus{
			{Path: path, Exists: exists, Required: true},
		},
	}, nil
}

func requireLocalConfigFile(target string) (string, error) {
	status, err := getLocalConfigStatus(target)
	if err != nil {
		return "", err
	}
	if !status.Exists {
		return "", fmt.Errorf("%w: %s", errLocalConfigMissing, status.Path)
	}
	return status.Path, nil
}

func syncToClaudeCode(req syncLocalConfigRequest) error {
	settingsPath, err := requireLocalConfigFile("claude-code")
	if err != nil {
		return err
	}

	// Read existing settings
	settings := make(map[string]interface{})
	if data, errRead := os.ReadFile(settingsPath); errRead == nil && len(data) > 0 {
		_ = json.Unmarshal(data, &settings)
	}

	// Ensure env map exists
	envRaw, ok := settings["env"]
	if !ok {
		envRaw = map[string]interface{}{}
	}
	env, ok := envRaw.(map[string]interface{})
	if !ok {
		env = map[string]interface{}{}
	}

	// Update only provider connection fields, preserve everything else
	env["ANTHROPIC_BASE_URL"] = req.BaseURL
	if req.APIKey != "" {
		env["ANTHROPIC_AUTH_TOKEN"] = req.APIKey
	}
	settings["env"] = env

	// Update top-level model
	if req.Model != "" {
		settings["model"] = req.Model
	}

	// Write back
	data, errMarshal := json.MarshalIndent(settings, "", "  ")
	if errMarshal != nil {
		return errMarshal
	}
	return os.WriteFile(settingsPath, data, 0o600)
}

func syncToCodex(req syncLocalConfigRequest) error {
	configPath, err := requireLocalConfigFile("codex")
	if err != nil {
		return err
	}
	codexDir := filepath.Dir(configPath)
	authPath := filepath.Join(codexDir, "auth.json")

	// Read existing config.toml
	cfg := make(map[string]interface{})
	if data, errRead := os.ReadFile(configPath); errRead == nil && len(data) > 0 {
		_ = toml.Unmarshal(data, &cfg)
	}

	// Ensure model_providers.OpenAI exists, preserve existing fields
	mpRaw, ok := cfg["model_providers"]
	if !ok {
		mpRaw = map[string]interface{}{}
	}
	mp, ok := mpRaw.(map[string]interface{})
	if !ok {
		mp = map[string]interface{}{}
	}

	// Get existing OpenAI entry or create new one
	var openaiEntry map[string]interface{}
	if existing, exists := mp["OpenAI"]; exists {
		if m, mOk := existing.(map[string]interface{}); mOk {
			openaiEntry = m
		}
	}
	if openaiEntry == nil {
		openaiEntry = map[string]interface{}{}
	}

	// Only update base_url and name, preserve wire_api/etc
	openaiEntry["base_url"] = strings.TrimRight(req.BaseURL, "/")
	if req.Name != "" {
		openaiEntry["name"] = req.Name
	}
	if openaiEntry["wire_api"] == nil {
		openaiEntry["wire_api"] = "responses"
	}
	if openaiEntry["requires_openai_auth"] == nil {
		openaiEntry["requires_openai_auth"] = true
	}

	mp["OpenAI"] = openaiEntry
	cfg["model_providers"] = mp
	cfg["model_provider"] = "OpenAI"

	// Update top-level model
	if req.Model != "" {
		cfg["model"] = req.Model
	}

	data, errMarshal := toml.Marshal(cfg)
	if errMarshal != nil {
		return errMarshal
	}
	if errWrite := os.WriteFile(configPath, data, 0o600); errWrite != nil {
		return errWrite
	}

	// Update auth.json with API key
	if req.APIKey != "" {
		auth := make(map[string]interface{})
		if existing, errRead := os.ReadFile(authPath); errRead == nil && len(existing) > 0 {
			_ = json.Unmarshal(existing, &auth)
		}
		auth["OPENAI_API_KEY"] = req.APIKey
		authData, errAuth := json.MarshalIndent(auth, "", "  ")
		if errAuth != nil {
			return errAuth
		}
		if errWrite := os.WriteFile(authPath, authData, 0o600); errWrite != nil {
			return errWrite
		}
	}

	return nil
}
