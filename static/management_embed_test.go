package staticassets

import (
	"strings"
	"testing"
)

func TestManagementHostProbeUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"Host Probe tab":             "{k:'host-probe',l:'Host Probe'}",
		"summary endpoint":           "/security/host-probe/summary",
		"findings endpoint":          "/security/host-probe/findings",
		"config save":                "security:{'host-probe':hostProbeConfigFromForm()}",
		"enable toggle":              "hp-enabled",
		"inspect args toggle":        "hp-inspect-args",
		"alert sound toggle":         "hp-alert-sound",
		"alert cooldown field":       "hp-alert-cooldown",
		"severity filter":            "hpF_severity",
		"rule filter":                "hpF_rule",
		"process filter":             "hpF_process",
		"HTTP method filter":         "hpF_http_method",
		"target scope filter":        "hpF_target_scope",
		"remote scope filter":        "hpF_remote_scope",
		"operation filter":           "hpF_operation",
		"health summary":             "health_status",
		"overview host probe block":  "d.host_probe||{}",
		"traffic raw gate":           "include_raw",
		"traffic raw included":       "raw_included",
		"traffic body digest":        "body_digest",
		"traffic raw disabled copy":  "Raw body disabled by default",
		"traffic request body view":  "request_body",
		"traffic response body view": "response_body",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementAnalyticsUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"Analytics nav":             `data-s="analytics"`,
		"Analytics title":           "analytics:'Analytics'",
		"Analytics router":          "analytics:loadAnalytics",
		"Analytics loader":          "function loadAnalytics",
		"usage summary endpoint":    "/usage-summary",
		"api key usage endpoint":    "/api-key-usage",
		"Analytics shell":           "analytics-shell",
		"Analytics kpis":            "analytics-kpis",
		"Provider breakdown":        "Provider Breakdown",
		"Model breakdown":           "Model Breakdown",
		"Endpoint breakdown":        "Endpoint Breakdown",
		"Provider model breakdown":  "Provider / Model",
		"API key fingerprint usage": "API Key Fingerprint",
		"Estimated cost":            "Estimated Cost",
		"Cost estimate table":       "analytics-price-table",
		"Price hint table":          "ANALYTICS_PRICE_HINTS",
		"Cost disclaimer":           "not a billing ledger",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementDarkModeAccessibilitySmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"dark mode media":     "@media (prefers-color-scheme:dark)",
		"dark html scheme":    "html{color-scheme:dark}",
		"dark base surface":   "body{background:#020617",
		"dark card override":  ".glass,.card,.stat-card,.analytics-kpi,.analytics-card,.security-metric,.security-card",
		"dark input override": ".form-group input,.form-group select,.form-group textarea,.yaml-editor,.mdd-btn",
		"focus-visible":       ":focus-visible",
		"reduced motion":      "@media (prefers-reduced-motion:reduce)",
		"dark badge success":  ".badge-success,.security-pill.ok,.guard-status-pill.on",
		"dark table borders":  ".table th,.table td,.analytics-bar-row,.security-verification-row",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementI18nUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"i18n dictionary":         "const I18N={",
		"language storage key":    "cornhub.management.lang",
		"language setter":         "function setLanguage(lang)",
		"i18n applier":            "function applyI18n()",
		"login translation":       `data-i18n="login.subtitle"`,
		"placeholder translation": `data-i18n-placeholder="login.placeholder"`,
		"nav translation":         `data-nav-label="settings"`,
		"settings language card":  "function languageSettingsCard()",
		"language selector":       `id="ui-language"`,
		"English option":          `value="en"`,
		"Chinese option":          `value="zh"`,
		"settings Chinese copy":   "简体中文",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementSecurityTabsUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"Security nav":             `data-s="security"`,
		"Security tabs model":      "const SECURITY_TABS=",
		"Security shell":           "security-shell",
		"Security area":            `id="security-area"`,
		"Security tab id":          `id="sectab-${t.k}"`,
		"Security tab switch":      "switchSecurityTab('${t.k}')",
		"Security tab renderer":    "function renderSecurityTab(k)",
		"Security overview tab":    "{k:'overview',l:'Overview'}",
		"Security Guard tab":       "{k:'guard-overview',l:'Guard'}",
		"Security system tab":      "{k:'guard-system',l:'System Posture'}",
		"Security injection tab":   "{k:'guard-inj',l:'Injection'}",
		"Security Host Probe tab":  "{k:'host-probe',l:'Host Probe'}",
		"Security providers tab":   "{k:'providers',l:'Provider Health'}",
		"Security review tab":      "{k:'review',l:'Review'}",
		"Security policies tab":    "{k:'policies',l:'Policies'}",
		"Security audit tab":       "{k:'audit',l:'Audit Events'}",
		"Security alerts tab":      "{k:'alerts',l:'Alerts'}",
		"Security containment tab": "{k:'containment',l:'Containment'}",
		"Guard tab integration":    "if(k.startsWith('guard-'))return loadSecurityGuard(k)",
		"Guard tab mapping":        "const m={'guard-overview':'overview','guard-system':'system','guard-inj':'inj'}",
		"Guard tab renderer":       "renderGuardTab(curGuardTab)",
		"Guard pill refresh":       "loadGuardCounts()",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementSecurityDashboardUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"dashboard root":                 `id="security-dashboard-root"`,
		"dashboard heading":              "Security Dashboard",
		"dashboard head class":           "security-dashboard-head",
		"core metrics":                   "security-dashboard-metrics",
		"metric animation marker":        "data-animate",
		"metric animation function":      "function animateSecurityMetrics",
		"metric animation value":         "function animateSecurityValue",
		"auto refresh starter":           "function startSecurityOverviewAuto",
		"auto refresh interval":          "setInterval(refreshSecurityDashboard,5000)",
		"auto refresh stop on nav":       "stopSecurityOverviewAuto()",
		"threat stream endpoint":         "/security/alerts?status=open&limit=10",
		"threat stream root":             `id="threat-stream"`,
		"threat card class":              "security-threat-card",
		"threat detail action":           "openSecurityDashboardThreat",
		"provider verification endpoint": "/security/providers/health",
		"provider verification list":     `id="provider-verification-list"`,
		"provider verification bar":      "security-verification-bar",
		"provider verification dots":     "security-verification-dots",
		"verification score function":    "securityProviderVerificationScore",
		"responsive dashboard CSS":       "@media (max-width:760px)",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementSecurityTabEndpointSmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"Overview summary endpoint":        "/security/summary",
		"Provider health endpoint":         "/security/providers/health",
		"Provider health detail":           "Provider Health Detail",
		"Provider credentials redaction":   "credential count only",
		"Audit endpoint":                   "/security/audit",
		"Audit detail endpoint":            "/security/audit/'+encodeURIComponent(item.event_id)",
		"Audit filters":                    "secAudit_provider_id",
		"Alerts endpoint":                  "/security/alerts",
		"Alert PATCH":                      "method:'PATCH',body:JSON.stringify(body)",
		"Alert acknowledgement":            "acknowledged",
		"Alert silence":                    "suppressed",
		"Alert resolve":                    "resolved",
		"Alert delivery card":              "Alert Delivery",
		"Alert webhook toggle":             "sa-webhook-enabled",
		"Alert webhook URL":                "sa-webhook-url",
		"Alert webhook cooldown":           "sa-webhook-cooldown",
		"Alert redacted webhook copy":      "POST redacted alerts to a triage endpoint.",
		"Review endpoint":                  "/security/review/dispositions?status=safe&limit=500",
		"Review mark safe endpoint":        "/security/review/traffic/'+encodeURIComponent(id)+'/mark-safe",
		"Review replay mark safe endpoint": "/security/review/shadow_replay/'+encodeURIComponent(jobID)+'/mark-safe",
		"Review export JSON action":        "Export JSON",
		"Review block key action":          "Block Key",
		"Review containment apply":         "manual block from security review traffic #",
		"Policy schema endpoint":           "/security/schema/policy",
		"Policy validate endpoint":         "/security/policies/validate",
		"Policy simulate endpoint":         "/security/policies/simulate",
		"Policy publish endpoint":          "/security/policies/publish",
		"Policy editor":                    "secPolicyText",
		"Containment list endpoint":        "/security/containment'+(qs.toString()?'?'+qs.toString():''",
		"Containment preview endpoint":     "/security/containment/preview",
		"Containment apply endpoint":       "/security/containment/apply",
		"Containment release endpoint":     "/security/containment/'+encodeURIComponent(targetId)+'/release",
		"Containment deny egress action":   "deny_egress",
		"Containment confirmation":         "Type GLOBAL to confirm global containment",
		"Guard scan endpoint":              "/guard-scan",
		"Guard injection enabled endpoint": "/guard-injection-enabled",
		"Guard injection rules endpoint":   "/guard-injection-rules",
		"Guard injection scan endpoint":    "/guard-injection-scan",
		"Guard scan action":                "Scan Captured Traffic",
		"Guard pattern tester":             "Pattern Tester",
		"Guard realtime toggle":            "Real-time",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}
