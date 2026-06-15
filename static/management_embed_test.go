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
		"traffic raw request":        "traffic-detail-tab-request",
		"traffic raw response":       "traffic-detail-tab-response",
		"traffic raw request hdr":    "Request Headers",
		"traffic raw response hdr":   "Response Headers",
		"security traffic metadata":  "include_security_meta",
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
		"Analytics tabs":            "analytics-tabs",
		"Analytics data tab":        "Data Analysis",
		"Analytics data renderer":   "renderAnalyticsDataAnalysis",
		"Traffic correlation feed":  "/traffic?limit=200",
		"Guard scan feed":           "/guard-scan",
		"Injection scan feed":       "/guard-injection-scan?limit=200",
		"Security summary feed":     "/security/summary",
		"Security audit feed":       "/security/audit?limit=200",
		"Security alerts feed":      "/security/alerts?status=&limit=200",
		"Data score card":           "Overall Health Score",
		"Risk insights card":        "Risk Insights",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementLiveInterceptEditUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"live header parser":     "function trafficLiveParseHeaders",
		"live edit collector":    "function collectTrafficLiveEdit",
		"live body preview safe": "function trafficLiveBodyEditValue",
		"live accept body":       "opt.body=JSON.stringify(collectTrafficLiveEdit(key))",
		"body set marker":        "body_set:true",
		"headers object error":   "Headers must be a JSON object",
		"editable textarea":      `oninput="trafficApplyPreviewInput('${id}')"`,
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementOverviewDesignUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"Overview shell":               "overview-shell",
		"Overview hero":                "overview-hero",
		"Overview animation":           "@keyframes overviewIn",
		"Overview command copy":        "Gateway command center",
		"Overview clarity copy":        "Clear operating picture for the AI gateway",
		"Overview score":               "Gateway clarity score",
		"Overview total requests":      "Total Requests",
		"Overview health ring":         "Gateway Health",
		"Overview today amount":        "Today Amount",
		"Overview total amount":        "Total Amount",
		"Overview separated rows":      "overview-metric-row",
		"Overview today row title":     "Today Data",
		"Overview total row title":     "Total Data",
		"Overview total model panel":   "All Time by Model",
		"Overview health score copy":   "Based on retained request quality; empty traffic starts healthy.",
		"Overview matrix":              "Gateway Health Matrix",
		"Provider composition":         "Provider Composition",
		"Traffic enabled endpoint":     "/traffic-enabled",
		"Injection enabled endpoint":   "/guard-injection-enabled",
		"Injection rules endpoint":     "/guard-injection-rules",
		"Recent traffic endpoint":      "/traffic?limit=120",
		"Open traffic action":          "Open Traffic",
		"Open security action":         "Open Security",
		"Write methods signal":         "POST / PUT / PATCH in recent traffic",
		"Overview reduced motion rule": "prefers-reduced-motion:reduce",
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
		"i18n dictionary":           "const I18N={",
		"phrase dictionary":         "const I18N_PHRASES=",
		"attribute dictionary":      "const I18N_ATTR_PHRASES=",
		"language storage key":      "cornhub.management.lang",
		"language setter":           "function setLanguage(lang)",
		"i18n applier":              "function applyI18n()",
		"explicit helper":           "function tx(text)",
		"escaped helper":            "function txEsc(text)",
		"dynamic localizer":         "function localizeDynamic",
		"mutation observer":         "new MutationObserver",
		"attribute observer":        "attributeFilter:['placeholder','title','aria-label']",
		"attribute phrase fallback": "const phraseDict=I18N_PHRASES.zh||{},attrDict",
		"login translation":         `data-i18n="login.subtitle"`,
		"placeholder translation":   `data-i18n-placeholder="login.placeholder"`,
		"nav translation":           `data-nav-label="settings"`,
		"settings language card":    "function languageSettingsCard()",
		"language selector":         `id="ui-language"`,
		"English option":            `value="en"`,
		"Chinese option":            `value="zh"`,
		"settings Chinese copy":     "简体中文",
		"dynamic Chinese copy":      "安全看板",
		"host-probe Chinese copy":   "内置主机侧探针",
		"overview Chinese title":    "今日概览",
		"overview provider title":   "提供商总数",
		"provider models copy":      "'Models':'模型'",
		"provider inherit copy":     "'inherit':'继承'",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementProviderProxyDropdownUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"proxy dropdown helper": "function proxyFieldHtml",
		"proxy select element":  `<select id="${id}"${data}`,
		"proxy pool option":     "...pool.map(p=>['pool:'+p.name,p.name])",
		"proxy enabled helper":  "function proxyEnabled",
		"proxy enabled toggle":  "function toggleProxyEnabled",
		"proxy test action":     "function testProxy",
		"proxy test endpoint":   "/proxy-pool/test",
		"proxy collect id":      `document.getElementById('m-x').value.trim()`,
		"key row proxy select":  "proxyFieldHtml('px-'+Math.random().toString(36).slice(2),it['proxy-url']||'','proxy-url')",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}

	forbidden := map[string]string{
		"legacy proxy preset onchange": "proxyPresetChanged",
		"legacy proxy text input":      `placeholder="${txEscAttr('pool:name, direct, or proxy URL')}"`,
		"legacy custom sentinel":       "__custom__",
	}
	for name, needle := range forbidden {
		if strings.Contains(html, needle) {
			t.Fatalf("management UI still contains %s marker %q", name, needle)
		}
	}
}

func TestManagementProviderKeyModelEditUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"downstream fingerprints":        "api-key-fingerprints",
		"downstream raw display copy":    "Saved access keys are shown directly in this trusted management UI.",
		"downstream visible key input":   `type="text" value="${escAttr(k||'')}"`,
		"downstream hide key button":     `title="${txEscAttr('Hide')}" onclick="toggleKeyVisibility(this)">${eyeIcon(true)}`,
		"provider card raw key":          "key:ref.apiKey||''",
		"provider key fingerprint ref":   "apiKeyFingerprint=String(k?.['api-key-fingerprint']||'').trim()",
		"provider single fingerprint":    "singleFingerprint=String(entry?.['api-key-fingerprint']||'').trim()",
		"provider usage fingerprint":     "const fp=String(ref?.apiKeyFingerprint||'').trim()",
		"provider usage key fingerprint": "keyMatches(v?.key_fingerprint)",
		"provider key success row":       `<div class="cell ok" title="${txEscAttr('Success')}">${fmtNum(r.success||0)}</div>`,
		"provider key failed row":        `<div class="cell bad" title="${txEscAttr('Failed')}">${fmtNum(r.failed||0)}</div>`,
		"provider key full width":        `provider-detail-row keys`,
		"provider key no label":          `<div class="provider-detail-row keys"><div class="value">${providerKeyRowsHtml(o.keyRows)}</div></div>`,
		"provider key kpi no sub":        "items=[['Keys',o.keyCount||0,''],['Models',o.modelCount||0,''],['Requests',stats.requests||0,''],['Success',stats.success||0,'ok'],['Failed',stats.failed||0,'bad']]",
		"provider key kpi compact":       `<div class="provider-kpi ${c}"><div class="k">${txEsc(k)}</div><div class="v">${fmtNum(v)}</div></div>`,
		"provider key column title":      `<div class="cell">${txEsc('Key')}</div><div class="cell">${txEsc('Proxy')}</div>`,
		"provider card fixed layout":     `class="stat-card provider-card"`,
		"provider list height vars":      `--provider-model-list-height:72px;--provider-key-list-height:108px`,
		"provider models fixed height":   `.provider-model-list{display:flex;flex-wrap:wrap;align-content:flex-start;gap:4px;height:var(--provider-model-list-height)`,
		"provider keys fixed height":     `.provider-key-list{display:flex;flex-direction:column;gap:5px;width:100%;min-width:0;height:var(--provider-key-list-height)`,
		"provider key sticky header":     `.provider-key-row.head{position:sticky;top:0;z-index:1`,
		"provider model empty fixed":     `<div class="provider-model-list empty">${txEsc('No models configured')}</div>`,
		"provider key empty fixed":       `<div class="provider-key-list empty">${txEsc('No keys configured')}</div>`,
		"provider models row":            `provider-detail-row models`,
		"provider modal model scroll":    "provider-modal-model-list",
		"provider modal model rows":      "function modelRowsHtml",
		"test model select":              `id="m-test-model"`,
		"test model helper":              "function testModelPickerHtml",
		"test model refresh":             "function refreshModalTestModels",
		"test model row select helper":   "function selectModelRow",
		"test model selected class":      "model-dyn-row').forEach(row=>row.classList.toggle('selected'",
		"test model dropdown sync":       `onchange="syncSelectedModelRow()"`,
		"test model default":             "opts[0].value",
		"test model selected":            "function modalSelectedTestModel",
		"provider test request":          "function providerTestRequest",
		"provider test auth index":       "req.auth_index=authIndex",
		"provider modal test":            "function testProviderKeyFromModal",
		"OpenAI chat test URL":           "function buildOpenAIChatURL",
		"OpenAI completions test URL":    "function buildOpenAICompletionsURL",
		"OpenAI embeddings test URL":     "function buildOpenAIEmbeddingsURL",
		"OpenAI model endpoint helper":   "function openAIModelTestEndpoint",
		"OpenAI model test max tokens":   "max_tokens:16",
		"OpenAI chat fallback tokens":    "max_completion_tokens=16",
		"provider test body detail":      "function providerTestErrorDetail",
		"Claude messages test URL":       "function buildClaudeMessagesURL",
		"Gemini generate test URL":       "function buildGeminiGenerateURL",
		"OpenAI key-row test":            "function testKeyRow",
		"model single click select":      `onclick="selectModelRow(this)"`,
		"model double click":             `ondblclick="editModelRow(this)"`,
		"model edit helper":              "function editModelRow",
		"model edit finish":              "function finishModelRowEdit",
		"model row original layout":      `style="display:flex;gap:6px;margin-bottom:6px;align-items:center">${MODEL_FIELDS.map`,
		"model row readonly default":     `readonly oninput="modelRowInputChanged(this.closest('.dyn-row'))"`,
		"model add does not edit":        "if(id==='m-models'){refreshModalTestModels();syncSelectedModelRow()}",
		"model Chinese copy":             "测试模型",
		"raw key Chinese copy":           "已保存访问密钥会在此受信管理界面直接显示",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
	forbidden := map[string]string{
		"downstream draft cache":         "window.__downstreamAccessKeyDrafts",
		"downstream redacted display":    "accessKeyDisplayValue",
		"downstream redacted copy gate":  "Copy unavailable after refresh; raw key is redacted.",
		"downstream redacted data flag":  "data-redacted",
		"downstream redacted copy":       "Saved access keys are returned as [REDACTED]",
		"provider card masked key":       "key:mask(ref.apiKey||'')",
		"provider key usage label":       `class="usage-label"`,
		"provider key usage ok label":    `<span class="usage-label">${txEsc('OK')}</span>${fmtNum(r.success||0)}`,
		"provider key usage fail label":  `<span class="usage-label">${txEsc('Fail')}</span>${fmtNum(r.failed||0)}`,
		"provider key kpi sub helper":    "function providerKeyKpiSub",
		"provider key kpi sub renderer":  "${sub?`<div class=\"sub\">${sub}</div>`:''}",
		"provider key section title":     `<div class="provider-detail-row keys"><div class="name">${txEsc('Keys')}</div>`,
		"provider key aggregated failed": "['Keys',o.keyCount||0,'',providerKeyKpiSub(o)]",
		"model summary card view":        "model-row-view",
		"model summary main":             "model-row-main",
		"model separate edit panel":      "model-row-edit",
		"model add auto edit":            "if(id==='m-models'){const row=c.lastElementChild;editModelRow(row);refreshModalTestModels()}",
		"model test stream false":        "stream:false",
	}
	for name, needle := range forbidden {
		if strings.Contains(html, needle) {
			t.Fatalf("management UI still contains %s marker %q", name, needle)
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

func TestManagementGuardSystemUnifiedRowsUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"system row builder":      "function guardSystemRows",
		"system findings cell":    "function guardSystemFindingsCell",
		"system row renderer":     "function guardSystemRowHTML",
		"system column order":     "guardSystemColumnOrder=['Process','PID','Proto','Local Address','Local Port','Remote Address','IP Type','Remote Port','Scope','State','Findings']",
		"system ip type column":   "guard-ip-type-col",
		"system header renderer":  "function guardSystemHeaderCell",
		"system empty table body": "const postureBody=rows.length?rows.map(guardSystemRowHTML).join('')",
		"system ip type badge":    "function guardIPTypeBadge",
		"system combined summary": "listening ports, outbound connections and findings combined",
		"system combined render":  "rows.map(guardSystemRowHTML)",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}
}

func TestManagementTrafficLogColumnsUISmoke(t *testing.T) {
	html := string(ManagementHTML)
	required := map[string]string{
		"traffic nav":                    `data-s="traffic"`,
		"traffic logs tab":               "{k:'logs',l:'Traffic Logs'}",
		"traffic live tab":               "{k:'live',l:'Live Intercept'}",
		"traffic intercept tab":          "{k:'intercept',l:'Intercept Rules'}",
		"traffic provider column":        "{k:'provider',l:'Provider'}",
		"traffic token column":           "{k:'token',l:'Token'}",
		"traffic token usage helper":     "function trafficTokenUsage",
		"traffic token raw fallback":     "function trafficTokenUsageFromText",
		"traffic provider filter":        "tf-provider",
		"traffic token filter":           "field('tf-token','Token',f.token)",
		"traffic data page":              "traffic-data-page",
		"traffic data table page":        "traffic-data-table-page",
		"traffic toolbar":                "traffic-filter-toolbar traffic-toolbar",
		"traffic toolbar primary":        "traffic-toolbar-primary",
		"traffic toolbar actions":        "traffic-toolbar-actions",
		"traffic toolbar stats":          "traffic-toolbar-stats",
		"traffic mobile filter":          "traffic-mobile-filter",
		"traffic view options":           "traffic-view-options",
		"traffic toggle columns":         "Toggle columns",
		"traffic compact date picker":    "traffic-date-picker",
		"traffic date popover":           "traffic-date-popover",
		"traffic date presets":           "trafficApplyDatePreset",
		"traffic table loading":          "traffic-table-loading",
		"traffic table fetching":         "traffic-table-fetching",
		"traffic table desktop":          "traffic-table-desktop",
		"traffic row click detail":       `onclick="openTrafficDetail(${id})"`,
		"traffic row keyboard detail":    "function trafficOpenLogRowFromKeyboard",
		"traffic floating action menu":   "function trafficPositionMenu",
		"traffic fixed action menu":      "position:fixed;right:auto;top:auto;z-index:10000",
		"traffic table empty":            "traffic-table-empty",
		"traffic table skeleton":         "traffic-table-skeleton",
		"traffic pagination footer":      "traffic-pagination-footer",
		"traffic pagination left":        "traffic-pager-left",
		"traffic pagination right":       "traffic-pager-right",
		"traffic mobile page text":       "traffic-pager-mobile-page",
		"traffic filter rest":            "traffic-filter-rest",
		"traffic mobile filter toggle":   "function toggleTrafficMobileFilters",
		"traffic rules page":             "traffic-rules-page",
		"traffic rules hidden store":     `id="trules" hidden style="display:none"`,
		"traffic live page":              "traffic-live-page",
		"traffic filter matcher":         "function trafficMatchesFilters",
		"traffic empty table":            "function trafficEmptyRowsHtml",
		"traffic no logs":                "No Traffic Logs Found",
		"traffic empty description":      "No captured relay traffic is available for the selected filters.",
		"traffic details modal":          "Traffic Details",
		"traffic detail overview":        "traffic-detail-overview",
		"traffic detail request tab":     "traffic-detail-tab-request",
		"traffic detail response tab":    "traffic-detail-tab-response",
		"traffic formatter":              "function trafficFormatPayload",
		"traffic raw section":            "function trafficRawSection",
		"traffic copy curl":              "Copy cURL",
		"traffic replay modal":           "Replay Request",
		"traffic replay sender":          "function sendTrafficReplay",
		"traffic textarea search":        "function trafficSearchTextarea",
		"traffic live disabled empty":    "Live intercept is disabled; matching traffic will not be held by the live queue.",
		"traffic live enforcement note":  "Gateway blocking status",
		"traffic live no entries":        "No pending live intercept events",
		"traffic live accept":            "Accept",
		"traffic live discard":           "Discard",
		"traffic live discard action":    "function discardTrafficLiveEvent",
		"traffic live decision endpoint": "traffic-live-intercept/events/${encodeURIComponent(eventID)}/${decision}",
		"traffic live equal textarea":    ".traffic-live-payload-section textarea{min-height:320px;height:320px;max-height:320px",
		"traffic live provider label":    "Provider ID",
		"traffic live provider hint":     "Leave empty to intercept all providers.",
		"traffic live api settings":      "/traffic-live-intercept",
		"traffic live api events":        "/traffic-live-intercept/events",
		"traffic live create rule":       "Create Rule",
		"traffic body preview":           "function trafficCreateBodyPreview",
		"traffic event stream preview":   "function trafficCreateEventStreamPreview",
		"traffic event stream scanner":   "function trafficScanEventStreamDataBlocks",
		"traffic stream delta preview":   "function trafficResponseDeltaLooksText",
		"traffic preview content parts":  "function trafficCollectContentTextSegments",
		"traffic preview apply":          "function trafficApplyPreviewInput",
		"traffic preview tool apply":     "function trafficApplyToolCallSegments",
		"traffic replay preview":         "trafficToggleTextareaPreview('tr-body','request','text')",
		"traffic replay format id":       `id="tr-body-format"`,
		"traffic live runtime toggle":    "function trafficSyncLiveToggleUI",
		"traffic live queue":             "function trafficQueueLiveEvents",
		"traffic live queue drain":       "function trafficDrainLiveQueue",
		"traffic tool calls label":       "TOOL_CALLS_LABEL",
		"traffic body section class":     "body-section",
		"traffic fixed modal height":     "height:min(860px,90vh)",
		"traffic interception":           "Traffic Interception",
		"traffic settings copy":          "Enable interception to apply request and response rewrite rules during model relay.",
		"traffic path pattern":           "Path Pattern",
		"traffic phases":                 "Phases",
		"traffic advanced json":          "Advanced JSON Editor",
		"traffic rule form":              "trafficRuleFormToDraft",
		"traffic rules table renderer":   "function trafficRuleRowsHtml",
		"traffic rows per page":          "Rows per page",
	}
	for name, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("management UI missing %s marker %q", name, needle)
		}
	}

	forbidden := map[string]string{
		"legacy logs nav":            `data-s="logs"`,
		"legacy logs route":          "logs:loadLogs",
		"overview recent":            "recentTable(u.recent_requests",
		"analytics recent":           "recentTable(summary.recent_requests",
		"legacy traffic td":          `colspan="7"`,
		"old traffic td":             `colspan="9"`,
		"raw include gate":           "include_raw",
		"raw included flag":          "raw_included",
		"old traffic copy":           "Raw body disabled by default",
		"traffic tokens kpi":         "<b>${txEsc('Tokens')}</b>",
		"traffic hero":               "traffic-hero",
		"traffic kpis":               "traffic-kpis",
		"old traffic detail":         "Traffic Log Detail",
		"old path filter":            "path / header keyword",
		"old body filter":            "body keyword",
		"selected columns":           "Selected columns",
		"rules textarea a11y":        `class="sr-only" id="trules"`,
		"old traffic user column":    "TRAFFIC_COLUMNS=[{k:'time',l:'Time'},{k:'status',l:'Status'},{k:'model',l:'Model'},{k:'user',l:'User'}",
		"old traffic channel column": "{k:'channel',l:'Channel'},{k:'path',l:'Path'}",
		"old traffic token column":   "{k:'token',l:'Tokens'}",
		"traffic token fallback":     "token_name','token','token_id','token-id",
		"traffic username filter":    "tf-username",
		"traffic channel filter":     "tf-channel",
	}
	for name, needle := range forbidden {
		if strings.Contains(html, needle) {
			t.Fatalf("management UI still contains %s marker %q", name, needle)
		}
	}
}

func TestManagementSidebarNavigationLayout(t *testing.T) {
	html := string(ManagementHTML)
	if strings.Contains(html, "nav-section-title") {
		t.Fatalf("management sidebar should not render navigation section titles")
	}
	traffic := strings.Index(html, `data-s="traffic"`)
	security := strings.Index(html, `data-s="security"`)
	if traffic < 0 {
		t.Fatalf("management sidebar missing traffic navigation item")
	}
	if security < 0 {
		t.Fatalf("management sidebar missing security navigation item")
	}
	if traffic > security {
		t.Fatalf("traffic navigation item should appear before security")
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
