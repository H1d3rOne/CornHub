package management

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	securitygeoip "github.com/H1d3rOne/CornHub/v7/internal/security/geoip"
	"github.com/gin-gonic/gin"
)

type guardScanResponse struct {
	GeneratedAt         time.Time           `json:"generated_at"`
	ListeningPorts      []guardConnection   `json:"listening_ports"`
	OutboundConnections []guardConnection   `json:"outbound_connections"`
	ProviderHosts       []guardProviderHost `json:"provider_hosts"`
	Findings            []guardFinding      `json:"findings"`
	Command             string              `json:"command,omitempty"`
	Error               string              `json:"error,omitempty"`
}

type guardConnection struct {
	Command      string `json:"command"`
	PID          int    `json:"pid"`
	User         string `json:"user"`
	Protocol     string `json:"protocol"`
	State        string `json:"state,omitempty"`
	LocalAddr    string `json:"local_addr"`
	LocalHost    string `json:"local_host"`
	LocalPort    string `json:"local_port"`
	RemoteAddr   string `json:"remote_addr,omitempty"`
	RemoteHost   string `json:"remote_host,omitempty"`
	RemotePort   string `json:"remote_port,omitempty"`
	RemoteScope  string `json:"remote_scope,omitempty"`
	RemoteIPType string `json:"remote_ip_type,omitempty"`
}

type guardProviderHost struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Host string `json:"host"`
	Port string `json:"port,omitempty"`
	URL  string `json:"url"`
}

type guardFinding struct {
	Level   string `json:"level"`
	Message string `json:"message"`
	Target  string `json:"target,omitempty"`
}

// GetGuardScan returns a read-only snapshot of local listeners, outbound TCP
// connections, and configured provider hosts for operator review.
func (h *Handler) GetGuardScan(c *gin.Context) {
	resp := guardScanResponse{GeneratedAt: time.Now()}
	if h != nil {
		h.mu.Lock()
		cfg := h.cfg
		h.mu.Unlock()
		resp.ProviderHosts = guardProviderHosts(cfg)
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	connections, command, errScan := scanGuardConnections(ctx)
	resp.Command = command
	if errScan != nil {
		resp.Error = errScan.Error()
	}

	providerHostSet := make(map[string]struct{}, len(resp.ProviderHosts))
	for _, provider := range resp.ProviderHosts {
		if host := strings.ToLower(strings.TrimSpace(provider.Host)); host != "" {
			providerHostSet[host] = struct{}{}
		}
	}

	for _, conn := range connections {
		if strings.EqualFold(conn.State, "LISTEN") || conn.RemoteAddr == "" {
			resp.ListeningPorts = append(resp.ListeningPorts, conn)
			continue
		}
		resp.OutboundConnections = append(resp.OutboundConnections, conn)
		if conn.RemoteScope == "public" {
			if _, ok := providerHostSet[strings.ToLower(conn.RemoteHost)]; !ok {
				resp.Findings = append(resp.Findings, guardFinding{Level: "notice", Message: "public outbound connection", Target: conn.RemoteAddr})
			}
		}
	}
	sortGuardConnections(resp.ListeningPorts)
	sortGuardConnections(resp.OutboundConnections)
	sort.Slice(resp.ProviderHosts, func(i, j int) bool {
		if resp.ProviderHosts[i].Type != resp.ProviderHosts[j].Type {
			return resp.ProviderHosts[i].Type < resp.ProviderHosts[j].Type
		}
		return resp.ProviderHosts[i].Host < resp.ProviderHosts[j].Host
	})
	if len(resp.ProviderHosts) == 0 {
		resp.Findings = append(resp.Findings, guardFinding{Level: "warning", Message: "no provider hosts configured"})
	}

	c.JSON(http.StatusOK, resp)
}

func scanGuardConnections(ctx context.Context) ([]guardConnection, string, error) {
	if _, err := exec.LookPath("lsof"); err == nil {
		cmd := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-iUDP")
		out, errRun := cmd.Output()
		if errRun == nil {
			return parseLsofGuardConnections(string(out)), "lsof -nP -iTCP -iUDP", nil
		}
		return nil, "lsof -nP -iTCP -iUDP", errRun
	}
	cmd := exec.CommandContext(ctx, "netstat", "-anv")
	out, errRun := cmd.Output()
	if errRun != nil {
		return nil, "netstat -anv", errRun
	}
	return parseNetstatGuardConnections(string(out)), "netstat -anv", nil
}

func parseLsofGuardConnections(output string) []guardConnection {
	var conns []guardConnection
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "COMMAND ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		pid, _ := strconv.Atoi(fields[1])
		name := strings.Join(fields[8:], " ")
		conn := guardConnection{Command: fields[0], PID: pid, User: fields[2], Protocol: strings.ToUpper(fields[7])}
		if i := strings.LastIndex(name, "("); i >= 0 && strings.HasSuffix(name, ")") {
			conn.State = strings.TrimSuffix(name[i+1:], ")")
			name = strings.TrimSpace(name[:i])
		}
		if strings.Contains(name, "->") {
			parts := strings.SplitN(name, "->", 2)
			conn.LocalAddr = strings.TrimSpace(parts[0])
			conn.RemoteAddr = strings.TrimSpace(parts[1])
			conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
			conn.RemoteHost, conn.RemotePort = splitHostPortLoose(conn.RemoteAddr)
			conn.RemoteScope = guardHostScope(conn.RemoteHost)
			conn.RemoteIPType = guardRemoteIPType(conn.RemoteHost)
		} else {
			conn.LocalAddr = name
			conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
			if conn.State == "" && strings.Contains(strings.ToUpper(line), "(LISTEN)") {
				conn.State = "LISTEN"
			}
		}
		conns = append(conns, conn)
	}
	return conns
}

func parseNetstatGuardConnections(output string) []guardConnection {
	var conns []guardConnection
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Proto") || strings.HasPrefix(line, "Active") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(strings.ToLower(fields[0]), "tcp") {
			continue
		}
		state := ""
		if len(fields) >= 6 {
			state = strings.ToUpper(fields[5])
		}
		conn := guardConnection{Protocol: strings.ToUpper(fields[0]), State: state, LocalAddr: fields[3]}
		conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
		if len(fields) > 4 && !strings.EqualFold(fields[4], "*.*") {
			conn.RemoteAddr = fields[4]
			conn.RemoteHost, conn.RemotePort = splitHostPortLoose(conn.RemoteAddr)
			conn.RemoteScope = guardHostScope(conn.RemoteHost)
			conn.RemoteIPType = guardRemoteIPType(conn.RemoteHost)
		}
		conns = append(conns, conn)
	}
	return conns
}

func guardProviderHosts(serverCfg *config.Config) []guardProviderHost {
	if serverCfg == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []guardProviderHost
	addURL := func(kind, name, rawURL string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return
		}
		u, err := url.Parse(rawURL)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			return
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		port := strings.TrimSpace(u.Port())
		key := kind + "|" + name + "|" + host + "|" + port
		if _, okSeen := seen[key]; okSeen {
			return
		}
		seen[key] = struct{}{}
		out = append(out, guardProviderHost{Type: kind, Name: name, Host: host, Port: port, URL: rawURL})
	}
	for _, p := range serverCfg.OpenAICompatibleProviders() {
		addURL("openai-compatible", p.Name, p.BaseURL)
	}
	for _, p := range serverCfg.AnthropicCompatibleProviders() {
		addURL("anthropic-compatible", p.Name, p.BaseURL)
	}
	for _, p := range serverCfg.Providers {
		addURL("provider", p.Name, p.BaseURL)
	}
	for i, k := range serverCfg.GeminiKey {
		addURL("gemini", strconv.Itoa(i), k.BaseURL)
	}
	for i, k := range serverCfg.ClaudeKey {
		addURL("claude", strconv.Itoa(i), k.BaseURL)
	}
	for i, k := range serverCfg.VertexCompatAPIKey {
		addURL("vertex", strconv.Itoa(i), k.BaseURL)
	}
	return out
}

func splitHostPortLoose(addr string) (string, string) {
	addr = strings.TrimSpace(addr)
	addr = strings.Trim(addr, "[]")
	if addr == "" || addr == "*" || addr == "*.*" {
		return addr, ""
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(host, "[]"), port
	}
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		idx = strings.LastIndex(addr, ".")
	}
	if idx < 0 || idx == len(addr)-1 {
		return addr, ""
	}
	return strings.Trim(addr[:idx], "[]"), addr[idx+1:]
}

func guardHostScope(host string) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || host == "*" || host == "*.*" {
		return egress.IPClassUnknown
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "domain"
	}
	if ip.IsUnspecified() {
		return egress.IPClassPrivate
	}
	class := egress.ClassifyIP(host)
	if class == egress.IPClassLinkLocal || class == egress.IPClassMulticast {
		return egress.IPClassPrivate
	}
	return class
}

func guardRemoteIPType(host string) string {
	return securitygeoip.ClassifyRemoteIPType(host)
}

func sortGuardConnections(conns []guardConnection) {
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Protocol != conns[j].Protocol {
			return conns[i].Protocol < conns[j].Protocol
		}
		if conns[i].LocalPort != conns[j].LocalPort {
			return conns[i].LocalPort < conns[j].LocalPort
		}
		return conns[i].RemoteAddr < conns[j].RemoteAddr
	})
}
