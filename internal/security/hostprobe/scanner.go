package hostprobe

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
)

// Scanner captures a read-only process/network snapshot.
type Scanner interface {
	Scan(ctx context.Context) (Snapshot, error)
}

// OSScanner uses common OS tools to collect a bounded connection snapshot.
type OSScanner struct {
	CommandTimeout     time.Duration
	InspectProcessArgs bool
}

// Scan runs lsof when available and falls back to netstat. When enabled, it
// also reads process arguments via ps for in-memory suspicious-activity
// classification. No shell is used.
func (s OSScanner) Scan(ctx context.Context) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.CommandTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.CommandTimeout)
		defer cancel()
	}
	snapshot, err := s.scanConnections(ctx)
	if err != nil {
		return snapshot, err
	}
	if s.InspectProcessArgs {
		processes, errScan := scanProcessActivities(ctx)
		if errScan != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) {
				return snapshot, ctx.Err()
			}
			return snapshot, nil
		}
		snapshot.Processes = processes
		if snapshot.Command != "" {
			snapshot.Command += "; ps -axo pid=,ppid=,args="
		} else {
			snapshot.Command = "ps -axo pid=,ppid=,args="
		}
	}
	return snapshot, nil
}

func (s OSScanner) scanConnections(ctx context.Context) (Snapshot, error) {
	if _, err := exec.LookPath("lsof"); err == nil {
		cmd := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-iUDP")
		out, errRun := cmd.Output()
		if errRun == nil {
			return Snapshot{GeneratedAt: time.Now().UTC(), Command: "lsof -nP -iTCP -iUDP", Connections: parseLsofConnections(string(out))}, nil
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) {
			return Snapshot{GeneratedAt: time.Now().UTC(), Command: "lsof -nP -iTCP -iUDP"}, ctx.Err()
		}
	}
	if _, err := exec.LookPath("netstat"); err != nil {
		return Snapshot{GeneratedAt: time.Now().UTC()}, err
	}
	cmd := exec.CommandContext(ctx, "netstat", "-anv")
	out, errRun := cmd.Output()
	if errRun != nil {
		return Snapshot{GeneratedAt: time.Now().UTC(), Command: "netstat -anv"}, errRun
	}
	return Snapshot{GeneratedAt: time.Now().UTC(), Command: "netstat -anv", Connections: parseNetstatConnections(string(out))}, nil
}

func scanProcessActivities(ctx context.Context) ([]ProcessActivity, error) {
	if _, err := exec.LookPath("ps"); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "ps", "-axo", "pid=,ppid=,args=")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseProcessActivities(string(out)), nil
}

func parseLsofConnections(output string) []Connection {
	var conns []Connection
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
		conn := Connection{
			Command:  normalizeProcessName(fields[0]),
			PID:      pid,
			Protocol: strings.ToUpper(fields[7]),
		}
		if i := strings.LastIndex(name, "("); i >= 0 && strings.HasSuffix(name, ")") {
			conn.State = strings.ToUpper(strings.TrimSuffix(name[i+1:], ")"))
			name = strings.TrimSpace(name[:i])
		}
		if strings.Contains(name, "->") {
			parts := strings.SplitN(name, "->", 2)
			conn.LocalAddr = strings.TrimSpace(parts[0])
			conn.RemoteAddr = strings.TrimSpace(parts[1])
			conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
			conn.RemoteHost, conn.RemotePort = splitHostPortLoose(conn.RemoteAddr)
			conn.RemoteScope = hostScope(conn.RemoteHost)
		} else {
			conn.LocalAddr = strings.TrimSpace(name)
			conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
			if conn.State == "" && strings.Contains(strings.ToUpper(line), "(LISTEN)") {
				conn.State = "LISTEN"
			}
		}
		conns = append(conns, conn)
	}
	return conns
}

func parseNetstatConnections(output string) []Connection {
	var conns []Connection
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
		conn := Connection{Protocol: strings.ToUpper(fields[0]), State: state, LocalAddr: fields[3]}
		conn.LocalHost, conn.LocalPort = splitHostPortLoose(conn.LocalAddr)
		if len(fields) > 4 && !strings.EqualFold(fields[4], "*.*") {
			conn.RemoteAddr = fields[4]
			conn.RemoteHost, conn.RemotePort = splitHostPortLoose(conn.RemoteAddr)
			conn.RemoteScope = hostScope(conn.RemoteHost)
		}
		conns = append(conns, conn)
	}
	return conns
}

func parseProcessActivities(output string) []ProcessActivity {
	var processes []ProcessActivity
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, errPID := strconv.Atoi(fields[0])
		ppid, errPPID := strconv.Atoi(fields[1])
		if errPID != nil || errPPID != nil {
			continue
		}
		args := strings.Join(fields[2:], " ")
		command := ""
		if len(fields) >= 3 {
			command = normalizeProcessName(fields[2])
		}
		processes = append(processes, ProcessActivity{
			Command: command,
			PID:     pid,
			PPID:    ppid,
			Args:    args,
		})
	}
	return processes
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
		return strings.Trim(addr, "[]"), ""
	}
	return strings.Trim(addr[:idx], "[]"), addr[idx+1:]
}

func hostScope(host string) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || host == "*" || host == "*.*" {
		return egress.IPClassUnknown
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return egress.IPClassPrivate
		}
		return egress.ClassifyIP(host)
	}
	return "domain"
}
