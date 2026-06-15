package management

import "testing"

func TestParseLsofGuardConnections(t *testing.T) {
	out := `COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
cornhub   123 x      6u  IPv6 0x1      0t0  TCP *:8900 (LISTEN)
curl      456 x      7u  IPv4 0x2      0t0  TCP 192.168.1.2:50000->93.184.216.34:443 (ESTABLISHED)
`
	conns := parseLsofGuardConnections(out)
	if len(conns) != 2 {
		t.Fatalf("connections = %d, want 2", len(conns))
	}
	if conns[0].State != "LISTEN" || conns[0].LocalPort != "8900" {
		t.Fatalf("listener = %#v", conns[0])
	}
	if conns[1].RemoteHost != "93.184.216.34" ||
		conns[1].RemotePort != "443" ||
		conns[1].RemoteScope != "public" ||
		conns[1].RemoteIPType != "foreign" {
		t.Fatalf("outbound = %#v", conns[1])
	}
}

func TestGuardHostScope(t *testing.T) {
	for host, want := range map[string]string{
		"127.0.0.1":       "loopback",
		"192.168.1.10":    "private",
		"93.184.216.34":   "public",
		"api.example.com": "domain",
	} {
		if got := guardHostScope(host); got != want {
			t.Fatalf("guardHostScope(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestGuardRemoteIPType(t *testing.T) {
	for host, want := range map[string]string{
		"127.0.0.1":       "unknown",
		"192.168.1.10":    "unknown",
		"api.example.com": "unknown",
		"8.8.8.8":         "foreign",
		"223.5.5.5":       "domestic",
	} {
		if got := guardRemoteIPType(host); got != want {
			t.Fatalf("guardRemoteIPType(%q) = %q, want %q", host, got, want)
		}
	}
}
