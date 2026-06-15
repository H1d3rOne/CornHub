package geoip

import "testing"

func TestClassifyRemoteIPType(t *testing.T) {
	for host, want := range map[string]string{
		"":                IPTypeUnknown,
		"api.example.com": IPTypeUnknown,
		"127.0.0.1":       IPTypeUnknown,
		"10.0.0.1":        IPTypeUnknown,
		"8.8.8.8":         IPTypeForeign,
		"223.5.5.5":       IPTypeDomestic,
		"[223.5.5.5]":     IPTypeDomestic,
	} {
		if got := ClassifyRemoteIPType(host); got != want {
			t.Fatalf("ClassifyRemoteIPType(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestParseCIDRLines(t *testing.T) {
	cidrs := parseCIDRLines(`
# comment
203.0.113.7
198.51.100.0/24 # inline comment
invalid
`)
	if len(cidrs) != 2 {
		t.Fatalf("cidrs = %d, want 2", len(cidrs))
	}
}
