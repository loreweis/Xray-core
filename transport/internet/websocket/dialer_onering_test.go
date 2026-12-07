package websocket

import "testing"

func TestParseOnering(t *testing.T) {
	tests := []struct {
		input string
		real  string
		bug   string
	}{
		{"host.com:bug.com", "host.com", "bug.com"},
		{"onering:host.com:bug.com", "host.com", "bug.com"},
		{" host.com : bug.com ", "host.com", "bug.com"},
		{"host.com:443", "", ""},
		{"host.com", "", ""},
		{"", "", ""},
	}
	for _, tc := range tests {
		cfg := parseOnering(tc.input)
		if tc.real == "" {
			if cfg != nil {
				t.Fatalf("parseOnering(%q) = %+v, want nil", tc.input, cfg)
			}
			continue
		}
		if cfg == nil {
			t.Fatalf("parseOnering(%q) = nil, want %q:%q", tc.input, tc.real, tc.bug)
		}
		if cfg.realDomain != tc.real || cfg.bugDomain != tc.bug {
			t.Fatalf("parseOnering(%q) = %q:%q, want %q:%q", tc.input, cfg.realDomain, cfg.bugDomain, tc.real, tc.bug)
		}
	}
}
