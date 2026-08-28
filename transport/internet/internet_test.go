package internet_test

import (
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestIsValidHTTPHost(t *testing.T) {
	cases := []struct {
		request  string
		config   string
		expected bool
	}{
		// Exact matches
		{"your.domain.com", "your.domain.com", true},
		{"YOUR.DOMAIN.COM", "your.domain.com", true},
		{"your.domain.com:80", "your.domain.com", true},
		{"your.domain.com:443", "your.domain.com", true},

		// Multi-host / Custom mapping with colon (your.domain.com:support.zoom.us)
		{"your.domain.com:support.zoom.us", "your.domain.com", true},
		{"support.zoom.us:your.domain.com", "your.domain.com", true},
		{"your.domain.com", "your.domain.com:support.zoom.us", true},
		{"support.zoom.us", "your.domain.com:support.zoom.us", true},
		{"other.zoom.us:your.domain.com", "your.domain.com:support.zoom.us", true},

		// Wildcard subdomain replacement (e.g. support.zoom.us.your.domain.com)
		{"support.zoom.us.your.domain.com", "your.domain.com", true},
		{"sub.your.domain.com", "your.domain.com", true},
		{"support.zoom.us.your.domain.com", "*.your.domain.com", true},
		{"sub.your.domain.com:443", "your.domain.com", true},

		// Comma/Semicolon separated configs
		{"zoom.us", "your.domain.com, zoom.us", true},
		{"your.domain.com", "your.domain.com; zoom.us", true},

		// Negative cases
		{"otherdomain.com", "your.domain.com", false},
		{"fakedomain.com", "your.domain.com:support.zoom.us", false},
		{"your.domain.com.attacker.com", "your.domain.com", false},
	}

	for _, c := range cases {
		result := internet.IsValidHTTPHost(c.request, c.config)
		if result != c.expected {
			t.Errorf("IsValidHTTPHost(%q, %q) = %v, expected %v", c.request, c.config, result, c.expected)
		}
	}
}
