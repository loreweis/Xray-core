package onering

import (
	"fmt"
	"strings"
)

const (
	Prefix = "onering:"
)

type Config struct {
	Enabled    bool
	RealDomain string
	BugDomain  string
}

// Parse parses domain formats:
// 1. "onering:real.domain.com:bug.domain.com"
// 2. "real.domain.com:bug.domain.com" (where neither is a port number)
func Parse(input string) (*Config, error) {
	if input == "" {
		return &Config{Enabled: false}, nil
	}

	str := strings.TrimSpace(input)
	if strings.HasPrefix(str, Prefix) {
		str = strings.TrimPrefix(str, Prefix)
	}

	if strings.Contains(str, ":") {
		parts := strings.Split(str, ":")
		if len(parts) == 2 {
			real := strings.TrimSpace(parts[0])
			bug := strings.TrimSpace(parts[1])

			// If part 2 contains dots (e.g. support.zoom.us), it's a domain, not a numeric port
			if real != "" && bug != "" && strings.Contains(bug, ".") {
				return &Config{
					Enabled:    true,
					RealDomain: real,
					BugDomain:  bug,
				}, nil
			}
		}
	}

	return &Config{
		Enabled:    false,
		RealDomain: input,
		BugDomain:  "",
	}, nil
}

func (c *Config) GetDialAddress() string {
	if c != nil && c.Enabled && c.BugDomain != "" {
		return c.BugDomain
	}
	if c != nil {
		return c.RealDomain
	}
	return ""
}

func (c *Config) GetTLSSNI() string {
	if c != nil && c.Enabled && c.BugDomain != "" {
		return c.BugDomain
	}
	if c != nil {
		return c.RealDomain
	}
	return ""
}

func (c *Config) GetHTTPHost() string {
	if c != nil && c.RealDomain != "" {
		return c.RealDomain
	}
	return ""
}

func (c *Config) String() string {
	if c == nil || !c.Enabled {
		return "onering:disabled"
	}
	return fmt.Sprintf("onering:enabled(real=%s,bug=%s)", c.RealDomain, c.BugDomain)
}
