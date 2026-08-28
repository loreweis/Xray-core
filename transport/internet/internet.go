package internet

import (
	"net"
	"strings"
)

// matchSingleHost checks if requestHost matches configuredHost, supporting:
// 1. Exact match (case-insensitive)
// 2. Wildcard prefix (*.domain.com or .domain.com matching sub.domain.com)
// 3. Subdomain matching (support.zoom.us.your.domain.com matches your.domain.com)
func matchSingleHost(reqHost, cfgHost string) bool {
	if reqHost == cfgHost {
		return true
	}
	if strings.HasPrefix(cfgHost, "*.") {
		suffix := cfgHost[1:] // ".domain.com"
		if strings.HasSuffix(reqHost, suffix) {
			return true
		}
	}
	if strings.HasPrefix(cfgHost, ".") {
		if strings.HasSuffix(reqHost, cfgHost) {
			return true
		}
	}
	// Also allow subdomains if request is xxx.cfgHost
	if strings.HasSuffix(reqHost, "."+cfgHost) {
		return true
	}
	return false
}

// IsValidHTTPHost checks if the HTTP request Host matches the configured host.
// Supports:
// - Direct exact match
// - Wildcard and subdomain match
// - Format with ':' or ',' separators in config or request (e.g., "your.domain.com:support.zoom.us")
func IsValidHTTPHost(request string, config string) bool {
	r := strings.ToLower(strings.TrimSpace(request))
	c := strings.ToLower(strings.TrimSpace(config))

	if c == "" || c == "*" {
		return true
	}

	// Extract host part if request has port (only if standard port notation like host:1234)
	var reqHosts []string
	if strings.Contains(r, ":") {
		// Could be host:port OR custom mapping like your.domain.com:support.zoom.us
		h, port, err := net.SplitHostPort(r)
		if err == nil && port != "" && !strings.Contains(port, ".") {
			// standard host:port
			reqHosts = append(reqHosts, h)
		} else {
			// Contains colon-separated domain list/mapping
			parts := strings.Split(r, ":")
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					reqHosts = append(reqHosts, p)
				}
			}
		}
	} else {
		reqHosts = append(reqHosts, r)
	}

	// Split configured host if multiple are defined (by comma, semicolon, or colon)
	cfgHosts := strings.FieldsFunc(c, func(r rune) bool {
		return r == ',' || r == ';' || r == ':' || r == ' '
	})
	if len(cfgHosts) == 0 {
		cfgHosts = []string{c}
	}

	// Match any reqHost against any cfgHost
	for _, reqH := range reqHosts {
		for _, cfgH := range cfgHosts {
			if matchSingleHost(reqH, cfgH) {
				return true
			}
		}
	}

	return false
}

