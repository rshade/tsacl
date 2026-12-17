package sanitize

import (
	"net/netip"
	"strings"
)

// Placeholder kinds for policy selectors. A namespaced kind is spelled as its
// selector prefix without the colon, so every tool that sanitizes the same
// selector produces the same placeholder.
const (
	KindWildcard  = "wildcard"
	KindAutogroup = "autogroup"
	KindTag       = "tag"
	KindGroup     = "group"
	KindIPSet     = "ipset"
	KindService   = "svc"
	KindPosture   = "posture"
	KindIP        = "ip"
	KindCIDR      = "cidr"
	KindLogin     = "login"
	KindHostname  = "hostname"
)

// ClassifySelector returns a policy selector's placeholder kind and the lowest
// level that masks it, or Off when no level does:
//
//	""                                       ""          Off
//	*                                        wildcard    Off
//	autogroup:…                              autogroup   Off
//	tag:… group:… ipset:… svc:… posture:…    the prefix  Strict
//	IP address                               ip          Identity
//	CIDR prefix                              cidr        Identity
//	any other value containing @             login       Identity
//	anything else                            hostname    Identity
//
// Prefixes are tested first, so a SCIM group such as group:eng@example.com is
// a group, not a login. Bracketed addresses and :port suffixes are the
// caller's grammar; split them off before classifying.
func ClassifySelector(value string) (string, Level) {
	switch {
	case value == "":
		return "", Off
	case value == "*":
		return KindWildcard, Off
	case strings.HasPrefix(value, KindAutogroup+":"):
		return KindAutogroup, Off
	}
	for _, namespaced := range [...]string{KindTag, KindGroup, KindIPSet, KindService, KindPosture} {
		if strings.HasPrefix(value, namespaced+":") {
			return namespaced, Strict
		}
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return KindIP, Identity
	}
	if _, err := netip.ParsePrefix(value); err == nil {
		return KindCIDR, Identity
	}
	if strings.Contains(value, "@") {
		return KindLogin, Identity
	}
	return KindHostname, Identity
}

// Selector returns the sanitized form of one policy selector, classified by
// ClassifySelector. Values never masked come back unchanged, and namespaced
// selectors come back unchanged below Strict. Everything else is registered
// through Value, with IP addresses and prefixes in canonical form, so the
// result is identical to calling Value with that kind directly.
func (s *Sanitizer) Selector(value string) string {
	kind, mask := ClassifySelector(value)
	switch mask {
	case Off:
		return value
	case Strict:
		if s.Level() != Strict {
			return value
		}
	case Identity:
		value = canonicalSelector(kind, value)
	}
	return s.Value(kind, value)
}

func canonicalSelector(kind, value string) string {
	switch kind {
	case KindIP:
		if address, err := netip.ParseAddr(value); err == nil {
			return address.String()
		}
	case KindCIDR:
		if prefix, err := netip.ParsePrefix(value); err == nil {
			return prefix.String()
		}
	}
	return value
}
