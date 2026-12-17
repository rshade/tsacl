package sanitize_test

import (
	"strings"
	"testing"

	"github.com/rshade/tsacl/pkg/policycore/sanitize"
)

func TestClassifySelector(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value string
		kind  string
		mask  sanitize.Level
	}{
		{"", "", sanitize.Off},
		{"*", sanitize.KindWildcard, sanitize.Off},
		{"autogroup:member", sanitize.KindAutogroup, sanitize.Off},
		{"autogroup:internet", sanitize.KindAutogroup, sanitize.Off},
		{"tag:web", sanitize.KindTag, sanitize.Strict},
		{"tag:8080", sanitize.KindTag, sanitize.Strict},
		{"group:eng", sanitize.KindGroup, sanitize.Strict},
		{"group:eng@example.com", sanitize.KindGroup, sanitize.Strict},
		{"ipset:corp", sanitize.KindIPSet, sanitize.Strict},
		{"svc:web", sanitize.KindService, sanitize.Strict},
		{"posture:latest", sanitize.KindPosture, sanitize.Strict},
		{"100.64.0.1", sanitize.KindIP, sanitize.Identity},
		{"2001:DB8::1", sanitize.KindIP, sanitize.Identity},
		{"10.0.0.0/8", sanitize.KindCIDR, sanitize.Identity},
		{"fd7a:115c:a1e0::/48", sanitize.KindCIDR, sanitize.Identity},
		{"alice@example.com", sanitize.KindLogin, sanitize.Identity},
		{"db", sanitize.KindHostname, sanitize.Identity},
		{"db:443", sanitize.KindHostname, sanitize.Identity},
		{"[100.64.0.1]:22", sanitize.KindHostname, sanitize.Identity},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			t.Parallel()

			kind, mask := sanitize.ClassifySelector(test.value)
			if kind != test.kind || mask != test.mask {
				t.Errorf("ClassifySelector(%q) = (%q, %q), want (%q, %q)",
					test.value, kind, mask, test.kind, test.mask)
			}
		})
	}
}

func TestSelectorKindsAreNamedAfterTheirPrefix(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{
		sanitize.KindTag, sanitize.KindGroup, sanitize.KindIPSet,
		sanitize.KindService, sanitize.KindPosture, sanitize.KindAutogroup,
	} {
		if got, _ := sanitize.ClassifySelector(kind + ":x"); got != kind {
			t.Errorf("ClassifySelector(%q) kind = %q, want %q", kind+":x", got, kind)
		}
	}
	if sanitize.KindService != "svc" {
		t.Errorf("KindService = %q, want svc", sanitize.KindService)
	}
}

func TestSelectorMasksByClassification(t *testing.T) {
	t.Parallel()

	key := strings.Repeat("01", 32)
	newSanitizer := func(level sanitize.Level) *sanitize.Sanitizer {
		t.Helper()
		output, err := sanitize.New(sanitize.Options{
			Level: level, Tool: "test", Tailnet: "example.ts.net", KeyHex: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		return output
	}

	tests := []struct {
		name  string
		level sanitize.Level
		value string
		want  func(reference *sanitize.Sanitizer) string
	}{
		{"service at identity is kept", sanitize.Identity, "svc:web", literal("svc:web")},
		{"service at strict is masked", sanitize.Strict, "svc:web", value(sanitize.KindService, "svc:web")},
		{"tag at identity is kept", sanitize.Identity, "tag:web", literal("tag:web")},
		{"wildcard at strict is kept", sanitize.Strict, "*", literal("*")},
		{"autogroup at strict is kept", sanitize.Strict, "autogroup:self", literal("autogroup:self")},
		{"empty at strict is kept", sanitize.Strict, "", literal("")},
		{"ip is canonical", sanitize.Identity, "2001:DB8::1", value(sanitize.KindIP, "2001:db8::1")},
		{"cidr is canonical", sanitize.Identity, "2001:DB8::/32", value(sanitize.KindCIDR, "2001:db8::/32")},
		{"login at identity", sanitize.Identity, "alice@example.com", value(sanitize.KindLogin, "alice@example.com")},
		{"hostname at strict", sanitize.Strict, "db", value(sanitize.KindHostname, "db")},
		{"ip at off is canonical", sanitize.Off, "2001:DB8::1", literal("2001:db8::1")},
		{"hostname at off is kept", sanitize.Off, "db", literal("db")},
		{"service at off is kept", sanitize.Off, "svc:web", literal("svc:web")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := newSanitizer(test.level).Selector(test.value)
			if want := test.want(newSanitizer(test.level)); got != want {
				t.Errorf("Selector(%q) at %s = %q, want %q", test.value, test.level, got, want)
			}
		})
	}
}

func TestStrictServicePlaceholderUsesSvcPrefix(t *testing.T) {
	t.Parallel()

	output, err := sanitize.New(sanitize.Options{Level: sanitize.Strict, Tool: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := output.Selector("svc:web"); !strings.HasPrefix(got, "svc-") {
		t.Errorf("Selector(svc:web) = %q, want an svc- placeholder", got)
	}
}

func TestNilSanitizerSelectorKeepsValue(t *testing.T) {
	t.Parallel()

	var output *sanitize.Sanitizer
	if got := output.Selector("svc:web"); got != "svc:web" {
		t.Errorf("nil Selector(svc:web) = %q, want it unchanged", got)
	}
}

func literal(want string) func(*sanitize.Sanitizer) string {
	return func(*sanitize.Sanitizer) string { return want }
}

func value(kind, canonical string) func(*sanitize.Sanitizer) string {
	return func(reference *sanitize.Sanitizer) string { return reference.Value(kind, canonical) }
}
