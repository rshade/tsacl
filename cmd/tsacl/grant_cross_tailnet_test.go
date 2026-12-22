package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tailscale "tailscale.com/client/tailscale/v2"

	"github.com/rshade/tsacl/internal/aclpolicy"
)

func TestGrantAddRejectsMalformedCrossTailnetSelector(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "src missing name",
			args: []string{"--src", "group://partner", "--dst", "tag:web", "--ip", "tcp:443"},
			want: "group://partner",
		},
		{
			name: "dst missing alias",
			args: []string{"--src", "group:eng", "--dst", "tag://", "--ip", "tcp:443"},
			want: "tag://",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "acl.hujson")
			const original = "{}\n"
			writeTestPolicy(t, path, original)

			_, err := grantAdd(t, path, tc.args...)
			if code := exitCode(err); code != exitUsage {
				t.Fatalf("exit code = %d, want %d (error %v)", code, exitUsage, err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to name %q", err, tc.want)
			}
			if got := readPolicy(t, path); got != original {
				t.Errorf("file changed:\n%s", got)
			}
		})
	}
}

func TestGrantAddAcceptsLocalSelectors(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, "{}\n")

	if _, err := grantAdd(t, path, "--src", "group:eng", "--dst", "tag:web", "--ip", "tcp:443"); err != nil {
		t.Fatal(err)
	}
	grant := mustOneGrant(t, path)
	if grant.Source[0] != "group:eng" || grant.Destination[0] != "tag:web" {
		t.Fatalf("grant = %#v", grant)
	}
}

func TestGrantAddPersistsCrossTailnetSelectors(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	const original = `{
	// keep the grant comment
	"grants": [],
}
`
	writeTestPolicy(t, path, original)
	stdout, err := grantAdd(t, path,
		"--src", "group://partner/eng", "--dst", "tag://partner/device", "--ip", "tcp:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	if status := decodeStatus(t, stdout); status != statusOK {
		t.Fatalf("status = %q, want %q", status, statusOK)
	}
	updated := readPolicy(t, path)
	if !strings.Contains(updated, "// keep the grant comment") {
		t.Fatalf("comment lost:\n%s", updated)
	}
	grant := mustOneGrant(t, path)
	if grant.Source[0] != "group://partner/eng" || grant.Destination[0] != "tag://partner/device" {
		t.Fatalf("grant = %#v", grant)
	}

	stdout, err = grantAdd(t, path,
		"--src", "group://partner/eng", "--dst", "tag://partner/device", "--ip", "tcp:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	if status := decodeStatus(t, stdout); status != statusNoChanges {
		t.Fatalf("repeat status = %q, want %q", status, statusNoChanges)
	}
	if got := readPolicy(t, path); got != updated {
		t.Fatalf("repeat changed the file\n got:\n%s\nwant:\n%s", got, updated)
	}
	goldenPath := filepath.Join("testdata", "grant_add_cross_tailnet.golden.hujson")
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated != string(want) {
		t.Errorf("golden mismatch\n got:\n%s\nwant:\n%s", updated, want)
	}
}

func TestGrantAddPersistsUndeclaredAndClosedAliases(t *testing.T) {
	t.Parallel()
	t.Run("unknown alias", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "acl.hujson")
		writeTestPolicy(t, path, "{}\n")
		if _, err := grantAdd(t, path,
			"--src", "group://unknown-alias/eng", "--dst", "autogroup:self", "--ip", "*",
		); err != nil {
			t.Fatal(err)
		}
		grant := mustOneGrant(t, path)
		if grant.Source[0] != "group://unknown-alias/eng" {
			t.Fatalf("src = %#v", grant.Source)
		}
	})

	t.Run("closed alias", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "acl.hujson")
		writeTestPolicy(t, path, `{
	"externalTailnets": {"partner": {"externalID": "tn-123"}}
}
`)
		if _, err := grantAdd(t, path,
			"--src", "group://partner/eng", "--dst", "tag:web", "--ip", "tcp:443",
		); err != nil {
			t.Fatal(err)
		}
		grant := mustOneGrant(t, path)
		if grant.Source[0] != "group://partner/eng" {
			t.Fatalf("src = %#v", grant.Source)
		}
	})
}

func TestGrantAddCrossTailnetIdentity(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, "{}\n")

	first, err := grantAdd(t, path,
		"--src", "group://b/eng", "--src", "tag://a/device",
		"--dst", "tag:web", "--ip", "tcp:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	if status := decodeStatus(t, first); status != statusOK {
		t.Fatalf("status = %q, want %q", status, statusOK)
	}
	stored := mustOneGrant(t, path)
	if len(stored.Source) != 2 || stored.Source[0] != "group://b/eng" || stored.Source[1] != "tag://a/device" {
		t.Fatalf("stored order = %#v", stored.Source)
	}

	repeat, err := grantAdd(t, path,
		"--src", "tag://a/device", "--src", "group://b/eng",
		"--dst", "tag:web", "--ip", "tcp:443",
	)
	if err != nil {
		t.Fatal(err)
	}
	if status := decodeStatus(t, repeat); status != statusNoChanges {
		t.Fatalf("reorder status = %q, want %q", status, statusNoChanges)
	}
	if got := mustGrants(t, path); len(got) != 1 {
		t.Fatalf("grants after reorder = %d, want 1", len(got))
	}

	if _, err = grantAdd(t, path,
		"--src", "group://partner/eng", "--dst", "tag:web", "--ip", "tcp:443",
	); err != nil {
		t.Fatal(err)
	}
	if _, err = grantAdd(t, path,
		"--src", "group://partner/ops", "--dst", "tag:web", "--ip", "tcp:443",
	); err != nil {
		t.Fatal(err)
	}
	if _, err = grantAdd(t, path,
		"--src", "group://other/eng", "--dst", "tag:web", "--ip", "tcp:443",
	); err != nil {
		t.Fatal(err)
	}
	got := mustGrants(t, path)
	if len(got) != 4 ||
		got[1].Source[0] != "group://partner/eng" ||
		got[2].Source[0] != "group://partner/ops" ||
		got[3].Source[0] != "group://other/eng" {
		t.Fatalf("grants = %#v", got)
	}
}

func grantAdd(t *testing.T, path string, args ...string) (string, error) {
	t.Helper()
	return runTSACL(t, path, append([]string{"grant", "add"}, args...)...)
}

func mustOneGrant(t *testing.T, path string) tailscale.Grant {
	t.Helper()
	grants := mustGrants(t, path)
	if len(grants) != 1 {
		t.Fatalf("grants = %#v, want one", grants)
	}
	return grants[0]
}

func mustGrants(t *testing.T, path string) []tailscale.Grant {
	t.Helper()
	policy, err := aclpolicy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return policy.Grants
}
