package aclpolicy_test

import (
	"testing"

	tailscale "tailscale.com/client/tailscale/v2"

	"github.com/rshade/tsacl/internal/aclpolicy"
)

func TestGrantSemanticKeyCrossTailnetSelectors(t *testing.T) {
	t.Parallel()
	base := tailscale.Grant{
		Source:      []string{"group://partner/eng"},
		Destination: []string{"tag:web"},
		IP:          []string{"tcp:443"},
	}
	left, err := aclpolicy.GrantSemanticKey(base)
	if err != nil {
		t.Fatal(err)
	}

	renamed := base
	renamed.Source = []string{"group://partner/ops"}
	otherName, err := aclpolicy.GrantSemanticKey(renamed)
	if err != nil {
		t.Fatal(err)
	}
	if otherName == left {
		t.Fatalf("group://partner/ops shares a key with %s", left)
	}

	realiased := base
	realiased.Source = []string{"group://other/eng"}
	otherAlias, err := aclpolicy.GrantSemanticKey(realiased)
	if err != nil {
		t.Fatal(err)
	}
	if otherAlias == left {
		t.Fatalf("group://other/eng shares a key with %s", left)
	}

	ordered := base
	ordered.Source = []string{"group://b/eng", "tag://a/device"}
	reordered := ordered
	reordered.Source = []string{"tag://a/device", "group://b/eng"}
	right, err := aclpolicy.GrantSemanticKey(reordered)
	if err != nil {
		t.Fatal(err)
	}
	same, err := aclpolicy.GrantSemanticKey(ordered)
	if err != nil {
		t.Fatal(err)
	}
	if same != right {
		t.Fatalf("reordered keys differ\n left %s\nright %s", same, right)
	}
}
