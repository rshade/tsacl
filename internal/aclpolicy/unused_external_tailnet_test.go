package aclpolicy_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	tailscale "tailscale.com/client/tailscale/v2"

	"github.com/rshade/tsacl/internal/aclpolicy"
)

func TestLintUnusedExternalTailnet(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(*aclpolicy.Policy) {})
	report := lintExternalPolicy(t, policy)

	findings := findingsByID(report, "unused-external-tailnet")
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one", findings)
	}
	got := findings[0]
	if got.Severity != aclpolicy.LintInfo {
		t.Errorf("severity = %s, want info", got.Severity)
	}
	if got.Rule != "externalTailnets[partner]" || got.Value != "partner" {
		t.Errorf("locator = %s value %s", got.Rule, got.Value)
	}
	if got.Evidence != "external tailnet partner is defined but no rule references it" {
		t.Errorf("evidence = %q", got.Evidence)
	}
	if got.Remediation != "reference partner, or remove the definition" {
		t.Errorf("remediation = %q", got.Remediation)
	}
	wantTrace := []string{
		"external tailnet partner is defined in externalTailnets",
		"no group:// or tag:// selector names partner",
	}
	if !slices.Equal(got.Trace, wantTrace) {
		t.Errorf("trace = %#v, want %#v", got.Trace, wantTrace)
	}
}

func TestLintReferencedExternalTailnetGrantSource(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.Grants = []tailscale.Grant{{
			Source:      []string{"group://partner/eng"},
			Destination: []string{"autogroup:self"},
			IP:          []string{"*"},
		}}
	})
	report := lintExternalPolicy(t, policy)
	if findings := findingsByID(report, "unused-external-tailnet"); len(findings) != 0 {
		t.Errorf("findings = %#v, want none", findings)
	}
}

func TestLintReferencedExternalTailnetGrantDestination(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.Grants = []tailscale.Grant{{
			Source:      []string{"autogroup:member"},
			Destination: []string{"tag://partner/device"},
			IP:          []string{"*"},
		}}
	})
	report := lintExternalPolicy(t, policy)
	if findings := findingsByID(report, "unused-external-tailnet"); len(findings) != 0 {
		t.Errorf("findings = %#v, want none", findings)
	}
}

func TestLintReferencedExternalTailnetSSHTest(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.SSHTests = []aclpolicy.SSHTest{{
			Source: "group://partner/eng",
		}}
	})
	report := lintExternalPolicy(t, policy)
	if findings := findingsByID(report, "unused-external-tailnet"); len(findings) != 0 {
		t.Errorf("findings = %#v, want none", findings)
	}
}

func TestLintReferencedExternalTailnetSSHRecorder(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		var rule aclpolicy.SSHRule
		rule.Recorder = []string{"tag://partner/recorder"}
		policy.SSH = []aclpolicy.SSHRule{rule}
	})
	report := lintExternalPolicy(t, policy)
	if findings := findingsByID(report, "unused-external-tailnet"); len(findings) != 0 {
		t.Errorf("findings = %#v, want none", findings)
	}
}

func TestLintExternalTailnetAllowListIsNotAUse(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.Groups = map[string][]string{"group:eng": {"alice@example.com"}}
		policy.ExternalTailnets["partner"] = tailscale.ExternalTailnet{
			ExternalID:                "tn-123",
			AllowExternalReferencesTo: []string{"group:eng"},
		}
	})
	report := lintExternalPolicy(t, policy)
	findings := findingsByID(report, "unused-external-tailnet")
	if len(findings) != 1 || findings[0].Value != "partner" {
		t.Fatalf("findings = %#v, want partner", findings)
	}
	if unused := findingsByID(report, aclpolicy.LintUnusedGroup); len(unused) != 0 {
		t.Errorf("unused-group = %#v, want none", unused)
	}
}

func TestLintUnparsedSelectorLeavesExternalTailnetUnused(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.Grants = []tailscale.Grant{{
			Source:      []string{"group://partner"},
			Destination: []string{"autogroup:internet"},
			IP:          []string{"*"},
		}}
	})
	report := lintExternalPolicy(t, policy)
	findings := findingsByID(report, "unused-external-tailnet")
	if len(findings) != 1 || findings[0].Value != "partner" {
		t.Fatalf("findings = %#v, want partner", findings)
	}
}

func TestLintUnusedExternalTailnetReportsOnlyTheUnnamedAlias(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.ExternalTailnets["vendor"] = tailscale.ExternalTailnet{ExternalID: "tn-9"}
		policy.Grants = []tailscale.Grant{{
			Source:      []string{"group://partner/eng"},
			Destination: []string{"autogroup:self"},
			IP:          []string{"*"},
		}}
	})
	report := lintExternalPolicy(t, policy)
	findings := findingsByID(report, "unused-external-tailnet")
	if len(findings) != 1 || findings[0].Value != "vendor" || findings[0].Rule != "externalTailnets[vendor]" {
		t.Fatalf("findings = %#v, want vendor only", findings)
	}
}

func TestLintExternalTailnetAliasDoesNotMarkHostUsed(t *testing.T) {
	t.Parallel()
	policy := policyWith(func(policy *aclpolicy.Policy) {
		policy.Hosts = map[string]string{"partner": "10.0.0.1"}
		policy.Grants = []tailscale.Grant{{
			Source:      []string{"group://partner/eng"},
			Destination: []string{"autogroup:self"},
			IP:          []string{"*"},
		}}
	})
	report := lintExternalPolicy(t, policy)
	if findings := findingsByID(report, "unused-external-tailnet"); len(findings) != 0 {
		t.Errorf("unused-external-tailnet = %#v, want none", findings)
	}
	unused := findingsByID(report, aclpolicy.LintUnusedHost)
	if len(unused) != 1 || unused[0].Value != "partner" {
		t.Fatalf("unused-host = %#v, want partner", unused)
	}
}

func TestUnusedExternalTailnetMatchesRemovalWalk(t *testing.T) {
	t.Parallel()
	policies := []*aclpolicy.Policy{
		policyWith(func(*aclpolicy.Policy) {}),
		policyWith(func(policy *aclpolicy.Policy) {
			policy.Grants = []tailscale.Grant{{
				Source:      []string{"group://partner/eng"},
				Destination: []string{"tag://partner/device"},
				IP:          []string{"*"},
			}}
		}),
		policyWith(func(policy *aclpolicy.Policy) {
			var rule aclpolicy.SSHRule
			rule.Recorder = []string{"tag://partner/recorder"}
			policy.SSH = []aclpolicy.SSHRule{rule}
		}),
		policyWith(func(policy *aclpolicy.Policy) {
			policy.SSHTests = []aclpolicy.SSHTest{{
				Destination: []string{"tag://partner/device"},
			}}
		}),
		policyWith(func(policy *aclpolicy.Policy) {
			policy.ExternalTailnets["partner"] = tailscale.ExternalTailnet{
				AllowExternalReferencesTo: []string{"group:eng"},
			}
		}),
		policyWith(func(policy *aclpolicy.Policy) {
			policy.Grants = []tailscale.Grant{{
				Source:      []string{"group://partner"},
				Destination: []string{"autogroup:self"},
				IP:          []string{"*"},
			}}
		}),
		policyWith(func(policy *aclpolicy.Policy) {
			policy.ExternalTailnets["vendor"] = tailscale.ExternalTailnet{ExternalID: "tn-9"}
			policy.Grants = []tailscale.Grant{{
				Source:      []string{"group://partner/eng"},
				Destination: []string{"autogroup:self"},
				IP:          []string{"*"},
			}}
		}),
	}
	for i, policy := range policies {
		t.Run(fmt.Sprintf("policy-%d", i), func(t *testing.T) {
			t.Parallel()
			report := lintExternalPolicy(t, policy)
			var got []string
			for _, finding := range findingsByID(report, "unused-external-tailnet") {
				got = append(got, finding.Value)
			}
			slices.Sort(got)
			var want []string
			for _, alias := range slices.Sorted(maps.Keys(policy.ExternalTailnets)) {
				if len(aclpolicy.ExternalTailnetReferences(policy, alias)) == 0 {
					want = append(want, alias)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("unused aliases = %#v, want %#v", got, want)
			}
		})
	}
}

func TestLintCatalogAdvertisesUnusedExternalTailnet(t *testing.T) {
	t.Parallel()
	catalog := aclpolicy.LintCatalog()
	index := slices.IndexFunc(catalog, func(check aclpolicy.LintCheck) bool {
		return check.ID == "unused-external-tailnet"
	})
	if index < 0 {
		t.Fatal("catalog missing unused-external-tailnet")
	}
	if catalog[index].Severity != aclpolicy.LintInfo {
		t.Errorf("severity = %s, want info", catalog[index].Severity)
	}
	if catalog[index-1].ID != aclpolicy.LintUnusedPosture {
		t.Errorf("previous catalog id = %s, want %s", catalog[index-1].ID, aclpolicy.LintUnusedPosture)
	}
	const want = "an externalTailnets alias is defined but no cross-tailnet selector names it"
	if catalog[index].Description != want {
		t.Errorf("description = %q, want %q", catalog[index].Description, want)
	}
}

func lintExternalPolicy(t *testing.T, policy *aclpolicy.Policy) aclpolicy.LintReport {
	t.Helper()
	report, err := aclpolicy.EvaluatePolicyLint(policy, aclpolicy.LintOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return report
}
