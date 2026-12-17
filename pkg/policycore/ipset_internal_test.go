package policycore

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"go4.org/netipx"
)

func TestIPSetOperationOf(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]IPSetOperation{
		"10.0.0.0/8":           IPSetImplicit,
		"add 10.0.0.0/8":       IPSetAdd,
		" remove  ipset:base ": IPSetRemove,
		"add":                  IPSetImplicit,
		"add a b":              IPSetImplicit,
		"Remove 10.0.0.0/8":    IPSetImplicit,
	} {
		if got := ipsetOperationOf(raw); got != want {
			t.Errorf("ipsetOperationOf(%q) = %q; want %q", raw, got, want)
		}
	}
}

// The ipset member and the selector share one definition of the internet: an
// IPv4 or native IPv6 address is in the materialized space exactly when
// publicPrefix reports its host prefix public, and no IPv4-mapped address is,
// as no other ipset member covers one. The sample is every edge of every
// exclusion, its IPv4-mapped form, and a fixed-seed spread across both
// families.
func TestPublicAddressSpaceAgreesWithPublicPrefix(t *testing.T) {
	t.Parallel()

	space, err := publicAddressSpace()
	if err != nil {
		t.Fatalf("publicAddressSpace() error = %v", err)
	}
	if got := len(space.Prefixes()); got > maxIPSetPrefixes {
		t.Fatalf("public space is %d prefixes, past the %d expansion limit", got, maxIPSetPrefixes)
	}

	var sample []netip.Addr
	for _, excluded := range slices.Concat(nonPublicIPv4Prefixes(), nonPublicIPv6Prefixes()) {
		ipRange := netipx.RangeOfPrefix(excluded)
		for _, edge := range []netip.Addr{ipRange.From(), ipRange.To(), ipRange.From().Prev(), ipRange.To().Next()} {
			if edge.IsValid() {
				sample = append(sample, edge)
			}
		}
	}
	random := rand.New(rand.NewPCG(96, 96))
	for range 2000 {
		var v4 [4]byte
		var v6 [16]byte
		binary.BigEndian.PutUint32(v4[:], random.Uint32())
		binary.BigEndian.PutUint64(v6[:8], random.Uint64())
		binary.BigEndian.PutUint64(v6[8:], random.Uint64())
		sample = append(sample, netip.AddrFrom4(v4), netip.AddrFrom16(v6))
	}
	for _, address := range slices.Clone(sample) {
		if address.Is4() {
			sample = append(sample, netip.AddrFrom16(address.As16()))
		}
	}

	for _, address := range sample {
		want := !address.Is4In6() && publicPrefix(netip.PrefixFrom(address, address.BitLen()))
		if got := space.Contains(address); got != want {
			t.Errorf("public space contains %s = %t; publicPrefix says %t", address, got, want)
		}
	}
}
