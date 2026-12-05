// Copyright 2026 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomainPortsCombineWithoutWholeAddressGrant(t *testing.T) {
	p, err := ParseClassicPolicy(`{"egress":[
		{"action":"allow","target":"*.example.com","ports":[443]},
		{"action":"allow","target":"api.example.com","ports":[8443,443]}]}`)
	require.NoError(t, err)
	permission := p.DomainPermissions("API.EXAMPLE.COM.")
	require.True(t, permission.Allowed)
	require.False(t, permission.Unrestricted)
	require.Equal(t, []int{443, 8443}, permission.AllowPorts)
	require.Equal(t, ActionDeny, p.Evaluate("example.com"), "wildcard does not include its apex")
}

func TestDomainPortsWildcardSuffixBoundary(t *testing.T) {
	// Single-label private suffixes such as *.internal are valid for both
	// legacy portless and TCP-port-scoped Classic rules, matching dotted FQDNs.
	for _, raw := range []string{
		`{"egress":[{"action":"allow","target":"*.internal","ports":[443]}]}`,
		`{"egress":[{"action":"allow","target":"*.svc.internal","ports":[443]}]}`,
		`{"egress":[{"action":"allow","target":"db.internal","ports":[5432]}]}`,
		`{"egress":[{"action":"allow","target":"xn--bcher-kva.example.com","ports":[443]}]}`,
	} {
		scoped, err := ParseClassicPolicy(raw)
		require.NoError(t, err, raw)
		require.NoError(t, scoped.ValidateClassicDomainPorts(), raw)
	}

	// DNS label (63/64), FQDN (253/254), and wildcard base (251/252) boundaries.
	lbl63 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	lbl64 := lbl63 + "a"
	name253 := lbl63 + "." + lbl63 + "." + lbl63 + "." + lbl63[:61] // 63*3 + 3 + 61 = 253
	name254 := lbl63 + "." + lbl63 + "." + lbl63 + "." + lbl63[:62] // 254
	base251 := lbl63 + "." + lbl63 + "." + lbl63 + "." + lbl63[:59] // 63*3 + 3 + 59 = 251
	base252 := lbl63 + "." + lbl63 + "." + lbl63 + "." + lbl63[:60] // 252
	for _, okTarget := range []string{lbl63 + ".internal", name253, "*." + base251} {
		p, err := ParseClassicPolicy(`{"egress":[{"action":"allow","target":"` + okTarget + `","ports":[443]}]}`)
		require.NoError(t, err, okTarget)
		require.NoError(t, p.ValidateClassicDomainPorts(), "target len=%d must be accepted", len(okTarget))
	}

	scoped, err := ParseClassicPolicy(`{"egress":[{"action":"allow","target":"*.internal","ports":[443]}]}`)
	require.NoError(t, err)
	require.Equal(t, DomainPermissions{Allowed: true, AllowPorts: []int{443}}, scoped.DomainPermissions("registry.internal"))
	require.Equal(t, ActionDeny, scoped.Evaluate("internal"), "wildcard does not include its apex")

	for _, badTarget := range []string{
		".",
		"*",
		"*.",
		"db",
		"internal",
		"*.*.internal",
		"a.*.example.com",
		"bad-.example.com",
		"-bad.example.com",
		"api.example.com..",
		"*.192.0.2.7",
		"*.123",
		"10.0.0.0/255.0.0.0",
		"bücher.example.com",
		lbl64 + ".internal",
		name254,
		"*." + base252,
	} {
		raw := `{"egress":[{"action":"allow","target":"` + badTarget + `","ports":[443]}]}`
		_, err := ParseClassicPolicy(raw)
		require.Error(t, err, "target %q must be rejected by ParseClassicPolicy", badTarget)
		p, err := parsePolicy(raw, true)
		require.NoError(t, err, badTarget)
		require.Error(t, p.ValidateClassicDomainPorts(), "target %q must be rejected", badTarget)
	}
}

func TestClassicScopedPolicyRejectsUnsupportedActions(t *testing.T) {
	for _, raw := range []string{
		`{"defaultAction":"allow","egress":[{"action":"allow","target":"api.example.com","ports":[443]}]}`,
		`{"egress":[{"action":"deny","target":"api.example.com","ports":[443]}]}`,
		`{"egress":[{"action":"allow","target":"10.0.0.0/255.0.0.0","ports":[443]}]}`,
	} {
		_, err := ParseClassicPolicy(raw)
		require.Error(t, err, raw)
		p, err := parsePolicy(raw, true)
		require.NoError(t, err)
		require.Error(t, p.ValidateClassicDomainPorts())
	}
}

func TestDomainPortsFollowDeclarationOrder(t *testing.T) {
	// Specific scoped allow before broad portless deny stays allowed on its port.
	allowBeforeDeny, err := ParseClassicPolicy(`{"egress":[
		{"action":"allow","target":"api.blocked.test","ports":[443]},
		{"action":"deny","target":"*.blocked.test"}]}`)
	require.NoError(t, err)
	require.Equal(t, DomainPermissions{Allowed: true, AllowPorts: []int{443}}, allowBeforeDeny.DomainPermissions("api.blocked.test"))
	require.Equal(t, ActionAllow, allowBeforeDeny.Evaluate("api.blocked.test"))
	require.Empty(t, allowBeforeDeny.DomainPermissions("other.blocked.test"))
	require.Equal(t, ActionDeny, allowBeforeDeny.Evaluate("other.blocked.test"))

	// Earlier portless deny blocks later scoped allows (including deny.always at index 0).
	denyBeforeAllow, err := ParseClassicPolicy(`{"egress":[
		{"action":"deny","target":"*.blocked.test"},
		{"action":"allow","target":"api.blocked.test","ports":[443]}]}`)
	require.NoError(t, err)
	require.Empty(t, denyBeforeAllow.DomainPermissions("api.blocked.test"))
	require.Equal(t, ActionDeny, denyBeforeAllow.Evaluate("api.blocked.test"))

	alwaysDeny, err := ParseValidatedEgressRule(ActionDeny, "*.blocked.test")
	require.NoError(t, err)
	withAlwaysDeny := MergeAlwaysOverlay(allowBeforeDeny, []EgressRule{alwaysDeny}, nil)
	require.Empty(t, withAlwaysDeny.DomainPermissions("api.blocked.test"))
	require.Equal(t, ActionDeny, withAlwaysDeny.Evaluate("api.blocked.test"))
}

func TestValidateClassicDomainPortsWorksOnStructLiterals(t *testing.T) {
	valid := &NetworkPolicy{
		Egress: []EgressRule{{Action: "ALLOW", Target: "db.internal", Ports: []int{5432}}},
	}
	require.True(t, valid.HasDomainPorts())
	require.NoError(t, valid.ValidateClassicDomainPorts())
	require.Equal(t, DomainPermissions{Allowed: true, AllowPorts: []int{5432}}, valid.DomainPermissions("db.internal"))

	prepared, err := PrepareClassic(valid)
	require.NoError(t, err)
	require.Equal(t, ActionDeny, prepared.DefaultAction)
	require.Equal(t, ActionAllow, prepared.Egress[0].Action)
	require.Equal(t, DomainPermissions{Allowed: true, AllowPorts: []int{5432}}, prepared.DomainPermissions("db.internal"))

	// Mutating caller slice must not affect the prepared snapshot.
	valid.Egress[0].Ports[0] = 80
	require.Equal(t, []int{5432}, prepared.DomainPermissions("db.internal").AllowPorts)

	// Trusted platform PortRanges survive PrepareClassic untouched.
	withFloor := MergeAlwaysOverlay(prepared, []EgressRule{NewPortFloorDenyRule([]PortRange{{Lo: 22, Hi: 22}})}, nil)
	reprepared, err := PrepareClassic(withFloor)
	require.NoError(t, err)
	deny, _ := reprepared.PortScopedRules()
	require.Len(t, deny, 1)
	require.Equal(t, []PortRange{{Lo: 22, Hi: 22}}, deny[0].Ranges)

	for _, ports := range [][]int{{0}, {65537}, {443, 443}} {
		rule, err := ParseValidatedEgressRule(ActionAllow, "api.example.com")
		require.NoError(t, err)
		rule.Ports = ports
		p := ensureDefaults(&NetworkPolicy{DefaultAction: ActionDeny, Egress: []EgressRule{rule}})
		require.True(t, p.HasDomainPorts())
		require.Error(t, p.ValidateClassicDomainPorts())
		_, err = PrepareClassic(p)
		require.Error(t, err)
	}
}

func TestDomainPortsMutationClassificationAndNeedsClassicPrepare(t *testing.T) {
	// Unmutated parsed portless policies (including WithExtraAllowIPs) keep the fast path.
	plain, err := ParsePolicy(`{"defaultAction":"deny","egress":[
		{"action":"allow","target":"api.example.com"},
		{"action":"deny","target":"*.blocked.example"},
		{"action":"allow","target":"10.0.0.1","ports":[443]},
		{"action":"deny","ports":[25]}
	]}`)
	require.NoError(t, err)
	require.False(t, plain.HasDomainPorts())
	require.False(t, plain.NeedsClassicPrepare())
	withExtra := plain.WithExtraAllowIPs([]netip.Addr{netip.MustParseAddr("1.1.1.1")})
	require.False(t, withExtra.NeedsClassicPrepare())

	// Cross-target-type mutations must classify from current public fields, not cached targetKind.
	cases := []struct {
		name           string
		raw            string
		classic        bool
		mutate         func(*NetworkPolicy)
		wantDomainPort bool
		wantNeedsPrep  bool
		wantPermsHost  string
		wantPerms      DomainPermissions
	}{
		{
			name: "ip_with_ports_mutated_to_domain",
			raw:  `{"defaultAction":"deny","egress":[{"action":"allow","target":"1.2.3.4","ports":[5432]}]}`,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Target = "db.internal"
			},
			wantDomainPort: true,
			wantNeedsPrep:  true,
			wantPermsHost:  "db.internal",
			wantPerms:      DomainPermissions{Allowed: true, AllowPorts: []int{5432}},
		},
		{
			name: "cidr_with_ports_mutated_to_wildcard_domain",
			raw:  `{"defaultAction":"deny","egress":[{"action":"allow","target":"10.0.0.0/24","ports":[443]}]}`,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Target = "*.internal"
			},
			wantDomainPort: true,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.internal",
			wantPerms:      DomainPermissions{Allowed: true, AllowPorts: []int{443}},
		},
		{
			name: "port_only_mutated_to_domain",
			raw:  `{"defaultAction":"deny","egress":[{"action":"allow","ports":[443]}]}`,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Target = "api.example.com"
			},
			wantDomainPort: true,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.example.com",
			wantPerms:      DomainPermissions{Allowed: true, AllowPorts: []int{443}},
		},
		{
			name:    "scoped_domain_ports_removed_clears_stale_scoped_index",
			raw:     `{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com","ports":[443]}]}`,
			classic: true,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Ports = nil
			},
			wantDomainPort: false,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.example.com",
			wantPerms:      DomainPermissions{Allowed: true, Unrestricted: true},
		},
		{
			name:    "scoped_domain_mutated_to_ip_with_ports",
			raw:     `{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com","ports":[443]}]}`,
			classic: true,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Target = "1.2.3.4"
			},
			wantDomainPort: false,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.example.com",
			wantPerms:      DomainPermissions{},
		},
		{
			name: "portless_domain_added_ports",
			raw:  `{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com"}]}`,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Ports = []int{443}
			},
			wantDomainPort: true,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.example.com",
			wantPerms:      DomainPermissions{Allowed: true, AllowPorts: []int{443}},
		},
		{
			name: "portless_action_mutated",
			raw:  `{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com"}]}`,
			mutate: func(p *NetworkPolicy) {
				p.Egress[0].Action = ActionDeny
			},
			wantDomainPort: false,
			wantNeedsPrep:  true,
			wantPermsHost:  "api.example.com",
			wantPerms:      DomainPermissions{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p *NetworkPolicy
			var err error
			if tc.classic {
				p, err = ParseClassicPolicy(tc.raw)
			} else {
				p, err = ParsePolicy(tc.raw)
			}
			require.NoError(t, err)
			tc.mutate(p)
			require.Equal(t, tc.wantDomainPort, p.HasDomainPorts())
			require.Equal(t, tc.wantNeedsPrep, p.NeedsClassicPrepare())
			prepared, err := PrepareClassic(p)
			require.NoError(t, err)
			require.Equal(t, tc.wantDomainPort, prepared.HasDomainPorts())
			require.Equal(t, tc.wantPerms, prepared.DomainPermissions(tc.wantPermsHost))
			if tc.wantPerms.Allowed {
				require.Equal(t, ActionAllow, prepared.Evaluate(tc.wantPermsHost))
			} else {
				require.Equal(t, ActionDeny, prepared.Evaluate(tc.wantPermsHost))
			}
			if !tc.wantDomainPort {
				require.False(t, prepared.NeedsClassicPrepare())
			}
		})
	}
}

func BenchmarkDomainPermissions(b *testing.B) {
	for _, n := range []int{500, 1000, 4096} {
		for _, scoped := range []bool{false, true} {
			rules := make([]EgressRule, 0, n)
			for i := range n - 1 {
				rules = append(rules, EgressRule{Action: ActionAllow, Target: fmt.Sprintf("svc-%d.example.com", i)})
			}
			if scoped {
				rules = append(rules, EgressRule{Action: ActionAllow, Target: "db.example.com", Ports: []int{5432}})
			} else {
				rules = append(rules, EgressRule{Action: ActionAllow, Target: "db.example.com"})
			}
			raw, err := json.Marshal(NetworkPolicy{DefaultAction: ActionDeny, Egress: rules})
			require.NoError(b, err)
			pol, err := ParseClassicPolicy(string(raw))
			require.NoError(b, err)
			kind := "portless"
			if scoped {
				kind = "scoped"
			}
			b.Run(fmt.Sprintf("%s_%d", kind, n), func(b *testing.B) {
				for b.Loop() {
					_ = pol.DomainPermissions("db.example.com")
					_ = pol.DomainPermissions("missing.example.com")
					_ = pol.Evaluate("db.example.com")
				}
			})
		}
	}
}
