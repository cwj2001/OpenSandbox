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
	"slices"
	"testing"

	"github.com/alibaba/opensandbox/egress/pkg/hostselector"
	"github.com/stretchr/testify/require"
)

func TestAllowsEntireHostSelector(t *testing.T) {
	cases := []struct {
		name, host, fallback string
		rules                []EgressRule
		want                 bool
	}{
		{"exact denied", "api.example.com", "allow", []EgressRule{{Action: "deny", Target: "api.example.com"}}, false},
		{"exact first allow", "api.example.com", "deny", []EgressRule{{Action: "allow", Target: "api.example.com"}, {Action: "deny", Target: "*.example.com"}}, true},
		{"wildcard denied exact leaf", "*.example.com", "deny", []EgressRule{{Action: "deny", Target: "secret.example.com"}, {Action: "allow", Target: "*.example.com"}}, false},
		{"wildcard denied nested suffix", "*.example.com", "deny", []EgressRule{{Action: "deny", Target: "*.secret.example.com"}, {Action: "allow", Target: "*.example.com"}}, false},
		{"shadowed later deny", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.example.com"}, {Action: "deny", Target: "secret.example.com"}}, true},
		{"shadowed leaf deny", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "secret.example.com"}, {Action: "deny", Target: "secret.example.com"}, {Action: "allow", Target: "*.example.com"}}, true},
		{"partial allow does not shadow suffix deny", "*.example.com", "allow", []EgressRule{{Action: "allow", Target: "secret.example.com"}, {Action: "deny", Target: "*.example.com"}}, false},
		{"nested allow shadows nested deny", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.secret.example.com"}, {Action: "deny", Target: "*.secret.example.com"}, {Action: "allow", Target: "*.example.com"}}, true},
		{"apex not included", "*.example.com", "deny", []EgressRule{{Action: "deny", Target: "example.com"}, {Action: "allow", Target: "*.example.com"}}, true},
		{"disjoint deny", "*.example.com", "deny", []EgressRule{{Action: "deny", Target: "other.com"}, {Action: "allow", Target: "*.example.com"}}, true},
		{"top level wildcard", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.com"}}, true},
		{"trailing root dot normalized", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.example.com."}}, true},
		{"case and whitespace", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: " *.EXAMPLE.COM "}}, true},
		{"IP and CIDR cannot authorize hosts", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "1.2.3.4"}, {Action: "allow", Target: "0.0.0.0/0"}}, false},
		{"default allow", "*.example.com", "allow", nil, true},
		{"default deny", "*.example.com", "deny", nil, false},
		{"default allow retains deny", "*.example.com", "allow", []EgressRule{{Action: "deny", Target: "private.example.com"}}, false},
		{"invalid bound selector", "*.*.example.com", "allow", nil, false},
		{"scoped wildcard then denied leaf", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.example.com", Ports: []int{443}}, {Action: "deny", Target: "private.example.com"}}, false},
		{"scoped wildcard alone is not portless coverage", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.example.com", Ports: []int{443}}}, false},
		{"scoped exact alone is not portless coverage", "api.example.com", "deny", []EgressRule{{Action: "allow", Target: "api.example.com", Ports: []int{443}}}, false},
		{"portless allow covers despite unrelated scoped rule", "*.example.com", "deny", []EgressRule{{Action: "allow", Target: "*.other.test", Ports: []int{443}}, {Action: "allow", Target: "*.example.com"}, {Action: "deny", Target: "private.example.com"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(NetworkPolicy{DefaultAction: tc.fallback, Egress: tc.rules})
			require.NoError(t, err)
			pol, err := ParseClassicPolicy(string(raw))
			require.NoError(t, err)
			require.Equal(t, tc.want, pol.AllowsEntireHostSelector(tc.host))
		})
	}
}

// Cross-check positive proofs against the actual evaluator over exact, nested,
// apex, mixed-case and unrelated hosts. This is bounded differential coverage,
// not an assertion that finite probes prove wildcard authorization.
func TestAllowsEntireHostSelectorPositiveProofMatchesEvaluator(t *testing.T) {
	patterns := []string{"example.com", "*.example.com", "secret.example.com", "*.secret.example.com", "api.secret.example.com", "*.com", "*.other.com", "*.example.com.", "0.0.0.0/0"}
	hosts := []string{"example.com", "api.example.com", "secret.example.com", "api.secret.example.com", "deep.api.secret.example.com", "other.com", "api.other.com"}
	for i := 0; i < 1000; i++ {
		rules := make([]EgressRule, 3)
		for j := range rules {
			action := ActionAllow
			if (i>>j)&1 == 1 {
				action = ActionDeny
			}
			rules[j] = EgressRule{Action: action, Target: patterns[(i/(j+1)+j*j)%len(patterns)]}
		}
		fallback := ActionAllow
		if i&1 == 1 {
			fallback = ActionDeny
			rules = slices.Insert(rules, (i/2)%(len(rules)+1), EgressRule{Action: ActionAllow, Target: "*.example.com", Ports: []int{443}})
		}
		raw, err := json.Marshal(NetworkPolicy{DefaultAction: fallback, Egress: rules})
		require.NoError(t, err)
		pol, err := ParseClassicPolicy(string(raw))
		require.NoError(t, err)
		for _, binding := range []string{"*.example.com", "*.secret.example.com", "api.example.com"} {
			if !pol.AllowsEntireHostSelector(binding) {
				continue
			}
			selector, err := hostselector.ParseCanonical(binding)
			require.NoError(t, err)
			for _, host := range hosts {
				if selector.Matches(host) {
					require.Equal(t, ActionAllow, pol.Evaluate(host), "positive proof for %s permitted denied %s under %s", binding, host, raw)
					require.True(t, pol.DomainPermissions(host).Unrestricted, "portless proof for %s includes scoped-only %s under %s", binding, host, raw)
				}
			}
		}
	}
}

func TestHostCoverageMutatedAndUnindexedEquivalence(t *testing.T) {
	// Mutating Action or Target on an already-parsed portless policy must not reuse stale domainIndex.
	mutatedAction, err := ParsePolicy(`{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com"}]}`)
	require.NoError(t, err)
	mutatedAction.Egress[0].Action = ActionDeny
	cov := NewHostCoverage(mutatedAction)
	require.False(t, cov.HasDomainPorts())
	require.False(t, cov.AllowsDomain("api.example.com"))
	require.False(t, cov.AllowsEntireHostSelector("api.example.com"))
	require.False(t, mutatedAction.AllowsEntireHostSelector("api.example.com"))

	mutatedTarget, err := ParsePolicy(`{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com"}]}`)
	require.NoError(t, err)
	mutatedTarget.Egress[0].Target = "other.example.com"
	cov = NewHostCoverage(mutatedTarget)
	require.False(t, cov.AllowsDomain("api.example.com"))
	require.False(t, cov.AllowsEntireHostSelector("api.example.com"))
	require.True(t, cov.AllowsDomain("other.example.com"))
	require.True(t, cov.AllowsEntireHostSelector("other.example.com"))

	// Removing Ports from a parsed scoped policy restores full portless coverage.
	scopedToPortless, err := ParseClassicPolicy(`{"defaultAction":"deny","egress":[{"action":"allow","target":"api.example.com","ports":[443]}]}`)
	require.NoError(t, err)
	scopedToPortless.Egress[0].Ports = nil
	cov = NewHostCoverage(scopedToPortless)
	require.False(t, cov.HasDomainPorts())
	require.True(t, cov.AllowsDomain("api.example.com"))
	require.True(t, cov.AllowsEntireHostSelector("api.example.com"))

	// Unindexed struct literal with mixed-case actions matches parsed JSON identically.
	literal := &NetworkPolicy{
		DefaultAction: "DENY",
		Egress: []EgressRule{
			{Action: "DENY", Target: "secret.example.com"},
			{Action: "ALLOW", Target: "*.EXAMPLE.COM."},
			{Action: "ALLOW", Target: "db.internal", Ports: []int{5432}},
		},
	}
	parsed, err := ParseClassicPolicy(`{"defaultAction":"deny","egress":[
		{"action":"deny","target":"secret.example.com"},
		{"action":"allow","target":"*.example.com"},
		{"action":"allow","target":"db.internal","ports":[5432]}
	]}`)
	require.NoError(t, err)
	litCov, parsedCov := NewHostCoverage(literal), NewHostCoverage(parsed)
	require.True(t, litCov.HasDomainPorts())
	for _, host := range []string{"api.example.com", "secret.example.com", "db.internal", "*.example.com", "*.sub.example.com"} {
		require.Equal(t, parsedCov.AllowsEntireHostSelector(host), litCov.AllowsEntireHostSelector(host), host)
		require.Equal(t, parsed.AllowsEntireHostSelector(host), litCov.AllowsEntireHostSelector(host), host)
	}
}

func BenchmarkHostCoverageExactHosts(b *testing.B) {
	makeRules := func(scoped bool) []EgressRule {
		rules := make([]EgressRule, 0, 200)
		for i := range 199 {
			rules = append(rules, EgressRule{Action: ActionAllow, Target: "svc" + string(rune('a'+(i%26))) + string(rune('0'+(i/26))) + ".example.com"})
		}
		if scoped {
			rules = append(rules, EgressRule{Action: ActionAllow, Target: "db.example.com", Ports: []int{5432}})
		} else {
			rules = append(rules, EgressRule{Action: ActionAllow, Target: "db.example.com"})
		}
		return rules
	}
	hosts := []string{"svca0.example.com", "svcz3.example.com", "db.example.com", "missing.example.com"}

	portlessJSON, err := json.Marshal(NetworkPolicy{DefaultAction: ActionDeny, Egress: makeRules(false)})
	require.NoError(b, err)
	portless, err := ParsePolicy(string(portlessJSON))
	require.NoError(b, err)

	mixedJSON, err := json.Marshal(NetworkPolicy{DefaultAction: ActionDeny, Egress: makeRules(true)})
	require.NoError(b, err)
	mixed, err := ParseClassicPolicy(string(mixedJSON))
	require.NoError(b, err)

	unindexed := &NetworkPolicy{DefaultAction: ActionDeny, Egress: makeRules(false)}

	for _, tc := range []struct {
		name string
		pol  *NetworkPolicy
	}{
		{"portless", portless},
		{"mixed", mixed},
		{"unindexed", unindexed},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				cov := NewHostCoverage(tc.pol)
				for range 64 {
					for _, h := range hosts {
						_ = cov.AllowsEntireHostSelector(h)
					}
				}
			}
		})
	}
}
