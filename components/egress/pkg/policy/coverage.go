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
	"strings"

	"github.com/alibaba/opensandbox/egress/pkg/hostselector"
)

type portlessDomainRule struct {
	target string
	allow  bool
}

// HostCoverage is an independent, canonicalized portless domain-coverage view
// compiled once from a policy's current public fields. It ignores any stale
// domainIndex or targetKind caches, serves exact-host queries in O(labels) for
// portless, mixed, and unindexed policies alike, and reuses the normalized
// portless domain rules for wildcard selector proofs.
type HostCoverage struct {
	valid          bool
	defaultAllow   bool
	hasDomainPorts bool
	index          *compiledDomainIndex
	rules          []portlessDomainRule
}

// NewHostCoverage compiles an independent HostCoverage view from p's current
// public fields.
func NewHostCoverage(p *NetworkPolicy) HostCoverage {
	if p == nil {
		return HostCoverage{}
	}
	idx := &compiledDomainIndex{
		exact:    make(map[string]compiledDomainRule),
		wildcard: make(map[string]compiledDomainRule),
	}
	cov := HostCoverage{
		valid:        true,
		defaultAllow: strings.EqualFold(strings.TrimSpace(p.DefaultAction), ActionAllow),
		index:        idx,
	}
	for i, r := range p.Egress {
		if !isDomainRule(r) {
			continue
		}
		if len(r.Ports) != 0 {
			cov.hasDomainPorts = true
			continue
		}
		// Match compileDomainIndex exactly. In particular, Unicode is not
		// converted to an ASCII A-label.
		pattern := normalizeDomainPattern(r.Target)
		if pattern == "" {
			continue
		}
		allow := strings.EqualFold(strings.TrimSpace(r.Action), ActionAllow)
		cov.rules = append(cov.rules, portlessDomainRule{target: pattern, allow: allow})
		action := ActionDeny
		if allow {
			action = ActionAllow
		}
		cr := compiledDomainRule{index: i, action: action}
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*")
			if _, exists := idx.wildcard[suffix]; !exists {
				idx.wildcard[suffix] = cr
			}
			continue
		}
		if _, exists := idx.exact[pattern]; !exists {
			idx.exact[pattern] = cr
		}
	}
	return cov
}

// HasDomainPorts reports whether p contained any port-scoped domain rule when
// this HostCoverage view was constructed.
func (c HostCoverage) HasDomainPorts() bool {
	return c.hasDomainPorts
}

// AllowsDomain evaluates portless domain rules for a single domain name using
// this view's fresh index, without trusting any cached index on the original
// policy.
func (c HostCoverage) AllowsDomain(domain string) bool {
	if !c.valid {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return false
	}
	if rule, ok := c.index.matchRule(domain); ok {
		return rule.action == ActionAllow
	}
	return c.defaultAllow
}

// AllowsEntireHostSelector proves portless domain coverage for host using this
// view's precompiled portless index and normalized domain rules.
func (c HostCoverage) AllowsEntireHostSelector(host string) bool {
	if !c.valid {
		return false
	}
	if _, err := hostselector.ParseCanonical(host); err != nil {
		return false
	}
	if !strings.HasPrefix(host, "*.") {
		return c.AllowsDomain(host)
	}
	var allowed []string
	for _, rule := range c.rules {
		overlap, ok := selectorIntersection(host, rule.target)
		if !ok {
			continue
		}
		if rule.allow {
			if selectorContains(rule.target, host) {
				return true
			}
			allowed = append(allowed, rule.target)
			continue
		}
		shadowed := false
		for _, earlier := range allowed {
			if selectorContains(earlier, overlap) {
				shadowed = true
				break
			}
		}
		if !shadowed {
			return false
		}
	}
	return c.defaultAllow
}

// AllowsEntireHostSelector conservatively proves portless domain coverage
// for a credential selector. A scoped rule can admit a DNS lookup, but cannot
// on its own authorize a binding whose destination port has not been checked.
// A wildcard proof requires a covering allow (or default allow) and no earlier
// unshadowed overlapping deny. Several narrower selectors are not treated as
// exhaustive coverage, even at the maximum DNS length; this may reject a safe
// candidate but cannot authorize a denied member of its selector.
func (p *NetworkPolicy) AllowsEntireHostSelector(host string) bool {
	return NewHostCoverage(p).AllowsEntireHostSelector(host)
}

// Domain selector sets are nested or disjoint. These helpers intentionally
// also support policy suffixes such as *.com, unlike credential selectors.
func selectorContains(outer, inner string) bool {
	if outer == inner {
		return true
	}
	if !strings.HasPrefix(outer, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(outer, "*")
	if strings.HasPrefix(inner, "*.") {
		inner = strings.TrimPrefix(inner, "*.")
	}
	return strings.HasSuffix(inner, suffix)
}

func selectorIntersection(a, b string) (string, bool) {
	if selectorContains(a, b) {
		return b, true
	}
	if selectorContains(b, a) {
		return a, true
	}
	return "", false
}
