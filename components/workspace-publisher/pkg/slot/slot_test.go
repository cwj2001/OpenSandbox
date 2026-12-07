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

package slot

import (
	"testing"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	if err := (Config{}).Validate(); err != nil {
		t.Fatalf("default Config.Validate failed: %v", err)
	}
	for _, bad := range []Config{
		{PVCRoot: "relative/pvc"},
		{NetNSRoot: "/run/netns/../escape"},
		{RuntimeRoot: "/var/lib//dup"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid Config %+v to fail", bad)
		}
	}
}

func TestServerAddress(t *testing.T) {
	t.Parallel()
	addr, err := ServerAddress(protocol.NetworkAttachment{PrivateCIDR: "10.200.0.0/24"}, "10.200.0.2")
	if err != nil || addr != "192.168.255.254" {
		t.Fatalf("ServerAddress(10.200.0.0/24) = %q, %v", addr, err)
	}
	addr2, err := ServerAddress(protocol.NetworkAttachment{PrivateCIDR: "192.168.0.0/16"}, "192.168.1.2")
	if err != nil || addr2 != "172.31.255.254" {
		t.Fatalf("ServerAddress(192.168.0.0/16) = %q, %v", addr2, err)
	}
	addr3, err := ServerAddress(protocol.NetworkAttachment{PrivateCIDR: "192.168.0.0/16"}, "172.31.255.254")
	if err != nil || addr3 != "10.255.255.254" {
		t.Fatalf("ServerAddress avoiding guestIP = %q, %v", addr3, err)
	}
	if _, err := ServerAddress(protocol.NetworkAttachment{PrivateCIDR: "fd00::/64"}, "10.0.0.2"); err == nil {
		t.Fatal("expected IPv6 CIDR rejection")
	}
}
