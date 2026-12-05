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
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

const (
	DefaultPVCRoot, DefaultNetNSRoot            = "/pvc", "/run/netns"
	DefaultRuntimeRoot, DefaultStateDir         = "/var/lib/fast-sandbox/firecracker", "/var/lib/opensandbox/workspace"
	WorkerArg                                   = "__workspace_slot_worker"
	ModeProbe, ModeServe, ModeClean, ModeRevoke = "probe", "serve", "clean", "revoke"
)

var (
	ErrSourceRevoked     = errors.New("registered PVC source subtree was replaced")
	ErrGuestPeerMismatch = errors.New("guest workspace-init peer mismatch")
	ErrGuestRejected     = errors.New("guest workspace-init rejected operation")
)

type Config struct {
	PVCRoot, NetNSRoot, RuntimeRoot, StateDir string
	AllowSameMountForTest                     bool
}
type WorkerHandle interface {
	Exited() bool
	Done() <-chan struct{}
	Stop(context.Context) error
}
type ProbeResult struct {
	Cookie  uint64
	IfIndex int
}
type Driver interface {
	VerifySources(protocol.Plan) ([]journal.SourceIdentity, error)
	OpenNetNS(string, uint64) (*os.File, journal.NSIdentity, error)
	PinVsock(protocol.Owner, protocol.NativeAttachment) error
	ReleaseVsock(protocol.Owner)
	ProbeSlot(context.Context, *os.File, journal.Record) (ProbeResult, error)
	StartServer(context.Context, *os.File, journal.Record) (WorkerHandle, error)
	TeardownSlot(context.Context, *os.File, journal.Record, string) error
	CallGuest(context.Context, protocol.Owner, protocol.NativeAttachment, protocol.GuestRequest, string) (protocol.GuestResponse, error)
	Close() error
}

func (c Config) normalized() Config {
	return Config{cmp.Or(c.PVCRoot, DefaultPVCRoot), cmp.Or(c.NetNSRoot, DefaultNetNSRoot), cmp.Or(c.RuntimeRoot, DefaultRuntimeRoot), cmp.Or(c.StateDir, DefaultStateDir), c.AllowSameMountForTest}
}
func (c Config) Validate() error {
	c = c.normalized()
	for _, p := range []string{c.PVCRoot, c.NetNSRoot, c.RuntimeRoot, c.StateDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("slot root %q must be canonical absolute", p)
		}
	}
	return nil
}
func ServerAddress(network protocol.NetworkAttachment, guestIP string) (string, error) {
	prefix, err := netip.ParsePrefix(network.PrivateCIDR)
	guest, gErr := netip.ParseAddr(guestIP)
	if err != nil || !prefix.Addr().Is4() || (guestIP != "" && (gErr != nil || !guest.Is4())) {
		return "", errors.New("invalid slot private CIDR or guest IP")
	}
	for _, c := range []string{"192.168.255.254", "172.31.255.254", "10.255.255.254"} {
		if a := netip.MustParseAddr(c); !prefix.Contains(a) && a != guest {
			return c, nil
		}
	}
	return "", errors.New("no independent RFC1918 server address available")
}
