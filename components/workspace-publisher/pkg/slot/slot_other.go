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

//go:build !linux

package slot

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

var errLinux = fmt.Errorf("workspace-publisher Linux slot driver unavailable: %w", errors.ErrUnsupported)

type LinuxDriver struct{}

func NewLinuxDriver(Config) *LinuxDriver { return &LinuxDriver{} }
func (*LinuxDriver) VerifySources(protocol.Plan) ([]journal.SourceIdentity, error) {
	return nil, errLinux
}
func (*LinuxDriver) OpenNetNS(string, uint64) (*os.File, journal.NSIdentity, error) {
	return nil, journal.NSIdentity{}, errLinux
}
func (*LinuxDriver) PinVsock(protocol.Owner, protocol.NativeAttachment) error { return errLinux }
func (*LinuxDriver) ReleaseVsock(protocol.Owner)                              {}
func (*LinuxDriver) ProbeSlot(context.Context, *os.File, journal.Record) (ProbeResult, error) {
	return ProbeResult{}, errLinux
}
func (*LinuxDriver) StartServer(context.Context, *os.File, journal.Record) (WorkerHandle, error) {
	return nil, errLinux
}
func (*LinuxDriver) TeardownSlot(context.Context, *os.File, journal.Record, string) error {
	return errLinux
}
func (*LinuxDriver) CallGuest(context.Context, protocol.Owner, protocol.NativeAttachment, protocol.GuestRequest, string) (protocol.GuestResponse, error) {
	return protocol.GuestResponse{}, errLinux
}
func (*LinuxDriver) Close() error { return nil }
func RunWorker()                  {}
