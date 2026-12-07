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

//go:build linux

package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

func sampleOwner(uid string, gen int64) protocol.Owner {
	return protocol.Owner{
		SandboxUID:         uid,
		FastletPodUID:      "pod-1",
		RuntimeInstanceID:  "rt-1",
		InstanceGeneration: gen,
		AssignmentAttempt:  1,
		RouteGeneration:    1,
		AttachmentID:       "att-1",
	}
}

func sampleRecord(uid string, gen int64) Record {
	cfg, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))
	return Record{
		Version:        Version,
		Owner:          sampleOwner(uid, gen),
		Sandbox:        protocol.SandboxIdentity{UID: uid},
		SpecGeneration: 1,
		Network: protocol.NetworkAttachment{
			IP:          "10.200.0.2",
			Gateway:     "10.200.0.1",
			PrivateCIDR: "10.200.0.0/30",
			HostVeth:    "veth0",
		},
		Plan: protocol.Plan{
			SourceRevision: cfg.Revision(),
			Mounts: []protocol.WorkspaceMount{
				{Claim: "pvc-a", SubPath: "work", MountPath: "/workspace/a", ReadOnly: false},
			},
		},
		Sources: []SourceIdentity{{File: FileIdentity{Dev: 1, Ino: 2}, Type: 1, Handle: "abcd"}},
		Phase:   PhaseRegistered,
	}
}

func TestIsAllowedJournalFS(t *testing.T) {
	t.Parallel()
	for _, okMagic := range []uint32{unix.TMPFS_MAGIC, unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC} {
		if !isAllowedJournalFS(okMagic) {
			t.Fatalf("expected fs magic 0x%x to be allowed", okMagic)
		}
	}
	for _, badMagic := range []uint32{0x6969, 0x65735546, 0xFF534D42} {
		if isAllowedJournalFS(badMagic) {
			t.Fatalf("expected network/FUSE fs magic 0x%x to be rejected", badMagic)
		}
	}
}

func TestStoreLifecycleFlockMonotonicityAndSlotExclusivity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	orphan := filepath.Join(dir, tempPrefix+"stale.tmp")
	if err := os.WriteFile(orphan, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan temp file to be unlinked, stat err=%v", err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("expected second concurrent Open on locked dir to fail")
	}

	r1 := sampleRecord("sbx-1", 1)
	if err := s.Save(r1); err != nil {
		t.Fatalf("Save registered: %v", err)
	}
	// Reject second owner for same UID while gen 1 is not retired.
	if err := s.Save(sampleRecord("sbx-1", 2)); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected conflict for overlapping non-retired owner, got %v", err)
	}

	nat := &protocol.NativeAttachment{
		NetNSPath: "/run/netns/sb1", NetNSInode: 99, GuestIP: "10.200.0.2",
		VsockUDSPath: "/var/lib/fast-sandbox/firecracker/sb1/vsock.sock", VsockUDSDev: 2049, VsockUDSInode: 100, VsockCID: 3,
	}
	ep := &Endpoint{
		NS:      NSIdentity{Boot: "boot-1", File: FileIdentity{Dev: 4, Ino: 99}, Cookie: 7},
		Gateway: "192.168.255.254",
		GuestIP: "10.200.0.2",
		IfIndex: 5,
		Sources: r1.Sources,
	}
	r1.Phase, r1.Native, r1.Endpoint = PhasePublishing, nat, ep
	if err := s.Save(r1); err != nil {
		t.Fatalf("Save publishing: %v", err)
	}
	// Reject another sandbox claiming the same slot NSIdentity.
	rOther := sampleRecord("sbx-2", 1)
	if err := s.Save(rOther); err != nil {
		t.Fatalf("Save sbx-2 registered: %v", err)
	}
	rOther.Phase, rOther.Native, rOther.Endpoint = PhasePublishing, nat, ep
	if err := s.Save(rOther); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected slot NS exclusivity conflict, got %v", err)
	}

	// Complete lifecycle: active -> retiring -> retired (with monotonic flags).
	r1.ApplyIntent, r1.GuestBootID, r1.Phase = true, "guest-boot-1", PhaseActive
	if err := s.Save(r1); err != nil {
		t.Fatalf("Save active: %v", err)
	}
	r1.Phase, r1.CutoffIntent, r1.HostCutoffConfirmed, r1.GuestRetired = PhaseRetiring, true, true, true
	if err := s.Save(r1); err != nil {
		t.Fatalf("Save retiring: %v", err)
	}
	// Reject clearing monotonic flag.
	badClear := r1.Clone()
	badClear.HostCutoffConfirmed = false
	if err := s.Save(badClear); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected monotonic flag violation conflict, got %v", err)
	}
	r1.Phase = PhaseRetired
	if err := s.Save(r1); err != nil {
		t.Fatalf("Save retired: %v", err)
	}
	// Idempotent identical retired save succeeds.
	if err := s.Save(r1); err != nil {
		t.Fatalf("idempotent Save retired: %v", err)
	}
	// After retirement, generation 2 is allowed AND slot NS can be reused by sbx-2.
	if err := s.Save(sampleRecord("sbx-1", 2)); err != nil {
		t.Fatalf("Save gen 2 after gen 1 retired: %v", err)
	}
	if err := s.Save(rOther); err != nil {
		t.Fatalf("Save sbx-2 reusing retired slot NS: %v", err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Fault(); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}

	// Reopen and verify persistence.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	got, ok, latest, err := s2.Lookup(r1.Owner)
	if err != nil || !ok || got.Phase != PhaseRetired || latest.Owner.InstanceGeneration != 2 {
		t.Fatalf("unexpected reload state: ok=%v got=%+v latest=%+v err=%v", ok, got, latest, err)
	}
}

func TestStoreLoadRejectsSymlinkAndCorruptFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "bad.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("expected Open to reject symlinked .json file")
	}
}

func TestRecordValidInvariantsAndLookupCachedOnFault(t *testing.T) {
	t.Parallel()
	nat := &protocol.NativeAttachment{
		NetNSPath: "/run/netns/sb1", NetNSInode: 99, GuestIP: "10.200.0.2",
		VsockUDSPath: "/var/lib/fast-sandbox/firecracker/sb1/vsock.sock", VsockUDSDev: 2049, VsockUDSInode: 100, VsockCID: 3,
	}
	r := sampleRecord("sbx-inv", 1)
	ep := &Endpoint{
		NS:      NSIdentity{Boot: "boot-1", File: FileIdentity{Dev: 4, Ino: 99}, Cookie: 7},
		Gateway: "192.168.255.254", GuestIP: "10.200.0.2", IfIndex: 5, Sources: r.Sources,
	}

	// Endpoint without Native must be rejected.
	noNat := r.Clone()
	noNat.Phase, noNat.Endpoint = PhasePublishing, ep
	if noNat.Valid() {
		t.Fatal("expected Endpoint != nil with Native == nil to be invalid")
	}

	// PhaseActive without ApplyIntent or with GuestRetired must be rejected.
	noApply := r.Clone()
	noApply.Phase, noApply.Native, noApply.Endpoint = PhaseActive, nat, ep
	if noApply.Valid() {
		t.Fatal("expected PhaseActive with ApplyIntent == false to be invalid")
	}
	activeRetired := noApply.Clone()
	activeRetired.ApplyIntent, activeRetired.GuestRetired = true, true
	if activeRetired.Valid() {
		t.Fatal("expected PhaseActive with GuestRetired == true to be invalid")
	}

	// LookupCached still returns in-memory record after journal write fault while Lookup fails.
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Save(r); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.fault = errors.New("injected disk fault")
	s.mu.Unlock()
	if _, _, _, err := s.Lookup(r.Owner); err == nil {
		t.Fatal("expected Lookup to fail when faulted")
	}
	got, ok, _, err := s.LookupCached(r.Owner)
	if err != nil || !ok || got.Owner != r.Owner {
		t.Fatalf("LookupCached under fault = (%+v, %v, %v), want cached record", got, ok, err)
	}
}
