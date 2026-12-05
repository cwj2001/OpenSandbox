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

package slot

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

func testPlan(mounts ...protocol.WorkspaceMount) protocol.Plan {
	return protocol.Plan{SourceRevision: strings.Repeat("a", 64), Mounts: mounts}
}

func testOwner(gen int64) protocol.Owner {
	return protocol.Owner{
		SandboxUID: "sb-1", FastletPodUID: "pod-1", RuntimeInstanceID: "rt-1",
		InstanceGeneration: gen, AssignmentAttempt: 1, RouteGeneration: 1, AttachmentID: "att-1",
	}
}

func TestOpenSourcesAndSecurityPinning(t *testing.T) {
	pvcRoot := t.TempDir()
	subDir := filepath.Join(pvcRoot, "data-pvc", "team", "work")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plan := testPlan(protocol.WorkspaceMount{Claim: "data-pvc", SubPath: "team/work", MountPath: "/workspace/work", ReadOnly: false})

	// Reject claim on same mount as PVCRoot unless AllowSameMountForTest is set.
	if _, _, err := OpenSources(Config{PVCRoot: pvcRoot}, plan); err == nil {
		t.Fatal("expected independent PVC mount check to reject same-mount claim")
	}

	cfg := Config{PVCRoot: pvcRoot, AllowSameMountForTest: true}
	files, ids, err := OpenSources(cfg, plan)
	if err != nil {
		t.Fatalf("OpenSources failed: %v", err)
	}
	closeFiles(files...)
	if len(ids) != 1 || ids[0].File.Ino == 0 || ids[0].Handle == "" {
		t.Fatalf("unexpected source identity: %+v", ids)
	}

	// Replace directory at same path -> identity must change.
	if err := os.Rename(subDir, subDir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ids2, err := NewLinuxDriver(cfg).VerifySources(plan)
	if err != nil {
		t.Fatalf("VerifySources after replace: %v", err)
	}
	if slices.Equal(ids, ids2) {
		t.Fatalf("expected replaced directory to produce distinct identity: %+v", ids2)
	}

	// Symlink escape inside subPath must be rejected by RESOLVE_NO_SYMLINKS.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(pvcRoot, "data-pvc", "team", "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenSources(cfg, testPlan(protocol.WorkspaceMount{Claim: "data-pvc", SubPath: "team/link", MountPath: "/workspace/link", ReadOnly: true})); err == nil {
		t.Fatal("expected symlink subPath to be rejected")
	}

	// Symlink claim root must be rejected.
	if err := os.Symlink(outside, filepath.Join(pvcRoot, "sym-pvc")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenSources(cfg, testPlan(protocol.WorkspaceMount{Claim: "sym-pvc", SubPath: "sub", MountPath: "/workspace/sym", ReadOnly: true})); err == nil {
		t.Fatal("expected symlink claim dir to be rejected")
	}
}

func TestMixedModeROAndRWOverlapChecks(t *testing.T) {
	pvcRoot := t.TempDir()
	dirParent := filepath.Join(pvcRoot, "pvc-a", "shared")
	dirChild := filepath.Join(dirParent, "nested")
	dirSib := filepath.Join(pvcRoot, "pvc-b", "other")
	for _, d := range []string{dirChild, dirSib} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Disjoint sibling RO + RW directories on same mount are allowed.
	cfg := Config{PVCRoot: pvcRoot, AllowSameMountForTest: true}
	disjointPlan := testPlan(
		protocol.WorkspaceMount{Claim: "pvc-a", SubPath: "shared/nested", MountPath: "/workspace/ro", ReadOnly: true},
		protocol.WorkspaceMount{Claim: "pvc-b", SubPath: "other", MountPath: "/workspace/rw", ReadOnly: false},
	)
	files, ids, err := OpenSources(cfg, disjointPlan)
	if err != nil {
		t.Fatalf("disjoint mixed-mode sources failed: %v", err)
	}
	closeFiles(files...)
	if len(ids) != 2 {
		t.Fatalf("expected 2 identities, got %d", len(ids))
	}

	// Same-mount parent/child overlap caught via collectAncestors.
	fParent, err := openAnchorDir(dirParent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fParent.Close() }()
	fChild, err := openAnchorDir(dirChild)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fChild.Close() }()
	stP, mntP, err := statAndMountID(fParent)
	if err != nil {
		t.Fatal(err)
	}
	stC, mntC, err := statAndMountID(fChild)
	if err != nil {
		t.Fatal(err)
	}
	ancP, err := collectAncestors(fParent, mntP)
	if err != nil {
		t.Fatal(err)
	}
	ancC, err := collectAncestors(fChild, mntC)
	if err != nil {
		t.Fatal(err)
	}
	idP := journal.SourceIdentity{File: journal.FileIdentity{Dev: uint64(stP.Dev), Ino: stP.Ino}, Type: 1, Handle: "aa"}
	idC := journal.SourceIdentity{File: journal.FileIdentity{Dev: uint64(stC.Dev), Ino: stC.Ino}, Type: 1, Handle: "bb"}
	var mi map[uint64]mountInfoEntry
	if err := checkSourcePairOverlap(&mi, fParent, fChild, idP, idC, mntP, mntC, ancP, ancC); err == nil {
		t.Fatal("expected same-mount parent/child RO/RW overlap to be rejected")
	}

	// Cross-mount same-dev local FS superblock overlap rejected; disjoint sibling local binds allowed.
	fSib, err := openAnchorDir(dirSib)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fSib.Close() }()
	stS, _, err := statAndMountID(fSib)
	if err != nil {
		t.Fatal(err)
	}
	idS := journal.SourceIdentity{File: journal.FileIdentity{Dev: uint64(stS.Dev), Ino: stS.Ino}, Type: 1, Handle: "cc"}

	overlapMI := map[uint64]mountInfoEntry{
		101: {sbRoot: "/exports/shared", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "ext4", source: "/dev/vdb"},
		102: {sbRoot: "/exports/shared/sub", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "ext4", source: "/dev/vdb"},
	}
	if err := checkSourcePairOverlap(&overlapMI, fChild, fSib, idC, idS, 101, 102, nil, nil); err == nil {
		t.Fatal("expected cross-mount overlapping superblock roots to be rejected")
	}

	disjointMI := map[uint64]mountInfoEntry{
		101: {sbRoot: "/exports/pvc-a", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "ext4", source: "/dev/vdb"},
		102: {sbRoot: "/exports/pvc-b", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "ext4", source: "/dev/vdb"},
	}
	if err := checkSourcePairOverlap(&disjointMI, fChild, fSib, idC, idS, 101, 102, nil, nil); err != nil {
		t.Fatalf("expected disjoint cross-mount sibling PVCs to pass, got: %v", err)
	}

	// Disjoint sibling NFS PVCs sharing superblock (both sbRoot="/", distinct server exports) MUST be allowed.
	nfsDisjointMI := map[uint64]mountInfoEntry{
		201: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "10.0.0.5:/exports/pvc-a", superOpts: "rw,vers=4.1,addr=10.0.0.5"},
		202: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.5:/exports/pvc-b", superOpts: "rw,vers=4.1,addr=10.0.0.5"},
	}
	if err := checkSourcePairOverlap(&nfsDisjointMI, fChild, fSib, idC, idS, 201, 202, nil, nil); err != nil {
		t.Fatalf("expected disjoint sibling NFS PVCs with sbRoot=/ to pass, got: %v", err)
	}

	// nosharecache NFS mounts (different st_dev) exposing overlapping server export paths MUST be rejected.
	idSDiffDev := idS
	idSDiffDev.File.Dev = unix.Mkdev(0, 51)
	idCDiffDev := idC
	idCDiffDev.File.Dev = unix.Mkdev(0, 50)
	nfsOverlapMI := map[uint64]mountInfoEntry{
		203: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "10.0.0.5:/exports/team", superOpts: "rw,addr=10.0.0.5"},
		204: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.5:/exports/team/shared/nested", superOpts: "rw,addr=10.0.0.5"},
	}
	if err := checkSourcePairOverlap(&nfsOverlapMI, fChild, fSib, idCDiffDev, idSDiffDev, 203, 204, nil, nil); err == nil {
		t.Fatal("expected overlapping nosharecache NFS mounts with different st_dev to be rejected")
	}

	// DNS-vs-IP NFS server aliasing with matching kernel addr= MUST be rejected even with distinct handles & st_dev.
	nfsDNSAliasMI := map[uint64]mountInfoEntry{
		205: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "nfs.example.local:/exports/team", superOpts: "rw,addr=10.0.0.5"},
		206: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.5:/exports/team/shared/nested", superOpts: "rw,addr=::ffff:10.0.0.5"},
	}
	if err := checkSourcePairOverlap(&nfsDNSAliasMI, fChild, fSib, idCDiffDev, idSDiffDev, 205, 206, nil, nil); err == nil {
		t.Fatal("expected DNS-vs-IP aliased NFS mounts with same addr= to be rejected")
	}

	// Distinct NFS servers (distinct source server AND distinct addr= AND distinct handles) MUST be allowed.
	nfsDistinctSrvMI := map[uint64]mountInfoEntry{
		207: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "10.0.0.5:/exports/team", superOpts: "rw,addr=10.0.0.5"},
		208: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.6:/exports/team/shared/nested", superOpts: "rw,addr=10.0.0.6"},
	}
	if err := checkSourcePairOverlap(&nfsDistinctSrvMI, fChild, fSib, idCDiffDev, idSDiffDev, 207, 208, nil, nil); err != nil {
		t.Fatalf("expected distinct NFS servers (distinct addr=) to pass, got: %v", err)
	}

	// Missing addr= or unparseable NFS source fails closed.
	for name, miCase := range map[string]map[uint64]mountInfoEntry{
		"bad-source": {
			209: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "malformed-no-colon", superOpts: "rw,addr=10.0.0.5"},
			210: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.6:/exports/b", superOpts: "rw,addr=10.0.0.6"},
		},
		"missing-addr": {
			209: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "nfs4", source: "10.0.0.5:/exports/a", superOpts: "rw,vers=4.1"},
			210: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "nfs4", source: "10.0.0.6:/exports/b", superOpts: "rw,addr=10.0.0.6"},
		},
	} {
		if err := checkSourcePairOverlap(&miCase, fChild, fSib, idCDiffDev, idSDiffDev, 209, 210, nil, nil); err == nil {
			t.Fatalf("expected %q to fail closed", name)
		}
	}

	// Non-NFS anonymous-dev (major==0, !sameDev, e.g. ceph noshare): reject same-handle and unverifiable/overlapping roots.
	cephMI := map[uint64]mountInfoEntry{
		301: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "ceph", source: "10.0.0.1:6789:/"},
		302: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "ceph", source: "10.0.0.2:6789:/"},
	}
	idSameH := idSDiffDev
	idSameH.Type, idSameH.Handle = idCDiffDev.Type, idCDiffDev.Handle
	if err := checkSourcePairOverlap(&cephMI, fChild, fSib, idCDiffDev, idSameH, 301, 302, nil, nil); err == nil {
		t.Fatal("expected anonymous-dev ceph mounts with matching handle to be rejected")
	}
	if err := checkSourcePairOverlap(&cephMI, fChild, fSib, idCDiffDev, idSDiffDev, 301, 302, nil, nil); err == nil {
		t.Fatal("expected anonymous-dev ceph mounts with overlapping sbRoot=/ to fail closed")
	}

	// Provably independent !sameDev mounts allowed: distinct block devices, distinct tmpfs, distinct non-NFS fsTypes.
	idBlkA, idBlkB := idCDiffDev, idSDiffDev
	idBlkA.File.Dev, idBlkB.File.Dev = unix.Mkdev(8, 1), unix.Mkdev(8, 2)
	blkMI := map[uint64]mountInfoEntry{
		303: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "ext4", source: "/dev/sda1"},
		304: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "ext4", source: "/dev/sda2"},
	}
	if err := checkSourcePairOverlap(&blkMI, fChild, fSib, idBlkA, idBlkB, 303, 304, nil, nil); err != nil {
		t.Fatalf("expected distinct block devices to pass, got: %v", err)
	}
	tmpfsMI := map[uint64]mountInfoEntry{
		305: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "tmpfs", source: "tmpfs"},
		306: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "tmpfs", source: "tmpfs"},
	}
	if err := checkSourcePairOverlap(&tmpfsMI, fChild, fSib, idCDiffDev, idSDiffDev, 305, 306, nil, nil); err != nil {
		t.Fatalf("expected distinct tmpfs mounts to pass, got: %v", err)
	}
	diffFsMI := map[uint64]mountInfoEntry{
		307: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-a"), fsType: "ceph", source: "mon:/"},
		308: {sbRoot: "/", mountPoint: filepath.Join(pvcRoot, "pvc-b"), fsType: "btrfs", source: "/dev/vdb"},
	}
	if err := checkSourcePairOverlap(&diffFsMI, fChild, fSib, idCDiffDev, idSDiffDev, 307, 308, nil, nil); err != nil {
		t.Fatalf("expected distinct non-NFS fsTypes to pass, got: %v", err)
	}

	// Verify mountinfo parser handles optional tags, fsType, source, superOpts, and octal escapes.
	parsed := parseMountInfoByID([]byte("42 1 0:55 /exports/my\\040team /pvc/a\\011b\\134c rw shared:1 - nfs4 [fd00::1]:/exp/my\\040pvc rw,addr=fd00::1\n"))
	if got := parsed[42]; got.sbRoot != "/exports/my team" || got.mountPoint != "/pvc/a\tb\\c" || got.fsType != "nfs4" || got.source != "[fd00::1]:/exp/my pvc" || got.superOpts != "rw,addr=fd00::1" {
		t.Fatalf("unescape mountinfo mismatch: %+v", got)
	}
	if srv, exp, addr, ok := parseNFSMount("[FD00::1]:/exp/pvc/", "rw,addr=fd00::1"); !ok || srv != "[fd00::1]" || exp != "/exp/pvc" || addr.String() != "fd00::1" {
		t.Fatalf("parseNFSMount IPv6 mismatch: srv=%q exp=%q addr=%v ok=%v", srv, exp, addr, ok)
	}
}

func TestOpenNetNSValidation(t *testing.T) {
	nsRoot := t.TempDir()
	fakeNS := filepath.Join(nsRoot, "ns-1")
	if err := os.WriteFile(fakeNS, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(fakeNS, &st); err != nil {
		t.Fatal(err)
	}
	cfg := Config{NetNSRoot: nsRoot}
	if _, _, err := OpenNetNS(cfg, fakeNS, st.Ino); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected non-nsfs file to fail with ErrConflict, got: %v", err)
	}
	if _, _, err := OpenNetNS(cfg, filepath.Join(t.TempDir(), "escape"), st.Ino); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected escaping netns path to fail with ErrConflict, got: %v", err)
	}
}

func startMockVsockMux(t *testing.T, sockPath string, handler func(conn net.Conn)) (uint64, uint64) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				handler(conn)
			}(c)
		}
	}()
	var st unix.Stat_t
	if err := unix.Stat(sockPath, &st); err != nil {
		t.Fatal(err)
	}
	return uint64(st.Dev), st.Ino
}

func TestVsockPinningZeroLeakAndGuestProtocol(t *testing.T) {
	rtRoot := t.TempDir()
	sockPath := filepath.Join(rtRoot, "vm-1", "vsock.sock")
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	ackLine := "OK 1073741824\n"
	nextResp := func(req protocol.GuestRequest) protocol.GuestResponse {
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-1"}
	}
	dev, ino := startMockVsockMux(t, sockPath, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		line, err := r.ReadString('\n')
		if err != nil || line != fmt.Sprintf("CONNECT %d\n", protocol.GuestVsockPort) {
			return
		}
		mu.Lock()
		ack, fn := ackLine, nextResp
		mu.Unlock()
		_, _ = conn.Write([]byte(ack))
		if !strings.HasPrefix(ack, "OK ") {
			return
		}
		var req protocol.GuestRequest
		if err := json.NewDecoder(r).Decode(&req); err != nil {
			return
		}
		_ = json.NewEncoder(conn).Encode(fn(req))
	})

	nat := protocol.NativeAttachment{
		NetNSPath: "/run/netns/sb1", NetNSInode: 100, GuestIP: "10.0.0.2",
		VsockUDSPath: sockPath, VsockUDSDev: dev, VsockUDSInode: ino, VsockCID: 3,
	}
	cfg := Config{RuntimeRoot: rtRoot}
	owner := testOwner(1)
	ownerDigest := protocol.Digest(owner)
	drv := NewLinuxDriver(cfg)

	// Failed PinVsock must NOT leak into d.slots.
	badNat := nat
	badNat.VsockUDSInode++
	if err := drv.PinVsock(owner, badNat); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected inode mismatch ErrConflict, got: %v", err)
	}
	drv.mu.Lock()
	if len(drv.slots) != 0 {
		drv.mu.Unlock()
		t.Fatalf("expected 0 leaked vsock slots after failure, got %d", len(drv.slots))
	}
	drv.mu.Unlock()

	// Escaping vsock path and regular file rejected.
	escNat := nat
	escNat.VsockUDSPath = filepath.Join(t.TempDir(), "other.sock")
	if _, err := OpenPinnedVsock(cfg, escNat); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected escaping path ErrConflict, got: %v", err)
	}
	regPath := filepath.Join(rtRoot, "vm-1", "regular")
	if err := os.WriteFile(regPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var regSt unix.Stat_t
	_ = unix.Stat(regPath, &regSt)
	regNat := nat
	regNat.VsockUDSPath, regNat.VsockUDSDev, regNat.VsockUDSInode = regPath, uint64(regSt.Dev), regSt.Ino
	if _, err := OpenPinnedVsock(cfg, regNat); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected non-socket file ErrConflict, got: %v", err)
	}

	// Concurrent PinVsock + observe(absent) succeeds; conflicting NativeAttachment rejected.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := drv.PinVsock(owner, nat); err != nil {
				t.Errorf("concurrent PinVsock failed: %v", err)
			}
		})
	}
	wg.Wait()
	if err := drv.PinVsock(owner, badNat); !errors.Is(err, protocol.ErrConflict) {
		t.Fatalf("expected conflicting pinned vsock ErrConflict, got: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: ownerDigest}, protocol.GuestStateAbsent)
	if err != nil || resp.BootID != "boot-1" || !resp.CutoffRetirement {
		t.Fatalf("observe(absent) failed: resp=%+v err=%v", resp, err)
	}

	// observe(absent) missing cutoffRetirement must fail closed.
	mu.Lock()
	nextResp = func(req protocol.GuestRequest) protocol.GuestResponse {
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: false, BootID: "boot-1"}
	}
	mu.Unlock()
	if _, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: ownerDigest}, protocol.GuestStateAbsent); err == nil {
		t.Fatal("expected observe without cutoffRetirement to fail")
	}

	// apply error response MUST preserve resp.BootID for mismatch cutoff detection.
	mu.Lock()
	nextResp = func(req protocol.GuestRequest) protocol.GuestResponse {
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, BootID: "boot-NEW", Error: "expectedBootId mismatch"}
	}
	mu.Unlock()
	resp, err = drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpApply, Owner: ownerDigest, ExpectedBootID: "boot-1"}, protocol.GuestStateReady)
	if !errors.Is(err, ErrGuestRejected) || resp.BootID != "boot-NEW" {
		t.Fatalf("expected ErrGuestRejected preserving BootID, got resp=%+v err=%v", resp, err)
	}

	// retire-cutoff accepts both "retired" and "quarantined", rejects "ready".
	for _, st := range []string{protocol.GuestStateRetired, protocol.GuestStateQuarantined} {
		mu.Lock()
		nextResp = func(req protocol.GuestRequest) protocol.GuestResponse {
			return protocol.GuestResponse{State: st, Owner: req.Owner}
		}
		mu.Unlock()
		if r, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpRetireCutoff, Owner: ownerDigest}, ""); err != nil || r.State != st {
			t.Fatalf("retire-cutoff state %q failed: resp=%+v err=%v", st, r, err)
		}
	}
	mu.Lock()
	nextResp = func(req protocol.GuestRequest) protocol.GuestResponse {
		return protocol.GuestResponse{State: protocol.GuestStateReady, Owner: req.Owner}
	}
	mu.Unlock()
	if _, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpRetireCutoff, Owner: ownerDigest}, ""); !errors.Is(err, ErrGuestPeerMismatch) {
		t.Fatalf("expected ErrGuestPeerMismatch on ready retire-cutoff, got: %v", err)
	}

	// Owner mismatch and invalid CONNECT ack fail closed.
	mu.Lock()
	nextResp = func(protocol.GuestRequest) protocol.GuestResponse {
		return protocol.GuestResponse{State: protocol.GuestStateReady, Owner: "wrong-owner"}
	}
	mu.Unlock()
	if _, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: ownerDigest}, ""); !errors.Is(err, ErrGuestPeerMismatch) {
		t.Fatalf("expected ErrGuestPeerMismatch on wrong owner, got: %v", err)
	}
	mu.Lock()
	ackLine = "ERR 1\n"
	mu.Unlock()
	if _, err := drv.CallGuest(ctx, owner, nat, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: ownerDigest}, ""); err == nil {
		t.Fatal("expected invalid CONNECT ack to fail")
	}

	drv.ReleaseVsock(owner)
	if err := drv.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := drv.PinVsock(owner, nat); !errors.Is(err, journal.ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got: %v", err)
	}
}
