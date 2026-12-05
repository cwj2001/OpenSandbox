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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

func testSlotRecord() journal.Record {
	return journal.Record{
		Version: journal.Version,
		Owner:   testOwner(1),
		Sandbox: protocol.SandboxIdentity{UID: "sb-1"},
		Network: protocol.NetworkAttachment{IP: "10.0.0.2", Gateway: "10.0.0.1", PrivateCIDR: "10.0.0.0/24", HostVeth: "veth0"},
		Plan:    testPlan(protocol.WorkspaceMount{Claim: "data-pvc", SubPath: "sub", MountPath: "/workspace/sub", ReadOnly: false}),
		Phase:   journal.PhasePublishing,
		Endpoint: &journal.Endpoint{
			NS:      journal.NSIdentity{Boot: "boot-host", File: journal.FileIdentity{Dev: 4, Ino: 99}, Cookie: 77},
			Gateway: "192.168.255.254",
			GuestIP: "10.0.0.2",
			IfIndex: 5,
		},
	}
}

func TestHasStagedDescendantSubmount(t *testing.T) {
	cleanMI := []byte("200 100 0:42 /team/work /var/lib/nfs/export-root/v0 rw - nfs4 srv:/ /var/lib/nfs/export-root/v0\n" +
		"201 100 0:42 /other /var/lib/nfs/export-root/v0-sibling rw - nfs4 srv:/ /var/lib/nfs/export-root/v0-sibling\n")
	if covered, err := hasStagedDescendantSubmount(cleanMI, "/var/lib/nfs/export-root/v0"); err != nil || covered {
		t.Fatalf("expected clean staged mount (false, nil), got (%v, %v)", covered, err)
	}

	nestedMI := append(cleanMI, []byte("202 200 0:43 /secret /var/lib/nfs/export-root/v0/sub\\040dir rw - ext4 /dev/vda /sub\n")...)
	if covered, err := hasStagedDescendantSubmount(nestedMI, "/var/lib/nfs/export-root/v0"); err != nil || !covered {
		t.Fatalf("expected nested descendant submount (true, nil), got (%v, %v)", covered, err)
	}

	if _, err := hasStagedDescendantSubmount([]byte("10 1 8:1 / / rw - ext4 /dev/sda1 /\n"), "/var/lib/nfs/export-root/v0"); err == nil {
		t.Fatal("expected missing staged mount to return error")
	}
}

func TestAtomicFilterTransactionAndVerify(t *testing.T) {
	rec := testSlotRecord()
	tag := firewallTag(rec)
	foreignSnap := []byte("-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -i eth0 -j ACCEPT\n-A OUTPUT -o eth0 -j ACCEPT\n")

	// fwRemove on clean table is a no-op (changed=false) and verifies clean.
	if _, changed := buildAtomicFilterTransaction(foreignSnap, rec, fwRemove); changed {
		t.Fatal("expected fwRemove on clean snapshot to report changed=false")
	}
	if err := verifyFilterSnapshot(foreignSnap, rec, fwRemove); err != nil {
		t.Fatalf("verifyFilterSnapshot(fwRemove) failed on clean snap: %v", err)
	}

	// fwFence creates custom chains without flushing foreign INPUT/OUTPUT rules.
	txFence, changed := buildAtomicFilterTransaction(foreignSnap, rec, fwFence)
	if !changed {
		t.Fatal("expected fwFence transaction to report changed=true")
	}
	txStr := string(txFence)
	if strings.Contains(txStr, "-F INPUT") || strings.Contains(txStr, "-F OUTPUT") {
		t.Fatalf("transaction must never flush INPUT/OUTPUT:\n%s", txStr)
	}
	if !strings.Contains(txStr, "-I INPUT 1 ") || !strings.Contains(txStr, "-I OUTPUT 1 ") || !strings.Contains(txStr, "-j DROP") || strings.Contains(txStr, "-j ACCEPT") {
		t.Fatalf("unexpected fwFence transaction:\n%s", txStr)
	}

	// Simulate post-fwFence snapshot with foreign rules intact.
	fenceSnap := []byte(fmt.Sprintf(
		"-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-N OSB-WS-IN\n-N OSB-WS-OUT\n"+
			"-A INPUT -d 192.168.255.254/32 -m comment --comment %q -j OSB-WS-IN\n"+
			"-A INPUT -i eth0 -j ACCEPT\n"+
			"-A OUTPUT -s 192.168.255.254/32 -m comment --comment %q -j OSB-WS-OUT\n"+
			"-A OUTPUT -o eth0 -j ACCEPT\n"+
			"-A OSB-WS-IN -d 192.168.255.254/32 -m comment --comment %q -j DROP\n"+
			"-A OSB-WS-OUT -s 192.168.255.254/32 -m comment --comment %q -j DROP\n",
		tag, tag, tag, tag,
	))
	if err := verifyFilterSnapshot(fenceSnap, rec, fwFence); err != nil {
		t.Fatalf("verifyFilterSnapshot(fwFence) failed: %v", err)
	}
	if err := verifyFilterSnapshot(fenceSnap, rec, fwAllow); err == nil {
		t.Fatal("expected fence snapshot to fail fwAllow verification")
	}

	// fwAllow snapshot (including iptables `-m tcp` normalization) passes fwAllow.
	allowSnap := []byte(fmt.Sprintf(
		"-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-N OSB-WS-IN\n-N OSB-WS-OUT\n"+
			"-A INPUT -d 192.168.255.254/32 -m comment --comment %s -j OSB-WS-IN\n"+
			"-A INPUT -i eth0 -j ACCEPT\n"+
			"-A OUTPUT -s 192.168.255.254/32 -m comment --comment %s -j OSB-WS-OUT\n"+
			"-A OUTPUT -o eth0 -j ACCEPT\n"+
			"-A OSB-WS-IN -s 10.0.0.2/32 -d 192.168.255.254/32 -i vmtap0 -p tcp -m tcp --dport 2049 -m comment --comment %s -j ACCEPT\n"+
			"-A OSB-WS-IN -d 192.168.255.254/32 -m comment --comment %s -j DROP\n"+
			"-A OSB-WS-OUT -s 192.168.255.254/32 -d 10.0.0.2/32 -o vmtap0 -p tcp -m tcp --sport 2049 -m conntrack --ctstate ESTABLISHED -m comment --comment %s -j ACCEPT\n"+
			"-A OSB-WS-OUT -s 192.168.255.254/32 -m comment --comment %s -j DROP\n",
		tag, tag, tag, tag, tag, tag,
	))
	if err := verifyFilterSnapshot(allowSnap, rec, fwAllow); err != nil {
		t.Fatalf("verifyFilterSnapshot(fwAllow) failed: %v", err)
	}

	// fwRemove deletes tagged jumps, flushes BOTH chains BEFORE -X.
	txRem, changed := buildAtomicFilterTransaction(allowSnap, rec, fwRemove)
	if !changed {
		t.Fatal("expected fwRemove on active snapshot to report changed=true")
	}
	remStr := string(txRem)
	if idxF, idxX := strings.Index(remStr, "-F OSB-WS-IN"), strings.Index(remStr, "-X OSB-WS-IN"); idxF < 0 || idxX < idxF {
		t.Fatalf("expected -F before -X in fwRemove transaction:\n%s", remStr)
	}
	if !strings.Contains(remStr, "-D INPUT ") || !strings.Contains(remStr, "-D OUTPUT ") {
		t.Fatalf("expected jump deletions in fwRemove transaction:\n%s", remStr)
	}

	// Duplicate/stale tagged jumps are deleted before re-inserting at position 1.
	dupSnap := bytes.Replace(fenceSnap, []byte("-A INPUT -i eth0 -j ACCEPT\n"),
		[]byte(fmt.Sprintf("-A INPUT -i eth0 -j ACCEPT\n-A INPUT -d 192.168.255.254/32 -m comment --comment %s -j OSB-WS-IN\n", tag)), 1)
	txFix, _ := buildAtomicFilterTransaction(dupSnap, rec, fwFence)
	if strings.Count(string(txFix), "-D INPUT ") != 2 || !strings.Contains(string(txFix), "-I INPUT 1 ") {
		t.Fatalf("expected both duplicate INPUT jumps deleted before -I INPUT 1:\n%s", string(txFix))
	}

	// Adversarial snapshots: negation, unknown module, duplicate flag, empty remaining chain.
	for name, bad := range map[string][]byte{
		"negation-prefix": bytes.Replace(allowSnap, []byte("-s 10.0.0.2/32"), []byte("! -s 10.0.0.2/32"), 1),
		"negation-infix":  bytes.Replace(allowSnap, []byte("-s 10.0.0.2/32"), []byte("-s ! 10.0.0.2/32"), 1),
		"unknown-module":  bytes.Replace(allowSnap, []byte("-m tcp"), []byte("-m bpf"), 1),
		"duplicate-flag":  bytes.Replace(allowSnap, []byte("-s 10.0.0.2/32"), []byte("-s 10.0.0.2/32 -s 10.0.0.2/32"), 1),
		"jump-not-first":  []byte(fmt.Sprintf("-N OSB-WS-IN\n-N OSB-WS-OUT\n-A INPUT -i eth0 -j ACCEPT\n-A INPUT -d 192.168.255.254/32 -m comment --comment %s -j OSB-WS-IN\n-A OUTPUT -s 192.168.255.254/32 -m comment --comment %s -j OSB-WS-OUT\n-A OSB-WS-IN -d 192.168.255.254/32 -m comment --comment %s -j DROP\n-A OSB-WS-OUT -s 192.168.255.254/32 -m comment --comment %s -j DROP\n", tag, tag, tag, tag)),
	} {
		mode := fwAllow
		if name == "jump-not-first" {
			mode = fwFence
		}
		if err := verifyFilterSnapshot(bad, rec, mode); err == nil {
			t.Fatalf("expected adversarial snapshot %q to fail verification", name)
		}
	}
	if err := verifyFilterSnapshot([]byte("-P INPUT ACCEPT\n-N OSB-WS-IN\n"), rec, fwRemove); err == nil {
		t.Fatal("expected remaining empty custom chain to fail fwRemove verification")
	}
}

func TestAcquireVerifiedLockAndRevokeLatch(t *testing.T) {
	stateDir := t.TempDir()
	dir, f, err := acquireVerifiedLock(stateDir, ".slot-test", false)
	if err != nil {
		t.Fatalf("acquireVerifiedLock failed: %v", err)
	}
	// Non-blocking lock contention must fail while lock is held.
	if d2, f2, err := acquireVerifiedLock(stateDir, ".slot-test", false); err == nil {
		closeFiles(f2, d2)
		t.Fatal("expected non-blocking lock to fail while held")
	}
	// Unlinking the locked file and closing allows next caller to recreate & acquire cleanly.
	if err := unix.Unlinkat(int(dir.Fd()), ".slot-test", 0); err != nil {
		t.Fatal(err)
	}
	closeFiles(f, dir)
	dir2, f2, err := acquireVerifiedLock(stateDir, ".slot-test", false)
	if err != nil {
		t.Fatalf("re-acquire after unlink failed: %v", err)
	}
	closeFiles(f2, dir2)

	// Latched "revoked\n" file must block commitServeFirewallAllow with ErrSourceRevoked.
	rec := testSlotRecord()
	fwPath := stateDir + "/" + slotFenceLockName(rec)
	if err := os.WriteFile(fwPath, []byte(revokedLatch), 0o600); err != nil {
		t.Fatal(err)
	}
	err = commitServeFirewallAllow(context.Background(), Config{StateDir: stateDir}, rec)
	if !errors.Is(err, ErrSourceRevoked) {
		t.Fatalf("expected ErrSourceRevoked when cutoff latched, got: %v", err)
	}
}

func TestInspectAddrLines(t *testing.T) {
	rec := testSlotRecord()
	lbl := addressLabel(rec)
	ownedOut := []byte(fmt.Sprintf(
		"1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"+
			"1: lo    inet 192.168.255.254/32 scope global %s\\       valid_lft forever preferred_lft forever\n",
		lbl,
	))
	if owned, err := inspectAddrLines(ownedOut, "192.168.255.254", lbl); err != nil || !owned {
		t.Fatalf("expected owned loopback VIP (true, nil), got (%v, %v)", owned, err)
	}
	if owned, err := inspectAddrLines([]byte("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"), "192.168.255.254", lbl); err != nil || owned {
		t.Fatalf("expected absent VIP (false, nil), got (%v, %v)", owned, err)
	}
	for name, line := range map[string]string{
		"wrong-label": "1: lo    inet 192.168.255.254/32 scope global lo:other\\       valid_lft forever preferred_lft forever\n",
		"wrong-dev":   fmt.Sprintf("2: eth0    inet 192.168.255.254/32 scope global %s\\       valid_lft forever preferred_lft forever\n", lbl),
		"wrong-mask":  fmt.Sprintf("1: lo    inet 192.168.255.254/24 scope global %s\\       valid_lft forever preferred_lft forever\n", lbl),
	} {
		if _, err := inspectAddrLines([]byte(line), "192.168.255.254", lbl); !errors.Is(err, protocol.ErrConflict) {
			t.Fatalf("case %q expected ErrConflict, got: %v", name, err)
		}
	}
}

func TestVerifyNFSStateAndListeners(t *testing.T) {
	if err := verifyNFSState([]byte("1\n"), []byte("tcp 2049\n"), []byte("-2 -3 -4 -4.0 +4.1 -4.2\n")); err != nil {
		t.Fatalf("valid NFSv4.1 state failed: %v", err)
	}
	for name, tc := range map[string][3]string{
		"zero-threads": {"0\n", "tcp 2049\n", "-2 -3 -4 -4.0 +4.1 -4.2\n"},
		"udp-port":     {"1\n", "tcp 2049\nudp 2049\n", "-2 -3 -4 -4.0 +4.1 -4.2\n"},
		"v3-enabled":   {"1\n", "tcp 2049\n", "-2 +3 -4 -4.0 +4.1 -4.2\n"},
		"v40-enabled":  {"1\n", "tcp 2049\n", "-2 -3 +4 +4.0 +4.1 -4.2\n"},
		"v42-enabled":  {"1\n", "tcp 2049\n", "-2 -3 -4 -4.0 +4.1 +4.2\n"},
		"missing-4.1":  {"1\n", "tcp 2049\n", "-2 -3 -4 -4.0 -4.1 -4.2\n"},
	} {
		if err := verifyNFSState([]byte(tc[0]), []byte(tc[1]), []byte(tc[2])); err == nil {
			t.Fatalf("expected NFS state %q to fail", name)
		}
	}

	b := netip.MustParseAddr("192.168.255.254").As4()
	hexGW := fmt.Sprintf("%08X:0801", binary.NativeEndian.Uint32(b[:]))
	validTCP := []byte("  sl  local_address rem_address st\n   0: " + hexGW + " 00000000:0000 0A\n   1: 00000000:0016 00000000:0000 0A\n")
	if err := verifyNFSListeners(validTCP, nil, "192.168.255.254"); err != nil {
		t.Fatalf("valid NFS listener failed: %v", err)
	}
	if err := verifyNFSListeners([]byte("   0: 00000000:0801 00000000:0000 0A\n"), nil, "192.168.255.254"); err == nil {
		t.Fatal("expected wildcard 0.0.0.0:2049 listener to be rejected")
	}
	if err := verifyNFSListeners(validTCP, []byte("   0: 00000000000000000000000000000000:0801 00000000000000000000000000000000:0000 0A\n"), "192.168.255.254"); err == nil {
		t.Fatal("expected IPv6 :2049 listener to be rejected")
	}
	if err := verifyNFSListeners([]byte("  sl local_address rem_address st\n"), nil, "192.168.255.254"); err == nil {
		t.Fatal("expected missing NFS listener to be rejected")
	}

	if err := NewLinuxDriver(Config{}).TeardownSlot(context.Background(), nil, testSlotRecord(), "bogus"); err == nil {
		t.Fatal("expected invalid teardown mode to be rejected")
	}
}

func TestParseTapLink(t *testing.T) {
	validJSON := []byte(`[{"ifindex":5,"ifname":"vmtap0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"linkinfo":{"info_kind":"tun","info_data":{"type":"tap","pi":false,"vnet_hdr":true}}}]`)
	if idx, err := parseTapLink(validJSON, 0); err != nil || idx != 5 {
		t.Fatalf("parseTapLink valid = (%d, %v), want (5, nil)", idx, err)
	}
	if idx, err := parseTapLink(validJSON, 5); err != nil || idx != 5 {
		t.Fatalf("parseTapLink matching ifindex = (%d, %v), want (5, nil)", idx, err)
	}
	for name, tc := range map[string]struct {
		raw  string
		want int
	}{
		"wrong-ifindex": {string(validJSON), 9},
		"no-lower-up":   {`[{"ifindex":5,"ifname":"vmtap0","flags":["BROADCAST","UP"],"linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}}]`, 0},
		"tun-not-tap":   {`[{"ifindex":5,"ifname":"vmtap0","flags":["UP","LOWER_UP"],"linkinfo":{"info_kind":"tun","info_data":{"type":"tun"}}}]`, 0},
		"veth-kind":     {`[{"ifindex":5,"ifname":"vmtap0","flags":["UP","LOWER_UP"],"linkinfo":{"info_kind":"veth","info_data":{"type":"tap"}}}]`, 0},
		"wrong-name":    {`[{"ifindex":5,"ifname":"eth0","flags":["UP","LOWER_UP"],"linkinfo":{"info_kind":"tun","info_data":{"type":"tap"}}}]`, 0},
		"empty-list":    {`[]`, 0},
		"bad-json":      {`{not-json`, 0},
	} {
		if _, err := parseTapLink([]byte(tc.raw), tc.want); !errors.Is(err, protocol.ErrConflict) {
			t.Fatalf("case %q expected ErrConflict, got: %v", name, err)
		}
	}
}

func TestJournalAllowsServeAndCommitRevokeLatch(t *testing.T) {
	stateDir := t.TempDir()
	rec := testSlotRecord()
	rec.Native = &protocol.NativeAttachment{
		NetNSPath: "/run/netns/sb1", NetNSInode: 99, GuestIP: "10.0.0.2",
		VsockUDSPath: "/var/lib/fast-sandbox/firecracker/sb1/vsock.sock", VsockUDSDev: 2049, VsockUDSInode: 100, VsockCID: 3,
	}
	rec.Sources = []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 2}, Type: 1, Handle: "ab"}}
	rec.Endpoint.Sources = rec.Sources

	dir, err := openAnchorDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()

	// Missing journal file -> fails closed (journalAllowsServe == false, commitServeFirewallAllow == ErrSourceRevoked).
	if journalAllowsServe(dir, rec) {
		t.Fatal("expected missing journal record to fail closed")
	}
	if err := commitServeFirewallAllow(context.Background(), Config{StateDir: stateDir}, rec); !errors.Is(err, ErrSourceRevoked) {
		t.Fatalf("expected ErrSourceRevoked when journal record missing, got: %v", err)
	}

	// Valid persisted PhasePublishing record allows serve.
	store, err := journal.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	reg := rec.Clone()
	reg.Phase, reg.Endpoint = journal.PhaseRegistered, nil
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	if !journalAllowsServe(dir, rec) {
		t.Fatal("expected valid persisted PhasePublishing record to allow serve")
	}

	// Transitioning journal record to PhaseRetiring + SourceRevoked blocks serve EVEN IF .fw latch file is empty/recreated.
	rev := rec.Clone()
	rev.Phase, rev.SourceRevoked = journal.PhaseRetiring, true
	if err := store.Save(rev); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	if journalAllowsServe(dir, rec) {
		t.Fatal("expected retiring/revoked persisted journal record to block serve")
	}
	if err := commitServeFirewallAllow(context.Background(), Config{StateDir: stateDir}, rec); !errors.Is(err, ErrSourceRevoked) {
		t.Fatalf("expected ErrSourceRevoked when persisted journal is retiring/revoked even with empty .fw, got: %v", err)
	}
}
