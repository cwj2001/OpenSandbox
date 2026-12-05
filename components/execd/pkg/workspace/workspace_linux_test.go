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

package workspace

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	testOwner  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testOwner2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testGW     = "192.168.255.254"
	testTarget = "/workspace/a"
	testSleep  = "/bin/sleep"
)

type fakeDriver struct {
	mu                 sync.Mutex
	nextID             uint64
	mounted            map[string]mountID
	attaches, detaches int
	lastDrn, lastCch   bool
	onAttach           func(MountSpec) error
	onVerify           func(MountSpec, mountID) error
	onDetach           func(MountSpec, mountID, bool, bool) error
}

func newFakeDriver() *fakeDriver { return &fakeDriver{nextID: 100, mounted: map[string]mountID{}} }

func (f *fakeDriver) lock(fn func()) { f.mu.Lock(); defer f.mu.Unlock(); fn() }

func (f *fakeDriver) Attach(_ string, spec MountSpec) (id mountID, err error) {
	var fn func(MountSpec) error
	f.lock(func() { f.attaches++; fn = f.onAttach })
	if fn != nil {
		err = fn(spec)
	}
	if err == nil {
		f.lock(func() { f.nextID++; id = mountID{ID: f.nextID, Device: "0:55"}; f.mounted[spec.Target] = id })
	}
	return id, err
}

func (f *fakeDriver) Verify(_ string, spec MountSpec, id mountID) error {
	var fn func(MountSpec, mountID) error
	var cur mountID
	f.lock(func() { fn, cur = f.onVerify, f.mounted[spec.Target] })
	if fn != nil {
		return fn(spec, id)
	}
	if cur.ID == 0 || cur != id {
		return errors.New("mount missing")
	}
	return nil
}

func (f *fakeDriver) Detach(_ string, spec MountSpec, id mountID, cached, drain bool) (err error) {
	var fn func(MountSpec, mountID, bool, bool) error
	f.lock(func() { f.detaches++; f.lastCch, f.lastDrn, fn = cached, drain, f.onDetach })
	if fn != nil {
		err = fn(spec, id, cached, drain)
	}
	if err == nil {
		f.lock(func() { delete(f.mounted, spec.Target) })
	}
	return err
}

func (f *fakeDriver) Absent(spec MountSpec, _ mountID, _ bool) error {
	var ok bool
	f.lock(func() { _, ok = f.mounted[spec.Target] })
	if ok {
		return errors.New("target still mounted")
	}
	return nil
}

func (f *fakeDriver) detachCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.detaches }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openTestDir(t *testing.T, base, name string) *os.File {
	t.Helper()
	dir, err := openJournalDir(base, name, uint32(os.Getuid()))
	must(t, err)
	t.Cleanup(func() { _ = unix.Flock(int(dir.Fd()), unix.LOCK_UN); _ = dir.Close() })
	return dir
}

func newTestController(t *testing.T, argv []string, drv mountDriver, dir *os.File) *controller {
	t.Helper()
	if dir == nil {
		dir = openTestDir(t, t.TempDir(), "state")
	}
	c, err := newController(argv, drv, dir)
	must(t, err)
	c.waitBusy, c.graceWait, c.cutoffChildWait, c.cutoffUnmountWait = 60*time.Millisecond, 250*time.Millisecond, 120*time.Millisecond, 120*time.Millisecond
	t.Cleanup(func() { _ = c.fenceChild(time.Second, 0, nil) })
	return c
}

func testApplyReq(owner string, mounts ...MountSpec) Request {
	if len(mounts) == 0 {
		mounts = []MountSpec{{Source: "v0", Target: testTarget}}
	}
	return Request{Op: OpApply, Owner: owner, Gateway: testGW, Mounts: mounts}
}

func mustApply(t *testing.T, c *controller) {
	t.Helper()
	if rep := c.handle(testApplyReq(testOwner), true); rep.State != PhaseReady || rep.Error != "" {
		t.Fatalf("apply failed: %+v", rep)
	}
}

func opReq(op string) Request { return Request{Op: op, Owner: testOwner} }

func assertCutoffQ(t *testing.T, rep Response) {
	t.Helper()
	if rep.State != PhaseQuarantined || rep.Error != "" || !rep.CutoffRetirement {
		t.Fatalf("expected honest cutoff quarantine, got %+v", rep)
	}
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", path)
}

func TestProtocolAndFraming(t *testing.T) {
	var req Request
	good := `{"op":"apply","owner":"` + testOwner + `","gateway":"` + testGW + `","mounts":[{"source":"v0","target":"/workspace/in","readOnly":false}]}`
	if err := DecodeJSON([]byte(good), &req); err != nil || req.Validate() != nil || req.Mounts[0].ReadOnly {
		t.Fatalf("valid apply failed: err=%v req=%+v", err, req)
	}
	for _, bad := range []string{`null`, `{"op":"observe","owner":"` + testOwner + `","extra":1}`, good + ` {}`, `{"op":"apply","owner":"` + testOwner + `","gateway":"` + testGW + `","mounts":[{"source":"v0","target":"/workspace/in"}]}`, `{"op":"apply","owner":"` + testOwner + `","gateway":"` + testGW + `","mounts":[{"source":"v0","target":"/workspace/in","readOnly":null}]}`, `{"op":"apply","owner":"` + testOwner + `","gateway":"` + testGW + `","mounts":[null]}`} {
		if DecodeJSON([]byte(bad), &req) == nil {
			t.Fatalf("expected DecodeJSON error for %s", bad)
		}
	}
	if err := DecodeJSON([]byte(`{"op":"observe","owner":"`+testOwner+`"}`), &req); err != nil || req.Gateway != "" || len(req.Mounts) != 0 {
		t.Fatalf("reused struct retained stale fields: %+v err=%v", req, err)
	}
	m := func(src, dst string) []MountSpec { return []MountSpec{{Source: src, Target: dst}} }
	for _, r := range []Request{{Op: OpObserve, Owner: "short"}, {Op: OpObserve, Owner: strings.ToUpper(testOwner)}, {Op: OpObserve, Owner: testOwner, ExpectedBootID: "bad\nid"}, {Op: OpObserve, Owner: testOwner, ExpectedBootID: strings.Repeat("a", 129)}, {Op: "unknown", Owner: testOwner}, {Op: OpApply, Owner: testOwner, Gateway: testGW}, {Op: OpApply, Owner: testOwner, Gateway: "8.8.8.8", Mounts: m("v0", testTarget)}, {Op: OpApply, Owner: testOwner, Gateway: "127.0.0.1", Mounts: m("v0", testTarget)}, {Op: OpApply, Owner: testOwner, Gateway: "169.254.1.1", Mounts: m("v0", testTarget)}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: m("v1", testTarget)}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: m("v0", "/etc/passwd")}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: m("v0", "/workspace/")}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: m("v0", "/workspace/../x")}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: m("v0", "/workspace/a\x00b")}, {Op: OpApply, Owner: testOwner, Gateway: testGW, Mounts: []MountSpec{{Source: "v0", Target: testTarget}, {Source: "v1", Target: "/workspace/a/b"}}}, {Op: OpRetireCutoff, Owner: testOwner, Gateway: testGW}, {Op: OpRetireCutoff, Owner: testOwner, Mounts: m("v0", testTarget)}} {
		if r.Validate() == nil {
			t.Fatalf("expected Validate error for %+v", r)
		}
	}
	must(t, opReq(OpRetireCutoff).Validate())
	big := `{"op":"observe","owner":"` + testOwner + `"}` + strings.Repeat(" ", 6000) + "\n"
	if err := ReadFrame(bufio.NewReaderSize(strings.NewReader(big), 64), &req); err != nil || req.Op != OpObserve || !errors.Is(ReadFrame(bufio.NewReader(strings.NewReader("")), &req), io.EOF) || !errors.Is(ReadFrame(bufio.NewReader(strings.NewReader(`{"op":"observe"}`)), &req), io.ErrUnexpectedEOF) || ReadFrame(bufio.NewReader(strings.NewReader(" \n")), &req) == nil || ReadFrame(bufio.NewReader(strings.NewReader(strings.Repeat(" ", 64*1024+1)+"\n")), &req) == nil {
		t.Fatal("ReadFrame checks failed")
	}
}

func TestMountInfoAndHolders(t *testing.T) {
	longLine := "10 1 0:20 / / overlay rw," + strings.Repeat("x", 100*1024) + " - overlay overlay rw\n"
	goodLine := "42 29 0:55 / /workspace/in\\040dir ro,nosuid,nodev - nfs4 192.168.255.254:/v0 ro,vers=4.1,proto=tcp,sec=sys,addr=192.168.255.254,nosharecache\n"
	mounts, err := parseMountInfo([]byte(longLine + goodLine))
	_, badMI := parseMountInfo([]byte("bad line\n"))
	if err != nil || badMI == nil || len(mounts) != 2 || mounts[1].target != "/workspace/in dir" {
		t.Fatalf("parseMountInfo: err=%v bad=%v mounts=%+v", err, badMI, mounts)
	}
	spec, rec := MountSpec{Source: "v0", Target: "/workspace/in dir", ReadOnly: true}, mountID{ID: 42, Device: "0:55"}
	info, err := findMount(mounts, spec.Target, rec.ID)
	_, nestErr := findMount(append(mounts, mountInfo{id: 99, target: "/workspace/in dir/sub"}), spec.Target, rec.ID)
	badVer := mountInfo{id: 42, device: "0:55", target: spec.Target, fsType: "nfs4", source: testGW + ":/v0", options: []string{"ro", "nosuid", "nodev"}, super: []string{"vers=4.0", "proto=tcp", "sec=sys", "addr=" + testGW, "nosharecache"}}
	if err != nil || nestErr == nil || checkMountPlan(info, testGW, spec, rec, true) != nil || checkUnaliasedMountInfo(mounts, "0:55", 42) != nil || checkMountPlan(info, testGW, MountSpec{Source: "v0", Target: spec.Target}, rec, true) == nil || checkMountPlan(badVer, testGW, spec, rec, true) == nil {
		t.Fatalf("mountplan checks failed: info=%+v err=%v nest=%v", info, err, nestErr)
	}
	for _, extra := range []string{"shared:1", "master:2", "propagate_from:3"} {
		if checkUnaliasedMountInfo([]mountInfo{{id: 42, device: "0:55", extra: []string{extra}}}, "0:55", 42) == nil {
			t.Fatalf("expected %s to fail", extra)
		}
	}
	alias := []mountInfo{{id: 99, device: "0:55", target: "/mnt/other", fsType: "nfs4"}}
	if _, _, pErr := openTargetParent("/etc/passwd", false, false); pErr == nil || checkUnaliasedMountInfo([]mountInfo{{id: 42, device: "0:55"}, {id: 43, device: "0:55"}}, "0:55", 42) == nil || checkMountAbsent(alias, spec, rec, true) != nil || checkMountAbsent(alias, spec, rec, false) == nil {
		t.Fatal("alias/mountAbsent/openTargetParent checks failed")
	}
	holdDir := t.TempDir()
	holdFD, err := unix.Open(holdDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	must(t, err)
	defer func() { _ = unix.Close(holdFD) }()
	holdID, err := statxMountID(holdFD)
	must(t, err)
	cmd := exec.Command(testSleep, "60")
	cmd.Dir = holdDir
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	proc, err := openProcAt(unix.AT_FDCWD, "/proc", unix.O_DIRECTORY)
	must(t, err)
	defer func() { _ = proc.Close() }()
	hfd, err := stopMountHolder(int(proc.Fd()), strconv.Itoa(cmd.Process.Pid), cmd.Process.Pid, holdID)
	if err != nil || hfd < 0 {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("stopMountHolder: hfd=%d err=%v", hfd, err)
	}
	ok, err := pollFD(hfd, 2*time.Second)
	_ = unix.Close(hfd)
	<-done
	_, e1 := pollFD(hfd, 0)
	_, e2 := pollFD(-1, 0)
	fakeProc := t.TempDir()
	must(t, os.Mkdir(filepath.Join(fakeProc, "map_files"), 0o700))
	must(t, os.WriteFile(filepath.Join(holdDir, "lib.so"), []byte("x"), 0o600))
	must(t, os.Symlink(filepath.Join(holdDir, "lib.so"), filepath.Join(fakeProc, "map_files", "7f0000-7f1000")))
	pDir, pErr := openProcAt(unix.AT_FDCWD, fakeProc, unix.O_DIRECTORY)
	must(t, pErr)
	defer func() { _ = pDir.Close() }()
	if held, herr := processHoldsMount(int(pDir.Fd()), holdID); err != nil || !ok || !errors.Is(e1, unix.EBADF) || !errors.Is(e2, unix.EBADF) || herr != nil || !held {
		t.Fatalf("pollFD/map_files checks failed: ok=%v err=%v e1=%v e2=%v held=%v herr=%v", ok, err, e1, e2, held, herr)
	}
}

func TestLaunchGateAndCustody(t *testing.T) {
	marker, drv, drv2 := filepath.Join(t.TempDir(), "launched"), newFakeDriver(), newFakeDriver()
	drv.onAttach = func(s MountSpec) error {
		if s.Target == "/workspace/b" {
			return errors.New("nfs refused")
		}
		return nil
	}
	rFail := newTestController(t, []string{"/bin/sh", "-c", "touch " + marker + "; sleep 60"}, drv, nil).handle(testApplyReq(testOwner, MountSpec{Source: "v0", Target: testTarget}, MountSpec{Source: "v1", Target: "/workspace/b"}), true)
	_, statErr := os.Stat(marker)
	rNoBin := newTestController(t, []string{"/nonexistent-opensandbox-bin"}, drv2, nil).handle(testApplyReq(testOwner), true)
	if rFail.State != PhaseRetired || rFail.Error == "" || len(drv.mounted) != 0 || !errors.Is(statErr, os.ErrNotExist) || rNoBin.State != PhaseRetired || rNoBin.Error == "" || len(drv2.mounted) != 0 {
		t.Fatalf("rollback/no-launch failed: fail=%+v stat=%v nobin=%+v", rFail, statErr, rNoBin)
	}
	c3 := newTestController(t, []string{"/bin/false"}, newFakeDriver(), nil)
	if rep := c3.handle(testApplyReq(testOwner), true); rep.State == PhaseReady {
		if c3.child != nil {
			<-c3.child.done
		}
		if obs := c3.handle(Request{Op: OpObserve, Owner: testOwner}, true); obs.State != PhaseQuarantined || obs.Error == "" {
			t.Fatalf("expected quarantine after child exit, got %+v", obs)
		}
	} else if rep.State != PhaseQuarantined {
		t.Fatalf("unexpected state for /bin/false: %+v", rep)
	}
	gate, entered, drv4, launchFile := make(chan struct{}), make(chan struct{}), newFakeDriver(), filepath.Join(t.TempDir(), "count")
	drv4.onAttach = func(MountSpec) error { close(entered); <-gate; return nil }
	c4 := newTestController(t, []string{"/bin/sh", "-c", "echo x >> " + launchFile + "; exec sleep 60"}, drv4, nil)
	firstDone := make(chan Response, 1)
	go func() { firstDone <- c4.handle(testApplyReq(testOwner), true) }()
	<-entered
	if busy, wrong := c4.handle(testApplyReq(testOwner), true), c4.handle(testApplyReq(testOwner2), true); busy.State != PhasePreparing || busy.Error == "" || wrong.State != PhaseQuarantined {
		t.Fatalf("unexpected busy/foreign replies: busy=%+v wrong=%+v", busy, wrong)
	}
	close(gate)
	r1, pid1 := <-firstDone, c4.state.PID
	if r2 := c4.handle(testApplyReq(testOwner), true); r1.State != PhaseReady || r2.State != PhaseReady || pid1 <= 0 || c4.state.PID != pid1 {
		t.Fatalf("expected single ready launch: r1=%+v r2=%+v pid=%d->%d", r1, r2, pid1, c4.state.PID)
	}
	waitFile(t, launchFile)
	launched, _ := os.ReadFile(launchFile)
	drv5, calls := newFakeDriver(), atomic.Int32{}
	drv5.onVerify = func(MountSpec, mountID) error {
		if calls.Add(1) >= 2 {
			return errors.New("tampered mount")
		}
		return nil
	}
	if rep := newTestController(t, []string{testSleep, "60"}, drv5, nil).handle(testApplyReq(testOwner), true); strings.Count(string(launched), "x") != 1 || rep.State != PhaseQuarantined || rep.Error == "" || verifySameRootMount("/proc/self/root", "/proc/self/root") != nil || verifySameRootMount("/proc/self/root", t.TempDir()) == nil {
		t.Fatalf("launch/verify/rootMount checks failed: launched=%q rep=%+v", launched, rep)
	}
	startPID1Reaper().stop()
}

func TestExpectedBootIDAndJournal(t *testing.T) {
	drv := newFakeDriver()
	c := newTestController(t, []string{testSleep, "60"}, drv, nil)
	req := testApplyReq(testOwner)
	req.ExpectedBootID = "wrong-boot-id"
	rMis := c.handle(req, true)
	req.ExpectedBootID = c.bootID
	rApp, rBad, rOK := c.handle(req, true), c.handle(Request{Op: OpRetire, Owner: testOwner, ExpectedBootID: "wrong-boot-id"}, true), c.handle(Request{Op: OpRetire, Owner: testOwner, ExpectedBootID: c.bootID}, true)
	if rMis.State != StateAbsent || rMis.BootID != c.bootID || rMis.Error == "" || rApp.State != PhaseReady || rBad.State != PhaseReady || rBad.Error == "" || rOK.State != PhaseRetired || rOK.Error != "" || drv.attaches != 1 || drv.detaches != 1 {
		t.Fatalf("bootId guard failed: mis=%+v app=%+v bad=%+v ok=%+v", rMis, rApp, rBad, rOK)
	}
	base := t.TempDir()
	dir, jPath := openTestDir(t, base, "j"), filepath.Join(base, "j", "owner.json")
	_, eFlock := openJournalDir(base, "j", uint32(os.Getuid()))
	must(t, unix.Mkfifo(jPath, 0o600))
	_, eFifo := loadJournal(dir)
	_ = os.Remove(jPath)
	must(t, os.Symlink("/etc/hostname", jPath))
	_, eSym := loadJournal(dir)
	_ = os.Remove(jPath)
	must(t, saveJournal(dir, journal{Plan: testApplyReq(testOwner, MountSpec{Source: "v0", Target: "/workspace/a&b"}), Phase: PhaseReady}))
	raw, err := os.ReadFile(jPath)
	if eFlock == nil || eFifo == nil || eSym == nil || err != nil || !bytes.Contains(raw, []byte("a&b")) {
		t.Fatalf("journal safety checks failed: flock=%v fifo=%v sym=%v raw=%q err=%v", eFlock, eFifo, eSym, string(raw), err)
	}
	drvR := newFakeDriver()
	cR := newTestController(t, []string{testSleep, "60"}, drvR, dir)
	if rep := cR.handle(Request{Op: OpRetire, Owner: testOwner}, true); cR.state.Phase != PhaseQuarantined || cR.ownsState || rep.State != PhaseQuarantined || rep.Error == "" || drvR.detaches != 0 {
		t.Fatalf("unexpected restarted state/retire: phase=%s owns=%v rep=%+v", cR.state.Phase, cR.ownsState, rep)
	}
	assertCutoffQ(t, cR.handle(Request{Op: OpRetireCutoff, Owner: testOwner}, true))
	drv2, drv3 := newFakeDriver(), newFakeDriver()
	drv2.mounted[testTarget] = mountID{ID: 77, Device: "0:77"}
	c2, c3 := newTestController(t, []string{testSleep, "60"}, drv2, nil), newTestController(t, []string{testSleep, "60"}, drv3, nil)
	obsReq, retReq := Request{Op: OpObserve, Owner: testOwner, Gateway: testGW, Mounts: []MountSpec{{Source: "v0", Target: testTarget}}}, Request{Op: OpRetire, Owner: testOwner, Gateway: testGW, Mounts: []MountSpec{{Source: "v0", Target: testTarget}}}
	drv3.onAttach = func(MountSpec) error { c3.closing.Store(true); return nil }
	if r1, r2, r3 := c2.handle(obsReq, true), c2.handle(retReq, true), c3.handle(testApplyReq(testOwner), true); r1.State != PhaseQuarantined || r1.Error == "" || r2.State != PhaseQuarantined || drv2.detaches != 0 || c2.ownsState || r3.State != PhaseRetired || r3.Error == "" || len(drv3.mounted) != 0 {
		t.Fatalf("unowned/closing checks failed: r1=%+v r2=%+v r3=%+v", r1, r2, r3)
	}
}

func TestRetireCutoffAndWire(t *testing.T) {
	drv, drv2, drv3, drv4 := newFakeDriver(), newFakeDriver(), newFakeDriver(), newFakeDriver()
	c := newTestController(t, []string{testSleep, "60"}, drv, nil)
	obs, tomb, late := c.handle(opReq(OpObserve), true), c.handle(opReq(OpRetireCutoff), true), c.handle(testApplyReq(testOwner), true)
	drv.mounted[testTarget] = mountID{ID: 88, Device: "0:88"}
	expObs := c.handle(Request{Op: OpObserve, Owner: testOwner, Gateway: testGW, Mounts: []MountSpec{{Source: "v0", Target: testTarget}}}, true)
	if obs.State != StateAbsent || !obs.CutoffRetirement || obs.BootID == "" || tomb.State != PhaseRetired || tomb.Error != "" || !tomb.CutoffRetirement || late.State != PhaseRetired || late.Error == "" || drv.attaches != 0 || expObs.State != PhaseQuarantined {
		t.Fatalf("unexpected absent/tombstone replies: obs=%+v tomb=%+v late=%+v exp=%+v", obs, tomb, late, expObs)
	}
	gate, entered, retDone := make(chan struct{}), make(chan struct{}), make(chan Response, 1)
	c2 := newTestController(t, []string{testSleep, "60"}, drv2, nil)
	mustApply(t, c2)
	drv2.onDetach = func(MountSpec, mountID, bool, bool) error { close(entered); <-gate; return nil }
	go func() { retDone <- c2.handle(opReq(OpRetire), true) }()
	<-entered
	busy := c2.handle(opReq(OpObserve), true)
	close(gate)
	c3 := newTestController(t, []string{testSleep, "60"}, drv3, nil)
	mustApply(t, c3)
	if rep, r3 := <-retDone, c3.handle(opReq(OpRetireCutoff), true); busy.State != PhaseRetiring || rep.State != PhaseRetired || rep.Error != "" || !drv2.lastDrn || drv2.lastCch || r3.State != PhaseRetired || r3.Error != "" || !r3.CutoffRetirement || !drv3.lastCch || drv3.lastDrn {
		t.Fatalf("unexpected retire/cutoff: busy=%+v rep=%+v r3=%+v", busy, rep, r3)
	}
	unblock := make(chan struct{})
	defer close(unblock)
	drv4.onDetach = func(MountSpec, mountID, bool, bool) error { <-unblock; return nil }
	c4 := newTestController(t, []string{testSleep, "60"}, drv4, nil)
	mustApply(t, c4)
	assertCutoffQ(t, c4.handle(opReq(OpRetireCutoff), true))
	detBefore := drv4.detachCount()
	assertCutoffQ(t, c4.handle(opReq(OpRetireCutoff), true))
	if !c4.hasStuckOps.Load() || drv4.detachCount() != detBefore || c4.handle(opReq(OpRetire), true).Error == "" {
		t.Fatalf("cutoff retry/downgrade check failed: det=%d->%d", detBefore, drv4.detachCount())
	}
	c5 := newTestController(t, []string{testSleep, "60"}, newFakeDriver(), nil)
	roundTrip := func(payload string) (out Response, ok bool) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		must(t, err)
		srv, cli, done := os.NewFile(uintptr(fds[0]), "srv"), os.NewFile(uintptr(fds[1]), "cli"), make(chan struct{})
		defer func() { _ = cli.Close() }()
		go func() { defer func() { _ = srv.Close(); close(done) }(); c5.serveHostConn(srv) }()
		if payload != "" {
			_, _ = cli.WriteString(payload)
		}
		_ = unix.Shutdown(int(cli.Fd()), unix.SHUT_WR)
		raw, _ := io.ReadAll(cli)
		<-done
		if len(raw) == 0 {
			return out, false
		}
		must(t, json.Unmarshal(raw, &out))
		return out, true
	}
	out, ok0 := roundTrip(`{"op":"observe","owner":"` + testOwner + "\"}\n")
	bad, ok1 := roundTrip("{bad\n")
	if _, ok2 := roundTrip(""); !ok0 || out.State != StateAbsent || !out.CutoffRetirement || out.BootID == "" || !ok1 || bad.State != PhaseQuarantined || bad.Error == "" || ok2 || Run(nil) == nil || Run([]string{"--"}) == nil {
		t.Fatalf("wire/Run checks failed: out=%+v bad=%+v ok2=%v", out, bad, ok2)
	}
}

func TestCutoffPreemptsAndRequiresDurableQuarantine(t *testing.T) {
	base := t.TempDir()
	dir, unblock, entered, drv, retDone := openTestDir(t, base, "s1"), make(chan struct{}), make(chan struct{}), newFakeDriver(), make(chan Response, 1)
	defer close(unblock)
	c := newTestController(t, []string{testSleep, "60"}, drv, dir)
	mustApply(t, c)
	drv.onDetach = func(MountSpec, mountID, bool, bool) error { close(entered); <-unblock; return nil }
	go func() { retDone <- c.handle(opReq(OpRetire), true) }()
	<-entered
	if wrong := c.handle(Request{Op: OpRetireCutoff, Owner: testOwner2}, true); wrong.State != PhaseQuarantined || wrong.Error == "" {
		t.Fatalf("foreign owner cutoff must be rejected: %+v", wrong)
	}
	assertCutoffQ(t, c.handle(opReq(OpRetireCutoff), true))
	<-retDone
	detBefore := drv.detachCount()
	assertCutoffQ(t, c.handle(opReq(OpRetireCutoff), true))
	if j, err := loadJournal(dir); err != nil || j.Phase != PhaseQuarantined || drv.detachCount() != detBefore {
		t.Fatalf("expected durable quarantine without duplicate detach: j=%+v err=%v", j, err)
	}
	for _, stage := range []string{"attach", "verify"} {
		ub, en, d, mk, appDone := make(chan struct{}), make(chan struct{}), newFakeDriver(), filepath.Join(t.TempDir(), "never"), make(chan Response, 1)
		if stage == "attach" {
			d.onAttach = func(MountSpec) error { close(en); <-ub; return nil }
		} else {
			d.onVerify = func(MountSpec, mountID) error { close(en); <-ub; return nil }
		}
		ct := newTestController(t, []string{"/bin/sh", "-c", "touch " + mk + "; sleep 60"}, d, nil)
		go func() { appDone <- ct.handle(testApplyReq(testOwner), true) }()
		<-en
		assertCutoffQ(t, ct.handle(opReq(OpRetireCutoff), true))
		close(ub)
		<-appDone
		if _, err := os.Stat(mk); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("preempted apply (%s) must never launch workload", stage)
		}
	}
	drvP, calls, cutDone := newFakeDriver(), atomic.Int32{}, make(chan Response, 1)
	cP := newTestController(t, []string{testSleep, "60"}, drvP, nil)
	drvP.onVerify = func(MountSpec, mountID) error {
		if calls.Add(1) == 2 {
			go func() { cutDone <- cP.handle(opReq(OpRetireCutoff), true) }()
			for !cP.cutoffClose.Load() {
				time.Sleep(time.Millisecond)
			}
		}
		return nil
	}
	if appRep, cutRep := cP.handle(testApplyReq(testOwner), true), <-cutDone; appRep.State != PhaseQuarantined || appRep.Error == "" || cutRep.Error != "" || !cutRep.CutoffRetirement {
		t.Fatalf("post-launch cutoff must block ready: app=%+v cut=%+v", appRep, cutRep)
	}
	ubO, enO, drvO, obsDone := make(chan struct{}), make(chan struct{}), newFakeDriver(), make(chan Response, 1)
	defer close(ubO)
	cO := newTestController(t, []string{testSleep, "60"}, drvO, nil)
	mustApply(t, cO)
	drvO.onVerify = func(MountSpec, mountID) error { close(enO); <-ubO; return nil }
	go func() { obsDone <- cO.handle(opReq(OpObserve), true) }()
	<-enO
	assertCutoffQ(t, cO.handle(opReq(OpRetireCutoff), true))
	<-obsDone
	dir3, drv3, jPath := openTestDir(t, base, "s3"), newFakeDriver(), filepath.Join(base, "s3", "owner.json")
	c3 := newTestController(t, []string{testSleep, "60"}, drv3, dir3)
	mustApply(t, c3)
	must(t, errors.Join(os.Remove(jPath), os.Mkdir(jPath, 0o700)))
	drv3.onVerify = func(MountSpec, mountID) error { return errors.New("verify failed") }
	if obs, r0, r1 := c3.handle(opReq(OpObserve), true), c3.handle(opReq(OpRetireCutoff), true), c3.handle(opReq(OpRetireCutoff), true); obs.State != PhaseQuarantined || obs.Error == "" || r0.State != PhaseQuarantined || r0.Error == "" || r1.State != PhaseQuarantined || r1.Error == "" {
		t.Fatalf("expected errors while journal blocked: obs=%+v r0=%+v r1=%+v", obs, r0, r1)
	}
	must(t, os.Remove(jPath))
	assertCutoffQ(t, c3.handle(opReq(OpRetireCutoff), true))
	if j, err := loadJournal(dir3); err != nil || j.Phase != PhaseQuarantined {
		t.Fatalf("expected durable quarantined journal after recovery, got %+v err=%v", j, err)
	}
}

func TestGracefulRetireAndPID1Shutdown(t *testing.T) {
	dir := t.TempDir()
	trapSh := func(r, f string) []string {
		return []string{"/bin/sh", "-c", "trap 'echo ok > " + f + "; exit 0' TERM; touch " + r + "; sleep 60 & wait $!"}
	}
	r1, f1, r2, f2, r3 := filepath.Join(dir, "r1"), filepath.Join(dir, "f1"), filepath.Join(dir, "r2"), filepath.Join(dir, "f2"), filepath.Join(dir, "r3")
	c1, c2 := newTestController(t, trapSh(r1, f1), newFakeDriver(), nil), newTestController(t, trapSh(r2, f2), newFakeDriver(), nil)
	c1.graceWait = time.Second
	mustApply(t, c1)
	mustApply(t, c2)
	waitFile(t, r1)
	waitFile(t, r2)
	rep1, rep2 := c1.handle(opReq(OpRetire), true), c2.handle(opReq(OpRetireCutoff), true)
	_, err1 := os.Stat(f1)
	if _, err2 := os.Stat(f2); rep1.State != PhaseRetired || rep1.Error != "" || err1 != nil || rep2.State != PhaseRetired || rep2.Error != "" || !rep2.CutoffRetirement || !errors.Is(err2, os.ErrNotExist) {
		t.Fatalf("graceful vs cutoff retire failed: rep1=%+v err1=%v rep2=%+v err2=%v", rep1, err1, rep2, err2)
	}
	c3, retDone := newTestController(t, []string{"/bin/sh", "-c", "trap '' TERM; touch " + r3 + "; while :; do sleep 60 & wait $!; done"}, newFakeDriver(), nil), make(chan Response, 1)
	c3.waitBusy, c3.graceWait = 500*time.Millisecond, 2*time.Second
	mustApply(t, c3)
	waitFile(t, r3)
	go func() { retDone <- c3.handle(opReq(OpRetire), true) }()
	for dl, ph := time.Now().Add(time.Second), ""; time.Now().Before(dl) && ph != PhaseRetiring; time.Sleep(2 * time.Millisecond) {
		c3.locked(func() { ph = c3.activePh })
	}
	t0 := time.Now()
	if cutRep, retRep := c3.handle(opReq(OpRetireCutoff), true), <-retDone; cutRep.State != PhaseRetired || cutRep.Error != "" || !cutRep.CutoffRetirement || retRep.State != PhaseRetiring || time.Since(t0) >= time.Second {
		t.Fatalf("cutoff must interrupt SIGTERM grace: cut=%+v ret=%+v elapsed=%v", cutRep, retRep, time.Since(t0))
	}
	reaper, wReady, wDone, sigCh := startPID1Reaper(), filepath.Join(dir, "wReady"), make(chan struct{}), make(chan syscall.Signal, 64)
	t.Cleanup(reaper.stop)
	w := exec.Command("/bin/sh", "-c", "trap '' TERM; touch "+wReady+"; while :; do sleep 60 & wait $!; done")
	w.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	reaper.mu.Lock()
	must(t, w.Start())
	wPID := w.Process.Pid
	reaper.waiters[wPID], _ = wDone, w.Process.Release()
	reaper.mu.Unlock()
	t.Cleanup(func() { _ = unix.Kill(-wPID, unix.SIGKILL) })
	waitFile(t, wReady)
	reaper.signalAll, reaper.checkEmpty = func(sig syscall.Signal) { sigCh <- sig; _ = unix.Kill(-wPID, sig) }, func() bool { return chClosed(wDone) }
	c4 := newTestController(t, []string{testSleep, "60"}, newFakeDriver(), nil)
	c4.reaper, c4.graceWait = reaper, 120*time.Millisecond
	mustApply(t, c4)
	rep4 := c4.handle(opReq(OpRetire), true)
	var first, sawKill syscall.Signal
	for len(sigCh) > 0 {
		if s := <-sigCh; first == 0 {
			first = s
		} else if s == unix.SIGKILL {
			sawKill = s
		}
	}
	if rep4.State != PhaseRetired || rep4.Error != "" || !chClosed(wDone) || first != unix.SIGTERM || sawKill != unix.SIGKILL || !errors.Is(unix.Kill(wPID, 0), unix.ESRCH) {
		t.Fatalf("PID1 detached worker shutdown failed: rep=%+v wDone=%v first=%v kill=%v", rep4, chClosed(wDone), first, sawKill)
	}
	var empty atomic.Bool
	reaper.signalAll, reaper.checkEmpty = func(syscall.Signal) {}, func() bool { return empty.Load() }
	drv5 := newFakeDriver()
	c5 := newTestController(t, []string{testSleep, "60"}, drv5, nil)
	c5.reaper, c5.childWait, c5.graceWait = reaper, 120*time.Millisecond, 40*time.Millisecond
	mustApply(t, c5)
	rep5 := c5.handle(opReq(OpRetire), true)
	empty.Store(true)
	if rep5.State != PhaseQuarantined || rep5.Error == "" || drv5.detachCount() != 0 {
		t.Fatalf("PID1 straggler timeout must quarantine without retiring: rep=%+v det=%d", rep5, drv5.detachCount())
	}
}
