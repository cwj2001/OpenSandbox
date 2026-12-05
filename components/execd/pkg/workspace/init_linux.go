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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	SubcommandArg    = "workspace-init"
	OpApply          = "apply"
	OpObserve        = "observe"
	OpRetire         = "retire"
	OpRetireCutoff   = "retire-cutoff"
	StateAbsent      = "absent"
	PhasePreparing   = "preparing"
	PhaseReady       = "ready"
	PhaseRetiring    = "retiring"
	PhaseRetired     = "retired"
	PhaseQuarantined = "quarantined"
	ioTimeout        = 5 * time.Second
)

var errCutoffBlocked = errors.New("workspace mount remained blocked after cutoff")
var unescapeMountInfo = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

type (
	Request struct {
		Op             string      `json:"op"`
		Owner          string      `json:"owner"`
		ExpectedBootID string      `json:"expectedBootId,omitempty"`
		Gateway        string      `json:"gateway,omitempty"`
		Mounts         []MountSpec `json:"mounts,omitempty"`
	}
	MountSpec struct {
		Source   string `json:"source"`
		Target   string `json:"target"`
		ReadOnly bool   `json:"readOnly"`
	}
	Response struct {
		State            string `json:"state"`
		Owner            string `json:"owner"`
		BootID           string `json:"bootId,omitempty"`
		CutoffRetirement bool   `json:"cutoffRetirement,omitempty"`
		Error            string `json:"error,omitempty"`
	}
	mountDriver interface {
		Attach(string, MountSpec) (mountID, error)
		Verify(string, MountSpec, mountID) error
		Detach(string, MountSpec, mountID, bool, bool) error
		Absent(MountSpec, mountID, bool) error
	}
	mountID struct {
		ID     uint64 `json:"id"`
		Device string `json:"device,omitempty"`
	}
	mountInfo struct {
		id                             uint64
		target, fsType, source, device string
		options, super, extra          []string
	}
	nfsMounts struct{}
	journal   struct {
		Plan   Request   `json:"plan"`
		Phase  string    `json:"phase"`
		Mounts []mountID `json:"MountIDs,omitempty"`
		PID    int       `json:"pid,omitempty"`
		Birth  uint64    `json:"birth,omitempty"`
	}
	custody struct {
		pid, pidfd int
		birth      uint64
		reapMu     *sync.Mutex
		mu         sync.Mutex
		done       chan struct{}
	}
	pid1Reaper struct {
		sigCh          chan os.Signal
		stopCh, doneCh chan struct{}
		mu             sync.Mutex
		waiters        map[int]chan struct{}
		signalAll      func(syscall.Signal)
		checkEmpty     func() bool
	}
	controller struct {
		argv                                                               []string
		driver                                                             mountDriver
		storeDir                                                           *os.File
		reaper                                                             *pid1Reaper
		bootID, activeOwner, activePh, durablePhase                        string
		waitBusy, childWait, graceWait, cutoffChildWait, cutoffUnmountWait time.Duration
		closing, hasStuckOps, cutoffClose                                  atomic.Bool
		slot, cutoffCh                                                     chan struct{}
		mu                                                                 sync.Mutex
		state                                                              journal
		child                                                              *custody
		ownsState, cutoff, childStopped                                    bool
		removed, stuckMounts                                               uint32
	}
)

func (m *MountSpec) UnmarshalJSON(data []byte) error {
	var f struct {
		Source   string `json:"source"`
		Target   string `json:"target"`
		ReadOnly *bool  `json:"readOnly"`
	}
	if err := DecodeJSON(data, &f); err != nil || f.ReadOnly == nil {
		return cmp.Or(err, errors.New("mount readOnly must be explicit"))
	}
	*m = MountSpec{Source: f.Source, Target: f.Target, ReadOnly: *f.ReadOnly}
	return nil
}

func (r Request) Validate() error {
	if len(r.Owner) != 64 || strings.IndexFunc(r.Owner, func(c rune) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') }) != -1 {
		return errors.New("invalid owner")
	}
	if !validBootID(r.ExpectedBootID) {
		return errors.New("invalid expectedBootId")
	}
	if r.Op == OpRetireCutoff && (r.Gateway != "" || len(r.Mounts) != 0) {
		return errors.New("cutoff retirement does not accept mount arguments")
	}
	if (r.Op == OpRetireCutoff || r.Op == OpObserve || r.Op == OpRetire) && r.Gateway == "" && len(r.Mounts) == 0 {
		return nil
	}
	if r.Op != OpApply && r.Op != OpObserve && r.Op != OpRetire {
		return errors.New("invalid operation")
	}
	if gw, err := netip.ParseAddr(r.Gateway); err != nil || !gw.Is4() || !gw.IsPrivate() {
		return errors.New("gateway must be a private IPv4 address")
	}
	if len(r.Mounts) == 0 || len(r.Mounts) > 32 {
		return errors.New("invalid mount count")
	}
	var seen uint32
	for i, m := range r.Mounts {
		n, err := strconv.Atoi(strings.TrimPrefix(m.Source, "v"))
		if err != nil || n < 0 || n >= len(r.Mounts) || m.Source != "v"+strconv.Itoa(n) || seen&(1<<n) != 0 {
			return errors.New("invalid or duplicate export name")
		}
		if seen |= 1 << n; !safeTarget(m.Target) {
			return fmt.Errorf("invalid mount target %q", m.Target)
		}
		if slices.ContainsFunc(r.Mounts[:i], func(b MountSpec) bool {
			return b.Target == m.Target || strings.HasPrefix(b.Target, m.Target+"/") || strings.HasPrefix(m.Target, b.Target+"/")
		}) {
			return errors.New("duplicate or overlapping mount targets")
		}
	}
	return nil
}

func validBootID(s string) bool {
	return len(s) <= 128 && strings.IndexFunc(s, func(c rune) bool { return c < 0x20 || c > 0x7e }) == -1
}

func safeTarget(t string) bool {
	return len(t) <= 4095 && (strings.HasPrefix(t, "/mnt/") || strings.HasPrefix(t, "/workspace/")) && fs.ValidPath(t[1:]) && !strings.ContainsAny(t, "\\\uFFFD") && strings.IndexFunc(t, func(c rune) bool { return c < 0x20 || (c >= 0x7f && c <= 0x9f) }) == -1
}

func ReadFrame[T any](reader *bufio.Reader, dst *T) error {
	var buf bytes.Buffer
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 64*1024-buf.Len() {
			return errors.New("workspace request frame too large")
		}
		buf.Write(line)
		switch {
		case err == nil && len(bytes.TrimSpace(buf.Bytes())) == 0:
			return errors.New("empty workspace request frame")
		case err == nil:
			return DecodeJSON(buf.Bytes(), dst)
		case errors.Is(err, io.EOF) && buf.Len() == 0:
			return io.EOF
		case errors.Is(err, io.EOF):
			return io.ErrUnexpectedEOF
		case !errors.Is(err, bufio.ErrBufferFull):
			return err
		}
	}
}

func DecodeJSON[T any](data []byte, dst *T) error {
	var tmp T
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) || d.Decode(&tmp) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		return errors.New("invalid JSON value")
	}
	*dst = tmp
	return nil
}

func recvOrCancel[T any](ch <-chan T, cancel <-chan struct{}, d time.Duration) (v T, ok bool) {
	var tc <-chan time.Time
	if d >= 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		tc = t.C
	}
	select {
	case v = <-ch:
		return v, true
	case <-cancel:
	case <-tc:
	}
	return v, false
}

func chClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func Run(args []string) error {
	if len(args) < 2 || args[0] != "--" || args[1] == "" || os.Geteuid() != 0 {
		return errors.New("usage: root execd workspace-init -- <business argv>")
	}
	storeDir, err := openJournalDir("/run", "opensandbox-workspace", 0)
	if err != nil {
		return fmt.Errorf("open workspace journal: %w", err)
	}
	drained := true
	defer func() {
		if drained {
			_ = unix.Flock(int(storeDir.Fd()), unix.LOCK_UN)
			_ = storeDir.Close()
		}
	}()
	c, err := newController(args[1:], nfsMounts{}, storeDir)
	if err != nil || c.bootID == "" {
		return cmp.Or(err, errors.New("unable to read guest boot_id"))
	}
	if os.Getpid() == 1 {
		c.reaper = startPID1Reaper()
		defer c.reaper.stop()
	}
	hostFD, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err == nil {
		defer func() { _ = unix.Close(hostFD) }()
		if err = unix.Bind(hostFD, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: 4050}); err == nil {
			err = unix.Listen(hostFD, 16)
		}
	}
	if err != nil {
		return fmt.Errorf("listen AF_VSOCK 4050: %w", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	loopDrained, err := c.serveLoop(ctx, hostFD)
	if loopDrained && len(c.slot) == 0 && c.ownsState && c.state.Plan.Owner != "" && c.state.Phase != PhaseRetired && c.stuckMounts == 0 {
		op, done := OpRetire, make(chan Response, 1)
		if c.cutoff || c.cutoffClose.Load() {
			op = OpRetireCutoff
		}
		go func() { done <- c.handle(Request{Op: op, Owner: c.state.Plan.Owner}, false) }()
		if rep, ok := recvOrCancel(done, nil, ioTimeout); !ok {
			loopDrained, err = false, errors.Join(err, errors.New("shutdown retirement timed out"))
		} else if rep.Error != "" {
			err = errors.Join(err, errors.New(rep.Error))
		}
	}
	_ = c.fenceChild(c.childWait, 0, nil)
	drained = loopDrained && !c.hasStuckOps.Load()
	return err
}

func newController(argv []string, driver mountDriver, storeDir *os.File) (*controller, error) {
	state, err := loadJournal(storeDir)
	if err != nil {
		return nil, err
	}
	c := &controller{argv: argv, driver: driver, storeDir: storeDir, durablePhase: state.Phase, waitBusy: 2 * time.Second, childWait: ioTimeout, graceWait: time.Second, cutoffChildWait: 500 * time.Millisecond, cutoffUnmountWait: 2 * time.Second, slot: make(chan struct{}, 1), cutoffCh: make(chan struct{}), state: state, ownsState: state.Plan.Owner == ""}
	if raw, rerr := os.ReadFile("/proc/sys/kernel/random/boot_id"); rerr == nil && validBootID(strings.TrimSpace(string(raw))) {
		c.bootID = strings.TrimSpace(string(raw))
	}
	if !c.ownsState && state.Phase != PhaseRetired {
		return c, c.mark(PhaseQuarantined)
	}
	return c, nil
}

func (c *controller) locked(fn func()) { c.mu.Lock(); defer c.mu.Unlock(); fn() }

func (c *controller) currentChild() *custody { c.mu.Lock(); defer c.mu.Unlock(); return c.child }

func (c *controller) serveLoop(ctx context.Context, hostFD int) (bool, error) {
	sem, wg, err := make(chan struct{}, 8), sync.WaitGroup{}, error(nil)
	for poll := [1]unix.PollFd{{Fd: int32(hostFD), Events: unix.POLLIN}}; ctx.Err() == nil; {
		n, perr := unix.Poll(poll[:], 250)
		if errors.Is(perr, unix.EINTR) || (perr == nil && (n == 0 || poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL|unix.POLLIN) == 0)) {
			continue
		}
		if perr != nil || poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			err = cmp.Or(perr, errors.New("workspace listener is no longer usable"))
			break
		}
		fd, addr, aerr := unix.Accept4(hostFD, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if aerr != nil {
			if !errors.Is(aerr, unix.EAGAIN) && !errors.Is(aerr, unix.EINTR) && !errors.Is(aerr, unix.ECONNABORTED) {
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		if vm, ok := addr.(*unix.SockaddrVM); ctx.Err() == nil && ok && vm.CID == unix.VMADDR_CID_HOST {
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				conn := os.NewFile(uintptr(fd), "host")
				go func() { defer func() { <-sem; wg.Done(); _ = conn.Close() }(); c.serveHostConn(conn) }()
				continue
			default:
			}
		}
		_ = unix.Close(fd)
	}
	c.closing.Store(true)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	if _, ok := recvOrCancel(done, nil, ioTimeout); !ok {
		return false, errors.Join(err, errors.New("workspace handler drain timed out"))
	}
	return true, err
}

func (c *controller) serveHostConn(conn *os.File) {
	if conn.SetReadDeadline(time.Now().Add(ioTimeout)) != nil {
		return
	}
	var req Request
	reply := c.result("", PhaseQuarantined, errors.New("invalid workspace request frame"))
	if err := ReadFrame(bufio.NewReader(conn), &req); err == nil {
		reply = c.handle(req, true)
	} else if errors.Is(err, io.EOF) {
		return
	}
	if conn.SetWriteDeadline(time.Now().Add(ioTimeout)) == nil {
		_ = json.NewEncoder(conn).Encode(reply)
	}
}

func (c *controller) handle(r Request, drain bool) Response {
	if err := r.Validate(); err != nil {
		return c.result(r.Owner, PhaseQuarantined, err)
	}
	if r.ExpectedBootID != "" && r.ExpectedBootID != c.bootID {
		var phase string
		c.locked(func() { phase = c.state.Phase })
		return c.result(r.Owner, cmp.Or(phase, StateAbsent), errors.New("guest bootId mismatch"))
	}
	if r.Op == OpRetireCutoff {
		c.locked(func() { c.signalCutoffLocked(r.Owner) })
	}
	plan, release, busyRep := c.acquireSlot(r)
	if release == nil {
		return busyRep
	}
	defer release()
	switch r.Op {
	case OpApply:
		if plan.Owner == "" {
			return c.start(r)
		}
		if c.state.Phase == PhaseRetired {
			return c.result(r.Owner, PhaseRetired, errors.New("workspace owner is retired"))
		}
		return c.observe(r)
	case OpRetire, OpRetireCutoff:
		return c.retire(r, r.Op == OpRetireCutoff, drain)
	default:
		return c.observe(r)
	}
}

func (c *controller) signalCutoffLocked(reqOwner string) {
	if owner := cmp.Or(c.state.Plan.Owner, c.activeOwner); owner != "" && owner == reqOwner && c.cutoffClose.CompareAndSwap(false, true) {
		close(c.cutoffCh)
	}
}

func (c *controller) acquireSlot(r Request) (Request, func(), Response) {
	t := time.NewTimer(c.waitBusy)
	select {
	case c.slot <- struct{}{}:
		t.Stop()
	case <-t.C:
		c.mu.Lock()
		owner, phase := c.activeOwner, c.activePh
		if r.Op == OpRetireCutoff {
			c.signalCutoffLocked(r.Owner)
		}
		c.mu.Unlock()
		if owner != "" && r.Owner != owner {
			return Request{}, nil, c.result(r.Owner, PhaseQuarantined, errors.New("workspace owner or immutable mount plan differs"))
		}
		return Request{}, nil, c.result(r.Owner, cmp.Or(phase, StateAbsent), errors.New("workspace operation in progress"))
	}
	c.mu.Lock()
	plan := c.state.Plan
	if plan.Owner != "" && (r.Owner != plan.Owner || (len(plan.Mounts) != 0 && len(r.Mounts) != 0 && (r.Gateway != plan.Gateway || !slices.Equal(r.Mounts, plan.Mounts)))) {
		c.mu.Unlock()
		<-c.slot
		return Request{}, nil, c.result(r.Owner, PhaseQuarantined, errors.New("workspace owner or immutable mount plan differs"))
	}
	c.activeOwner, c.activePh = cmp.Or(plan.Owner, r.Owner), cmp.Or(c.state.Phase, PhasePreparing)
	if r.Op == OpObserve && plan.Owner == "" {
		c.activeOwner, c.activePh = "", StateAbsent
	} else if r.Op == OpRetire || r.Op == OpRetireCutoff {
		c.activePh = PhaseRetiring
	}
	c.mu.Unlock()
	return plan, func() { c.mu.Lock(); c.activeOwner, c.activePh = "", ""; c.mu.Unlock(); <-c.slot }, Response{}
}

func (c *controller) start(r Request) Response {
	if c.closing.Load() {
		return c.result(r.Owner, StateAbsent, errors.New("workspace gate is shutting down"))
	}
	r.ExpectedBootID = ""
	c.locked(func() { c.state.Plan = r })
	if err := c.mark(PhasePreparing); err != nil {
		return c.quarantine(r.Owner, err)
	}
	for i, spec := range r.Mounts {
		if c.cutoffClose.Load() {
			return c.quarantine(r.Owner, errCutoffBlocked)
		}
		var id mountID
		err := c.runMountOp(i, c.cutoffCh, -1, func() error { var e error; id, e = c.driver.Attach(r.Gateway, spec); return e })
		if c.stuckMounts&(1<<i) != 0 {
			c.ownsState = false
			return c.quarantine(r.Owner, err)
		}
		if id.ID != 0 {
			c.state.Mounts = append(c.state.Mounts, id)
		}
		if err == nil {
			if err = c.verifyMount(i, r.Gateway, spec, id); err == nil {
				err = saveJournal(c.storeDir, c.state)
			}
		}
		if c.cutoffClose.Load() {
			return c.quarantine(r.Owner, cmp.Or(err, errCutoffBlocked))
		}
		if err != nil || c.closing.Load() {
			return c.rollbackStart(r, cmp.Or(err, errors.New("workspace gate is shutting down")))
		}
	}
	child, launched, err := startWorkload(c.argv, c.reaper)
	if err != nil {
		if !launched && !c.cutoffClose.Load() {
			return c.rollbackStart(r, err)
		}
		c.ownsState = false
		return c.quarantine(r.Owner, err)
	}
	c.locked(func() { c.child, c.state.PID, c.state.Birth = child, child.pid, child.birth })
	if !c.cutoffClose.Load() && !c.closing.Load() {
		err = c.verify()
	}
	if err == nil && (c.cutoffClose.Load() || c.closing.Load()) {
		err = errors.New("workspace start aborted by shutdown or cutoff")
	} else if err == nil {
		err = c.mark(PhaseReady)
	}
	if err != nil {
		_ = c.fenceChild(c.childWait, 0, c.cutoffCh)
		return c.quarantine(r.Owner, err)
	}
	return c.result(r.Owner, PhaseReady, nil)
}

func (c *controller) rollbackStart(r Request, cause error) Response {
	if err := errors.Join(c.detachMounts(false, false), c.checkAbsent(r.Mounts, nil, c.state.Mounts, false)); err != nil || c.mark(PhaseRetired) != nil {
		return c.quarantine(r.Owner, errors.Join(cause, err))
	}
	return c.result(r.Owner, PhaseRetired, cause)
}

func (c *controller) fenceChild(timeout, grace time.Duration, cancel <-chan struct{}) bool {
	child := c.currentChild()
	if child == nil && c.reaper == nil {
		return true
	}
	deadline := time.Now().Add(timeout)
	sigAll := func(sig syscall.Signal) {
		if c.reaper != nil {
			if c.reaper.signalAll != nil {
				c.reaper.signalAll(sig)
			} else if os.Getpid() == 1 {
				_ = unix.Kill(-1, sig)
				return
			}
		}
		if child != nil {
			child.signal(sig)
		}
	}
	done := func() bool {
		return (c.reaper == nil || (c.reaper.checkEmpty != nil && c.reaper.checkEmpty()) || (c.reaper.checkEmpty == nil && c.reaper.reap())) && (child == nil || chClosed(child.done))
	}
	if grace > 0 && !chClosed(cancel) && !done() {
		sigAll(unix.SIGTERM)
		if !c.waitFence(child, done, time.Now().Add(min(grace, timeout)), cancel, nil) && chClosed(cancel) {
			sigAll(unix.SIGKILL)
			return false
		}
	}
	if !done() {
		sigAll(unix.SIGKILL)
		if !c.waitFence(child, done, deadline, cancel, sigAll) {
			return false
		}
	}
	if child != nil {
		c.locked(func() {
			if c.child == child {
				c.child, c.childStopped = nil, true
			}
		})
		child.mu.Lock()
		if child.pidfd >= 0 {
			_ = unix.Close(child.pidfd)
			child.pidfd = -1
		}
		child.mu.Unlock()
	}
	return true
}

func (c *controller) waitFence(child *custody, done func() bool, until time.Time, cancel <-chan struct{}, kill func(syscall.Signal)) bool {
	for !done() {
		rem := time.Until(until)
		if rem <= 0 || chClosed(cancel) {
			return false
		}
		var waitCh <-chan struct{}
		if child != nil && !chClosed(child.done) {
			waitCh = child.done
		}
		if c.reaper != nil {
			rem = min(rem, 25*time.Millisecond)
		}
		if _, ok := recvOrCancel(waitCh, cancel, rem); !ok && chClosed(cancel) {
			return false
		}
		if c.reaper != nil && kill != nil && !done() {
			kill(unix.SIGKILL)
		}
	}
	return true
}

func (c *controller) runMountOp(i int, cancel <-chan struct{}, wait time.Duration, fn func() error) error {
	ch := make(chan error, 1)
	go func() { ch <- fn() }()
	if err, ok := recvOrCancel(ch, cancel, wait); ok {
		return err
	}
	c.stuckMounts |= 1 << i
	c.hasStuckOps.Store(true)
	return errCutoffBlocked
}

func (c *controller) verifyMount(i int, gw string, spec MountSpec, id mountID) error {
	if c.cutoffClose.Load() {
		return errCutoffBlocked
	}
	return c.runMountOp(i, c.cutoffCh, -1, func() error { return c.driver.Verify(gw, spec, id) })
}

func (c *controller) verify() error {
	child := c.currentChild()
	if child == nil || child.pid != c.state.PID || child.birth != c.state.Birth || len(c.state.Mounts) != len(c.state.Plan.Mounts) {
		return errors.New("original launch intent and live process custody could not be proven")
	}
	for i, spec := range c.state.Plan.Mounts {
		if err := c.verifyMount(i, c.state.Plan.Gateway, spec, c.state.Mounts[i]); err != nil {
			return fmt.Errorf("verify %s: %w", spec.Target, err)
		}
	}
	return child.verify()
}

func (c *controller) observe(r Request) Response {
	switch c.state.Phase {
	case "", PhaseRetired:
		if err := c.checkAbsent(c.state.Plan.Mounts, r.Mounts, c.state.Mounts, true); err != nil {
			return c.result(r.Owner, PhaseQuarantined, err)
		}
		return Response{Owner: r.Owner, State: cmp.Or(c.state.Phase, StateAbsent), BootID: c.bootID, CutoffRetirement: c.state.Phase == ""}
	case PhaseReady:
		if err := c.verify(); err != nil {
			return c.quarantine(r.Owner, err)
		}
		return c.result(r.Owner, PhaseReady, nil)
	default:
		return c.result(r.Owner, PhaseQuarantined, errors.New("workspace state is not proven"))
	}
}

func (c *controller) retire(r Request, cutoff, drain bool) Response {
	wasCutoff := c.cutoff
	c.cutoff = c.cutoff || cutoff
	if c.state.Phase == PhaseRetired {
		if err := c.checkAbsent(c.state.Plan.Mounts, r.Mounts, c.state.Mounts, true); err != nil {
			return c.quarantine(r.Owner, err)
		}
		return c.retireDone(r.Owner, PhaseRetired, cutoff, c.durablePhase != PhaseRetired)
	}
	if c.state.Plan.Owner == "" {
		r.ExpectedBootID = ""
		c.locked(func() { c.state.Plan = r })
		if err := c.checkAbsent(r.Mounts, nil, nil, true); err != nil {
			c.ownsState = false
			return c.quarantine(r.Owner, err)
		}
		return c.retireDone(r.Owner, PhaseRetired, cutoff, true)
	}
	child := c.currentChild()
	custodyOK := c.state.PID == 0 || c.childStopped || (child != nil && child.pid == c.state.PID && child.birth == c.state.Birth)
	if !c.ownsState || (!cutoff && (wasCutoff || c.cutoffClose.Load())) || !custodyOK || (cutoff && (c.stuckMounts != 0 || (wasCutoff && c.state.Phase == PhaseQuarantined))) {
		if cutoff {
			_ = c.fenceChild(c.cutoffChildWait, 0, nil)
			return c.retireDone(r.Owner, PhaseQuarantined, true, c.durablePhase != PhaseQuarantined)
		}
		return c.result(r.Owner, PhaseQuarantined, errors.New("workspace custody or cutoff state could not be proven"))
	}
	wait, grace, cancel := c.childWait, min(c.childWait/2, c.graceWait), c.cutoffCh
	if cutoff {
		wait, grace, cancel = c.cutoffChildWait, 0, nil
	}
	if err := c.mark(PhaseRetiring); err != nil {
		_ = c.fenceChild(wait, 0, cancel)
		return c.quarantine(r.Owner, err)
	}
	err := errors.New("stop workload: original workload has not exited")
	if c.fenceChild(wait, grace, cancel) {
		err = errors.Join(c.detachMounts(cutoff, drain), c.checkAbsent(c.state.Plan.Mounts, nil, c.state.Mounts, false))
	}
	if err == nil {
		return c.retireDone(r.Owner, PhaseRetired, cutoff, true)
	}
	if cutoff {
		return c.retireDone(r.Owner, PhaseQuarantined, true, true)
	}
	if c.cutoffClose.Load() && c.stuckMounts == 0 {
		return c.result(r.Owner, PhaseRetiring, errCutoffBlocked)
	}
	return c.quarantine(r.Owner, err)
}

func (c *controller) retireDone(owner, state string, cutoff, persist bool) Response {
	if persist {
		if err := c.mark(state); err != nil {
			return c.quarantine(owner, err)
		}
	}
	return Response{Owner: owner, State: state, BootID: c.bootID, CutoffRetirement: cutoff}
}

func (c *controller) detachMounts(cutoff, drain bool) error {
	deadline, gw, err := time.Now().Add(c.cutoffUnmountWait), c.state.Plan.Gateway, error(nil)
	for i := len(c.state.Plan.Mounts) - 1; i >= 0; i-- {
		if c.removed&(1<<i) != 0 {
			continue
		}
		spec, id, derr := c.state.Plan.Mounts[i], mountID{}, errCutoffBlocked
		if i < len(c.state.Mounts) {
			id = c.state.Mounts[i]
		}
		if rem := time.Until(deadline); c.stuckMounts&(1<<i) == 0 && (!cutoff || rem > 0) && (cutoff || !c.cutoffClose.Load()) {
			cancel, wait := c.cutoffCh, time.Duration(-1)
			if cutoff {
				cancel, wait = nil, rem
			}
			derr = c.runMountOp(i, cancel, wait, func() error { return c.driver.Detach(gw, spec, id, cutoff, drain && !cutoff) })
		}
		if derr == nil {
			c.removed |= 1 << i
			continue
		}
		err = errors.Join(err, fmt.Errorf("detach %s: %w", spec.Target, derr))
		if errors.Is(derr, errCutoffBlocked) {
			break
		}
	}
	return err
}

func (c *controller) checkAbsent(mounts, fallback []MountSpec, ids []mountID, retired bool) error {
	if len(mounts) == 0 {
		mounts = fallback
	}
	for i, spec := range mounts {
		id := mountID{}
		if i < len(ids) {
			id = ids[i]
		}
		if err := c.driver.Absent(spec, id, retired); err != nil {
			return fmt.Errorf("verify absent %s: %w", spec.Target, err)
		}
	}
	return nil
}

func (c *controller) mark(phase string) error {
	next := c.state
	next.Phase = phase
	if err := saveJournal(c.storeDir, next); err != nil {
		return err
	}
	c.locked(func() { c.state.Phase, c.durablePhase = phase, phase })
	return nil
}

func (c *controller) quarantine(owner string, cause error) Response {
	if err := c.mark(PhaseQuarantined); err != nil {
		c.locked(func() { c.state.Phase = PhaseQuarantined })
		cause = errors.Join(cause, err)
	}
	return c.result(owner, PhaseQuarantined, cause)
}

func (c *controller) result(owner, state string, err error) Response {
	if len(owner) > 64 {
		owner = ""
	}
	r := Response{Owner: owner, State: state, BootID: c.bootID}
	if err != nil {
		r.Error = err.Error()[:min(len(err.Error()), 1024)]
	}
	return r
}

func startPID1Reaper() *pid1Reaper {
	r := &pid1Reaper{sigCh: make(chan os.Signal, 16), stopCh: make(chan struct{}), doneCh: make(chan struct{}), waiters: map[int]chan struct{}{}}
	signal.Notify(r.sigCh, syscall.SIGCHLD)
	go func() {
		defer close(r.doneCh)
		for {
			_ = r.reap()
			select {
			case <-r.sigCh:
			case <-r.stopCh:
				return
			}
		}
	}()
	return r
}

func (r *pid1Reaper) stop() { signal.Stop(r.sigCh); close(r.stopCh); <-r.doneCh }

func (r *pid1Reaper) reap() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ws := unix.WaitStatus(0); ; {
		if wpid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil); errors.Is(err, unix.EINTR) {
			continue
		} else if wpid <= 0 || err != nil {
			return errors.Is(err, unix.ECHILD)
		} else if done, ok := r.waiters[wpid]; ok && (ws.Exited() || ws.Signaled()) {
			delete(r.waiters, wpid)
			close(done)
		}
	}
}

func startWorkload(argv []string, reaper *pid1Reaper) (*custody, bool, error) {
	p := &custody{pidfd: -1, reapMu: new(sync.Mutex), done: make(chan struct{})}
	if reaper != nil {
		p.reapMu = &reaper.mu
	}
	p.reapMu.Lock()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.SysProcAttr = os.Stdin, os.Stdout, os.Stderr, &syscall.SysProcAttr{Setpgid: true, PidFD: &p.pidfd}
	if err := cmd.Start(); err != nil {
		p.reapMu.Unlock()
		return nil, false, fmt.Errorf("start workload: %w", err)
	}
	p.pid = cmd.Process.Pid
	var err error
	if p.pidfd < 0 {
		_ = unix.Kill(-p.pid, unix.SIGKILL)
		err = errors.New("kernel did not supply a pidfd for workload")
	} else if birth, pgrp, e := readProcessIdentity(p.pid); e != nil || pgrp != p.pid {
		err = cmp.Or(e, errors.New("workload process left its process group"))
	} else {
		p.birth, err = birth, p.alive()
	}
	if reaper != nil {
		reaper.waiters[p.pid] = p.done
		_ = cmd.Process.Release()
		p.reapMu.Unlock()
		select {
		case reaper.sigCh <- syscall.SIGCHLD:
		default:
		}
	} else {
		p.reapMu.Unlock()
		go func(fd int) { _, _ = pollFD(fd, -1); p.reapMu.Lock(); _ = cmd.Wait(); close(p.done); p.reapMu.Unlock() }(p.pidfd)
	}
	if err != nil {
		p.signal(unix.SIGKILL)
		if _, ok := recvOrCancel(p.done, nil, ioTimeout); ok && p.pidfd >= 0 {
			_ = unix.Close(p.pidfd)
		}
		return nil, true, err
	}
	return p, true, nil
}

func readProcessIdentity(pid int) (uint64, int, error) {
	f, err := openProcAt(unix.AT_FDCWD, "/proc/"+strconv.Itoa(pid)+"/stat", 0)
	if err != nil {
		return 0, 0, err
	}
	stat, err := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if _, rest, ok := strings.Cut(string(stat), " ("); err == nil && ok {
		if end := strings.LastIndex(rest, ") "); end >= 0 {
			if fl := strings.Fields(rest[end+2:]); len(fl) >= 20 && fl[0] != "Z" && fl[0] != "X" {
				pgrp, e1 := strconv.Atoi(fl[2])
				birth, e2 := strconv.ParseUint(fl[19], 10, 64)
				if e1 == nil && e2 == nil && pgrp > 0 {
					return birth, pgrp, nil
				}
				return 0, 0, cmp.Or(errors.Join(e1, e2), errors.New("invalid process group"))
			}
		}
	}
	return 0, 0, cmp.Or(err, errors.New("workload process is not live"))
}

func (p *custody) alive() error {
	p.mu.Lock()
	ready, err := pollFD(p.pidfd, 0)
	p.mu.Unlock()
	if err != nil || ready {
		return cmp.Or(err, errors.New("original workload has exited"))
	}
	return nil
}

func (p *custody) verify() error {
	if err := p.alive(); err != nil {
		return err
	}
	if birth, pgrp, err := readProcessIdentity(p.pid); err != nil || birth != p.birth || pgrp != p.pid {
		return cmp.Or(err, errors.New("workload process identity or process group changed"))
	}
	proc := "/proc/" + strconv.Itoa(p.pid)
	var a, b unix.Stat_t
	if err := errors.Join(unix.Stat("/proc/self/ns/mnt", &a), unix.Stat(proc+"/ns/mnt", &b)); err != nil || a.Dev != b.Dev || a.Ino != b.Ino {
		return errors.New("workload no longer sees the original mount namespace")
	}
	return errors.Join(verifySameRootMount("/proc/self/root", proc+"/root"), p.alive())
}

func verifySameRootMount(selfPath, childPath string) error {
	a, e1 := statxInfo(unix.AT_FDCWD, selfPath, unix.AT_STATX_DONT_SYNC)
	b, e2 := statxInfo(unix.AT_FDCWD, childPath, unix.AT_STATX_DONT_SYNC)
	if err := errors.Join(e1, e2); err != nil || int(a.Mask)&unix.STATX_MNT_ID == 0 || int(b.Mask)&unix.STATX_MNT_ID == 0 || a.Mnt_id == 0 || a.Mnt_id != b.Mnt_id || a.Dev_major != b.Dev_major || a.Dev_minor != b.Dev_minor || a.Ino != b.Ino {
		return cmp.Or(err, errors.New("workload no longer sees the original root mount"))
	}
	return nil
}

func (p *custody) signal(sig syscall.Signal) {
	p.reapMu.Lock()
	defer p.reapMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pidfd < 0 {
		return
	}
	err := unix.PidfdSendSignal(p.pidfd, sig, nil, unix.PIDFD_SIGNAL_PROCESS_GROUP)
	if (errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP)) && !chClosed(p.done) {
		err = unix.Kill(-p.pid, sig)
	}
	if err != nil || sig == unix.SIGKILL {
		_ = unix.PidfdSendSignal(p.pidfd, sig, nil, 0)
	}
}

func openJournalDir(parent, name string, owner uint32) (*os.File, error) {
	dir, err := unix.Open(parent, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if err = unix.Fstat(dir, &st); err != nil || st.Uid != owner || (st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0) {
		return nil, cmp.Or(err, errors.New("workspace journal parent is not trusted"))
	}
	fd := -1
	if err = unix.Mkdirat(dir, name, 0o700); err == nil || errors.Is(err, unix.EEXIST) {
		fd, err = unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	if err = unix.Fstat(fd, &st); err != nil || st.Uid != owner || st.Mode&0o5777 != 0o700 {
		err = cmp.Or(err, errors.New("workspace journal directory is not private"))
	} else if st.Mode&unix.S_ISGID != 0 {
		err = unix.Fchmod(fd, 0o700)
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func loadJournal(dir *os.File) (j journal, err error) {
	fd, err := unix.Openat(int(dir.Fd()), "owner.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return j, nil
	} else if err != nil {
		return j, err
	}
	f := os.NewFile(uintptr(fd), "owner.json")
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return j, cmp.Or(err, errors.New("workspace journal is not a regular file"))
	}
	data, err := io.ReadAll(io.LimitReader(f, 128<<10+1))
	if err != nil || len(data) > 128<<10 || DecodeJSON(data, &j) != nil || j.Plan.Validate() != nil || j.Plan.Op == OpObserve || len(j.Mounts) > len(j.Plan.Mounts) || !slices.Contains([]string{PhasePreparing, PhaseReady, PhaseRetiring, PhaseRetired, PhaseQuarantined}, j.Phase) {
		return j, cmp.Or(err, errors.New("invalid workspace journal"))
	}
	return j, nil
}

func saveJournal(dir *os.File, j journal) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(j); err != nil || buf.Len() > 128<<10 {
		return cmp.Or(err, errors.New("workspace journal exceeds size limit"))
	}
	dirFD, name := int(dir.Fd()), ".intent-"+rand.Text()
	fd, err := unix.Openat(dirFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	if _, err = f.Write(buf.Bytes()); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		if err = unix.Renameat(dirFD, name, dirFD, "owner.json"); err == nil {
			return dir.Sync()
		}
	}
	return errors.Join(err, unix.Unlinkat(dirFD, name, 0))
}

func readMountInfo() ([]mountInfo, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMountInfo(raw)
}

func parseMountInfo(raw []byte) ([]mountInfo, error) {
	var out []mountInfo
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line = strings.TrimRight(line, "\r"); line == "" {
			continue
		}
		f := strings.Split(line, " ")
		sep := slices.Index(f, "-")
		id, err := strconv.ParseUint(f[0], 10, 64)
		if sep < 6 || len(f) != sep+4 || err != nil {
			return nil, cmp.Or(err, errors.New("invalid mountinfo record"))
		}
		out = append(out, mountInfo{id: id, device: f[2], target: unescapeMountInfo.Replace(f[4]), options: strings.Split(f[5], ","), extra: f[6:sep], fsType: f[sep+1], source: unescapeMountInfo.Replace(f[sep+2]), super: strings.Split(f[sep+3], ",")})
	}
	return out, nil
}

func (nfsMounts) Attach(gateway string, spec MountSpec) (mountID, error) {
	parent, leaf, err := openTargetParent(spec.Target, true, false)
	if err != nil {
		return mountID{}, err
	}
	defer func() { _ = unix.Close(parent) }()
	parentID, e1 := statxMountID(parent)
	mounts, e2 := readMountInfo()
	if err = errors.Join(e1, e2); err == nil {
		if i := slices.IndexFunc(mounts, func(m mountInfo) bool { return m.id == parentID.ID }); i < 0 || slices.ContainsFunc(mounts[i].extra, func(o string) bool { return strings.HasPrefix(o, "shared:") }) {
			err = errors.New("workspace parent mount is absent or shared")
		} else if err = checkMountAbsent(mounts, spec, mountID{}, true); err == nil {
			var target int
			if target, err = openDir(parent, leaf, true, false, false); err == nil {
				flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV)
				if spec.ReadOnly {
					flags |= unix.MS_RDONLY
				}
				err = unix.Mount(gateway+":/"+spec.Source, fmt.Sprintf("/proc/self/fd/%d", target), "nfs4", flags, fmt.Sprintf("vers=4.1,proto=tcp,port=2049,addr=%s,sec=sys,nosharecache", gateway))
				_ = unix.Close(target)
			}
		}
	}
	if err != nil {
		return mountID{}, fmt.Errorf("mount NFSv4.1: %w", err)
	}
	pin, err := openDir(parent, leaf, false, true, false)
	if err != nil {
		return mountID{}, fmt.Errorf("pin attached NFS mount: %w", err)
	}
	defer func() { _ = unix.Close(pin) }()
	id, err := statxMountID(pin)
	if err == nil {
		err = unix.Mount("", fmt.Sprintf("/proc/self/fd/%d", pin), "", unix.MS_PRIVATE, "")
	}
	return id, err
}

func (nfsMounts) Verify(gateway string, spec MountSpec, id mountID) error {
	parent, leaf, err := openTargetParent(spec.Target, false, false)
	if err == nil {
		defer func() { _ = unix.Close(parent) }()
		err = verifyPinnedMount(parent, leaf, gateway, spec, id, true, false, true)
	}
	return err
}

func (nfsMounts) Absent(spec MountSpec, id mountID, retired bool) error {
	if !safeTarget(spec.Target) {
		return errors.New("unsafe mount target")
	}
	mounts, err := readMountInfo()
	if err == nil {
		err = checkMountAbsent(mounts, spec, id, retired)
	}
	return err
}

func (m nfsMounts) Detach(gateway string, spec MountSpec, id mountID, cached, drain bool) error {
	if id.ID == 0 {
		return m.Absent(spec, id, false)
	}
	parent, leaf, err := openTargetParent(spec.Target, false, cached)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parent) }()
	if err = verifyPinnedMount(parent, leaf, gateway, spec, id, gateway != "", cached, false); err != nil {
		return err
	}
	target := fmt.Sprintf("/proc/self/fd/%d/%s", parent, leaf)
	if err = unix.Unmount(target, unix.UMOUNT_NOFOLLOW); drain && errors.Is(err, unix.EBUSY) && id.Device != "" {
		if err = drainMountHolders(parent, leaf, id, time.Now().Add(ioTimeout)); err == nil {
			err = unix.Unmount(target, unix.UMOUNT_NOFOLLOW)
		}
	}
	return err
}

func verifyPinnedMount(parent int, leaf, gateway string, spec MountSpec, id mountID, requirePlan, cached, checkAlias bool) error {
	pin, err := openDir(parent, leaf, false, true, cached)
	if err != nil {
		return fmt.Errorf("pin workspace mount: %w", err)
	}
	defer func() { _ = unix.Close(pin) }()
	actual, e1 := statxMountID(pin)
	mounts, e2 := readMountInfo()
	if err = errors.Join(e1, e2); err != nil || actual.ID != id.ID || (id.Device != "" && actual.Device != id.Device) {
		return cmp.Or(err, errors.New("workspace mount identity or device changed at its leaf"))
	}
	if info, err := findMount(mounts, spec.Target, id.ID); err != nil {
		return err
	} else if err = checkMountPlan(info, gateway, spec, id, requirePlan); err != nil || info.device != actual.Device {
		return cmp.Or(err, errors.New("workspace mountinfo device does not match pinned leaf"))
	} else if checkAlias {
		return checkUnaliasedMountInfo(mounts, info.device, id.ID)
	}
	return nil
}

func checkMountPlan(m mountInfo, gateway string, spec MountSpec, id mountID, requirePlan bool) error {
	if m.id != id.ID || (id.Device != "" && m.device != id.Device) || m.target != spec.Target || !isNFS(m.fsType) {
		return errors.New("workspace NFS mount is absent, replaced or moved")
	}
	if requirePlan && (m.source != gateway+":/"+spec.Source || !slices.Contains(m.options, "nosuid") || !slices.Contains(m.options, "nodev") || (spec.ReadOnly && !slices.Contains(m.options, "ro")) || (!spec.ReadOnly && (!slices.Contains(m.options, "rw") || !slices.Contains(m.super, "rw"))) || !slices.Contains(m.super, "vers=4.1") || !slices.Contains(m.super, "addr="+gateway) || !slices.Contains(m.super, "proto=tcp") || !slices.Contains(m.super, "sec=sys") || !slices.Contains(m.super, "nosharecache")) {
		return errors.New("NFS source, target or access mode differs from plan")
	}
	return nil
}

func findMount(mounts []mountInfo, target string, id uint64) (mountInfo, error) {
	var found mountInfo
	for _, m := range mounts {
		if m.target == target || strings.HasPrefix(m.target, target+"/") || (id != 0 && m.id == id) {
			if found.id != 0 {
				return mountInfo{}, errors.New("multiple or nested mounts at workspace target")
			}
			found = m
		}
	}
	return found, nil
}

func checkMountAbsent(mounts []mountInfo, spec MountSpec, id mountID, retired bool) error {
	for _, m := range mounts {
		if m.target == spec.Target || strings.HasPrefix(m.target, spec.Target+"/") || (!retired && isNFS(m.fsType) && ((id.Device != "" && m.device == id.Device) || (id.ID != 0 && m.id == id.ID))) {
			return errors.New("workspace target or NFS superblock is still mounted")
		}
	}
	return nil
}

func checkUnaliasedMountInfo(mounts []mountInfo, device string, mntID uint64) error {
	found := false
	for _, m := range mounts {
		if m.device == device {
			if m.id != mntID || found || slices.ContainsFunc(m.extra, func(o string) bool {
				return strings.HasPrefix(o, "shared:") || strings.HasPrefix(o, "master:") || strings.HasPrefix(o, "propagate_from:")
			}) {
				return errors.New("workspace NFS superblock is aliased or propagates")
			}
			found = true
		}
	}
	if !found {
		return errors.New("workspace NFS superblock is absent")
	}
	return nil
}

func openTargetParent(target string, create, cached bool) (int, string, error) {
	if !safeTarget(target) {
		return -1, "", errors.New("unsafe mount target")
	}
	cut := strings.LastIndexByte(target, '/')
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	for _, name := range append([]string{""}, strings.Split(target[1:cut], "/")...) {
		if err == nil && name != "" {
			next, oerr := openDir(fd, name, create, true, cached)
			_ = unix.Close(fd)
			fd, err = next, oerr
		}
		if err != nil {
			return -1, "", err
		}
		if st, serr := statxInfo(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC); serr != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
			_ = unix.Close(fd)
			return -1, "", cmp.Or(serr, errors.New("workspace parent must be controlled by root"))
		}
	}
	return fd, target[cut+1:], nil
}

func openDir(parent int, name string, create, allowXdev, cached bool) (int, error) {
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS}
	if !allowXdev {
		how.Resolve |= unix.RESOLVE_NO_XDEV
	}
	if cached {
		how.Resolve |= 0x20
	}
	fd, err := unix.Openat2(parent, name, &how)
	if create && errors.Is(err, unix.ENOENT) {
		if err = unix.Mkdirat(parent, name, 0o755); err == nil || errors.Is(err, unix.EEXIST) {
			return unix.Openat2(parent, name, &how)
		}
	}
	return fd, err
}

func drainMountHolders(parent int, leaf string, id mountID, deadline time.Time) error {
	pin, err := openDir(parent, leaf, false, true, false)
	if err != nil {
		return err
	}
	actual, serr := statxMountID(pin)
	_ = unix.Close(pin)
	if serr != nil || actual != id {
		return cmp.Or(serr, errors.New("workspace mount changed before holder drain"))
	}
	proc, err := openProcAt(unix.AT_FDCWD, "/proc", unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { _ = proc.Close() }()
	var fs unix.Statfs_t
	var self, init unix.Stat_t
	pfd := int(proc.Fd())
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || unix.Fstatat(pfd, "self/ns/pid", &self, 0) != nil || unix.Fstatat(pfd, "1/ns/pid", &init, 0) != nil || self.Dev != init.Dev || self.Ino != init.Ino {
		return errors.New("procfs does not represent the workspace PID namespace")
	}
	pids, err := proc.Readdirnames(-1)
	if err != nil {
		return err
	}
	var hfds []int
	defer func() {
		for _, fd := range hfds {
			_ = unix.Close(fd)
		}
	}()
	for _, name := range pids {
		if pid, perr := strconv.Atoi(name); perr == nil && pid > 1 && pid != os.Getpid() {
			if hfd, herr := stopMountHolder(pfd, name, pid, id); herr != nil {
				return fmt.Errorf("check holder PID %d: %w", pid, herr)
			} else if hfd >= 0 {
				hfds = append(hfds, hfd)
			}
		}
	}
	for _, hfd := range hfds {
		if ok, perr := pollFD(hfd, max(time.Until(deadline), 0)); perr != nil || !ok {
			return cmp.Or(perr, errors.New("workspace holder did not exit"))
		}
	}
	return nil
}

func stopMountHolder(proc int, name string, pid int, id mountID) (int, error) {
	pidDir, err := openProcAt(proc, name, unix.O_DIRECTORY)
	if err != nil {
		return -1, ignoreProcErr(err)
	}
	defer func() { _ = pidDir.Close() }()
	if held, err := processHoldsMount(int(pidDir.Fd()), id); err != nil || !held {
		return -1, err
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return -1, ignoreProcErr(err)
	}
	var held bool
	if held, err = processHoldsMount(int(pidDir.Fd()), id); err == nil && held {
		if err = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err == nil {
			return pidfd, nil
		}
		err = ignoreProcErr(err)
	}
	_ = unix.Close(pidfd)
	return -1, err
}

func processHoldsMount(pidDir int, id mountID) (bool, error) {
	match := func(dirFD int, link string) (bool, error) {
		st, err := statxInfo(dirFD, link, unix.AT_STATX_DONT_SYNC)
		return err == nil && int(st.Mask)&unix.STATX_MNT_ID != 0 && st.Mnt_id == id.ID && (id.Device == "" || fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor) == id.Device), ignoreProcErr(err)
	}
	for _, link := range []string{"cwd", "root", "exe"} {
		if ok, err := match(pidDir, link); err != nil || ok {
			return ok, err
		}
	}
	for _, sub := range []string{"fd", "map_files"} {
		if ok, err := func() (bool, error) {
			dir, err := openProcAt(pidDir, sub, unix.O_DIRECTORY)
			if err != nil {
				return false, ignoreProcErr(err)
			}
			defer func() { _ = dir.Close() }()
			fds, rerr := dir.Readdirnames(-1)
			for _, name := range fds {
				if ok, ferr := match(int(dir.Fd()), name); ferr != nil || ok {
					return ok, ferr
				}
			}
			return false, ignoreProcErr(rerr)
		}(); err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func pollFD(fd int, timeout time.Duration) (bool, error) {
	if fd < 0 {
		return false, unix.EBADF
	}
	deadline := time.Now().Add(timeout)
	for pfd := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}; ; {
		ms := -1
		if timeout >= 0 {
			ms = int((max(time.Until(deadline), 0) + time.Millisecond - 1) / time.Millisecond)
		}
		if n, err := unix.Poll(pfd[:], ms); !errors.Is(err, unix.EINTR) {
			if err == nil && pfd[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
				return false, unix.EBADF
			}
			return n > 0 && pfd[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0, err
		}
	}
}

func statxInfo(dirFD int, path string, flags int) (st unix.Statx_t, err error) {
	return st, unix.Statx(dirFD, path, flags, unix.STATX_MNT_ID|unix.STATX_BASIC_STATS, &st)
}

func statxMountID(fd int) (mountID, error) {
	st, err := statxInfo(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC)
	if err != nil || int(st.Mask)&unix.STATX_MNT_ID == 0 || st.Mnt_id == 0 {
		return mountID{}, cmp.Or(err, errors.New("kernel did not return mount identity"))
	}
	return mountID{ID: st.Mnt_id, Device: fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor)}, nil
}

func openProcAt(parent int, path string, flags int) (*os.File, error) {
	fd, err := unix.Openat(parent, path, flags|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func isNFS(fsType string) bool { return fsType == "nfs4" || fsType == "nfs" }

func ignoreProcErr(err error) error {
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return nil
	}
	return err
}
