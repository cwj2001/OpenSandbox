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

package publisher

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/slot"
)

type fakeWorker struct {
	mu     sync.Mutex
	exited bool
	done   chan struct{}
	stopFn func(context.Context) error
	onStop func()
}

func (w *fakeWorker) doneChLocked() chan struct{} {
	if w.done == nil {
		w.done = make(chan struct{})
		if w.exited {
			close(w.done)
		}
	}
	return w.done
}
func (w *fakeWorker) Done() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.doneChLocked()
}
func (w *fakeWorker) Exited() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.exited }
func (w *fakeWorker) markExited() {
	w.mu.Lock()
	ch := w.doneChLocked()
	if !w.exited {
		w.exited = true
		close(ch)
	}
	w.mu.Unlock()
}
func (w *fakeWorker) Stop(ctx context.Context) error {
	w.mu.Lock()
	stopFn, fn := w.stopFn, w.onStop
	w.mu.Unlock()
	if stopFn != nil {
		return stopFn(ctx)
	}
	w.markExited()
	if fn != nil {
		fn()
	}
	return nil
}

type fakeDriver struct {
	mu              sync.Mutex
	nsFile          string
	sources         []journal.SourceIdentity
	verifyFn        func(protocol.Plan) ([]journal.SourceIdentity, error)
	pinVsockFn      func(protocol.Owner, protocol.NativeAttachment) error
	probeFn         func(context.Context, *os.File, journal.Record) (slot.ProbeResult, error)
	startServerFn   func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error)
	callGuestFn     func(context.Context, protocol.Owner, protocol.NativeAttachment, protocol.GuestRequest, string) (protocol.GuestResponse, error)
	teardownFn      func(context.Context, *os.File, journal.Record, string) error
	closed          bool
	events          []string
	teardownModes   []string
	guestCalls      []protocol.GuestRequest
	releasedOwners  []protocol.Owner
	activeWorkers   map[protocol.Owner]*fakeWorker
	guestState      string
	guestBootID     string
	hostCutoffAtOp  map[string]bool
	lastTeardownRec journal.Record
}

func newFakeDriver(t *testing.T) *fakeDriver {
	t.Helper()
	nsFile := filepath.Join(t.TempDir(), "netns")
	if err := os.WriteFile(nsFile, []byte("ns"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &fakeDriver{
		nsFile:         nsFile,
		sources:        []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 10}, Type: 1, Handle: "deadbeef"}},
		activeWorkers:  map[protocol.Owner]*fakeWorker{},
		guestState:     protocol.GuestStateAbsent,
		guestBootID:    "boot-guest-1",
		hostCutoffAtOp: map[string]bool{},
	}
}

func (d *fakeDriver) VerifySources(p protocol.Plan) ([]journal.SourceIdentity, error) {
	d.mu.Lock()
	fn, src := d.verifyFn, slices.Clone(d.sources)
	d.mu.Unlock()
	if fn != nil {
		return fn(p)
	}
	return src, nil
}
func (d *fakeDriver) OpenNetNS(string, uint64) (*os.File, journal.NSIdentity, error) {
	d.mu.Lock()
	d.events = append(d.events, "open-netns")
	nsFile := d.nsFile
	d.mu.Unlock()
	f, err := os.Open(nsFile)
	if err != nil {
		return nil, journal.NSIdentity{}, err
	}
	return f, journal.NSIdentity{Boot: "host-boot-1", File: journal.FileIdentity{Dev: 4, Ino: 4026532200}}, nil
}
func (d *fakeDriver) PinVsock(o protocol.Owner, n protocol.NativeAttachment) error {
	d.mu.Lock()
	fn := d.pinVsockFn
	d.mu.Unlock()
	if fn != nil {
		return fn(o, n)
	}
	return nil
}
func (d *fakeDriver) ReleaseVsock(o protocol.Owner) {
	d.mu.Lock()
	d.releasedOwners = append(d.releasedOwners, o)
	d.mu.Unlock()
}
func (d *fakeDriver) ProbeSlot(ctx context.Context, ns *os.File, r journal.Record) (slot.ProbeResult, error) {
	d.mu.Lock()
	fn := d.probeFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, ns, r)
	}
	return slot.ProbeResult{Cookie: 77, IfIndex: 9}, nil
}
func (d *fakeDriver) StartServer(ctx context.Context, ns *os.File, r journal.Record) (slot.WorkerHandle, error) {
	d.mu.Lock()
	fn := d.startServerFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, ns, r)
	}
	w := &fakeWorker{onStop: func() {
		d.mu.Lock()
		d.events = append(d.events, "stop-worker")
		d.mu.Unlock()
	}}
	d.mu.Lock()
	d.activeWorkers[r.Owner] = w
	d.events = append(d.events, "start-server")
	d.mu.Unlock()
	return w, nil
}
func (d *fakeDriver) TeardownSlot(ctx context.Context, ns *os.File, r journal.Record, mode string) error {
	d.mu.Lock()
	d.events = append(d.events, "teardown:"+mode)
	d.teardownModes = append(d.teardownModes, mode)
	d.lastTeardownRec = r.Clone()
	fn := d.teardownFn
	d.mu.Unlock()
	if ns == nil {
		return errors.New("missing pinned netns fd")
	}
	if mode == slot.ModeRevoke && (r.Phase != journal.PhaseRetiring || !r.CutoffRequired() || !r.Valid()) {
		return errors.New("ModeRevoke record must be valid PhaseRetiring with CutoffRequired")
	}
	if fn != nil {
		return fn(ctx, ns, r, mode)
	}
	return nil
}
func (d *fakeDriver) CallGuest(ctx context.Context, o protocol.Owner, nat protocol.NativeAttachment, req protocol.GuestRequest, want string) (protocol.GuestResponse, error) {
	d.mu.Lock()
	d.guestCalls = append(d.guestCalls, req)
	fn := d.callGuestFn
	state, bootID := d.guestState, d.guestBootID
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, o, nat, req, want)
	}
	switch req.Op {
	case protocol.GuestOpObserve:
		if want != "" && state != want {
			return protocol.GuestResponse{}, slot.ErrGuestRejected
		}
		return protocol.GuestResponse{State: state, Owner: req.Owner, CutoffRetirement: true, BootID: bootID}, nil
	case protocol.GuestOpApply:
		d.mu.Lock()
		d.guestState = protocol.GuestStateReady
		d.mu.Unlock()
		return protocol.GuestResponse{State: protocol.GuestStateReady, Owner: req.Owner, CutoffRetirement: true, BootID: bootID}, nil
	case protocol.GuestOpRetire:
		d.mu.Lock()
		d.guestState = protocol.GuestStateRetired
		d.mu.Unlock()
		return protocol.GuestResponse{State: protocol.GuestStateRetired, Owner: req.Owner, CutoffRetirement: true, BootID: bootID}, nil
	case protocol.GuestOpRetireCutoff:
		d.mu.Lock()
		d.guestState = protocol.GuestStateQuarantined
		d.mu.Unlock()
		return protocol.GuestResponse{State: protocol.GuestStateQuarantined, Owner: req.Owner, CutoffRetirement: true, BootID: bootID}, nil
	default:
		return protocol.GuestResponse{}, slot.ErrGuestRejected
	}
}
func (d *fakeDriver) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return nil
}

func makeTestSetup(t *testing.T, opts Options) (*Publisher, *journal.Store, *fakeDriver, protocol.SourceConfig) {
	t.Helper()
	src, err := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	drv := newFakeDriver(t)
	pub, err := New(store, drv, src, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = pub.Close(ctx)
	})
	return pub, store, drv, src
}

func mkOwner(uid string, gen int64) protocol.Owner {
	return protocol.Owner{
		SandboxUID: uid, FastletPodUID: "pod-1", RuntimeInstanceID: "rt-1",
		InstanceGeneration: gen, AssignmentAttempt: 1, RouteGeneration: 1, AttachmentID: "att-1",
	}
}

func mkAction(op string, o protocol.Owner, src protocol.SourceConfig, native *protocol.NativeAttachment, nullBinding bool) []byte {
	var req protocol.ActionRequest
	req.APIVersion = protocol.ActionsAPIVersionV2
	req.Operation = op
	req.InvocationID = "inv-" + op
	req.Sandbox = protocol.SandboxIdentity{UID: o.SandboxUID}
	req.Owner = &o
	req.Revision.SpecGeneration = 1
	req.Revision.RuntimeInstanceID = o.RuntimeInstanceID
	req.Revision.AttachmentID = o.AttachmentID
	req.Revision.RouteGeneration = o.RouteGeneration
	req.Attachment.Network = protocol.NetworkAttachment{IP: "10.200.0.2", Gateway: "10.200.0.1", PrivateCIDR: "10.200.0.0/30", HostVeth: "veth0"}
	req.Attachment.Native = native
	if op == protocol.OpSetBinding {
		if nullBinding {
			req.Binding = &struct {
				Input json.RawMessage `json:"input,omitempty"`
			}{Input: json.RawMessage(`null`)}
		} else {
			planRaw, _ := json.Marshal(protocol.Plan{
				SourceRevision: src.Revision(),
				Mounts:         []protocol.WorkspaceMount{{Claim: "pvc-a", SubPath: "dir", MountPath: "/workspace/a", ReadOnly: false}},
			})
			quoted, _ := json.Marshal(string(planRaw))
			req.Binding = &struct {
				Input json.RawMessage `json:"input,omitempty"`
			}{Input: quoted}
		}
	}
	if op == protocol.OpLifecycleHook {
		req.Hook = &struct {
			Name     string `json:"name"`
			Sequence int64  `json:"sequence"`
		}{Name: protocol.HookRuntimeReady, Sequence: 1}
	}
	b, _ := json.Marshal(req)
	return b
}

func testNative() *protocol.NativeAttachment {
	return &protocol.NativeAttachment{
		NetNSPath: "/run/netns/slot-1", NetNSInode: 4026532200, GuestIP: "10.200.0.2",
		VsockUDSPath: "/var/lib/fast-sandbox/firecracker/slot-1/v.sock", VsockUDSDev: 2049, VsockUDSInode: 12345, VsockCID: 3,
	}
}

func doJSON(h http.Handler, method, path string, body []byte, hdrs map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func ownerHeaders(o protocol.Owner) map[string]string {
	b, _ := json.Marshal(o)
	return map[string]string{
		protocol.HeaderSandboxUID: o.SandboxUID,
		protocol.HeaderOwner:      base64.RawURLEncoding.EncodeToString(b),
	}
}

func TestFullLifecycleRelayHeadersAndNetNSBeforeStopWorker(t *testing.T) {
	t.Parallel()
	pub, _, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-1", 1)

	// Relay headers on /actions and /status must return 403.
	if w := doJSON(pub, http.MethodGet, protocol.StatusPath, nil, ownerHeaders(o)); w.Code != http.StatusForbidden {
		t.Fatalf("status with relay headers = %d, want 403", w.Code)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), ownerHeaders(o)); w.Code != http.StatusForbidden {
		t.Fatalf("actions with relay headers = %d, want 403", w.Code)
	}

	// SET_BINDING with null input returns 501.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, true), nil); w.Code != http.StatusNotImplemented {
		t.Fatalf("null binding = %d, want 501", w.Code)
	}

	// SET_BINDING registers owner.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING = %d (%s), want 200", w.Code, w.Body.String())
	}
	if w := doJSON(pub, http.MethodGet, protocol.OwnersPathPrefix+o.SandboxUID, nil, ownerHeaders(o)); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"current"`)) {
		t.Fatalf("GET /owners current = %d (%s)", w.Code, w.Body.String())
	}
	if w := doJSON(pub, http.MethodGet, protocol.OwnersPathPrefix+o.SandboxUID, nil, ownerHeaders(mkOwner("sbx-1", 2))); w.Code != http.StatusConflict {
		t.Fatalf("GET /owners newer while current active = %d, want 409", w.Code)
	}

	// LIFECYCLE_HOOK activates owner and passes expectedBootId on apply.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatalf("LIFECYCLE_HOOK = %d (%s), want 200", w.Code, w.Body.String())
	}
	drv.mu.Lock()
	var applyReq protocol.GuestRequest
	for _, c := range drv.guestCalls {
		if c.Op == protocol.GuestOpApply {
			applyReq = c
		}
	}
	drv.events = nil // reset to check exact teardown ordering
	drv.mu.Unlock()
	if applyReq.ExpectedBootID != "boot-guest-1" || len(applyReq.Mounts) != 1 || applyReq.Mounts[0].Source != "v0" {
		t.Fatalf("unexpected GuestOpApply: %+v", applyReq)
	}

	// REMOVE_BINDING retires cleanly: pins netns BEFORE stopWorker, then clean teardown.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING = %d (%s), want 200", w.Code, w.Body.String())
	}
	drv.mu.Lock()
	events := slices.Clone(drv.events)
	drv.mu.Unlock()
	wantOrder := []string{"open-netns", "stop-worker", "teardown:clean"}
	if !slices.Equal(events, wantOrder) {
		t.Fatalf("teardown order = %v, want %v (Invariant 8 netns pin before stopWorker)", events, wantOrder)
	}
	if w := doJSON(pub, http.MethodGet, protocol.OwnersPathPrefix+o.SandboxUID, nil, ownerHeaders(o)); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"retired"`)) {
		t.Fatalf("GET /owners retired = %d (%s)", w.Code, w.Body.String())
	}
}

func TestBootIDMismatchTriggersImmediateHostRevoke(t *testing.T) {
	t.Parallel()
	pub, store, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-boot", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING: %d", w.Code)
	}
	drv.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		if req.Op == protocol.GuestOpObserve {
			return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-orig"}, nil
		}
		// Simulate guest rebooted before apply: returns new bootId + error!
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, BootID: "boot-rebooted", Error: "bootId mismatch"}, slot.ErrGuestRejected
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on bootId mismatch, got %d (%s)", w.Code, w.Body.String())
	}
	rec, ok, _, err := store.Lookup(o)
	if err != nil || !ok || !rec.SourceRevoked || !rec.HostCutoffConfirmed {
		t.Fatalf("expected immediate host revoke & confirmation on bootId mismatch, rec=%+v err=%v", rec, err)
	}
	drv.mu.Lock()
	modes := slices.Clone(drv.teardownModes)
	drv.mu.Unlock()
	if !slices.Contains(modes, slot.ModeRevoke) {
		t.Fatalf("expected ModeRevoke teardown, got %v", modes)
	}
}

func TestRetireCutoffRunsOnlyAfterHostCutoffConfirmedAndAcceptsQuarantined(t *testing.T) {
	t.Parallel()
	pub, store, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-cutoff", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING: %d", w.Code)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatalf("LIFECYCLE_HOOK: %d", w.Code)
	}

	var cutoffConfirmedBeforeGuest bool
	var retireCutoffReq protocol.GuestRequest
	drv.callGuestFn = func(_ context.Context, owner protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		if req.Op == protocol.GuestOpRetire {
			return protocol.GuestResponse{}, errors.New("guest NFS hung")
		}
		if req.Op == protocol.GuestOpRetireCutoff {
			retireCutoffReq = req
			rec, _, _, _ := store.Lookup(owner)
			cutoffConfirmedBeforeGuest = rec.HostCutoffConfirmed
			return protocol.GuestResponse{State: protocol.GuestStateQuarantined, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-guest-1"}, nil
		}
		return protocol.GuestResponse{}, slot.ErrGuestRejected
	}

	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING cutoff = %d (%s), want 200", w.Code, w.Body.String())
	}
	if !cutoffConfirmedBeforeGuest {
		t.Fatal("Invariant 7 violated: retire-cutoff called before HostCutoffConfirmed == true")
	}
	if retireCutoffReq.Op != protocol.GuestOpRetireCutoff || retireCutoffReq.ExpectedBootID != "" {
		t.Fatalf("retire-cutoff must omit ExpectedBootID: %+v", retireCutoffReq)
	}
	rec, ok, _, _ := store.Lookup(o)
	if !ok || rec.Phase != journal.PhaseRetired || !rec.GuestRetired || !rec.HostCutoffConfirmed {
		t.Fatalf("unexpected final cutoff record: %+v", rec)
	}
}

func TestStartupCutoffProbeTimeoutBlocksStatusUntilRecoverCompletes(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))
	stateDir := t.TempDir()
	store, err := journal.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	o := mkOwner("sbx-startup", 1)
	nat := testNative()
	rec := journal.Record{
		Version: journal.Version, Owner: o, Sandbox: protocol.SandboxIdentity{UID: o.SandboxUID},
		SpecGeneration: 1,
		Network:        protocol.NetworkAttachment{IP: "10.200.0.2", Gateway: "10.200.0.1", PrivateCIDR: "10.200.0.0/30", HostVeth: "veth0"},
		Plan:           protocol.Plan{SourceRevision: src.Revision(), Mounts: []protocol.WorkspaceMount{{Claim: "pvc-a", SubPath: "dir", MountPath: "/workspace/a", ReadOnly: false}}},
		Sources:        []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 10}, Type: 1, Handle: "orig"}},
		Phase:          journal.PhaseRegistered,
		Native:         nat,
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	rec.Phase = journal.PhasePublishing
	rec.Endpoint = &journal.Endpoint{NS: journal.NSIdentity{Boot: "host-boot-1", File: journal.FileIdentity{Dev: 4, Ino: 4026532200}, Cookie: 77}, Gateway: "192.168.255.254", GuestIP: nat.GuestIP, IfIndex: 9, Sources: []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 10}, Type: 1, Handle: "orig"}}}
	rec.GuestBootID = "boot-guest-1"
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	rec.ApplyIntent = true
	rec.Phase = journal.PhaseActive
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}

	drv := newFakeDriver(t)
	// Simulate source changed AND slow startup probe timing out before returning.
	unblock := make(chan struct{})
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		<-unblock
		return []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 999}, Type: 1, Handle: "replaced"}}, nil
	}
	pub, err := New(store, drv, src, Options{StartupProbeTimeout: 25 * time.Millisecond, RetryInitial: 10 * time.Millisecond, RetryMax: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = pub.Close(ctx)
	}()

	// Immediately after New() returns, /status MUST report 503 with PendingRevocationCutoffs == 1.
	w := doJSON(pub, http.MethodGet, protocol.StatusPath, nil, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status while pending cutoff = %d, want 503", w.Code)
	}
	var st protocol.StatusResponse
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	if st.Ready || st.PendingRevocationCutoffs != 1 || st.SourceRevision != src.Revision() {
		t.Fatalf("unexpected 503 status body: %+v", st)
	}
	// New SET_BINDING must be blocked with 503 while cutoffs pending.
	if w2 := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, mkOwner("sbx-other", 1), src, nil, false), nil); w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("SET_BINDING during pending cutoff = %d, want 503", w2.Code)
	}

	close(unblock)
	recCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pub.Recover(recCtx)

	wReady := doJSON(pub, http.MethodGet, protocol.StatusPath, nil, nil)
	if wReady.Code != http.StatusOK {
		t.Fatalf("status after Recover = %d (%s), want 200", wReady.Code, wReady.Body.String())
	}
	gotRec, _, _, _ := store.Lookup(o)
	if !gotRec.SourceRevoked || !gotRec.HostCutoffConfirmed {
		t.Fatalf("expected startup revoked record to be fenced, got %+v", gotRec)
	}
}

func TestRemoveBindingCancelsInFlightActivation(t *testing.T) {
	t.Parallel()
	pub, _, drv, src := makeTestSetup(t, Options{ActivationTimeout: 5 * time.Second, TeardownTimeout: 5 * time.Second})
	o := mkOwner("sbx-race", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING: %d", w.Code)
	}
	inApply := make(chan struct{})
	drv.callGuestFn = func(ctx context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		switch req.Op {
		case protocol.GuestOpObserve:
			return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-1"}, nil
		case protocol.GuestOpApply:
			close(inApply)
			<-ctx.Done()
			return protocol.GuestResponse{}, ctx.Err()
		case protocol.GuestOpRetire, protocol.GuestOpRetireCutoff:
			return protocol.GuestResponse{State: protocol.GuestStateRetired, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-1"}, nil
		default:
			return protocol.GuestResponse{}, slot.ErrGuestRejected
		}
	}

	actDone := make(chan int, 1)
	go func() {
		actDone <- doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil).Code
	}()
	<-inApply
	rmResp := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil)
	if rmResp.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING during in-flight activation = %d (%s), want 200", rmResp.Code, rmResp.Body.String())
	}
	if code := <-actDone; code == http.StatusOK {
		t.Fatalf("canceled activation should not return 200")
	}
}

func saveActiveRecord(t *testing.T, store *journal.Store, src protocol.SourceConfig, o protocol.Owner, cookie uint64) journal.Record {
	t.Helper()
	nat := testNative()
	rec := journal.Record{
		Version: journal.Version, Owner: o, Sandbox: protocol.SandboxIdentity{UID: o.SandboxUID},
		SpecGeneration: 1,
		Network:        protocol.NetworkAttachment{IP: "10.200.0.2", Gateway: "10.200.0.1", PrivateCIDR: "10.200.0.0/30", HostVeth: "veth0"},
		Plan:           protocol.Plan{SourceRevision: src.Revision(), Mounts: []protocol.WorkspaceMount{{Claim: "pvc-a", SubPath: "dir", MountPath: "/workspace/a", ReadOnly: false}}},
		Sources:        []journal.SourceIdentity{{File: journal.FileIdentity{Dev: 1, Ino: 10}, Type: 1, Handle: "deadbeef"}},
		Phase:          journal.PhaseRegistered, Native: nat,
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	rec.Phase, rec.GuestBootID = journal.PhasePublishing, "boot-guest-1"
	rec.Endpoint = &journal.Endpoint{
		NS:      journal.NSIdentity{Boot: "host-boot-1", File: journal.FileIdentity{Dev: 4, Ino: 4026532200}, Cookie: cookie},
		Gateway: "192.168.255.254", GuestIP: nat.GuestIP, IfIndex: 9, Sources: slices.Clone(rec.Sources),
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	rec.ApplyIntent, rec.Phase = true, journal.PhaseActive
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestRecoverObserveBootIDMismatchFencesAndRetriesTransientStart(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))

	// Case 1: Restart observes changed guest bootId -> fences without reopening export.
	store1, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o1 := mkOwner("sbx-reboot", 1)
	saveActiveRecord(t, store1, src, o1, 77)
	drv1 := newFakeDriver(t)
	drv1.guestState, drv1.guestBootID = protocol.GuestStateReady, "boot-guest-REBOOTED"
	started := false
	drv1.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		started = true
		return &fakeWorker{}, nil
	}
	pub1, err := New(store1, drv1, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub1.Close(context.Background()) }()
	pub1.Recover(context.Background())
	if started {
		t.Fatal("restoreOwner must NOT reopen export when guest bootId changed")
	}
	r1, _, _, _ := store1.Lookup(o1)
	if !r1.SourceRevoked || !r1.HostCutoffConfirmed {
		t.Fatalf("expected bootId mismatch during Recover to revoke and confirm cutoff, got %+v", r1)
	}

	// Case 2: Transient StartServer failure is retried by Recover until restored.
	store2, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o2 := mkOwner("sbx-retry", 1)
	saveActiveRecord(t, store2, src, o2, 77)
	drv2 := newFakeDriver(t)
	drv2.guestState = protocol.GuestStateReady
	attempts := 0
	drv2.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("transient worker error")
		}
		return &fakeWorker{}, nil
	}
	pub2, err := New(store2, drv2, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub2.Close(context.Background()) }()
	recCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pub2.Recover(recCtx)
	if attempts < 2 || !pub2.workerAlive(o2) {
		t.Fatalf("expected Recover to retry transient StartServer failure (attempts=%d alive=%v)", attempts, pub2.workerAlive(o2))
	}
}

func TestFirstHandshakeRequirementsAndExistingEndpointConflicts(t *testing.T) {
	t.Parallel()
	// First handshake must require CutoffRetirement && valid BootID.
	pub, store, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-hs", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING: %d", w.Code)
	}
	drv.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: false, BootID: ""}, nil
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code == http.StatusOK {
		t.Fatal("expected observe without cutoffRetirement/bootId to fail")
	}
	rec, _, _, _ := store.Lookup(o)
	if rec.Endpoint != nil || rec.GuestBootID != "" {
		t.Fatalf("expected no endpoint/bootId recorded on failed handshake, got %+v", rec)
	}

	// Existing endpoint: ProbeSlot ErrConflict triggers ModeRevoke cutoff (not just stopWorker).
	pub2, store2, drv2, src2 := makeTestSetup(t, Options{})
	o2 := mkOwner("sbx-conflict", 1)
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o2, src2, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o2, src2, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv2.probeFn = func(context.Context, *os.File, journal.Record) (slot.ProbeResult, error) {
		return slot.ProbeResult{}, protocol.ErrConflict
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o2, src2, testNative(), false), nil); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on ProbeSlot conflict, got %d", w.Code)
	}
	r2, _, _, _ := store2.Lookup(o2)
	if !r2.SourceRevoked || !r2.HostCutoffConfirmed {
		t.Fatalf("expected existing endpoint ProbeSlot conflict to fence host, got %+v", r2)
	}

	// Existing endpoint: CallGuest(observe) error with changed BootID triggers ModeRevoke cutoff.
	pub3, store3, drv3, src3 := makeTestSetup(t, Options{})
	o3 := mkOwner("sbx-obs-err", 1)
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o3, src3, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src3, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv3.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, BootID: "boot-NEW", Error: "err"}, slot.ErrGuestRejected
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src3, testNative(), false), nil); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on observe error bootId mismatch, got %d", w.Code)
	}
	r3, _, _, _ := store3.Lookup(o3)
	if !r3.SourceRevoked || !r3.HostCutoffConfirmed {
		t.Fatalf("expected observe error bootId mismatch to fence host, got %+v", r3)
	}
}

func TestRetainedNetNSFallbackMandatoryCutoffAndJournalFaultEmergencyTeardown(t *testing.T) {
	t.Parallel()
	// 1. Retained netns FD fallback when host netns path is unlinked before teardown.
	pub, _, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-unlinked", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if err := os.Remove(drv.nsFile); err != nil {
		t.Fatal(err)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING with unlinked host netns = %d (%s), want 200 via retained FD", w.Code, w.Body.String())
	}

	// 2. Mandatory cutoff (CutoffIntent=true) must NOT block on hung VerifySources.
	store2, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o2 := mkOwner("sbx-hung-pvc", 1)
	r2 := saveActiveRecord(t, store2, src, o2, 77)
	r2.Phase, r2.CutoffIntent = journal.PhaseRetiring, true
	if err := store2.Save(r2); err != nil {
		t.Fatal(err)
	}
	drv2 := newFakeDriver(t)
	drv2.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		t.Error("VerifySources must not be called when CutoffIntent is already set")
		return nil, errors.New("unexpected call")
	}
	pub2, err := New(store2, drv2, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub2.Close(context.Background()) }()
	if err := pub2.cutoffOwner(context.Background(), o2); err != nil {
		t.Fatalf("cutoffOwner with CutoffIntent=true failed: %v", err)
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o2, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING with CutoffIntent=true = %d (%s), want 200", w.Code, w.Body.String())
	}

	// 3. Journal write fault during REMOVE_BINDING still executes emergency ModeRevoke on initial call & retry.
	stateDir := t.TempDir()
	store3, err := journal.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	drv3 := newFakeDriver(t)
	pub3, err := New(store3, drv3, src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Chmod(stateDir, 0o700)
		_ = pub3.Close(context.Background())
	}()
	o3 := mkOwner("sbx-jfault", 1)
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o3, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if err := os.Chmod(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o3, src, nil, false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on journal write fault, got %d", w.Code)
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o3, src, nil, false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on retry under latched fault, got %d", w.Code)
	}
	drv3.mu.Lock()
	revokes := 0
	for _, m := range drv3.teardownModes {
		if m == slot.ModeRevoke {
			revokes++
		}
	}
	drv3.mu.Unlock()
	if revokes < 2 {
		t.Fatalf("expected emergency ModeRevoke teardown on both faulted retire and retry, got %v", drv3.teardownModes)
	}
}

func TestCloseWaitsForSetBindingAndRetainsUnexitedWorker(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))

	// 1. Close waits for in-flight SET_BINDING before closing driver/store.
	store1, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	drv1 := newFakeDriver(t)
	inVerify, releaseVerify := make(chan struct{}), make(chan struct{})
	drv1.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		close(inVerify)
		<-releaseVerify
		return slices.Clone(drv1.sources), nil
	}
	pub1, err := New(store1, drv1, src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	sbDone := make(chan int, 1)
	go func() {
		sbDone <- doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, mkOwner("sbx-close", 1), src, nil, false), nil).Code
	}()
	<-inVerify
	closeDone := make(chan error, 1)
	go func() {
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		closeDone <- pub1.Close(ctx)
	}()
	time.Sleep(25 * time.Millisecond)
	drv1.mu.Lock()
	closedEarly := drv1.closed
	drv1.mu.Unlock()
	if closedEarly {
		t.Fatal("Close closed driver while SET_BINDING was still in flight")
	}
	close(releaseVerify)
	<-sbDone
	if err := <-closeDone; err != nil {
		t.Fatalf("Close after SET_BINDING failed: %v", err)
	}

	// 2. Close retains unexited worker and keeps journal flock held until worker exits.
	dir2 := t.TempDir()
	store2, err := journal.Open(dir2)
	if err != nil {
		t.Fatal(err)
	}
	drv2 := newFakeDriver(t)
	allowExit := false
	var wMu sync.Mutex
	stuckWorker := &fakeWorker{}
	stuckWorker.stopFn = func(context.Context) error {
		wMu.Lock()
		ok := allowExit
		wMu.Unlock()
		if !ok {
			return context.DeadlineExceeded
		}
		stuckWorker.markExited()
		return nil
	}
	drv2.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		return stuckWorker, nil
	}
	pub2, err := New(store2, drv2, src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	o2 := mkOwner("sbx-stuck", 1)
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o2, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o2, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if err := pub2.Close(context.Background()); err == nil {
		t.Fatal("expected Close to return error while worker failed to exit")
	}
	if _, err := journal.Open(dir2); err == nil {
		t.Fatal("expected journal flock to remain held while worker is still unexited")
	}
	wMu.Lock()
	allowExit = true
	wMu.Unlock()
	if err := pub2.Close(context.Background()); err != nil {
		t.Fatalf("second Close after worker exits failed: %v", err)
	}
	sReopen, err := journal.Open(dir2)
	if err != nil {
		t.Fatalf("expected journal flock released after worker exited: %v", err)
	}
	_ = sReopen.Close()
}

func TestKickCutoffDoesNotLoseConcurrentPendingOwner(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))
	store, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oA, oB := mkOwner("sbx-a", 1), mkOwner("sbx-b", 1)
	rA := saveActiveRecord(t, store, src, oA, 77)
	rA.Phase, rA.CutoffIntent = journal.PhaseRetiring, true
	if err := store.Save(rA); err != nil {
		t.Fatal(err)
	}
	rB := saveActiveRecord(t, store, src, oB, 88)
	rB.Phase, rB.CutoffIntent = journal.PhaseRetiring, true
	if err := store.Save(rB); err != nil {
		t.Fatal(err)
	}
	drv := newFakeDriver(t)
	inA, doneA := make(chan struct{}), make(chan struct{})
	var once sync.Once
	drv.teardownFn = func(_ context.Context, _ *os.File, r journal.Record, _ string) error {
		if r.Owner == oA {
			once.Do(func() { close(inA); <-doneA })
		}
		return nil
	}
	pub, err := New(store, drv, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub.Close(context.Background()) }()
	// Clear oB first so only oA is pending when kickCutoff starts.
	pub.setCutoff(oB, false)
	pub.kickCutoff()
	<-inA
	// While reconcileCutoffs is active on oA, add oB and call kickCutoff (which sees cutoffActive==true).
	pub.setCutoff(oB, true)
	pub.kickCutoff()
	close(doneA)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if w := doJSON(pub, http.MethodGet, protocol.StatusPath, nil, nil); w.Code == http.StatusOK {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("kickCutoff lost concurrent pending cutoff for oB; /status stuck at 503")
}

func TestRound2RetiringRestartStalledVerifyAndPeerMismatchCutoffs(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))

	// 1. Crashed normal REMOVE_BINDING (PhaseRetiring without cutoff flags) MUST remain pending in New() and be fenced in Recover().
	store1, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o1 := mkOwner("sbx-retiring-crash", 1)
	r1 := saveActiveRecord(t, store1, src, o1, 77)
	r1.Phase = journal.PhaseRetiring
	if err := store1.Save(r1); err != nil {
		t.Fatal(err)
	}
	drv1 := newFakeDriver(t)
	pub1, err := New(store1, drv1, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub1.Close(context.Background()) }()
	if w := doJSON(pub1, http.MethodGet, protocol.StatusPath, nil, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /status 503 for crashed PhaseRetiring owner, got %d (%s)", w.Code, w.Body.String())
	}
	pub1.Recover(context.Background())
	if w := doJSON(pub1, http.MethodGet, protocol.StatusPath, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("expected /status 200 after Recover fenced PhaseRetiring owner, got %d (%s)", w.Code, w.Body.String())
	}
	got1, _, _, _ := store1.Lookup(o1)
	if !got1.SourceRevoked || !got1.HostCutoffConfirmed {
		t.Fatalf("expected crashed PhaseRetiring record fenced, got %+v", got1)
	}

	// 2. Stalled VerifySources during REMOVE_BINDING times out promptly and executes host-first ModeRevoke.
	pub2, store2, drv2, src2 := makeTestSetup(t, Options{StartupProbeTimeout: 30 * time.Millisecond, TeardownTimeout: 2 * time.Second})
	o2 := mkOwner("sbx-stall-rm", 1)
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o2, src2, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o2, src2, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	unblock := make(chan struct{})
	defer close(unblock)
	drv2.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		<-unblock
		return nil, errors.New("stalled")
	}
	start := time.Now()
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o2, src2, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING with stalled VerifySources = %d (%s), want 200 via bounded cutoff", w.Code, w.Body.String())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("REMOVE_BINDING took too long (%v) on stalled VerifySources", time.Since(start))
	}
	got2, _, _, _ := store2.Lookup(o2)
	if !got2.SourceRevoked || !got2.HostCutoffConfirmed || got2.Phase != journal.PhaseRetired {
		t.Fatalf("expected stalled REMOVE_BINDING to revoke and retire, got %+v", got2)
	}

	// 3. ErrGuestPeerMismatch (with empty BootID) on existing endpoint triggers ModeRevoke cutoff in syncEndpoint & restoreOwner.
	pub3, store3, drv3, src3 := makeTestSetup(t, Options{})
	o3 := mkOwner("sbx-peer-mismatch", 1)
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o3, src3, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src3, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv3.callGuestFn = func(context.Context, protocol.Owner, protocol.NativeAttachment, protocol.GuestRequest, string) (protocol.GuestResponse, error) {
		return protocol.GuestResponse{}, slot.ErrGuestPeerMismatch
	}
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src3, testNative(), false), nil); w.Code == http.StatusOK {
		t.Fatal("expected ErrGuestPeerMismatch on existing endpoint to fail")
	}
	got3, _, _, _ := store3.Lookup(o3)
	if !got3.SourceRevoked || !got3.HostCutoffConfirmed {
		t.Fatalf("expected ErrGuestPeerMismatch to trigger ModeRevoke cutoff, got %+v", got3)
	}
}

func TestCanceledSourceProbeDoesNotRevokeHealthyWorkspace(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))

	// 1. Canceling replayed runtime-ready HTTP request during VerifySources keeps workspace Active.
	pub1, store1, drv1, _ := makeTestSetup(t, Options{StartupProbeTimeout: 2 * time.Second, ActivationTimeout: 5 * time.Second})
	o1 := mkOwner("sbx-cancel-act", 1)
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o1, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	inVerify1, release1 := make(chan struct{}), make(chan struct{})
	defer close(release1)
	drv1.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		close(inVerify1)
		<-release1
		return slices.Clone(drv1.sources), nil
	}
	reqCtx, cancelReq := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, protocol.ActionsPath, bytes.NewReader(mkAction(protocol.OpLifecycleHook, o1, src, testNative(), false))).WithContext(reqCtx)
	w1 := httptest.NewRecorder()
	done1 := make(chan struct{})
	go func() { pub1.ServeHTTP(w1, req); close(done1) }()
	<-inVerify1
	cancelReq()
	<-done1
	if w1.Code != http.StatusServiceUnavailable {
		t.Fatalf("canceled replay = %d, want 503", w1.Code)
	}
	got1, _, _, _ := store1.Lookup(o1)
	if got1.Phase != journal.PhaseActive || got1.SourceRevoked || got1.HostCutoffConfirmed || !pub1.workerAlive(o1) {
		t.Fatalf("canceled runtime-ready replay must not revoke healthy workspace: rec=%+v alive=%v", got1, pub1.workerAlive(o1))
	}

	// 2. Independent probe timeout during runtime-ready replay returns 503 without permanently revoking,
	// while a real VerifySources drift error still triggers ModeRevoke.
	pub1b, store1b, drv1b, _ := makeTestSetup(t, Options{StartupProbeTimeout: 25 * time.Millisecond, ActivationTimeout: 2 * time.Second})
	o1b := mkOwner("sbx-timeout-act", 1)
	if w := doJSON(pub1b, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o1b, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub1b, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1b, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	release1b, verify1bDone := make(chan struct{}), make(chan struct{})
	drv1b.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		<-release1b
		defer close(verify1bDone)
		return slices.Clone(drv1b.sources), nil
	}
	if w := doJSON(pub1b, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1b, src, testNative(), false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("probe timeout replay = %d, want 503", w.Code)
	}
	got1b, _, _, _ := store1b.Lookup(o1b)
	if got1b.Phase != journal.PhaseActive || got1b.SourceRevoked || got1b.HostCutoffConfirmed {
		t.Fatalf("probe timeout during replay must not permanently revoke: %+v", got1b)
	}
	close(release1b)
	<-verify1bDone
	drv1b.mu.Lock()
	drv1b.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) { return nil, slot.ErrSourceRevoked }
	drv1b.mu.Unlock()
	if w := doJSON(pub1b, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1b, src, testNative(), false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("real drift replay = %d, want 503", w.Code)
	}
	got1b, _, _, _ = store1b.Lookup(o1b)
	if !got1b.SourceRevoked || !got1b.HostCutoffConfirmed {
		t.Fatalf("real VerifySources error must revoke and confirm cutoff: %+v", got1b)
	}

	// 3. Canceling Recover(ctx) during restoreOwner VerifySources keeps workspace Active.
	store2, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o2 := mkOwner("sbx-cancel-rec", 1)
	saveActiveRecord(t, store2, src, o2, 77)
	drv2 := newFakeDriver(t)
	drv2.guestState = protocol.GuestStateReady
	pub2, err := New(store2, drv2, src, Options{StartupProbeTimeout: 2 * time.Second, RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	inVerify2, release2 := make(chan struct{}), make(chan struct{})
	defer func() {
		close(release2)
		_ = pub2.Close(context.Background())
	}()
	drv2.mu.Lock()
	drv2.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		close(inVerify2)
		<-release2
		return slices.Clone(drv2.sources), nil
	}
	drv2.mu.Unlock()
	recCtx, cancelRec := context.WithCancel(context.Background())
	recDone := make(chan struct{})
	go func() { pub2.Recover(recCtx); close(recDone) }()
	<-inVerify2
	cancelRec()
	<-recDone
	got2, _, _, _ := store2.Lookup(o2)
	if got2.Phase != journal.PhaseActive || got2.SourceRevoked || got2.HostCutoffConfirmed {
		t.Fatalf("canceled Recover must not revoke healthy workspace: %+v", got2)
	}
}

func TestGuestQuarantinedOrRetiredWithErrorTriggersHostCutoff(t *testing.T) {
	t.Parallel()
	src, _ := protocol.DecodeSources([]byte(`[{"claim":"pvc-a","readOnly":false}]`))

	// 1. Online runtime-ready replay: observe returns state="quarantined" with matching bootId + ErrGuestRejected.
	pub1, store1, drv1, _ := makeTestSetup(t, Options{})
	o1 := mkOwner("sbx-quar-online", 1)
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o1, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv1.mu.Lock()
	drv1.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		return protocol.GuestResponse{State: protocol.GuestStateQuarantined, Owner: req.Owner, BootID: "boot-guest-1", Error: "mount verify failed"}, slot.ErrGuestRejected
	}
	drv1.mu.Unlock()
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1, src, testNative(), false), nil); w.Code != http.StatusConflict {
		t.Fatalf("online quarantined observe = %d, want 409", w.Code)
	}
	r1, _, _, _ := store1.Lookup(o1)
	if !r1.SourceRevoked || !r1.HostCutoffConfirmed || pub1.workerAlive(o1) {
		t.Fatalf("expected online quarantined observe to fence host and stop worker: rec=%+v alive=%v", r1, pub1.workerAlive(o1))
	}

	// 2. Restart recovery (restoreOwner): observe returns state="quarantined" with matching bootId + ErrGuestRejected.
	store2, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o2 := mkOwner("sbx-quar-rec", 1)
	saveActiveRecord(t, store2, src, o2, 77)
	drv2 := newFakeDriver(t)
	started := false
	drv2.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		started = true
		return &fakeWorker{}, nil
	}
	drv2.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		return protocol.GuestResponse{State: protocol.GuestStateQuarantined, Owner: req.Owner, BootID: "boot-guest-1", Error: "mount verify failed"}, slot.ErrGuestRejected
	}
	pub2, err := New(store2, drv2, src, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub2.Close(context.Background()) }()
	pub2.Recover(context.Background())
	if started {
		t.Fatal("restoreOwner must not start NFS server when guest observe reports quarantined")
	}
	r2, _, _, _ := store2.Lookup(o2)
	if !r2.SourceRevoked || !r2.HostCutoffConfirmed {
		t.Fatalf("expected restart quarantined observe to confirm ModeRevoke cutoff, got %+v", r2)
	}

	// 3. GuestOpApply returning state="retired" with matching bootId + ErrGuestRejected triggers ModeRevoke.
	pub3, store3, drv3, _ := makeTestSetup(t, Options{})
	o3 := mkOwner("sbx-apply-ret", 1)
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o3, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv3.mu.Lock()
	drv3.callGuestFn = func(_ context.Context, _ protocol.Owner, _ protocol.NativeAttachment, req protocol.GuestRequest, _ string) (protocol.GuestResponse, error) {
		if req.Op == protocol.GuestOpObserve {
			return protocol.GuestResponse{State: protocol.GuestStateAbsent, Owner: req.Owner, CutoffRetirement: true, BootID: "boot-guest-1"}, nil
		}
		return protocol.GuestResponse{State: protocol.GuestStateRetired, Owner: req.Owner, BootID: "boot-guest-1", Error: "already retired"}, slot.ErrGuestRejected
	}
	drv3.mu.Unlock()
	if w := doJSON(pub3, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o3, src, testNative(), false), nil); w.Code != http.StatusConflict {
		t.Fatalf("apply retired response = %d, want 409", w.Code)
	}
	r3, _, _, _ := store3.Lookup(o3)
	if !r3.SourceRevoked || !r3.HostCutoffConfirmed {
		t.Fatalf("expected apply retired response to confirm ModeRevoke cutoff, got %+v", r3)
	}
}

func TestSetBindingTimeoutDoesNotPersistOrBlockRemoveBinding(t *testing.T) {
	t.Parallel()
	pub, store, drv, src := makeTestSetup(t, Options{ActivationTimeout: 30 * time.Millisecond, TeardownTimeout: 2 * time.Second})
	o := mkOwner("sbx-sb-timeout", 1)

	// Block VerifySources on a channel barrier so REMOVE_BINDING and ActivationTimeout
	// are deterministically proven to complete while VerifySources is still hung.
	inVerify, release1, verify1Done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	drv.mu.Lock()
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		close(inVerify)
		<-release1
		defer close(verify1Done)
		return slices.Clone(drv.sources), nil
	}
	drv.mu.Unlock()

	sbCode := make(chan int, 1)
	go func() {
		sbCode <- doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil).Code
	}()
	<-inVerify

	// Concurrent REMOVE_BINDING for the same UID must complete while SET_BINDING's VerifySources is still blocked.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("concurrent REMOVE_BINDING = %d (%s), want 200", w.Code, w.Body.String())
	}
	if code := <-sbCode; code != http.StatusServiceUnavailable {
		t.Fatalf("timed-out SET_BINDING = %d, want 503", code)
	}
	close(release1)
	<-verify1Done

	// Verify a fresh owner whose SET_BINDING times out (with no REMOVE_BINDING) leaves NO PhaseRegistered record,
	// both immediately on 503 and after the slow VerifySources eventually returns.
	o2 := mkOwner("sbx-sb-nopersist", 1)
	release2, verify2Done := make(chan struct{}), make(chan struct{})
	drv.mu.Lock()
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		<-release2
		defer close(verify2Done)
		return slices.Clone(drv.sources), nil
	}
	drv.mu.Unlock()
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o2, src, nil, false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("timed-out SET_BINDING (no concurrent remove) = %d, want 503", w.Code)
	}
	if rec, found, _, err := store.Lookup(o2); err != nil || found {
		t.Fatalf("timed-out SET_BINDING must not persist registered record: found=%v rec=%+v err=%v", found, rec, err)
	}
	close(release2)
	<-verify2Done
	if rec, found, _, err := store.Lookup(o2); err != nil || found {
		t.Fatalf("timed-out SET_BINDING must not persist registered record after late probe return: found=%v rec=%+v err=%v", found, rec, err)
	}
}

func TestTransientSourceErrorDoesNotRevokeWorkspace(t *testing.T) {
	t.Parallel()
	pub, store, drv, src := makeTestSetup(t, Options{})
	o := mkOwner("sbx-emfile", 1)
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv.mu.Lock()
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) { return nil, syscall.EMFILE }
	drv.mu.Unlock()

	// Transient EMFILE on runtime-ready replay and SET_BINDING replay must return 503 without revoking.
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("runtime-ready replay on EMFILE = %d, want 503", w.Code)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("SET_BINDING replay on EMFILE = %d, want 503", w.Code)
	}
	rec, _, _, _ := store.Lookup(o)
	if rec.Phase != journal.PhaseActive || rec.SourceRevoked || rec.HostCutoffConfirmed || !pub.workerAlive(o) {
		t.Fatalf("transient EMFILE must not revoke active workspace: rec=%+v alive=%v", rec, pub.workerAlive(o))
	}

	// Next healthy replay succeeds 200.
	drv.mu.Lock()
	drv.verifyFn = nil
	drv.mu.Unlock()
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatalf("healthy runtime-ready replay after EMFILE = %d (%s), want 200", w.Code, w.Body.String())
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("healthy SET_BINDING replay after EMFILE = %d (%s), want 200", w.Code, w.Body.String())
	}

	// On REMOVE_BINDING, even transient EMFILE still fails closed to host-first ModeRevoke.
	drv.mu.Lock()
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) { return nil, syscall.EMFILE }
	drv.mu.Unlock()
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpRemoveBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("REMOVE_BINDING on EMFILE = %d (%s), want 200 via fail-closed cutoff", w.Code, w.Body.String())
	}
	rec, _, _, _ = store.Lookup(o)
	if !rec.SourceRevoked || !rec.HostCutoffConfirmed || rec.Phase != journal.PhaseRetired {
		t.Fatalf("expected REMOVE_BINDING on EMFILE to fail closed via ModeRevoke: %+v", rec)
	}
}

func TestUnexpectedWorkerExitAutoRecoversOrRevokesOnDrift(t *testing.T) {
	t.Parallel()
	// Case 1: Unexpected worker crash auto-recovers via restoreOwner -> StartServer.
	pub1, store1, drv1, src := makeTestSetup(t, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	o1 := mkOwner("sbx-crash-ok", 1)
	var starts1 atomic.Int32
	restarted := make(chan struct{})
	var w1 *fakeWorker
	drv1.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		n := starts1.Add(1)
		w := &fakeWorker{}
		if n == 1 {
			w1 = w
		} else if n == 2 {
			close(restarted)
		}
		return w, nil
	}
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o1, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub1, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o1, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	// Simulate unexpected worker exit (e.g. rpc.mountd crash).
	w1.markExited()
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected publisher to auto-restart crashed worker (starts=%d)", starts1.Load())
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && !pub1.workerAlive(o1) {
		time.Sleep(5 * time.Millisecond)
	}
	if !pub1.workerAlive(o1) {
		t.Fatal("expected auto-restarted worker to be alive")
	}
	r1, _, _, _ := store1.Lookup(o1)
	if r1.Phase != journal.PhaseActive || r1.SourceRevoked {
		t.Fatalf("expected auto-recovered workspace to stay Active: %+v", r1)
	}

	// Case 2: Unexpected worker exit when sources drifted triggers ModeRevoke cutoff (no restart).
	pub2, store2, drv2, _ := makeTestSetup(t, Options{RetryInitial: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	o2 := mkOwner("sbx-crash-drift", 1)
	var starts2 atomic.Int32
	var w2 *fakeWorker
	drv2.startServerFn = func(context.Context, *os.File, journal.Record) (slot.WorkerHandle, error) {
		starts2.Add(1)
		w2 = &fakeWorker{}
		return w2, nil
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o2, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doJSON(pub2, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpLifecycleHook, o2, src, testNative(), false), nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	drv2.mu.Lock()
	drv2.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) { return nil, os.ErrNotExist }
	drv2.mu.Unlock()
	w2.markExited()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r2, _, _, _ := store2.Lookup(o2)
		if r2.SourceRevoked && r2.HostCutoffConfirmed {
			if starts2.Load() != 1 {
				t.Fatalf("expected no restart after drift on worker exit, starts=%d", starts2.Load())
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	r2, _, _, _ := store2.Lookup(o2)
	t.Fatalf("expected ModeRevoke cutoff after worker exit with drifted sources, got %+v", r2)
}

func TestVerifySourcesSingleflightDeduplicatesTimedOutRetries(t *testing.T) {
	t.Parallel()
	pub, _, drv, src := makeTestSetup(t, Options{ActivationTimeout: 25 * time.Millisecond})
	o := mkOwner("sbx-sf", 1)

	var calls atomic.Int32
	release, done1 := make(chan struct{}), make(chan struct{})
	drv.mu.Lock()
	drv.verifyFn = func(protocol.Plan) ([]journal.SourceIdentity, error) {
		if calls.Add(1) == 1 {
			<-release
			close(done1)
		}
		return slices.Clone(drv.sources), nil
	}
	drv.mu.Unlock()

	for i := range 3 {
		if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("retry %d = %d, want 503", i, w.Code)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("3 consecutive timed-out SET_BINDING retries invoked VerifySources %d times, want 1", got)
	}
	close(release)
	<-done1
	// Wait for runSourceProbe defer cleanup to remove the singleflight entry, then verify a fresh probe runs.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		pub.mu.Lock()
		empty := len(pub.probes) == 0
		pub.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if w := doJSON(pub, http.MethodPost, protocol.ActionsPath, mkAction(protocol.OpSetBinding, o, src, nil, false), nil); w.Code != http.StatusOK {
		t.Fatalf("SET_BINDING after singleflight probe completed = %d (%s), want 200", w.Code, w.Body.String())
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected exactly 2 total VerifySources calls after probe completion, got %d", got)
	}
}
