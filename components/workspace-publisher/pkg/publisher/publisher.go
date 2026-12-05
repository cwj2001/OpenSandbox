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

package publisher

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/slot"
)

var (
	errSourceRevoked, errCutoffsPending = errors.New("workspace source authorization revoked; owner remains fenced"), errors.New("workspace revocation cutoff pending; publication is blocked")
	errProbeTimeout, errUnsupportedOp   = errors.New("workspace source probe timed out"), errors.New("unsupported workspace Actions v2 operation")
)

type Options struct {
	ActivationTimeout, TeardownTimeout, StartupProbeTimeout, RetryInitial, RetryMax time.Duration
}
type uidLock struct {
	ch   chan struct{}
	refs int
}
type sourceProbe struct {
	done chan struct{}
	ids  []journal.SourceIdentity
	err  error
}
type Publisher struct {
	instanceID                          string
	sources                             protocol.SourceConfig
	store                               *journal.Store
	driver                              slot.Driver
	opts                                Options
	baseCtx                             context.Context
	baseCancel                          context.CancelFunc
	wg                                  sync.WaitGroup
	mu                                  sync.Mutex
	closed, cutoffActive, restoreActive bool
	workers                             map[protocol.Owner]slot.WorkerHandle
	netns                               map[protocol.Owner]*os.File
	cancels                             map[protocol.Owner]context.CancelFunc
	retiring                            map[protocol.Owner]int
	pendingCutoffs, pendingRestores     map[protocol.Owner]bool
	uidLocks                            map[string]*uidLock
	probes                              map[string]*sourceProbe
	probeSem                            chan struct{}
}

func New(store *journal.Store, driver slot.Driver, sources protocol.SourceConfig, opts Options) (*Publisher, error) {
	if store == nil || driver == nil {
		return nil, errors.New("store and driver are required")
	}
	recs, err := store.List()
	if err != nil {
		return nil, err
	}
	opts.ActivationTimeout, opts.TeardownTimeout = cmp.Or(opts.ActivationTimeout, 60*time.Second), cmp.Or(opts.TeardownTimeout, 25*time.Second)
	opts.StartupProbeTimeout, opts.RetryInitial = cmp.Or(opts.StartupProbeTimeout, 5*time.Second), cmp.Or(opts.RetryInitial, 500*time.Millisecond)
	opts.RetryMax = max(cmp.Or(opts.RetryMax, 5*time.Second), opts.RetryInitial)
	baseCtx, baseCancel := context.WithCancel(context.Background())
	var id [8]byte
	_, _ = rand.Read(id[:])
	p := &Publisher{
		instanceID: fmt.Sprintf("ws-%d-%x", os.Getpid(), id), sources: sources, store: store, driver: driver, opts: opts,
		baseCtx: baseCtx, baseCancel: baseCancel, workers: map[protocol.Owner]slot.WorkerHandle{}, netns: map[protocol.Owner]*os.File{}, cancels: map[protocol.Owner]context.CancelFunc{},
		retiring: map[protocol.Owner]int{}, pendingCutoffs: map[protocol.Owner]bool{}, pendingRestores: map[protocol.Owner]bool{},
		uidLocks: map[string]*uidLock{}, probes: map[string]*sourceProbe{}, probeSem: make(chan struct{}, 16),
	}
	var toProbe []journal.Record
	for _, r := range recs {
		if r.Phase != journal.PhaseRetired && !r.HostCutoffConfirmed {
			p.pendingCutoffs[r.Owner] = true
			if r.Phase != journal.PhaseRetiring && !r.SourceRevoked && !r.CutoffIntent && r.Plan.Authorize(p.sources) == nil {
				toProbe = append(toProbe, r)
			}
		}
	}
	ch, t := make(chan protocol.Owner, len(toProbe)), time.NewTimer(p.opts.StartupProbeTimeout)
	defer t.Stop()
	for _, rec := range toProbe {
		p.wg.Go(func() { ch <- map[bool]protocol.Owner{p.checkSources(p.baseCtx, rec) == nil: rec.Owner}[true] })
	}
	for range toProbe {
		select {
		case o := <-ch:
			delete(p.pendingCutoffs, o)
		case <-t.C:
			return p, nil
		}
	}
	return p, nil
}
func (p *Publisher) Close(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	p.baseCancel()
	for _, c := range p.cancels {
		c()
	}
	p.mu.Unlock()
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("shutdown timed out: %w", ctx.Err())
	}
	p.mu.Lock()
	workers := maps.Clone(p.workers)
	p.mu.Unlock()
	err, stillRunning := error(nil), false
	for o, w := range workers {
		sErr := p.stopWorker(o, ctx, 0)
		if err = errors.Join(err, sErr); sErr != nil && !w.Exited() {
			stillRunning = true
		} else {
			p.releaseNetNS(o)
		}
	}
	if stillRunning {
		return cmp.Or(err, errors.New("slot worker still running"))
	}
	p.mu.Lock()
	oldNS := p.netns
	p.netns = map[protocol.Owner]*os.File{}
	p.mu.Unlock()
	for _, f := range oldNS {
		_ = f.Close()
	}
	return errors.Join(err, p.driver.Close(), p.store.Close())
}
func (p *Publisher) Recover(ctx context.Context) {
	if !p.enterOp() {
		return
	}
	defer p.wg.Done()
	recCtx, cancel := context.WithCancel(p.baseCtx)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	for backoff := p.opts.RetryInitial; recCtx.Err() == nil; backoff = min(backoff*2, p.opts.RetryMax) {
		p.reconcileCutoffs(recCtx, false)
		recs, err := p.store.List()
		if err != nil {
			return
		}
		retry := false
		for _, r := range recs {
			if recCtx.Err() == nil && (r.Phase == journal.PhasePublishing || r.Phase == journal.PhaseActive) && !r.CutoffRequired() && !p.workerAlive(r.Owner) && p.restoreOwner(recCtx, r.Owner) != nil {
				r2, ok, _, _ := p.store.Lookup(r.Owner)
				retry = retry || (ok && (r2.Phase == journal.PhasePublishing || r2.Phase == journal.PhaseActive) && !r2.CutoffRequired())
			}
		}
		p.reconcileCutoffs(recCtx, false)
		if !retry {
			return
		}
		select {
		case <-recCtx.Done():
			return
		case <-time.After(backoff):
		}
	}
}
func (p *Publisher) reconcileCutoffs(ctx context.Context, clearActive bool) {
	p.runPending(ctx, p.pendingCutoffs, map[bool]*bool{clearActive: &p.cutoffActive}[true], func(o protocol.Owner) bool { return p.cutoffOwner(ctx, o) == nil })
}
func (p *Publisher) runPending(ctx context.Context, m map[protocol.Owner]bool, active *bool, fn func(protocol.Owner) bool) {
	for backoff := p.opts.RetryInitial; ; backoff = min(backoff*2, p.opts.RetryMax) {
		pending := p.takePending(ctx.Err() != nil, m, active)
		if len(pending) == 0 {
			return
		}
		retry := false
		for _, o := range pending {
			if ctx.Err() == nil && fn(o) {
				backoff = p.opts.RetryInitial
			} else if ctx.Err() == nil {
				retry = true
			}
		}
		if !retry || ctx.Err() != nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
	}
}
func (p *Publisher) takePending(done bool, m map[protocol.Owner]bool, active *bool) []protocol.Owner {
	p.mu.Lock()
	defer p.mu.Unlock()
	if done || len(m) == 0 {
		if active != nil {
			*active = false
		}
		return nil
	}
	return slices.Collect(maps.Keys(m))
}
func (p *Publisher) kickLocked(m map[protocol.Owner]bool, active *bool, fn func()) {
	if !p.closed && !*active && len(m) > 0 {
		*active = true
		p.wg.Go(fn)
	}
}
func (p *Publisher) kickCutoff() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.kickLocked(p.pendingCutoffs, &p.cutoffActive, func() { p.reconcileCutoffs(p.baseCtx, true) })
}
func (p *Publisher) watchWorker(o protocol.Owner, w slot.WorkerHandle) {
	select {
	case <-w.Done():
	case <-p.baseCtx.Done():
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.workers[o] != w {
		return
	}
	delete(p.workers, o)
	if p.retiring[o] == 0 {
		p.pendingRestores[o] = true
		p.kickLocked(p.pendingRestores, &p.restoreActive, p.reconcileRestores)
	}
}
func (p *Publisher) reconcileRestores() {
	p.runPending(p.baseCtx, p.pendingRestores, &p.restoreActive, func(o protocol.Owner) bool {
		if p.store.Fault() == nil {
			_ = p.restoreOwner(p.baseCtx, o)
		}
		r, ok, _, err := p.store.Lookup(o)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.store.Fault() != nil || (err == nil && (!ok || (r.Phase != journal.PhasePublishing && r.Phase != journal.PhaseActive) || r.CutoffRequired())) || (p.workers[o] != nil && !p.workers[o].Exited()) {
			delete(p.pendingRestores, o)
			return true
		}
		return false
	})
}
func (p *Publisher) cutoffOwner(ctx context.Context, o protocol.Owner) error {
	return p.withUID(ctx, o.SandboxUID, func() error {
		r, ok, _, err := p.store.Lookup(o)
		if err != nil {
			return p.emergencyTeardownOnFault(ctx, o, err)
		}
		if !ok || r.Phase == journal.PhaseRetired || r.HostCutoffConfirmed {
			p.setCutoff(o, false)
			return nil
		}
		return p.cutoffLocked(ctx, &r, r.SourceRevoked || !r.CutoffIntent)
	})
}
func (p *Publisher) restoreOwner(ctx context.Context, o protocol.Owner) error {
	return p.withUID(ctx, o.SandboxUID, func() error {
		r, ok, _, err := p.store.Lookup(o)
		if err != nil || !ok || (r.Phase != journal.PhasePublishing && r.Phase != journal.PhaseActive) {
			return err
		}
		if err := p.maybeCutoff(ctx, &r, p.checkSources(ctx, r), errSourceRevoked); err != nil {
			return err
		}
		if err := p.driver.PinVsock(o, *r.Native); err != nil {
			return p.maybeCutoff(ctx, &r, err, protocol.ErrConflict)
		}
		obs, gErr := p.driver.CallGuest(ctx, o, *r.Native, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: r.OwnerDigest()}, "")
		if err := p.checkGuestResp(ctx, &r, obs, gErr); err != nil {
			return err
		}
		if !guestStateOK(r, obs.State) {
			return errors.Join(fmt.Errorf("%w: unexpected guest state %q", protocol.ErrConflict, obs.State), p.cutoffLocked(ctx, &r, true))
		}
		ns, err := p.openRecordedNetNS(r)
		if err != nil {
			return p.maybeCutoff(ctx, &r, err, protocol.ErrConflict)
		}
		return p.maybeCutoff(ctx, &r, p.ensureWorker(ctx, ns, r), slot.ErrSourceRevoked)
	})
}
func (p *Publisher) maybeCutoff(ctx context.Context, r *journal.Record, err, trigger error) error {
	if err != nil && trigger != nil && errors.Is(err, trigger) {
		return errors.Join(errSourceRevoked, err, p.cutoffLocked(ctx, r, true))
	}
	return err
}
func (p *Publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if (path == protocol.ActionsPath || path == protocol.StatusPath) && (len(r.Header.Values(protocol.HeaderSandboxUID)) > 0 || len(r.Header.Values(protocol.HeaderOwner)) > 0) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch {
	case path == "/healthz" && r.Method == http.MethodGet:
		if p.isClosed() || p.store.Fault() != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case path == protocol.StatusPath && r.Method == http.MethodGet:
		p.mu.Lock()
		pending, closed := len(p.pendingCutoffs), p.closed
		p.mu.Unlock()
		fault := p.store.Fault()
		resp := protocol.StatusResponse{APIVersion: protocol.ActionsAPIVersionV2, Ready: !closed && fault == nil && pending == 0, InstanceID: p.instanceID, OwnerStatus: true, NativeAttachment: true, SourceRevision: p.sources.Revision(), PendingRevocationCutoffs: pending}
		if !resp.Ready {
			resp.Message = cmp.Or(map[bool]string{fault != nil: "journal fault", closed: "shutting down"}[true], errCutoffsPending.Error())
		}
		writeJSON(w, map[bool]int{resp.Ready: http.StatusOK, !resp.Ready: http.StatusServiceUnavailable}[true], resp)
	case path == protocol.ActionsPath && r.Method == http.MethodPost:
		p.handleAction(w, r)
	case strings.HasPrefix(path, protocol.OwnersPathPrefix) && r.Method == http.MethodGet:
		p.handleOwnerStatus(w, r)
	case path == "/healthz" || path == protocol.StatusPath || path == protocol.ActionsPath || strings.HasPrefix(path, protocol.OwnersPathPrefix):
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		http.NotFound(w, r)
	}
}
func (p *Publisher) handleOwnerStatus(w http.ResponseWriter, r *http.Request) {
	uid, u, o := strings.TrimPrefix(r.URL.Path, protocol.OwnersPathPrefix), r.Header.Values(protocol.HeaderSandboxUID), r.Header.Values(protocol.HeaderOwner)
	var owner protocol.Owner
	raw, dErr := []byte(nil), errors.New("missing")
	if len(u) == 1 && len(o) == 1 && strings.TrimSpace(u[0]) == uid && len(o[0]) > 0 && len(o[0]) <= 4096 {
		raw, dErr = base64.RawURLEncoding.DecodeString(strings.TrimSpace(o[0]))
	}
	if dErr != nil || protocol.DecodeStrictJSON(raw, &owner) != nil || !owner.Valid() || owner.SandboxUID != uid {
		http.Error(w, "valid owner required", http.StatusBadRequest)
		return
	}
	rec, latest, found := journal.Record{}, journal.Record{}, false
	if err := p.withUID(r.Context(), uid, func() (err error) { rec, found, latest, err = p.store.Lookup(owner); return err }); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if !found && latest.Owner != (protocol.Owner{}) && (latest.Phase != journal.PhaseRetired || !owner.After(latest.Owner)) {
		http.Error(w, "owner mismatch", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": cmp.Or(map[bool]string{found: "current", found && rec.Phase == journal.PhaseRetired: "retired"}[true], "absent"), "owner": owner})
}
func (p *Publisher) handleAction(w http.ResponseWriter, r *http.Request) {
	var req protocol.ActionRequest
	if err := protocol.ReadBoundedJSON(r.Body, &req, protocol.MaxFrameBytes); err != nil || !req.Valid() {
		writeActionError(w, fmt.Errorf("%w: invalid Actions v2 request", protocol.ErrInput))
		return
	}
	var fn func(context.Context) error
	switch req.Operation {
	case protocol.OpSetBinding:
		fn = func(c context.Context) error { return p.setBinding(c, req) }
	case protocol.OpLifecycleHook:
		fn = func(c context.Context) error {
			return p.activateOwner(c, *req.Owner, req.Attachment.Network, *req.Attachment.Native)
		}
	case protocol.OpRemoveBinding:
		fn = func(c context.Context) error { return p.retireOwner(c, *req.Owner, req.Sandbox) }
	}
	if err := p.runOwnerOp(r.Context(), *req.Owner, req.Operation == protocol.OpRemoveBinding, fn); err != nil {
		writeActionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}
func (p *Publisher) runOwnerOp(ctx context.Context, o protocol.Owner, retiring bool, fn func(context.Context) error) error {
	if !p.enterOp() {
		return journal.ErrClosed
	}
	defer p.wg.Done()
	timeout := p.opts.ActivationTimeout
	if retiring {
		timeout = p.opts.TeardownTimeout
		p.mu.Lock()
		p.retiring[o]++
		if c := p.cancels[o]; c != nil {
			c()
		}
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			if p.retiring[o]--; p.retiring[o] == 0 {
				delete(p.retiring, o)
			}
			p.mu.Unlock()
		}()
	} else if err := p.readyForOwner(ctx, o); err != nil {
		return err
	}
	opCtx, cancel := context.WithTimeout(p.baseCtx, timeout)
	defer cancel()
	if !retiring {
		defer context.AfterFunc(ctx, cancel)()
	}
	return fn(opCtx)
}
func (p *Publisher) setBinding(ctx context.Context, req protocol.ActionRequest) error {
	planStr, isNull, err := req.DecodeBindingInput()
	if err != nil || isNull {
		return cmp.Or(err, errUnsupportedOp)
	}
	parsed, err := protocol.ParsePlan([]byte(planStr), p.sources)
	owner := *req.Owner
	if err = cmp.Or(err, p.readyForOwner(ctx, owner)); err != nil {
		return err
	}
	verified, vErr := p.verifySources(ctx, parsed, p.opts.ActivationTimeout)
	if ctx.Err() != nil || errors.Is(vErr, errProbeTimeout) || errors.Is(vErr, journal.ErrClosed) {
		return cmp.Or(ctx.Err(), vErr)
	}
	return p.withUID(ctx, owner.SandboxUID, func() error {
		if err := p.readyForOwner(ctx, owner); err != nil {
			return err
		}
		rec, found, latest, err := p.store.Lookup(owner)
		if err != nil {
			return err
		}
		hadNat := found && rec.Native != nil
		if rec, err = p.nextBindingRecord(ctx, req, parsed, rec, found, latest, verified, vErr); err != nil {
			return err
		}
		pinned := false
		if nat := req.Attachment.Native; nat != nil {
			if err := p.driver.PinVsock(owner, *nat); err != nil {
				return p.maybeCutoff(ctx, &rec, err, map[bool]error{hadNat: protocol.ErrConflict}[true])
			}
			rec.Native, pinned = nat, !hadNat
		}
		if err = p.readyForOwner(ctx, owner); err == nil {
			err = p.store.Save(rec)
		}
		if err != nil && pinned {
			p.driver.ReleaseVsock(owner)
		}
		return err
	})
}
func (p *Publisher) nextBindingRecord(ctx context.Context, req protocol.ActionRequest, parsed protocol.Plan, rec journal.Record, found bool, latest journal.Record, verified []journal.SourceIdentity, vErr error) (journal.Record, error) {
	if found {
		if rec.Phase == journal.PhaseRetiring || rec.Phase == journal.PhaseRetired || rec.SourceRevoked || rec.Network != req.Attachment.Network || !reflect.DeepEqual(rec.Plan, parsed) || req.Revision.SpecGeneration < rec.SpecGeneration || (req.Attachment.Native != nil && rec.Native != nil && *rec.Native != *req.Attachment.Native) {
			return rec, protocol.ErrConflict
		}
		if vErr != nil && !isPermanentSourceErr(vErr) {
			return rec, vErr
		}
		if vErr != nil || !slices.Equal(verified, rec.Sources) || (rec.Endpoint != nil && !slices.Equal(verified, rec.Endpoint.Sources)) {
			return rec, errors.Join(errSourceRevoked, p.cutoffLocked(ctx, &rec, true))
		}
		rec.SpecGeneration = max(rec.SpecGeneration, req.Revision.SpecGeneration)
		return rec, nil
	}
	if latest.Owner != (protocol.Owner{}) && (latest.Phase != journal.PhaseRetired || !req.Owner.After(latest.Owner)) {
		return rec, protocol.ErrConflict
	}
	return journal.Record{Version: journal.Version, Owner: *req.Owner, Sandbox: req.Sandbox, SpecGeneration: req.Revision.SpecGeneration, Network: req.Attachment.Network, Plan: parsed, Sources: verified, Phase: journal.PhaseRegistered}, vErr
}
func (p *Publisher) activateOwner(ctx context.Context, owner protocol.Owner, net protocol.NetworkAttachment, nat protocol.NativeAttachment) error {
	return p.withUID(ctx, owner.SandboxUID, func() (retErr error) {
		if err := p.readyForOwner(ctx, owner); err != nil {
			return err
		}
		actCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if !p.setCancelIfActive(owner, cancel) {
			return protocol.ErrConflict
		}
		defer p.setCancelIfActive(owner, nil)
		rec, found, _, err := p.store.Lookup(owner)
		if err != nil || !found || rec.Phase == journal.PhaseRetiring || rec.Phase == journal.PhaseRetired || rec.SourceRevoked || rec.Network != net || (rec.Native != nil && *rec.Native != nat) {
			return cmp.Or(err, protocol.ErrConflict)
		}
		if err := p.maybeCutoff(actCtx, &rec, p.checkSources(actCtx, rec), errSourceRevoked); err != nil {
			return err
		}
		hadNat := rec.Native != nil
		if err := p.driver.PinVsock(owner, nat); err != nil {
			return p.maybeCutoff(actCtx, &rec, err, map[bool]error{rec.Endpoint != nil: protocol.ErrConflict}[true])
		}
		defer func() {
			if retErr != nil && !hadNat && rec.Endpoint == nil {
				p.driver.ReleaseVsock(owner)
			}
		}()
		ns, nsID, err := p.driver.OpenNetNS(nat.NetNSPath, nat.NetNSInode)
		if err != nil {
			return p.maybeCutoff(actCtx, &rec, err, map[bool]error{rec.Endpoint != nil: protocol.ErrConflict}[true])
		}
		obsState, err := p.syncEndpoint(actCtx, ns, nsID, &rec, nat)
		if err != nil {
			_ = ns.Close()
			return err
		}
		if err := p.ensureWorker(actCtx, ns, rec); err != nil {
			return p.maybeCutoff(actCtx, &rec, err, slot.ErrSourceRevoked)
		}
		return p.applyGuestLocked(actCtx, &rec, obsState)
	})
}
func (p *Publisher) setCancelIfActive(o protocol.Owner, c context.CancelFunc) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c == nil || p.retiring[o] > 0 {
		if c == nil {
			delete(p.cancels, o)
		}
		return c == nil
	}
	p.cancels[o] = c
	return true
}
func (p *Publisher) applyGuestLocked(ctx context.Context, rec *journal.Record, obsState string) error {
	if rec.Phase == journal.PhaseActive {
		return nil
	}
	if !rec.ApplyIntent {
		rec.ApplyIntent = true
		if err := p.store.Save(*rec); err != nil {
			return errors.Join(err, p.teardownHostLocked(ctx, *rec, slot.ModeRevoke))
		}
	}
	if obsState != protocol.GuestStateReady {
		mounts := make([]protocol.GuestMount, len(rec.Plan.Mounts))
		for i, m := range rec.Plan.Mounts {
			mounts[i] = protocol.GuestMount{Source: fmt.Sprintf("v%d", i), Target: m.MountPath, ReadOnly: m.ReadOnly}
		}
		resp, err := p.driver.CallGuest(ctx, rec.Owner, *rec.Native, protocol.GuestRequest{Op: protocol.GuestOpApply, Owner: rec.OwnerDigest(), ExpectedBootID: rec.GuestBootID, Gateway: rec.Endpoint.Gateway, Mounts: mounts}, protocol.GuestStateReady)
		if err := p.checkGuestResp(ctx, rec, resp, err); err != nil {
			return err
		}
	}
	rec.Phase = journal.PhaseActive
	return p.store.Save(*rec)
}
func (p *Publisher) syncEndpoint(ctx context.Context, ns *os.File, nsID journal.NSIdentity, rec *journal.Record, nat protocol.NativeAttachment) (string, error) {
	probeRec := *rec
	probeRec.Native = &nat
	probe, err := p.driver.ProbeSlot(ctx, ns, probeRec)
	if rec.Endpoint != nil && err == nil && (nsID.Boot != rec.Endpoint.NS.Boot || nsID.File != rec.Endpoint.NS.File || probe.Cookie != rec.Endpoint.NS.Cookie || probe.IfIndex != rec.Endpoint.IfIndex) {
		err = protocol.ErrConflict
	}
	if err != nil {
		return "", p.maybeCutoff(ctx, rec, err, map[bool]error{rec.Endpoint != nil: protocol.ErrConflict}[true])
	}
	obs, err := p.driver.CallGuest(ctx, rec.Owner, nat, protocol.GuestRequest{Op: protocol.GuestOpObserve, Owner: rec.OwnerDigest()}, map[bool]string{rec.Endpoint == nil: protocol.GuestStateAbsent}[true])
	if err := p.checkGuestResp(ctx, rec, obs, err); err != nil {
		return "", err
	}
	if rec.Endpoint == nil && (!obs.CutoffRetirement || !protocol.ValidASCII(obs.BootID, 128)) {
		return "", errors.New("guest missing cutoffRetirement or valid bootId")
	}
	if rec.Endpoint != nil {
		if !guestStateOK(*rec, obs.State) {
			return "", errors.Join(fmt.Errorf("%w: unexpected guest state %q", protocol.ErrConflict, obs.State), p.cutoffLocked(ctx, rec, true))
		}
		return obs.State, nil
	}
	gw, err := slot.ServerAddress(rec.Network, nat.GuestIP)
	if err != nil {
		return "", err
	}
	nsID.Cookie, rec.Native, rec.Phase = probe.Cookie, &nat, journal.PhasePublishing
	rec.Endpoint = &journal.Endpoint{NS: nsID, Gateway: gw, GuestIP: nat.GuestIP, IfIndex: probe.IfIndex, Sources: slices.Clone(rec.Sources)}
	return obs.State, p.store.Save(*rec)
}
func guestStateOK(r journal.Record, s string) bool {
	return (r.Phase == journal.PhaseActive && s == protocol.GuestStateReady) || (r.Phase == journal.PhasePublishing && (s == protocol.GuestStateAbsent || (r.ApplyIntent && s == protocol.GuestStateReady)))
}
func (p *Publisher) retireOwner(ctx context.Context, owner protocol.Owner, sandbox protocol.SandboxIdentity) error {
	return p.withUID(ctx, owner.SandboxUID, func() error {
		if ctx.Err() != nil || p.isClosed() {
			return cmp.Or(ctx.Err(), journal.ErrClosed)
		}
		rec, found, latest, err := p.store.Lookup(owner)
		if err != nil {
			return p.emergencyTeardownOnFault(ctx, owner, err)
		}
		if !found {
			if latest.Owner != (protocol.Owner{}) && (latest.Phase != journal.PhaseRetired || !owner.After(latest.Owner)) {
				return protocol.ErrConflict
			}
			return p.store.Save(journal.Record{Version: journal.Version, Owner: owner, Sandbox: sandbox, Phase: journal.PhaseRetired})
		}
		if rec.Phase != journal.PhaseRetired {
			if err := p.retireActiveLocked(ctx, &rec); err != nil {
				return err
			}
			rec.Phase = journal.PhaseRetired
			if err := p.store.Save(rec); err != nil {
				return err
			}
		}
		p.driver.ReleaseVsock(owner)
		return nil
	})
}
func (p *Publisher) retireActiveLocked(ctx context.Context, rec *journal.Record) error {
	if rec.Endpoint != nil && !rec.CutoffRequired() {
		if err := p.checkSources(ctx, *rec); err != nil {
			if ctx.Err() != nil || errors.Is(err, journal.ErrClosed) {
				return err
			}
			rec.SourceRevoked = true
		}
	}
	if rec.ApplyIntent && !rec.GuestRetired && (rec.SourceRevoked || !p.workerAlive(rec.Owner)) {
		rec.CutoffIntent = true
	}
	rec.Phase = journal.PhaseRetiring
	if !rec.CutoffRequired() {
		if err := p.store.Save(*rec); err != nil {
			return errors.Join(err, p.teardownHostLocked(ctx, *rec, slot.ModeRevoke))
		}
		if rec.ApplyIntent && !rec.GuestRetired {
			if err := p.retireGuestCleanLocked(ctx, rec); err != nil {
				return err
			}
		}
		if !rec.CutoffRequired() {
			return p.teardownHostLocked(ctx, *rec, slot.ModeClean)
		}
	}
	if err := p.cutoffLocked(ctx, rec, false); err != nil {
		return err
	}
	if !rec.ApplyIntent || rec.GuestRetired {
		return nil
	}
	if resp, err := p.driver.CallGuest(ctx, rec.Owner, *rec.Native, protocol.GuestRequest{Op: protocol.GuestOpRetireCutoff, Owner: rec.OwnerDigest()}, ""); err != nil {
		return err
	} else if resp.State != protocol.GuestStateRetired && resp.State != protocol.GuestStateQuarantined {
		return fmt.Errorf("%w: unexpected retire-cutoff state %q", slot.ErrGuestRejected, resp.State)
	}
	rec.GuestRetired = true
	return p.store.Save(*rec)
}
func (p *Publisher) retireGuestCleanLocked(ctx context.Context, rec *journal.Record) error {
	resp, gErr := p.driver.CallGuest(ctx, rec.Owner, *rec.Native, protocol.GuestRequest{Op: protocol.GuestOpRetire, Owner: rec.OwnerDigest(), ExpectedBootID: rec.GuestBootID}, protocol.GuestStateRetired)
	if gErr == nil && (rec.GuestBootID == "" || resp.BootID == rec.GuestBootID) {
		rec.GuestRetired = true
		if err := p.store.Save(*rec); err != nil {
			return errors.Join(err, p.cutoffLocked(ctx, rec, true))
		}
		return nil
	}
	rec.CutoffIntent = true
	return nil
}
func (p *Publisher) cutoffLocked(ctx context.Context, rec *journal.Record, setRevoked bool) error {
	rec.SourceRevoked, rec.Phase = rec.SourceRevoked || setRevoked, journal.PhaseRetiring
	rec.CutoffIntent = rec.CutoffIntent || (rec.ApplyIntent && !rec.GuestRetired)
	p.setCutoff(rec.Owner, true)
	saveErr := p.store.Save(*rec)
	if !rec.HostCutoffConfirmed {
		if err := p.teardownHostLocked(ctx, *rec, slot.ModeRevoke); err != nil {
			p.kickCutoff()
			return errors.Join(saveErr, err)
		}
		if saveErr == nil {
			rec.HostCutoffConfirmed = true
			saveErr = p.store.Save(*rec)
		}
	}
	if saveErr == nil {
		p.setCutoff(rec.Owner, false)
	}
	return saveErr
}
func (p *Publisher) emergencyTeardownOnFault(ctx context.Context, o protocol.Owner, err error) error {
	if r, ok, _, cErr := p.store.LookupCached(o); !errors.Is(err, journal.ErrClosed) && cErr == nil && ok && r.Phase != journal.PhaseRetired && r.Endpoint != nil {
		return errors.Join(err, p.teardownHostLocked(ctx, r, slot.ModeRevoke))
	}
	return err
}
func (p *Publisher) teardownHostLocked(ctx context.Context, rec journal.Record, mode string) error {
	var ns *os.File
	if rec.Endpoint != nil {
		var nsErr error
		if ns, nsErr = p.openRecordedNetNS(rec); ns != nil {
			defer func() { _ = ns.Close() }()
		} else {
			p.mu.Lock()
			ns = p.netns[rec.Owner]
			p.mu.Unlock()
			if ns == nil {
				return nsErr
			}
		}
	}
	stopErr := p.stopWorker(rec.Owner, map[bool]context.Context{mode == slot.ModeRevoke: context.Background(), mode != slot.ModeRevoke: ctx}[true], max(min(p.opts.TeardownTimeout/2, 8*time.Second), time.Second))
	if rec.Endpoint == nil {
		return stopErr
	}
	tdCtx := ctx
	if mode == slot.ModeRevoke || stopErr != nil {
		var cancel context.CancelFunc
		tdCtx, cancel = context.WithTimeout(context.Background(), p.opts.TeardownTimeout)
		defer cancel()
		rec.Phase, rec.SourceRevoked, mode = journal.PhaseRetiring, true, slot.ModeRevoke
	}
	tdErr := p.driver.TeardownSlot(tdCtx, ns, rec, mode)
	if stopErr == nil && tdErr == nil {
		p.releaseNetNS(rec.Owner)
	}
	return errors.Join(stopErr, tdErr)
}
func (p *Publisher) ensureWorker(ctx context.Context, ns *os.File, rec journal.Record) error {
	adopted := false
	defer func() {
		if !adopted && ns != nil {
			_ = ns.Close()
		}
	}()
	p.mu.Lock()
	alive, closed := p.workers[rec.Owner] != nil && !p.workers[rec.Owner].Exited(), p.closed
	p.mu.Unlock()
	if alive || closed {
		return map[bool]error{!alive: journal.ErrClosed}[true]
	}
	w, err := p.driver.StartServer(ctx, ns, rec)
	if err != nil {
		return err
	}
	p.mu.Lock()
	if !p.closed {
		oldNS := p.netns[rec.Owner]
		p.workers[rec.Owner], p.netns[rec.Owner], adopted = w, ns, true
		p.wg.Go(func() { p.watchWorker(rec.Owner, w) })
		p.mu.Unlock()
		if oldNS != nil && oldNS != ns {
			_ = oldNS.Close()
		}
		return nil
	}
	p.mu.Unlock()
	sCtx, c := context.WithTimeout(context.Background(), p.opts.TeardownTimeout)
	defer c()
	if sErr := w.Stop(sCtx); sErr != nil && !w.Exited() {
		p.mu.Lock()
		p.workers[rec.Owner], p.netns[rec.Owner], adopted = w, ns, true
		p.mu.Unlock()
		return errors.Join(journal.ErrClosed, sErr)
	}
	return journal.ErrClosed
}
func (p *Publisher) releaseNetNS(o protocol.Owner) {
	p.mu.Lock()
	f := p.netns[o]
	delete(p.netns, o)
	p.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}
func (p *Publisher) stopWorker(o protocol.Owner, base context.Context, timeout time.Duration) error {
	p.mu.Lock()
	w := p.workers[o]
	p.mu.Unlock()
	if w == nil {
		return nil
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		base, cancel = context.WithTimeout(base, timeout)
		defer cancel()
	}
	err := w.Stop(base)
	if err == nil || w.Exited() {
		p.mu.Lock()
		if p.workers[o] == w {
			delete(p.workers, o)
		}
		p.mu.Unlock()
	}
	return err
}
func (p *Publisher) openRecordedNetNS(rec journal.Record) (*os.File, error) {
	if rec.Native == nil || rec.Endpoint == nil {
		return nil, protocol.ErrConflict
	}
	ns, nsID, err := p.driver.OpenNetNS(rec.Native.NetNSPath, rec.Native.NetNSInode)
	if err != nil || nsID.Boot != rec.Endpoint.NS.Boot || nsID.File != rec.Endpoint.NS.File {
		if ns != nil {
			_ = ns.Close()
		}
		return nil, cmp.Or(err, protocol.ErrConflict)
	}
	return ns, nil
}
func (p *Publisher) readyForOwner(ctx context.Context, o protocol.Owner) error {
	p.mu.Lock()
	closed, pending, ret := p.closed, len(p.pendingCutoffs) > 0, p.retiring[o] > 0
	p.mu.Unlock()
	return cmp.Or(ctx.Err(), p.store.Fault(), map[bool]error{closed: journal.ErrClosed, !closed && pending: errCutoffsPending, !closed && !pending && ret: protocol.ErrConflict}[true])
}
func (p *Publisher) checkGuestResp(ctx context.Context, rec *journal.Record, resp protocol.GuestResponse, err error) error {
	if resp.Owner != "" && resp.Owner != rec.OwnerDigest() {
		err = errors.Join(slot.ErrGuestPeerMismatch, err)
	}
	if (err == nil || resp.BootID != "") && rec.GuestBootID != "" && resp.BootID != rec.GuestBootID {
		return errors.Join(fmt.Errorf("%w: guest bootId mismatch", protocol.ErrConflict), err, p.cutoffLocked(ctx, rec, true))
	}
	if resp.BootID != "" && !protocol.ValidASCII(resp.BootID, 128) {
		err = errors.Join(errors.New("invalid guest bootId"), err)
	} else {
		rec.GuestBootID = cmp.Or(rec.GuestBootID, resp.BootID)
	}
	if rec.Endpoint != nil && (resp.State == protocol.GuestStateQuarantined || resp.State == protocol.GuestStateRetired) {
		return errors.Join(fmt.Errorf("%w: guest state %q", protocol.ErrConflict, resp.State), err, p.cutoffLocked(ctx, rec, true))
	}
	return p.maybeCutoff(ctx, rec, err, map[bool]error{rec.Endpoint != nil: slot.ErrGuestPeerMismatch}[true])
}
func (p *Publisher) verifySources(ctx context.Context, plan protocol.Plan, timeout time.Duration) ([]journal.SourceIdentity, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	key := protocol.Digest(plan)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, journal.ErrClosed
	}
	pr := p.probes[key]
	if pr == nil {
		pr = &sourceProbe{done: make(chan struct{})}
		p.probes[key] = pr
		p.wg.Go(func() {
			defer func() { p.mu.Lock(); delete(p.probes, key); p.mu.Unlock(); close(pr.done) }()
			select {
			case p.probeSem <- struct{}{}:
				defer func() { <-p.probeSem }()
				pr.ids, pr.err = p.driver.VerifySources(plan)
			case <-p.baseCtx.Done():
				pr.err = journal.ErrClosed
			}
		})
	}
	p.mu.Unlock()
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case <-pr.done:
		return slices.Clone(pr.ids), pr.err
	case <-pCtx.Done():
		return nil, cmp.Or(ctx.Err(), errProbeTimeout)
	}
}
func isPermanentSourceErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ESTALE) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EXDEV) || errors.Is(err, protocol.ErrConflict) || errors.Is(err, protocol.ErrInput) || errors.Is(err, slot.ErrSourceRevoked)
}
func (p *Publisher) checkSources(ctx context.Context, r journal.Record) error {
	if r.CutoffRequired() || r.Plan.Authorize(p.sources) != nil {
		return errSourceRevoked
	}
	live, err := p.verifySources(ctx, r.Plan, p.opts.StartupProbeTimeout)
	if err != nil && (ctx.Err() != nil || !isPermanentSourceErr(err)) {
		return err
	}
	if err != nil || !slices.Equal(live, r.Sources) || (r.Endpoint != nil && !slices.Equal(live, r.Endpoint.Sources)) {
		return errors.Join(errSourceRevoked, err)
	}
	return nil
}
func (p *Publisher) workerAlive(o protocol.Owner) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.workers[o] != nil && !p.workers[o].Exited()
}
func (p *Publisher) enterOp() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.wg.Add(1)
	}
	return !p.closed
}
func (p *Publisher) isClosed() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.closed }
func (p *Publisher) setCutoff(o protocol.Owner, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pendingCutoffs, o)
	if on {
		p.pendingCutoffs[o] = true
	}
}
func (p *Publisher) withUID(ctx context.Context, uid string, fn func() error) error {
	p.mu.Lock()
	e := p.uidLocks[uid]
	if e == nil {
		e = &uidLock{ch: make(chan struct{}, 1)}
		p.uidLocks[uid] = e
	}
	e.refs++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		if e.refs--; e.refs == 0 && p.uidLocks[uid] == e {
			delete(p.uidLocks, uid)
		}
		p.mu.Unlock()
	}()
	select {
	case e.ch <- struct{}{}:
		defer func() { <-e.ch }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeActionError(w http.ResponseWriter, err error) {
	status, msg := http.StatusServiceUnavailable, "workspace operation not confirmed"
	switch {
	case errors.Is(err, errUnsupportedOp):
		status, msg = http.StatusNotImplemented, errUnsupportedOp.Error()
	case errors.Is(err, protocol.ErrConflict):
		status, msg = http.StatusConflict, "owner, runtime, or attachment conflict"
	case errors.Is(err, protocol.ErrInput):
		status, msg = http.StatusBadRequest, "invalid workspace request or unapproved plan"
	case errors.Is(err, errCutoffsPending), errors.Is(err, errSourceRevoked):
		msg = err.Error()
	}
	log.Printf("workspace action rejected (%d): %v", status, err)
	http.Error(w, msg, status)
}
