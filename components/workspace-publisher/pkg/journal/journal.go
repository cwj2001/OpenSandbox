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

package journal

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

const (
	Version                                                                    = 4
	PhaseRegistered, PhasePublishing, PhaseActive, PhaseRetiring, PhaseRetired = "registered", "publishing", "active", "retiring", "retired"
	tempPrefix, tempSuffix                                                     = ".osb-ws-journal-", ".tmp"
)

var (
	ErrClosed   = errors.New("workspace journal is closed")
	allowedNext = map[string][]string{PhaseRegistered: {PhaseRegistered, PhasePublishing, PhaseRetiring, PhaseRetired}, PhasePublishing: {PhasePublishing, PhaseActive, PhaseRetiring}, PhaseActive: {PhaseActive, PhaseRetiring}, PhaseRetiring: {PhaseRetiring, PhaseRetired}}
)

type FileIdentity struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}
type SourceIdentity struct {
	File   FileIdentity `json:"file"`
	Type   int32        `json:"type"`
	Handle string       `json:"handle"`
}
type NSIdentity struct {
	Boot   string       `json:"boot"`
	File   FileIdentity `json:"file"`
	Cookie uint64       `json:"cookie"`
}
type Endpoint struct {
	NS      NSIdentity       `json:"ns"`
	Gateway string           `json:"gateway"`
	GuestIP string           `json:"guestIp"`
	IfIndex int              `json:"ifIndex"`
	Sources []SourceIdentity `json:"sources"`
}
type Record struct {
	Version             int                        `json:"version"`
	Owner               protocol.Owner             `json:"owner"`
	Sandbox             protocol.SandboxIdentity   `json:"sandbox"`
	SpecGeneration      int64                      `json:"specGeneration,omitempty"`
	Network             protocol.NetworkAttachment `json:"network"`
	Plan                protocol.Plan              `json:"plan"`
	Sources             []SourceIdentity           `json:"sources,omitempty"`
	Phase               string                     `json:"phase"`
	Native              *protocol.NativeAttachment `json:"native,omitempty"`
	Endpoint            *Endpoint                  `json:"endpoint,omitempty"`
	GuestBootID         string                     `json:"guestBootId,omitempty"`
	ApplyIntent         bool                       `json:"applyIntent,omitempty"`
	GuestRetired        bool                       `json:"guestRetired,omitempty"`
	SourceRevoked       bool                       `json:"sourceRevoked,omitempty"`
	CutoffIntent        bool                       `json:"cutoffIntent,omitempty"`
	HostCutoffConfirmed bool                       `json:"hostCutoffConfirmed,omitempty"`
}
type Store struct {
	lockDir *os.File
	mu      sync.Mutex
	closed  bool
	byOwner map[protocol.Owner]Record
	latest  map[string]Record
	slots   map[NSIdentity]protocol.Owner
	fault   error
}

func (r Record) CutoffRequired() bool { return r.SourceRevoked || r.CutoffIntent }
func (r Record) OwnerDigest() string  { return protocol.Digest(r.Owner) }
func (r Record) Key() string          { return protocol.Digest([2]any{r.Owner, r.Plan}) }
func (r Record) Clone() Record {
	r.Plan.Mounts, r.Sources = slices.Clone(r.Plan.Mounts), slices.Clone(r.Sources)
	if r.Native != nil {
		n := *r.Native
		r.Native = &n
	}
	if r.Endpoint != nil {
		ep := *r.Endpoint
		ep.Sources, r.Endpoint = slices.Clone(ep.Sources), &ep
	}
	return r
}
func (r Record) endpointValid() bool {
	if e := r.Endpoint; e != nil {
		return r.Native != nil && e.NS.Boot != "" && e.NS.File.Ino != 0 && e.NS.Cookie != 0 && e.Gateway != "" && e.GuestIP != "" && e.IfIndex > 0 && len(e.Sources) == len(r.Plan.Mounts)
	}
	return r.Phase != PhasePublishing && r.Phase != PhaseActive
}
func (r Record) Valid() bool {
	_, phaseOK := allowedNext[r.Phase]
	planOK := (r.Phase == PhaseRetired && len(r.Plan.Mounts) == 0) || (r.Network.Valid() && r.Plan.Validate() == nil)
	return r.Version == Version && r.Owner.Valid() && r.Sandbox.UID == r.Owner.SandboxUID && r.endpointValid() && planOK && (phaseOK || r.Phase == PhaseRetired) && (r.Native == nil || r.Native.Valid()) && (r.GuestBootID == "" || protocol.ValidASCII(r.GuestBootID, 128)) && (r.Phase != PhaseActive || (r.ApplyIntent && !r.GuestRetired)) && (!r.CutoffRequired() || r.Phase == PhaseRetiring || r.Phase == PhaseRetired) && (!r.HostCutoffConfirmed || r.CutoffRequired()) && ((!r.CutoffIntent && !r.GuestRetired) || r.ApplyIntent) && (!r.ApplyIntent || r.Endpoint != nil) && (r.Phase != PhaseRetired || !r.ApplyIntent || r.GuestRetired) && (r.Phase != PhaseRetired || r.Endpoint == nil || !r.CutoffRequired() || r.HostCutoffConfirmed)
}
func Open(stateDir string) (*Store, error) {
	clean := strings.TrimSpace(stateDir)
	abs, err := filepath.Abs(clean)
	if err != nil || clean == "" || os.MkdirAll(filepath.Clean(abs), 0o700) != nil {
		return nil, errors.Join(err, errors.New("state directory required"))
	}
	dir, err := openLockedDirectory(filepath.Clean(abs))
	if err != nil {
		return nil, fmt.Errorf("workspace state lock: %w", err)
	}
	s := &Store{lockDir: dir, byOwner: map[protocol.Owner]Record{}, latest: map[string]Record{}, slots: map[NSIdentity]protocol.Owner{}}
	if err := s.load(); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return s, nil
}
func (s *Store) checkLocked() error {
	return map[bool]error{s.closed || s.lockDir == nil: ErrClosed, !s.closed && s.lockDir != nil: s.fault}[true]
}
func (s *Store) Fault() error { s.mu.Lock(); defer s.mu.Unlock(); return s.checkLocked() }
func (s *Store) Close() error {
	s.mu.Lock()
	d := s.lockDir
	s.closed, s.lockDir = true, nil
	s.mu.Unlock()
	if d != nil {
		return d.Close()
	}
	return nil
}
func (s *Store) Lookup(o protocol.Owner) (Record, bool, Record, error) { return s.lookup(o, false) }
func (s *Store) LookupCached(o protocol.Owner) (Record, bool, Record, error) {
	return s.lookup(o, true)
}
func (s *Store) lookup(o protocol.Owner, ignoreFault bool) (Record, bool, Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := map[bool]error{ignoreFault && (s.closed || s.lockDir == nil): ErrClosed, !ignoreFault: s.checkLocked()}[true]; err != nil {
		return Record{}, false, Record{}, err
	}
	r, ok := s.byOwner[o]
	return r.Clone(), ok, s.latest[o.SandboxUID].Clone(), nil
}
func (s *Store) List() ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(); err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(s.byOwner))
	for _, r := range s.byOwner {
		out = append(out, r.Clone())
	}
	return out, nil
}
func (s *Store) load() error {
	entries, err := s.lockDir.ReadDir(-1)
	if err != nil {
		return err
	}
	byUID := map[string][]Record{}
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, tempPrefix) && strings.HasSuffix(name, tempSuffix) {
			_ = unlinkInDir(s.lockDir, name)
		} else if filepath.Ext(name) == ".json" {
			var r Record
			raw, err := readRegularNoFollow(s.lockDir, name, protocol.MaxFrameBytes)
			if !e.Type().IsRegular() || err != nil || protocol.DecodeStrictJSON(raw, &r) != nil || !r.Valid() || name != r.OwnerDigest()+".json" {
				return fmt.Errorf("invalid journal record %s", name)
			}
			s.byOwner[r.Owner], byUID[r.Owner.SandboxUID] = r, append(byUID[r.Owner.SandboxUID], r)
		}
	}
	for uid, recs := range byUID {
		slices.SortFunc(recs, func(a, b Record) int {
			return cmp.Or(cmp.Compare(a.Owner.InstanceGeneration, b.Owner.InstanceGeneration), cmp.Compare(a.Owner.AssignmentAttempt, b.Owner.AssignmentAttempt), cmp.Compare(a.Owner.RouteGeneration, b.Owner.RouteGeneration), cmp.Compare(a.OwnerDigest(), b.OwnerDigest()))
		})
		for i, r := range recs {
			if i > 0 && (!r.Owner.After(recs[i-1].Owner) || recs[i-1].Phase != PhaseRetired) {
				return fmt.Errorf("non-monotonic or overlapping owner for %s", uid)
			}
			if r.Endpoint != nil && r.Phase != PhaseRetired {
				if _, taken := s.slots[r.Endpoint.NS]; taken {
					return errors.New("overlapping slot owners in journal")
				}
				s.slots[r.Endpoint.NS] = r.Owner
			}
		}
		s.latest[uid] = recs[len(recs)-1]
	}
	return s.lockDir.Sync()
}
func (s *Store) Save(r Record) error {
	r = r.Clone()
	payload, err := json.Marshal(r)
	if !r.Valid() || err != nil || len(payload)+1 > protocol.MaxFrameBytes {
		return fmt.Errorf("%w: invalid journal record", protocol.ErrConflict)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(); err != nil {
		return err
	}
	ex, ok := s.byOwner[r.Owner]
	lat, hasLat := s.latest[r.Owner.SandboxUID]
	if ok && ex.Phase == PhaseRetired && r.Phase == PhaseRetired && reflect.DeepEqual(ex, r) {
		return nil
	}
	if (!ok && ((r.Phase != PhaseRegistered && r.Phase != PhaseRetired) || (hasLat && (lat.Phase != PhaseRetired || !r.Owner.After(lat.Owner))))) || (ok && !validTransition(ex, r)) || (r.Endpoint != nil && r.Phase != PhaseRetired && s.slots[r.Endpoint.NS] != (protocol.Owner{}) && s.slots[r.Endpoint.NS] != r.Owner) {
		return fmt.Errorf("%w: illegal record, stale owner, or occupied slot", protocol.ErrConflict)
	}
	if err := writeAtomicNoFollow(s.lockDir, r.OwnerDigest()+".json", append(payload, '\n')); err != nil {
		s.fault = fmt.Errorf("journal write fault: %w", err)
		return s.fault
	}
	if ok && ex.Endpoint != nil && (r.Phase == PhaseRetired || r.Endpoint == nil) && s.slots[ex.Endpoint.NS] == r.Owner {
		delete(s.slots, ex.Endpoint.NS)
	} else if r.Endpoint != nil && r.Phase != PhaseRetired {
		s.slots[r.Endpoint.NS] = r.Owner
	}
	s.byOwner[r.Owner] = r
	if !hasLat || r.Owner == lat.Owner || r.Owner.After(lat.Owner) {
		s.latest[r.Owner.SandboxUID] = r
	}
	return nil
}
func validTransition(p, n Record) bool {
	return slices.Contains(allowedNext[p.Phase], n.Phase) && p.Owner == n.Owner && p.Sandbox == n.Sandbox && n.SpecGeneration >= p.SpecGeneration && p.Network == n.Network && reflect.DeepEqual(p.Plan, n.Plan) && slices.Equal(p.Sources, n.Sources) && (p.Native == nil || (n.Native != nil && *n.Native == *p.Native)) && (p.GuestBootID == "" || n.GuestBootID == p.GuestBootID) && (!p.ApplyIntent || n.ApplyIntent) && (!p.GuestRetired || n.GuestRetired) && (!p.SourceRevoked || n.SourceRevoked) && (!p.CutoffIntent || n.CutoffIntent) && (!p.HostCutoffConfirmed || n.HostCutoffConfirmed) && (p.Endpoint == nil || (n.Endpoint != nil && n.Endpoint.NS == p.Endpoint.NS && n.Endpoint.Gateway == p.Endpoint.Gateway && n.Endpoint.GuestIP == p.Endpoint.GuestIP && n.Endpoint.IfIndex == p.Endpoint.IfIndex && slices.Equal(n.Endpoint.Sources, p.Endpoint.Sources)))
}
