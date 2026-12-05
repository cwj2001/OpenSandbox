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

package protocol

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ActionsAPIVersionV2                            = "sandbox.fast.io/actions/v2"
	StatusPath, ActionsPath, OwnersPathPrefix      = "/_fastlet/v2/actions/status", "/_fastlet/v2/actions", "/_fastlet/v2/owners/"
	HeaderSandboxUID, HeaderOwner                  = "X-Sandbox-Uid", "X-Fast-Sandbox-Owner"
	OpSetBinding, OpLifecycleHook, OpRemoveBinding = "SET_BINDING", "LIFECYCLE_HOOK", "REMOVE_BINDING"
	HookRuntimeReady                               = "sandbox.runtime-ready"
	GuestOpApply, GuestOpObserve                   = "apply", "observe"
	GuestOpRetire, GuestOpRetireCutoff             = "retire", "retire-cutoff"
	GuestStateAbsent, GuestStateReady              = "absent", "ready"
	GuestStateRetired, GuestStateQuarantined       = "retired", "quarantined"
	GuestVsockPort, MaxPlanBytes, MaxFrameBytes    = 4050, 64 << 10, 256 << 10
)

var (
	uidRe, routeRe        = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}$`), regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,256}$`)
	ifNameRe, revRe       = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`), regexp.MustCompile(`^[0-9a-f]{64}$`)
	claimRe               = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	ErrConflict, ErrInput = errors.New("owner or attachment conflict"), errors.New("invalid workspace input")
)

type Owner struct {
	SandboxUID         string `json:"sandboxUid"`
	FastletPodUID      string `json:"fastletPodUid"`
	RuntimeInstanceID  string `json:"runtimeInstanceId"`
	InstanceGeneration int64  `json:"instanceGeneration"`
	AssignmentAttempt  int64  `json:"assignmentAttempt"`
	RouteGeneration    int64  `json:"routeGeneration"`
	AttachmentID       string `json:"attachmentId"`
}
type SandboxIdentity struct {
	UID       string `json:"uid"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}
type NetworkAttachment struct {
	IP          string `json:"ip,omitempty"`
	Gateway     string `json:"gateway,omitempty"`
	PrivateCIDR string `json:"privateCidr,omitempty"`
	HostVeth    string `json:"hostVeth,omitempty"`
}
type NativeAttachment struct {
	NetNSPath     string `json:"netnsPath,omitempty"`
	NetNSInode    uint64 `json:"netnsInode,string,omitempty"`
	GuestIP       string `json:"guestIp,omitempty"`
	VsockUDSPath  string `json:"vsockUdsPath,omitempty"`
	VsockUDSDev   uint64 `json:"vsockUdsDev,string,omitempty"`
	VsockUDSInode uint64 `json:"vsockUdsInode,string,omitempty"`
	VsockCID      uint32 `json:"vsockCid,omitempty"`
}
type ActionRequest struct {
	Mode         string          `json:"mode,omitempty"`
	APIVersion   string          `json:"apiVersion"`
	Operation    string          `json:"operation"`
	InvocationID string          `json:"invocationId"`
	Sandbox      SandboxIdentity `json:"sandbox"`
	Revision     struct {
		SpecGeneration    int64  `json:"specGeneration"`
		RuntimeInstanceID string `json:"runtimeInstanceId,omitempty"`
		AttachmentID      string `json:"attachmentId,omitempty"`
		RouteGeneration   int64  `json:"routeGeneration,omitempty"`
	} `json:"revision"`
	Owner      *Owner `json:"owner,omitempty"`
	Attachment struct {
		Network NetworkAttachment `json:"network"`
		Native  *NativeAttachment `json:"native,omitempty"`
	} `json:"attachment"`
	Binding *struct {
		Input json.RawMessage `json:"input,omitempty"`
	} `json:"binding,omitempty"`
	Hook *struct {
		Name     string `json:"name"`
		Sequence int64  `json:"sequence"`
	} `json:"hook,omitempty"`
}
type StatusResponse struct {
	APIVersion               string `json:"apiVersion"`
	Ready                    bool   `json:"ready"`
	InstanceID               string `json:"instanceId"`
	Message                  string `json:"message,omitempty"`
	OwnerStatus              bool   `json:"ownerStatus"`
	NativeAttachment         bool   `json:"nativeAttachment"`
	SourceRevision           string `json:"sourceRevision"`
	PendingRevocationCutoffs int    `json:"pendingRevocationCutoffs"`
}
type WorkspaceMount struct {
	Claim     string `json:"claim"`
	SubPath   string `json:"subPath"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly"`
}
type SourcePolicy struct {
	Claim    string `json:"claim"`
	ReadOnly bool   `json:"readOnly"`
	SubPath  string `json:"subPath,omitempty"`
}
type SourceConfig struct {
	revision string
	byClaim  map[string]SourcePolicy
}
type Plan struct {
	SourceRevision string           `json:"sourceRevision"`
	Mounts         []WorkspaceMount `json:"mounts"`
}
type GuestMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"readOnly"`
}
type GuestRequest struct {
	Op             string       `json:"op"`
	Owner          string       `json:"owner"`
	ExpectedBootID string       `json:"expectedBootId,omitempty"`
	Gateway        string       `json:"gateway,omitempty"`
	Mounts         []GuestMount `json:"mounts,omitempty"`
}
type GuestResponse struct {
	State            string `json:"state"`
	Owner            string `json:"owner"`
	Error            string `json:"error,omitempty"`
	CutoffRetirement bool   `json:"cutoffRetirement,omitempty"`
	BootID           string `json:"bootId,omitempty"`
}

func Digest(v any) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (c SourceConfig) Revision() string { return c.revision }
func (o Owner) Valid() bool {
	return uidRe.MatchString(o.SandboxUID) && uidRe.MatchString(o.FastletPodUID) && routeRe.MatchString(o.RuntimeInstanceID) && routeRe.MatchString(o.AttachmentID) && o.InstanceGeneration > 0 && o.AssignmentAttempt > 0 && o.RouteGeneration > 0
}
func (o Owner) After(prev Owner) bool {
	return o.SandboxUID == prev.SandboxUID && cmp.Or(cmp.Compare(o.InstanceGeneration, prev.InstanceGeneration), cmp.Compare(o.AssignmentAttempt, prev.AssignmentAttempt), cmp.Compare(o.RouteGeneration, prev.RouteGeneration)) > 0
}
func (n NetworkAttachment) Valid() bool {
	ip, e1 := netip.ParseAddr(n.IP)
	gw, e2 := netip.ParseAddr(n.Gateway)
	p, e3 := netip.ParsePrefix(n.PrivateCIDR)
	return e1 == nil && e2 == nil && e3 == nil && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 30 && p.Masked().Addr().IsPrivate() && ip.Is4() && ip.IsPrivate() && gw.Is4() && gw.IsPrivate() && ip != gw && p.Contains(ip) && p.Contains(gw) && ip != p.Masked().Addr() && gw != p.Masked().Addr() && n.HostVeth != "." && n.HostVeth != ".." && ifNameRe.MatchString(n.HostVeth)
}
func (a *NativeAttachment) Valid() bool {
	if a == nil {
		return false
	}
	g, err := netip.ParseAddr(a.GuestIP)
	return err == nil && g.Is4() && g.IsGlobalUnicast() && ValidPath(a.NetNSPath, true) && a.NetNSInode != 0 && ValidPath(a.VsockUDSPath, true) && a.VsockUDSDev != 0 && a.VsockUDSInode != 0 && a.VsockCID >= 3 && a.VsockCID != ^uint32(0)
}
func (r ActionRequest) DecodeBindingInput() (string, bool, error) {
	if r.Binding == nil {
		return "", false, errors.New("binding input required")
	}
	t := bytes.TrimSpace(r.Binding.Input)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return "", len(t) > 0, map[bool]error{len(t) == 0: errors.New("binding input required")}[true]
	}
	var s string
	return s, false, json.Unmarshal(t, &s)
}
func (r ActionRequest) Valid() bool {
	if r.APIVersion != ActionsAPIVersionV2 || (r.Mode != "" && r.Mode != "legacy") || !ValidASCII(r.InvocationID, 256) || r.Owner == nil || !r.Owner.Valid() || r.Owner.SandboxUID != r.Sandbox.UID || r.Revision.RuntimeInstanceID != r.Owner.RuntimeInstanceID || r.Revision.AttachmentID != r.Owner.AttachmentID || r.Revision.RouteGeneration != r.Owner.RouteGeneration {
		return false
	}
	switch r.Operation {
	case OpSetBinding:
		_, isNull, err := r.DecodeBindingInput()
		return err == nil && r.Hook == nil && r.Revision.SpecGeneration > 0 && r.Attachment.Network.Valid() && ((isNull && r.Attachment.Native == nil) || (!isNull && (r.Attachment.Native == nil || r.Attachment.Native.Valid())))
	case OpLifecycleHook:
		return r.Binding == nil && r.Hook != nil && r.Hook.Name == HookRuntimeReady && r.Hook.Sequence > 0 && r.Attachment.Network.Valid() && r.Attachment.Native.Valid()
	case OpRemoveBinding:
		return r.Binding == nil && r.Hook == nil && r.Attachment.Native == nil
	}
	return false
}
func (m *WorkspaceMount) UnmarshalJSON(data []byte) error {
	var raw struct {
		Claim, SubPath, MountPath string
		ReadOnly                  *bool
	}
	if err := DecodeStrictJSON(data, &raw); err != nil || raw.ReadOnly == nil {
		return errors.Join(err, errors.New("invalid mount or missing readOnly"))
	}
	*m = WorkspaceMount{raw.Claim, raw.SubPath, raw.MountPath, *raw.ReadOnly}
	return nil
}
func DecodeSources(raw []byte) (SourceConfig, error) {
	var list []struct {
		Claim    string          `json:"claim"`
		SubPath  json.RawMessage `json:"subPath"`
		ReadOnly *bool           `json:"readOnly"`
	}
	if err := DecodeStrictJSON(raw, &list); err != nil || len(list) == 0 {
		return SourceConfig{}, errors.Join(err, errors.New("sources must be non-empty JSON array"))
	}
	byClaim, canon := make(map[string]SourcePolicy, len(list)), make([]SourcePolicy, 0, len(list))
	for i, s := range list {
		var sub string
		if t := bytes.TrimSpace(s.SubPath); len(t) > 0 && (t[0] != '"' || json.Unmarshal(t, &sub) != nil || (sub != "" && !ValidPath(sub, false))) {
			return SourceConfig{}, fmt.Errorf("source %d invalid subPath", i)
		}
		if len(s.Claim) > 253 || !claimRe.MatchString(s.Claim) || s.ReadOnly == nil || byClaim[s.Claim].Claim != "" {
			return SourceConfig{}, fmt.Errorf("source %d invalid/duplicate claim", i)
		}
		pol := SourcePolicy{s.Claim, *s.ReadOnly, sub}
		byClaim[s.Claim], canon = pol, append(canon, pol)
	}
	slices.SortFunc(canon, func(a, b SourcePolicy) int { return cmp.Compare(a.Claim, b.Claim) })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(canon)
	return SourceConfig{fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))), byClaim}, nil
}
func (p Plan) Validate() error {
	if !revRe.MatchString(p.SourceRevision) || len(p.Mounts) < 1 || len(p.Mounts) > 32 {
		return errors.New("invalid sourceRevision or mount count")
	}
	for i, m := range p.Mounts {
		if len(m.Claim) > 253 || !claimRe.MatchString(m.Claim) || !ValidPath(m.SubPath, false) || !ValidPath(m.MountPath, true) || !(strings.HasPrefix(m.MountPath, "/mnt/") || strings.HasPrefix(m.MountPath, "/workspace/")) {
			return fmt.Errorf("mount %d invalid", i)
		}
		for _, prev := range p.Mounts[:i] {
			if PathsOverlap(prev.MountPath, m.MountPath) || (prev.Claim == m.Claim && prev.ReadOnly != m.ReadOnly && (PathsOverlap(prev.SubPath, m.SubPath) || PathsOverlap(strings.ToLower(prev.SubPath), strings.ToLower(m.SubPath)))) {
				return errors.New("overlapping targets or conflicting RO/RW access")
			}
		}
	}
	return nil
}

// Authorize checks sourceRevision and claim/readOnly policy; Pod volumeMounts
// already scope /pvc/<claim> to pol.SubPath, so m.SubPath is relative to it.
func (p Plan) Authorize(s SourceConfig) error {
	if err := p.Validate(); err != nil || p.SourceRevision != s.revision {
		return errors.Join(err, errors.New("sourceRevision unauthorized"))
	}
	for _, m := range p.Mounts {
		if pol, ok := s.byClaim[m.Claim]; !ok || (pol.ReadOnly && !m.ReadOnly) {
			return errors.New("workspace mount unauthorized")
		}
	}
	return nil
}
func ParsePlan(raw []byte, s SourceConfig) (Plan, error) {
	var p Plan
	if len(raw) > MaxPlanBytes || DecodeStrictJSON(raw, &p) != nil || p.Authorize(s) != nil {
		return Plan{}, fmt.Errorf("%w: invalid or unauthorized plan", ErrInput)
	}
	return p, nil
}
func PathsOverlap(a, b string) bool {
	return a == b || (a == "/" && strings.HasPrefix(b, "/")) || (b == "/" && strings.HasPrefix(a, "/")) || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func ValidASCII(s string, maxLen int) bool {
	return s != "" && len(s) <= maxLen && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e }) == -1
}
func ValidPath(p string, abs bool) bool {
	if p == "" || p == "." || p != filepath.ToSlash(filepath.Clean(p)) || len(p) > 4095 || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\\\uFFFD") || p == ".." || strings.HasPrefix(p, "../") || strings.IndexFunc(p, unicode.IsControl) != -1 || slices.ContainsFunc(strings.Split(p, "/"), func(c string) bool { return len(c) > 255 }) {
		return false
	}
	return (!abs && !strings.HasPrefix(p, "/")) || (abs && strings.HasPrefix(p, "/") && p != "/" && p != "/proc" && !strings.HasPrefix(p, "/proc/") && p != "/dev/fd" && !strings.HasPrefix(p, "/dev/fd/"))
}
func ReadBoundedJSON(r io.Reader, dst any, limit int64) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errors.Join(err, fmt.Errorf("JSON exceeds %d bytes", limit))
	}
	return DecodeStrictJSON(data, dst)
}
func DecodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !utf8.Valid(data) || dec.Decode(dst) != nil {
		return errors.New("invalid strict UTF-8 JSON")
	}
	_, err := dec.Token()
	return map[bool]error{!errors.Is(err, io.EOF): errors.New("expected single JSON value")}[true]
}
