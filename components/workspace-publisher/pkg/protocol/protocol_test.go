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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testOwner() Owner {
	return Owner{
		SandboxUID:         "sbx-1",
		FastletPodUID:      "pod-1",
		RuntimeInstanceID:  "rt-1",
		InstanceGeneration: 1,
		AssignmentAttempt:  1,
		RouteGeneration:    1,
		AttachmentID:       "att-1",
	}
}

func testNetwork() NetworkAttachment {
	return NetworkAttachment{
		IP:          "10.200.0.2",
		Gateway:     "10.200.0.1",
		PrivateCIDR: "10.200.0.0/30",
		HostVeth:    "veth0",
	}
}

func testNative() *NativeAttachment {
	return &NativeAttachment{
		NetNSPath:     "/run/netns/slot-1",
		NetNSInode:    4026532200,
		GuestIP:       "10.200.0.2",
		VsockUDSPath:  "/var/lib/fast-sandbox/firecracker/slot-1/v.sock",
		VsockUDSDev:   2049,
		VsockUDSInode: 998877,
		VsockCID:      3,
	}
}

func TestNativeAttachmentWireAndValidation(t *testing.T) {
	t.Parallel()
	raw := `{"netnsPath":"/run/netns/slot-1","netnsInode":"4026532200","guestIp":"10.200.0.2","vsockUdsPath":"/var/lib/fast-sandbox/firecracker/slot-1/v.sock","vsockUdsDev":"2049","vsockUdsInode":"998877","vsockCid":42}`
	var got NativeAttachment
	if err := DecodeStrictJSON([]byte(raw), &got); err != nil {
		t.Fatalf("DecodeStrictJSON: %v", err)
	}
	if !got.Valid() || got.NetNSInode != 4026532200 || got.VsockUDSDev != 2049 || got.VsockUDSInode != 998877 || got.VsockCID != 42 {
		t.Fatalf("unexpected decoded NativeAttachment: %+v", got)
	}
	for _, badCID := range []uint32{0, 1, 2, ^uint32(0)} {
		n := testNative()
		n.VsockCID = badCID
		if n.Valid() {
			t.Fatalf("expected VsockCID=%d to be rejected", badCID)
		}
	}
	for _, mutate := range []func(*NativeAttachment){
		func(n *NativeAttachment) { n.NetNSInode = 0 },
		func(n *NativeAttachment) { n.VsockUDSDev = 0 },
		func(n *NativeAttachment) { n.VsockUDSInode = 0 },
		func(n *NativeAttachment) { n.NetNSPath = "/proc/1/ns/net" },
		func(n *NativeAttachment) { n.GuestIP = "127.0.0.1" },
		func(n *NativeAttachment) { n.GuestIP = "::1" },
	} {
		n := testNative()
		mutate(n)
		if n.Valid() {
			t.Fatalf("expected mutated NativeAttachment %+v to fail validation", n)
		}
	}
}

func TestDecodeSourcesCanonicalRevisionAndAuthorize(t *testing.T) {
	t.Parallel()
	rawA := `[{"claim":"pvc-b","readOnly":true,"subPath":"team&a/sub"},{"claim":"pvc-a","readOnly":false,"subPath":"tenant-root"}]`
	rawB := `[{"claim":"pvc-a","subPath":"tenant-root","readOnly":false},{"claim":"pvc-b","readOnly":true,"subPath":"team&a/sub"}]`
	cfgA, err := DecodeSources([]byte(rawA))
	if err != nil {
		t.Fatalf("DecodeSources A: %v", err)
	}
	cfgB, err := DecodeSources([]byte(rawB))
	if err != nil {
		t.Fatalf("DecodeSources B: %v", err)
	}
	if cfgA.Revision() != cfgB.Revision() {
		t.Fatalf("revisions differ: %s vs %s", cfgA.Revision(), cfgB.Revision())
	}
	// Verify SetEscapeHTML(false) on '&' in canonical JSON.
	wantSum := sha256.Sum256([]byte(`[{"claim":"pvc-a","readOnly":false,"subPath":"tenant-root"},{"claim":"pvc-b","readOnly":true,"subPath":"team&a/sub"}]`))
	if want := hex.EncodeToString(wantSum[:]); cfgA.Revision() != want {
		t.Fatalf("revision = %s, want %s", cfgA.Revision(), want)
	}

	// SubPath in plan is relative to Pod volumeMount (already scoped to pol.SubPath); must NOT require pol.SubPath prefix.
	planJSON := `{"sourceRevision":"` + cfgA.Revision() + `","mounts":[{"claim":"pvc-a","subPath":"proj/src","mountPath":"/workspace/app","readOnly":false},{"claim":"pvc-b","subPath":"datasets/v1","mountPath":"/mnt/data","readOnly":true}]}`
	plan, err := ParsePlan([]byte(planJSON), cfgA)
	if err != nil {
		t.Fatalf("ParsePlan valid: %v", err)
	}
	if len(plan.Mounts) != 2 {
		t.Fatalf("unexpected mounts: %+v", plan.Mounts)
	}

	// Reject RW on RO source policy.
	roViolation := `{"sourceRevision":"` + cfgA.Revision() + `","mounts":[{"claim":"pvc-b","subPath":"datasets/v1","mountPath":"/mnt/data","readOnly":false}]}`
	if _, err := ParsePlan([]byte(roViolation), cfgA); err == nil {
		t.Fatal("expected RW mount on RO claim to fail")
	}

	// Reject missing explicit readOnly field.
	missingRO := `{"sourceRevision":"` + cfgA.Revision() + `","mounts":[{"claim":"pvc-a","subPath":"proj","mountPath":"/workspace/app"}]}`
	if _, err := ParsePlan([]byte(missingRO), cfgA); err == nil {
		t.Fatal("expected missing readOnly to fail")
	}

	// Reject overlapping targets and case-insensitive RO/RW claim overlap.
	overlapTarget := `{"sourceRevision":"` + cfgA.Revision() + `","mounts":[{"claim":"pvc-a","subPath":"a","mountPath":"/workspace/app","readOnly":false},{"claim":"pvc-b","subPath":"b","mountPath":"/workspace/app/sub","readOnly":true}]}`
	if _, err := ParsePlan([]byte(overlapTarget), cfgA); err == nil {
		t.Fatal("expected overlapping mountPath to fail")
	}
	overlapMode := `{"sourceRevision":"` + cfgA.Revision() + `","mounts":[{"claim":"pvc-a","subPath":"Dir/sub","mountPath":"/workspace/a","readOnly":false},{"claim":"pvc-a","subPath":"dir","mountPath":"/mnt/b","readOnly":true}]}`
	if _, err := ParsePlan([]byte(overlapMode), cfgA); err == nil {
		t.Fatal("expected case-insensitive RO/RW overlap to fail")
	}

	// Reject bad source configs.
	for _, bad := range []string{
		`[]`,
		`[{"claim":"pvc-a","readOnly":true},{"claim":"pvc-a","readOnly":false}]`,
		`[{"claim":"pvc-a"}]`,
		`[{"claim":"pvc-a","readOnly":true,"subPath":null}]`,
		`[{"claim":"pvc-a","readOnly":true,"subPath":"../escape"}]`,
		`[{"claim":"BAD_CLAIM","readOnly":true}]`,
	} {
		if _, err := DecodeSources([]byte(bad)); err == nil {
			t.Fatalf("expected DecodeSources(%s) to fail", bad)
		}
	}
}

func TestActionRequestValidationMatrix(t *testing.T) {
	t.Parallel()
	mkBase := func(op string) ActionRequest {
		o := testOwner()
		var req ActionRequest
		req.APIVersion = ActionsAPIVersionV2
		req.Operation = op
		req.InvocationID = "inv-1"
		req.Sandbox = SandboxIdentity{UID: o.SandboxUID}
		req.Owner = &o
		req.Revision.SpecGeneration = 1
		req.Revision.RuntimeInstanceID = o.RuntimeInstanceID
		req.Revision.AttachmentID = o.AttachmentID
		req.Revision.RouteGeneration = o.RouteGeneration
		req.Attachment.Network = testNetwork()
		return req
	}

	setReq := mkBase(OpSetBinding)
	setReq.Binding = &struct {
		Input json.RawMessage `json:"input,omitempty"`
	}{Input: json.RawMessage(`"{}"`)}
	if !setReq.Valid() {
		t.Fatal("expected SET_BINDING without native to be valid")
	}
	setReq.Attachment.Native = testNative()
	if !setReq.Valid() {
		t.Fatal("expected SET_BINDING with native to be valid")
	}
	setReq.Binding.Input = json.RawMessage(`null`)
	if setReq.Valid() {
		t.Fatal("expected SET_BINDING null with native to be rejected")
	}
	setReq.Attachment.Native = nil
	if !setReq.Valid() {
		t.Fatal("expected SET_BINDING null without native to be valid")
	}

	hookReq := mkBase(OpLifecycleHook)
	hookReq.Hook = &struct {
		Name     string `json:"name"`
		Sequence int64  `json:"sequence"`
	}{Name: HookRuntimeReady, Sequence: 1}
	if hookReq.Valid() {
		t.Fatal("expected LIFECYCLE_HOOK without native to be rejected")
	}
	hookReq.Attachment.Native = testNative()
	if !hookReq.Valid() {
		t.Fatal("expected LIFECYCLE_HOOK with native to be valid")
	}

	rmReq := mkBase(OpRemoveBinding)
	if !rmReq.Valid() {
		t.Fatal("expected REMOVE_BINDING without native to be valid")
	}
	rmReq.Attachment.Native = testNative()
	if rmReq.Valid() {
		t.Fatal("expected REMOVE_BINDING with native to be rejected")
	}
}

func TestOwnerAfterAndStrictJSONAndPaths(t *testing.T) {
	t.Parallel()
	a := testOwner()
	b := a
	b.RouteGeneration = 2
	if !b.After(a) || a.After(b) || a.After(a) {
		t.Fatal("unexpected Owner.After ordering")
	}
	c := a
	c.SandboxUID = "sbx-2"
	c.InstanceGeneration = 99
	if c.After(a) {
		t.Fatal("Owner.After must require identical SandboxUID")
	}

	var dst struct {
		A int `json:"a"`
	}
	if err := DecodeStrictJSON([]byte(`{"a":1,"extra":2}`), &dst); err == nil {
		t.Fatal("expected unknown field rejection")
	}
	if err := DecodeStrictJSON([]byte(`{"a":1}{"a":2}`), &dst); err == nil {
		t.Fatal("expected trailing token rejection")
	}
	if err := ReadBoundedJSON(strings.NewReader(`{"a":1}`), &dst, 4); err == nil {
		t.Fatal("expected size limit rejection")
	}

	for _, bad := range []string{"", ".", "..", "../a", "/proc/self", "/dev/fd/3", "a\\b", "a\x00b", strings.Repeat("x", 256)} {
		if ValidPath(bad, true) || ValidPath(bad, false) {
			t.Fatalf("expected ValidPath(%q) to fail", bad)
		}
	}
}
