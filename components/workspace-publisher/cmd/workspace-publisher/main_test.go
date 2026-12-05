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

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

func TestValidateListenAddr(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"127.0.0.1:18082", "[::1]:18082"} {
		if err := validateListenAddr(ok); err != nil {
			t.Fatalf("expected %q valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:18082", "localhost:18082", "127.0.0.1:0", "10.0.0.1:80", "bad"} {
		if err := validateListenAddr(bad); err == nil {
			t.Fatalf("expected %q rejected", bad)
		}
	}
}

func TestReadSourcesFileChecksRegularNonBlockingAndSize(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "sources.json")
	if err := os.WriteFile(good, []byte(`[{"claim":"pvc-a","readOnly":false}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := readSourcesFile(good)
	if err != nil || cfg.Revision() == "" {
		t.Fatalf("readSourcesFile valid: cfg=%+v err=%v", cfg, err)
	}
	if _, err := readSourcesFile("relative/sources.json"); err == nil {
		t.Fatal("expected relative path rejection")
	}
	fifo := filepath.Join(dir, "sources.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSourcesFile(fifo); err == nil {
		t.Fatal("expected FIFO sources path rejection without blocking")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte(strings.Repeat(" ", protocol.MaxFrameBytes+2)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSourcesFile(big); err == nil {
		t.Fatal("expected oversized sources rejection")
	}
}

func TestRunServesHealthStatusAndShutsDown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "sources.json")
	srcRaw := `[{"claim":"pvc-a","readOnly":false}]`
	if err := os.WriteFile(srcPath, []byte(srcRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	wantCfg, _ := protocol.DecodeSources([]byte(srcRaw))
	stateDir := filepath.Join(dir, "state")

	// Reserve an ephemeral free port on loopback.
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--listen=" + listenAddr,
			"--sources=" + srcPath,
			"--state=" + stateDir,
			"--pvc-root=" + filepath.Join(dir, "pvc"),
			"--netns-root=" + filepath.Join(dir, "netns"),
			"--runtime-root=" + filepath.Join(dir, "runtime"),
		}, func(a net.Addr) { readyCh <- a.String() })
	}()

	addr := <-readyCh
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	stResp, err := http.Get("http://" + addr + protocol.StatusPath)
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("/status failed: resp=%v err=%v", stResp, err)
	}
	var status protocol.StatusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	_ = stResp.Body.Close()
	if !status.Ready || status.SourceRevision != wantCfg.Revision() || !status.NativeAttachment || !status.OwnerStatus {
		t.Fatalf("unexpected status: %+v", status)
	}

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+protocol.StatusPath, nil)
	req.Header.Set(protocol.HeaderSandboxUID, "sbx-1")
	forbResp, err := http.DefaultClient.Do(req)
	if err != nil || forbResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on relay header, got resp=%v err=%v", forbResp, err)
	}
	_ = forbResp.Body.Close()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("clean shutdown error: %v", err)
	}
}
