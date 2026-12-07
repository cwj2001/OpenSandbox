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

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/publisher"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/slot"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == slot.WorkerArg {
		slot.RunWorker()
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatalf("workspace-publisher: %v", err)
	}
}
func run(ctx context.Context, args []string, onListen func(net.Addr)) error {
	fs := flag.NewFlagSet("workspace-publisher", flag.ContinueOnError)
	listen, sourcesPath := fs.String("listen", "127.0.0.1:18082", "loopback listen addr"), fs.String("sources", "/etc/opensandbox/workspaces/sources.json", "sources JSON")
	stateDir, pvcRoot := fs.String("state", slot.DefaultStateDir, "state dir"), fs.String("pvc-root", slot.DefaultPVCRoot, "PVC root")
	netnsRoot, runtimeRoot := fs.String("netns-root", slot.DefaultNetNSRoot, "netns root"), fs.String("runtime-root", slot.DefaultRuntimeRoot, "runtime root")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.Join(err, errors.New("invalid flags"))
	}
	cfg := slot.Config{PVCRoot: *pvcRoot, NetNSRoot: *netnsRoot, RuntimeRoot: *runtimeRoot, StateDir: *stateDir}
	sources, sErr := readSourcesFile(*sourcesPath)
	if err := errors.Join(cfg.Validate(), validateListenAddr(*listen), sErr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	store, err := journal.Open(*stateDir)
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	driver := slot.NewLinuxDriver(cfg)
	pub, err := publisher.New(store, driver, sources, publisher.Options{})
	if err != nil {
		return errors.Join(err, ln.Close(), driver.Close(), store.Close())
	}
	if onListen != nil {
		onListen(ln.Addr())
	}
	srv := &http.Server{Handler: pub, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10}
	recCtx, recCancel := context.WithCancel(ctx)
	recDone, errCh := make(chan struct{}), make(chan error, 1)
	go func() { defer close(recDone); pub.Recover(recCtx) }()
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err = <-errCh:
	case <-ctx.Done():
	}
	recCancel()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer drainCancel()
	shErr := srv.Shutdown(drainCtx)
	<-recDone
	return errors.Join(map[bool]error{!errors.Is(err, http.ErrServerClosed): err}[true], shErr, pub.Close(drainCtx))
}
func validateListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	port, pErr := strconv.ParseUint(portStr, 10, 16)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() || pErr != nil || port == 0 {
		return errors.New("--listen must specify a numeric loopback IP and nonzero port")
	}
	return nil
}
func readSourcesFile(path string) (protocol.SourceConfig, error) {
	if !filepath.IsAbs(path) {
		return protocol.SourceConfig{}, errors.New("sources path must be absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // operator-configured path
	if err != nil {
		return protocol.SourceConfig{}, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return protocol.SourceConfig{}, errors.Join(err, errors.New("sources must be a regular file"))
	}
	raw, err := io.ReadAll(io.LimitReader(f, protocol.MaxFrameBytes+1))
	if err != nil || len(raw) > protocol.MaxFrameBytes {
		return protocol.SourceConfig{}, errors.Join(err, errors.New("sources file too large"))
	}
	return protocol.DecodeSources(raw)
}
