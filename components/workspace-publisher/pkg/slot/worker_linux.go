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
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

const (
	nfsdPath, nfsState, tapDev             = "/proc/fs/nfsd", "/var/lib/nfs", "vmtap0"
	nfsExportBin                           = "exportfs" //nolint:misspell // Linux nfs-utils binary
	fwChainIn, fwChainOut, revokedLatch    = "OSB-WS-IN", "OSB-WS-OUT", "revoked\n"
	stopBudget, fwRemove, fwFence, fwAllow = 5 * time.Second, 0, 1, 2
)

type workerSpec struct {
	Mode   string         `json:"mode"`
	Record journal.Record `json:"record"`
	Config Config         `json:"config"`
}
type workerReply struct {
	OK        bool   `json:"ok,omitempty"`
	Cookie    uint64 `json:"cookie,omitempty"`
	IfIndex   int    `json:"ifIndex,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
}
type slotWorkerHandle struct {
	control io.WriteCloser
	proc    *os.Process
	done    chan struct{}
	waitErr error
}

func (w *slotWorkerHandle) Done() <-chan struct{} { return w.done }
func (w *slotWorkerHandle) Exited() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}
func (w *slotWorkerHandle) Stop(ctx context.Context) error {
	_ = w.control.Close()
	_ = w.proc.Signal(unix.SIGTERM)
	grace := stopBudget
	if dl, ok := ctx.Deadline(); ok {
		grace = min(grace, max(time.Until(dl)/2, time.Millisecond))
	}
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-w.done:
		return w.waitErr
	case <-ctx.Done():
		_ = w.proc.Kill()
		return ctx.Err()
	case <-t.C:
		_ = w.proc.Kill()
	}
	select {
	case <-w.done:
		return w.waitErr
	case <-time.After(3 * time.Second):
		return errors.New("slot worker kill unconfirmed")
	}
}
func runCmd(ctx context.Context, stdin []byte, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr, cmd.WaitDelay = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}, time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.Output()
}
func (d *LinuxDriver) ProbeSlot(ctx context.Context, ns *os.File, r journal.Record) (ProbeResult, error) {
	_, rep, err := launchWorker(ctx, ns, workerSpec{Mode: ModeProbe, Record: r, Config: d.cfg})
	return ProbeResult{Cookie: rep.Cookie, IfIndex: rep.IfIndex}, err
}
func (d *LinuxDriver) StartServer(ctx context.Context, ns *os.File, r journal.Record) (WorkerHandle, error) {
	w, _, err := launchWorker(ctx, ns, workerSpec{Mode: ModeServe, Record: r, Config: d.cfg})
	return w, err
}
func (d *LinuxDriver) TeardownSlot(ctx context.Context, ns *os.File, r journal.Record, mode string) error {
	if mode != ModeClean && mode != ModeRevoke {
		return fmt.Errorf("invalid teardown mode %q", mode)
	}
	_, _, err := launchWorker(ctx, ns, workerSpec{Mode: mode, Record: r, Config: d.cfg})
	return err
}
func launchWorker(ctx context.Context, ns *os.File, spec workerSpec) (*slotWorkerHandle, workerReply, error) {
	inR, inW, e1 := os.Pipe()
	outR, outW, e2 := os.Pipe()
	cmd := exec.Command("/proc/self/exe", WorkerArg)
	cmd.ExtraFiles, cmd.Stdin, cmd.Stdout, cmd.Stderr = []*os.File{ns}, inR, outW, os.Stderr
	if spec.Mode != ModeProbe {
		cmd.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	}
	err := errors.Join(ctx.Err(), e1, e2)
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		closeFiles(inR, inW, outR, outW)
		return nil, workerReply{}, err
	}
	closeFiles(inR, outW)
	w := &slotWorkerHandle{control: inW, proc: cmd.Process, done: make(chan struct{})}
	go func() { w.waitErr = cmd.Wait(); close(w.done) }()
	stop := context.AfterFunc(ctx, func() { _ = inW.Close(); _ = cmd.Process.Signal(unix.SIGTERM); _ = outR.Close() })
	var rep workerReply
	if err = json.NewEncoder(inW).Encode(spec); err == nil {
		if line, rErr := bufio.NewReaderSize(outR, protocol.MaxFrameBytes).ReadSlice('\n'); rErr != nil {
			err = rErr
		} else {
			err = protocol.DecodeStrictJSON(line, &rep)
		}
	}
	stop()
	_ = outR.Close()
	if err == nil && (rep.Error != "" || !rep.OK) {
		base := map[string]error{"conflict": protocol.ErrConflict, "source-revoked": ErrSourceRevoked}[rep.ErrorCode]
		err = map[bool]error{base != nil: fmt.Errorf("%w: %s", base, rep.Error), base == nil: fmt.Errorf("slot %s: %s", spec.Mode, rep.Error)}[true]
	}
	if err != nil || ctx.Err() != nil {
		_ = inW.Close()
		_ = cmd.Process.Signal(unix.SIGTERM)
		t := time.NewTimer(stopBudget)
		select {
		case <-w.done:
			t.Stop()
		case <-t.C:
			_ = cmd.Process.Kill()
			<-w.done
			if spec.Mode == ModeServe && spec.Record.Endpoint != nil {
				rCtx, c := context.WithTimeout(context.Background(), stopBudget)
				spec.Mode, spec.Record.Phase, spec.Record.SourceRevoked = ModeRevoke, journal.PhaseRetiring, true
				_, _, _ = launchWorker(rCtx, ns, spec)
				c()
			}
		}
		return nil, workerReply{}, errors.Join(err, ctx.Err())
	}
	if spec.Mode != ModeServe {
		_ = inW.Close()
		<-w.done
		err = w.waitErr
	}
	return w, rep, err
}
func RunWorker() {
	runtime.LockOSThread()
	signal.Ignore(unix.SIGPIPE)
	var spec workerSpec
	in, sent, err := bufio.NewReaderSize(os.Stdin, protocol.MaxFrameBytes), false, unix.Setns(3, unix.CLONE_NEWNET)
	_ = unix.Close(3)
	if err == nil {
		if line, rErr := in.ReadSlice('\n'); rErr != nil {
			err = rErr
		} else if err = protocol.DecodeStrictJSON(line, &spec); err == nil {
			sent, err = operateSlot(in, spec)
		}
	}
	if err != nil {
		log.Printf("workspace slot worker: %v", err)
		if !sent {
			_ = json.NewEncoder(os.Stdout).Encode(workerReply{Error: err.Error(), ErrorCode: map[bool]string{errors.Is(err, protocol.ErrConflict): "conflict", errors.Is(err, ErrSourceRevoked): "source-revoked"}[true]})
		}
		os.Exit(1)
	}
}
func mountPrivateFS(src, dst, fs string, flags uintptr, data string) error {
	if err := unix.Mount(src, dst, fs, flags, data); err != nil {
		return err
	}
	return unix.Mount("", dst, "", unix.MS_PRIVATE, "")
}
func operateSlot(in *bufio.Reader, spec workerSpec) (bool, error) {
	sigCtx, stopSig := signal.NotifyContext(context.Background(), unix.SIGTERM)
	defer stopSig()
	ctx, cancel := context.WithTimeout(sigCtx, 27*time.Second)
	defer cancel()
	r := spec.Record
	sfd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	cookie, cErr := unix.GetsockoptUint64(sfd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	_ = unix.Close(sfd)
	if err := errors.Join(spec.Config.Validate(), cErr); err != nil || cookie == 0 {
		return false, errors.Join(errors.New("invalid slot config or SO_NETNS_COOKIE"), err)
	}
	if spec.Mode == ModeProbe {
		ifIdx, err := checkSlotNetwork(ctx, r, "")
		if err != nil {
			return false, err
		}
		return true, json.NewEncoder(os.Stdout).Encode(workerReply{OK: true, Cookie: cookie, IfIndex: ifIdx})
	}
	if r.Endpoint == nil || cookie != r.Endpoint.NS.Cookie || !r.Valid() {
		return false, protocol.ErrConflict
	}
	if spec.Mode == ModeRevoke {
		if !r.CutoffRequired() || r.Phase != journal.PhaseRetiring {
			return false, errors.New("revoke requires cutoff in retiring phase")
		}
		if err := latchAndFenceRevoke(ctx, spec.Config.StateDir, r); err != nil {
			return false, err
		}
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		return false, err
	}
	if err := mountPrivateFS("nfsd", nfsdPath, "nfsd", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return false, err
	}
	lockName := ".slot-" + protocol.Digest(r.Endpoint.NS)
	lockDir, lockFile, err := acquireVerifiedLock(spec.Config.StateDir, lockName, false)
	if err != nil {
		return false, err
	}
	defer closeFiles(lockFile, lockDir)
	if spec.Mode == ModeServe {
		if r.GuestRetired || r.CutoffRequired() {
			return false, errors.New("cannot serve after retirement or cutoff")
		}
		if _, err := checkSlotNetwork(ctx, r, ""); err != nil {
			return false, err
		}
		return runServer(ctx, sigCtx, in, r, spec.Config)
	}
	if err := removeServer(ctx, spec, lockDir, lockName); err != nil {
		return false, err
	}
	return true, json.NewEncoder(os.Stdout).Encode(workerReply{OK: true})
}
func slotFenceLockName(r journal.Record) string {
	return ".slot-" + protocol.Digest(r.Endpoint.NS) + "-" + r.Key()[:16] + ".fw"
}
func acquireVerifiedLock(stateDir, name string, blocking bool) (*os.File, *os.File, error) {
	dir, err := openAnchorDir(stateDir)
	if err != nil {
		return nil, nil, err
	}
	how, dirFD := map[bool]int{blocking: unix.LOCK_EX, !blocking: unix.LOCK_EX | unix.LOCK_NB}[true], int(dir.Fd())
	for range 8 {
		fd, err := unix.Openat2(dirFD, name, &unix.OpenHow{Flags: unix.O_CREAT | unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC, Mode: 0o600, Resolve: resolveSafe})
		if err != nil {
			return nil, nil, errors.Join(err, dir.Close())
		}
		f := os.NewFile(uintptr(fd), name)
		var st, linked unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || unix.Flock(fd, how) != nil {
			closeFiles(f, dir)
			return nil, nil, errors.Join(err, errors.New("slot lock failed"))
		}
		if err = unix.Fstatat(dirFD, name, &linked, unix.AT_SYMLINK_NOFOLLOW); err == nil && linked.Dev == st.Dev && linked.Ino == st.Ino {
			return dir, f, nil
		}
		_ = f.Close()
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return nil, nil, errors.Join(err, dir.Close())
		}
	}
	return nil, nil, errors.Join(errors.New("slot lock raced with unlink"), dir.Close())
}
func latchAndFenceRevoke(ctx context.Context, stateDir string, r journal.Record) error {
	dir, fw, err := acquireVerifiedLock(stateDir, slotFenceLockName(r), true)
	if err != nil {
		return err
	}
	defer closeFiles(fw, dir)
	_, wErr := fw.WriteAt([]byte(revokedLatch), 0)
	if err := errors.Join(wErr, fw.Truncate(int64(len(revokedLatch))), fw.Sync()); err != nil {
		return err
	}
	if owned, err := hasLoopbackAddress(ctx, r); err != nil || !owned {
		return err
	}
	return setFirewallMode(ctx, r, fwFence)
}
func openVerifiedSources(cfg Config, r journal.Record) ([]*os.File, error) {
	files, ids, err := OpenSources(cfg, r.Plan)
	if err != nil || !slices.Equal(ids, r.Endpoint.Sources) || !slices.Equal(ids, r.Sources) {
		closeFiles(files...)
		return nil, errors.Join(ErrSourceRevoked, err)
	}
	return files, nil
}
func journalAllowsServe(stateDir *os.File, r journal.Record) bool {
	f, err := openBeneath(stateDir, r.OwnerDigest()+".json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, p := unix.Stat_t{}, journal.Record{}
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && protocol.ReadBoundedJSON(f, &p, protocol.MaxFrameBytes) == nil && p.Valid() && p.Owner == r.Owner && p.Phase != journal.PhaseRetiring && p.Phase != journal.PhaseRetired && !p.CutoffRequired()
}
func commitServeFirewallAllow(ctx context.Context, cfg Config, r journal.Record) error {
	dir, fw, err := acquireVerifiedLock(cfg.StateDir, slotFenceLockName(r), true)
	if err != nil {
		return err
	}
	defer closeFiles(fw, dir)
	var buf [16]byte
	if n, err := fw.ReadAt(buf[:], 0); (err != nil && !errors.Is(err, io.EOF)) || bytes.HasPrefix(buf[:n], []byte(revokedLatch)) || !journalAllowsServe(dir, r) {
		_ = setFirewallMode(ctx, r, fwFence)
		return map[bool]error{err != nil && !errors.Is(err, io.EOF): err, err == nil || errors.Is(err, io.EOF): fmt.Errorf("%w: cutoff latched before allow", ErrSourceRevoked)}[true]
	}
	files, err := openVerifiedSources(cfg, r)
	closeFiles(files...)
	if err != nil {
		_ = setFirewallMode(ctx, r, fwFence)
		return err
	}
	return setFirewallMode(ctx, r, fwAllow)
}
func parseTapLink(raw []byte, wantIfIndex int) (int, error) {
	var links []struct {
		IfIndex  int      `json:"ifindex"`
		IfName   string   `json:"ifname"`
		Flags    []string `json:"flags"`
		LinkInfo struct {
			Kind string                `json:"info_kind"`
			Data struct{ Type string } `json:"info_data"`
		} `json:"linkinfo"`
	}
	if err := json.Unmarshal(raw, &links); err != nil || len(links) != 1 || links[0].IfIndex <= 0 || links[0].IfName != tapDev || !slices.Contains(links[0].Flags, "LOWER_UP") || links[0].LinkInfo.Kind != "tun" || links[0].LinkInfo.Data.Type != "tap" || (wantIfIndex > 0 && links[0].IfIndex != wantIfIndex) {
		return 0, fmt.Errorf("%w: invalid or changed %s TAP", protocol.ErrConflict, tapDev)
	}
	return links[0].IfIndex, nil
}
func checkSlotNetwork(ctx context.Context, r journal.Record, fromIP string) (int, error) {
	out, err := runCmd(ctx, nil, "ip", "-j", "-d", "link", "show", "dev", tapDev)
	wantIdx, guestIP := 0, ""
	if r.Endpoint != nil {
		wantIdx, guestIP = r.Endpoint.IfIndex, r.Endpoint.GuestIP
	} else if r.Native != nil {
		guestIP = r.Native.GuestIP
	}
	idx, pErr := parseTapLink(out, wantIdx)
	if err != nil || pErr != nil {
		return 0, errors.Join(fmt.Errorf("%w: invalid %s TAP", protocol.ErrConflict, tapDev), err, pErr)
	}
	if out, err = runCmd(ctx, nil, "ip", append([]string{"-o", "route", "get", guestIP}, map[bool][]string{fromIP != "": {"from", fromIP}}[true]...)...); err != nil || !strings.Contains(" "+string(out)+" ", " dev "+tapDev+" ") {
		return 0, fmt.Errorf("guest IP does not route via %s", tapDev)
	}
	return idx, nil
}
func addressLabel(r journal.Record) string { return "lo:" + r.Key()[:12] }
func firewallTag(r journal.Record) string  { return "osb-workspace-" + r.Key() }
func vipCmd(ctx context.Context, op string, r journal.Record) error {
	_, err := runCmd(ctx, nil, "ip", "addr", op, r.Endpoint.Gateway+"/32", "dev", "lo", "label", addressLabel(r))
	return err
}
func hasLoopbackAddress(ctx context.Context, r journal.Record) (bool, error) {
	out, err := runCmd(ctx, nil, "ip", "-4", "-o", "addr", "show")
	if err != nil {
		return false, err
	}
	return inspectAddrLines(out, r.Endpoint.Gateway, addressLabel(r))
}
func inspectAddrLines(out []byte, gateway, wantLabel string) (owned bool, err error) {
	for line := range bytes.SplitSeq(out, []byte{'\n'}) {
		head, _, _ := strings.Cut(string(line), `\`)
		if f := strings.Fields(head); len(f) >= 4 && f[2] == "inet" {
			if ip, pfx, _ := strings.Cut(f[3], "/"); ip == gateway {
				if f[1] != "lo" || pfx != "32" || f[len(f)-1] != wantLabel {
					return false, fmt.Errorf("%w: VIP %s owned elsewhere", protocol.ErrConflict, gateway)
				}
				owned = true
			}
		}
	}
	return owned, nil
}
func parseFilterChains(snap []byte) map[string][]string {
	chains := map[string][]string{}
	for raw := range bytes.SplitSeq(snap, []byte{'\n'}) {
		if s := strings.TrimSpace(string(raw)); strings.HasPrefix(s, "-N ") {
			chains[s[3:]] = chains[s[3:]]
		} else if ch, _, ok := strings.Cut(strings.TrimPrefix(s, ":"), " "); ok && strings.HasPrefix(s, ":") {
			chains[ch] = chains[ch]
		} else if ch, spec, ok := strings.Cut(strings.TrimPrefix(s, "-A "), " "); ok && strings.HasPrefix(s, "-A ") {
			chains[ch] = append(chains[ch], spec)
		}
	}
	return chains
}
func filterSpecs(r journal.Record, mode int) (in, out []string, jumps [2][2]string) {
	tag, srv, guest := firewallTag(r), r.Endpoint.Gateway+"/32", r.Endpoint.GuestIP+"/32"
	jumps = [2][2]string{{"INPUT", fmt.Sprintf("-d %s -m comment --comment %s -j %s", srv, tag, fwChainIn)}, {"OUTPUT", fmt.Sprintf("-s %s -m comment --comment %s -j %s", srv, tag, fwChainOut)}}
	in, out = []string{fmt.Sprintf("-d %s -m comment --comment %s -j DROP", srv, tag)}, []string{fmt.Sprintf("-s %s -m comment --comment %s -j DROP", srv, tag)}
	if mode == fwAllow {
		in = append([]string{fmt.Sprintf("-s %s -d %s -i %s -p tcp --dport 2049 -m comment --comment %s -j ACCEPT", guest, srv, tapDev, tag)}, in...)
		out = append([]string{fmt.Sprintf("-s %s -d %s -o %s -p tcp --sport 2049 -m conntrack --ctstate ESTABLISHED -m comment --comment %s -j ACCEPT", srv, guest, tapDev, tag)}, out...)
	}
	return in, out, jumps
}
func taggedSpecs(specs []string, tag string) (out []string) {
	for _, s := range specs {
		f := strings.Fields(s)
		for i := range len(f) - 1 {
			if f[i] == "--comment" && strings.Trim(f[i+1], `"`) == tag {
				out = append(out, s)
				break
			}
		}
	}
	return out
}
func parseRule(s string) (map[string]string, bool) {
	f, m := strings.Fields(s), map[string]string{}
	for i := 0; i < len(f); i += 2 {
		if f[i] == "!" || i+1 >= len(f) || f[i+1] == "!" {
			return nil, false
		}
		k, v := f[i], strings.Trim(f[i+1], `"`)
		if k == "-m" && (v == "tcp" || v == "comment" || v == "conntrack") {
			continue
		}
		if _, dup := m[k]; k == "-m" || dup {
			return nil, false
		}
		m[k] = v
	}
	return m, true
}
func ruleMatchesSpec(actual, expected string) bool {
	a, okA := parseRule(actual)
	e, okE := parseRule(expected)
	return okA && okE && maps.Equal(a, e)
}
func buildAtomicFilterTransaction(snap []byte, r journal.Record, mode int) ([]byte, bool) {
	chains, tag := parseFilterChains(snap), firewallTag(r)
	var b bytes.Buffer
	b.WriteString("*filter\n")
	if mode == fwRemove {
		for _, ch := range [2]string{"INPUT", "OUTPUT"} {
			for _, s := range taggedSpecs(chains[ch], tag) {
				fmt.Fprintf(&b, "-D %s %s\n", ch, s)
			}
		}
		for _, op := range [2]string{"-F ", "-X "} {
			for _, c := range [2]string{fwChainIn, fwChainOut} {
				if _, ok := chains[c]; ok {
					b.WriteString(op + c + "\n")
				}
			}
		}
		return append(b.Bytes(), "COMMIT\n"...), b.Len() > len("*filter\n")
	}
	inW, outW, jumps := filterSpecs(r, mode)
	b.WriteString(":" + fwChainIn + " - [0:0]\n:" + fwChainOut + " - [0:0]\n")
	for i, c := range [2]string{fwChainIn, fwChainOut} {
		b.WriteString("-F " + c + "\n")
		for _, rule := range [2][]string{inW, outW}[i] {
			fmt.Fprintf(&b, "-A %s %s\n", c, rule)
		}
	}
	for _, j := range jumps {
		if specs, tagged := chains[j[0]], taggedSpecs(chains[j[0]], tag); len(tagged) != 1 || len(specs) == 0 || !ruleMatchesSpec(specs[0], j[1]) {
			for _, s := range tagged {
				fmt.Fprintf(&b, "-D %s %s\n", j[0], s)
			}
			fmt.Fprintf(&b, "-I %s 1 %s\n", j[0], j[1])
		}
	}
	return append(b.Bytes(), "COMMIT\n"...), true
}
func verifyFilterSnapshot(snap []byte, r journal.Record, mode int) error {
	chains, tag := parseFilterChains(snap), firewallTag(r)
	if mode == fwRemove {
		_, hasIn := chains[fwChainIn]
		_, hasOut := chains[fwChainOut]
		return map[bool]error{hasIn || hasOut || len(taggedSpecs(chains["INPUT"], tag)) > 0 || len(taggedSpecs(chains["OUTPUT"], tag)) > 0: errors.New("slot firewall rules or chains remain")}[true]
	}
	inW, outW, jumps := filterSpecs(r, mode)
	for _, j := range jumps {
		if specs := chains[j[0]]; len(taggedSpecs(specs, tag)) != 1 || len(specs) == 0 || !ruleMatchesSpec(specs[0], j[1]) {
			return fmt.Errorf("slot %s jump invalid", j[0])
		}
	}
	return map[bool]error{!slices.EqualFunc(chains[fwChainIn], inW, ruleMatchesSpec) || !slices.EqualFunc(chains[fwChainOut], outW, ruleMatchesSpec): errors.New("slot custom chain rules invalid")}[true]
}
func setFirewallMode(ctx context.Context, r journal.Record, mode int) error {
	snap, err := runCmd(ctx, nil, "iptables", "-w", "2", "-S")
	if err != nil {
		return err
	}
	if tx, changed := buildAtomicFilterTransaction(snap, r, mode); changed {
		if _, err = runCmd(ctx, tx, "iptables-restore", "--noflush", "-w", "2", "-T", "filter"); err == nil {
			snap, err = runCmd(ctx, nil, "iptables", "-w", "2", "-S")
		}
		if err != nil {
			return err
		}
	}
	return verifyFilterSnapshot(snap, r, mode)
}
func nfsActive() (bool, error) {
	t, e1 := os.ReadFile(nfsdPath + "/threads")
	p, e2 := os.ReadFile(nfsdPath + "/portlist")
	n, e3 := strconv.Atoi(strings.TrimSpace(string(t)))
	return n != 0 || len(bytes.TrimSpace(p)) != 0, errors.Join(e1, e2, e3)
}
func stopNFS(ctx context.Context, owned bool) error {
	if active, err := nfsActive(); err != nil || !active {
		return err
	}
	if !owned {
		return errors.New("unowned nfsd active")
	}
	if _, err := runCmd(ctx, nil, "rpc.nfsd", "0"); err != nil {
		return err
	}
	active, err := nfsActive()
	return errors.Join(err, map[bool]error{active: errors.New("slot nfsd stop unconfirmed")}[true])
}
func verifyNFSState(thRaw, plRaw, verRaw []byte) error {
	if n, err := strconv.Atoi(strings.TrimSpace(string(thRaw))); err != nil || n <= 0 {
		return errors.New("nfsd threads not active")
	}
	ports := 0
	for l := range bytes.SplitSeq(plRaw, []byte{'\n'}) {
		if s := strings.TrimSpace(string(l)); s != "" && s != "tcp 2049" {
			return fmt.Errorf("unexpected nfsd listener %q", s)
		} else if s == "tcp 2049" {
			ports++
		}
	}
	f := strings.Fields(string(verRaw))
	return map[bool]error{ports == 0 || !slices.Contains(f, "+4.1") || !slices.Contains(f, "-4.0") || slices.ContainsFunc([]string{"+2", "+3", "+4.0", "+4.2"}, func(v string) bool { return slices.Contains(f, v) }): errors.New("nfsd not restricted to TCP NFSv4.1")}[true]
}
func verifyNFSListeners(tcpRaw, tcp6Raw []byte, gateway string) error {
	gw, err := netip.ParseAddr(gateway)
	if err != nil || !gw.Is4() {
		return errors.New("invalid NFS gateway")
	}
	b := gw.As4()
	want, matched := fmt.Sprintf("%08X:0801", binary.NativeEndian.Uint32(b[:])), 0
	for i, raw := range [2][]byte{tcpRaw, tcp6Raw} {
		for l := range bytes.SplitSeq(raw, []byte{'\n'}) {
			if f := strings.Fields(string(l)); len(f) >= 4 && f[3] == "0A" && strings.HasSuffix(f[1], ":0801") {
				if i == 1 || f[1] != want {
					return fmt.Errorf("unexpected NFS listener %s", f[1])
				}
				matched++
			}
		}
	}
	return map[bool]error{matched == 0: errors.New("NFS gateway listener missing")}[true]
}
func checkNFS(gateway string) error {
	th, e1 := os.ReadFile(nfsdPath + "/threads")
	pl, e2 := os.ReadFile(nfsdPath + "/portlist")
	vr, e3 := os.ReadFile(nfsdPath + "/versions")
	tcp, e4 := os.ReadFile("/proc/thread-self/net/tcp")
	tcp6, e5 := os.ReadFile("/proc/thread-self/net/tcp6")
	if err := errors.Join(e1, e2, e3, e4, map[bool]error{!errors.Is(e5, os.ErrNotExist): e5}[true]); err != nil {
		return err
	}
	return errors.Join(verifyNFSState(th, pl, vr), verifyNFSListeners(tcp, tcp6, gateway))
}
func removeServer(ctx context.Context, spec workerSpec, lockDir *os.File, lockName string) error {
	r := spec.Record
	if spec.Mode == ModeClean && (r.Phase != journal.PhaseRetiring || (r.ApplyIntent && !r.GuestRetired)) {
		return errors.New("clean requires confirmed guest retirement")
	}
	owned, err := hasLoopbackAddress(ctx, r)
	if err != nil {
		return err
	}
	var fErr error
	if owned {
		fCtx, fc := context.WithTimeout(ctx, stopBudget)
		defer fc()
		fErr = setFirewallMode(fCtx, r, fwFence)
	}
	sCtx, sc := context.WithTimeout(context.Background(), stopBudget)
	defer sc()
	if err := errors.Join(fErr, stopNFS(sCtx, owned)); err != nil {
		return err
	}
	if owned {
		_, eErr := runCmd(ctx, nil, nfsExportBin, "-f")
		exp, rErr := os.ReadFile(nfsdPath + "/exports")
		if eErr != nil || rErr != nil || slices.ContainsFunc(bytes.Split(exp, []byte{'\n'}), func(l []byte) bool { l = bytes.TrimSpace(l); return len(l) > 0 && l[0] != '#' }) {
			return errors.Join(eErr, rErr, errors.New("slot nfsd still has active exports"))
		}
	}
	if err := setFirewallMode(ctx, r, fwRemove); err != nil {
		return err
	}
	if owned && vipCmd(ctx, "del", r) != nil {
		return errors.New("slot VIP delete failed")
	}
	if rem, err := hasLoopbackAddress(ctx, r); err != nil || rem {
		return errors.Join(err, errors.New("slot VIP remains"))
	}
	if spec.Mode == ModeClean {
		if fwDir, fw, err := acquireVerifiedLock(spec.Config.StateDir, slotFenceLockName(r), true); err == nil {
			_ = unix.Unlinkat(int(fwDir.Fd()), slotFenceLockName(r), 0)
			closeFiles(fw, fwDir)
		}
	}
	_ = unix.Unlinkat(int(lockDir.Fd()), lockName, 0)
	return nil
}
func cleanupServer(r journal.Record, owned, fwUp, vipAdded, nfsUp, sent bool, mountd *exec.Cmd, mountdDone chan error) (err error) {
	cCtx, c := context.WithTimeout(context.Background(), stopBudget)
	defer c()
	if fwUp && (nfsUp || owned) {
		err = setFirewallMode(cCtx, r, fwFence)
	}
	nfsStopped := !nfsUp
	if nfsUp {
		e := stopNFS(cCtx, true)
		nfsStopped, err = e == nil, errors.Join(err, e)
	}
	if mountd != nil {
		_ = mountd.Process.Kill()
		select {
		case <-mountdDone:
		case <-cCtx.Done():
			err = errors.Join(err, errors.New("mountd exit timeout"))
		}
	}
	if !sent && nfsStopped && fwUp && !owned {
		err = errors.Join(err, setFirewallMode(cCtx, r, fwRemove))
	}
	if !sent && nfsStopped && vipAdded {
		err = errors.Join(err, vipCmd(cCtx, "del", r))
	}
	return err
}
func runServer(ctx, sigCtx context.Context, in *bufio.Reader, r journal.Record, cfg Config) (sent bool, retErr error) {
	if err := mountPrivateFS("tmpfs", nfsState, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0755,size=8m"); err != nil {
		return false, err
	}
	if err := errors.Join(os.WriteFile(nfsState+"/etab", nil, 0o600), os.WriteFile(nfsState+"/rmtab", nil, 0o600)); err != nil {
		return false, err
	}
	exportRoot := nfsState + "/export-root"
	if err := stageExports(r, cfg, exportRoot); err != nil {
		if errors.Is(err, ErrSourceRevoked) {
			cCtx, c := context.WithTimeout(context.Background(), stopBudget)
			if ok, _ := hasLoopbackAddress(cCtx, r); ok {
				_ = errors.Join(setFirewallMode(cCtx, r, fwFence), stopNFS(cCtx, true))
			}
			c()
		}
		return false, err
	}
	owned, err := hasLoopbackAddress(ctx, r)
	if err != nil || stopNFS(ctx, owned) != nil {
		return false, errors.Join(err, errors.New("slot pre-start failed"))
	}
	var fwUp, vipAdded, nfsUp bool
	var mountd *exec.Cmd
	var mountdDone chan error
	defer func() {
		retErr = errors.Join(retErr, cleanupServer(r, owned, fwUp, vipAdded, nfsUp, sent, mountd, mountdDone))
	}()
	if err = setFirewallMode(ctx, r, fwFence); err != nil {
		return false, err
	}
	if fwUp = true; !owned {
		if err = vipCmd(ctx, "add", r); err != nil {
			return false, err
		}
		vipAdded = true
	}
	for _, step := range []func() error{
		func() error { _, e := checkSlotNetwork(ctx, r, r.Endpoint.Gateway); return e },
		func() error { return exportSlotTree(ctx, exportRoot, r) },
		func() error { mountd, mountdDone, err = startNFSStack(ctx, r.Endpoint.Gateway, &nfsUp); return err },
		func() error { return checkNFS(r.Endpoint.Gateway) },
		func() error { return commitServeFirewallAllow(ctx, cfg, r) },
		func() error { return json.NewEncoder(os.Stdout).Encode(workerReply{OK: true}) },
	} {
		if err := step(); err != nil {
			return false, err
		}
	}
	sent = true
	parentGone := make(chan struct{})
	go func() { _, _ = in.ReadByte(); close(parentGone) }()
	select {
	case <-parentGone:
	case <-sigCtx.Done():
	case err := <-mountdDone:
		return true, fmt.Errorf("rpc.mountd exited: %w", err)
	}
	return true, nil
}
func startNFSStack(ctx context.Context, gateway string, nfsUp *bool) (*exec.Cmd, chan error, error) {
	mountd := exec.Command("rpc.mountd", "-F", "-N", "2", "-N", "3", "-s", nfsState)
	mountd.SysProcAttr, mountd.Stdout, mountd.Stderr = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}, os.Stderr, os.Stderr
	if err := mountd.Start(); err != nil {
		return nil, nil, err
	}
	mountdDone := make(chan error, 1)
	go func() { mountdDone <- mountd.Wait(); close(mountdDone) }()
	avail, err := os.ReadFile(nfsdPath + "/versions")
	if err != nil {
		return mountd, mountdDone, err
	}
	f := strings.Fields(string(avail))
	*nfsUp = true
	if _, err := runCmd(ctx, nil, "rpc.nfsd", append(append([]string{"-H", gateway, "-U"}, map[bool][]string{slices.Contains(f, "+2") || slices.Contains(f, "-2"): {"-N", "2"}}[true]...), "-N", "3", "-N", "4.0", "-N", "4.2", "-V", "4.1", "-G", "10", "-L", "10", "1")...); err != nil {
		return mountd, mountdDone, err
	}
	// Ephemeral nfsState trades RFC 8881 fcntl lock reclaim across restart for <5s Fastlet timeouts; data-plane I/O recovers automatically.
	_ = os.WriteFile(nfsdPath+"/v4_end_grace", []byte("Y"), 0)
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		b, err := os.ReadFile(nfsdPath + "/v4_end_grace")
		if err != nil || strings.TrimSpace(string(b)) == "Y" {
			return mountd, mountdDone, err
		}
		select {
		case err := <-mountdDone:
			return mountd, mountdDone, fmt.Errorf("rpc.mountd exited during grace: %w", err)
		case <-ctx.Done():
			return mountd, mountdDone, ctx.Err()
		case <-t.C:
		}
	}
}
func exportSlotTree(ctx context.Context, exportRoot string, r journal.Record) error {
	exp := func(dir, fsid string, ro, mnt bool) error {
		_, err := runCmd(ctx, nil, nfsExportBin, "-i", "-o", "fsid="+fsid+",sec=sys,sync,root_squash,no_all_squash,insecure,nohide,subtree_check,"+map[bool]string{ro: "ro", !ro: "rw"}[true]+map[bool]string{mnt: ",mountpoint"}[true], r.Endpoint.GuestIP+":"+dir)
		return err
	}
	if err := exp(exportRoot, "0", true, false); err != nil {
		return err
	}
	for i, m := range r.Plan.Mounts {
		h := protocol.Digest([2]any{r.Key(), i})
		if err := exp(fmt.Sprintf("%s/v%d", exportRoot, i), h[:8]+"-"+h[8:12]+"-"+h[12:16]+"-"+h[16:20]+"-"+h[20:32], m.ReadOnly, true); err != nil {
			return err
		}
	}
	return nil
}
func stageExports(r journal.Record, cfg Config, exportRoot string) error {
	files, err := openVerifiedSources(cfg, r)
	if err != nil {
		return err
	}
	defer closeFiles(files...)
	if err := os.Mkdir(exportRoot, 0o755); err != nil { //nolint:gosec // private tmpfs pseudoroot
		return err
	}
	rootFD, err := openAnchorDir(exportRoot)
	if err != nil {
		return err
	}
	defer func() { _ = rootFD.Close() }()
	for i, src := range files {
		if err := cloneExportMount(rootFD, src, fmt.Sprintf("v%d", i), r.Plan.Mounts[i].ReadOnly); err != nil {
			return err
		}
	}
	mi, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for i := range files {
		sp := fmt.Sprintf("%s/v%d", exportRoot, i)
		if covered, cErr := hasStagedDescendantSubmount(mi, sp); cErr != nil {
			return cErr
		} else if covered {
			_ = unix.Unmount(sp, unix.MNT_DETACH)
			return fmt.Errorf("%w: mount %d contains nested submounts", ErrSourceRevoked, i)
		}
	}
	f2, err := openVerifiedSources(cfg, r)
	closeFiles(f2...)
	return err
}
func cloneExportMount(rootFD, src *os.File, name string, readOnly bool) error {
	if err := unix.Mkdirat(int(rootFD.Fd()), name, 0o755); err != nil {
		return err
	}
	dst, err := openBeneath(rootFD, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()
	tfd, err := unix.OpenTree(int(src.Fd()), "", unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
	runtime.KeepAlive(src)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(tfd) }()
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOSUID | map[bool]uint64{readOnly: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOEXEC}[true]}
	if err := unix.MountSetattr(tfd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
		return err
	}
	return unix.MoveMount(tfd, "", int(dst.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
}
func hasStagedDescendantSubmount(mi []byte, stagePath string) (bool, error) {
	clean, prefix, found := filepath.Clean(stagePath), filepath.Clean(stagePath)+"/", false
	for _, e := range parseMountInfoByID(mi) {
		if mp := filepath.Clean(e.mountPoint); mp == clean {
			found = true
		} else if strings.HasPrefix(mp, prefix) {
			return true, nil
		}
	}
	return false, map[bool]error{!found: errors.New("staged mount missing from mountinfo")}[true]
}
