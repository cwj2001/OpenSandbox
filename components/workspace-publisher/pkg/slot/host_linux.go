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
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/alibaba/opensandbox/workspace-publisher/pkg/journal"
	"github.com/alibaba/opensandbox/workspace-publisher/pkg/protocol"
)

const resolveSafe = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

type vsockSlot struct {
	native   protocol.NativeAttachment
	file     *os.File
	inFlight int
}
type LinuxDriver struct {
	cfg    Config
	mu     sync.Mutex
	closed bool
	slots  map[protocol.Owner]*vsockSlot
}
type mountInfoEntry struct{ sbRoot, mountPoint, fsType, source, superOpts string }

func NewLinuxDriver(cfg Config) *LinuxDriver {
	return &LinuxDriver{cfg: cfg.normalized(), slots: map[protocol.Owner]*vsockSlot{}}
}
func (d *LinuxDriver) VerifySources(p protocol.Plan) ([]journal.SourceIdentity, error) {
	files, ids, err := OpenSources(d.cfg, p)
	closeFiles(files...)
	return ids, err
}
func (d *LinuxDriver) OpenNetNS(path string, ino uint64) (*os.File, journal.NSIdentity, error) {
	return OpenNetNS(d.cfg, path, ino)
}
func (d *LinuxDriver) PinVsock(o protocol.Owner, n protocol.NativeAttachment) error {
	_, err := d.acquireVsockPin(o, n, false)
	return err
}
func (d *LinuxDriver) CallGuest(ctx context.Context, o protocol.Owner, n protocol.NativeAttachment, req protocol.GuestRequest, want string) (protocol.GuestResponse, error) {
	sock, err := d.acquireVsockPin(o, n, true)
	if err != nil {
		return protocol.GuestResponse{}, err
	}
	defer func() { _ = sock.Close() }()
	return CallGuestOnSocket(ctx, sock, req, want)
}
func (d *LinuxDriver) ReleaseVsock(owner protocol.Owner) {
	d.mu.Lock()
	s := d.slots[owner]
	delete(d.slots, owner)
	d.mu.Unlock()
	if s != nil {
		closeFiles(s.file)
	}
}
func (d *LinuxDriver) Close() (err error) {
	d.mu.Lock()
	old := d.slots
	d.closed, d.slots = true, map[protocol.Owner]*vsockSlot{}
	d.mu.Unlock()
	for _, s := range old {
		if s != nil && s.file != nil {
			err = errors.Join(err, s.file.Close())
		}
	}
	return err
}
func (d *LinuxDriver) acquireVsockPin(owner protocol.Owner, native protocol.NativeAttachment, wantDup bool) (*os.File, error) {
	dup := func(s *vsockSlot) (*os.File, error) {
		if s.native != native {
			return nil, fmt.Errorf("%w: pinned vsock mismatch", protocol.ErrConflict)
		}
		if !wantDup {
			return nil, nil //nolint:nilnil // nil file signals pin check success
		}
		defer runtime.KeepAlive(s.file)
		fd, err := unix.FcntlInt(s.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		return newFDFile(fd, native.VsockUDSPath, err)
	}
	d.mu.Lock()
	s := d.slots[owner]
	if d.closed || (s != nil && s.file != nil) {
		defer d.mu.Unlock()
		if d.closed {
			return nil, journal.ErrClosed
		}
		return dup(s)
	}
	if s == nil {
		s = &vsockSlot{}
		d.slots[owner] = s
	}
	s.inFlight++
	d.mu.Unlock()
	sock, err := OpenPinnedVsock(d.cfg, native)
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.inFlight--; err != nil {
		if d.slots[owner] == s && s.file == nil && s.inFlight == 0 {
			delete(d.slots, owner)
		}
		return nil, err
	}
	if d.closed || d.slots[owner] != s {
		return nil, errors.Join(map[bool]error{d.closed: journal.ErrClosed, !d.closed: fmt.Errorf("%w: vsock pin released concurrently", protocol.ErrConflict)}[true], sock.Close())
	}
	if s.file == nil {
		s.native, s.file = native, sock
	} else {
		_ = sock.Close()
	}
	return dup(s)
}
func newFDFile(fd int, name string, err error) (*os.File, error) {
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
func openAnchorDir(dirPath string) (*os.File, error) {
	if !filepath.IsAbs(dirPath) || filepath.Clean(dirPath) != dirPath {
		return nil, errors.New("anchor must be canonical absolute")
	}
	rootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(rootFD) }()
	fd, err := unix.Openat2(rootFD, cmp.Or(strings.TrimPrefix(dirPath, "/"), "."), &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	return newFDFile(fd, dirPath, err)
}
func openBeneath(dir *os.File, rel string, flags, extra uint64) (*os.File, error) {
	defer runtime.KeepAlive(dir)
	fd, err := unix.Openat2(int(dir.Fd()), rel, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolveSafe | extra})
	return newFDFile(fd, rel, err)
}
func openAnchoredRel(rootDir, rel string, flags uint64) (*os.File, error) {
	root, err := openAnchorDir(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return openBeneath(root, rel, flags, 0)
}
func statAndMountID(f *os.File) (st unix.Stat_t, mnt uint64, err error) {
	defer runtime.KeepAlive(f)
	var sx unix.Statx_t
	if err = errors.Join(unix.Fstat(int(f.Fd()), &st), unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx)); err != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return st, 0, errors.Join(err, errors.New("missing mount ID"))
	}
	return st, sx.Mnt_id, nil
}
func closeFiles(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}
func OpenSources(cfg Config, p protocol.Plan) ([]*os.File, []journal.SourceIdentity, error) {
	cfg = cfg.normalized()
	if err := errors.Join(cfg.Validate(), p.Validate()); err != nil {
		return nil, nil, err
	}
	root, err := openAnchorDir(cfg.PVCRoot)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	_, rootMnt, err := statAndMountID(root)
	if err != nil {
		return nil, nil, err
	}
	files, claimDirs, ids, mntIDs := make([]*os.File, 0, len(p.Mounts)), make([]*os.File, 0, len(p.Mounts)), make([]journal.SourceIdentity, 0, len(p.Mounts)), make([]uint64, 0, len(p.Mounts))
	defer func() { closeFiles(claimDirs...) }()
	hasRO, hasRW := false, false
	for i, m := range p.Mounts {
		cd, err := openBeneath(root, m.Claim, unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			closeFiles(files...)
			return nil, nil, fmt.Errorf("mount %d: %w", i, err)
		}
		_, claimMnt, cErr := statAndMountID(cd)
		target, tErr := openBeneath(cd, m.SubPath, unix.O_PATH|unix.O_DIRECTORY, unix.RESOLVE_NO_XDEV)
		if cErr != nil || (!cfg.AllowSameMountForTest && claimMnt == rootMnt) || tErr != nil {
			closeFiles(append(files, target, cd)...)
			return nil, nil, fmt.Errorf("mount %d: %w", i, errors.Join(cErr, tErr, map[bool]error{cErr == nil && tErr == nil: ErrSourceRevoked}[true]))
		}
		st, tMnt, smErr := statAndMountID(target)
		handle, _, hErr := unix.NameToHandleAt(int(target.Fd()), "", unix.AT_EMPTY_PATH)
		runtime.KeepAlive(target)
		if smErr != nil || hErr != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || tMnt != claimMnt {
			closeFiles(append(files, target, cd)...)
			return nil, nil, fmt.Errorf("mount %d: invalid source/handle: %w", i, errors.Join(smErr, hErr, map[bool]error{smErr == nil && hErr == nil: ErrSourceRevoked}[true]))
		}
		claimDirs, files, mntIDs = append(claimDirs, cd), append(files, target), append(mntIDs, tMnt)
		ids = append(ids, journal.SourceIdentity{File: journal.FileIdentity{Dev: uint64(st.Dev), Ino: st.Ino}, Type: handle.Type(), Handle: hex.EncodeToString(handle.Bytes())})
		hasRO, hasRW = hasRO || m.ReadOnly, hasRW || !m.ReadOnly
	}
	if hasRO && hasRW {
		if vErr := validateMixedModeSources(claimDirs, files, ids, mntIDs, p.Mounts); vErr != nil {
			closeFiles(files...)
			return nil, nil, fmt.Errorf("invalid mixed-mode RO/RW sources: %w", vErr)
		}
	}
	return files, ids, nil
}
func validateMixedModeSources(claimDirs, files []*os.File, ids []journal.SourceIdentity, mntIDs []uint64, mounts []protocol.WorkspaceMount) (err error) {
	anc := make([][]journal.FileIdentity, len(files))
	for i, f := range files {
		if anc[i], err = collectAncestors(f, mntIDs[i]); err != nil {
			return err
		}
	}
	var mntInfo map[uint64]mountInfoEntry
	for i := range files {
		for j := i + 1; j < len(files); j++ {
			if mounts[i].ReadOnly != mounts[j].ReadOnly {
				if err := checkSourcePairOverlap(&mntInfo, files[i], files[j], ids[i], ids[j], mntIDs[i], mntIDs[j], anc[i], anc[j]); err != nil {
					return err
				}
			}
		}
	}
	for i, m := range mounts {
		chk, err := openBeneath(claimDirs[i], m.SubPath, unix.O_PATH|unix.O_DIRECTORY, unix.RESOLVE_NO_XDEV)
		var st unix.Stat_t
		if err == nil {
			err = errors.Join(unix.Fstat(int(chk.Fd()), &st), chk.Close())
		}
		if err != nil || uint64(st.Dev) != ids[i].File.Dev || st.Ino != ids[i].File.Ino {
			return cmp.Or(err, fmt.Errorf("%w: source topology changed", ErrSourceRevoked))
		}
	}
	return nil
}
func isNFS(fsType string) bool { return fsType == "nfs" || fsType == "nfs4" }
func parseNFSMount(src, opts string) (string, string, netip.Addr, bool) {
	srv, exp, ok := strings.Cut(src, ":")
	if strings.HasPrefix(src, "[") {
		srv, exp, ok = strings.Cut(src, "]:")
		srv += "]"
	}
	var addr netip.Addr
	for opt := range strings.SplitSeq(opts, ",") {
		if raw, has := strings.CutPrefix(opt, "addr="); has {
			a, err := netip.ParseAddr(raw)
			if err != nil || (addr.IsValid() && addr != a.Unmap()) {
				return "", "", netip.Addr{}, false
			}
			addr = a.Unmap()
		}
	}
	return strings.ToLower(srv), filepath.Clean(exp), addr, ok && srv != "" && srv != "[]" && strings.HasPrefix(exp, "/") && addr.IsValid()
}
func checkSourcePairOverlap(mntInfo *map[uint64]mountInfoEntry, fA, fB *os.File, idA, idB journal.SourceIdentity, mntA, mntB uint64, ancA, ancB []journal.FileIdentity) error {
	sameDev, sameHandle := idA.File.Dev == idB.File.Dev, idA.Type == idB.Type && idA.Handle == idB.Handle
	if sameDev && (idA.File.Ino == idB.File.Ino || sameHandle || (mntA == mntB && (slices.Contains(ancA, idB.File) || slices.Contains(ancB, idA.File)))) {
		return fmt.Errorf("%w: overlapping RO/RW sources", ErrSourceRevoked)
	}
	if sameDev && mntA == mntB {
		return nil
	}
	if *mntInfo == nil {
		raw, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			return err
		}
		*mntInfo = parseMountInfoByID(raw)
	}
	iA, okA := (*mntInfo)[mntA]
	iB, okB := (*mntInfo)[mntB]
	if !okA || !okB {
		return errors.New("unverifiable cross-mount RO/RW sources")
	}
	return checkCrossMountOverlap(fA, fB, iA, iB, idA.File.Dev, idB.File.Dev, sameHandle)
}
func checkCrossMountOverlap(fA, fB *os.File, iA, iB mountInfoEntry, devA, devB uint64, sameHandle bool) error {
	nfsA, nfsB := isNFS(iA.fsType), isNFS(iB.fsType)
	if devA != devB && iA.fsType != "" && iB.fsType != "" && ((unix.Major(devA) != 0 && unix.Major(devB) != 0) || (iA.fsType == "tmpfs" && iB.fsType == "tmpfs") || (iA.fsType != iB.fsType && !(nfsA && nfsB))) {
		return nil
	}
	if iA.fsType == "" || iB.fsType == "" || nfsA != nfsB || sameHandle {
		return fmt.Errorf("%w: overlapping or inconsistent cross-mount RO/RW sources", ErrSourceRevoked)
	}
	sbA, eA := superblockPath(fA, iA)
	sbB, eB := superblockPath(fB, iB)
	if eA != nil || eB != nil {
		return errors.Join(eA, eB)
	}
	if nfsA {
		srvA, expA, addrA, okA := parseNFSMount(iA.source, iA.superOpts)
		srvB, expB, addrB, okB := parseNFSMount(iB.source, iB.superOpts)
		return map[bool]error{!okA || !okB || ((srvA == srvB || addrA == addrB) && protocol.PathsOverlap(filepath.Clean(filepath.Join(expA, sbA)), filepath.Clean(filepath.Join(expB, sbB)))): fmt.Errorf("%w: overlapping NFS RO/RW sources", ErrSourceRevoked)}[true]
	}
	rA, rB := filepath.Clean(iA.sbRoot), filepath.Clean(iB.sbRoot)
	return map[bool]error{protocol.PathsOverlap(rA, rB) || protocol.PathsOverlap(sbA, sbB) || protocol.PathsOverlap(rA, sbB) || protocol.PathsOverlap(rB, sbA): fmt.Errorf("%w: overlapping cross-mount RO/RW sources", ErrSourceRevoked)}[true]
}
func collectAncestors(f *os.File, mntID uint64) ([]journal.FileIdentity, error) {
	defer runtime.KeepAlive(f)
	curFD, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(curFD) }()
	var curSt, pSt unix.Stat_t
	if err := unix.Fstat(curFD, &curSt); err != nil {
		return nil, err
	}
	anc := []journal.FileIdentity{{Dev: uint64(curSt.Dev), Ino: curSt.Ino}}
	for range 256 {
		nextFD, err := unix.Openat(curFD, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		var sx unix.Statx_t
		if err := errors.Join(unix.Fstat(nextFD, &pSt), unix.Statx(nextFD, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx)); err != nil {
			return nil, errors.Join(err, unix.Close(nextFD))
		}
		if uint64(pSt.Dev) != uint64(curSt.Dev) || pSt.Ino == curSt.Ino || (sx.Mask&unix.STATX_MNT_ID != 0 && sx.Mnt_id != mntID) {
			_ = unix.Close(nextFD)
			return anc, nil
		}
		_ = unix.Close(curFD)
		curFD, curSt, anc = nextFD, pSt, append(anc, journal.FileIdentity{Dev: uint64(pSt.Dev), Ino: pSt.Ino})
	}
	return nil, errors.New("source ancestry depth exceeded")
}
func superblockPath(f *os.File, info mountInfoEntry) (string, error) {
	defer runtime.KeepAlive(f)
	live, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return "", err
	}
	mp, p := filepath.Clean(info.mountPoint), filepath.Clean(live)
	if mp != "/" && p != mp && !strings.HasPrefix(p, mp+"/") {
		return "", errors.New("source outside mount point")
	}
	return filepath.Clean(filepath.Join(info.sbRoot, strings.TrimPrefix(strings.TrimPrefix(p, mp), "/"))), nil
}
func parseMountInfoByID(raw []byte) map[uint64]mountInfoEntry {
	out := map[uint64]mountInfoEntry{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if f := strings.Split(strings.TrimRight(line, "\r"), " "); len(f) >= 5 {
			if id, err := strconv.ParseUint(f[0], 10, 64); err == nil {
				e := mountInfoEntry{sbRoot: unescapeMountInfo(f[3]), mountPoint: unescapeMountInfo(f[4])}
				if sep := slices.Index(f[min(6, len(f)):], "-"); sep >= 0 && 6+sep+2 < len(f) {
					e.fsType, e.source, e.superOpts = f[6+sep+1], unescapeMountInfo(f[6+sep+2]), strings.Join(f[min(6+sep+3, len(f)):min(6+sep+4, len(f))], "")
				}
				out[id] = e
			}
		}
	}
	return out
}
func unescapeMountInfo(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
func OpenNetNS(cfg Config, netnsPath string, expectedInode uint64) (*os.File, journal.NSIdentity, error) {
	cfg = cfg.normalized()
	if cfg.Validate() != nil || !protocol.ValidPath(netnsPath, true) || expectedInode == 0 || filepath.Dir(netnsPath) != cfg.NetNSRoot {
		return nil, journal.NSIdentity{}, fmt.Errorf("%w: netns path invalid", protocol.ErrConflict)
	}
	pf, err := openAnchoredRel(cfg.NetNSRoot, filepath.Base(netnsPath), unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return nil, journal.NSIdentity{}, err
	}
	defer func() { _ = pf.Close() }()
	pSt, nSt, fsSt := unix.Stat_t{}, unix.Stat_t{}, unix.Statfs_t{}
	if errors.Join(unix.Fstat(int(pf.Fd()), &pSt), unix.Fstatfs(int(pf.Fd()), &fsSt)) != nil || pSt.Mode&unix.S_IFMT != unix.S_IFREG || fsSt.Type != unix.NSFS_MAGIC || pSt.Ino != expectedInode {
		return nil, journal.NSIdentity{}, fmt.Errorf("%w: netns type/fs/inode mismatch", protocol.ErrConflict)
	}
	nsFD, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", pf.Fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, journal.NSIdentity{}, err
	}
	nsFile := os.NewFile(uintptr(nsFD), netnsPath)
	nsType, ioErr := unix.IoctlRetInt(nsFD, unix.NS_GET_NSTYPE)
	boot, bErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if errors.Join(unix.Fstat(nsFD, &nSt), ioErr, bErr) != nil || nSt.Dev != pSt.Dev || nSt.Ino != pSt.Ino || nsType != unix.CLONE_NEWNET {
		return nil, journal.NSIdentity{}, errors.Join(fmt.Errorf("%w: invalid network namespace", protocol.ErrConflict), nsFile.Close())
	}
	return nsFile, journal.NSIdentity{Boot: strings.TrimSpace(string(boot)), File: journal.FileIdentity{Dev: uint64(nSt.Dev), Ino: nSt.Ino}}, nil
}
func OpenPinnedVsock(cfg Config, native protocol.NativeAttachment) (*os.File, error) {
	cfg = cfg.normalized()
	rel, err := filepath.Rel(cfg.RuntimeRoot, native.VsockUDSPath)
	if cfg.Validate() != nil || !native.Valid() || err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: invalid or escaping vsock path", protocol.ErrConflict)
	}
	sock, err := openAnchoredRel(cfg.RuntimeRoot, rel, unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(sock.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || uint64(st.Dev) != native.VsockUDSDev || st.Ino != native.VsockUDSInode {
		return nil, errors.Join(fmt.Errorf("%w: vsock identity mismatch", protocol.ErrConflict), sock.Close())
	}
	return sock, nil
}
func CallGuestOnSocket(ctx context.Context, pinnedSock *os.File, req protocol.GuestRequest, want string) (protocol.GuestResponse, error) {
	defer runtime.KeepAlive(pinnedSock)
	dl, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		dl, _ = ctx.Deadline()
	}
	conn, err := (&net.Dialer{Deadline: dl}).DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d", pinnedSock.Fd()))
	if err != nil {
		return protocol.GuestResponse{}, fmt.Errorf("dial vsock: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(dl)
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", protocol.GuestVsockPort); err != nil {
		return protocol.GuestResponse{}, err
	}
	r := bufio.NewReaderSize(conn, protocol.MaxPlanBytes+1)
	ack, err := r.ReadSlice('\n')
	port, pErr := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(string(ack), "OK "), "\n"), 10, 32)
	if err != nil || len(ack) > 16 || !strings.HasPrefix(string(ack), "OK ") || pErr != nil || port == 0 {
		return protocol.GuestResponse{}, errors.New("invalid vsock CONNECT ack")
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return protocol.GuestResponse{}, err
	}
	var resp protocol.GuestResponse
	if line, err := r.ReadSlice('\n'); err != nil || protocol.DecodeStrictJSON(line, &resp) != nil {
		return protocol.GuestResponse{}, errors.Join(err, errors.New("invalid guest response"))
	}
	if resp.Owner != req.Owner {
		return protocol.GuestResponse{}, fmt.Errorf("%w: owner mismatch", ErrGuestPeerMismatch)
	}
	if resp.Error != "" {
		return resp, fmt.Errorf("%w: %s (state=%.32q)", ErrGuestRejected, req.Op, resp.State)
	}
	if (req.Op == protocol.GuestOpRetireCutoff && resp.State != protocol.GuestStateRetired && resp.State != protocol.GuestStateQuarantined) || (req.Op != protocol.GuestOpRetireCutoff && want != "" && resp.State != want) || !slices.Contains([]string{protocol.GuestStateAbsent, "preparing", protocol.GuestStateReady, "retiring", protocol.GuestStateRetired, protocol.GuestStateQuarantined}, resp.State) {
		return protocol.GuestResponse{}, fmt.Errorf("%w: unexpected state %.32q", ErrGuestPeerMismatch, resp.State)
	}
	if req.Op == protocol.GuestOpObserve && resp.State == protocol.GuestStateAbsent && (!resp.CutoffRetirement || !protocol.ValidASCII(resp.BootID, 128)) {
		return protocol.GuestResponse{}, errors.New("guest missing cutoffRetirement or valid bootId")
	}
	return resp, nil
}
