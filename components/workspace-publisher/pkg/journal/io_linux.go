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

package journal

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

// isAllowedJournalFS permits local persistent filesystems and tmpfs (Kubernetes emptyDir), rejecting NFS/FUSE.
func isAllowedJournalFS(t uint32) bool {
	return slices.Contains([]uint32{unix.TMPFS_MAGIC, unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC, 0x2FC12FC1, 0xCA451A4E}, t)
}
func openLockedDirectory(stateDir string) (*os.File, error) {
	clean := filepath.Clean(stateDir)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, errors.New("state directory must be non-root absolute")
	}
	pfd, err := unix.Open(filepath.Dir(clean), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(pfd) }()
	fd, err := unix.Openat(pfd, filepath.Base(clean), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), clean)
	var fsSt unix.Statfs_t
	if err := unix.Fstatfs(fd, &fsSt); err != nil || !isAllowedJournalFS(uint32(fsSt.Type)) { //nolint:gosec // Linux fs magic is 32-bit
		return nil, errors.Join(fmt.Errorf("journal dir requires local FS or tmpfs (magic 0x%x): %w", uint32(fsSt.Type), err), dir.Close()) //nolint:gosec // Linux fs magic is 32-bit
	}
	if err := errors.Join(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB), unix.Fsync(pfd)); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}
func unlinkInDir(d *os.File, name string) error {
	defer runtime.KeepAlive(d)
	return unix.Unlinkat(int(d.Fd()), name, 0)
}
func readRegularNoFollow(d *os.File, name string, limit int64) ([]byte, error) {
	defer runtime.KeepAlive(d)
	fd, err := unix.Openat2(int(d.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.Join(err, errors.New("journal entry not regular file"))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.Join(err, fmt.Errorf("journal entry exceeds %d bytes", limit))
	}
	return data, nil
}
func writeAtomicNoFollow(d *os.File, name string, data []byte) error {
	defer runtime.KeepAlive(d)
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	dirFD, tmp := int(d.Fd()), fmt.Sprintf("%s%s.%x%s", tempPrefix, name, nonce, tempSuffix)
	fd, err := unix.Openat(dirFD, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, wErr := f.Write(data)
	if err := errors.Join(wErr, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, unix.Unlinkat(dirFD, tmp, 0))
	}
	if err := unix.Renameat(dirFD, tmp, dirFD, name); err != nil {
		return errors.Join(err, unix.Unlinkat(dirFD, tmp, 0))
	}
	return d.Sync()
}
