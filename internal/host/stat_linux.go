package host

import (
	"os"
	"path/filepath"
	"syscall"
)

const procSuperMagic = 0x9fa0

func inProcfs(p string) bool {
	var st syscall.Statfs_t
	return syscall.Statfs(p, &st) == nil && st.Type == procSuperMagic
}

func inode(p string) uint64 {
	fi, err := os.Stat(p)
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

func (f FS) usage(mount string) (used, free uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(filepath.Join(f.Root, mount), &st); err != nil || st.Blocks == 0 {
		return 0, 0, false
	}
	bs := uint64(st.Bsize)
	return (st.Blocks - st.Bfree) * bs, st.Bavail * bs, true
}
