//go:build !linux

package host

func inProcfs(string) bool                       { return false }
func inode(string) uint64                        { return 0 }
func (f FS) usage(string) (uint64, uint64, bool) { return 0, 0, false }
