//go:build !windows

package helper

import (
	"io/fs"
	"syscall"
)

// noFollow makes OpenFile refuse a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// nonBlock keeps open from waiting on a FIFO the console user may plant.
const nonBlock = syscall.O_NONBLOCK

// ownerUID is the owner of a file (ok false where it is not known).
func ownerUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
