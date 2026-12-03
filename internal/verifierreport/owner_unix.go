//go:build unix

package verifierreport

import (
	"io/fs"
	"syscall"
)

// syscallENOTDIR is returned by Lstat when a path component is not a directory:
// the path then cannot exist.
var syscallENOTDIR error = syscall.ENOTDIR

func ownerUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
