//go:build !unix

package verifierreport

import (
	"errors"
	"io/fs"
)

var syscallENOTDIR = errors.New("not a directory")

func ownerUID(fs.FileInfo) (uint32, bool) { return 0, false }
