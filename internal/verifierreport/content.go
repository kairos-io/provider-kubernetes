package verifierreport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// maxConfigBytes bounds each content read. The shipped config.toml is a few
// kilobytes; a megabyte is far above anything legitimate and far below anything
// that matters to a boot.
const maxConfigBytes = 1 << 20

// FileContent is a bounded content reading of one path: what Lstat found, and
// the digest when -- and only when -- the file was read whole.
type FileContent struct {
	State PathState
	Kind  Kind
	// Size is the Lstat size, meaningful only when State is PathPresent.
	Size int64
	// SHA256 is lowercase hex, set only when the whole file was read within the
	// cap. An empty value NEVER means "no content": it means not read.
	SHA256 string
	// Failure records why a regular file could not be read whole. FailureNotRun
	// (the zero value) means no read was attempted, which is the normal case
	// when the size pre-check already settled the comparison.
	Failure Failure
}

// ConfigContent is the content comparison of the installed containerd config
// against the reference copy this image ships. It is COLLECTED, never derived:
// Evaluate only maps it to a ConfigProvenance, and does so purely.
type ConfigContent struct {
	Installed FileContent
	Reference FileContent
}

// lstatContent records what Lstat finds at path, opening nothing.
func lstatContent(path string) FileContent {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return FileContent{State: PathAbsent}
		}
		return FileContent{State: PathUnobservable}
	}
	return FileContent{State: PathPresent, Kind: kindOf(fi.Mode()), Size: fi.Size()}
}

// hashRegularFile opens path and returns the sha256 of its contents.
//
// This is the ONLY place this package opens a path an attacker can influence.
// Before the content fact existed, nothing here did: the only other os.Open is
// readCapped, which reads /proc, and configMtime is Lstat/Stat only. So every
// hazard of that first open is closed here, and each guard is load-bearing:
//
//   - O_NONBLOCK, because TotalBudget is a CONTEXT deadline and does nothing for
//     a blocking syscall. A FIFO at this path would otherwise stall the import
//     unit to TimeoutStartSec=360: six minutes of boot, then a failed unit --
//     a self-report taking down the boot it only meant to describe, which
//     doc.go forbids outright. Opening a FIFO O_RDONLY|O_NONBLOCK returns at
//     once instead of waiting for a writer.
//   - O_NOFOLLOW, because the caller's Lstat and this open are two syscalls with
//     a window between them. A symlink swapped in after the Lstat is refused
//     with ELOOP rather than followed somewhere else.
//   - an fstat of the DESCRIPTOR, so what is hashed is what was checked. Mode
//     checks on the path belong to a file that may no longer be at that path.
//   - io.LimitReader, so the read is bounded by what we will accept rather than
//     by what the file claims. One byte over the cap is a capped read, not a
//     truncated digest that would silently compare unequal.
//
// It returns an empty digest with a Failure on every refusal. An empty digest
// is never treated as content by the caller.
func hashRegularFile(path string) (string, Failure) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", FailureAbsent
		}
		return "", FailureOther
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", FailureOther
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return "", FailureOther
	}
	if n > maxConfigBytes {
		return "", FailureOutputCap
	}
	return hex.EncodeToString(h.Sum(nil)), FailureNone
}

// collectConfigContent Lstats both paths and hashes them only when a hash can
// decide something the Lstat could not.
//
// The size pre-check is a guard, not an optimization. Unequal sizes already
// prove the files are not identical, so reaching "differs" without opening
// either file denies the one evasion the read cap would otherwise create:
// appending megabytes to the installed file would blow the cap, fail the read,
// and report the quieter "unavailable" instead of the difference that is
// plainly there.
func collectConfigContent(installedPath, referencePath string) ConfigContent {
	c := ConfigContent{
		Installed: lstatContent(installedPath),
		Reference: lstatContent(referencePath),
	}
	// Anything but two regular files is settled by the Lstat alone, and is
	// reported as what it is rather than opened.
	if c.Installed.State != PathPresent || c.Installed.Kind != KindRegular ||
		c.Reference.State != PathPresent || c.Reference.Kind != KindRegular {
		return c
	}
	if c.Installed.Size != c.Reference.Size {
		return c
	}
	c.Installed.SHA256, c.Installed.Failure = hashRegularFile(installedPath)
	c.Reference.SHA256, c.Reference.Failure = hashRegularFile(referencePath)
	return c
}
