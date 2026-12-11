//go:build linux

package imagelock

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Seams of the walk (ADR-16-A2 decision 3). rootPath is a
// package-private seam: production always walks from "/" (there is no
// runtime override anywhere in the exported API); tests set it to a temp
// directory tree.
var (
	rootPath = "/"

	// expectedOwnerUID is the uid every directory and file on the walk must
	// be owned by. Production is always 0 (root); tests set it to their own
	// uid, since an unprivileged test cannot create root-owned fixtures.
	expectedOwnerUID = 0

	// fstatFn is the fstat implementation the walk uses. Tests override it
	// to inject a device value that would otherwise require a second real
	// filesystem to exercise (the O-3 device-mismatch case).
	fstatFn = unix.Fstat

	// readOnlyOverride is a package-private test seam for checkDirSafe's D-1
	// read-only waiver (same style as rootPath/expectedOwnerUID/fstatFn: never
	// settable from the exported API). nil is the production default and
	// means "ask the real filesystem" via statfsReadOnly on the SAME dirfd
	// being checked; tests set it to simulate a read-only mount (e.g. a UKI
	// node's tmpfs "/", mode 1777) without needing real unprivileged root
	// access to create one.
	readOnlyOverride func(fd int) bool
)

const (
	systemDirName      = "system"
	providerDirName    = "provider-kubernetes"
	imagesDirName      = "images"
	providersDirName   = "providers"
	providerBinaryName = "agent-provider-kubernetes"
)

// maxWalkNotes caps walkNotes so a future loop cannot grow it unbounded.
const maxWalkNotes = 8

// walkNotes collects the non-fatal observations one walk makes (today only the
// D-1 waiver). It is threaded through the walk by pointer to a per-walk VALUE,
// never a package global, so two walks cannot interleave their notes.
type walkNotes struct {
	notes []string
}

// add records note, dropping it once maxWalkNotes are held.
func (w *walkNotes) add(note string) {
	if len(w.notes) >= maxWalkNotes {
		return
	}
	w.notes = append(w.notes, note)
}

// linuxBundle is Bundle's production (and test-seam) implementation:
// an open, checked images directory fd plus the facts gathered once for the
// whole bundle.
type linuxBundle struct {
	imagesFd  int
	anchorDev uint64
	readOnly  bool
	lockData  []byte
	notes     []string
}

func (b *linuxBundle) LockData() []byte { return b.lockData }
func (b *linuxBundle) ReadOnly() bool   { return b.readOnly }
func (b *linuxBundle) Notes() []string  { return b.notes }
func (b *linuxBundle) Close()           { _ = unix.Close(b.imagesFd) }

func (b *linuxBundle) OpenTarball(name string, minSize, maxSize int64, missingReason Reason) (*os.File, Reason, string) {
	return openFileChecked(b.imagesFd, name, b.anchorDev, minSize, maxSize, missingReason)
}

func (b *linuxBundle) Unlisted(lockedNames map[string]bool) []string {
	return listUnlisted(b.imagesFd, lockedNames)
}

// Walk performs ADR-16-A2 decision 3's no-follow walk from rootPath: it
// opens (and owner/mode-checks) "/", "system", "provider-kubernetes" and
// "images" in turn; separately walks "system/providers/<providerBinaryName>"
// as the device anchor; opens and checks images.lock; and lists the images
// dir's unlisted entries. It returns ErrNotBundled ONLY when
// "provider-kubernetes" itself is ENOENT under "system" -- anything
// missing/unsafe below that point is a refusal (see Refusal), never
// ErrNotBundled: a bundle directory that exists but lacks its lock is a
// different condition from no bundle at all, and must stay distinguishable.
//
// Walk never logs. The D-1 read-only-root waiver is returned as data through
// the Bundle's Notes.
func Walk() (Bundle, error) {
	notes := &walkNotes{}
	rootFd, err := unix.Open(rootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &bundleError{ReasonDirUnsafe, fmt.Sprintf("open %q: %v", rootPath, err)}
	}
	defer func() { _ = unix.Close(rootFd) }()
	if ok, detail := checkDirSafe(rootFd, rootPath, notes); !ok {
		return nil, &bundleError{ReasonDirUnsafe, detail}
	}

	systemFd, err := openDirNoFollow(rootFd, systemDirName)
	if err != nil {
		return nil, &bundleError{ReasonDirUnsafe, fmt.Sprintf("open %q: %v", systemDirName, err)}
	}
	defer func() { _ = unix.Close(systemFd) }()
	if ok, detail := checkDirSafe(systemFd, systemDirName, notes); !ok {
		return nil, &bundleError{ReasonDirUnsafe, detail}
	}

	anchorDev, aErr := anchorDevice(systemFd, notes)
	if aErr != nil {
		return nil, aErr
	}

	providerFd, err := openDirNoFollow(systemFd, providerDirName)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrNotBundled
		}
		return nil, &bundleError{ReasonDirUnsafe, fmt.Sprintf("open %q: %v", providerDirName, err)}
	}
	defer func() { _ = unix.Close(providerFd) }()
	if ok, detail := checkDirSafe(providerFd, providerDirName, notes); !ok {
		return nil, &bundleError{ReasonDirUnsafe, detail}
	}

	imagesFd, err := openDirNoFollow(providerFd, imagesDirName)
	if err != nil {
		return nil, &bundleError{ReasonDirUnsafe, fmt.Sprintf("open %q: %v", imagesDirName, err)}
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(imagesFd)
		}
	}()
	if dirOK, detail := checkDirSafe(imagesFd, imagesDirName, notes); !dirOK {
		return nil, &bundleError{ReasonDirUnsafe, detail}
	}

	readOnly := statfsReadOnly(imagesFd)

	lockFile, reason, detail := openFileChecked(imagesFd, lockFileName, anchorDev, minLockFileSize, maxLockSize, ReasonLockMissing)
	if reason != "" {
		return nil, &bundleError{reason, detail}
	}
	// Bound the read too: fstat checked the size, but the file could grow before
	// it is read on a writable root. ParseLock rejects anything over maxLockSize.
	lockData, readErr := io.ReadAll(io.LimitReader(lockFile, maxLockSize+1))
	_ = lockFile.Close()
	if readErr != nil {
		return nil, &bundleError{ReasonLockMissing, fmt.Sprintf("read images.lock: %v", readErr)}
	}

	ok = true
	return &linuxBundle{imagesFd: imagesFd, anchorDev: anchorDev, readOnly: readOnly, lockData: lockData, notes: notes.notes}, nil
}

// anchorDevice walks system/providers/<providerBinaryName> with the same
// no-follow dir rules plus the O-3 regular-file rules, and returns its
// st_dev. Every failure here is ReasonAnchorUnsafe (as opposed to
// ReasonDirUnsafe for the main bundle-dir walk): it names a distinct problem
// space (the device anchor itself), not the bundle being imported.
//
// This is the SINGLE edit point for H3 (ADR-20 backlog: re-anchoring st_dev on
// /proc/self/exe instead of the providers binary). H3 must preserve every O-3
// rule applied here, ReasonAnchorUnsafe, and an anchor file that lives in the
// SAME image as the bundle. Hazard for H3's author: on the verifier path
// /proc/self/exe is under /usr/lib, on the import path it is
// /system/providers/agent-provider-kubernetes, and BundleDir is under /system;
// if those are different filesystems, a /proc/self/exe anchor makes the device
// check refuse every lock read, and because the verifier fails OPEN that turns
// the control silently off. It needs an st_dev measurement on both UKI and
// non-UKI images first. Do not add an indirection for it before then.
func anchorDevice(systemFd int, notes *walkNotes) (uint64, error) {
	providersFd, err := openDirNoFollow(systemFd, providersDirName)
	if err != nil {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("open %q: %v", providersDirName, err)}
	}
	defer func() { _ = unix.Close(providersFd) }()
	if ok, detail := checkDirSafe(providersFd, providersDirName, notes); !ok {
		return 0, &bundleError{ReasonAnchorUnsafe, detail}
	}

	binFd, err := unix.Openat(providersFd, providerBinaryName,
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("open %q: %v", providerBinaryName, err)}
	}
	defer func() { _ = unix.Close(binFd) }()

	var st unix.Stat_t
	if err := fstatFn(binFd, &st); err != nil {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("fstat %q: %v", providerBinaryName, err)}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("%q is not a regular file (mode %#o)", providerBinaryName, st.Mode)}
	}
	if int(st.Uid) != expectedOwnerUID {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("%q is owned by uid %d, want %d", providerBinaryName, st.Uid, expectedOwnerUID)}
	}
	if st.Mode&0o022 != 0 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return 0, &bundleError{ReasonAnchorUnsafe, fmt.Sprintf("%q has mode %#o", providerBinaryName, st.Mode&0o7777)}
	}
	return uint64(st.Dev), nil
}

// openDirNoFollow opens name under parentFd as a directory, refusing to
// follow a symlink.
func openDirNoFollow(parentFd int, name string) (int, error) {
	return unix.Openat(parentFd, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// checkDirSafe applies the O-3 directory rules (S_ISDIR, uid ==
// expectedOwnerUID, not group/other-writable; gid is NOT checked) to fd.
//
// D-1 waiver (security-architect, PROJECT_CONTEXT.md ADR-16-A2 security
// sign-off 2026-09-17): on a trusted-boot (UKI) node "/" is a tmpfs mounted
// read-only with mode 1777, so the group/other-writable refusal below would
// refuse every bundle on every boot. The ONLY relaxation is: when fd's OWN
// filesystem (the SAME dirfd just fstat'd above, via fstatfs) reports
// ST_RDONLY, the group/other-writable refusal is waived and logged with its
// own detail; nothing else changes. S_ISDIR, the uid check, and every other
// caller's checks (the O_NOFOLLOW walk, the device anchor, setuid/setgid and
// size bands) already returned false above or live in other functions
// entirely, so they cannot be reached by, or short-circuited by, this
// waiver -- a non-directory, wrong-owner, wrong-device or setuid/setgid
// entry is refused exactly as before regardless of read-only status.
//
// The waiver is not logged here: it is recorded in notes and surfaced as data
// (Bundle.Notes), so this walk -- linked into a root-exec'd binary that runs on
// every pull -- stays free of any logging dependency. What the waiver means
// now that its only log line is going away: on a UKI node the group/other-
// writable check on "/" is PERMANENTLY waived, so the lock's integrity rests
// on the uid check, O_NOFOLLOW, the device anchor and the read-only mount, not
// on the mode.
func checkDirSafe(fd int, label string, notes *walkNotes) (ok bool, detail string) {
	var st unix.Stat_t
	if err := fstatFn(fd, &st); err != nil {
		return false, fmt.Sprintf("fstat %q: %v", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false, fmt.Sprintf("%q is not a directory (mode %#o)", label, st.Mode)
	}
	if int(st.Uid) != expectedOwnerUID {
		return false, fmt.Sprintf("%q is owned by uid %d, want %d", label, st.Uid, expectedOwnerUID)
	}
	if st.Mode&0o022 != 0 {
		if dirReadOnly(fd) {
			notes.add(fmt.Sprintf("waived group/other-writable check for %q: filesystem is read-only (mode %#o)",
				label, st.Mode&0o7777))
			return true, ""
		}
		return false, fmt.Sprintf("%q is group- or other-writable (mode %#o)", label, st.Mode&0o7777)
	}
	return true, ""
}

// dirReadOnly reports whether fd's filesystem is mounted read-only, for the
// D-1 waiver above. It consults the readOnlyOverride test seam first;
// production leaves that nil and falls through to statfsReadOnly(fd) -- the
// SAME helper the bundle summary already uses for its informational
// readonly= field, reused here rather than duplicated, but called on the
// dirfd checkDirSafe is CURRENTLY validating (e.g. "/"), not on the images
// directory the summary reports on.
func dirReadOnly(fd int) bool {
	if readOnlyOverride != nil {
		return readOnlyOverride(fd)
	}
	return statfsReadOnly(fd)
}

// openFileChecked opens name under dirFd with the O-3 file-open flags
// (O_NOFOLLOW|O_NONBLOCK|O_NOCTTY, so a planted symlink or FIFO is refused
// instead of hanging or following) and classifies it against the O-3
// fine-grained reasons: not-regular, owner, mode, size, device (and, via
// missingReason, lock-missing or missing). On success it clears O_NONBLOCK
// (fcntl) BEFORE wrapping the descriptor in an *os.File, positioned at
// offset 0.
func openFileChecked(dirFd int, name string, anchorDev uint64, minSize, maxSize int64, missingReason Reason) (*os.File, Reason, string) {
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, missingReason, fmt.Sprintf("%s: not found", name)
		case errors.Is(err, unix.ELOOP):
			return nil, ReasonSymlink, fmt.Sprintf("%s: is a symlink", name)
		default:
			return nil, ReasonNotRegular, fmt.Sprintf("open %s: %v", name, err)
		}
	}
	closeOnReturn := true
	defer func() {
		if closeOnReturn {
			_ = unix.Close(fd)
		}
	}()

	var st unix.Stat_t
	if err := fstatFn(fd, &st); err != nil {
		return nil, ReasonNotRegular, fmt.Sprintf("fstat %s: %v", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ReasonNotRegular, fmt.Sprintf("%s is not a regular file (mode %#o)", name, st.Mode)
	}
	if int(st.Uid) != expectedOwnerUID {
		return nil, ReasonOwner, fmt.Sprintf("%s is owned by uid %d, want %d", name, st.Uid, expectedOwnerUID)
	}
	if st.Mode&0o022 != 0 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return nil, ReasonMode, fmt.Sprintf("%s has mode %#o", name, st.Mode&0o7777)
	}
	if st.Size < minSize || st.Size > maxSize {
		return nil, ReasonSize, fmt.Sprintf("%s is %d bytes, want %d..%d", name, st.Size, minSize, maxSize)
	}
	if uint64(st.Dev) != anchorDev {
		return nil, ReasonDevice, fmt.Sprintf("%s is on a different filesystem than the provider binary", name)
	}

	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, ReasonNotRegular, fmt.Sprintf("fcntl F_GETFL %s: %v", name, err)
	}
	if flags&unix.O_NONBLOCK != 0 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags&^unix.O_NONBLOCK); err != nil {
			return nil, ReasonNotRegular, fmt.Sprintf("fcntl F_SETFL %s: %v", name, err)
		}
	}

	closeOnReturn = false
	return os.NewFile(uintptr(fd), name), "", ""
}

// statfsReadOnly reports fd's filesystem ST_RDONLY bit. Informational only
// (O-3): it is reported in the summary, never used to gate import.
func statfsReadOnly(fd int) bool {
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return false
	}
	return sfs.Flags&unix.ST_RDONLY != 0
}

// listUnlisted reads up to maxReaddirEntries names from the images directory
// and returns every one that is not images.lock and not a key of lockedNames.
// It reads through a fresh open of "." (a dup would share the directory
// offset, so a second scan would return nothing) and never opens any of the
// listed entries.
func listUnlisted(imagesFd int, lockedNames map[string]bool) []string {
	scanFd, err := unix.Openat(imagesFd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	dir := os.NewFile(uintptr(scanFd), imagesDirName)
	defer func() { _ = dir.Close() }()

	names, _ := dir.Readdirnames(maxReaddirEntries)
	var unlisted []string
	for _, n := range names {
		if n == lockFileName || lockedNames[n] {
			continue
		}
		unlisted = append(unlisted, n)
	}
	return unlisted
}
