package imagelock

import "os"

// maxReaddirEntries bounds the unlisted-entry scan of the images directory
// (ADR-16-A2 O-4).
const maxReaddirEntries = 1024

// Bundle is what a successful Walk returns: the open bundle directory (or, on a
// platform without a real implementation, nothing -- Walk always errors there)
// ready for per-entry tarball opens, plus facts gathered once for the whole
// bundle. Defined here (not per-platform) so the importer's orchestration logic
// needs no build tag; walk_linux.go and walk_other.go each provide the
// platform's Walk. It is exported because the importer's injected walk seam
// crosses the package boundary.
type Bundle interface {
	// LockData returns images.lock's raw bytes.
	LockData() []byte
	// OpenTarball opens name (a lock-listed tarball name) with the O-3 file
	// rules and returns it positioned at offset 0, or a Reason/detail.
	OpenTarball(name string, minSize, maxSize int64, missingReason Reason) (*os.File, Reason, string)
	// Unlisted returns every images-dir entry that is not images.lock and not
	// a key of lockedNames (bounded scan, O-3).
	Unlisted(lockedNames map[string]bool) []string
	// ReadOnly reports the images dir's fstatfs ST_RDONLY bit (informational
	// only -- never gates import).
	ReadOnly() bool
	// Notes returns the non-fatal observations the walk made (today only the
	// D-1 read-only-root waiver), as ready-to-log text without any prefix. The
	// walk itself never logs; only the boot importer turns notes into lines.
	// The slice is bounded (maxWalkNotes).
	Notes() []string
	// Close releases any resources Walk opened.
	Close()
}
