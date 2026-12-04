package imagelock

import (
	"errors"
	"slices"
)

// Reason is the closed set of reasons an entry, or the whole bundle, was
// refused (ADR-16-A2 decision 8). The enum is declared here but covers more
// than this package's own failures: the tar-structure, manifest,
// config-digest, ctr-failed and deadline members are produced only by
// internal/imageimport. The string values reach logs, status fields and e2e
// assertions and must never change.
type Reason string

// The closed Reason enum. Every refusal/failure Import reports uses exactly
// one of these.
const (
	ReasonDirUnsafe    Reason = "dir-unsafe"
	ReasonAnchorUnsafe Reason = "anchor-unsafe"
	ReasonLockMissing  Reason = "lock-missing"
	ReasonLockInvalid  Reason = "lock-invalid"
	ReasonMissing      Reason = "missing"
	ReasonSymlink      Reason = "symlink"
	ReasonNotRegular   Reason = "not-regular"
	ReasonOwner        Reason = "owner"
	ReasonMode         Reason = "mode"
	ReasonSize         Reason = "size"
	ReasonDevice       Reason = "device"
	ReasonTarStructure Reason = "tar-structure"
	ReasonManifest     Reason = "manifest"
	ReasonConfigDigest Reason = "config-digest"
	ReasonCtrFailed    Reason = "ctr-failed"
	ReasonDeadline     Reason = "deadline"
)

// knownReasons is the closed enum as a list: the single membership source for
// NewRefusal's validation. Adding a Reason constant means adding it here, and
// TestKnownReasonsMatchesDeclaredConstants fails if the two drift.
var knownReasons = []Reason{
	ReasonDirUnsafe, ReasonAnchorUnsafe, ReasonLockMissing, ReasonLockInvalid,
	ReasonMissing, ReasonSymlink, ReasonNotRegular, ReasonOwner, ReasonMode,
	ReasonSize, ReasonDevice, ReasonTarStructure, ReasonManifest,
	ReasonConfigDigest, ReasonCtrFailed, ReasonDeadline,
}

// bundleError is a whole-bundle refusal (as opposed to a single entry): the
// directory walk, the anchor, or images.lock itself is unsafe or unreadable.
// It is unexported and only inspectable through Refusal, so nothing outside
// this package can forge one.
type bundleError struct {
	reason Reason
	detail string
}

func (e *bundleError) Error() string { return string(e.reason) + ": " + e.detail }

// Refusal reports whether err is (or wraps) a whole-bundle refusal produced by
// this package, and if so its closed Reason and detail.
func Refusal(err error) (Reason, string, bool) {
	var be *bundleError
	if errors.As(err, &be) {
		return be.reason, be.detail, true
	}
	return "", "", false
}

// NewRefusal builds a whole-bundle refusal carrying reason and detail.
//
// It exists so callers in OTHER packages can test their own handling of the
// Refusal path. Without it the only error such a test can inject is a plain
// one, which takes the caller's fallback branch -- and since that fallback
// also yields ReasonDirUnsafe, a broken Refusal would be indistinguishable
// from a working one and every fine-grained reason (lock-missing,
// lock-invalid, anchor-unsafe, owner, mode, size, device, symlink,
// not-regular) would silently collapse into dir-unsafe in the journal and in
// status with no test failing.
//
// A refusal is a FAILURE signal, and for imageimport a forged one can only make
// an import fail, never succeed. That is NOT true of every consumer: in
// cmd/provider-kubernetes-image-verifier any non-ErrNotBundled error from
// LoadPins ALLOWS the pull (fail-open), so a refusal synthesized on that path
// would silently switch the control off. There is no runtime injection path
// today; TestNewRefusalIsReferencedOnlyFromTests keeps it that way, so this is
// a hazard for future code, not a present vulnerability.
//
// The bundleError type stays unexported, and the reason is validated against
// knownReasons: a value outside the enum is replaced by ReasonDirUnsafe (the
// same value doImport falls back to for an unrecognized error), never carried
// into journal lines or status fields.
func NewRefusal(reason Reason, detail string) error {
	if !slices.Contains(knownReasons, reason) {
		reason = ReasonDirUnsafe
	}
	return &bundleError{reason: reason, detail: detail}
}

// ErrNotBundled is Walk's sentinel for the ONE case that is not a refusal:
// /system/provider-kubernetes itself does not exist (ADR-16-A2 decision 3 --
// this image variant simply did not bundle anything). A caller enforcing a
// pull policy must treat it as "nothing to enforce" and stay silent, rather
// than reporting a fault once per pull forever on a legitimate configuration.
var ErrNotBundled = errors.New("not-bundled")
