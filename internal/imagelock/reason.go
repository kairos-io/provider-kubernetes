package imagelock

import "errors"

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
// Exporting it costs nothing in trust: a refusal is a FAILURE signal, so a
// forged one can only make an import or a check fail, never succeed. The
// bundleError type itself stays unexported, so a refusal still cannot be
// constructed with a reason outside the closed Reason enum.
func NewRefusal(reason Reason, detail string) error {
	return &bundleError{reason: reason, detail: detail}
}

// ErrNotBundled is Walk's sentinel for the ONE case that is not a refusal:
// /system/provider-kubernetes itself does not exist (ADR-16-A2 decision 3 --
// this image variant simply did not bundle anything). A caller enforcing a
// pull policy must treat it as "nothing to enforce" and stay silent, rather
// than reporting a fault once per pull forever on a legitimate configuration.
var ErrNotBundled = errors.New("not-bundled")
