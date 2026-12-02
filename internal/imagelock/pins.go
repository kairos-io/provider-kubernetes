package imagelock

// pins.go is the runtime-policy view of images.lock: the one narrow export
// that lets the containerd image verifier (ADR-20) read the same lock, through
// the same hardened walk and the same strict parser, as the boot import.
//
// Why it must be this and not a second reader: the lock is the verifier's
// trust root. A verifier that read it with a plain os.ReadFile could be handed
// a planted file or a symlink and would then enforce an ATTACKER's pinning --
// laundering hostile content as "pinned", which is strictly worse than not
// protecting at all. Reusing Walk keeps the O_NOFOLLOW component walk,
// the root-owner and not-group/other-writable checks, the same-device anchor,
// the size bounds and ParseLock's canonical-bytes check on the runtime path,
// with exactly one implementation of each.
//
// Consequence worth knowing: this makes the hardened walk a dependency of
// every image pull on the node, not just of boot.

import (
	"fmt"

	"github.com/kairos-io/provider-kubernetes/internal/hostexec"
)

// LockPath is where the image ships images.lock. It is image-owned and
// read-only on a normally-booted node, and it ships in the SAME image as the
// verifier that reads it, so the two cannot skew.
const LockPath = hostexec.BundleDir + "/" + lockFileName

// Pin is one images.lock entry reduced to what a runtime pull policy needs.
// It deliberately omits verifiedBy (the cosign identity and issuer): the
// verifier's messages surface in pod events, and the surest way to keep that
// content out of them is never to hand it over.
type Pin struct {
	Ref string
	// Digest is the cosign-verified index digest.
	Digest string
	// ManifestDigest is this platform's child manifest digest (arch-specific).
	ManifestDigest string
	Verified       bool
	VerifyReason   string
}

// LoadPins opens images.lock through the same checked walk Import uses, parses
// it with ParseLock, and returns one Pin per entry in lock order.
//
// It never logs, never execs, never writes and never retries: it is called
// from a binary that containerd runs as root on every image pull, where any
// non-zero exit rejects the pull. Errors are returned for the caller to decide
// on; ErrNotBundled is returned unwrapped so callers can compare it directly.
func LoadPins() ([]Pin, error) {
	wr, err := Walk()
	if err != nil {
		return nil, err
	}
	defer wr.Close()
	// wr.Notes() is deliberately ignored: the walk reports the D-1 waiver as
	// data, and only the boot import turns it into a journal line. This binary
	// runs on every pull and must not log.

	doc, err := ParseLock(wr.LockData())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReasonLockInvalid, err)
	}
	pins := make([]Pin, 0, len(doc.Images))
	for _, img := range doc.Images {
		pins = append(pins, Pin{
			Ref:            img.Ref,
			Digest:         img.Digest,
			ManifestDigest: img.ManifestDigest,
			Verified:       img.Verified,
			VerifyReason:   img.VerifyReason,
		})
	}
	return pins, nil
}
