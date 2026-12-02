// Package imageverifier holds the policy of the containerd bindir image
// verifier (ADR-20): given one (reference, digest) binding that containerd is
// about to use for an image pull, it decides whether that binding is the one
// images.lock pins.
//
// Why this exists (R-IMGPROV). containerd authenticates bytes->digest
// unconditionally, but it never authenticates tag->digest: the digest a tag
// resolves to is taken from the registry's response. So a CRI pull of a
// bundled reference re-points an attested name at whatever the registry serves
// that day, and the build-time cosign verification recorded in images.lock
// stops protecting the moment anything pulls. containerd's bindir image
// verifier is handed exactly that mapping, as root, BEFORE the content is
// used, and may refuse the pull -- which makes it the one place on a running
// node where the mapping can be enforced.
//
// Everything in THIS package is a pure function over typed inputs (design
// principle 6): no filesystem, no network, no exec, no clock, no logging.
// The command that uses it does read the lock, and that shared read can emit
// one warning of its own -- see the command's header. The caller
// supplies the pins (read elsewhere, through the hardened lock reader that the
// boot import already uses) and containerd's argv.
//
// MEASURED CONTRACT (containerd v2.3.5, the pinned version; re-verify on every
// containerd bump, see ADR-20):
//
//   - argv is `-name <ref> -digest <digest> -stdin-media-type <mt>`. Unknown
//     flags MUST be ignored rather than rejected: containerd treats ANY
//     non-zero exit as a rejection, so a future containerd that adds a flag
//     would otherwise block every pull on the node, workloads included.
//   - <digest> is the resolved ROOT descriptor digest, which was
//     byte-identical to images.lock's `digest` (the cosign-verified index
//     digest). The per-platform manifest and config digests live in content
//     that does not exist locally yet, so they cannot be consulted here --
//     that would mean network I/O, as root, inside the pull path, in the one
//     component whose whole job is to not trust the registry.
//   - <ref> arrives EXACTLY as the client spelled it; containerd does not
//     normalize it. A variant spelling ("REGISTRY.k8s.io/pause:3.10.2",
//     "registry.k8s.io:443/pause:3.10.2") also creates a SEPARATE image record
//     under that same variant name, so it cannot re-point the record the lock
//     reference names. Byte comparison is therefore sufficient, and a
//     reference-parsing dependency would add a third-party parser to a
//     root-exec'd hot path to buy a widening we do not want.
//   - exit 0 allows, exit 1 blocks. A block reason is read from STDOUT ONLY
//     (32 KiB cap); stderr is logged at Debug only, and an exit-0 process's
//     output is not logged anywhere at the default level.
package imageverifier

import (
	"fmt"
	"strings"
)

// Where the image installs this verifier. containerd's bin_dir points here
// (containerd/config.toml, ADR-19 U1) and the directory is image-owned and
// read-only at runtime. These are the Go source of truth that
// image_exec_path_test.go binds the shipped config and the build scripts to.
//
// The binary is deliberately NOT named agent-provider-*: that prefix is
// kairos-agent's provider-discovery namespace. containerd puts this name into
// the CRI error it returns, so the name is a diagnosability feature.
const (
	BinDir        = "/usr/lib/containerd/image-verifier/bin"
	BinName       = "provider-kubernetes-image-verifier"
	InstalledPath = BinDir + "/" + BinName
)

const (
	// maxNameBytes caps the reference echoed into a message. -name is fully
	// caller-controlled (any pod may request any reference string) and the
	// reason surfaces in pod events and the journal, so it is untrusted input.
	// 120 is generously above every real reference (the longest bundled one,
	// registry.k8s.io/kube-controller-manager:v1.37.0, is 47) while leaving
	// room for three digests, the trust label and the remedy inside
	// maxReasonBytes. At 200 a maxed reference plus an UNSIGNED label came to
	// 751 bytes and the remedy was truncated away.
	maxNameBytes = 120
	// maxReasonBytes caps the single stdout line. It must fit the WHOLE
	// message for a realistic entry -- a reference plus three 71-byte digests
	// plus the remedy -- because the remedy is the only actionable part and a
	// cap that silently eats it leaves an operator with a refusal and no way
	// out. (An earlier 420 did exactly that; TestRefusalReasonSurvivesTheCap
	// now guards it.) Still far below containerd's 32 KiB read cap, so any
	// truncation is ours and predictable.
	maxReasonBytes = 800
	// sha256Prefix and sha256HexLen define the only digest form containerd
	// emits today and the only one images.lock records.
	sha256Prefix = "sha256:"
	sha256HexLen = 64
)

// Entry is one images.lock image, reduced to what a runtime policy needs. It
// deliberately carries no other lock content: the attesting cosign identity
// and issuer must never reach a message that surfaces in pod events, and the
// cleanest guarantee of that is never to read them here.
type Entry struct {
	Ref string
	// Digest is the cosign-verified INDEX digest, i.e. what containerd passed
	// as -digest in every case measured.
	Digest string
	// ManifestDigest is the per-platform (arch-specific) child manifest digest
	// the bundle was built from. It is accepted as well -- see Pin.
	ManifestDigest string
	Verified       bool
	VerifyReason   string
}

// Pin is what images.lock pins one reference to.
type Pin struct {
	// Digest and ManifestDigest are both build-time attested for this one
	// reference, and EITHER is accepted as the resolved root descriptor.
	//
	// Accepting two values is not a weakening. Every measurement on containerd
	// v2.3.5 showed the index digest, but a registry or a future containerd
	// that presented this platform's child manifest as the root descriptor
	// would otherwise make the verifier refuse ATTESTED content -- a false
	// reject on every control-plane pull, i.e. a node-wide outage caused by
	// the control itself. Both values describe the same attested image, so
	// accepting either costs nothing.
	//
	// The pair is PER ENTRY and must never become a flat set across entries:
	// a set would accept kube-apiserver's name bound to etcd's manifest, which
	// is reference substitution -- the easier attack of the two, and the one
	// ADR-16-A4 already had to correct once.
	Digest         string
	ManifestDigest string
	Verified       bool
	VerifyReason   string
}

// Verdict is the decision for one invocation.
type Verdict struct {
	// Block is true only for the fail-closed conditions in Decide.
	Block bool
	// Reason is the one-line stdout message, set only when Block is true. It
	// is the entire explanation an operator ever sees, so it names the
	// control, the reference, offered versus pinned, whether the pin is
	// attested, and the remedy.
	Reason string
	// Fault is set when the verifier could not reach a decision and therefore
	// ALLOWED the pull. It belongs only on the verifier's own channel
	// (syslog); stdout on an allow is discarded by containerd.
	Fault string
}

// Pins indexes lock entries by reference. A duplicate reference is an error
// rather than a silent last-wins, because "which digest is pinned" would
// otherwise depend on file order.
func Pins(entries []Entry) (map[string]Pin, error) {
	pins := make(map[string]Pin, len(entries))
	for _, e := range entries {
		if e.Ref == "" {
			return nil, fmt.Errorf("images.lock has an entry with an empty ref")
		}
		if _, dup := pins[e.Ref]; dup {
			return nil, fmt.Errorf("images.lock pins %s more than once", safeOneLine(e.Ref, maxNameBytes))
		}
		pins[e.Ref] = Pin{
			Digest:         e.Digest,
			ManifestDigest: e.ManifestDigest,
			Verified:       e.Verified,
			VerifyReason:   e.VerifyReason,
		}
	}
	return pins, nil
}

// ParseArgs scans containerd's argv for -name and -digest, tolerating
// "-flag value" and "-flag=value", one or two leading dashes, unknown flags
// and positionals. A non-empty fault means the input could not be understood,
// which the caller MUST treat as fail-open: "I cannot tell" is not "mismatch".
//
// flag.Parse is deliberately not used: flag.ExitOnError exits 2 on an unknown
// flag, and any non-zero exit is a rejection, so one new containerd flag would
// block every pull on the node.
func ParseArgs(args []string) (name, digest, fault string) {
	var sawName, sawDigest bool
	for i := 0; i < len(args); i++ {
		key, val, inline := splitFlag(args[i])
		if key != "name" && key != "digest" {
			// Unknown flag or positional: ignored by design. Its value, if it
			// takes one, is ignored too -- arity is unknowable, and guessing
			// risks reading a neighboring token as a digest.
			continue
		}
		if !inline {
			if i+1 >= len(args) {
				return "", "", fmt.Sprintf("flag -%s has no value", key)
			}
			i++
			val = args[i]
		}
		if key == "name" {
			if sawName && val != name {
				return "", "", "flag -name repeated with different values"
			}
			name, sawName = val, true
			continue
		}
		if sawDigest && val != digest {
			return "", "", "flag -digest repeated with different values"
		}
		digest, sawDigest = val, true
	}
	switch {
	case !sawName || name == "":
		return "", "", "no usable -name in argv"
	case !sawDigest || digest == "":
		return "", "", "no usable -digest in argv"
	}
	return name, digest, ""
}

// splitFlag decomposes one argv element into a flag name and, for the
// "-flag=value" form, its inline value.
func splitFlag(arg string) (key, val string, inline bool) {
	if !strings.HasPrefix(arg, "-") {
		return "", "", false
	}
	trimmed := strings.TrimLeft(arg, "-")
	if k, v, found := strings.Cut(trimmed, "="); found {
		return k, v, true
	}
	return trimmed, "", false
}

// MatchKey reduces a pulled reference to the key compared against lock refs,
// or "" when the reference is not of a pinnable shape.
//
// A digest suffix is stripped at the LAST '@' (so "host:5000/p@sha256:..."
// behaves), and a reference with no tag left is NOT pinnable: a digest-only
// pull does not rely on the tag->digest binding this control exists to
// protect, containerd already authenticates its bytes, and the record it
// creates is named by digest rather than by the locked tag.
//
// A reference carrying BOTH a tag and a digest keeps its tag and is therefore
// compared. (containerd v2.3.5 strips the tag itself before calling the
// verifier, so this arm is defense against a future change rather than a path
// seen in practice.)
func MatchKey(name string) string {
	key := name
	if at := strings.LastIndex(key, "@"); at >= 0 {
		key = key[:at]
	}
	// A tag exists only if there is a ':' after the last '/'.
	lastSlash := strings.LastIndex(key, "/")
	if !strings.Contains(key[lastSlash+1:], ":") {
		return ""
	}
	return key
}

// Decide applies the policy to one binding.
//
// It fails CLOSED only when the reference is pinned by images.lock and the
// offered digest is not one this entry attests. Everything else allows:
//
//   - A reference absent from the lock is ALLOWED, and this is mandatory
//     rather than a concession. The verifier runs on EVERY CRI pull, so a
//     default-deny would break every workload image on the node. This is a
//     pin on the references we bundle, not an image-policy engine.
//   - A lock entry with Verified == false is still enforced: "this name must
//     resolve to the digest we shipped" is well-defined without a signature,
//     and declining to enforce it would leave the unsigned entries as the only
//     re-pointable ones, i.e. a map of exactly which references to attack. The
//     message labels them honestly instead (ADR-16-A4 message discipline).
//   - An entry pinning nothing cannot be enforced: it allows and reports a
//     fault.
//   - A digest we cannot parse at all is a parsing accident, not a wrong
//     digest: it allows and reports a fault.
//
// Any algorithm-prefixed digest that is not byte-equal to a pinned value is
// REFUSED, including a non-sha256 algorithm and a malformed or uppercase
// sha256 payload. This departs from the architecture note, which proposed
// allowing an unknown algorithm so a future sha512 descriptor could not refuse
// everything; the reasoning for departing is that the REGISTRY chooses the
// digest string, so allowing anything it can spell differently hands it a
// one-header bypass of the whole control -- precisely the substitution this
// exists to stop. The availability risk runs the other way but is bounded and
// loud: it can only affect the bundled references, the build-time exec cases
// and IR-12 fail immediately on such a containerd bump, and ADR-20 mandates
// re-reading this contract at every bump. ParseLock already constrains every
// images.lock digest to sha256, which is load-bearing for this decision.
//
// The ONE arm that still allows is a digest with no algorithm separator at
// all: that is uninterpretable rather than wrong, and no registry can induce
// it.
func Decide(pins map[string]Pin, name, digest string) Verdict {
	key := MatchKey(name)
	if key == "" {
		return Verdict{}
	}
	pin, pinned := pins[key]
	if !pinned {
		return Verdict{}
	}
	if pin.Digest == "" && pin.ManifestDigest == "" {
		return Verdict{Fault: fmt.Sprintf("images.lock pins %s to no digest; cannot enforce",
			safeOneLine(key, maxNameBytes))}
	}
	if digest == "" {
		// Only reachable if a caller bypasses ParseArgs: an empty offered
		// digest must never satisfy an empty pinned field by string equality.
		return Verdict{Fault: fmt.Sprintf("no digest offered for pinned %s; cannot compare",
			safeOneLine(key, maxNameBytes))}
	}
	// Compare only against pinned values that exist, so "" can never match "".
	if (pin.Digest != "" && digest == pin.Digest) ||
		(pin.ManifestDigest != "" && digest == pin.ManifestDigest) {
		return Verdict{}
	}
	if _, _, hasAlgo := strings.Cut(digest, ":"); !hasAlgo {
		// No algorithm separator at all: genuinely uninterpretable, and no
		// registry can induce it, so this is the one arm that allows.
		return Verdict{Fault: fmt.Sprintf("uninterpretable -digest %q for pinned %s; allowed",
			safeOneLine(digest, 80), safeOneLine(key, maxNameBytes))}
	}
	return Verdict{Block: true, Reason: blockReason(key, digest, pin, !canonicalSHA256(digest))}
}

// canonicalSHA256 reports whether s is exactly "sha256:" plus 64 lowercase hex
// digits, which is the only form containerd emits and images.lock records.
func canonicalSHA256(s string) bool {
	hex, ok := strings.CutPrefix(s, sha256Prefix)
	if !ok || len(hex) != sha256HexLen {
		return false
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// blockReason builds the single stdout line. Every part is a constant, a
// digest from images.lock, the digest containerd offered, or the
// caller-controlled reference passed through safeOneLine -- so the message
// cannot carry a secret by construction.
//
// It is deliberately NOT passed through kubeadm.Sanitize or status.sanitize:
// both redact long hex runs (64-hex and 32+-hex respectively), which would
// replace the two digests -- the entire substance of the message -- with
// [REDACTED], leaving an operator a refusal with no information.
func blockReason(key, got string, pin Pin, uncomparable bool) string {
	trust := "attested"
	if !pin.Verified {
		why := pin.VerifyReason
		if why == "" {
			why = "no reason recorded"
		}
		// "bundle pin" makes it unambiguous that the pin is still ours and
		// still enforced, rather than reading as "we do not trust this".
		trust = "UNSIGNED bundle pin: " + safeOneLine(why, 60)
	}
	pinned := pin.Digest
	switch {
	case pin.Digest == "":
		pinned = pin.ManifestDigest + " (platform manifest)"
	case pin.ManifestDigest != "":
		pinned += " (index) or " + pin.ManifestDigest + " (platform manifest)"
	}
	// An uncomparable digest must not read like substitution: the remedy for
	// "the registry offered an algorithm we cannot compare" is not a mirror.
	note := ""
	if uncomparable {
		note = " (offered digest is not a canonical sha256, so it cannot be compared)"
	}
	r := fmt.Sprintf("%s: REFUSED %s: images.lock pins it to %s [%s], registry offered %s%s. "+
		"Remedy: use a digest-preserving mirror (certs.d/hosts.toml), pull by digest, "+
		"or rebuild the OS image to re-pin. See docs/security.md R-IMGPROV.",
		BinName, safeOneLine(key, maxNameBytes), pinned, trust, safeOneLine(got, 80), note)
	if len(r) > maxReasonBytes {
		r = r[:maxReasonBytes]
	}
	return r
}

// SanitizeLine renders arbitrary text as a single printable-ASCII line, capped
// to the reason budget. It exists so the verifier's own syslog channel uses the
// SAME sanitiser as its stdout reason rather than a second, drifting copy: both
// surfaces can carry a caller-controlled reference.
func SanitizeLine(s string) string { return safeOneLine(s, maxReasonBytes) }

// safeOneLine keeps only printable ASCII (0x20-0x7E), replacing every other
// byte with '?', and caps the result. Without this, a crafted reference could
// inject a newline and forge a journal record or a second CRI error line.
func safeOneLine(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('?')
	}
	return b.String()
}
