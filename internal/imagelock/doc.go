// Package imagelock is the one and only reader of images.lock (ADR-20,
// ADR-20-A1): the hardened, no-follow, owner/mode/device-checked bundle walk
// (Walk), the strict canonical parser (ParseLock) and the narrow runtime-policy
// view (LoadPins) all live here, and nowhere else.
//
// The one-reader rule. There must be exactly ONE reader of images.lock. A
// second, naive reader (a plain os.ReadFile) could be handed a planted file or
// a symlink and would then enforce an ATTACKER's pinning, laundering hostile
// content as "pinned", which is strictly worse than no protection at all. A
// test (deps_test.go) fails the build if a production file outside this
// package so much as names the lock file.
//
// The leaf-only dependency rule. This package is linked into the containerd
// image verifier, which containerd exec's AS ROOT on every image pull and
// whose non-zero exit refuses the pull. Its dependency closure is therefore
// trusted computing base, and it must stay minimal: the standard library,
// golang.org/x/sys/unix and internal/hostexec, nothing else. In particular it
// must never import os/exec, archive/tar, internal/kubeadm or
// internal/imageimport (the importer is the CONSUMER of this package, never a
// dependency of it). deps_test.go enforces an allow-list over the verifier
// command's whole closure; the depguard rule in .golangci.yml gives faster
// feedback but is not the gate.
//
// Why logrus must never come back. The walk used to log the D-1 read-only-root
// waiver itself, which on a trusted-boot node fired on every pull into a stream
// containerd discards. The waiver is now returned as data (Bundle.Notes) and
// only the boot importer, once per boot, turns it into a journal line. The
// walk contains no logging import at all.
//
// The Reason enum covers more than this package's own failures. It is declared
// here because the walk produces most of its members, but the tar-structure,
// manifest, config-digest, ctr-failed and deadline members are only ever
// produced by internal/imageimport. The values are part of the log and status
// contract (CI, the release gate and e2e assertions read them) and are pinned
// by a test.
//
// This package deliberately exports no way to set the walk root, the expected
// owner uid, the fstat implementation or the read-only override: those are
// package-private test seams, and an exported option would turn them into a
// runtime-reachable relocation of the entire trust root inside a binary that
// runs as root on every pull. An exported-surface allow-list test and a
// seam-assignment AST test keep it that way.
package imagelock
