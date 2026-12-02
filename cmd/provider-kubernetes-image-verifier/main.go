// Command provider-kubernetes-image-verifier is the containerd bindir image
// verifier for pre-bundled control-plane images (ADR-20).
//
// containerd execs this binary, as root, on every transfer-service (CRI) image
// pull, with `-name <ref> -digest <digest>` plus a media-type flag, and uses
// the exit status as a verdict: 0 allows the pull, any NON-ZERO value refuses
// it. That last detail shapes this whole program. A panic (exit 2), an
// unrecognized flag handled by flag.ExitOnError (exit 2), or being killed at
// containerd's per_verifier_timeout all read as "refuse", and refusing
// indiscriminately would block every image pull on the node -- user workloads
// included -- with no way to pull a repair container. So every failure this
// program can detect in itself ends in exit 0, and the three guards below
// exist to make that promise hold even when the program is wrong:
//
//  1. a top-level recover() that allows the pull, because a panic exits 2;
//  2. a self-watchdog that allows the pull well before containerd's own
//     timeout would kill us, since that kill is a refusal we cannot influence;
//  3. a strictly deadline-bounded syslog write, because a blocking telemetry
//     write on the error path would itself turn into a timeout refusal.
//
// Refusing is correct for exactly one thing: images.lock pins this reference,
// and the digest offered is not one that entry attests. That is R-IMGPROV --
// containerd authenticates bytes->digest but takes tag->digest from the
// registry's answer, so without this the build-time attestation stops binding
// the moment anything pulls.
//
// The program reads no environment variable, has no flags of its own (not even
// -version: an argv path that does something special is a refusal risk), opens
// no network socket other than the local syslog datagram, never execs, and
// writes no files.
//
// One honest caveat, because the obvious claim ("it logs nothing") is false:
// the shared hardened lock read in internal/imageimport can emit a single
// logrus warning to stderr -- the D-1 waiver for a read-only root whose mode
// is group/other-writable, which is what a UKI node's tmpfs root looks like.
// containerd discards an exit-0 process's stderr entirely, so it cannot affect
// a verdict, but it does mean this binary links a logging library it should
// not need. ADR-20 H1 tracks extracting the walk into a leaf package so this
// goes away.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/kairos-io/provider-kubernetes/internal/imageimport"
	"github.com/kairos-io/provider-kubernetes/internal/imageverifier"
	"github.com/kairos-io/provider-kubernetes/version"
)

const (
	// exitAllow and exitBlock are the only statuses this program may produce.
	// containerd reads any non-zero value as a refusal, so there is no "error"
	// exit code by design.
	exitAllow = 0
	exitBlock = 1

	// watchdogBudget is how long the whole decision may take before we allow
	// the pull and get out of containerd's way. The real work is a handful of
	// openat calls plus a read of at most 64 KiB, so this is about a hundred
	// times the expected cost; it exists only to pre-empt containerd's
	// per_verifier_timeout (10s by default), whose kill counts as a refusal.
	watchdogBudget = 2 * time.Second

	// The verifier's own channel. containerd discards an exit-0 process's
	// stdout and stderr entirely -- measured, not assumed -- so without this a
	// fail-open would be completely silent.
	syslogSocket  = "/dev/log"
	syslogDial    = 100 * time.Millisecond
	syslogWrite   = 100 * time.Millisecond
	syslogFacUser = 1 // user-level messages
	syslogSevErr  = 3 // error condition
)

func main() {
	watchdog := time.AfterFunc(watchdogBudget, func() {
		// This callback runs on its own goroutine, where a panic would be
		// unrecoverable and would exit 2, i.e. refuse the pull.
		defer func() { _ = recover() }()
		notify("exceeded the " + watchdogBudget.String() + " self-imposed budget; allowing the pull")
		os.Exit(exitAllow)
	})
	// No `defer watchdog.Stop()`: os.Exit skips defers, so it would be dead
	// code. run stops the timer itself the moment a refusal is decided.

	os.Exit(guard(notify, func() int {
		return run(os.Args[1:], os.Stdout, imageimport.LoadPins, notify, func() { watchdog.Stop() })
	}))
}

// guard turns a panic into an allow. It is a named function rather than an
// inline defer in main so the behavior is unit-testable: a crash in this
// program must never become a node-wide pull outage.
func guard(notify func(string), fn func() int) (code int) {
	defer func() {
		if r := recover(); r != nil {
			notify(fmt.Sprintf("panicked (%v); allowing the pull", r))
			code = exitAllow
		}
	}()
	return fn()
}

// run is the whole decision, with its inputs injected so it can be tested
// without a filesystem, a containerd or a syslog socket.
// settled is called the instant a refusal is decided, to disarm the watchdog
// before anything slow runs. Without it, a slow lock read followed by the
// block path's bounded syslog write could let the watchdog's os.Exit(exitAllow)
// land AFTER the verdict was known -- turning a decided refusal into an allow,
// the one direction this program must never drift in. Once the verdict exists,
// containerd's own per_verifier_timeout remains the outer bound, and its kill
// is fail-CLOSED, i.e. the same direction as the verdict, so disarming our own
// timer costs nothing.
func run(args []string, stdout io.Writer, load func() ([]imageimport.Pin, error),
	notify func(string), settled func()) int {
	name, digest, fault := imageverifier.ParseArgs(args)
	if fault != "" {
		notify("could not read containerd's argv (" + fault + "); allowing the pull")
		return exitAllow
	}

	// Cheap pre-filter: a reference that cannot be pinned at all needs no lock
	// read, which keeps the common workload-pull case to pure string work.
	if imageverifier.MatchKey(name) == "" {
		return exitAllow
	}

	pins, err := load()
	if err != nil {
		if errors.Is(err, imageimport.ErrNotBundled) {
			// A legitimate image variant that bundled nothing. Staying silent
			// matters: this path would otherwise emit one datagram per pull,
			// forever, on a perfectly valid configuration.
			return exitAllow
		}
		notify("cannot read " + imageimport.LockPath + " (" + err.Error() + "); allowing the pull")
		return exitAllow
	}

	entries := make([]imageverifier.Entry, 0, len(pins))
	for _, p := range pins {
		entries = append(entries, imageverifier.Entry{
			Ref:            p.Ref,
			Digest:         p.Digest,
			ManifestDigest: p.ManifestDigest,
			Verified:       p.Verified,
			VerifyReason:   p.VerifyReason,
		})
	}
	policy, err := imageverifier.Pins(entries)
	if err != nil {
		notify("unusable pins in " + imageimport.LockPath + " (" + err.Error() + "); allowing the pull")
		return exitAllow
	}

	verdict := imageverifier.Decide(policy, name, digest)
	switch {
	case verdict.Block:
		settled()
		// STDOUT ONLY: containerd takes the refusal reason from stdout and
		// discards stderr, so a reason written anywhere else leaves the
		// operator with a blocked pull and no explanation.
		_, _ = fmt.Fprint(stdout, verdict.Reason)
		notify(verdict.Reason)
		return exitBlock
	case verdict.Fault != "":
		notify(verdict.Fault + "; allowing the pull")
		return exitAllow
	default:
		return exitAllow
	}
}

// notify writes one datagram to the local syslog socket, bounded at every
// step, and ignores every error: this is telemetry and must never influence
// the verdict.
//
// It is a hand-rolled write rather than log/syslog deliberately. A SOCK_DGRAM
// write blocks when journald's receive queue is full, and log/syslog offers no
// way to set a write deadline -- so on the fail-open error path it could stall
// until containerd's per_verifier_timeout and convert an intended allow into a
// node-wide refusal.
func notify(msg string) {
	defer func() { _ = recover() }()
	conn, err := net.DialTimeout("unixgram", syslogSocket, syslogDial)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetWriteDeadline(time.Now().Add(syslogWrite)); err != nil {
		return
	}
	line := fmt.Sprintf("<%d>%s[%d] %s: %s",
		syslogFacUser*8+syslogSevErr, imageverifier.BinName, os.Getpid(),
		version.Version, imageverifier.SanitizeLine(msg))
	_, _ = conn.Write([]byte(line))
}
