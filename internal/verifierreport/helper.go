package verifierreport

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/kairos-io/provider-kubernetes/internal/selfexec"
)

// HelperSubcommand is the hidden subcommand that runs the report in a child
// process (ADR-20-A4). It is not a trust boundary: anyone may run it, with
// their own privileges, and it writes nothing to the filesystem.
const HelperSubcommand = "__verifier-report"

// HelperDoneToken is the only thing the helper ever sends its parent.
const HelperDoneToken = "verifier-report-helper-done\n"

// helperArgv0 is the helper's argv[0]. argv[0] is not a trust input: dispatch
// reads only the subcommand.
const helperArgv0 = "agent-provider-kubernetes"

const (
	// helperDeadline bounds the whole report from the parent's side:
	// TotalBudget, plus room for the one-second abandon grace in runBounded and
	// for process start-up.
	helperDeadline = TotalBudget + 5*time.Second
	// helperExitGrace is how long the parent waits, after the token, for the
	// helper to exit before abandoning it.
	helperExitGrace = 2 * time.Second
)

// The three lines the PARENT can log -- at most one per run, never more.
// Each states only what the parent observed. None names a cause, none says
// what not to suspect (ADR-20-A2), and none can read as ok (ADR-16-A4):
//
//   - L1 does not say "within N seconds", because it also covers a helper that
//     exited at once without the token; nor "was stopped", because a helper
//     stuck in D state is still alive after SIGKILL and outlives the unit.
//   - L2 does not say the report finished. All the parent knows is that some
//     writer put the token bytes into the pipe -- root can write to another
//     root process's descriptors -- so L2 carries the same "not logged above
//     was not made" tail as L1 rather than an assurance.
//
// L1 and L3 log at ERROR (maintainer decision M3-A4): stopping the report from
// finishing must never be quieter than the installed-unreadable error it would
// hide. L2 logs at WARN: by then the parent has seen the completion signal.
var (
	helperIncompleteLine = "verifier-report: incomplete: the report helper ended or was abandoned before " +
		"signaling completion; any observation not logged above was not made"
	helperNotExitedLine = "verifier-report: the report helper signaled completion but did not exit within " +
		helperExitGrace.String() + " and was abandoned; any observation not logged above was not made"
	helperNotStartedLine = "verifier-report: not run: the report helper could not be started; " +
		"no observation was made"
)

// supervisorDeadline and supervisorGrace are what the supervisor is given.
// They are variables only so tests can shorten them; production never changes
// them, and the L2 text is rendered from the constant, not from these.
var (
	supervisorDeadline = helperDeadline
	supervisorGrace    = helperExitGrace
)

// isHelper is set first thing in HelperMain. While it is set, the isolated
// entry point does nothing: the helper must never spawn a helper, and must
// never be able to emit L1-L3, because the journal cannot reliably tell the
// helper's lines from the parent's (both write the unit's one stderr stream).
var isHelper atomic.Bool

// HelperMain is the helper process: it runs the report in full, then sends the
// token. It refuses any argument.
func HelperMain(args []string) int {
	return helperMain(args, Options{}, os.Stdout)
}

func helperMain(args []string, opts Options, stdout io.WriteCloser) int {
	isHelper.Store(true)
	if len(args) != 0 {
		fmt.Fprintf(os.Stderr, "%s takes no arguments\n", HelperSubcommand)
		return 2
	}
	ObserveAndLog(context.Background(), opts)
	// One write, then an EXPLICIT close. The close is load-bearing: if a
	// boundFS goroutine is still stuck in an accepted FUSE request, this
	// process cannot finish exiting, its descriptor table stays open, and the
	// parent would never see EOF -- it would log L1 over a report that is
	// complete above it (MEASURED). Closing fd 1 releases the pipe at once.
	_, _ = stdout.Write([]byte(HelperDoneToken))
	_ = stdout.Close()
	return 0
}

// spawnFunc starts the helper. It is a variable so tests can substitute it.
var spawnFunc = func() (selfexec.Process, selfexec.TokenReader, error) {
	return selfexec.Spawn(helperArgv0, HelperSubcommand)
}

// ObserveAndLogIsolated runs the report in a helper process the caller can
// always walk away from, and logs at most one line of its own. Like
// ObserveAndLog it returns nothing, cannot fail the caller, and recovers any
// panic. Its cost to the caller is bounded by helperDeadline+helperExitGrace
// whatever the helper does, and it never leaves this process unable to exit.
//
// There is deliberately NO in-process fallback when the helper cannot start:
// a fallback would bring back exactly the exit hang this exists to remove, in
// a double-fault path that nobody would ever exercise.
//
// It takes no context: its bounds are fixed constants, and the helper builds
// its own TotalBudget context, so a caller's context would have nothing to do.
func ObserveAndLogIsolated() {
	observeAndLogIsolated(logrusLogf)
}

func observeAndLogIsolated(logf Logf) {
	if isHelper.Load() {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			defer func() { _ = recover() }()
			logf(LevelError, "verifier-report: panicked (%v); continuing", safeValue(fmt.Sprint(r)))
		}
	}()
	p, r, err := spawnFunc()
	if err != nil {
		logf(LevelError, "%s", helperNotStartedLine)
		return
	}
	switch selfexec.Supervise(p, r, []byte(HelperDoneToken), supervisorDeadline, supervisorGrace) {
	case selfexec.Completed:
	case selfexec.SignaledNotExited:
		logf(LevelWarn, "%s", helperNotExitedLine)
	default:
		logf(LevelError, "%s", helperIncompleteLine)
	}
}
