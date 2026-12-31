package verifierreport

import (
	"context"
	"time"
)

// fsOpTimeout bounds each filesystem observation this package makes. It is a
// variable only so tests can shorten it; production never changes it.
//
// Two seconds is generous for what is being read -- an Lstat, a Stat, a
// directory listing, or at most maxConfigBytes from a local overlay -- and
// small against TotalBudget, which every bound here is also derived from.
var fsOpTimeout = 2 * time.Second

// testHookFS, when set, runs inside the bounded goroutine just before the
// observation of path. It is nil in production. It exists so tests can make
// one specific path hang the way a regular file on a hung FUSE or network mount
// does, which no portable test can otherwise produce.
var testHookFS func(path string)

// boundFS runs one filesystem observation of path under fsOpTimeout and ctx,
// and returns onTimeout if it has not finished in time.
//
// Why this exists (R-20-A3-4). TotalBudget is a CONTEXT deadline, and a context
// cannot interrupt a blocking syscall. O_NONBLOCK closes the blocking OPEN of a
// FIFO, but not a blocking READ, Lstat or Stat: a regular file on a hung FUSE or
// network mount at any path read here makes that syscall wait indefinitely, and
// the import unit stalls to TimeoutStartSec=360 and then fails -- the one
// outcome ObserveAndLog is forbidden to cause. Putting every such syscall in a
// goroutine and selecting against a deadline is the only way to bound it from
// Go.
//
// What it costs, and what it does NOT fix (MEASURED 2026-12-26 against a real
// FUSE mount whose daemon never answers). On a timeout the goroutine is
// abandoned, still blocked in the kernel. The report returns on time with the
// right values, and import-images goes on to import its images. But a thread
// whose FUSE request the daemon has accepted waits UNINTERRUPTIBLY (D state,
// request_wait_answer) -- not even SIGKILL frees it -- and a process cannot
// finish exiting while one of its threads is in that state. So against such a
// mount import-images still hangs, at EXIT instead of mid-report, and the unit
// is held to TimeoutStartSec. No in-process bound can fix that; only moving
// the syscall into a child process the parent never waits for can, since a
// parent is not held by a stuck child (also measured). That is why
// import-images runs the whole report in a helper process (helper.go,
// ADR-20-A4); boundFS still runs inside the helper, because it is what keeps
// the report complete and each hang charged to the path that hung.
//
// The bound is still worth having on its own: the report is never the thing
// that stops the images being imported, and a hang that the kernel CAN
// interrupt costs a few seconds rather than the boot. The result channel is
// buffered so an abandoned goroutine that does finish never blocks on its
// send, and the goroutine shares no state with the caller -- its only output
// is the channel -- so abandoning it cannot race.
//
// An already-expired ctx returns onTimeout WITHOUT running f, so the outcome
// does not depend on which of two ready select cases the runtime picks.
//
// A panic in f is re-raised in the CALLER's goroutine. A goroutine's panic is
// not caught by ObserveAndLog's recover and would kill the process -- worse
// than the hang this prevents -- so it is carried back and re-panicked where
// that recover can log it at error exactly as before.
func boundFS[T any](ctx context.Context, path string, onTimeout T, f func() T) T {
	if ctx.Err() != nil {
		return onTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, fsOpTimeout)
	defer cancel()

	type result struct {
		v        T
		panicked bool
		r        any
	}
	ch := make(chan result, 1)
	// Read the hook HERE, in the caller. An abandoned goroutine outlives this
	// call, and reading the global from inside it would race with whatever
	// next sets the global (a test's cleanup, in practice).
	hook := testHookFS
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{panicked: true, r: r}
			}
		}()
		if hook != nil {
			hook(path)
		}
		ch <- result{v: f()}
	}()

	select {
	case res := <-ch:
		if res.panicked {
			panic(res.r)
		}
		return res.v
	case <-ctx.Done():
		return onTimeout
	}
}
