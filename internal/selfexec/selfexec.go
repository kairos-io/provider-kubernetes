// Package selfexec runs a short-lived helper by re-executing the running
// binary, and supervises it without ever being able to be held by it
// (ADR-20-A4).
//
// Why a process and not a goroutine. A thread whose FUSE request the daemon
// has accepted waits uninterruptibly -- SIGKILL included -- and a process
// cannot finish exiting while any of its threads is in that state (MEASURED,
// 2026-12-26). So work that might touch a hung mount cannot be bounded from
// inside the process that must exit. A PARENT, by contrast, is never held by a
// stuck CHILD (also measured): it can stop listening and exit, and the child is
// re-parented to init. This package is that boundary, and nothing more: it
// knows nothing about what the helper does.
//
// The only thing the parent reads from the helper is a fixed completion token
// on a pipe. Nothing else crosses the process boundary, so there is no child
// output to parse, sanitize or trust beyond one exact byte comparison.
package selfexec

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

// selfExe is the kernel's magic link to the running binary's inode. It is
// exec'd LITERALLY -- never os.Executable(), which reads the link and then
// resolves the resulting path again, reintroducing a window between the two
// and failing outright on a "(deleted)" target. Through the magic link an
// unlinked or renamed binary still execs the inode that is running.
const selfExe = "/proc/self/exe"

// maxTokenRead bounds what the parent will ever read from the helper.
const maxTokenRead = 64

// Process is what Supervise needs from a started helper. It is an interface so
// the supervisor can be tested against a fake whose Wait never returns and
// whose Kill does nothing, which is exactly what a helper stuck in D state
// looks like from here.
type Process interface {
	Kill() error
	// Wait reaps the process. It may block forever; Supervise only ever calls
	// it from a goroutine it is prepared to abandon.
	Wait() error
}

// TokenReader is the parent's end of the token pipe.
type TokenReader interface {
	io.Reader
	SetReadDeadline(t time.Time) error
	Close() error
}

type cmdProcess struct{ cmd *exec.Cmd }

func (p cmdProcess) Kill() error { return p.cmd.Process.Kill() }
func (p cmdProcess) Wait() error { return p.cmd.Wait() }

// Spawn starts the running binary as execve("/proc/self/exe", [argv0, sub],
// envp=[]), with stdin on /dev/null, stdout on a fresh pipe whose read end is
// returned, stderr on the parent's own stderr, and no other descriptor (every
// descriptor Go opens is close-on-exec). There is no shell and no PATH lookup,
// and the helper's argv is exactly the two fixed strings the caller passes.
//
// The parent's copy of the pipe's write end is closed before Spawn returns,
// success or not. Without that the parent itself would hold the pipe open and
// could never see EOF.
func Spawn(argv0, sub string) (Process, TokenReader, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd := &exec.Cmd{
		Path: selfExe,
		Args: []string{argv0, sub},
		// A non-nil empty slice: nil would inherit the parent's environment.
		Env: []string{},
		// Stdin nil is /dev/null. Stderr is an *os.File, so the descriptor is
		// handed over directly and no copying goroutine exists to be held.
		Stdout: w,
		Stderr: os.Stderr,
	}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	return cmdProcess{cmd}, r, nil
}

// Outcome is what Supervise observed. It says nothing about WHY.
type Outcome int

const (
	// Completed: the exact token followed by EOF, and the process exited
	// within the grace.
	Completed Outcome = iota
	// SignaledNotExited: the exact token followed by EOF, but the process did
	// not exit within the grace. It has been sent SIGKILL and abandoned.
	SignaledNotExited
	// Incomplete: no exact token followed by EOF before the deadline -- the
	// helper exited without one, sent something else, or is still running. It
	// has been sent SIGKILL and abandoned.
	Incomplete
)

// Supervise watches a started helper until it signals completion or the
// deadline passes, and returns within deadline + grace (plus scheduling)
// whatever the helper does. It takes ownership of r and closes it.
//
// It NEVER calls Wait on its own path. A single reaper goroutine calls Wait
// and is abandoned, parked, if the helper never exits; a goroutine in wait is
// in an interruptible sleep and does not stop this process exiting (MEASURED).
// When the helper does exit, the reaper reaps it, so no zombie outlives us.
//
// Every path that does not end in Completed sends SIGKILL before returning.
// Once SIGKILL is pending, no thread of the helper returns to userspace, so a
// thread released later from a FUSE wait cannot write a late line (MEASURED).
//
// INVARIANT this depends on: nothing else in the process reaps children -- no
// signal.Ignore(SIGCHLD), no wait4(-1). Kill uses the pidfd Go holds on Linux;
// without a pidfd it uses the PID, which stays ours (a zombie) until our own
// reaper reaps it. A second reaper would break that guarantee.
//
// What was read is never returned, logged or branched on beyond the one exact
// comparison with token.
func Supervise(p Process, r TokenReader, token []byte, deadline, grace time.Duration) Outcome {
	defer func() { _ = r.Close() }()
	exited := make(chan struct{})
	go func() {
		_ = p.Wait()
		close(exited)
	}()

	if !readExactTokenThenEOF(r, token, time.Now().Add(deadline)) {
		_ = p.Kill()
		return Incomplete
	}
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-exited:
		return Completed
	case <-t.C:
		_ = p.Kill()
		return SignaledNotExited
	}
}

// readExactTokenThenEOF reports whether r yields exactly token and then EOF
// before the deadline. EOF is required, not merely the token's bytes: a
// suffix is not a token. The helper makes that EOF possible by closing its
// stdout explicitly after writing -- it cannot rely on exiting, because a
// process stuck in exit keeps its descriptor table open (MEASURED: without the
// explicit close the parent read the token and never saw EOF).
func readExactTokenThenEOF(r TokenReader, token []byte, deadline time.Time) bool {
	if err := r.SetReadDeadline(deadline); err != nil {
		return false
	}
	var got bytes.Buffer
	_, err := io.Copy(&got, io.LimitReader(r, maxTokenRead+1))
	if err != nil && !errors.Is(err, io.EOF) {
		// Deadline exceeded, or a read error: no EOF was observed.
		return false
	}
	if got.Len() > maxTokenRead {
		return false
	}
	return bytes.Equal(got.Bytes(), token)
}
