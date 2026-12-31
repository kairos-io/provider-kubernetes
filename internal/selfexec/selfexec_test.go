package selfexec

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Re-exec subcommands of this test binary (the internal/kubeadm pattern).
const (
	childReport        = "__selfexec-test-report"
	childToken         = "__selfexec-test-token"
	childTokenThenHang = "__selfexec-test-token-then-hang"
)

var testToken = []byte("selfexec-test-done\n")

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case childReport:
			childReportMain()
		case childToken:
			_, _ = os.Stdout.Write(testToken)
			_ = os.Stdout.Close()
			os.Exit(0)
		case childTokenThenHang:
			_, _ = os.Stdout.Write(testToken)
			_ = os.Stdout.Close()
			// Never exits on its own; SIGKILL ends it. Not `select {}`: with no
			// other goroutine the runtime reports a deadlock and exits at once.
			time.Sleep(time.Hour)
		}
	}
	os.Exit(m.Run())
}

// childReportMain writes what the helper was given: argv, the size of its
// environment, and every descriptor it holds that is not one the Go runtime
// or this function opened itself.
func childReportMain() {
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		os.Exit(3)
	}
	self := strconv.Itoa(int(d.Fd()))
	names, _ := d.Readdirnames(-1)
	var fds []string
	for _, n := range names {
		if n == self {
			continue
		}
		target, _ := os.Readlink("/proc/self/fd/" + n)
		// The runtime's own poller descriptors are not inherited.
		if strings.HasPrefix(target, "anon_inode:") {
			continue
		}
		fds = append(fds, n)
	}
	_ = d.Close()
	slices.Sort(fds)
	_, _ = os.Stdout.WriteString("argv=" + strings.Join(os.Args, "|") + ";env=" +
		strconv.Itoa(len(os.Environ())) + ";fds=" + strings.Join(fds, ",") + "\n")
	_ = os.Stdout.Close()
	os.Exit(0)
}

// TestSpawnGivesTheHelperExactlyItsArgvNoEnvironmentAndNoExtraDescriptors is
// the exec contract (security review F5) on a real exec.
func TestSpawnGivesTheHelperExactlyItsArgvNoEnvironmentAndNoExtraDescriptors(t *testing.T) {
	t.Setenv("SELFEXEC_TEST_SECRET", "must-not-reach-the-helper")
	// An extra descriptor open in the parent must not reach the helper.
	extra, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()

	p, r, err := Spawn("agent-provider-kubernetes", childReport)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Kill(); _ = r.Close() }()
	_ = r.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	n, _ := r.Read(buf)
	got := strings.TrimSpace(string(buf[:n]))
	want := "argv=agent-provider-kubernetes|" + childReport + ";env=0;fds=0,1,2"
	if got != want {
		t.Fatalf("helper saw\n  %s\nwant\n  %s", got, want)
	}
	_ = p.Wait()
}

// TestSuperviseARealHelper runs the supervisor against real processes: one
// that signals and exits, and one that signals and never exits.
func TestSuperviseARealHelper(t *testing.T) {
	// The grace for the exiting helper is generous because a -race test binary
	// sleeps 1s at exit (the race runtime's atexit_sleep_ms default), and the
	// helper's empty environment means no GORACE setting can reach it.
	for _, tc := range []struct {
		sub   string
		grace time.Duration
		want  Outcome
	}{
		{childToken, 5 * time.Second, Completed},
		{childTokenThenHang, 500 * time.Millisecond, SignaledNotExited},
	} {
		t.Run(tc.sub, func(t *testing.T) {
			p, r, err := Spawn("agent-provider-kubernetes", tc.sub)
			if err != nil {
				t.Fatal(err)
			}
			if got := Supervise(p, r, testToken, 10*time.Second, tc.grace); got != tc.want {
				t.Fatalf("outcome = %d, want %d", got, tc.want)
			}
		})
	}
}

// fakeProcess models a helper from the parent's side. Its Wait blocks until
// exit is closed -- never, for a helper stuck in D state -- and its Kill does
// nothing but count, because SIGKILL does not free such a helper.
type fakeProcess struct {
	exit  chan struct{}
	kills atomic.Int32
	waits atomic.Int32
}

func newFakeProcess() *fakeProcess { return &fakeProcess{exit: make(chan struct{})} }

func (f *fakeProcess) Kill() error { f.kills.Add(1); return nil }
func (f *fakeProcess) Wait() error { f.waits.Add(1); <-f.exit; return nil }

const (
	testDeadline = 300 * time.Millisecond
	testGrace    = 100 * time.Millisecond
)

// TestSuperviseOutcomes is the supervisor's table. Every case must return
// within its bound however the fake behaves -- in particular when Wait never
// returns, which is the case this package exists for.
func TestSuperviseOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		write     []byte
		closePipe bool // the helper closed its stdout: EOF
		exits     bool
		want      Outcome
		wantKill  bool
	}{
		{"token, EOF, exits", testToken, true, true, Completed, false},
		{"token, EOF, never exits", testToken, true, false, SignaledNotExited, true},
		{"token, no EOF", testToken, false, false, Incomplete, true},
		{"exits without a token", nil, true, true, Incomplete, true},
		{"token prefix", testToken[:len(testToken)-1], true, true, Incomplete, true},
		{"token with a suffix", append(slices.Clone(testToken), 'x'), true, true, Incomplete, true},
		{"oversize", []byte(strings.Repeat("a", 200)), true, true, Incomplete, true},
		{"oversize, no EOF", []byte(strings.Repeat("a", 200)), false, false, Incomplete, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			p := newFakeProcess()
			t.Cleanup(func() { _ = w.Close(); closeOnce(p.exit) })
			go func() {
				_, _ = w.Write(tc.write)
				if tc.closePipe {
					_ = w.Close()
				}
				if tc.exits {
					closeOnce(p.exit)
				}
			}()
			start := time.Now()
			got := Supervise(p, r, testToken, testDeadline, testGrace)
			took := time.Since(start)
			if got != tc.want {
				t.Fatalf("outcome = %d, want %d", got, tc.want)
			}
			if killed := p.kills.Load() > 0; killed != tc.wantKill {
				t.Errorf("killed = %v, want %v", killed, tc.wantKill)
			}
			if limit := testDeadline + testGrace + time.Second; took > limit {
				t.Errorf("Supervise took %s, bound %s", took, limit)
			}
		})
	}
}

func closeOnce(c chan struct{}) {
	select {
	case <-c:
	default:
		defer func() { _ = recover() }() // a racing second close is harmless here
		close(c)
	}
}

// TestSuperviseNeverWaitsOnItsOwnPath: with a Wait that never returns,
// Supervise still returns, and Wait was called only by the reaper.
func TestSuperviseNeverWaitsOnItsOwnPath(t *testing.T) {
	r, w, _ := os.Pipe()
	p := newFakeProcess()
	t.Cleanup(func() { closeOnce(p.exit) })
	_, _ = w.Write(testToken)
	_ = w.Close()
	done := make(chan Outcome, 1)
	go func() { done <- Supervise(p, r, testToken, testDeadline, testGrace) }()
	select {
	case got := <-done:
		if got != SignaledNotExited {
			t.Fatalf("outcome = %d, want SignaledNotExited", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Supervise blocked: it must never wait for the helper on its own path")
	}
	if n := p.waits.Load(); n != 1 {
		t.Errorf("Wait called %d times, want exactly once (the reaper)", n)
	}
}
