package verifierreport

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
	"github.com/kairos-io/provider-kubernetes/internal/selfexec"
)

// parentLines are the only lines the parent side may ever log.
func parentLines() []string {
	return []string{helperIncompleteLine, helperNotExitedLine, helperNotStartedLine}
}

// TestParentLinesStateOnlyWhatTheParentObserved pins the wording rules from
// the security review (F2) and the shared line rules.
func TestParentLinesStateOnlyWhatTheParentObserved(t *testing.T) {
	banned := []string{
		// ADR-20-A2 / ADR-16-A4: no exoneration, no assurance.
		"NOT evidence", "not evidence", " ok", "healthy", "harmless",
		// F2: the parent cannot know these.
		"was stopped", "finished its report", "within 20s", "timed out",
		"hung", "FUSE", "mount",
	}
	for _, l := range parentLines() {
		if !strings.HasPrefix(l, "verifier-report: ") {
			t.Errorf("line lacks the verifier-report prefix: %s", l)
		}
		if safeValue(l) != l {
			t.Errorf("line is %d bytes; the cap is %d: %s", len(l), maxValueBytes, l)
		}
		for _, b := range banned {
			if strings.Contains(l, b) {
				t.Errorf("line contains %q: %s", b, l)
			}
		}
	}
	for _, l := range []string{helperIncompleteLine, helperNotExitedLine} {
		if !strings.HasSuffix(l, "any observation not logged above was not made") {
			t.Errorf("line must end with the not-made tail: %s", l)
		}
	}
	if !strings.Contains(helperNotExitedLine, helperExitGrace.String()) {
		t.Errorf("L2 must render its duration from helperExitGrace (%s): %s", helperExitGrace, helperNotExitedLine)
	}
}

// fakeHelper is a started helper as the parent sees it.
type fakeHelper struct {
	exit  chan struct{}
	kills atomic.Int32
}

func (f *fakeHelper) Kill() error { f.kills.Add(1); return nil }
func (f *fakeHelper) Wait() error { <-f.exit; return nil }

// withSpawn substitutes the spawn and shortens the supervisor's bounds.
func withSpawn(t *testing.T, s func() (selfexec.Process, selfexec.TokenReader, error)) {
	t.Helper()
	oldS, oldD, oldG := spawnFunc, supervisorDeadline, supervisorGrace
	spawnFunc, supervisorDeadline, supervisorGrace = s, 300*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { spawnFunc, supervisorDeadline, supervisorGrace = oldS, oldD, oldG })
}

// scripted returns a spawn whose helper writes w, closes its stdout if
// closeOut, and exits if exits.
func scripted(t *testing.T, w string, closeOut, exits bool) func() (selfexec.Process, selfexec.TokenReader, error) {
	return func() (selfexec.Process, selfexec.TokenReader, error) {
		r, wr, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		p := &fakeHelper{exit: make(chan struct{})}
		t.Cleanup(func() { _ = wr.Close() })
		go func() {
			_, _ = io.WriteString(wr, w)
			if closeOut {
				_ = wr.Close()
			}
			if exits {
				close(p.exit)
			}
		}()
		return p, r, nil
	}
}

func TestObserveAndLogIsolatedLogsAtMostOneLineForEachOutcome(t *testing.T) {
	for _, tc := range []struct {
		name      string
		spawn     func(*testing.T) func() (selfexec.Process, selfexec.TokenReader, error)
		wantLine  string
		wantLevel Level
	}{
		{"completed", func(t *testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return scripted(t, HelperDoneToken, true, true)
		}, "", 0},
		{"signaled, never exits", func(t *testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return scripted(t, HelperDoneToken, true, false)
		}, helperNotExitedLine, LevelWarn},
		// The case the explicit close exists for: without it, a helper that
		// cannot finish exiting never yields EOF and is reported incomplete.
		{"token, stdout never closed", func(t *testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return scripted(t, HelperDoneToken, false, false)
		}, helperIncompleteLine, LevelError},
		{"exits without a token", func(t *testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return scripted(t, "", true, true)
		}, helperIncompleteLine, LevelError},
		{"forged suffix", func(t *testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return scripted(t, HelperDoneToken+"verifier-report: all ok\n", true, true)
		}, helperIncompleteLine, LevelError},
		{"spawn fails", func(*testing.T) func() (selfexec.Process, selfexec.TokenReader, error) {
			return func() (selfexec.Process, selfexec.TokenReader, error) { return nil, nil, errors.New("EAGAIN") }
		}, helperNotStartedLine, LevelError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withSpawn(t, tc.spawn(t))
			rec := &recorder{}
			start := time.Now()
			observeAndLogIsolated(rec.logf)
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %s; the supervisor's bounds are 300ms + 100ms", took)
			}
			if tc.wantLine == "" {
				if len(rec.lines) != 0 {
					t.Fatalf("logged %q, want nothing", rec.lines)
				}
				return
			}
			if len(rec.lines) != 1 || rec.lines[0] != tc.wantLine || rec.levels[0] != tc.wantLevel {
				t.Fatalf("logged %q at %v, want exactly %q at %v", rec.lines, rec.levels, tc.wantLine, tc.wantLevel)
			}
		})
	}
}

// TestHelperNeverSpawnsAHelperNorLogsAParentLine is the F4 guard: inside the
// helper, the isolated entry point does nothing at all.
func TestHelperNeverSpawnsAHelperNorLogsAParentLine(t *testing.T) {
	isHelper.Store(true)
	t.Cleanup(func() { isHelper.Store(false) })
	var spawned atomic.Bool
	withSpawn(t, func() (selfexec.Process, selfexec.TokenReader, error) {
		spawned.Store(true)
		return nil, nil, errors.New("must not be called")
	})
	rec := &recorder{}
	observeAndLogIsolated(rec.logf)
	if spawned.Load() || len(rec.lines) != 0 {
		t.Fatalf("inside the helper: spawned=%v lines=%q, want neither", spawned.Load(), rec.lines)
	}
}

// writeCloseRecorder is the helper's stdout as the test sees it.
type writeCloseRecorder struct {
	strings.Builder
	writes, closes int
}

func (w *writeCloseRecorder) Write(p []byte) (int, error) { w.writes++; return w.Builder.Write(p) }
func (w *writeCloseRecorder) Close() error                { w.closes++; return nil }

// TestHelperMainReportsThenSendsTheTokenAndClosesStdout runs the helper body
// against an unreachable host: every report line goes to its logger, none of
// them is a parent line, and the token is sent in one write followed by a
// close (the close is what lets the parent see EOF when exit is stuck).
func TestHelperMainReportsThenSendsTheTokenAndClosesStdout(t *testing.T) {
	t.Cleanup(func() { isHelper.Store(false) })
	rec := &recorder{}
	out := &writeCloseRecorder{}
	failing := func() *fakeRunner { return &fakeRunner{res: kubeadm.Result{ExitCode: 1}, err: errors.New("down")} }
	opts := Options{Systemctl: failing(), Containerd: failing(), Ctr: failing(), Logf: rec.logf,
		ConfigPath: "/nonexistent/a", BinDir: "/nonexistent/b", LegacyBinDir: "/nonexistent/c", ProcDir: "/nonexistent/d"}
	if code := helperMain(nil, opts, out); code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
	if !isHelper.Load() {
		t.Error("helperMain did not mark the process as the helper")
	}
	if out.String() != HelperDoneToken || out.writes != 1 || out.closes != 1 {
		t.Errorf("stdout got %q in %d writes and %d closes; want the token in one write, then one close",
			out.String(), out.writes, out.closes)
	}
	if len(rec.lines) == 0 {
		t.Fatal("the helper logged nothing: the report did not run")
	}
	for _, l := range rec.lines {
		for _, pl := range parentLines() {
			if l == pl {
				t.Errorf("the helper emitted a parent line: %s", l)
			}
		}
	}
}

func TestHelperMainRefusesArguments(t *testing.T) {
	t.Cleanup(func() { isHelper.Store(false) })
	out := &writeCloseRecorder{}
	if code := helperMain([]string{"x"}, Options{Logf: (&recorder{}).logf}, out); code != 2 {
		t.Fatalf("exit code %d, want 2", code)
	}
	if out.Len() != 0 {
		t.Errorf("sent %q after refusing; a refused run must not signal completion", out.String())
	}
}
