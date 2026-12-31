package verifierreport

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

// These tests are R-20-A3-4. The hazard is not a wrong answer but a syscall
// that never returns: a regular file on a hung FUSE or network mount. No
// portable test can create one, so testHookFS stands in for it: it blocks the
// bounded goroutine for a chosen path exactly where the real syscall would.
//
// None of these tests may run in parallel: they set package globals.

// hangs installs a testHookFS that blocks the nth observation (1-based) of each
// listed path until the test ends, shortens fsOpTimeout, and restores both.
// nth lets a test hang the hash of a path while its Lstat still succeeds.
func hangs(t *testing.T, nth map[string]int) {
	t.Helper()
	release := make(chan struct{})
	var mu sync.Mutex
	seen := map[string]int{}
	prevHook, prevTimeout := testHookFS, fsOpTimeout
	testHookFS = func(path string) {
		mu.Lock()
		seen[path]++
		n := seen[path]
		mu.Unlock()
		if want, ok := nth[path]; ok && (want == 0 || want == n) {
			<-release
		}
	}
	fsOpTimeout = 50 * time.Millisecond
	t.Cleanup(func() {
		close(release) // let the abandoned goroutines finish
		testHookFS, fsOpTimeout = prevHook, prevTimeout
	})
}

// hangAlways is the nth value meaning "every observation of this path".
const hangAlways = 0

func TestBoundFSReturnsTheValue(t *testing.T) {
	if got := boundFS(context.Background(), "p", "timeout", func() string { return "value" }); got != "value" {
		t.Fatalf("got %q, want value", got)
	}
}

func TestBoundFSTimesOutAHungObservation(t *testing.T) {
	hangs(t, map[string]int{"p": hangAlways})
	start := time.Now()
	var got string
	withinDeadline(t, "boundFS on a hung observation", func() {
		got = boundFS(context.Background(), "p", "timeout", func() string { return "value" })
	})
	if got != "timeout" {
		t.Fatalf("got %q, want timeout", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s with a 50ms bound", d)
	}
}

// TestBoundFSHonorsTheCallerDeadline: every bound is derived from ctx, so a
// hung observation can never extend the report past TotalBudget.
func TestBoundFSHonorsTheCallerDeadline(t *testing.T) {
	hangs(t, map[string]int{"p": hangAlways})
	fsOpTimeout = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	var got string
	withinDeadline(t, "boundFS with the caller's deadline passing", func() {
		got = boundFS(ctx, "p", "timeout", func() string { return "value" })
	})
	if got != "timeout" {
		t.Fatalf("got %q, want timeout", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s: the caller's deadline was not honored", d)
	}
}

// TestBoundFSExpiredContextDoesNotRun pins determinism: with ctx already done,
// f must not run at all, rather than racing a fast f against ctx.Done(). The
// observable is whether f ran, checked after giving a stray goroutine time to
// run it: the returned value alone cannot catch the regression, because a fast
// f usually loses the race and the result looks right by luck.
func TestBoundFSExpiredContextDoesNotRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var ran atomic.Bool
	for range 20 {
		if got := boundFS(ctx, "p", "timeout", func() string { ran.Store(true); return "value" }); got != "timeout" {
			t.Fatalf("got %q, want timeout", got)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if ran.Load() {
		t.Fatal("f ran although ctx had already expired")
	}
}

// TestBoundFSRepanicsInTheCaller: a panic in the goroutine would otherwise
// kill the process, outside ObserveAndLog's recover.
func TestBoundFSRepanicsInTheCaller(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("recovered %v, want the goroutine's panic re-raised here", r)
		}
	}()
	boundFS(context.Background(), "p", "timeout", func() string { panic("boom") })
	t.Fatal("boundFS returned instead of re-panicking")
}

// TestObserveAndLogRecoversAPanicInABoundedRead: the end-to-end form of the
// above -- the re-raised panic reaches ObserveAndLog's recover and is logged.
func TestObserveAndLogRecoversAPanicInABoundedRead(t *testing.T) {
	tr := newTree(t, "4242")
	prev := testHookFS
	testHookFS = func(path string) {
		if path == tr.cfg {
			panic("hook boom")
		}
	}
	t.Cleanup(func() { testHookFS = prev })
	rec := &recorder{}
	ObserveAndLog(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), rec))
	found := false
	for i, l := range rec.lines {
		if strings.Contains(l, "panicked") && strings.Contains(l, "hook boom") && rec.levels[i] == LevelError {
			found = true
		}
	}
	if !found {
		t.Fatalf("panic in a bounded read was not logged at error: %q", rec.lines)
	}
}

// contentFixture writes two identical regular files and returns their paths.
func contentFixture(t *testing.T) (installed, reference string) {
	t.Helper()
	d := t.TempDir()
	installed, reference = filepath.Join(d, "installed"), filepath.Join(d, "reference")
	for _, p := range []string{installed, reference} {
		must(t, os.WriteFile(p, []byte("version = 3\n"), 0o644))
	}
	return installed, reference
}

// TestHungContentReadIsChargedToTheSideThatHung: provenance() classifies
// installed-side failures first (R-20-A3-1), which is sound only if a hang is
// recorded against the side that actually hung. The first observation of each
// path is its Lstat, the second its hash.
func TestHungContentReadIsChargedToTheSideThatHung(t *testing.T) {
	for _, tc := range []struct {
		name string
		hang func(installed, reference string) map[string]int
		want ConfigProvenance
	}{
		{"installed lstat", func(i, _ string) map[string]int { return map[string]int{i: 1} }, ProvenanceInstalledUnreadable},
		{"installed hash", func(i, _ string) map[string]int { return map[string]int{i: 2} }, ProvenanceInstalledUnreadable},
		{"reference lstat", func(_, r string) map[string]int { return map[string]int{r: 1} }, ProvenanceUnavailable},
		{"reference hash", func(_, r string) map[string]int { return map[string]int{r: 2} }, ProvenanceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installed, reference := contentFixture(t)
			hangs(t, tc.hang(installed, reference))
			var got ConfigContent
			withinDeadline(t, "collectConfigContent with a hung "+tc.name, func() {
				got = collectConfigContent(context.Background(), installed, reference)
			})
			if p, _ := provenance(got); p != tc.want {
				t.Fatalf("provenance = %q, want %q (content %+v)", p, tc.want, got)
			}
		})
	}
}

// TestHungInstalledHashSkipsTheReferenceRead: once the installed hash has
// failed nothing the reference holds can change the result, so a second read
// would only add a second hang.
func TestHungInstalledHashSkipsTheReferenceRead(t *testing.T) {
	installed, reference := contentFixture(t)
	hangs(t, map[string]int{installed: 2})
	var got ConfigContent
	withinDeadline(t, "collectConfigContent with the installed hash hung", func() {
		got = collectConfigContent(context.Background(), installed, reference)
	})
	if got.Installed.Failure != FailureTimeout || got.Installed.SHA256 != "" {
		t.Fatalf("installed = %+v, want a timeout with no digest", got.Installed)
	}
	if got.Reference.Failure != FailureNotRun {
		t.Fatalf("reference = %+v, want it never read", got.Reference)
	}
}

// TestObserveAndLogIsBoundedWithTheConfigPathHung is R-20-A3-4 end to end:
// every syscall on the installed config hangs -- the content Lstat and the
// freshness Stat alike -- and the report still finishes, says the installed
// file could not be read, and keeps every observation that did not touch it.
func TestObserveAndLogIsBoundedWithTheConfigPathHung(t *testing.T) {
	tr := newTree(t, "4242")
	hangs(t, map[string]int{tr.cfg: hangAlways})
	rec := &recorder{}
	withinDeadline(t, "ObserveAndLog with the config path hung", func() {
		ObserveAndLog(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), rec))
	})
	var config, binDir string
	for _, l := range rec.lines {
		switch {
		case strings.HasPrefix(l, "verifier-report: config="):
			config = l
		case strings.HasPrefix(l, "verifier-report: check=bin_dir_entry "):
			binDir = l
		}
	}
	if !strings.Contains(config, "config=installed-unreadable") {
		t.Errorf("content line = %q, want installed-unreadable", config)
	}
	if strings.Contains(binDir, "result=unobserved") || binDir == "" {
		t.Errorf("bin_dir line = %q: a hang on the config path must not cost an unrelated fact", binDir)
	}
	for _, l := range rec.lines {
		if strings.Contains(l, "source=config-file") && strings.Contains(l, "result=ok") {
			t.Errorf("config-file fact ok with the config mtime unreadable: %s", l)
		}
	}
}

// TestCollectIsBoundedWithEachOtherPathHung covers the remaining filesystem
// observations: each one hung on its own degrades to unobserved and leaves the
// others intact.
func TestCollectIsBoundedWithEachOtherPathHung(t *testing.T) {
	for _, tc := range []struct {
		name  string
		path  func(tr *tree) string
		check func(t *testing.T, in Inputs)
	}{
		{"bin dir", func(tr *tree) string { return tr.bin }, func(t *testing.T, in Inputs) {
			if in.BinDir.State != PathUnobservable {
				t.Errorf("bin dir = %+v, want unobservable", in.BinDir)
			}
			if in.LegacyBinDir.State != PathAbsent {
				t.Errorf("legacy = %+v, want its own reading, unaffected", in.LegacyBinDir)
			}
		}},
		{"legacy bin dir", func(tr *tree) string { return tr.legacy }, func(t *testing.T, in Inputs) {
			if in.LegacyBinDir.State != PathUnobservable {
				t.Errorf("legacy = %+v, want unobservable", in.LegacyBinDir)
			}
			if in.BinDir.State != PathPresent {
				t.Errorf("bin dir = %+v, want its own reading, unaffected", in.BinDir)
			}
		}},
		{"proc", func(tr *tree) string { return filepath.Join(tr.proc, "4242") }, func(t *testing.T, in Inputs) {
			if in.Freshness.ProcMtime.OK || in.Freshness.StatStart.OK || in.Freshness.CmdlineOK {
				t.Errorf("freshness = %+v, want every /proc reading unset", in.Freshness)
			}
			if !in.Freshness.ConfigMtime.OK {
				t.Errorf("config mtime lost to a /proc hang: %+v", in.Freshness)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTree(t, "4242")
			hangs(t, map[string]int{tc.path(tr): hangAlways})
			var in Inputs
			withinDeadline(t, "Collect with "+tc.name+" hung", func() {
				in = Collect(context.Background(), tr.opts(ok("4242"), ok(goodDump()), ok(""), nil))
			})
			tc.check(t, in)
		})
	}
}

// neverRunner is a Runner that never returns, whatever its context says: what
// exec.Cmd.Run does when its child is stuck in D state (MEASURED, M1b).
type neverRunner struct {
	started atomic.Int32
	release chan struct{}
}

func (n *neverRunner) Run(context.Context, ...string) (kubeadm.Result, error) {
	n.started.Add(1)
	<-n.release
	return kubeadm.Result{}, nil
}

func TestRunBoundedAbandonsARunnerThatNeverReturns(t *testing.T) {
	n := &neverRunner{release: make(chan struct{})}
	t.Cleanup(func() { close(n.release) })
	start := time.Now()
	got := runBounded(context.Background(), n, "config", "dump")
	took := time.Since(start)
	if got.Failure != FailureTimeout {
		t.Errorf("failure = %v, want FailureTimeout", got.Failure)
	}
	if limit := ExecTimeout + runAbandonGrace + time.Second; took > limit {
		t.Errorf("runBounded took %s, bound %s", took, limit)
	}
}

func TestRunBoundedDoesNotStartOnAnExpiredContext(t *testing.T) {
	n := &neverRunner{release: make(chan struct{})}
	t.Cleanup(func() { close(n.release) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := runBounded(ctx, n, "config", "dump"); got.Failure != FailureTimeout {
		t.Errorf("failure = %v, want FailureTimeout", got.Failure)
	}
	time.Sleep(50 * time.Millisecond)
	if n.started.Load() != 0 {
		t.Error("the runner was started on an already-expired context")
	}
}

func TestRunBoundedRepanicsARunnerPanicInTheCaller(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("recovered %v, want the runner's panic", r)
		}
	}()
	runBounded(context.Background(), &fakeRunner{panicVal: "boom"}, "x")
	t.Fatal("runBounded returned instead of re-panicking")
}
