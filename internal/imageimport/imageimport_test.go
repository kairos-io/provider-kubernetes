package imageimport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/kairos-io/provider-kubernetes/internal/imagelock"
	"github.com/kairos-io/provider-kubernetes/internal/kubeadm"
)

// --- fakeBundle: an imagelock.Bundle backed by real files on disk (so offset-0
// and fstat identity checks on the *os.File RunStdin receives are
// meaningful), with no filesystem-walk machinery at all. ---

type fakeBundle struct {
	lockData []byte
	dir      string
	readOnly bool
	notes    []string

	mu     sync.Mutex
	opened []string // every name OpenTarball was ever called with
	closed bool
}

func (b *fakeBundle) LockData() []byte { return b.lockData }
func (b *fakeBundle) ReadOnly() bool   { return b.readOnly }
func (b *fakeBundle) Notes() []string  { return b.notes }
func (b *fakeBundle) Close()           { b.closed = true }

func (b *fakeBundle) OpenTarball(name string, minSize, maxSize int64, missingReason imagelock.Reason) (*os.File, imagelock.Reason, string) {
	b.mu.Lock()
	b.opened = append(b.opened, name)
	b.mu.Unlock()

	f, err := os.Open(filepath.Join(b.dir, name))
	if err != nil {
		return nil, missingReason, err.Error()
	}
	info, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return nil, imagelock.ReasonNotRegular, statErr.Error()
	}
	if info.Size() < minSize || info.Size() > maxSize {
		f.Close()
		return nil, imagelock.ReasonSize, fmt.Sprintf("%d bytes, want %d..%d", info.Size(), minSize, maxSize)
	}
	return f, "", ""
}

func (b *fakeBundle) Unlisted(lockedNames map[string]bool) []string {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Name() == "images.lock" || lockedNames[e.Name()] {
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

// --- fakeRunner: a StdinRunner that records argv and the identity (dev/ino)
// of the fd it received, and can be told to fail for specific tarball
// (base)names. ---

type fakeRunner struct {
	mu      sync.Mutex
	calls   []fakeRunCall
	failFor map[string]string // tarball basename -> stderr to fail with
	failErr error             // error returned for failFor entries; default "ctr images import failed"
	waitCtx bool              // block until ctx is done, then fail with failErr
}

type fakeRunCall struct {
	args   []string
	devIno [2]uint64
	name   string
}

func (r *fakeRunner) RunStdin(ctx context.Context, stdin *os.File, args ...string) (kubeadm.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	dev, ino := fdIdentity(stdin)
	base := filepath.Base(stdin.Name())
	r.calls = append(r.calls, fakeRunCall{args: append([]string{}, args...), devIno: [2]uint64{dev, ino}, name: base})

	failErr := r.failErr
	if failErr == nil {
		failErr = errors.New("ctr images import failed")
	}
	if r.waitCtx {
		<-ctx.Done()
		return kubeadm.Result{}, failErr
	}
	if stderr, fail := r.failFor[base]; fail {
		return kubeadm.Result{Stderr: stderr}, failErr
	}
	return kubeadm.Result{}, nil
}

// --- test infra: build a valid tar for a ref, capture logrus output ---

// tarBytesForRef builds a minimal, valid canonical-OCI-layout tarball (one
// config, one layer) naming ref, reusing tarcheck_test.go's ociFixture. The
// fixture is deterministic in (ref, layerSeed), so manifestDigestForRef
// returns the manifest digest the lock must pin for it.
func tarBytesForRef(t testing.TB, ref, layerSeed string) []byte {
	return newOCIFixture(ref, layerSeed, 1).tar(t)
}

// manifestDigestForRef is the lock manifestDigest matching tarBytesForRef
// (ref, layerSeed).
func manifestDigestForRef(ref, layerSeed string) string {
	return newOCIFixture(ref, layerSeed, 1).manifestDigest()
}

func fdIdentity(f *os.File) (dev, ino uint64) {
	info, err := f.Stat()
	if err != nil {
		return 0, 0
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(st.Dev), st.Ino
}

// messageHook captures every logged entry's RAW Message (the string built by
// the logrus.Infof/Errorf/Warnf call, before any formatter's own field
// quoting/escaping) so tests assert on exactly what imageimport.go emits,
// independent of the configured formatter's on-disk presentation.
type messageHook struct {
	mu       sync.Mutex
	messages []string
}

func (h *messageHook) Levels() []logrus.Level { return logrus.AllLevels }
func (h *messageHook) Fire(e *logrus.Entry) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.messages = append(h.messages, e.Message)
	return nil
}

func (h *messageHook) joined() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.messages, "\n")
}

func (h *messageHook) last() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.messages) == 0 {
		return ""
	}
	return h.messages[len(h.messages)-1]
}

// captureLogs silences the standard logger's normal output (so test runs
// stay quiet) and returns a hook recording every raw message.
func captureLogs(t *testing.T) *messageHook {
	t.Helper()
	old := logrus.StandardLogger().Out
	logrus.SetOutput(io.Discard)
	t.Cleanup(func() { logrus.SetOutput(old) })

	h := &messageHook{}
	logrus.AddHook(h)
	t.Cleanup(func() { removeHook(h) })
	return h
}

// removeHook drops h from the standard logger's hook set (logrus has no
// RemoveHook API, so tests must clean up the underlying map themselves to
// avoid leaking a hook -- and its captured messages -- into later tests).
func removeHook(h *messageHook) {
	hooks := logrus.StandardLogger().Hooks
	for level, hs := range hooks {
		filtered := hs[:0]
		for _, existing := range hs {
			if existing != logrus.Hook(h) {
				filtered = append(filtered, existing)
			}
		}
		hooks[level] = filtered
	}
}

// buildLockAndDir writes n entries' tarballs to a fresh temp dir and returns
// the canonical lock bytes plus the dir. If missingIdx >= 0, that entry's
// tarball file is NOT written (simulating a missing lock entry).
func buildLockAndDir(t *testing.T, refs []string, missingIdx int) (lockBytes []byte, dir string) {
	t.Helper()
	dir = t.TempDir()
	l := imagelock.Lock{
		KubernetesVersion: "v1.37.0",
		ImageRepository:   "registry.k8s.io",
		VerifiedBy:        imagelock.VerifiedBy{Identity: "id", Issuer: "iss"},
	}
	for i, ref := range refs {
		tb := tarballNameForRef(ref)
		l.Images = append(l.Images, imagelock.Image{
			Ref: ref, Digest: "sha256:" + sha256Hex([]byte(ref)), ManifestDigest: manifestDigestForRef(ref, ref),
			Tarball: tb, Verified: true, VerifyReason: "",
		})
		if i == missingIdx {
			continue
		}
		data := tarBytesForRef(t, ref, ref)
		if err := os.WriteFile(filepath.Join(dir, tb), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return renderTestLock(l), dir
}

func TestDoImportSuccessAllEntriesImported(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Outcome != OutcomeSuccess || res.Entries != 2 || res.Imported != 2 || res.Refused != 0 || res.Failed != 0 {
		t.Fatalf("res = %+v", res)
	}
	if !fb.closed {
		t.Error("bundle was never closed")
	}
	if len(fr.calls) != 2 {
		t.Fatalf("want 2 RunStdin calls, got %d", len(fr.calls))
	}
	for _, c := range fr.calls {
		want := []string{"-n", "k8s.io", "images", "import", "-"}
		if len(c.args) != len(want) {
			t.Fatalf("argv = %v, want %v", c.args, want)
		}
		for i := range want {
			if c.args[i] != want[i] {
				t.Fatalf("argv = %v, want %v", c.args, want)
			}
		}
		// The fd identity must match the real on-disk tarball (offset-0,
		// same file -- never a path, never a copy).
		wantDev, wantIno := fileIdentity(t, filepath.Join(dir, c.name))
		if c.devIno[0] != wantDev || c.devIno[1] != wantIno {
			t.Fatalf("RunStdin fd identity (dev=%d ino=%d) != on-disk file (dev=%d ino=%d)",
				c.devIno[0], c.devIno[1], wantDev, wantIno)
		}
	}

	out := logs.joined()
	for _, want := range []string{
		"image-import: imported registry.k8s.io_pause_3.10.2.tar ref=registry.k8s.io/pause:3.10.2",
		"image-import: imported registry.k8s.io_etcd_3.7.0-0.tar ref=registry.k8s.io/etcd:3.7.0-0",
		"image-import: imported 2 tarball(s) from " + "/system/provider-kubernetes/images",
		"image-import: summary outcome=success entries=2 imported=2 refused=0 failed=0 unlisted=0 readonly=false dir=/system/provider-kubernetes/images",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log output missing %q\n--- full log ---\n%s", want, out)
		}
	}
	assertSummaryIsLastLine(t, logs)
}

func TestDoImportMissingEntryFailsOnlyItself(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0", "registry.k8s.io/coredns/coredns:v1.14.6"}
	lockBytes, dir := buildLockAndDir(t, refs, 1) // etcd's tarball file is never written
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Entries != 3 || res.Imported != 2 || res.Refused != 1 || res.Failed != 0 {
		t.Fatalf("res = %+v", res)
	}
	if res.Outcome != OutcomePartial {
		t.Fatalf("outcome = %s, want partial", res.Outcome)
	}
	if len(fr.calls) != 2 {
		t.Fatalf("want 2 RunStdin calls (the missing entry must not reach the runner), got %d", len(fr.calls))
	}

	out := logs.joined()
	want := "image-import: refused registry.k8s.io_etcd_3.7.0-0.tar ref=registry.k8s.io/etcd:3.7.0-0 reason=missing"
	if !strings.Contains(out, want) {
		t.Errorf("log output missing %q\n--- full log ---\n%s", want, out)
	}
}

func TestDoImportInvalidLockImportsNothing(t *testing.T) {
	fb := &fakeBundle{lockData: []byte(`{"not":"a valid lock"}`)}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Outcome != OutcomeRefused || res.Entries != 0 || res.Imported != 0 {
		t.Fatalf("res = %+v", res)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("want 0 RunStdin calls for an invalid lock, got %d", len(fr.calls))
	}
	if !strings.Contains(logs.joined(), "reason=lock-invalid") {
		t.Errorf("log output missing lock-invalid reason:\n%s", logs.joined())
	}
}

func TestDoImportUnlistedFileNeverOpenedAndWarned(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	if err := os.WriteFile(filepath.Join(dir, "evil.tar"), []byte("not-checked"), 0o644); err != nil {
		t.Fatal(err)
	}
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Unlisted != 1 {
		t.Fatalf("Unlisted = %d, want 1", res.Unlisted)
	}
	for _, name := range fb.opened {
		if name == "evil.tar" {
			t.Fatal("evil.tar was opened -- unlisted files must never be opened")
		}
	}
	if !strings.Contains(logs.joined(), `image-import: unlisted "evil.tar" not imported`) {
		t.Errorf("log output missing the unlisted warning:\n%s", logs.joined())
	}
}

func TestDoImportVerifyOnlyNeverCallsRunner(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, true, func() (imagelock.Bundle, error) { return fb, nil })

	if len(fr.calls) != 0 {
		t.Fatalf("want 0 RunStdin calls in --verify-only mode, got %d", len(fr.calls))
	}
	if res.Outcome != OutcomeVerified || res.Imported != 0 {
		t.Fatalf("res = %+v", res)
	}
	if strings.Contains(logs.joined(), "image-import: imported") {
		t.Errorf("verify-only must never log an imported line:\n%s", logs.joined())
	}
}

func TestDoImportVerifyOnlyRefusedOnAnyRefusal(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0"}
	lockBytes, dir := buildLockAndDir(t, refs, 1)
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	captureLogs(t)

	res := doImport(context.Background(), fr, true, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Outcome != OutcomeRefused {
		t.Fatalf("outcome = %s, want refused", res.Outcome)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("want 0 RunStdin calls, got %d", len(fr.calls))
	}
}

// TestDoImportStructurallyInvalidTarballIsRefusedNotImported proves the import
// path itself runs the per-boot structural check (ADR-16-A2 O-6): a tarball that
// passes every file check but names another ref, or is not an image archive at
// all, is refused with its reason and never reaches ctr, while the other entries
// still import. Without this, dropping the CheckTar call in doImport would go
// unnoticed by the CheckTar unit tests.
func TestDoImportStructurallyInvalidTarballIsRefusedNotImported(t *testing.T) {
	for _, tc := range []struct {
		name       string
		content    func(t *testing.T) []byte
		wantReason imagelock.Reason
	}{
		{
			name:       "manifest names another ref",
			content:    func(t *testing.T) []byte { return tarBytesForRef(t, "registry.k8s.io/pause:e2e-other", "pause") },
			wantReason: imagelock.ReasonManifest,
		},
		{
			name: "manifest is not the one the lock pins",
			content: func(t *testing.T) []byte {
				return tarBytesForRef(t, "registry.k8s.io/pause:3.10.2", "a-different-build")
			},
			wantReason: imagelock.ReasonManifest,
		},
		{
			name:       "not an image archive",
			content:    func(*testing.T) []byte { return []byte(strings.Repeat("x", 4096)) },
			wantReason: imagelock.ReasonTarStructure,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0"}
			lockBytes, dir := buildLockAndDir(t, refs, -1)
			bad := tarballNameForRef(refs[0])
			if err := os.WriteFile(filepath.Join(dir, bad), tc.content(t), 0o644); err != nil {
				t.Fatal(err)
			}
			fb := &fakeBundle{lockData: lockBytes, dir: dir}
			fr := &fakeRunner{}
			logs := captureLogs(t)

			res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

			if res.Outcome != OutcomePartial || res.Imported != 1 || res.Refused != 1 || res.Failed != 0 {
				t.Fatalf("res = %+v, want partial with 1 imported and 1 refused", res)
			}
			for _, c := range fr.calls {
				if c.name == bad {
					t.Fatalf("the invalid tarball %s was passed to ctr", bad)
				}
			}
			want := "image-import: refused " + bad + " ref=" + refs[0] + " reason=" + string(tc.wantReason) + " "
			if !strings.Contains(logs.joined(), want) {
				t.Errorf("log output missing %q\n--- full log ---\n%s", want, logs.joined())
			}
			assertSummaryIsLastLine(t, logs)
		})
	}
}

func TestDoImportCtrFailureIsSanitizedAndCapped(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{failFor: map[string]string{
		tarballNameForRef(refs[0]): "boom near token abcdef.0123456789abcdef",
	}}
	logs := captureLogs(t)

	res := doImport(context.Background(), fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Failed != 1 || res.Imported != 0 || res.Outcome != OutcomeFailed {
		t.Fatalf("res = %+v", res)
	}
	out := logs.joined()
	if strings.Contains(out, "abcdef.0123456789abcdef") {
		t.Fatalf("ctr stderr leaked a secret-shaped token:\n%s", out)
	}
	if !strings.Contains(out, "reason=ctr-failed") || !strings.Contains(out, "[REDACTED-TOKEN]") {
		t.Errorf("log output missing sanitized ctr-failed line:\n%s", out)
	}
}

func TestDoImportRunFailureDetail(t *testing.T) {
	ref := "registry.k8s.io/pause:3.10.2"
	tb := tarballNameForRef(ref)

	cases := []struct {
		name       string
		runner     *fakeRunner
		timeout    time.Duration
		wantReason imagelock.Reason
		wantDetail []string
		notDetail  []string
	}{
		{
			name:       "deadline hit while ctr runs",
			runner:     &fakeRunner{waitCtx: true, failErr: errors.New("signal: killed")},
			timeout:    20 * time.Millisecond,
			wantReason: imagelock.ReasonDeadline,
			wantDetail: []string{"context deadline exceeded", "signal: killed"},
		},
		{
			name: "ctr binary missing, empty stderr",
			runner: &fakeRunner{
				failFor: map[string]string{tb: ""},
				failErr: errors.New("fork/exec /usr/bin/ctr: no such file or directory"),
			},
			wantReason: imagelock.ReasonCtrFailed,
			wantDetail: []string{"fork/exec /usr/bin/ctr: no such file or directory"},
		},
		{
			name: "ctr stderr kept with the exit error",
			runner: &fakeRunner{
				failFor: map[string]string{tb: "ctr: content digest mismatch near token abcdef.0123456789abcdef\n"},
				failErr: errors.New("exit status 1"),
			},
			wantReason: imagelock.ReasonCtrFailed,
			wantDetail: []string{"ctr: content digest mismatch", "[REDACTED-TOKEN]", "exit status 1"},
			notDetail:  []string{"abcdef.0123456789abcdef"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lockBytes, dir := buildLockAndDir(t, []string{ref}, -1)
			fb := &fakeBundle{lockData: lockBytes, dir: dir}
			logs := captureLogs(t)

			ctx := context.Background()
			if tc.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}

			res := doImport(ctx, tc.runner, false, func() (imagelock.Bundle, error) { return fb, nil })

			if res.Failed != 1 || res.Imported != 0 || res.Refused != 0 || res.Outcome != OutcomeFailed {
				t.Fatalf("res = %+v", res)
			}
			if len(tc.runner.calls) != 1 {
				t.Fatalf("want 1 RunStdin call, got %d", len(tc.runner.calls))
			}

			var line string
			for _, m := range logs.messages {
				if strings.HasPrefix(m, "image-import: failed ") {
					line = m
				}
			}
			if line == "" {
				t.Fatalf("no failed line logged:\n%s", logs.joined())
			}
			if !strings.Contains(line, "reason="+string(tc.wantReason)+" ") {
				t.Errorf("want reason=%s in %q", tc.wantReason, line)
			}
			if strings.Contains(line, `detail=""`) {
				t.Errorf("detail is empty: %q", line)
			}
			for _, want := range tc.wantDetail {
				if !strings.Contains(line, want) {
					t.Errorf("detail missing %q: %q", want, line)
				}
			}
			for _, bad := range tc.notDetail {
				if strings.Contains(line, bad) {
					t.Errorf("detail leaked %q: %q", bad, line)
				}
			}
			assertSummaryIsLastLine(t, logs)
		})
	}
}

func TestDoImportDeadlineMarksEntriesFailed(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2", "registry.k8s.io/etcd:3.7.0-0"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	fb := &fakeBundle{lockData: lockBytes, dir: dir}
	fr := &fakeRunner{}
	logs := captureLogs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	time.Sleep(time.Millisecond) // ensure the deadline has actually passed

	res := doImport(ctx, fr, false, func() (imagelock.Bundle, error) { return fb, nil })

	if res.Failed != 2 || res.Imported != 0 || res.Refused != 0 {
		t.Fatalf("res = %+v", res)
	}
	if res.Outcome != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed", res.Outcome)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("want 0 RunStdin calls once the deadline has passed, got %d", len(fr.calls))
	}
	if !strings.Contains(logs.joined(), "reason=deadline") {
		t.Errorf("log output missing deadline reason:\n%s", logs.joined())
	}
}

func TestDoImportNotBundled(t *testing.T) {
	logs := captureLogs(t)
	res := doImport(context.Background(), &fakeRunner{}, false, func() (imagelock.Bundle, error) { return nil, imagelock.ErrNotBundled })
	if res.Outcome != OutcomeNotBundled {
		t.Fatalf("outcome = %s, want not-bundled", res.Outcome)
	}
	if !strings.Contains(logs.joined(), "image-import: summary outcome=not-bundled entries=0 imported=0 refused=0 failed=0 unlisted=0") {
		t.Errorf("log output missing the not-bundled summary:\n%s", logs.joined())
	}
}

// TestDoImportWholeBundleRefusal covers BOTH arms of doImport's refusal
// handling, with reasons that tell them apart.
//
// Why the two cases must differ: doImport reads the fine-grained Reason out of
// the error via imagelock.Refusal, and falls back to ReasonDirUnsafe for any
// error it does not recognize. A single case using a plain error asserts only
// the fallback -- and because the fallback's reason IS dir-unsafe, it would
// pass unchanged even if Refusal never matched anything, silently collapsing
// lock-missing, lock-invalid, anchor-unsafe, owner, mode, size, device,
// symlink and not-regular into dir-unsafe in the journal and in status. The
// lock-invalid case is what makes that collapse fail a test.
func TestDoImportWholeBundleRefusal(t *testing.T) {
	for _, tt := range []struct {
		name       string
		err        error
		wantReason string
		wantDetail string
	}{
		{
			name:       "a refusal from the walk carries its own reason",
			err:        imagelock.NewRefusal(imagelock.ReasonLockInvalid, "images.lock is not canonical"),
			wantReason: "reason=lock-invalid",
			wantDetail: `detail="images.lock is not canonical"`,
		},
		{
			name:       "an unrecognized error falls back to dir-unsafe",
			err:        errors.New("images dir is group-writable"),
			wantReason: "reason=dir-unsafe",
			wantDetail: `detail="images dir is group-writable"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			res := doImport(context.Background(), &fakeRunner{}, false, func() (imagelock.Bundle, error) {
				return nil, tt.err
			})
			if res.Outcome != OutcomeRefused || res.Entries != 0 {
				t.Fatalf("res = %+v, want outcome=refused entries=0", res)
			}
			if !strings.Contains(logs.joined(), tt.wantReason) {
				t.Errorf("log output missing %s:\n%s", tt.wantReason, logs.joined())
			}
			if !strings.Contains(logs.joined(), tt.wantDetail) {
				t.Errorf("log output missing %s:\n%s", tt.wantDetail, logs.joined())
			}
		})
	}
}

// TestExitCode locks in decision 8/O-9's exit-code mapping.
func TestExitCode(t *testing.T) {
	cases := map[Outcome]int{
		OutcomeSuccess:    0,
		OutcomeVerified:   0,
		OutcomeNotBundled: 0,
		OutcomePartial:    1,
		OutcomeRefused:    1,
		OutcomeFailed:     1,
	}
	for outcome, want := range cases {
		if got := ExitCode(outcome); got != want {
			t.Errorf("ExitCode(%s) = %d, want %d", outcome, got, want)
		}
	}
}

// --- helpers ---

var summaryLineRE = regexp.MustCompile(`image-import: summary outcome=\S+ entries=\d+ imported=\d+ refused=\d+ failed=\d+ unlisted=\d+ readonly=(?:true|false) dir=\S+`)

// assertSummaryIsLastLine requires exactly one summary line, and that it is
// the last logged line (decision 8: "exactly ONE summary line, emitted
// LAST").
func assertSummaryIsLastLine(t *testing.T, logs *messageHook) {
	t.Helper()
	out := logs.joined()
	matches := summaryLineRE.FindAllString(out, -1)
	if len(matches) != 1 {
		t.Fatalf("want exactly 1 summary line, found %d:\n%s", len(matches), out)
	}
	if last := logs.last(); !strings.Contains(last, "image-import: summary") {
		t.Fatalf("last log line is not the summary:\n%s", last)
	}
}

func fileIdentity(t *testing.T, path string) (dev, ino uint64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return fdIdentity(f)
}

// tarballNameForRef mirrors the lock's derived tarball name (every '/' and ':'
// replaced by '_', plus ".tar"); imagelock keeps its own copy unexported.
func tarballNameForRef(ref string) string {
	return strings.NewReplacer("/", "_", ":", "_").Replace(ref) + ".tar"
}

// renderTestLock renders l in the canonical images.lock layout ParseLock
// demands byte-for-byte. It is a test-only twin of imagelock's unexported
// renderer; if the two drift, doImport's ParseLock call fails these tests
// loudly rather than silently accepting anything.
func renderTestLock(l imagelock.Lock) []byte {
	var b strings.Builder
	q := func(s string) string { return strconv.Quote(s) }
	b.WriteString("{\n")
	b.WriteString("  \"kubernetesVersion\": " + q(l.KubernetesVersion) + ",\n")
	b.WriteString("  \"imageRepository\": " + q(l.ImageRepository) + ",\n")
	b.WriteString("  \"verifiedBy\": {\"identity\": " + q(l.VerifiedBy.Identity) + ", \"issuer\": " + q(l.VerifiedBy.Issuer) + "},\n")
	b.WriteString("  \"images\": [\n")
	for i, img := range l.Images {
		b.WriteString("    {\"ref\": " + q(img.Ref) + ", \"digest\": " + q(img.Digest) +
			", \"manifestDigest\": " + q(img.ManifestDigest) + ", \"tarball\": " + q(img.Tarball) +
			", \"verified\": " + strconv.FormatBool(img.Verified) + ", \"verifyReason\": " + q(img.VerifyReason) + "}")
		if i < len(l.Images)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	return []byte(b.String())
}

// TestDoImportLogsWalkNotes: the walk returns the D-1 waiver as data and
// doImport logs exactly one "image-import: waived ..." line per note, before
// the per-entry loop, in the journal format CI and the release gate read.
func TestDoImportLogsWalkNotes(t *testing.T) {
	refs := []string{"registry.k8s.io/pause:3.10.2"}
	lockBytes, dir := buildLockAndDir(t, refs, -1)
	notes := []string{
		`waived group/other-writable check for "/": filesystem is read-only (mode 01777)`,
		`waived group/other-writable check for "system": filesystem is read-only (mode 0777)`,
	}
	fb := &fakeBundle{lockData: lockBytes, dir: dir, notes: notes}
	logs := captureLogs(t)

	doImport(context.Background(), &fakeRunner{}, true, func() (imagelock.Bundle, error) { return fb, nil })

	var got []string
	for _, line := range strings.Split(logs.joined(), "\n") {
		if strings.HasPrefix(line, "image-import: waived ") {
			got = append(got, line)
		}
	}
	want := []string{"image-import: " + notes[0], "image-import: " + notes[1]}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("waiver lines = %q, want %q", got, want)
	}
	if first := strings.Index(logs.joined(), "image-import: waived"); first < 0 || strings.Index(logs.joined(), "image-import: summary") < first {
		t.Fatalf("waiver lines must precede the summary:\n%s", logs.joined())
	}
}
